// SPDX-License-Identifier: GPL-2.0
/*
 * S1G handling
 * Copyright(c) 2020 Adapt-IP
 * Copyright (C) 2023, 2026 Intel Corporation
 */
#include <linux/ieee80211.h>
#include <net/mac80211.h>
#include "ieee80211_i.h"
#include "driver-ops.h"

void ieee80211_s1g_sta_rate_init(struct sta_info *sta)
{
	/* avoid indicating legacy bitrates for S1G STAs */
	sta->deflink.tx_stats.last_rate.flags |= IEEE80211_TX_RC_S1G_MCS;
	sta->deflink.rx_stats.last_rate =
			STA_STATS_FIELD(TYPE, STA_STATS_RATE_TYPE_S1G);
}

bool ieee80211_s1g_is_twt_setup(struct sk_buff *skb)
{
	struct ieee80211_mgmt *mgmt = (struct ieee80211_mgmt *)skb->data;

	if (likely(!ieee80211_is_action(mgmt->frame_control)))
		return false;

	if (likely(mgmt->u.action.category != WLAN_CATEGORY_S1G))
		return false;

	return mgmt->u.action.action_code == WLAN_S1G_TWT_SETUP;
}

/* the TX status of a TWT frame needs the link of the affiliated STA */
static void ieee80211_s1g_tx_twt(struct ieee80211_sub_if_data *sdata,
				 struct sk_buff *skb, int link_id)
{
	if (!ieee80211_vif_is_mld(&sdata->vif))
		link_id = -1;

	if (link_id >= 0)
		IEEE80211_SKB_CB(skb)->status_data =
			IEEE80211_STATUS_TYPE_TWT_LINK |
			u16_encode_bits(link_id, IEEE80211_STATUS_SUBDATA_MASK);

	ieee80211_tx_skb_tid(sdata, skb, NULL, 7, link_id);
}

static int ieee80211_s1g_twt_status_link_id(struct sta_info *sta,
					    struct sk_buff *skb)
{
	u16 data = IEEE80211_SKB_CB(skb)->status_data;

	if (u16_get_bits(data, IEEE80211_STATUS_TYPE_MASK) !=
	    IEEE80211_STATUS_TYPE_TWT_LINK)
		return sta->deflink.link_id;

	return u16_get_bits(data, IEEE80211_STATUS_SUBDATA_MASK);
}

/*
 * A TWT frame of a non-AP MLD is for the affiliated STA of the link that
 * received it, or of the link that its MLO Link Info element names, which
 * must be a link of the station (802.11be-2024 35.3.14.3). The caller
 * checked the length of the TWT element or of the TWT Flow field.
 */
static int ieee80211_s1g_twt_rx_link_id(struct sta_info *sta,
					struct sk_buff *skb, int rx_link_id)
{
	struct ieee80211_mgmt *mgmt = (void *)skb->data;
	const u8 *end = skb->data + skb->len, *ies;
	const struct element *elem;
	u16 links;

	if (!sta->sta.mlo)
		return sta->deflink.link_id;

	if (mgmt->u.action.action_code == WLAN_S1G_TWT_SETUP) {
		struct ieee80211_twt_setup *twt =
			(void *)mgmt->u.action.s1g.variable;

		ies = &twt->control + twt->length;
	} else {
		ies = mgmt->u.action.s1g.variable + 1;
	}

	elem = cfg80211_find_ext_elem(WLAN_EID_EXT_MLO_LINK_INFO, ies,
				      end - ies);
	if (!elem)
		return rx_link_id;

	if (elem->datalen < 3)
		return -1;

	links = get_unaligned_le16(elem->data + 1);
	if (hweight16(links) != 1 || !(links & sta->sta.valid_links))
		return -1;

	return __ffs(links);
}

static void
ieee80211_s1g_send_twt_setup(struct ieee80211_sub_if_data *sdata, int link_id,
			     const u8 *da, const u8 *bssid,
			     struct ieee80211_twt_setup *twt)
{
	int len = IEEE80211_MIN_ACTION_SIZE(s1g) + 3 + twt->length;
	struct ieee80211_local *local = sdata->local;
	struct ieee80211_mgmt *mgmt;
	struct sk_buff *skb;

	skb = dev_alloc_skb(local->hw.extra_tx_headroom + len);
	if (!skb)
		return;

	skb_reserve(skb, local->hw.extra_tx_headroom);
	mgmt = skb_put_zero(skb, len);
	mgmt->frame_control = cpu_to_le16(IEEE80211_FTYPE_MGMT |
					  IEEE80211_STYPE_ACTION);
	memcpy(mgmt->da, da, ETH_ALEN);
	memcpy(mgmt->sa, bssid, ETH_ALEN);
	memcpy(mgmt->bssid, bssid, ETH_ALEN);

	mgmt->u.action.category = WLAN_CATEGORY_S1G;
	mgmt->u.action.action_code = WLAN_S1G_TWT_SETUP;
	memcpy(mgmt->u.action.s1g.variable, twt, 3 + twt->length);

	IEEE80211_SKB_CB(skb)->flags |= IEEE80211_TX_INTFL_DONT_ENCRYPT |
					IEEE80211_TX_INTFL_MLME_CONN_TX |
					IEEE80211_TX_CTL_REQ_TX_STATUS;
	ieee80211_s1g_tx_twt(sdata, skb, link_id);
}

static void
ieee80211_s1g_send_twt_teardown(struct ieee80211_sub_if_data *sdata,
				int link_id, const u8 *da, const u8 *bssid,
				u8 flowid)
{
	struct ieee80211_local *local = sdata->local;
	struct ieee80211_mgmt *mgmt;
	struct sk_buff *skb;
	u8 *id;

	skb = dev_alloc_skb(local->hw.extra_tx_headroom +
			    IEEE80211_MIN_ACTION_SIZE(s1g) + 1);
	if (!skb)
		return;

	skb_reserve(skb, local->hw.extra_tx_headroom);
	mgmt = skb_put_zero(skb, IEEE80211_MIN_ACTION_SIZE(s1g) + 1);
	mgmt->frame_control = cpu_to_le16(IEEE80211_FTYPE_MGMT |
					  IEEE80211_STYPE_ACTION);
	memcpy(mgmt->da, da, ETH_ALEN);
	memcpy(mgmt->sa, bssid, ETH_ALEN);
	memcpy(mgmt->bssid, bssid, ETH_ALEN);

	mgmt->u.action.category = WLAN_CATEGORY_S1G;
	mgmt->u.action.action_code = WLAN_S1G_TWT_TEARDOWN;
	id = (u8 *)mgmt->u.action.s1g.variable;
	*id = flowid;

	IEEE80211_SKB_CB(skb)->flags |= IEEE80211_TX_INTFL_DONT_ENCRYPT |
					IEEE80211_TX_CTL_REQ_TX_STATUS;
	ieee80211_s1g_tx_twt(sdata, skb, link_id);
}

static struct ieee80211_btwt_sched *
ieee80211_btwt_find(struct ieee80211_btwt_list *list, u8 id)
{
	int i;

	if (!list)
		return NULL;

	for (i = 0; i < list->n; i++)
		if (list->sched[i].params.id == id)
			return &list->sched[i];

	return NULL;
}

static bool ieee80211_btwt_sta_capable(struct link_sta_info *link_sta)
{
	const struct ieee80211_sta_he_cap *he_cap = &link_sta->pub->he_cap;

	return he_cap->has_he &&
	       (he_cap->he_cap_elem.mac_cap_info[2] &
		IEEE80211_HE_MAC_CAP2_BCAST_TWT);
}

static int ieee80211_btwt_member_add(struct sta_info *sta,
				     struct link_sta_info *link_sta, u8 id)
{
	int ret;

	if (link_sta->btwt_member & BIT(id))
		return 0;

	ret = drv_btwt_sta_add(sta->local, sta->sdata, link_sta->pub, id);
	if (!ret)
		link_sta->btwt_member |= BIT(id);

	return ret;
}

static void ieee80211_btwt_member_del(struct sta_info *sta,
				      struct link_sta_info *link_sta, u8 id)
{
	if (!(link_sta->btwt_member & BIT(id)))
		return;

	drv_btwt_sta_remove(sta->local, sta->sdata, link_sta->pub, id);
	link_sta->btwt_member &= ~BIT(id);
}

static void ieee80211_btwt_members_del(struct ieee80211_link_data *link,
				       u8 id)
{
	struct ieee80211_sub_if_data *sdata = link->sdata;
	struct sta_info *sta;

	list_for_each_entry(sta, &sdata->local->sta_list, list) {
		struct link_sta_info *link_sta;

		if (sta->sdata->bss != &sdata->u.ap)
			continue;

		link_sta = sdata_dereference(sta->link[link->link_id], sdata);
		if (link_sta)
			ieee80211_btwt_member_del(sta, link_sta, id);
	}
}

static void ieee80211_btwt_implicit_join(struct ieee80211_link_data *link,
					 struct sta_info *sta)
{
	struct ieee80211_btwt_list *list;
	struct link_sta_info *link_sta;

	link_sta = sdata_dereference(sta->link[link->link_id], sta->sdata);
	if (!sta->uploaded || !link_sta ||
	    !ieee80211_btwt_sta_capable(link_sta))
		return;

	list = sdata_dereference(link->u.ap.btwt, link->sdata);
	if (ieee80211_btwt_find(list, 0))
		ieee80211_btwt_member_add(sta, link_sta, 0);
}

void ieee80211_btwt_sta_authorized(struct sta_info *sta, int link_id)
{
	struct ieee80211_sub_if_data *sdata = get_bss_sdata(sta->sdata);
	struct ieee80211_link_data *link;
	unsigned int i;

	if (sdata->vif.type != NL80211_IFTYPE_AP)
		return;

	for (i = 0; i < ARRAY_SIZE(sdata->link); i++) {
		if (link_id >= 0 && i != link_id)
			continue;

		link = sdata_dereference(sdata->link[i], sdata);
		if (link)
			ieee80211_btwt_implicit_join(link, sta);
	}
}

void ieee80211_btwt_sta_remove(struct sta_info *sta, int link_id)
{
	struct link_sta_info *link_sta;
	unsigned long ids;
	unsigned int i;
	u8 id;

	for (i = 0; i < ARRAY_SIZE(sta->link); i++) {
		if (link_id >= 0 && i != link_id)
			continue;

		link_sta = sdata_dereference(sta->link[i], sta->sdata);
		if (!link_sta)
			continue;

		ids = link_sta->btwt_member;
		for_each_set_bit(id, &ids, 32)
			ieee80211_btwt_member_del(sta, link_sta, id);
	}
}

void ieee80211_btwt_sta_reconfig(struct sta_info *sta)
{
	struct link_sta_info *link_sta;
	unsigned long ids;
	unsigned int i;
	u8 id;

	for (i = 0; i < ARRAY_SIZE(sta->link); i++) {
		link_sta = sdata_dereference(sta->link[i], sta->sdata);
		if (!link_sta)
			continue;

		ids = link_sta->btwt_member;
		for_each_set_bit(id, &ids, 32)
			WARN_ON(drv_btwt_sta_add(sta->local, sta->sdata,
						 link_sta->pub, id));
	}
}

static u16
ieee80211_btwt_target_wake_time(const struct ieee80211_btwt_sched *sched,
				u64 tsf, bool strict)
{
	const struct cfg80211_broadcast_twt_settings *params = &sched->params;
	u64 interval = (u64)params->mantissa << params->exp;
	u64 next, rem;

	if (tsf >= sched->start_tsf) {
		div64_u64_rem(tsf - sched->start_tsf, interval, &rem);
		next = rem ? tsf + interval - rem : tsf;
	} else {
		div64_u64_rem(sched->start_tsf - tsf, interval, &rem);
		next = tsf + rem;
	}

	if (strict && next == tsf)
		next += interval;

	/* the field holds bits 10 to 25 of the TSF of the next SP start */
	return (next >> 10) & 0xffff;
}

static void ieee80211_btwt_set(struct ieee80211_link_data *link,
			       struct ieee80211_btwt_list *list)
{
	struct ieee80211_btwt_list *old;

	old = sdata_dereference(link->u.ap.btwt, link->sdata);
	rcu_assign_pointer(link->u.ap.btwt, list);
	if (old)
		kfree_rcu(old, rcu_head);
}

int ieee80211_btwt_add(struct ieee80211_link_data *link,
		       const struct cfg80211_broadcast_twt_settings *settings,
		       u64 *start_tsf)
{
	struct ieee80211_sub_if_data *sdata = link->sdata;
	struct ieee80211_btwt_list *old, *new;
	struct ieee80211_btwt_sched sched = {
		.params = *settings,
	};
	int n = 0, ret;

	lockdep_assert_wiphy(sdata->local->hw.wiphy);

	/* the TWT element of a nontransmitted profile gets no update */
	if (link->conf->nontransmitted)
		return -EOPNOTSUPP;

	old = sdata_dereference(link->u.ap.btwt, sdata);
	if (ieee80211_btwt_find(old, settings->id))
		return -EEXIST;

	if (old)
		n = old->n;

	new = kzalloc_flex(*new, sched, n + 1);
	if (!new)
		return -ENOMEM;

	ret = drv_add_btwt(sdata->local, sdata, link->conf, &sched);
	if (ret) {
		kfree(new);
		return ret;
	}

	new->n = n + 1;
	if (n)
		memcpy(new->sched, old->sched, n * sizeof(*new->sched));
	new->sched[n] = sched;
	ieee80211_btwt_set(link, new);
	*start_tsf = sched.start_tsf;

	if (!settings->id) {
		struct sta_info *sta;

		list_for_each_entry(sta, &sdata->local->sta_list, list)
			if (sta->sdata->bss == &sdata->u.ap &&
			    test_sta_flag(sta, WLAN_STA_AUTHORIZED))
				ieee80211_btwt_implicit_join(link, sta);
	}

	return 0;
}

int ieee80211_btwt_del(struct ieee80211_link_data *link, u8 id)
{
	struct ieee80211_sub_if_data *sdata = link->sdata;
	struct ieee80211_btwt_list *old, *new = NULL;
	struct ieee80211_btwt_sched *sched;
	int i, n = 0;

	lockdep_assert_wiphy(sdata->local->hw.wiphy);

	old = sdata_dereference(link->u.ap.btwt, sdata);
	sched = ieee80211_btwt_find(old, id);
	if (!sched)
		return -ENOENT;

	if (old->n > 1) {
		new = kzalloc_flex(*new, sched, old->n - 1);
		if (!new)
			return -ENOMEM;

		new->n = old->n - 1;
		for (i = 0; i < old->n; i++)
			if (&old->sched[i] != sched)
				new->sched[n++] = old->sched[i];
	}

	ieee80211_btwt_members_del(link, id);
	drv_del_btwt(sdata->local, sdata, link->conf, id);
	ieee80211_btwt_set(link, new);

	return 0;
}

void ieee80211_btwt_flush(struct ieee80211_link_data *link)
{
	struct ieee80211_sub_if_data *sdata = link->sdata;
	struct ieee80211_btwt_list *list;
	int i;

	list = sdata_dereference(link->u.ap.btwt, sdata);
	if (!list)
		return;

	for (i = 0; i < list->n; i++) {
		ieee80211_btwt_members_del(link, list->sched[i].params.id);
		drv_del_btwt(sdata->local, sdata, link->conf,
			     list->sched[i].params.id);
	}

	ieee80211_btwt_set(link, NULL);
}

void ieee80211_btwt_reconfig(struct ieee80211_link_data *link)
{
	struct ieee80211_sub_if_data *sdata = link->sdata;
	struct ieee80211_btwt_list *list;
	int i;

	list = sdata_dereference(link->u.ap.btwt, sdata);
	if (!list)
		return;

	/* the driver can write the start; RCU readers hold the old list */
	list = kmemdup(list, struct_size(list, sched, list->n), GFP_KERNEL);
	if (WARN_ON(!list))
		return;

	for (i = 0; i < list->n; i++)
		WARN_ON(drv_add_btwt(sdata->local, sdata, link->conf,
				     &list->sched[i]));

	ieee80211_btwt_set(link, list);
}

static size_t ieee80211_btwt_set_len(const struct ieee80211_twt_bcast_params *p)
{
	if (le16_to_cpu(p->bcast_info) & IEEE80211_TWT_BCAST_INFO_RTWT_TRAFFIC)
		return sizeof(*p) + 3;

	return sizeof(*p);
}

static u8 *ieee80211_btwt_sets_end(u8 *pos, const u8 *end)
{
	while (pos + sizeof(struct ieee80211_twt_bcast_params) <= end) {
		struct ieee80211_twt_bcast_params *p = (void *)pos;

		pos += ieee80211_btwt_set_len(p);
		if (pos > end)
			return NULL;

		if (le16_to_cpu(p->req_type) &
		    IEEE80211_TWT_REQTYPE_LAST_BCAST_PARAM)
			return pos;
	}

	return NULL;
}

static u8 *ieee80211_btwt_frame_sets_end(struct ieee80211_twt_setup *twt)
{
	if (!twt->length)
		return NULL;

	return ieee80211_btwt_sets_end(twt->params, twt->params + twt->length -
					sizeof(twt->control));
}

#define IEEE80211_BTWT_DUR_PER_TU	(1024 / 256)

static u8 ieee80211_btwt_set_id(const struct ieee80211_twt_bcast_params *p)
{
	return le16_get_bits(p->bcast_info, IEEE80211_TWT_BCAST_INFO_ID);
}

static struct ieee80211_btwt_sched *
ieee80211_btwt_set_sched(struct ieee80211_btwt_list *list,
			 const struct ieee80211_twt_bcast_params *p)
{
	return ieee80211_btwt_find(list, ieee80211_btwt_set_id(p));
}

static bool ieee80211_btwt_dur_in_tu(struct ieee80211_btwt_list *list,
				     u8 *pos, const u8 *end)
{
	while (pos < end) {
		struct ieee80211_twt_bcast_params *p = (void *)pos;
		struct ieee80211_btwt_sched *sched;

		pos += ieee80211_btwt_set_len(p);
		sched = ieee80211_btwt_set_sched(list, p);
		if (sched &&
		    sched->params.min_wake_dur % IEEE80211_BTWT_DUR_PER_TU)
			return false;
	}

	return true;
}

static u8 *ieee80211_btwt_elem_sets_end(const struct element *elem)
{
	u8 control;

	if (elem->datalen < 1)
		return NULL;

	control = elem->data[0];
	if (u8_get_bits(control, IEEE80211_TWT_CONTROL_NEG_TYPE) !=
	    IEEE80211_TWT_NEG_TYPE_BCAST ||
	    control & IEEE80211_TWT_CONTROL_LINK_ID_BITMAP)
		return NULL;

	return ieee80211_btwt_sets_end((u8 *)elem->data + 1,
				       elem->data + elem->datalen);
}

const struct element *ieee80211_btwt_find_elem(const u8 *ies, size_t len)
{
	const struct element *elem;

	for_each_element_id(elem, WLAN_EID_S1G_TWT, ies, len)
		if (ieee80211_btwt_elem_sets_end(elem))
			return elem;

	return NULL;
}

void ieee80211_btwt_update_elems(u8 *ies, size_t len,
				 struct ieee80211_btwt_list *list, u64 tsf)
{
	const struct element *elem;

	for_each_element_id(elem, WLAN_EID_S1G_TWT, ies, len) {
		u8 *pos = (u8 *)elem->data + 1, *end;

		end = ieee80211_btwt_elem_sets_end(elem);
		if (!end)
			continue;

		while (pos < end) {
			struct ieee80211_twt_bcast_params *p = (void *)pos;
			struct ieee80211_btwt_sched *sched;
			u16 twt;

			pos += ieee80211_btwt_set_len(p);
			sched = ieee80211_btwt_set_sched(list, p);
			if (!sched)
				continue;

			/* a Beacon frame goes out at its TBTT */
			twt = ieee80211_btwt_target_wake_time(sched, tsf, true);
			p->twt = cpu_to_le16(twt);
		}
	}
}

static bool ieee80211_btwt_demand_ok(const struct ieee80211_btwt_sched *sched,
				     const struct ieee80211_twt_bcast_params *p,
				     bool dur_tu)
{
	const struct cfg80211_broadcast_twt_settings *s = &sched->params;
	u16 req = le16_to_cpu(p->req_type);
	u16 dur = p->min_twt_dur;

	if (dur_tu)
		dur *= IEEE80211_BTWT_DUR_PER_TU;

	return le16_to_cpu(p->mantissa) == s->mantissa &&
	       u16_get_bits(req, IEEE80211_TWT_REQTYPE_WAKE_INT_EXP) == s->exp &&
	       dur == s->min_wake_dur &&
	       !!(req & IEEE80211_TWT_REQTYPE_TRIGGER) == s->trigger &&
	       !!(req & IEEE80211_TWT_REQTYPE_FLOWTYPE) == s->unannounced;
}

static void ieee80211_btwt_accept(struct ieee80211_twt_bcast_params *p,
				  const struct ieee80211_btwt_sched *sched,
				  bool dur_tu)
{
	const struct cfg80211_broadcast_twt_settings *s = &sched->params;
	u16 req = le16_to_cpu(p->req_type);

	req &= IEEE80211_TWT_REQTYPE_LAST_BCAST_PARAM;
	req |= u16_encode_bits(TWT_SETUP_CMD_ACCEPT,
			       IEEE80211_TWT_REQTYPE_SETUP_CMD) |
	       u16_encode_bits(s->trigger, IEEE80211_TWT_REQTYPE_TRIGGER) |
	       u16_encode_bits(s->unannounced,
			       IEEE80211_TWT_REQTYPE_FLOWTYPE) |
	       u16_encode_bits(s->recommendation,
			       IEEE80211_TWT_REQTYPE_BCAST_RECOMM) |
	       u16_encode_bits(s->exp, IEEE80211_TWT_REQTYPE_WAKE_INT_EXP);

	p->req_type = cpu_to_le16(req);
	p->min_twt_dur = dur_tu ? s->min_wake_dur / IEEE80211_BTWT_DUR_PER_TU :
				  s->min_wake_dur;
	p->mantissa = cpu_to_le16(s->mantissa);
	p->bcast_info =
		cpu_to_le16(u16_encode_bits(s->id, IEEE80211_TWT_BCAST_INFO_ID) |
			    u16_encode_bits(s->persistence,
					    IEEE80211_TWT_BCAST_INFO_PERSISTENCE));
}

/* The margin covers the time from the TSF read to the queueing of the frame */
#define IEEE80211_BTWT_ACCEPT_MARGIN_US	1024

void ieee80211_btwt_accept_twts(struct ieee80211_btwt_list *list, u8 *pos,
				const u8 *end, u64 tsf)
{
	tsf += IEEE80211_BTWT_ACCEPT_MARGIN_US;

	while (pos < end) {
		struct ieee80211_twt_bcast_params *p = (void *)pos;
		struct ieee80211_btwt_sched *sched;
		u16 twt;

		pos += ieee80211_btwt_set_len(p);
		if (le16_get_bits(p->req_type, IEEE80211_TWT_REQTYPE_SETUP_CMD) !=
		    TWT_SETUP_CMD_ACCEPT)
			continue;

		sched = ieee80211_btwt_set_sched(list, p);
		if (!sched)
			continue;

		twt = ieee80211_btwt_target_wake_time(sched, tsf, false);
		p->twt = cpu_to_le16(twt);
	}
}

static bool ieee80211_btwt_rx_set(struct ieee80211_link_data *link,
				  struct sta_info *sta,
				  struct link_sta_info *link_sta,
				  struct ieee80211_btwt_list *list,
				  struct ieee80211_twt_bcast_params *p,
				  bool dur_tu, bool resp_dur_tu)
{
	u16 info = le16_to_cpu(p->bcast_info);
	struct ieee80211_btwt_sched *sched;
	u16 req = le16_to_cpu(p->req_type);
	u8 cmd;

	cmd = u16_get_bits(req, IEEE80211_TWT_REQTYPE_SETUP_CMD);
	if (!(req & IEEE80211_TWT_REQTYPE_REQUEST) ||
	    cmd > TWT_SETUP_CMD_DEMAND ||
	    (info & IEEE80211_TWT_BCAST_INFO_RTWT_TRAFFIC) ||
	    !ieee80211_btwt_sta_capable(link_sta))
		return false;

	sched = ieee80211_btwt_set_sched(list, p);
	if (!sched)
		return false;

	if (cmd == TWT_SETUP_CMD_DEMAND &&
	    !ieee80211_btwt_demand_ok(sched, p, dur_tu))
		return false;

	if (ieee80211_btwt_member_add(sta, link_sta, sched->params.id))
		return false;

	ieee80211_btwt_accept(p, sched, resp_dur_tu);

	return true;
}

static void ieee80211_btwt_rx_setup(struct ieee80211_sub_if_data *sdata,
				    struct sta_info *sta, int link_id,
				    struct sk_buff *skb)
{
	struct ieee80211_mgmt *mgmt = (void *)skb->data;
	struct ieee80211_twt_setup *twt = (void *)mgmt->u.action.s1g.variable;
	bool dur_tu, resp_dur_tu, respond = false, accepted = false;
	struct ieee80211_btwt_list *list = NULL;
	struct ieee80211_link_data *link;
	struct link_sta_info *link_sta;
	u8 *pos = twt->params, *end;

	if (u8_get_bits(twt->control, IEEE80211_TWT_CONTROL_NEG_TYPE) !=
	    IEEE80211_TWT_NEG_TYPE_BCAST_MEMBERSHIP ||
	    twt->control & IEEE80211_TWT_CONTROL_LINK_ID_BITMAP)
		return;

	end = ieee80211_btwt_frame_sets_end(twt);
	if (!end)
		return;

	link_sta = sdata_dereference(sta->link[link_id], sdata);
	if (!link_sta)
		return;

	link = sdata_dereference(sdata->link[link_id], sdata);
	if (link)
		list = sdata_dereference(link->u.ap.btwt, sdata);

	dur_tu = twt->control & IEEE80211_TWT_CONTROL_WAKE_DUR_UNIT;
	resp_dur_tu = dur_tu && ieee80211_btwt_dur_in_tu(list, pos, end);

	while (pos < end) {
		struct ieee80211_twt_bcast_params *p = (void *)pos;

		pos += ieee80211_btwt_set_len(p);
		if (le16_get_bits(p->req_type, IEEE80211_TWT_REQTYPE_SETUP_CMD) ==
		    TWT_SETUP_CMD_REJECT) {
			ieee80211_btwt_member_del(sta, link_sta,
						  ieee80211_btwt_set_id(p));
		} else {
			respond = true;
			if (ieee80211_btwt_rx_set(link, sta, link_sta, list, p,
						  dur_tu, resp_dur_tu)) {
				accepted = true;
				continue;
			}
		}

		p->req_type &= ~cpu_to_le16(IEEE80211_TWT_REQTYPE_REQUEST |
					    IEEE80211_TWT_REQTYPE_SETUP_CMD);
		p->req_type |= le16_encode_bits(TWT_SETUP_CMD_REJECT,
						IEEE80211_TWT_REQTYPE_SETUP_CMD);
	}

	/* a Reject TWT of a TWT scheduled STA gets no response */
	if (!respond)
		return;

	twt->control &= ~(IEEE80211_TWT_CONTROL_WAKE_DUR_UNIT |
			  IEEE80211_TWT_CONTROL_ALIGNED);
	if (resp_dur_tu)
		twt->control |= IEEE80211_TWT_CONTROL_WAKE_DUR_UNIT;

	/* TWT Information not supported */
	twt->control &= ~(IEEE80211_TWT_CONTROL_NDP |
			  IEEE80211_TWT_CONTROL_RESP_MODE);
	twt->control |= IEEE80211_TWT_CONTROL_RX_DISABLED;

	/* read after the driver calls of the members, right before the queueing */
	if (accepted) {
		u64 tsf = drv_get_link_tsf(sdata->local, link);

		ieee80211_btwt_accept_twts(list, twt->params, end,
					   tsf == -1ULL ? 0 : tsf);
	}

	ieee80211_s1g_send_twt_setup(sdata, link_id, mgmt->sa, mgmt->da, twt);
}

static void ieee80211_btwt_tx_setup_fail(struct ieee80211_sub_if_data *sdata,
					 struct sta_info *sta,
					 struct sk_buff *skb)
{
	struct ieee80211_mgmt *mgmt = (struct ieee80211_mgmt *)skb->data;
	struct ieee80211_twt_setup *twt = (void *)mgmt->u.action.s1g.variable;
	int link_id = ieee80211_s1g_twt_status_link_id(sta, skb);
	struct link_sta_info *link_sta;
	u8 *pos = twt->params, *end;

	end = ieee80211_btwt_frame_sets_end(twt);
	link_sta = sdata_dereference(sta->link[link_id], sdata);
	if (!end || !link_sta)
		return;

	while (pos < end) {
		struct ieee80211_twt_bcast_params *p = (void *)pos;
		u16 req = le16_to_cpu(p->req_type);
		u8 id, flow;

		pos += ieee80211_btwt_set_len(p);
		if (u16_get_bits(req, IEEE80211_TWT_REQTYPE_SETUP_CMD) !=
		    TWT_SETUP_CMD_ACCEPT)
			continue;

		id = ieee80211_btwt_set_id(p);
		ieee80211_btwt_member_del(sta, link_sta, id);

		flow = u8_encode_bits(id, IEEE80211_TWT_FLOW_ID) |
		       u8_encode_bits(IEEE80211_TWT_NEG_TYPE_BCAST_MEMBERSHIP,
				      IEEE80211_TWT_FLOW_NEG_TYPE);
		ieee80211_s1g_send_twt_teardown(sdata, link_id, mgmt->da,
						mgmt->sa, flow);
	}
}

static void ieee80211_btwt_rx_teardown(struct sta_info *sta, int link_id,
				       u8 flow)
{
	struct link_sta_info *link_sta;
	unsigned long ids;
	u8 id;

	link_sta = sdata_dereference(sta->link[link_id], sta->sdata);
	if (!link_sta)
		return;

	ids = link_sta->btwt_member;
	if (!(flow & IEEE80211_TWT_FLOW_TEARDOWN_ALL))
		ids &= BIT(u8_get_bits(flow, IEEE80211_TWT_FLOW_ID));

	for_each_set_bit(id, &ids, 32)
		ieee80211_btwt_member_del(sta, link_sta, id);
}

static void
ieee80211_s1g_rx_twt_setup(struct ieee80211_sub_if_data *sdata,
			   struct sta_info *sta, int link_id,
			   struct sk_buff *skb)
{
	struct ieee80211_mgmt *mgmt = (void *)skb->data;
	struct ieee80211_twt_setup *twt = (void *)mgmt->u.action.s1g.variable;
	struct ieee80211_twt_params *twt_agrt = (void *)twt->params;

	if (twt->control & IEEE80211_TWT_CONTROL_NEG_TYPE_BROADCAST) {
		ieee80211_btwt_rx_setup(sdata, sta, link_id, skb);
		return;
	}

	if (twt->length < sizeof(twt->control) + sizeof(*twt_agrt))
		return;

	twt_agrt->req_type &= cpu_to_le16(~IEEE80211_TWT_REQTYPE_REQUEST);

	/* TWT Information not supported yet */
	twt->control |= IEEE80211_TWT_CONTROL_RX_DISABLED;

	drv_add_twt_setup(sdata->local, sdata, &sta->sta, twt);
	ieee80211_s1g_send_twt_setup(sdata, -1, mgmt->sa, mgmt->da, twt);
}

static void
ieee80211_s1g_rx_twt_teardown(struct ieee80211_sub_if_data *sdata,
			      struct sta_info *sta, int link_id,
			      struct sk_buff *skb)
{
	struct ieee80211_mgmt *mgmt = (struct ieee80211_mgmt *)skb->data;
	u8 flow = mgmt->u.action.s1g.variable[0];
	bool all = flow & IEEE80211_TWT_FLOW_TEARDOWN_ALL;

	if (all || u8_get_bits(flow, IEEE80211_TWT_FLOW_NEG_TYPE) ==
		   IEEE80211_TWT_NEG_TYPE_BCAST_MEMBERSHIP) {
		ieee80211_btwt_rx_teardown(sta, link_id, flow);
		if (!all)
			return;
	}

	drv_twt_teardown_request(sdata->local, sdata, &sta->sta, flow);
}

static void
ieee80211_s1g_tx_twt_setup_fail(struct ieee80211_sub_if_data *sdata,
				struct sta_info *sta, struct sk_buff *skb)
{
	struct ieee80211_mgmt *mgmt = (struct ieee80211_mgmt *)skb->data;
	struct ieee80211_twt_setup *twt = (void *)mgmt->u.action.s1g.variable;
	struct ieee80211_twt_params *twt_agrt = (void *)twt->params;
	u8 flowid = le16_get_bits(twt_agrt->req_type,
				  IEEE80211_TWT_REQTYPE_FLOWID);

	if (twt->control & IEEE80211_TWT_CONTROL_NEG_TYPE_BROADCAST) {
		ieee80211_btwt_tx_setup_fail(sdata, sta, skb);
		return;
	}

	drv_twt_teardown_request(sdata->local, sdata, &sta->sta, flowid);

	ieee80211_s1g_send_twt_teardown(sdata, -1, mgmt->da, mgmt->sa, flowid);
}

void ieee80211_s1g_rx_twt_action(struct ieee80211_sub_if_data *sdata,
				 struct sk_buff *skb)
{
	struct ieee80211_mgmt *mgmt = (struct ieee80211_mgmt *)skb->data;
	struct ieee80211_rx_status *status = IEEE80211_SKB_RXCB(skb);
	struct ieee80211_local *local = sdata->local;
	struct sta_info *sta;
	int link_id;

	lockdep_assert_wiphy(local->hw.wiphy);

	sta = sta_info_get_bss(sdata, mgmt->sa);
	if (!sta)
		return;

	link_id = ieee80211_s1g_twt_rx_link_id(sta, skb, status->link_valid ?
					       status->link_id : -1);
	if (link_id < 0)
		return;

	switch (mgmt->u.action.action_code) {
	case WLAN_S1G_TWT_SETUP:
		ieee80211_s1g_rx_twt_setup(sdata, sta, link_id, skb);
		break;
	case WLAN_S1G_TWT_TEARDOWN:
		ieee80211_s1g_rx_twt_teardown(sdata, sta, link_id, skb);
		break;
	default:
		break;
	}
}

void ieee80211_s1g_status_twt_action(struct ieee80211_sub_if_data *sdata,
				     struct sk_buff *skb)
{
	struct ieee80211_mgmt *mgmt = (struct ieee80211_mgmt *)skb->data;
	struct ieee80211_local *local = sdata->local;
	struct sta_info *sta;

	lockdep_assert_wiphy(local->hw.wiphy);

	sta = sta_info_get_bss(sdata, mgmt->da);
	if (!sta)
		return;

	switch (mgmt->u.action.action_code) {
	case WLAN_S1G_TWT_SETUP:
		/* process failed twt setup frames */
		ieee80211_s1g_tx_twt_setup_fail(sdata, sta, skb);
		break;
	default:
		break;
	}
}

void ieee80211_s1g_cap_to_sta_s1g_cap(struct ieee80211_sub_if_data *sdata,
				      const struct ieee80211_s1g_cap *s1g_cap_ie,
				      struct link_sta_info *link_sta)
{
	struct ieee80211_sta_s1g_cap *s1g_cap = &link_sta->pub->s1g_cap;

	memset(s1g_cap, 0, sizeof(*s1g_cap));

	memcpy(s1g_cap->cap, s1g_cap_ie->capab_info, sizeof(s1g_cap->cap));
	memcpy(s1g_cap->nss_mcs, s1g_cap_ie->supp_mcs_nss,
	       sizeof(s1g_cap->nss_mcs));

	s1g_cap->s1g = true;

	/* Maximum MPDU length is 1 bit for S1G */
	if (s1g_cap->cap[3] & S1G_CAP3_MAX_MPDU_LEN) {
		link_sta->pub->agg.max_amsdu_len =
			IEEE80211_MAX_MPDU_LEN_VHT_7991;
	} else {
		link_sta->pub->agg.max_amsdu_len =
			IEEE80211_MAX_MPDU_LEN_VHT_3895;
	}

	ieee80211_sta_recalc_aggregates(&link_sta->sta->sta);
}

bool ieee80211_s1g_use_ndp_ba(const struct ieee80211_sub_if_data *sdata,
			      const struct sta_info *sta)
{
	return sdata->vif.cfg.s1g &&
		ieee80211_hw_check(&sdata->local->hw, SUPPORTS_NDP_BLOCKACK) &&
		(sta && sta->sta.deflink.s1g_cap.s1g);
}
