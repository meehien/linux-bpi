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

static bool ieee80211_btwt_restricted(const struct ieee80211_btwt_sched *sched)
{
	return sched->params.recommendation == IEEE80211_TWT_BCAST_RECOMM_RTWT;
}

static bool
ieee80211_btwt_set_restricted(const struct ieee80211_twt_bcast_params *p)
{
	return le16_get_bits(p->req_type, IEEE80211_TWT_REQTYPE_BCAST_RECOMM) ==
	       IEEE80211_TWT_BCAST_RECOMM_RTWT;
}

static u32 ieee80211_btwt_members_count(struct ieee80211_link_data *link,
					u8 id)
{
	struct ieee80211_sub_if_data *sdata = link->sdata;
	struct sta_info *sta;
	u32 members = 0;

	list_for_each_entry(sta, &sdata->local->sta_list, list) {
		struct link_sta_info *link_sta;

		if (sta->sdata->bss != &sdata->u.ap)
			continue;

		link_sta = sdata_dereference(sta->link[link->link_id], sdata);
		if (link_sta && link_sta->btwt_member & BIT(id))
			members++;
	}

	return members;
}

static void ieee80211_btwt_demand_end(struct ieee80211_link_data *link, u8 id);

static void ieee80211_btwt_members_notify(struct sta_info *sta,
					  struct link_sta_info *link_sta,
					  u8 id, u32 members)
{
	struct ieee80211_sub_if_data *sdata = get_bss_sdata(sta->sdata);
	struct ieee80211_link_data *link;

	link = sdata_dereference(sdata->link[link_sta->link_id], sdata);
	if (!link || ieee80211_btwt_members_count(link, id) != members)
		return;

	cfg80211_btwt_members(sdata->dev, link->link_id, id, members);

	/* a schedule created for a Demand TWT ends after its last member */
	if (!members && link->u.ap.btwt_demanded & BIT(id))
		ieee80211_btwt_demand_end(link, id);
}

static int ieee80211_btwt_member_add(struct sta_info *sta,
				     struct link_sta_info *link_sta, u8 id,
				     u8 dl_tids, u8 ul_tids, bool notify)
{
	int ret;

	if (link_sta->btwt_member & BIT(id))
		return 0;

	ret = drv_btwt_sta_add(sta->local, sta->sdata, link_sta->pub, id,
			       dl_tids, ul_tids);
	if (ret)
		return ret;

	link_sta->btwt_member |= BIT(id);
	link_sta->btwt_dl_tids[id] = dl_tids;
	link_sta->btwt_ul_tids[id] = ul_tids;
	if (notify)
		ieee80211_btwt_members_notify(sta, link_sta, id, 1);

	return 0;
}

static bool __ieee80211_btwt_member_del(struct sta_info *sta,
					struct link_sta_info *link_sta, u8 id)
{
	if (!(link_sta->btwt_member & BIT(id)))
		return false;

	drv_btwt_sta_remove(sta->local, sta->sdata, link_sta->pub, id);
	link_sta->btwt_member &= ~BIT(id);
	link_sta->btwt_dl_tids[id] = 0;
	link_sta->btwt_ul_tids[id] = 0;

	return true;
}

static void ieee80211_btwt_member_del(struct sta_info *sta,
				      struct link_sta_info *link_sta, u8 id)
{
	if (__ieee80211_btwt_member_del(sta, link_sta, id))
		ieee80211_btwt_members_notify(sta, link_sta, id, 0);
}

static void ieee80211_btwt_members_del(struct ieee80211_link_data *link,
				       u8 id, bool drv)
{
	struct ieee80211_sub_if_data *sdata = link->sdata;
	struct sta_info *sta;

	list_for_each_entry(sta, &sdata->local->sta_list, list) {
		struct link_sta_info *link_sta;

		if (sta->sdata->bss != &sdata->u.ap)
			continue;

		link_sta = sdata_dereference(sta->link[link->link_id], sdata);
		if (!link_sta)
			continue;

		if (drv)
			__ieee80211_btwt_member_del(sta, link_sta, id);
		else
			link_sta->btwt_member &= ~BIT(id);
	}
}

static u32 ieee80211_btwt_ending_ids(struct ieee80211_link_data *link)
{
	struct ieee80211_btwt_list *list;

	list = sdata_dereference(link->u.ap.btwt, link->sdata);

	return list ? list->cntdwn.ending : 0;
}

static bool ieee80211_btwt_ending(struct ieee80211_link_data *link, u8 id)
{
	return ieee80211_btwt_ending_ids(link) & BIT(id);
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
	if (ieee80211_btwt_find(list, 0) && !ieee80211_btwt_ending(link, 0))
		ieee80211_btwt_member_add(sta, link_sta, 0, 0, 0, true);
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
						 link_sta->pub, id,
						 link_sta->btwt_dl_tids[id],
						 link_sta->btwt_ul_tids[id]));
	}
}

/* the first service period of @start's series at or after @tsf */
static u64 ieee80211_btwt_next_start(u64 start, u64 tsf, u64 interval)
{
	u64 rem;

	if (tsf >= start) {
		div64_u64_rem(tsf - start, interval, &rem);
		return rem ? tsf + interval - rem : tsf;
	}

	div64_u64_rem(start - tsf, interval, &rem);

	return tsf + rem;
}

static u16
ieee80211_btwt_target_wake_time(const struct ieee80211_btwt_sched *sched,
				u64 tsf, bool strict)
{
	const struct cfg80211_broadcast_twt_settings *params = &sched->params;
	u64 interval = (u64)params->mantissa << params->exp;
	u64 next;

	next = ieee80211_btwt_next_start(sched->start_tsf, tsf, interval);
	if (strict && next == tsf)
		next += interval;

	/* the field holds bits 10 to 25 of the TSF of the next SP start */
	return (next >> 10) & 0xffff;
}

/* an R-TWT schedule announces its first service period (802.11be 35.8.3.1) */
static u16 ieee80211_btwt_announced_twt(const struct ieee80211_btwt_sched *sched,
					u64 tsf)
{
	if (ieee80211_btwt_restricted(sched))
		return (sched->start_tsf >> 10) & 0xffff;

	return ieee80211_btwt_target_wake_time(sched, tsf, false);
}

static void ieee80211_btwt_start_tsf(struct ieee80211_link_data *link,
				     struct ieee80211_btwt_sched *sched)
{
	u64 interval = (u64)sched->params.mantissa << sched->params.exp;
	u64 tsf, rem;

	if (sched->start_tsf)
		return;

	tsf = drv_get_link_tsf(link->sdata->local, link);
	if (tsf == -1ULL)
		return;

	div64_u64_rem(tsf, interval, &rem);
	sched->start_tsf = rem ? tsf + interval - rem : tsf;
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

static int ieee80211_btwt_remove(struct ieee80211_link_data *link, u8 id,
				 bool drv);
static bool ieee80211_btwt_beacon_has_set(struct ieee80211_link_data *link,
					  struct beacon_data *beacon, u8 id);

/*
 * The end of a schedule waits for a Beacon without its set to go out. Once
 * the end is reported and user space removed the set, an add of the ID ends
 * the old schedule at once, before the driver gets the new one.
 */
static int ieee80211_btwt_end_for_add(struct ieee80211_link_data *link, u8 id)
{
	struct ieee80211_sub_if_data *sdata = link->sdata;

	if (!ieee80211_btwt_ending(link, id))
		return -EEXIST;

	if (!(link->u.ap.btwt_ended & BIT(id)) ||
	    ieee80211_btwt_beacon_has_set(link,
					  sdata_dereference(link->u.ap.beacon,
							    sdata), id))
		return -EBUSY;

	return ieee80211_btwt_remove(link, id, true);
}

int ieee80211_btwt_add(struct ieee80211_link_data *link,
		       const struct cfg80211_broadcast_twt_settings *settings,
		       u64 *start_tsf)
{
	struct ieee80211_sub_if_data *sdata = link->sdata;
	struct ieee80211_btwt_list *old, *new;
	struct ieee80211_btwt_sched sched = {
		.params = *settings,
		.start_tsf = *start_tsf,
	};
	int n = 0, ret;

	lockdep_assert_wiphy(sdata->local->hw.wiphy);

	/* the TWT element of a nontransmitted profile gets no update */
	if (link->conf->nontransmitted)
		return -EOPNOTSUPP;

	old = sdata_dereference(link->u.ap.btwt, sdata);
	if (ieee80211_btwt_find(old, settings->id)) {
		ret = ieee80211_btwt_end_for_add(link, settings->id);
		if (ret)
			return ret;

		old = sdata_dereference(link->u.ap.btwt, sdata);
	}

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

	ieee80211_btwt_start_tsf(link, &sched);

	new->n = n + 1;
	if (old)
		new->cntdwn = old->cntdwn;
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

/*
 * The Broadcast TWT Persistence of a schedule in its countdown counts the
 * TBTTs before the TBTT at which it terminates (802.11-2024 26.8.3.2).
 */
static u8 ieee80211_btwt_cntdwn_value(const struct ieee80211_btwt_sched *sched,
				      u64 term, u64 beacon_int, u64 tbtt)
{
	u64 left;

	if (term <= tbtt + beacon_int)
		return 0;

	left = div64_u64(term - tbtt, beacon_int) - 1;

	return min_t(u64, left, sched->params.persistence);
}

static void ieee80211_btwt_cntdwn_clear(struct ieee80211_link_data *link,
					u8 id)
{
	struct ieee80211_link_data_ap *ap = &link->u.ap;

	ap->btwt_ended &= ~BIT(id);
	ap->btwt_del[id] = 0;
	ap->btwt_demanded &= ~BIT(id);
	kfree(ap->btwt_reserve[id]);
	ap->btwt_reserve[id] = NULL;
}

static struct ieee80211_btwt_list *
ieee80211_btwt_list_alloc(struct ieee80211_btwt_list **reserve, u8 n)
{
	struct ieee80211_btwt_list *list = reserve ? *reserve : NULL;

	if (!list)
		return kzalloc_flex(*list, sched, n);

	*reserve = NULL;
	return list;
}

static int ieee80211_btwt_remove(struct ieee80211_link_data *link, u8 id,
				 bool drv)
{
	struct ieee80211_sub_if_data *sdata = link->sdata;
	struct ieee80211_btwt_list *old, *new = NULL;
	struct ieee80211_btwt_sched *sched;
	int i, n = 0;

	old = sdata_dereference(link->u.ap.btwt, sdata);
	sched = ieee80211_btwt_find(old, id);
	if (!sched)
		return -ENOENT;

	if (old->n > 1) {
		new = ieee80211_btwt_list_alloc(&link->u.ap.btwt_reserve[id],
						old->n - 1);
		if (!new)
			return -ENOMEM;

		new->cntdwn = old->cntdwn;
		new->cntdwn.ending &= ~BIT(id);
		new->n = old->n - 1;
		for (i = 0; i < old->n; i++)
			if (&old->sched[i] != sched)
				new->sched[n++] = old->sched[i];
	}

	ieee80211_btwt_members_del(link, id, drv);
	if (drv)
		drv_del_btwt(sdata->local, sdata, link->conf, id);
	ieee80211_btwt_cntdwn_clear(link, id);
	ieee80211_btwt_set(link, new);

	return 0;
}

static u64 ieee80211_btwt_beacon_int(struct ieee80211_link_data *link)
{
	return (u64)link->conf->beacon_int * 1024;
}

/* a TBTT is a multiple of the beacon interval in the TSF of the link */
static u64 ieee80211_btwt_next_tbtt(u64 tsf, u64 beacon_int)
{
	return (div64_u64(tsf, beacon_int) + 1) * beacon_int;
}

static bool ieee80211_btwt_beacon_pulled(struct ieee80211_link_data *link)
{
	return atomic64_read(&link->u.ap.beacon_tbtt);
}

#define IEEE80211_BTWT_LEAD_DEFAULT	20000

static u64 ieee80211_btwt_lead(struct ieee80211_link_data *link)
{
	u32 lead = link->sdata->local->hw.beacon_lead;

	if (ieee80211_btwt_beacon_pulled(link))
		return 0;

	return lead ?: IEEE80211_BTWT_LEAD_DEFAULT;
}

/* one template per beacon interval, sent this long after the TBTT */
#define IEEE80211_BTWT_WORK_DELAY	4000

static void ieee80211_btwt_work_arm(struct ieee80211_link_data *link, u64 tsf)
{
	u64 next = ieee80211_btwt_next_tbtt(tsf,
					    ieee80211_btwt_beacon_int(link));

	wiphy_hrtimer_work_queue(link->sdata->local->hw.wiphy,
				 &link->btwt_work,
				 us_to_ktime(next - tsf +
					     IEEE80211_BTWT_WORK_DELAY));
}

static struct ieee80211_btwt_list *
ieee80211_btwt_dup(struct ieee80211_link_data *link,
		   struct ieee80211_btwt_list **reserve)
{
	struct ieee80211_btwt_list *list, *new;

	list = sdata_dereference(link->u.ap.btwt, link->sdata);
	new = ieee80211_btwt_list_alloc(reserve, list->n);
	if (new)
		memcpy(new, list, struct_size(list, sched, list->n));

	return new;
}

/*
 * Upload a Beacon template for the next TBTT that it can reach. Each
 * schedule in its countdown shows one less than in the template before,
 * the Broadcast TWT Persistence of the schedule in its first template. A
 * template that came after its deadline or a TBTT without a template of its
 * own keeps the value, so that no TBTT shows a value more than one below the
 * TBTT before (802.11-2024 26.8.3.2); the end moves out by one interval.
 */
static int ieee80211_btwt_cntdwn_step(struct ieee80211_link_data *link,
				      u32 start, u64 tsf,
				      struct ieee80211_btwt_list **reserve)
{
	struct ieee80211_local *local = link->sdata->local;
	struct ieee80211_link_data_ap *ap = &link->u.ap;
	u64 bi = ieee80211_btwt_beacon_int(link);
	u64 lead = ieee80211_btwt_lead(link);
	struct ieee80211_btwt_cntdwn *cntdwn;
	struct ieee80211_btwt_list *list;
	unsigned long ids;
	u64 tbtt, last_tbtt;
	bool late;
	u8 id;

	list = ieee80211_btwt_dup(link, reserve);
	if (!list)
		return -ENOMEM;

	cntdwn = &list->cntdwn;
	last_tbtt = cntdwn->tmpl_tbtt;
	tbtt = ieee80211_btwt_next_tbtt(tsf + lead, bi);
	late = ap->btwt_tmpl_end + lead >= last_tbtt;
	ids = (cntdwn->ending & ~ap->btwt_ended) | start;

	for_each_set_bit(id, &ids, 32) {
		struct ieee80211_btwt_sched *sched;
		u8 val;

		sched = ieee80211_btwt_find(list, id);
		if (WARN_ON(!sched))
			continue;

		if (start & BIT(id)) {
			val = sched->params.persistence;
		} else {
			val = ieee80211_btwt_cntdwn_value(sched,
							  cntdwn->term[id],
							  bi, last_tbtt);
			if (val && tbtt > last_tbtt && !late)
				val--;
		}

		cntdwn->term[id] = tbtt + (val + 1) * bi;
	}

	cntdwn->tmpl_tbtt = tbtt;
	cntdwn->ending |= start;
	ieee80211_btwt_set(link, list);
	ieee80211_link_info_change_notify(link->sdata, link, BSS_CHANGED_BEACON);
	ap->btwt_tmpl_end = drv_get_link_tsf(local, link);

	return 0;
}

static void ieee80211_btwt_end(struct ieee80211_link_data *link, u8 id)
{
	struct ieee80211_link_data_ap *ap = &link->u.ap;

	if (ap->btwt_ended & BIT(id))
		return;

	ap->btwt_ended |= BIT(id);
	cfg80211_btwt_ended(link->sdata->dev, link->link_id, id);
}

/*
 * A restricted set of ID 31 announces a schedule of another AP of the
 * co-hosted BSSID set, and keeps the countdown of that schedule in the TBTTs
 * of its own link (802.11be-2024 35.8.3.1). The other link is looked up at
 * each use, so that no pointer to another interface is kept.
 */
static struct ieee80211_link_data *
ieee80211_btwt_id31_link(struct ieee80211_local *local, int ifindex,
			 u8 link_id)
{
	struct mutex *mtx = &local->hw.wiphy->mtx;
	struct ieee80211_sub_if_data *sdata;

	list_for_each_entry_rcu(sdata, &local->interfaces, list,
				lockdep_is_held(mtx)) {
		if (sdata->vif.type != NL80211_IFTYPE_AP || !sdata->dev ||
		    sdata->dev->ifindex != ifindex)
			continue;

		return rcu_dereference_check(sdata->link[link_id],
					     lockdep_is_held(mtx));
	}

	return NULL;
}

static const s64 *
ieee80211_btwt_id31_off(const struct ieee80211_btwt_id31 *id31, int ifindex,
			u8 link_id, u8 id)
{
	int i;

	for (i = 0; i < id31->n; i++)
		if (id31->src[i].ifindex == ifindex &&
		    id31->src[i].link_id == link_id &&
		    id31->src[i].id == id)
			return &id31->src[i].tsf_off;

	return NULL;
}

static bool
ieee80211_btwt_id31_seen(const struct cfg80211_btwt_id31_sources *srcs,
			 unsigned int i)
{
	unsigned int j;

	for (j = 0; j < i; j++)
		if (srcs->entry[j].ifindex == srcs->entry[i].ifindex &&
		    srcs->entry[j].link_id == srcs->entry[i].link_id &&
		    srcs->entry[j].id == srcs->entry[i].id)
			return true;

	return false;
}

/*
 * The TSF of the other link is read first, so that the difference is at least
 * the true one and a copy never shows an end before the end of the schedule.
 * A smaller difference of a later read in the same countdown does not replace
 * a larger one, so that the jitter of the reads cannot make a copy drop by two.
 */
static bool ieee80211_btwt_id31_tsf_off(struct ieee80211_link_data *link,
					struct ieee80211_link_data *src,
					const s64 *prev, s64 *off)
{
	struct ieee80211_local *local = link->sdata->local;
	u64 src_tsf, tsf;

	src_tsf = drv_get_link_tsf(local, src);
	if (src_tsf == -1ULL)
		return false;

	tsf = drv_get_link_tsf(local, link);
	if (tsf == -1ULL)
		return false;

	*off = tsf - src_tsf;
	if (prev && *prev > *off)
		*off = *prev;

	return true;
}

/*
 * The schedule ID of src whose countdown starts gets a new difference, so that
 * a difference of its setup or of an earlier countdown cannot move its end.
 */
static int __ieee80211_btwt_id31_update(struct ieee80211_link_data *link,
					struct beacon_data *beacon, u64 tsf,
					struct ieee80211_link_data *start,
					u8 start_id)
{
	struct cfg80211_btwt_id31_sources *srcs = beacon ? beacon->btwt_id31 :
							   NULL;
	struct ieee80211_local *local = link->sdata->local;
	struct ieee80211_btwt_id31 *id31 = NULL, *old;
	u64 bi = ieee80211_btwt_beacon_int(link);
	u64 lead = ieee80211_btwt_lead(link);
	unsigned int i, n = 0;

	old = sdata_dereference(link->u.ap.btwt_id31, link->sdata);
	if (srcs) {
		id31 = kzalloc_flex(*id31, src, srcs->cnt);
		if (!id31)
			return -ENOMEM;
		id31->n = srcs->cnt;

		for (i = 0; i < srcs->cnt; i++) {
			int ifindex = srcs->entry[i].ifindex;
			u8 link_id = srcs->entry[i].link_id;
			u8 id = srcs->entry[i].id;
			struct ieee80211_link_data *src;
			const s64 *prev = NULL;

			if (ieee80211_btwt_id31_seen(srcs, i))
				continue;

			src = ieee80211_btwt_id31_link(local, ifindex, link_id);
			if (!src)
				continue;

			if (old && (src != start || id != start_id))
				prev = ieee80211_btwt_id31_off(old, ifindex,
							       link_id, id);
			if (!ieee80211_btwt_id31_tsf_off(link, src, prev,
							 &id31->src[n].tsf_off))
				continue;

			id31->src[n].ifindex = ifindex;
			id31->src[n].link_id = link_id;
			id31->src[n].id = id;
			n++;
		}
		id31->n = n;

		if (!ieee80211_btwt_beacon_pulled(link))
			id31->tmpl_tbtt = ieee80211_btwt_next_tbtt(tsf + lead,
								   bi);
	}

	rcu_assign_pointer(link->u.ap.btwt_id31, id31);
	if (old)
		kfree_rcu(old, rcu_head);

	return 0;
}

static int ieee80211_btwt_id31_update(struct ieee80211_link_data *link,
				      struct beacon_data *beacon, u64 tsf)
{
	return __ieee80211_btwt_id31_update(link, beacon, tsf, NULL, 0);
}

static bool ieee80211_btwt_id31_ending(struct ieee80211_link_data *link,
				       struct beacon_data *beacon)
{
	struct ieee80211_local *local = link->sdata->local;
	struct cfg80211_btwt_id31_sources *srcs;
	unsigned int i;

	srcs = beacon ? beacon->btwt_id31 : NULL;
	for (i = 0; srcs && i < srcs->cnt; i++) {
		struct ieee80211_link_data *src;

		src = ieee80211_btwt_id31_link(local, srcs->entry[i].ifindex,
					       srcs->entry[i].link_id);
		if (src && ieee80211_btwt_ending(src, srcs->entry[i].id))
			return true;
	}

	return false;
}

void ieee80211_btwt_id31_assign(struct ieee80211_link_data *link,
				struct beacon_data *beacon)
{
	u64 tsf = -1ULL;

	if (beacon->btwt_id31)
		tsf = drv_get_link_tsf(link->sdata->local, link);

	if (tsf == -1ULL) {
		ieee80211_btwt_id31_update(link, NULL, 0);
		return;
	}

	if (ieee80211_btwt_id31_update(link, beacon, tsf))
		return;

	if (!ieee80211_btwt_beacon_pulled(link) &&
	    ieee80211_btwt_id31_ending(link, beacon))
		ieee80211_btwt_work_arm(link, tsf);
}

static bool ieee80211_btwt_id31_names(struct beacon_data *beacon,
				      struct ieee80211_link_data *src, u8 id)
{
	struct cfg80211_btwt_id31_sources *srcs;
	unsigned int i;

	srcs = beacon ? beacon->btwt_id31 : NULL;
	for (i = 0; srcs && i < srcs->cnt; i++)
		if (srcs->entry[i].ifindex == src->sdata->dev->ifindex &&
		    srcs->entry[i].link_id == src->link_id &&
		    srcs->entry[i].id == id)
			return true;

	return false;
}

/* the start of a countdown takes each link whose beacon announces it */
static void ieee80211_btwt_id31_start(struct ieee80211_link_data *src, u8 id)
{
	struct ieee80211_local *local = src->sdata->local;
	struct ieee80211_sub_if_data *sdata;
	struct ieee80211_link_data *link;

	list_for_each_entry(sdata, &local->interfaces, list) {
		if (sdata->vif.type != NL80211_IFTYPE_AP)
			continue;

		for_each_link_data(sdata, link) {
			struct beacon_data *beacon;
			u64 tsf;

			beacon = sdata_dereference(link->u.ap.beacon, sdata);
			if (!ieee80211_btwt_id31_names(beacon, src, id))
				continue;

			tsf = drv_get_link_tsf(local, link);
			if (tsf == -1ULL ||
			    __ieee80211_btwt_id31_update(link, beacon, tsf, src,
							 id))
				continue;

			if (!ieee80211_btwt_beacon_pulled(link))
				ieee80211_btwt_work_arm(link, tsf);
		}
	}
}

/*
 * The end of the schedule need not be at a TBTT of this link: count the TBTTs
 * of this link before it, so that the copy ends at the first TBTT at or after
 * it.
 */
static u8 ieee80211_btwt_id31_value(const struct ieee80211_btwt_sched *sched,
				    u64 term, u64 beacon_int, u64 tbtt)
{
	u64 left;

	if (term <= tbtt + beacon_int)
		return 0;

	left = DIV64_U64_ROUND_UP(term - tbtt, beacon_int) - 1;

	return min_t(u64, left, sched->params.persistence);
}

void ieee80211_btwt_id31_write(struct ieee80211_link_data *link,
			       struct beacon_data *beacon, u8 *tail)
{
	struct cfg80211_btwt_id31_sources *srcs = beacon->btwt_id31;
	struct ieee80211_local *local = link->sdata->local;
	u64 bi = ieee80211_btwt_beacon_int(link);
	struct ieee80211_btwt_id31 *id31;
	unsigned int i;
	u64 tbtt;

	id31 = rcu_dereference(link->u.ap.btwt_id31);
	if (!srcs || !id31)
		return;

	/* a template goes out at the TBTT that the work chose for it */
	tbtt = atomic64_read(&link->u.ap.beacon_tbtt) ?: id31->tmpl_tbtt;
	if (!tbtt)
		return;

	for (i = 0; i < srcs->cnt; i++) {
		struct ieee80211_btwt_sched *sched;
		struct ieee80211_btwt_list *list;
		struct ieee80211_link_data *src;
		u8 id = srcs->entry[i].id;
		const s64 *off;
		u64 term;

		off = ieee80211_btwt_id31_off(id31, srcs->entry[i].ifindex,
					      srcs->entry[i].link_id, id);
		src = ieee80211_btwt_id31_link(local, srcs->entry[i].ifindex,
					       srcs->entry[i].link_id);
		if (!off || !src)
			continue;

		list = rcu_dereference(src->u.ap.btwt);
		sched = ieee80211_btwt_find(list, id);
		if (!sched || !(list->cntdwn.ending & BIT(id)))
			continue;

		/* the end of the schedule in the TSF of this link */
		term = list->cntdwn.term[id] + *off;
		tail[srcs->entry[i].offset] =
			ieee80211_btwt_id31_value(sched, term, bi, tbtt);
	}
}

int ieee80211_btwt_del(struct ieee80211_link_data *link, u8 id)
{
	struct ieee80211_sub_if_data *sdata = link->sdata;
	struct ieee80211_link_data_ap *ap = &link->u.ap;
	struct ieee80211_btwt_sched *sched;
	struct ieee80211_btwt_list *list;
	u64 tsf, bi;
	int ret;

	lockdep_assert_wiphy(sdata->local->hw.wiphy);

	sched = ieee80211_btwt_find(sdata_dereference(ap->btwt, sdata), id);
	if (!sched)
		return -ENOENT;

	if (ieee80211_btwt_ending(link, id))
		return -EALREADY;

	tsf = drv_get_link_tsf(sdata->local, link);
	if (tsf == -1ULL || !link->conf->enable_beacon) {
		ieee80211_btwt_end(link, id);
		return ieee80211_btwt_remove(link, id, true);
	}

	if (ieee80211_btwt_beacon_pulled(link)) {
		list = ieee80211_btwt_dup(link, &ap->btwt_reserve[id]);
		if (!list)
			return -ENOMEM;

		bi = ieee80211_btwt_beacon_int(link);
		list->cntdwn.term[id] = ieee80211_btwt_next_tbtt(tsf, bi) +
					(sched->params.persistence + 1) * bi;
		list->cntdwn.ending |= BIT(id);
		ieee80211_btwt_set(link, list);
	} else {
		ret = ieee80211_btwt_cntdwn_step(link, BIT(id), tsf,
						 &ap->btwt_reserve[id]);
		if (ret)
			return ret;
	}

	ieee80211_btwt_beacon_assigned(link, sdata_dereference(ap->beacon,
							       sdata));
	ieee80211_btwt_work_arm(link, tsf);
	ieee80211_btwt_id31_start(link, id);

	return 0;
}

/* user space learns the end where a stop of the link removes the member */
static void ieee80211_btwt_demand_end(struct ieee80211_link_data *link, u8 id)
{
	if (sdata_dereference(link->u.ap.beacon, link->sdata))
		ieee80211_btwt_del(link, id);
	else
		ieee80211_btwt_end(link, id);
}

void ieee80211_btwt_work(struct wiphy *wiphy, struct wiphy_work *work)
{
	struct ieee80211_link_data *link =
		container_of(work, struct ieee80211_link_data, btwt_work.work);
	struct ieee80211_link_data_ap *ap = &link->u.ap;
	u64 tsf, bi, rem, tbtt, tmpl_tbtt, last_tbtt = 0;
	bool pulled, late, step = false;
	struct ieee80211_btwt_list *list;
	struct beacon_data *beacon;
	bool id31, notify = false;
	unsigned long ids;
	u8 id;

	pulled = ieee80211_btwt_beacon_pulled(link);
	beacon = sdata_dereference(ap->beacon, link->sdata);
	ids = ieee80211_btwt_ending_ids(link);
	id31 = !pulled && ieee80211_btwt_id31_ending(link, beacon);
	if (!ids && !id31)
		return;

	tsf = drv_get_link_tsf(link->sdata->local, link);
	if (tsf == -1ULL)
		return;

	bi = ieee80211_btwt_beacon_int(link);
	div64_u64_rem(tsf, bi, &rem);
	tbtt = tsf - rem;
	if (pulled)
		last_tbtt = atomic64_read(&ap->beacon_tbtt);
	list = sdata_dereference(ap->btwt, link->sdata);
	tmpl_tbtt = list ? list->cntdwn.tmpl_tbtt : 0;
	late = ap->btwt_tmpl_end + ieee80211_btwt_lead(link) >= tmpl_tbtt;

	for_each_set_bit(id, &ids, 32) {
		bool shown;
		u64 term;

		if (ap->btwt_del[id] && tbtt >= ap->btwt_del[id]) {
			ieee80211_btwt_end(link, id);
			ieee80211_btwt_remove(link, id, true);
			continue;
		}

		if (ap->btwt_ended & BIT(id))
			continue;

		/* a removal above published a new list */
		list = sdata_dereference(ap->btwt, link->sdata);
		term = list->cntdwn.term[id];

		/* the Beacon frame with the Broadcast TWT Persistence 0 */
		if (pulled)
			shown = last_tbtt + bi >= term;
		else
			shown = !late && tmpl_tbtt <= tbtt &&
				tmpl_tbtt + bi >= term;

		if (shown)
			ieee80211_btwt_end(link, id);
		else
			step = true;
	}

	/* one template carries the sets of ID 31 and the own countdown */
	if (id31)
		notify = !ieee80211_btwt_id31_update(link, beacon, tsf);

	/* a failed step is a TBTT without a template of its own */
	if (step && !pulled &&
	    !ieee80211_btwt_cntdwn_step(link, 0, tsf, NULL))
		notify = false;

	if (notify)
		ieee80211_link_info_change_notify(link->sdata, link,
						  BSS_CHANGED_BEACON);

	if (ieee80211_btwt_ending_ids(link) || id31)
		ieee80211_btwt_work_arm(link, tsf);
}

void ieee80211_btwt_flush(struct ieee80211_link_data *link)
{
	struct ieee80211_sub_if_data *sdata = link->sdata;
	struct ieee80211_btwt_list *list;
	int i;

	wiphy_hrtimer_work_cancel(sdata->local->hw.wiphy, &link->btwt_work);
	ieee80211_btwt_id31_update(link, NULL, 0);

	list = sdata_dereference(link->u.ap.btwt, sdata);
	if (!list)
		return;

	for (i = 0; i < list->n; i++) {
		ieee80211_btwt_members_del(link, list->sched[i].params.id,
					   true);
		drv_del_btwt(sdata->local, sdata, link->conf,
			     list->sched[i].params.id);
		ieee80211_btwt_cntdwn_clear(link, list->sched[i].params.id);
	}

	ieee80211_btwt_set(link, NULL);
}

void ieee80211_btwt_reconfig(struct ieee80211_link_data *link)
{
	struct ieee80211_sub_if_data *sdata = link->sdata;
	struct ieee80211_btwt_list *list;
	unsigned long ids;
	int i;
	u8 id;

	/* the TSF can start again, so the countdown has no end TBTT */
	ieee80211_btwt_id31_update(link, NULL, 0);
	ids = ieee80211_btwt_ending_ids(link);
	for_each_set_bit(id, &ids, 32) {
		ieee80211_btwt_end(link, id);
		ieee80211_btwt_remove(link, id, false);
	}

	list = sdata_dereference(link->u.ap.btwt, sdata);
	if (!list)
		return;

	/* the driver can write the start; RCU readers hold the old list */
	list = kmemdup(list, struct_size(list, sched, list->n), GFP_KERNEL);
	if (WARN_ON(!list))
		return;

	for (i = 0; i < list->n; i++) {
		struct ieee80211_btwt_sched *sched = &list->sched[i];
		u64 start_tsf = sched->start_tsf;

		if (WARN_ON(drv_add_btwt(sdata->local, sdata, link->conf,
					 sched)))
			continue;

		if (sched->start_tsf != start_tsf)
			cfg80211_btwt_started(sdata->dev, link->link_id,
					      sched->params.id,
					      sched->start_tsf);
	}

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
	struct ieee80211_btwt_sched *sched;

	/* an R-TWT set with ID 31 announces a schedule of another AP */
	sched = ieee80211_btwt_find(list, ieee80211_btwt_set_id(p));
	if (!sched ||
	    ieee80211_btwt_restricted(sched) != ieee80211_btwt_set_restricted(p))
		return NULL;

	return sched;
}

/*
 * The schedule that a request names. A creation, also a failed one, replaces
 * the schedule list, so a schedule is looked up again after it.
 */
static struct ieee80211_btwt_sched *
ieee80211_btwt_rx_sched(struct ieee80211_link_data *link,
			const struct ieee80211_twt_bcast_params *p)
{
	struct ieee80211_btwt_sched *sched;

	if (!link)
		return NULL;

	sched = ieee80211_btwt_set_sched(sdata_dereference(link->u.ap.btwt,
							   link->sdata), p);
	if (sched && ieee80211_btwt_ending(link, sched->params.id))
		return NULL;

	return sched;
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

/* a restricted TWT element holds R-TWT sets alone (802.11be 9.4.2.198) */
static bool ieee80211_btwt_elem_restricted(const struct element *elem,
					   const u8 *end)
{
	const u8 *pos = elem->data + 1;

	while (pos < end) {
		const struct ieee80211_twt_bcast_params *p = (const void *)pos;

		if (!ieee80211_btwt_set_restricted(p))
			return false;

		pos += ieee80211_btwt_set_len(p);
	}

	return true;
}

const struct element *ieee80211_btwt_find_elem(const u8 *ies, size_t len)
{
	const struct element *elem;

	for_each_element_id(elem, WLAN_EID_S1G_TWT, ies, len) {
		const u8 *end = ieee80211_btwt_elem_sets_end(elem);

		if (end && !ieee80211_btwt_elem_restricted(elem, end))
			return elem;
	}

	return NULL;
}

static void
ieee80211_btwt_for_each_set(u8 *ies, size_t len,
			    void (*fn)(struct ieee80211_twt_bcast_params *p,
				       void *data),
			    void *data)
{
	const struct element *elem;

	for_each_element_id(elem, WLAN_EID_S1G_TWT, ies, len) {
		u8 *pos = (u8 *)elem->data + 1, *end;

		end = ieee80211_btwt_elem_sets_end(elem);
		if (!end)
			continue;

		while (pos < end) {
			struct ieee80211_twt_bcast_params *p = (void *)pos;

			pos += ieee80211_btwt_set_len(p);
			fn(p, data);
		}
	}
}

struct ieee80211_btwt_update {
	struct ieee80211_btwt_list *list;
	u64 beacon_int;
	u64 tbtt;
};

static void ieee80211_btwt_update_set(struct ieee80211_twt_bcast_params *p,
				      void *data)
{
	struct ieee80211_btwt_update *u = data;
	struct ieee80211_btwt_sched *sched;

	sched = ieee80211_btwt_set_sched(u->list, p);
	/* user space writes the fixed field of an R-TWT schedule */
	if (!sched || ieee80211_btwt_restricted(sched))
		return;

	/* a Beacon frame goes out at its TBTT */
	p->twt = cpu_to_le16(ieee80211_btwt_target_wake_time(sched, u->tbtt,
							     true));
}

void ieee80211_btwt_update_elems(u8 *ies, size_t len,
				 struct ieee80211_btwt_list *list, u64 tsf)
{
	struct ieee80211_btwt_update u = {
		.list = list,
		.tbtt = tsf,
	};

	ieee80211_btwt_for_each_set(ies, len, ieee80211_btwt_update_set, &u);
}

static void ieee80211_btwt_cntdwn_set(struct ieee80211_twt_bcast_params *p,
				      void *data)
{
	struct ieee80211_btwt_update *u = data;
	struct ieee80211_btwt_sched *sched;
	u8 id = ieee80211_btwt_set_id(p);
	u8 persistence;

	sched = ieee80211_btwt_set_sched(u->list, p);
	if (!sched || !(u->list->cntdwn.ending & BIT(id)))
		return;

	persistence = ieee80211_btwt_cntdwn_value(sched,
						  u->list->cntdwn.term[id],
						  u->beacon_int, u->tbtt);

	p->req_type &= ~cpu_to_le16(IEEE80211_TWT_REQTYPE_SETUP_CMD);
	p->req_type |= le16_encode_bits(TWT_SETUP_CMD_REJECT,
					IEEE80211_TWT_REQTYPE_SETUP_CMD);
	p->bcast_info &= ~cpu_to_le16(IEEE80211_TWT_BCAST_INFO_PERSISTENCE);
	p->bcast_info |= le16_encode_bits(persistence,
					  IEEE80211_TWT_BCAST_INFO_PERSISTENCE);
}

void ieee80211_btwt_cntdwn_elems(u8 *ies, size_t len,
				 struct ieee80211_btwt_list *list,
				 u64 beacon_int, u64 tbtt)
{
	struct ieee80211_btwt_update u = {
		.list = list,
		.beacon_int = beacon_int,
		.tbtt = tbtt,
	};

	ieee80211_btwt_for_each_set(ies, len, ieee80211_btwt_cntdwn_set, &u);
}

struct ieee80211_btwt_lookup {
	struct ieee80211_btwt_list *list;
	u8 id;
	bool found;
};

static void ieee80211_btwt_lookup_set(struct ieee80211_twt_bcast_params *p,
				      void *data)
{
	struct ieee80211_btwt_lookup *l = data;
	struct ieee80211_btwt_sched *sched;

	sched = ieee80211_btwt_set_sched(l->list, p);
	if (sched && sched->params.id == l->id)
		l->found = true;
}

static bool ieee80211_btwt_beacon_has_set(struct ieee80211_link_data *link,
					  struct beacon_data *beacon, u8 id)
{
	size_t hdr_len = offsetof(struct ieee80211_mgmt, u.beacon.variable);
	struct ieee80211_btwt_lookup l = {
		.list = sdata_dereference(link->u.ap.btwt, link->sdata),
		.id = id,
	};

	if (!beacon)
		return false;

	if (beacon->head_len > hdr_len)
		ieee80211_btwt_for_each_set(beacon->head + hdr_len,
					    beacon->head_len - hdr_len,
					    ieee80211_btwt_lookup_set, &l);
	ieee80211_btwt_for_each_set(beacon->tail, beacon->tail_len,
				    ieee80211_btwt_lookup_set, &l);

	return l.found;
}

/*
 * A schedule in its countdown ends with the first Beacon frame without its
 * set: the device writes a Target Wake Time of 0 into a set whose schedule
 * it does not hold any more.
 */
void ieee80211_btwt_beacon_assigned(struct ieee80211_link_data *link,
				    struct beacon_data *beacon)
{
	struct ieee80211_link_data_ap *ap = &link->u.ap;
	unsigned long ids = ieee80211_btwt_ending_ids(link);
	u64 tsf, tbtt;
	u8 id;

	for_each_set_bit(id, &ids, 32)
		if (ap->btwt_del[id] ||
		    ieee80211_btwt_beacon_has_set(link, beacon, id))
			__clear_bit(id, &ids);

	if (!ids)
		return;

	tsf = drv_get_link_tsf(link->sdata->local, link);
	if (tsf == -1ULL)
		tsf = 0;

	tbtt = ieee80211_btwt_next_tbtt(tsf + ieee80211_btwt_lead(link),
					ieee80211_btwt_beacon_int(link));
	for_each_set_bit(id, &ids, 32)
		ap->btwt_del[id] = tbtt;
}

/*
 * The field holds TSF bits 10 to 25; bits 26 to 63 are those of the TWT
 * nearest to @ref (802.11-2024 26.8.3.2).
 */
static u64 ieee80211_btwt_field_tsf(u16 twt, u64 ref)
{
	u64 tsf = (ref & ~GENMASK_ULL(25, 0)) | (u64)twt << 10;

	if (tsf > ref + BIT_ULL(25) && tsf >= BIT_ULL(26))
		return tsf - BIT_ULL(26);
	if (tsf + BIT_ULL(25) < ref)
		return tsf + BIT_ULL(26);

	return tsf;
}

/*
 * The first service period at or after @tsf of the series that the Target
 * Wake Time of a request names, or 0 where the TSF of the link is unknown.
 */
static u64 ieee80211_btwt_req_start(const struct ieee80211_twt_bcast_params *p,
				    u64 tsf)
{
	u64 interval = (u64)le16_to_cpu(p->mantissa) <<
		       le16_get_bits(p->req_type,
				     IEEE80211_TWT_REQTYPE_WAKE_INT_EXP);
	u64 start;

	if (tsf == -1ULL)
		return 0;

	start = ieee80211_btwt_field_tsf(le16_to_cpu(p->twt), tsf);
	if (!interval)
		return start;

	return ieee80211_btwt_next_start(start, tsf, interval);
}

/*
 * Accept TWT to a Demand TWT repeats its TWT parameters, the Target Wake
 * Time among them (802.11-2024 Table 26-7, 802.11be-2024 Table 9-347).
 */
static bool ieee80211_btwt_demand_ok(const struct ieee80211_btwt_sched *sched,
				     const struct ieee80211_twt_bcast_params *p,
				     bool dur_tu, u64 req_start)
{
	const struct cfg80211_broadcast_twt_settings *s = &sched->params;
	u64 interval = (u64)s->mantissa << s->exp;
	u16 req = le16_to_cpu(p->req_type);
	u16 dur = p->min_twt_dur;

	if (dur_tu)
		dur *= IEEE80211_BTWT_DUR_PER_TU;

	/* an R-TWT schedule announces its first SP (802.11be-2024 35.8.3.1) */
	if (ieee80211_btwt_restricted(sched))
		req_start = ieee80211_btwt_field_tsf(le16_to_cpu(p->twt),
						     sched->start_tsf);

	/* the flow type is no TWT parameter of an R-TWT request (802.11be-2024) */
	return le16_to_cpu(p->mantissa) == s->mantissa &&
	       u16_get_bits(req, IEEE80211_TWT_REQTYPE_WAKE_INT_EXP) == s->exp &&
	       dur == s->min_wake_dur &&
	       !!(req & IEEE80211_TWT_REQTYPE_TRIGGER) == s->trigger &&
	       (ieee80211_btwt_restricted(sched) ||
		!!(req & IEEE80211_TWT_REQTYPE_FLOWTYPE) == s->unannounced) &&
	       (!req_start || !interval ||
		ieee80211_btwt_next_start(sched->start_tsf, req_start,
					  interval) == req_start);
}

static void ieee80211_btwt_answer(struct ieee80211_twt_bcast_params *p,
				  const struct ieee80211_btwt_sched *sched,
				  u8 cmd, bool dur_tu, u8 dl_tids, u8 ul_tids)
{
	const struct cfg80211_broadcast_twt_settings *s = &sched->params;
	u16 req = le16_to_cpu(p->req_type);
	u16 info;

	req &= IEEE80211_TWT_REQTYPE_LAST_BCAST_PARAM;
	req |= u16_encode_bits(cmd, IEEE80211_TWT_REQTYPE_SETUP_CMD) |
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

	info = u16_encode_bits(s->id, IEEE80211_TWT_BCAST_INFO_ID) |
	       u16_encode_bits(s->persistence,
			       IEEE80211_TWT_BCAST_INFO_PERSISTENCE);
	if (ieee80211_btwt_restricted(sched)) {
		struct ieee80211_twt_rtwt_traffic *traffic = (void *)(p + 1);

		info |= IEEE80211_TWT_BCAST_INFO_RTWT_TRAFFIC;
		traffic->control = IEEE80211_TWT_RTWT_TRAFFIC_DL_VALID |
				   IEEE80211_TWT_RTWT_TRAFFIC_UL_VALID;
		traffic->dl_tids = dl_tids;
		traffic->ul_tids = ul_tids;
	}
	p->bcast_info = cpu_to_le16(info);
}

/* The margin covers the time from the TSF read to the queueing of the frame */
#define IEEE80211_BTWT_ACCEPT_MARGIN_US	1024

/* the Target Wake Time of each Accept TWT or Dictate TWT set of a response */
void ieee80211_btwt_accept_twts(struct ieee80211_btwt_list *list, u8 *pos,
				const u8 *end, u64 tsf)
{
	tsf += IEEE80211_BTWT_ACCEPT_MARGIN_US;

	while (pos < end) {
		struct ieee80211_twt_bcast_params *p = (void *)pos;
		struct ieee80211_btwt_sched *sched;
		u8 cmd;
		u16 twt;

		pos += ieee80211_btwt_set_len(p);
		cmd = le16_get_bits(p->req_type, IEEE80211_TWT_REQTYPE_SETUP_CMD);
		if (cmd != TWT_SETUP_CMD_ACCEPT && cmd != TWT_SETUP_CMD_DICTATE)
			continue;

		sched = ieee80211_btwt_set_sched(list, p);
		if (!sched)
			continue;

		twt = ieee80211_btwt_announced_twt(sched, tsf);
		p->twt = cpu_to_le16(twt);
	}
}

static bool
ieee80211_btwt_adv_ttlm_disabled(struct ieee80211_sub_if_data *sdata,
				 unsigned int link_id)
{
	u64 cookie = atomic64_read(&sdata->u.ap.adv_ttlm_established);

	return cookie &&
	       cookie == atomic64_read(&sdata->wdev.u.ap.adv_ttlm_cookie) &&
	       !(sdata->u.ap.adv_ttlm_links & BIT(link_id));
}

static void ieee80211_btwt_mapped_tids(struct sta_info *sta,
				       unsigned int link_id,
				       u8 *dl_tids, u8 *ul_tids)
{
	const struct ieee80211_neg_ttlm *ttlm = &sta->neg_ttlm;
	int tid;

	*dl_tids = 0;
	*ul_tids = 0;
	if (sta->sta.mlo &&
	    ieee80211_btwt_adv_ttlm_disabled(get_bss_sdata(sta->sdata),
					     link_id))
		return;

	for (tid = 0; tid < IEEE80211_TTLM_NUM_TIDS; tid++) {
		if (!ttlm->valid || ttlm->downlink[tid] & BIT(link_id))
			*dl_tids |= BIT(tid);
		if (!ttlm->valid || ttlm->uplink[tid] & BIT(link_id))
			*ul_tids |= BIT(tid);
	}
}

/* 802.11be 35.8.2: the setup frames carry the latency sensitive TIDs */
static bool ieee80211_btwt_rtwt_sta(struct link_sta_info *link_sta,
				    const struct ieee80211_twt_bcast_params *p)
{
	const struct ieee80211_sta_eht_cap *eht_cap = &link_sta->pub->eht_cap;

	return le16_to_cpu(p->bcast_info) & IEEE80211_TWT_BCAST_INFO_RTWT_TRAFFIC &&
	       eht_cap->has_eht &&
	       eht_cap->eht_cap_elem.mac_cap_info[0] &
	       IEEE80211_EHT_MAC_CAP0_RESTRICTED_TWT;
}

/* a direction without its valid bit asks for each TID mapped to the link */
static void
ieee80211_btwt_rtwt_req_tids(const struct ieee80211_twt_bcast_params *p,
			     u8 dl_mapped, u8 ul_mapped, u8 *dl_tids,
			     u8 *ul_tids)
{
	const struct ieee80211_twt_rtwt_traffic *traffic = (const void *)(p + 1);

	*dl_tids = dl_mapped;
	if (traffic->control & IEEE80211_TWT_RTWT_TRAFFIC_DL_VALID)
		*dl_tids = traffic->dl_tids;

	*ul_tids = ul_mapped;
	if (traffic->control & IEEE80211_TWT_RTWT_TRAFFIC_UL_VALID)
		*ul_tids = traffic->ul_tids;
}

/*
 * The TIDs of a request are TWT parameters of an EHT STA (802.11be-2024), so
 * Accept TWT to a Demand TWT keeps each of them, and a member keeps the TIDs
 * of its membership.
 */
static bool ieee80211_btwt_rtwt_tids_ok(struct link_sta_info *link_sta, u8 id,
					u8 dl_tids, u8 ul_tids, u8 dl_req,
					u8 ul_req)
{
	if (link_sta->btwt_member & BIT(id))
		return dl_req == link_sta->btwt_dl_tids[id] &&
		       ul_req == link_sta->btwt_ul_tids[id];

	return (dl_req || ul_req) && !(dl_req & ~dl_tids) &&
	       !(ul_req & ~ul_tids);
}

/*
 * A restricted TWT membership none of whose TIDs the TID-to-link mapping
 * keeps on its link in their direction is torn down (802.11be-2024 35.8.2).
 */
void ieee80211_btwt_ttlm_check(struct sta_info *sta)
{
	struct ieee80211_sub_if_data *sdata = get_bss_sdata(sta->sdata);
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(sta->link); i++) {
		struct ieee80211_btwt_list *list;
		struct ieee80211_link_data *link;
		struct link_sta_info *link_sta;
		u8 dl_mapped, ul_mapped;
		unsigned long ids;
		u8 id;

		link_sta = sdata_dereference(sta->link[i], sdata);
		link = sdata_dereference(sdata->link[i], sdata);
		if (!link_sta || !link)
			continue;

		ieee80211_btwt_mapped_tids(sta, i, &dl_mapped, &ul_mapped);
		ids = link_sta->btwt_member;
		for_each_set_bit(id, &ids, 32) {
			struct ieee80211_btwt_sched *sched;

			/* the end of a member can end a demanded schedule */
			list = sdata_dereference(link->u.ap.btwt, sdata);
			sched = ieee80211_btwt_find(list, id);
			if (!sched || !ieee80211_btwt_restricted(sched) ||
			    link_sta->btwt_dl_tids[id] & dl_mapped ||
			    link_sta->btwt_ul_tids[id] & ul_mapped)
				continue;

			ieee80211_btwt_member_del(sta, link_sta, id);
		}
	}
}

void ieee80211_btwt_adv_ttlm_work(struct wiphy *wiphy, struct wiphy_work *work)
{
	struct ieee80211_sub_if_data *sdata;
	struct ieee80211_if_ap *ap;
	struct sta_info *sta;

	ap = container_of(work, struct ieee80211_if_ap, adv_ttlm_work);
	sdata = container_of(ap, struct ieee80211_sub_if_data, u.ap);

	list_for_each_entry(sta, &sdata->local->sta_list, list)
		if (sta->sdata->bss == ap)
			ieee80211_btwt_ttlm_check(sta);
}

/* the parameter sets of 9 octets that one TWT element holds */
#define IEEE80211_BTWT_MAX_SETS			28

/*
 * The service periods of a schedule start at TSF values that the Target
 * Wake Time field gives in TUs, and each one fits into the wake interval.
 */
static int
ieee80211_btwt_demand_settings(const struct ieee80211_twt_bcast_params *p,
			       bool dur_tu,
			       struct cfg80211_broadcast_twt_settings *s)
{
	u16 req = le16_to_cpu(p->req_type);
	u32 dur = p->min_twt_dur;
	u64 interval;

	if (dur_tu)
		dur *= IEEE80211_BTWT_DUR_PER_TU;

	s->mantissa = le16_to_cpu(p->mantissa);
	s->exp = u16_get_bits(req, IEEE80211_TWT_REQTYPE_WAKE_INT_EXP);
	interval = (u64)s->mantissa << s->exp;
	if (!dur || dur > U8_MAX || !interval || !IS_ALIGNED(interval, 1024) ||
	    dur * 256 > interval)
		return -EINVAL;

	s->min_wake_dur = dur;
	s->trigger = req & IEEE80211_TWT_REQTYPE_TRIGGER;
	s->unannounced = req & IEEE80211_TWT_REQTYPE_FLOWTYPE;
	s->persistence = CFG80211_BTWT_PERSISTENCE_DEFAULT;

	return 0;
}

/*
 * ID 0 makes every station of the BSS a member, and ID 31 of a restricted
 * set announces a schedule of another BSS (802.11be-2024 9.4.2.198)
 */
static int ieee80211_btwt_free_id(struct ieee80211_btwt_list *list, u8 id,
				  bool restricted)
{
	u32 used = BIT(0);
	int i;

	if (restricted)
		used |= BIT(31);

	for (i = 0; list && i < list->n; i++)
		used |= BIT(list->sched[i].params.id);

	if (!(used & BIT(id)))
		return id;

	if (used == U32_MAX)
		return -ENOSPC;

	return ffz(used);
}

static int ieee80211_btwt_create(struct ieee80211_link_data *link,
				 struct sta_info *sta,
				 struct link_sta_info *link_sta,
				 struct ieee80211_twt_bcast_params *p,
				 bool dur_tu, bool resp_dur_tu,
				 u8 dl_tids, u8 ul_tids)
{
	struct cfg80211_broadcast_twt_settings settings = {};
	bool restricted = ieee80211_btwt_set_restricted(p);
	struct ieee80211_sub_if_data *sdata = link->sdata;
	struct ieee80211_btwt_list *list, *reserve;
	u64 start_tsf;
	int id, ret;

	ret = ieee80211_btwt_demand_settings(p, dur_tu, &settings);
	if (ret)
		return ret;

	/* the schedule is created with the TWT parameters of the request */
	start_tsf = ieee80211_btwt_req_start(p, drv_get_link_tsf(sdata->local,
								 link));

	if (restricted) {
		settings.recommendation = IEEE80211_TWT_BCAST_RECOMM_RTWT;
		settings.dl_tids = dl_tids;
		settings.ul_tids = ul_tids;
	}

	list = sdata_dereference(link->u.ap.btwt, sdata);
	if (list && list->n >= IEEE80211_BTWT_MAX_SETS)
		return -ENOSPC;

	id = ieee80211_btwt_free_id(list, ieee80211_btwt_set_id(p), restricted);
	if (id < 0)
		return id;

	reserve = kzalloc_flex(*reserve, sched, 32);
	if (!reserve)
		return -ENOMEM;

	settings.id = id;
	ret = ieee80211_btwt_add(link, &settings, &start_tsf);
	if (ret) {
		kfree(reserve);
		return ret;
	}

	link->u.ap.btwt_reserve[id] = reserve;
	/* cfg80211_btwt_created() reports the first member */
	ret = ieee80211_btwt_member_add(sta, link_sta, id, dl_tids, ul_tids,
					false);
	if (ret) {
		ieee80211_btwt_remove(link, id, true);
		return ret;
	}

	link->u.ap.btwt_demanded |= BIT(id);
	cfg80211_btwt_created(sdata->dev, link->link_id, &settings, start_tsf,
			      1);

	list = sdata_dereference(link->u.ap.btwt, sdata);
	ieee80211_btwt_answer(p, ieee80211_btwt_find(list, id),
			      TWT_SETUP_CMD_ACCEPT, resp_dur_tu, dl_tids,
			      ul_tids);

	return 0;
}

static u8 ieee80211_btwt_join(struct sta_info *sta,
			      struct link_sta_info *link_sta,
			      const struct ieee80211_btwt_sched *sched,
			      struct ieee80211_twt_bcast_params *p,
			      bool resp_dur_tu, u8 dl_tids, u8 ul_tids)
{
	u8 id = sched->params.id;

	if (ieee80211_btwt_member_add(sta, link_sta, id, dl_tids, ul_tids,
				      true))
		return TWT_SETUP_CMD_REJECT;

	/* a member that asks again keeps the TIDs of its membership */
	ieee80211_btwt_answer(p, sched, TWT_SETUP_CMD_ACCEPT, resp_dur_tu,
			      link_sta->btwt_dl_tids[id],
			      link_sta->btwt_ul_tids[id]);

	return TWT_SETUP_CMD_ACCEPT;
}

/*
 * The station is no member of the schedule after Dictate TWT (802.11-2024
 * Table 26-7). The end of the last member of a created schedule replaces the
 * schedule list, so the answer comes first.
 */
static u8 ieee80211_btwt_dictate(struct sta_info *sta,
				 struct link_sta_info *link_sta,
				 const struct ieee80211_btwt_sched *sched,
				 struct ieee80211_twt_bcast_params *p,
				 bool resp_dur_tu, u8 dl_tids, u8 ul_tids)
{
	u8 id = sched->params.id;

	ieee80211_btwt_answer(p, sched, TWT_SETUP_CMD_DICTATE, resp_dur_tu,
			      dl_tids, ul_tids);
	ieee80211_btwt_member_del(sta, link_sta, id);

	return TWT_SETUP_CMD_DICTATE;
}

/*
 * A Demand TWT that no schedule of its Broadcast TWT ID matches creates a
 * schedule where the link allows it; else it gets Dictate TWT with the
 * parameters of the schedule of that ID (802.11-2024 Table 26-7).
 */
static u8 ieee80211_btwt_rx_demand(struct ieee80211_link_data *link,
				   struct sta_info *sta,
				   struct link_sta_info *link_sta,
				   struct ieee80211_twt_bcast_params *p,
				   bool dur_tu, bool resp_dur_tu)
{
	const struct ieee80211_btwt_sched *sched;

	if (link && link->u.ap.btwt_demand &&
	    !ieee80211_btwt_create(link, sta, link_sta, p, dur_tu,
				   resp_dur_tu, 0, 0))
		return TWT_SETUP_CMD_ACCEPT;

	sched = ieee80211_btwt_rx_sched(link, p);
	if (!sched)
		return TWT_SETUP_CMD_REJECT;

	return ieee80211_btwt_dictate(sta, link_sta, sched, p, resp_dur_tu, 0,
				      0);
}

/* the TIDs of a restricted schedule are mapped to its link (35.8.2) */
static int ieee80211_btwt_rtwt_create(struct ieee80211_link_data *link,
				      struct sta_info *sta,
				      struct link_sta_info *link_sta,
				      struct ieee80211_twt_bcast_params *p,
				      bool dur_tu, bool resp_dur_tu,
				      u8 dl_req, u8 ul_req, u8 dl_mapped,
				      u8 ul_mapped)
{
	if (!link || !link->u.ap.rtwt_demand)
		return -EOPNOTSUPP;

	if ((!dl_req && !ul_req) || dl_req & ~dl_mapped || ul_req & ~ul_mapped)
		return -EINVAL;

	return ieee80211_btwt_create(link, sta, link_sta, p, dur_tu,
				     resp_dur_tu, dl_req, ul_req);
}

/*
 * A request for a restricted schedule joins with the TIDs of the request that
 * the schedule has and that are mapped to the link (802.11be-2024 35.8.2). A
 * Demand TWT that the schedule of its ID does not serve creates a schedule
 * where the link allows it; else it gets Dictate TWT with the TIDs of the
 * schedule that are mapped to the link, or Reject TWT where none is
 * (802.11-2024 Table 26-7).
 */
static u8 ieee80211_btwt_rx_rtwt(struct ieee80211_link_data *link,
				 struct sta_info *sta,
				 struct link_sta_info *link_sta,
				 const struct ieee80211_btwt_sched *sched,
				 struct ieee80211_twt_bcast_params *p, u8 cmd,
				 bool dur_tu, bool resp_dur_tu, u64 req_start)
{
	u8 dl_mapped, ul_mapped, dl_req, ul_req, dl_tids = 0, ul_tids = 0;

	if (!ieee80211_btwt_rtwt_sta(link_sta, p))
		return TWT_SETUP_CMD_REJECT;

	ieee80211_btwt_mapped_tids(sta, link_sta->link_id, &dl_mapped,
				   &ul_mapped);
	ieee80211_btwt_rtwt_req_tids(p, dl_mapped, ul_mapped, &dl_req, &ul_req);
	if (sched) {
		dl_tids = sched->params.dl_tids & dl_mapped;
		ul_tids = sched->params.ul_tids & ul_mapped;
	}

	if (cmd != TWT_SETUP_CMD_DEMAND) {
		if (!(dl_tids & dl_req) && !(ul_tids & ul_req))
			return TWT_SETUP_CMD_REJECT;

		return ieee80211_btwt_join(sta, link_sta, sched, p,
					   resp_dur_tu, dl_tids & dl_req,
					   ul_tids & ul_req);
	}

	if (sched && ieee80211_btwt_demand_ok(sched, p, dur_tu, req_start) &&
	    ieee80211_btwt_rtwt_tids_ok(link_sta, sched->params.id, dl_tids,
					ul_tids, dl_req, ul_req))
		return ieee80211_btwt_join(sta, link_sta, sched, p,
					   resp_dur_tu, dl_req, ul_req);

	if (!ieee80211_btwt_rtwt_create(link, sta, link_sta, p, dur_tu,
					resp_dur_tu, dl_req, ul_req, dl_mapped,
					ul_mapped))
		return TWT_SETUP_CMD_ACCEPT;

	sched = ieee80211_btwt_rx_sched(link, p);
	if (!sched || (!dl_tids && !ul_tids))
		return TWT_SETUP_CMD_REJECT;

	return ieee80211_btwt_dictate(sta, link_sta, sched, p, resp_dur_tu,
				      dl_tids, ul_tids);
}

static u8 ieee80211_btwt_rx_set(struct ieee80211_link_data *link,
				struct sta_info *sta,
				struct link_sta_info *link_sta,
				struct ieee80211_twt_bcast_params *p,
				bool dur_tu, bool resp_dur_tu)
{
	u16 info = le16_to_cpu(p->bcast_info);
	struct ieee80211_btwt_sched *sched;
	u16 req = le16_to_cpu(p->req_type);
	u64 req_start = 0;
	u8 cmd;

	cmd = u16_get_bits(req, IEEE80211_TWT_REQTYPE_SETUP_CMD);
	if (!(req & IEEE80211_TWT_REQTYPE_REQUEST) ||
	    cmd > TWT_SETUP_CMD_DEMAND ||
	    !ieee80211_btwt_sta_capable(link_sta))
		return TWT_SETUP_CMD_REJECT;

	if (link && cmd == TWT_SETUP_CMD_DEMAND) {
		u64 tsf = drv_get_link_tsf(link->sdata->local, link);

		req_start = ieee80211_btwt_req_start(p, tsf);
	}

	sched = ieee80211_btwt_rx_sched(link, p);
	if (ieee80211_btwt_set_restricted(p))
		return ieee80211_btwt_rx_rtwt(link, sta, link_sta, sched, p, cmd,
					      dur_tu, resp_dur_tu, req_start);

	if (info & IEEE80211_TWT_BCAST_INFO_RTWT_TRAFFIC)
		return TWT_SETUP_CMD_REJECT;

	if (cmd == TWT_SETUP_CMD_DEMAND &&
	    (!sched || !ieee80211_btwt_demand_ok(sched, p, dur_tu, req_start)))
		return ieee80211_btwt_rx_demand(link, sta, link_sta, p, dur_tu,
						resp_dur_tu);

	if (!sched)
		return TWT_SETUP_CMD_REJECT;

	return ieee80211_btwt_join(sta, link_sta, sched, p, resp_dur_tu, 0, 0);
}

static void ieee80211_btwt_rx_setup(struct ieee80211_sub_if_data *sdata,
				    struct sta_info *sta, int link_id,
				    struct sk_buff *skb)
{
	struct ieee80211_mgmt *mgmt = (void *)skb->data;
	struct ieee80211_twt_setup *twt = (void *)mgmt->u.action.s1g.variable;
	bool dur_tu, resp_dur_tu, respond = false, answered = false;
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
			if (ieee80211_btwt_rx_set(link, sta, link_sta, p, dur_tu,
						  resp_dur_tu) !=
			    TWT_SETUP_CMD_REJECT) {
				answered = true;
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
	if (answered) {
		u64 tsf = drv_get_link_tsf(sdata->local, link);

		/* a created schedule published a new list */
		list = sdata_dereference(link->u.ap.btwt, sdata);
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
