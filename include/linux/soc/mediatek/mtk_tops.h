/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __LINUX_SOC_MEDIATEK_MTK_TOPS_H
#define __LINUX_SOC_MEDIATEK_MTK_TOPS_H

#include <linux/build_bug.h>
#include <linux/kconfig.h>
#include <linux/errno.h>
#include <linux/notifier.h>
#include <linux/types.h>

/*
 * MT7988 TOPS: whether a program on the TOPS cores serves the TDMA RX rings.
 * The PPE steers flows to TOPS (mtk_eth_soc debugfs mtketh/tops_steer) only
 * while it is set: steered packets that nobody takes off the TDMA RX rings
 * fill the PSE buffers that all ports share. mtk-npu sets it from the
 * programs' mailbox messages and clears it before the cores stop. It is
 * refused (false) while the frame engine resets or without a frame engine.
 */

/*
 * What mtk_eth_soc tells the driver of the TOPS cores (a blocking chain):
 * @MTK_TOPS_FE_RESET:	    the frame engine, and the TDMA in it, resets or goes
 *			    away as soon as the call returns: nothing may touch
 *			    it from then on. RTNL may be held.
 * @MTK_TOPS_FE_RESET_DONE: it works (again), with the TDMA in its reset state.
 *			    RTNL may be held.
 * @MTK_TOPS_TDMA_HUNG:	    the TDMA makes no progress; steering is off already.
 *			    Must not wait for the cores.
 */
enum mtk_tops_event {
	MTK_TOPS_FE_RESET,
	MTK_TOPS_FE_RESET_DONE,
	MTK_TOPS_TDMA_HUNG,
};

#if IS_REACHABLE(CONFIG_NET_MEDIATEK_SOC)
bool mtk_ppe_tops_consumer(bool live);
int mtk_ppe_tops_steer_any(u16 ports, bool on);
int mtk_tops_register_notifier(struct notifier_block *nb, bool *gone);
int mtk_tops_unregister_notifier(struct notifier_block *nb);
#else
static inline bool mtk_ppe_tops_consumer(bool live)
{
	return false;
}

static inline int mtk_tops_register_notifier(struct notifier_block *nb,
					     bool *gone)
{
	*gone = false;
	return 0;
}

static inline int mtk_tops_unregister_notifier(struct notifier_block *nb)
{
	return 0;
}

static inline int mtk_ppe_tops_steer_any(u16 ports, bool on)
{
	return -ENODEV;
}
#endif

/*
 * What the Wi-Fi chip is done with, for a program that limits what waits in it.
 * A page of coherent memory, which mtk_eth_soc writes and the program reads:
 * @tokens:	TX tokens of this WED, 0 while it is stopped
 * @used:	those in use at the last TX free event for a frame from the PPE
 * @events:	how many of these events there were, written last
 * @starts:	how often this WED was started: the frames from before are gone
 * @done:	by wcid, how many frames from the PPE the chip has sent or
 *		dropped. Counts up from any value and wraps, also when the wcid
 *		goes to another station.
 */
#define MTK_TOPS_TX_DONE_WCIDS	1008

struct mtk_tops_tx_done {
	struct {
		__le32 tokens;
		__le32 used;
		__le32 events;
		__le32 starts;
	} wed[2];
	__le32 rsv[8];
	__le32 done[MTK_TOPS_TX_DONE_WCIDS];
};
static_assert(sizeof(struct mtk_tops_tx_done) == 4096);

#if IS_REACHABLE(CONFIG_NET_MEDIATEK_SOC) && \
	IS_ENABLED(CONFIG_NET_MEDIATEK_SOC_WED)
int mtk_tops_set_tx_done(struct mtk_tops_tx_done *page);
#else
static inline int mtk_tops_set_tx_done(struct mtk_tops_tx_done *page)
{
	return page ? -ENODEV : 0;
}
#endif

#endif
