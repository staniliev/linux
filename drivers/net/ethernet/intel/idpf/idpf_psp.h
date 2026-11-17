/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef _IDPF_PSP_H_
#define _IDPF_PSP_H_

#include "idpf.h"

#if IS_ENABLED(CONFIG_INET_PSP)

void idpf_psp_init(struct idpf_adapter *adapter);
void idpf_psp_free(struct idpf_adapter *adapter);
void idpf_psp_register(struct idpf_adapter *adapter);
void idpf_psp_unregister(struct idpf_adapter *adapter);
void idpf_psp_recv_late_reply(struct idpf_adapter *adapter,
			      const struct libie_ctlq_msg *ctlq_msg);
void idpf_psp_rotation_event(struct idpf_adapter *adapter,
			     const struct libie_ctlq_msg *ctlq_msg);

struct idpf_psp_tx_key *idpf_psp_tx_key_alloc(void);
void idpf_psp_tx_key_get(struct idpf_psp_tx_key *key);
void idpf_psp_tx_key_put(struct idpf_psp_tx_key *key);
void idpf_psp_tx_key_unuse(struct idpf_adapter *adapter,
			   struct idpf_psp_tx_key *key);

/**
 * idpf_psp_tx_skb_use - Take the count of a packet on its TX key
 * @skb: the packet, which can't be requeued anymore
 * @psp: PSP parameters of the packet, NULL if it isn't a PSP packet
 *
 * Called before the SA index is written to the TX ring, with bottom halves
 * (or interrupts) disabled since the TX key was looked up, so that it can't be
 * freed yet. The count is dropped by idpf_psp_tx_skb_done(), see
 * idpf_psp_tx_key_unuse().
 *
 * The TX key is kept in skb->cb, only for the packets marked decrypted, as
 * all the packets of PSP sockets are, see psp_skb_get_assoc_rcu(). They are
 * owned by a socket: sk_validate_xmit_skb() drops the ones without a socket
 * before they reach the driver. skb->cb of the other packets isn't used: they
 * may be shared (IFF_TX_SKB_SHARING) and sent again, with skb->cb written by
 * the stack, while in a TX ring.
 *
 * Return: false if the SA index has no user left and may already be deleted
 * from the SADB: the packet must be dropped. True otherwise.
 */
static inline bool idpf_psp_tx_skb_use(struct sk_buff *skb,
				       const struct idpf_psp_tx *psp)
{
	struct idpf_psp_tx_key *key = psp ? psp->key : NULL;

	/* A PSP packet which isn't marked decrypted can't be tracked */
	if (likely(!skb_is_decrypted(skb)))
		return !key;

	if (unlikely(key && !refcount_inc_not_zero(&key->tx_users)))
		return false;

	IDPF_PSP_TX_CB(skb)->key = key;

	return true;
}

/**
 * idpf_psp_tx_skb_done - Drop the count of a packet on its TX key
 * @txq: TX queue of the packet
 * @skb: the packet, see idpf_psp_tx_skb_use()
 *
 * Called once per packet, when its TX buffer is completed or released, or
 * when the packet is dropped before the device could see its descriptors.
 */
static inline void idpf_psp_tx_skb_done(const struct idpf_tx_queue *txq,
					struct sk_buff *skb)
{
	struct idpf_psp_tx_key *key;

	if (likely(!skb_is_decrypted(skb)))
		return;

	key = IDPF_PSP_TX_CB(skb)->key;
	if (likely(key))
		idpf_psp_tx_key_unuse(idpf_netdev_to_adapter(txq->netdev), key);
}

/**
 * idpf_psp_saidx_ok - Check an SA index returned by the CP
 * @adapter: private data struct
 * @saidx: the SA index
 *
 * Return: true if @saidx fits in the SA index width negotiated for the
 * adapter, false otherwise.
 */
static inline bool idpf_psp_saidx_ok(const struct idpf_adapter *adapter,
				     u32 saidx)
{
	return saidx < BIT(adapter->psp.saidx_width);
}

/**
 * idpf_psp_idx_valid - Check if the SA index of a TX key is usable
 * @idx: SA index or state of a TX key, see struct idpf_psp_tx_key
 *
 * Only SA indexes checked with idpf_psp_saidx_ok() are stored in a TX key.
 *
 * Return: true if @idx is an SA index, false if it is a state.
 */
static inline bool idpf_psp_idx_valid(u32 idx)
{
	return idx <= IDPF_PSP_IDX_MAX;
}

void idpf_psp_queue_delete(struct idpf_adapter *adapter,
			   struct idpf_psp_tx_key *key);

void idpf_queue_psp_work(struct idpf_adapter *adapter);
void idpf_retry_psp_work(struct idpf_adapter *adapter);
void idpf_cancel_psp_work(struct idpf_adapter *adapter);
void idpf_psp_quiesce(struct idpf_adapter *adapter);
void idpf_psp_insert_timer_arm(struct idpf_adapter *adapter, u32 timeout_ms);
void idpf_psp_tx_key_inserted(struct idpf_adapter *adapter,
			      struct idpf_psp_tx_key *key, u32 saidx);
void idpf_psp_tx_key_failed(struct idpf_adapter *adapter,
			    struct idpf_psp_tx_key *key);
int idpf_psp_queue_insert(struct idpf_adapter *adapter,
			  struct idpf_psp_tx_key *key);
bool idpf_psp_tx_key_in_use(struct sk_buff *skb,
			    const struct idpf_psp_tx_key *key);

enum idpf_psp_tx_verdict
__idpf_psp_tx_prep(const struct idpf_vport *vport, struct idpf_tx_queue *tx_q,
		   struct sk_buff *skb, struct psp_assoc *pas,
		   struct idpf_psp_tx *psp);

/**
 * idpf_psp_tx_prep - Get the PSP parameters of a TX packet
 * @vport: vport the packet is transmitted on
 * @tx_q: TX queue of the packet
 * @skb: the packet
 * @psp: filled with the PSP parameters of the packet
 *
 * Return: IDPF_PSP_TX_PLAIN if @skb is not a PSP packet, IDPF_PSP_TX_SEND if
 * it can be transmitted with @psp, IDPF_PSP_TX_CONSUMED if it was queued until
 * the SA index of its TX key is known, or dropped.
 */
static inline enum idpf_psp_tx_verdict
idpf_psp_tx_prep(const struct idpf_vport *vport, struct idpf_tx_queue *tx_q,
		 struct sk_buff *skb, struct idpf_psp_tx *psp)
{
	enum idpf_psp_tx_verdict ret = IDPF_PSP_TX_PLAIN;
	struct psp_assoc *pas;

	/* The stack only holds rcu_read_lock_bh() */
	rcu_read_lock();
	pas = psp_skb_get_assoc_rcu(skb);
	if (unlikely(pas))
		ret = __idpf_psp_tx_prep(vport, tx_q, skb, pas, psp);
	rcu_read_unlock();

	return ret;
}

void idpf_psp_tx_ctx_desc(union idpf_flex_tx_ctx_desc *desc,
			  const struct idpf_tx_offload_params *off, bool tso,
			  u32 saidx);
netdev_tx_t idpf_psp_tx_drop_skb(struct idpf_tx_queue *tx_q,
				 struct sk_buff *skb);
bool idpf_psp_tx_encap(struct idpf_tx_queue *tx_q, struct sk_buff *skb,
		       const struct idpf_psp_tx *psp);

int __idpf_psp_rx_process_skb(struct idpf_rx_queue *rxq, struct sk_buff *skb);

/**
 * idpf_psp_rx_process_skb - Decapsulate a decrypted PSP packet
 * @rxq: RX queue the packet was received on
 * @skb: received packet, skb->data points to the network header
 * @rx_ptype: splitq ptype of the packet
 *
 * Inline, so that the other packets don't pay for a function call, see
 * __idpf_psp_rx_process_skb().
 *
 * Return: 0 on success or if the packet isn't a decrypted PSP packet,
 * negative error code if the packet must be dropped.
 */
static inline int idpf_psp_rx_process_skb(struct idpf_rx_queue *rxq,
					  struct sk_buff *skb, u16 rx_ptype)
{
	/* Only decapsulate the decrypted PSP packets (MAC, IPV6, UDP, PSP, TCP,
	 * PAY). psp_rx_ptype is IDPF_INVALID_PTYPE_ID if the CP didn't report
	 * the PSP RX ptype. It is set even if PSP offload is disabled, see
	 * idpf_psp_rx_ptype(): the packets are dropped then.
	 */
	if (likely(rx_ptype != rxq->psp_rx_ptype))
		return 0;

	return __idpf_psp_rx_process_skb(rxq, skb);
}

bool idpf_psp_is_rx_ptype(const struct virtchnl2_ptype *ptype);
void idpf_psp_set_rx_ptype(struct idpf_adapter *adapter, u16 ptype);

/**
 * idpf_psp_is_offload_rx - Check if a received packet was decrypted
 * @skb: the packet
 *
 * Return: true if the packet was decrypted and decapsulated, see
 * idpf_psp_rx_process_skb()
 */
static inline bool idpf_psp_is_offload_rx(const struct sk_buff *skb)
{
	return skb_ext_find(skb, SKB_EXT_PSP);
}

#else /* !CONFIG_INET_PSP */

static inline void idpf_psp_init(struct idpf_adapter *adapter) { }
static inline void idpf_psp_free(struct idpf_adapter *adapter) { }
static inline void idpf_psp_register(struct idpf_adapter *adapter) { }
static inline void idpf_psp_unregister(struct idpf_adapter *adapter) { }

static inline void
idpf_psp_recv_late_reply(struct idpf_adapter *adapter,
			 const struct libie_ctlq_msg *ctlq_msg) { }

static inline void
idpf_psp_rotation_event(struct idpf_adapter *adapter,
			const struct libie_ctlq_msg *ctlq_msg) { }

static inline void idpf_queue_psp_work(struct idpf_adapter *adapter) { }
static inline void idpf_cancel_psp_work(struct idpf_adapter *adapter) { }
static inline void idpf_psp_quiesce(struct idpf_adapter *adapter) { }

static inline bool idpf_psp_tx_skb_use(struct sk_buff *skb,
				       const struct idpf_psp_tx *psp)
{
	return true;
}

static inline void idpf_psp_tx_skb_done(const struct idpf_tx_queue *txq,
					struct sk_buff *skb) { }

static inline netdev_tx_t idpf_psp_tx_drop_skb(struct idpf_tx_queue *tx_q,
					       struct sk_buff *skb)
{
	return idpf_tx_drop_skb(tx_q, skb);
}

static inline bool idpf_psp_tx_key_in_use(struct sk_buff *skb,
					  const struct idpf_psp_tx_key *key)
{
	return false;
}

static inline enum idpf_psp_tx_verdict
idpf_psp_tx_prep(const struct idpf_vport *vport, struct idpf_tx_queue *tx_q,
		 struct sk_buff *skb, struct idpf_psp_tx *psp)
{
	return IDPF_PSP_TX_PLAIN;
}

static inline void
idpf_psp_tx_ctx_desc(union idpf_flex_tx_ctx_desc *desc,
		     const struct idpf_tx_offload_params *off, bool tso,
		     u32 saidx) { }

static inline bool idpf_psp_tx_encap(struct idpf_tx_queue *tx_q,
				     struct sk_buff *skb,
				     const struct idpf_psp_tx *psp)
{
	return false;
}

static inline int idpf_psp_rx_process_skb(struct idpf_rx_queue *rxq,
					  struct sk_buff *skb, u16 rx_ptype)
{
	return 0;
}

static inline bool idpf_psp_is_rx_ptype(const struct virtchnl2_ptype *ptype)
{
	return false;
}

static inline void idpf_psp_set_rx_ptype(struct idpf_adapter *adapter,
					 u16 ptype) { }

static inline bool idpf_psp_is_offload_rx(const struct sk_buff *skb)
{
	return false;
}

#endif /* CONFIG_INET_PSP */

extern struct dentry *idpf_debugfs_root;

#endif /* !_IDPF_PSP_H_ */
