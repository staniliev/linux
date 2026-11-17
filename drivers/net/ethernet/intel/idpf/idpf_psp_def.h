/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef _IDPF_PSP_DEF_H_
#define _IDPF_PSP_DEF_H_

#include <linux/kref.h>
#include <linux/list.h>
#include <linux/llist.h>
#include <linux/refcount.h>
#include <linux/skbuff.h>
#include <linux/spinlock.h>
#include <linux/timer.h>
#include <linux/workqueue.h>
#include <linux/net/intel/virtchnl2.h>
#include <net/psp.h>

#include "idpf_psp_virtchnl_def.h"

/* SA index widths supported by the driver, negotiated per adapter with
 * VIRTCHNL2_OP_CRYPTO_GET_CAPS, see idpf_psp_negotiate_caps().
 */
#define IDPF_PSP_SAIDX_WIDTH_21		21
#define IDPF_PSP_SAIDX_WIDTH_26		26

/* Largest SA index the driver supports. The SA indexes the CP returns are
 * checked against the width negotiated for the adapter before they are used,
 * see idpf_psp_saidx_ok().
 */
#define IDPF_PSP_IDX_MAX		(BIT(IDPF_PSP_SAIDX_WIDTH_26) - 1)
/* States of a TX key without a usable SA index, see struct idpf_psp_tx_key */
#define IDPF_PSP_IDX_NONE		(U32_MAX - 3)	/* no SA index */
#define IDPF_PSP_IDX_IN_PROG		(U32_MAX - 2)	/* insertion pending */
#define IDPF_PSP_IDX_ERROR		(U32_MAX - 1)	/* insertion failed */
#define IDPF_PSP_IDX_DELETED		U32_MAX		/* key deleted */

/**
 * struct idpf_psp_tx_key - State of a PSP TX key
 * @ref: reference count, held by the users of the SA index, see @tx_users,
 *	 and by the lists and the insert request the key is on
 * @tx_users: users of the SA index: the PSP association, until it deletes
 *	      the key, and each packet handed to a TX ring, until its TX
 *	      buffer is completed or released. The SA index is only queued for
 *	      deletion from the SADB once it has no user left, see
 *	      idpf_psp_tx_key_unuse(). 0 if the key has no PSP association.
 * @lock: protects @idx and @hw_idx updates, and @tx_queue
 * @idx: SA index the TX path uses, or IDPF_PSP_IDX_IN_PROG,
 *	 IDPF_PSP_IDX_ERROR or IDPF_PSP_IDX_DELETED. Read without @lock.
 * @hw_idx: SA index of the key in the SADB, IDPF_PSP_IDX_NONE if it has none
 * @spi: SPI of the key
 * @version: PSP version of the key
 * @key: the key, wiped once copied into the insert request
 * @ins_node: entry in the insert queue, see idpf_psp_queue_insert()
 * @del_node: entry in the delete queue, see idpf_psp_queue_delete()
 * @del_llnode: entry in the list of the TX keys ready for the delete queue,
 *		see idpf_psp_tx_key_unuse(). A key is never on both.
 * @del_single: delete @hw_idx in a request of its own, after a request that
 *		failed
 * @tx_queue: packets waiting for the SA index, see idpf_psp_tx_queue_skb()
 * @drain_node: entry in the drain list, see idpf_psp_tx_drain()
 * @rcu: for freeing the key after the RCU readers of the TX path
 */
struct idpf_psp_tx_key {
	struct kref ref;
	refcount_t tx_users;
	spinlock_t lock;		/* protects the SA indexes and tx_queue */
	u32 idx;
	u32 hw_idx;
	__be32 spi;
	u8 version;
	u8 key[VIRTCHNL2_PSP_KEY_SIZE_V0];
	struct list_head ins_node;
	union {
		struct list_head del_node;
		struct llist_node del_llnode;
	};
	bool del_single;
	struct sk_buff_head tx_queue;
	struct list_head drain_node;
	struct rcu_head rcu;
};

/**
 * struct idpf_psp_insert_req - VIRTCHNL2_OP_PSP_INSERT_KEYS request
 * @adapter: adapter the request was sent for
 * @num_keys: number of keys in the request
 * @keys: keys of the request in request order, with a reference each
 *
 * The request is the context of the response callback: it binds the response
 * to the keys it was sent for, see idpf_psp_insert_keys_cb().
 */
struct idpf_psp_insert_req {
	struct idpf_adapter *adapter;
	u32 num_keys;
	struct idpf_psp_tx_key *keys[] __counted_by(num_keys);
};

/**
 * struct idpf_psp_tx - PSP parameters of a TX packet
 * @key: the TX key
 * @saidx: SA index of the TX key
 * @spi: SPI of the TX key
 * @version: PSP version of the association
 * @queued: sent by the PSP work, see idpf_psp_tx_drain_key()
 */
struct idpf_psp_tx {
	struct idpf_psp_tx_key *key;
	u32 saidx;
	__be32 spi;
	u8 version;
	bool queued;
};

/**
 * struct idpf_psp_tx_cb - PSP state of a packet in a TX ring
 * @key: TX key whose SA index the packet uses, NULL if it isn't a PSP packet
 *
 * In skb->cb of the packets marked decrypted, which the driver owns once the
 * packet can't be requeued anymore, until its TX buffer is completed or
 * released: the TX buffer has no room for a pointer. See
 * idpf_psp_tx_skb_use().
 */
struct idpf_psp_tx_cb {
	struct idpf_psp_tx_key *key;
};

static_assert(sizeof(struct idpf_psp_tx_cb) <=
	      sizeof_field(struct sk_buff, cb));

#define IDPF_PSP_TX_CB(skb)	((struct idpf_psp_tx_cb *)(skb)->cb)

/**
 * enum idpf_psp_tx_verdict - What to do with a TX packet, see
 * idpf_psp_tx_prep()
 * @IDPF_PSP_TX_PLAIN: not a PSP packet
 * @IDPF_PSP_TX_SEND: PSP packet with a valid SA index
 * @IDPF_PSP_TX_CONSUMED: PSP packet queued until its SA index is known, or
 *			  dropped
 */
enum idpf_psp_tx_verdict {
	IDPF_PSP_TX_PLAIN,
	IDPF_PSP_TX_SEND,
	IDPF_PSP_TX_CONSUMED,
};

/**
 * struct idpf_psp_rx_key - PSP RX key allocated by the CP
 * @spi: SPI of the key
 * @generation: generation of the master key of the CP that derives the key
 * @key: the key
 */
struct idpf_psp_rx_key {
	__be32 spi;
	u32 generation;
	u8 key[VIRTCHNL2_PSP_KEY_SIZE_V0];
};

/* PSP device generation of a key phase whose master key isn't known */
#define IDPF_PSP_GEN_UNKNOWN		0xff

/**
 * struct idpf_psp_rx_gen - Master key of a key phase of the SPIs
 * @cp_gen: generation of the master key of the CP
 * @gen: PSP device generation of the associations whose RX key the master
 *	 key derives, IDPF_PSP_GEN_UNKNOWN if no RX key of the current master
 *	 key of the key phase was allocated
 *
 * The key phase bit of an SPI selects one of the two master keys of the CP,
 * see idpf_psp_rx_spi_alloc() and idpf_psp_rx_process_skb().
 */
struct idpf_psp_rx_gen {
	u32 cp_gen;
	u8 gen;
};

/**
 * struct idpf_adapter_psp - PSP offload state of an adapter
 * @enabled: PSP was negotiated with the CP in the last core init, see
 *	     idpf_is_psp_ena()
 * @sadb_entries: SADB size granted by VIRTCHNL2_OP_CRYPTO_GET_CAPS
 * @saidx_width: SA index width granted by VIRTCHNL2_OP_CRYPTO_GET_CAPS
 * @psp_caps: PSP capabilities granted by VIRTCHNL2_OP_PSP_GET_CAPS, see
 *	      enum virtchnl2_psp_caps
 * @vport_id: ID of adapter->vports[0] for the PSP requests. A copy, as the
 *	      requests are sent without vport_ctrl_lock, while a soft reset
 *	      rewrites the vport and a hard reset frees it. Set in
 *	      idpf_vport_alloc().
 * @generation: PSP device generation. A copy, as the PSP core overwrites the
 *		one of the PSP device before a key rotation.
 * @cp_gen: master key generation of the CP that @generation stands for, see
 *	    idpf_psp_gen_sync()
 * @cp_gen_valid: @cp_gen is set. The three are protected by the PSP device
 *		  lock.
 * @rx_gen: master key of each key phase of the SPIs, protected by the PSP
 *	    device lock. The RX path reads the generations without it.
 * @stats: last PSP device statistics read with
 *	   VIRTCHNL2_OP_GET_PSP_STATS, protected by the PSP device
 *	   lock, see idpf_psp_get_stats()
 * @initialized: the locks and lists below were initialized, the first time
 *		 PSP was negotiated
 * @del_lock: protects @del_list, @del_in_flight, @del_late and @del_stopped
 * @del_list: TX keys whose SA index is queued for deletion
 * @del_ready: TX keys whose SA index lost its last user in the TX completion
 *	       path, which can't take @del_lock: the PSP work moves them to
 *	       @del_list, see idpf_send_delete_psp_keys()
 * @del_in_flight: a deletion request is in flight, see
 *		   idpf_send_delete_psp_keys()
 * @del_late: SA indexes reported deleted by late replies received while
 *	      @del_in_flight, beyond the ones counted as lost, see
 *	      idpf_psp_recv_late_reply()
 * @del_stopped: no deletion is queued, from idpf_psp_quiesce() until the next
 *		 core init
 * @wq: workqueue of @work
 * @work: sends the insertion and deletion requests
 * @insert_lock: protects @insert_req, @ins_list and @ins_queued
 * @insert_req: the VIRTCHNL2_OP_PSP_INSERT_KEYS request in flight, if any
 * @insert_timer: makes the mailbox task time out a lost insert request,
 *		  see idpf_psp_insert_timeout()
 * @ins_list: TX keys queued for insertion
 * @ins_queued: number of keys in @ins_list
 * @sadb_used: SADB entries used, or reserved by keys queued for insertion
 * @drain_lock: protects @drain_list
 * @drain_list: TX keys with packets to transmit before their SA index can be
 *		used, see idpf_psp_tx_drain()
 * @rx_ptype: splitq ptype of decrypted PSP RX packets reported by
 *	      VIRTCHNL2_OP_GET_PTYPE_INFO, IDPF_INVALID_PTYPE_ID if there is
 *	      none, see idpf_psp_set_rx_ptype()
 * @keys_allocated: RX keys allocated
 * @keys_inserted: TX keys inserted into the SADB
 * @insert_errors: TX keys whose insertion failed
 * @insert_late: SA indexes of late insertion replies, queued for deletion
 * @keys_removed: SA indexes deleted
 * @keys_lost: SA indexes that couldn't be deleted
 * @del_retries: SA indexes retried after a failed deletion request
 * @del_deferred: TX keys deleted while packets in the TX rings used their SA
 *		  index, see idpf_psp_tx_key_del()
 * @keys_refused: TX keys refused, SADB or insertion queue full
 * @tx_drops: PSP packets dropped on transmit
 * @rx_drops: decrypted PSP packets dropped on receive
 * @debugfs: debugfs directory of the counters, see idpf_psp_debugfs_init()
 * @psp_dev: the PSP device, see idpf_psp_register()
 * @caps: capabilities of @psp_dev
 */
struct idpf_adapter_psp {
	bool enabled;
	u32 sadb_entries;
	u8 saidx_width;
	u32 psp_caps;
	u32 vport_id;
	u8 generation;
	u32 cp_gen;
	bool cp_gen_valid;
	struct idpf_psp_rx_gen rx_gen[2];
	struct idpf_psp_dev_stats {
		u64 rx_packets;
		u64 rx_bytes;
		u64 rx_auth_fail;
		u64 rx_error;
		u64 rx_bad;
		u64 tx_packets;
		u64 tx_bytes;
		u64 tx_error;
		u64 tx_inv_sa;
	} stats;
	bool initialized;
	spinlock_t del_lock;		/* protects the deletions */
	struct list_head del_list;
	struct llist_head del_ready;
	bool del_in_flight;
	u32 del_late;
	bool del_stopped;
	struct workqueue_struct *wq;
	struct delayed_work work;
	spinlock_t insert_lock;		/* protects the insertions */
	struct idpf_psp_insert_req *insert_req;
	struct timer_list insert_timer;
	struct list_head ins_list;
	u32 ins_queued;
	atomic_t sadb_used;
	spinlock_t drain_lock;		/* protects drain_list */
	struct list_head drain_list;
	u16 rx_ptype;
	atomic_t keys_allocated;
	atomic_t keys_inserted;
	atomic_t insert_errors;
	atomic_t insert_late;
	atomic_t keys_removed;
	atomic_t keys_lost;
	atomic_t del_retries;
	atomic_t del_deferred;
	atomic_t keys_refused;
	atomic_t tx_drops;
	atomic_t rx_drops;
	struct dentry *debugfs;
	struct psp_dev *psp_dev;
	struct psp_dev_caps caps;
};

#endif /* !_IDPF_PSP_DEF_H_ */
