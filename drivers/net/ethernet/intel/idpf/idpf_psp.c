// SPDX-License-Identifier: GPL-2.0-only

#include <linux/debugfs.h>
#include <net/psp.h>

#include "idpf_psp.h"
#include "idpf_psp_virtchnl.h"

/* Delay of the insert request timer after the request timeout */
#define IDPF_PSP_INSERT_TIMER_SLACK_MSEC	1000

/* Delay before the PSP work sends again a request that couldn't be sent */
#define IDPF_PSP_RETRY_MSEC		100

/* Maximum number of TX keys queued for insertion */
#define IDPF_PSP_INS_QUEUE_MAX		1024

/* Maximum number of packets queued per TX key until its SA index is known */
#define IDPF_PSP_TX_QUEUE_MAX		64

/* Bits of 26 bit SA indexes in the split-DMA fields of the context
 * descriptor, see idpf_psp_tx_ctx_desc()
 */
#define IDPF_PSP_SAIDX_PFNUM_S		21	/* bits 21-24 in PFNUM */
#define IDPF_PSP_SAIDX_HOST_S		25	/* bit 25 in HOST bit 0 */

/**
 * idpf_queue_psp_work - Queue the PSP work
 * @adapter: private data struct
 */
void idpf_queue_psp_work(struct idpf_adapter *adapter)
{
	if (adapter->psp.wq)
		mod_delayed_work(adapter->psp.wq, &adapter->psp.work, 0);
}

/**
 * idpf_retry_psp_work - Queue the PSP work after a request couldn't be sent
 * @adapter: private data struct
 *
 * The request is sent again after IDPF_PSP_RETRY_MSEC, unless the PSP work is
 * queued earlier.
 */
void idpf_retry_psp_work(struct idpf_adapter *adapter)
{
	if (adapter->psp.wq)
		queue_delayed_work(adapter->psp.wq, &adapter->psp.work,
				   msecs_to_jiffies(IDPF_PSP_RETRY_MSEC));
}

/**
 * idpf_cancel_psp_work - Cancel the PSP work and wait for it to finish
 * @adapter: private data struct
 */
void idpf_cancel_psp_work(struct idpf_adapter *adapter)
{
	if (adapter->psp.wq)
		cancel_delayed_work_sync(&adapter->psp.work);
}

static void idpf_psp_tx_drain(struct idpf_adapter *adapter);

/**
 * idpf_psp_work - Send the PSP key insertion and deletion requests
 * @work: work of struct idpf_adapter_psp
 *
 * Transmit the packets of the TX keys whose SA index became known, then send
 * at most one request of each kind. The work is queued again when there is
 * more to do, or after a delay when a request couldn't be sent.
 *
 * Only the insertion request is asynchronous. The deletion request is
 * synchronous: the next pass of the work waits for its reply.
 */
static void idpf_psp_work(struct work_struct *work)
{
	struct idpf_adapter *adapter = container_of(to_delayed_work(work),
						    struct idpf_adapter,
						    psp.work);

	/* The mailbox is initialized again on reset, and released on remove
	 * and shutdown, see idpf_psp_quiesce()
	 */
	if (idpf_is_reset_in_prog(adapter) ||
	    test_bit(IDPF_REMOVE_IN_PROG, adapter->flags))
		return;

	idpf_psp_tx_drain(adapter);
	idpf_send_insert_psp_keys(adapter);
	if (idpf_send_delete_psp_keys(adapter))
		idpf_queue_psp_work(adapter);
}

/**
 * idpf_psp_insert_timeout - Insert request timer
 * @t: insert_timer of struct idpf_adapter_psp
 *
 * libie times out asynchronous requests in the mailbox task, which only runs
 * when the CP sends a message in mailbox interrupt mode. Run it once the insert
 * request in flight timed out, so that a lost reply doesn't block the key
 * insertions.
 */
static void idpf_psp_insert_timeout(struct timer_list *t)
{
	struct idpf_adapter_psp *psp = timer_container_of(psp, t, insert_timer);
	struct idpf_adapter *adapter = container_of(psp, struct idpf_adapter,
						    psp);

	queue_delayed_work(adapter->mbx_wq, &adapter->mbx_task, 0);
}

/**
 * idpf_psp_insert_timer_arm - Start the insert request timer
 * @adapter: private data struct
 * @timeout_ms: timeout of the insert request
 */
void idpf_psp_insert_timer_arm(struct idpf_adapter *adapter, u32 timeout_ms)
{
	mod_timer(&adapter->psp.insert_timer,
		  jiffies + msecs_to_jiffies(timeout_ms +
					     IDPF_PSP_INSERT_TIMER_SLACK_MSEC));
}

/**
 * idpf_psp_negotiate_caps - Negotiate the crypto and PSP capabilities
 * @adapter: private data struct
 *
 * Query the crypto and PSP capabilities granted by the CP, check that they
 * cover what the driver implements and apply the negotiated values. Must only
 * be called if VIRTCHNL2_CAP_CRYPTO was negotiated.
 *
 * Return: 0 if PSP offload can be used, negative error code otherwise.
 */
static int idpf_psp_negotiate_caps(struct idpf_adapter *adapter)
{
	struct virtchnl2_crypto_get_caps crypto_caps = { };
	struct virtchnl2_psp_get_caps psp_caps = { };
	struct device *dev = &adapter->pdev->dev;
	u32 caps, sadb_entries;
	int err;

	err = idpf_send_get_crypto_caps(adapter, &crypto_caps);
	if (err)
		return err;

	if (!(le32_to_cpu(crypto_caps.crypto_caps) & VIRTCHNL2_CAP_CRYPTO_PSP)) {
		dev_notice(dev, "PSP crypto offload not granted by CP\n");
		return -EOPNOTSUPP;
	}

	if (crypto_caps.saidx_width != IDPF_PSP_SAIDX_WIDTH_21 &&
	    crypto_caps.saidx_width != IDPF_PSP_SAIDX_WIDTH_26) {
		dev_err(dev, "Unsupported PSP SA index width %u\n",
			crypto_caps.saidx_width);
		return -EOPNOTSUPP;
	}

	sadb_entries = le32_to_cpu(crypto_caps.num_sadb_entries);
	if (!sadb_entries) {
		dev_notice(dev, "No PSP SADB entries granted by CP\n");
		return -EOPNOTSUPP;
	}

	/* The SA indexes of all the SADB entries must fit in the width */
	if (sadb_entries > BIT(crypto_caps.saidx_width)) {
		dev_err(dev, "%u PSP SADB entries don't fit in %u bit SA indexes\n",
			sadb_entries, crypto_caps.saidx_width);
		return -EOPNOTSUPP;
	}

	err = idpf_send_get_psp_caps(adapter, &psp_caps);
	if (err)
		return err;

	/* The driver only allocates and inserts PSP version 0 keys */
	caps = le32_to_cpu(psp_caps.psp_caps);
	if (!(caps & VIRTCHNL2_CAP_PSP_PROTO_V0)) {
		dev_notice(dev, "PSP version 0 keys not granted by CP\n");
		return -EOPNOTSUPP;
	}

	adapter->psp.psp_caps = caps;
	adapter->psp.sadb_entries = sadb_entries;
	adapter->psp.saidx_width = crypto_caps.saidx_width;

	return 0;
}

/**
 * idpf_psp_debugfs_init - Expose the PSP counters in debugfs
 * @adapter: private data struct
 *
 * The counters are in /sys/kernel/debug/idpf/<PCI device>/psp/. They are reset
 * each time a core init enables PSP, see idpf_psp_init(), and keep their last
 * values while PSP is disabled.
 */
static void idpf_psp_debugfs_init(struct idpf_adapter *adapter)
{
	struct idpf_adapter_psp *psp = &adapter->psp;
	struct dentry *dir;

	dir = debugfs_create_dir(pci_name(adapter->pdev), idpf_debugfs_root);
	psp->debugfs = dir;
	dir = debugfs_create_dir("psp", dir);

	debugfs_create_u32("sadb_entries", 0444, dir, &psp->sadb_entries);
	debugfs_create_atomic_t("sadb_used", 0444, dir, &psp->sadb_used);
	debugfs_create_atomic_t("keys_allocated", 0444, dir,
				&psp->keys_allocated);
	debugfs_create_atomic_t("keys_inserted", 0444, dir,
				&psp->keys_inserted);
	debugfs_create_atomic_t("keys_removed", 0444, dir, &psp->keys_removed);
	debugfs_create_atomic_t("keys_lost", 0444, dir, &psp->keys_lost);
	debugfs_create_atomic_t("keys_refused", 0444, dir,
				&psp->keys_refused);
	debugfs_create_atomic_t("insert_errors", 0444, dir,
				&psp->insert_errors);
	debugfs_create_atomic_t("insert_late", 0444, dir, &psp->insert_late);
	debugfs_create_atomic_t("delete_retries", 0444, dir,
				&psp->del_retries);
	debugfs_create_atomic_t("delete_deferred", 0444, dir,
				&psp->del_deferred);
	debugfs_create_atomic_t("tx_drops", 0444, dir, &psp->tx_drops);
	debugfs_create_atomic_t("rx_drops", 0444, dir, &psp->rx_drops);
}

/**
 * idpf_psp_init - Initialize PSP offload
 * @adapter: private data struct
 *
 * Called on each core init, including after a hard reset: PSP offload is
 * negotiated again, the CP may grant different capabilities. PSP offload uses
 * the virtchnl2 crypto offload API: if VIRTCHNL2_CAP_CRYPTO was not granted,
 * the negotiation fails or the CP didn't report the PSP RX ptype, PSP stays
 * disabled for the adapter instead of failing the core init, see
 * idpf_is_psp_ena(). The RX ptypes are queried before, see
 * idpf_psp_set_rx_ptype().
 */
void idpf_psp_init(struct idpf_adapter *adapter)
{
	struct idpf_adapter_psp *psp = &adapter->psp;
	struct device *dev = &adapter->pdev->dev;
	int err;

	WRITE_ONCE(psp->enabled, false);

	if (!idpf_is_cap_ena(adapter, IDPF_OTHER_CAPS, VIRTCHNL2_CAP_CRYPTO)) {
		dev_notice(dev, "PSP disabled, crypto capability not granted\n");
		return;
	}

	err = idpf_psp_negotiate_caps(adapter);
	if (err) {
		dev_warn(dev, "PSP disabled, capability negotiation failed: %d\n",
			 err);
		return;
	}

	/* The decrypted packets would otherwise reach the stack as plain UDP */
	if (psp->rx_ptype == IDPF_INVALID_PTYPE_ID) {
		dev_warn(dev, "PSP disabled, PSP RX ptype not reported by CP\n");
		return;
	}

	/* Initialized the first time PSP is negotiated */
	if (!psp->initialized) {
		spin_lock_init(&psp->del_lock);
		INIT_LIST_HEAD(&psp->del_list);
		init_llist_head(&psp->del_ready);
		INIT_DELAYED_WORK(&psp->work, idpf_psp_work);
		spin_lock_init(&psp->insert_lock);
		timer_setup(&psp->insert_timer, idpf_psp_insert_timeout, 0);
		INIT_LIST_HEAD(&psp->ins_list);
		spin_lock_init(&psp->drain_lock);
		INIT_LIST_HEAD(&psp->drain_list);
		idpf_psp_debugfs_init(adapter);
		psp->initialized = true;
	}

	if (!psp->wq) {
		psp->wq = alloc_workqueue("%s-%s-psp",
					  WQ_UNBOUND | WQ_MEM_RECLAIM | WQ_SYSFS,
					  0, dev_driver_string(dev),
					  dev_name(dev));
		if (!psp->wq) {
			dev_warn(dev, "PSP disabled, failed to allocate the workqueue\n");
			return;
		}
	}

	/* Under del_lock: a late deletion reply may be handled meanwhile */
	spin_lock_bh(&psp->del_lock);
	psp->del_in_flight = false;
	psp->del_late = 0;
	psp->del_stopped = false;
	atomic_set(&psp->keys_removed, 0);
	atomic_set(&psp->keys_lost, 0);
	atomic_set(&psp->sadb_used, 0);
	spin_unlock_bh(&psp->del_lock);

	/* The next PSP device starts at generation 0, the master keys of the
	 * CP are learned again
	 */
	psp->generation = 0;
	psp->cp_gen_valid = false;
	psp->rx_gen[0].gen = IDPF_PSP_GEN_UNKNOWN;
	psp->rx_gen[1].gen = IDPF_PSP_GEN_UNKNOWN;

	/* Nor does it report the last statistics of the previous one */
	memset(&psp->stats, 0, sizeof(psp->stats));

	/* The counters cover the time since the core init */
	atomic_set(&psp->keys_allocated, 0);
	atomic_set(&psp->del_retries, 0);
	atomic_set(&psp->del_deferred, 0);
	atomic_set(&psp->keys_inserted, 0);
	atomic_set(&psp->insert_errors, 0);
	atomic_set(&psp->insert_late, 0);
	atomic_set(&psp->keys_refused, 0);
	atomic_set(&psp->tx_drops, 0);
	atomic_set(&psp->rx_drops, 0);

	WRITE_ONCE(psp->enabled, true);
}

/**
 * idpf_psp_quiesce - Stop the PSP work and drop the pending requests
 * @adapter: private data struct
 *
 * Called after libie_ctlq_xn_shutdown(), which discards the asynchronous
 * transactions without calling their response callback: the keys of the
 * insert request in flight are failed here. The SA indexes queued for deletion
 * are dropped, as the SADB is flushed by the reset or remove that follows, see
 * idpf_psp_queue_delete().
 *
 * The TX buffers were released before, when the netdevs were closed on a
 * reset, or the vports stopped on remove and shutdown: no packet holds a count
 * on a TX key anymore. The keys which the TX completion path handed to the PSP
 * work, see idpf_psp_tx_key_unuse(), are dropped as well.
 */
void idpf_psp_quiesce(struct idpf_adapter *adapter)
{
	struct idpf_adapter_psp *psp = &adapter->psp;
	struct idpf_psp_insert_req *req;
	struct idpf_psp_tx_key *key, *tmp;
	LIST_HEAD(keys);
	u32 i;

	if (!psp->wq)
		return;

	cancel_delayed_work_sync(&psp->work);
	timer_delete_sync(&psp->insert_timer);

	spin_lock_bh(&psp->insert_lock);
	req = psp->insert_req;
	psp->insert_req = NULL;
	list_splice_init(&psp->ins_list, &keys);
	WRITE_ONCE(psp->ins_queued, 0);
	spin_unlock_bh(&psp->insert_lock);

	if (req) {
		for (i = 0; i < req->num_keys; i++) {
			idpf_psp_tx_key_failed(adapter, req->keys[i]);
			idpf_psp_tx_key_put(req->keys[i]);
		}
		kfree(req);
	}

	list_for_each_entry_safe(key, tmp, &keys, ins_node) {
		list_del_init(&key->ins_node);
		idpf_psp_tx_key_failed(adapter, key);
		idpf_psp_tx_key_put(key);
	}

	/* The mailbox task can still queue deletions, e.g. of late insertions */
	spin_lock_bh(&psp->del_lock);
	psp->del_stopped = true;
	list_splice_init(&psp->del_list, &keys);
	spin_unlock_bh(&psp->del_lock);

	list_for_each_entry_safe(key, tmp, &keys, del_node) {
		list_del_init(&key->del_node);
		idpf_psp_tx_key_put(key);
	}

	/* Handed to the PSP work by the TX completion path, which is stopped */
	llist_for_each_entry_safe(key, tmp, llist_del_all(&psp->del_ready),
				  del_llnode)
		idpf_psp_tx_key_put(key);

	/* The keys are deleted when the PSP device is unregistered, which
	 * happens first, see idpf_init_hard_reset()
	 */
	spin_lock_bh(&psp->drain_lock);
	list_splice_init(&psp->drain_list, &keys);
	spin_unlock_bh(&psp->drain_lock);

	list_for_each_entry_safe(key, tmp, &keys, drain_node) {
		list_del_init(&key->drain_node);
		idpf_psp_tx_key_put(key);
	}
}

/**
 * idpf_psp_free - Release the PSP offload resources
 * @adapter: private data struct
 *
 * Called on remove, after idpf_vc_core_deinit(). The PSP device was
 * unregistered before.
 */
void idpf_psp_free(struct idpf_adapter *adapter)
{
	/* Created even if the workqueue couldn't be allocated */
	debugfs_remove_recursive(adapter->psp.debugfs);
	adapter->psp.debugfs = NULL;

	if (!adapter->psp.wq)
		return;

	idpf_psp_quiesce(adapter);
	destroy_workqueue(adapter->psp.wq);
	adapter->psp.wq = NULL;
}

/**
 * idpf_psp_tx_key_alloc - Allocate the state of a PSP TX key
 *
 * Return: the TX key with a reference, NULL if it couldn't be allocated.
 */
struct idpf_psp_tx_key *idpf_psp_tx_key_alloc(void)
{
	struct idpf_psp_tx_key *key;

	key = kzalloc_obj(*key);
	if (!key)
		return NULL;

	kref_init(&key->ref);
	spin_lock_init(&key->lock);
	key->idx = IDPF_PSP_IDX_IN_PROG;
	key->hw_idx = IDPF_PSP_IDX_NONE;
	INIT_LIST_HEAD(&key->del_node);
	INIT_LIST_HEAD(&key->ins_node);
	__skb_queue_head_init(&key->tx_queue);
	INIT_LIST_HEAD(&key->drain_node);

	return key;
}

/**
 * idpf_psp_tx_key_free - Free the state of a PSP TX key
 * @ref: reference count of the TX key
 */
static void idpf_psp_tx_key_free(struct kref *ref)
{
	struct idpf_psp_tx_key *key = container_of(ref, struct idpf_psp_tx_key,
						   ref);

	/* In case the key was never copied into an insert request */
	memzero_explicit(key->key, sizeof(key->key));
	/* The TX path may still read the SA index of the key */
	kfree_rcu(key, rcu);
}

/**
 * idpf_psp_tx_key_get - Get a reference on a PSP TX key
 * @key: the TX key
 */
void idpf_psp_tx_key_get(struct idpf_psp_tx_key *key)
{
	kref_get(&key->ref);
}

/**
 * idpf_psp_tx_key_put - Release a reference on a PSP TX key
 * @key: the TX key
 */
void idpf_psp_tx_key_put(struct idpf_psp_tx_key *key)
{
	kref_put(&key->ref, idpf_psp_tx_key_free);
}

/**
 * idpf_psp_queue_delete - Queue the deletion of the SA index of a TX key
 * @adapter: private data struct
 * @key: the TX key, whose hw_idx is the SA index to delete
 *
 * The deletion requests are sent by the PSP work, which releases the
 * reference taken on @key once the SA index was deleted, see
 * idpf_send_delete_psp_keys(). The SA index must have no user left, see
 * idpf_psp_tx_key_unuse(). No deletion is queued during a reset or remove, nor
 * once idpf_psp_quiesce() dropped the queued ones: the SADB is flushed by the
 * reset, and by the function reset on remove.
 */
void idpf_psp_queue_delete(struct idpf_adapter *adapter,
			   struct idpf_psp_tx_key *key)
{
	struct idpf_adapter_psp *psp = &adapter->psp;
	bool queued;

	if (idpf_is_reset_in_prog(adapter) ||
	    test_bit(IDPF_REMOVE_IN_PROG, adapter->flags))
		return;

	spin_lock_bh(&psp->del_lock);
	queued = !psp->del_stopped;
	if (queued) {
		idpf_psp_tx_key_get(key);
		list_add_tail(&key->del_node, &psp->del_list);
	}
	spin_unlock_bh(&psp->del_lock);

	if (queued)
		idpf_queue_psp_work(adapter);
}

/**
 * idpf_psp_tx_key_unuse - Drop the count of a packet on a TX key
 * @adapter: private data struct
 * @key: the TX key
 *
 * Documentation/networking/psp.rst requires the TX completions to be reported
 * to BQL in queue order, so that once BQL reached the mark which PSP core
 * waits for before it deletes a TX key, no earlier descriptor can still
 * reference the key. In flow scheduling mode (VIRTCHNL2_TXQ_SCHED_MODE_FLOW)
 * the buffers can be completed out of order: this doesn't hold, and the driver
 * doesn't rely on it.
 *
 * Instead, each packet which carries the SA index of a TX key holds a count
 * on the key (tx_users), from before its context descriptor is written until
 * its TX buffer is completed or released. The SA index is only deleted from
 * the SADB once the PSP association of the key and all these packets are
 * gone: no descriptor which references it can be outstanding when the
 * deletion is sent, whatever the order of the completions, which is the
 * purpose of the rule. PSP core is unchanged, and its grace period still
 * comes first. The device is assumed not to need the SA of a packet anymore
 * once it reported its completion, as PSP core assumes when it deletes the TX
 * key of a destroyed socket, whose packets were completed and freed.
 *
 * A count of zero is final, so the SA index is queued for deletion once, by
 * whoever drops the last count: idpf_psp_tx_key_del(), or a packet here. This
 * is the TX completion path, which netpoll may run with interrupts disabled,
 * while del_lock is taken with bottom halves disabled: the key is handed to
 * the PSP work on a lockless list, with the reference of the users, see
 * idpf_send_delete_psp_keys(). Not during a reset or remove, as in
 * idpf_psp_queue_delete().
 */
void idpf_psp_tx_key_unuse(struct idpf_adapter *adapter,
			   struct idpf_psp_tx_key *key)
{
	if (!refcount_dec_and_test(&key->tx_users))
		return;

	if (idpf_is_reset_in_prog(adapter) ||
	    test_bit(IDPF_REMOVE_IN_PROG, adapter->flags)) {
		idpf_psp_tx_key_put(key);
		return;
	}

	llist_add(&key->del_llnode, &adapter->psp.del_ready);
	idpf_queue_psp_work(adapter);
}

/**
 * idpf_psp_tx_purge - Drop the PSP packets of a list
 * @adapter: private data struct
 * @list: the packets
 */
static void idpf_psp_tx_purge(struct idpf_adapter *adapter,
			      struct sk_buff_head *list)
{
	struct sk_buff *skb;

	while ((skb = __skb_dequeue(list))) {
		atomic_inc(&adapter->psp.tx_drops);
		kfree_skb_reason(skb, SKB_DROP_REASON_PSP_OUTPUT);
	}
}

/**
 * idpf_psp_tx_drain_queue - Schedule the transmission of queued packets
 * @adapter: private data struct
 * @key: TX key whose SA index is known, with packets queued
 *
 * Called with @key->lock held. The SA index is published to the TX path once
 * the queued packets are transmitted, see idpf_psp_tx_drain_key(), so that
 * they aren't overtaken by later packets.
 */
static void idpf_psp_tx_drain_queue(struct idpf_adapter *adapter,
				    struct idpf_psp_tx_key *key)
{
	struct idpf_adapter_psp *psp = &adapter->psp;

	spin_lock_bh(&psp->drain_lock);
	if (list_empty(&key->drain_node)) {
		idpf_psp_tx_key_get(key);
		list_add_tail(&key->drain_node, &psp->drain_list);
	}
	spin_unlock_bh(&psp->drain_lock);

	idpf_queue_psp_work(adapter);
}

/**
 * idpf_psp_tx_drain_cancel - Take a deleted TX key off the drain list
 * @adapter: private data struct
 * @key: the TX key
 */
static void idpf_psp_tx_drain_cancel(struct idpf_adapter *adapter,
				     struct idpf_psp_tx_key *key)
{
	struct idpf_adapter_psp *psp = &adapter->psp;
	bool queued;

	spin_lock_bh(&psp->drain_lock);
	queued = !list_empty(&key->drain_node);
	list_del_init(&key->drain_node);
	spin_unlock_bh(&psp->drain_lock);

	if (queued)
		idpf_psp_tx_key_put(key);
}

/* Batches of queued packets transmitted before the SA index is published */
#define IDPF_PSP_TX_DRAIN_BATCHES	4

/**
 * idpf_psp_tx_drain_key - Transmit the queued packets of a TX key
 * @adapter: private data struct
 * @key: TX key taken off the drain list
 *
 * Transmit the packets queued until the SA index of the key was known, then
 * publish the SA index when the queue is empty: the packets transmitted
 * meanwhile are queued behind the drained ones. A socket which keeps the
 * queue busy must not hold the PSP work, which serves all the TX keys: the SA
 * index is published with the batch IDPF_PSP_TX_DRAIN_BATCHES at the latest,
 * the next packets of the socket may then overtake that batch. The packets
 * whose socket doesn't use the key anymore are dropped, see
 * idpf_psp_tx_key_in_use().
 */
static void idpf_psp_tx_drain_key(struct idpf_adapter *adapter,
				  struct idpf_psp_tx_key *key)
{
	struct idpf_psp_tx psp = {
		.key		= key,
		.spi		= key->spi,
		.version	= key->version,
		.queued		= true,
	};
	struct sk_buff_head batch;
	struct sk_buff *skb;
	bool last;
	u32 i;

	__skb_queue_head_init(&batch);

	for (i = 1; ; i++) {
		spin_lock_bh(&key->lock);
		/* Unless the key was deleted meanwhile, which purged the queue */
		if (key->idx != IDPF_PSP_IDX_IN_PROG) {
			spin_unlock_bh(&key->lock);
			return;
		}

		last = skb_queue_empty(&key->tx_queue) ||
		       i == IDPF_PSP_TX_DRAIN_BATCHES;
		if (last)
			WRITE_ONCE(key->idx, key->hw_idx);

		skb_queue_splice_init(&key->tx_queue, &batch);
		psp.saidx = key->hw_idx;
		spin_unlock_bh(&key->lock);

		while ((skb = __skb_dequeue(&batch))) {
			if (!idpf_tx_psp_xmit(skb, key, &psp))
				atomic_inc(&adapter->psp.tx_drops);
		}

		if (last)
			return;
	}
}

/**
 * idpf_psp_tx_drain - Transmit the packets of the TX keys of the drain list
 * @adapter: private data struct
 *
 * Called from the PSP work.
 */
static void idpf_psp_tx_drain(struct idpf_adapter *adapter)
{
	struct idpf_adapter_psp *psp = &adapter->psp;
	struct idpf_psp_tx_key *key;

	for (;;) {
		spin_lock_bh(&psp->drain_lock);
		key = list_first_entry_or_null(&psp->drain_list,
					       struct idpf_psp_tx_key,
					       drain_node);
		if (key)
			list_del_init(&key->drain_node);
		spin_unlock_bh(&psp->drain_lock);

		if (!key)
			return;

		idpf_psp_tx_drain_key(adapter, key);
		idpf_psp_tx_key_put(key);
	}
}

/**
 * idpf_psp_tx_key_inserted - Complete the insertion of a TX key
 * @adapter: private data struct
 * @key: TX key of an insert request
 * @saidx: SA index the key was inserted at, see idpf_psp_saidx_ok()
 *
 * Called from the insert response callback, must not sleep.
 */
void idpf_psp_tx_key_inserted(struct idpf_adapter *adapter,
			      struct idpf_psp_tx_key *key, u32 saidx)
{
	bool deleted;

	atomic_inc(&adapter->psp.keys_inserted);

	spin_lock_bh(&key->lock);
	key->hw_idx = saidx;
	deleted = key->idx == IDPF_PSP_IDX_DELETED;
	if (!deleted) {
		/* Packets were queued: use the SA index once they are sent */
		if (skb_queue_empty(&key->tx_queue))
			WRITE_ONCE(key->idx, saidx);
		else
			idpf_psp_tx_drain_queue(adapter, key);
	}
	spin_unlock_bh(&key->lock);

	/* The key was deleted while its insertion was pending */
	if (deleted)
		idpf_psp_queue_delete(adapter, key);
}

/**
 * idpf_psp_tx_key_failed - Fail the insertion of a TX key
 * @adapter: private data struct
 * @key: TX key of an insert request
 *
 * Called from the insert response callback, must not sleep.
 */
void idpf_psp_tx_key_failed(struct idpf_adapter *adapter,
			    struct idpf_psp_tx_key *key)
{
	struct sk_buff_head drop;

	__skb_queue_head_init(&drop);
	atomic_inc(&adapter->psp.insert_errors);
	/* The SADB entry reserved for the key wasn't used */
	atomic_dec(&adapter->psp.sadb_used);

	spin_lock_bh(&key->lock);
	if (key->idx == IDPF_PSP_IDX_IN_PROG)
		WRITE_ONCE(key->idx, IDPF_PSP_IDX_ERROR);
	skb_queue_splice_init(&key->tx_queue, &drop);
	spin_unlock_bh(&key->lock);

	idpf_psp_tx_purge(adapter, &drop);
}

/**
 * idpf_psp_sadb_full - Check if new PSP TX keys must be refused
 * @adapter: private data struct
 *
 * Return: true if the SADB or the insertion queue is full, false otherwise.
 */
static bool idpf_psp_sadb_full(struct idpf_adapter *adapter)
{
	/* sadb_entries fits in 26 bits, see idpf_psp_negotiate_caps() */
	return atomic_read(&adapter->psp.sadb_used) >=
	       (int)adapter->psp.sadb_entries ||
	       READ_ONCE(adapter->psp.ins_queued) >= IDPF_PSP_INS_QUEUE_MAX;
}

/**
 * idpf_psp_queue_insert - Queue a TX key for insertion into the SADB
 * @adapter: private data struct
 * @key: the TX key, with its SPI and key set
 *
 * Reserve a SADB entry for the key and queue it for insertion. The PSP work
 * inserts the queued keys, see idpf_send_insert_psp_keys(), and releases the
 * reference taken on @key once the insertion completed.
 *
 * Return: 0 on success, -ENOSPC if the SADB or the insertion queue is full.
 */
int idpf_psp_queue_insert(struct idpf_adapter *adapter,
			  struct idpf_psp_tx_key *key)
{
	struct idpf_adapter_psp *psp = &adapter->psp;

	spin_lock_bh(&psp->insert_lock);
	if (idpf_psp_sadb_full(adapter)) {
		spin_unlock_bh(&psp->insert_lock);
		atomic_inc(&psp->keys_refused);
		return -ENOSPC;
	}

	atomic_inc(&psp->sadb_used);
	idpf_psp_tx_key_get(key);
	list_add_tail(&key->ins_node, &psp->ins_list);
	WRITE_ONCE(psp->ins_queued, psp->ins_queued + 1);
	spin_unlock_bh(&psp->insert_lock);

	idpf_queue_psp_work(adapter);

	return 0;
}

/**
 * idpf_psp_assoc_key - Get the location of the TX key of a PSP association
 * @pas: the PSP association
 *
 * Return: the driver data of @pas, which holds a pointer to its TX key, see
 * idpf_psp_register().
 */
static struct idpf_psp_tx_key __rcu **idpf_psp_assoc_key(struct psp_assoc *pas)
{
	return (struct idpf_psp_tx_key __rcu **)pas->drv_data;
}

/**
 * idpf_psp_tx_key_in_use - Check if the socket of a packet still uses a TX key
 * @skb: packet queued until the SA index of @key was known
 * @key: the TX key
 *
 * PSP core deletes the TX key of an association replaced on its socket, e.g.
 * by a TX rekey, once the packets accounted in BQL when it was replaced are
 * completed. It relies on the packets which use a TX key being accounted in
 * BQL in the same RCU read-side critical section as the lookup of the
 * association of their socket: idpf_tx_start() runs with bottom halves
 * disabled. The queued packets are transmitted later, outside of it: look up
 * the association of their socket again, they must not be transmitted with
 * @key if the socket doesn't use it anymore.
 *
 * Called with the RCU read lock held, which is only released once the packet
 * is accounted in BQL, see idpf_tx_psp_xmit().
 *
 * Return: true if the socket of @skb still transmits with @key.
 */
bool idpf_psp_tx_key_in_use(struct sk_buff *skb,
			    const struct idpf_psp_tx_key *key)
{
	struct psp_assoc *pas = psp_skb_get_assoc_rcu(skb);

	return pas && rcu_access_pointer(*idpf_psp_assoc_key(pas)) == key;
}

/**
 * idpf_psp_tx_key_delete - Delete a TX key
 * @adapter: private data struct
 * @key: the TX key
 *
 * Mark the key deleted, so that the TX path drops its packets, and cancel its
 * insertion if it is still queued.
 *
 * Return: true if the key has an SA index, to delete from the SADB once it
 * has no user left, see idpf_psp_tx_key_del(). False if it has none, or none
 * yet: the SA index of an insertion in flight is deleted once it completes.
 */
static bool idpf_psp_tx_key_delete(struct idpf_adapter *adapter,
				   struct idpf_psp_tx_key *key)
{
	struct idpf_adapter_psp *psp = &adapter->psp;
	struct sk_buff_head drop;
	bool queued, inserted;

	__skb_queue_head_init(&drop);
	spin_lock_bh(&key->lock);
	WRITE_ONCE(key->idx, IDPF_PSP_IDX_DELETED);
	/* If the insertion is pending, its SA index is deleted once it
	 * completes, see idpf_psp_tx_key_inserted()
	 */
	inserted = idpf_psp_idx_valid(key->hw_idx);
	skb_queue_splice_init(&key->tx_queue, &drop);
	spin_unlock_bh(&key->lock);

	/* Cancel the insertion if the key is still queued for it. Marked
	 * deleted first: idpf_psp_insert_requeue() doesn't queue it again.
	 */
	spin_lock_bh(&psp->insert_lock);
	queued = !list_empty(&key->ins_node);
	if (queued) {
		list_del_init(&key->ins_node);
		WRITE_ONCE(psp->ins_queued, psp->ins_queued - 1);
	}
	spin_unlock_bh(&psp->insert_lock);

	if (queued) {
		atomic_dec(&psp->sadb_used);
		idpf_psp_tx_key_put(key);
	}

	idpf_psp_tx_drain_cancel(adapter, key);
	idpf_psp_tx_purge(adapter, &drop);

	return inserted;
}

/**
 * idpf_psp_tx_key_add - Add a PSP TX key
 * @psd: PSP device
 * @pas: PSP association of the key
 * @extack: netlink extended ack for error reporting
 *
 * Queue the TX key for insertion into the SADB and store its state in the
 * driver data of @pas. The SA index is used by the TX path once the insertion
 * completed, see idpf_psp_tx_key_inserted(), the packets transmitted before
 * are queued until then.
 *
 * Return: 0 on success, negative error code on failure.
 */
static int idpf_psp_tx_key_add(struct psp_dev *psd, struct psp_assoc *pas,
			       struct netlink_ext_ack *extack)
{
	struct idpf_adapter *adapter = idpf_netdev_to_adapter(psd->main_netdev);
	struct idpf_psp_tx_key *key;
	int err;

	/* Only version 0 keys are inserted, see idpf_psp_register() */
	if (psp_key_size(pas->version) != sizeof(key->key)) {
		NL_SET_ERR_MSG_MOD(extack, "Unsupported PSP version");
		return -EOPNOTSUPP;
	}

	key = idpf_psp_tx_key_alloc();
	if (!key)
		return -ENOMEM;

	key->spi = pas->tx.spi;
	key->version = pas->version;
	memcpy(key->key, pas->tx.key, sizeof(key->key));
	/* The association uses the SA index until idpf_psp_tx_key_del() */
	refcount_set(&key->tx_users, 1);

	err = idpf_psp_queue_insert(adapter, key);
	if (err) {
		NL_SET_ERR_MSG_MOD(extack, "PSP SADB full");
		idpf_psp_tx_key_put(key);
		return err;
	}

	/* The reference of the users of the SA index, see idpf_psp_tx_key_del() */
	rcu_assign_pointer(*idpf_psp_assoc_key(pas), key);

	return 0;
}

/**
 * idpf_psp_tx_key_del - Delete a PSP TX key
 * @psd: PSP device
 * @pas: PSP association of the key
 */
static void idpf_psp_tx_key_del(struct psp_dev *psd, struct psp_assoc *pas)
{
	struct idpf_adapter *adapter = idpf_netdev_to_adapter(psd->main_netdev);
	struct idpf_psp_tx_key __rcu **slot = idpf_psp_assoc_key(pas);
	struct idpf_psp_tx_key *key;
	bool inserted;

	key = rcu_dereference_protected(*slot, lockdep_is_held(&psd->lock));
	if (!key)
		return;

	/* The TX path may still see the key, it is freed after an RCU grace
	 * period, see idpf_psp_tx_key_free()
	 */
	RCU_INIT_POINTER(*slot, NULL);

	inserted = idpf_psp_tx_key_delete(adapter, key);

	/* Packets in the TX rings still use the SA index, e.g. the device
	 * completed later packets first: the last one queues it for deletion,
	 * see idpf_psp_tx_key_unuse()
	 */
	if (!refcount_dec_and_test(&key->tx_users)) {
		atomic_inc(&adapter->psp.del_deferred);
		return;
	}

	if (inserted)
		idpf_psp_queue_delete(adapter, key);
	/* The reference of the users of the SA index */
	idpf_psp_tx_key_put(key);
}

/**
 * idpf_psp_tx_drop - Drop a PSP packet in idpf_tx_start()
 * @adapter: private data struct
 * @tx_q: TX queue of the packet
 * @skb: the packet
 *
 * Unlike idpf_tx_drop_skb(), report the drop reason and leave the tail to
 * idpf_tx_start(), which writes it for IDPF_PSP_TX_CONSUMED.
 *
 * Return: IDPF_PSP_TX_CONSUMED.
 */
static enum idpf_psp_tx_verdict
idpf_psp_tx_drop(struct idpf_adapter *adapter, struct idpf_tx_queue *tx_q,
		 struct sk_buff *skb)
{
	atomic_inc(&adapter->psp.tx_drops);
	u64_stats_update_begin(&tx_q->stats_sync);
	u64_stats_inc(&tx_q->q_stats.skb_drops);
	u64_stats_update_end(&tx_q->stats_sync);
	kfree_skb_reason(skb, SKB_DROP_REASON_PSP_OUTPUT);

	return IDPF_PSP_TX_CONSUMED;
}

/**
 * idpf_psp_tx_drop_skb - Drop a PSP packet in idpf_tx_splitq_frame()
 * @tx_q: TX queue of the packet
 * @skb: the packet
 *
 * Like idpf_tx_drop_skb(), with the PSP drop reason and counter, see
 * idpf_psp_tx_drop().
 *
 * Return: NETDEV_TX_OK.
 */
netdev_tx_t idpf_psp_tx_drop_skb(struct idpf_tx_queue *tx_q,
				 struct sk_buff *skb)
{
	idpf_psp_tx_drop(idpf_netdev_to_adapter(tx_q->netdev), tx_q, skb);
	idpf_tx_buf_hw_update(tx_q, tx_q->next_to_use, false);

	return NETDEV_TX_OK;
}

/**
 * idpf_psp_tx_queue_skb - Queue a PSP packet until its SA index is known
 * @adapter: private data struct
 * @tx_q: TX queue of the packet
 * @key: TX key of the packet
 * @skb: the packet
 * @psp: PSP parameters of the packet
 *
 * A queued packet remains owned by its socket, which keeps its PSP
 * association. It is only accounted in BQL when it is transmitted, if its
 * socket still uses @key then, see idpf_psp_tx_key_in_use().
 *
 * Return: IDPF_PSP_TX_SEND with the SA index in @psp if it was published
 * meanwhile, IDPF_PSP_TX_CONSUMED if the packet was queued or dropped.
 */
static enum idpf_psp_tx_verdict
idpf_psp_tx_queue_skb(struct idpf_adapter *adapter, struct idpf_tx_queue *tx_q,
		      struct idpf_psp_tx_key *key, struct sk_buff *skb,
		      struct idpf_psp_tx *psp)
{
	u32 idx;

	spin_lock_bh(&key->lock);
	idx = key->idx;
	if (idpf_psp_idx_valid(idx)) {
		spin_unlock_bh(&key->lock);
		psp->saidx = idx;

		return IDPF_PSP_TX_SEND;
	}

	if (idx == IDPF_PSP_IDX_IN_PROG &&
	    skb_queue_len(&key->tx_queue) < IDPF_PSP_TX_QUEUE_MAX) {
		__skb_queue_tail(&key->tx_queue, skb);
		spin_unlock_bh(&key->lock);

		return IDPF_PSP_TX_CONSUMED;
	}
	spin_unlock_bh(&key->lock);

	/* The queue is full, the insertion failed or the key was deleted */
	return idpf_psp_tx_drop(adapter, tx_q, skb);
}

/**
 * __idpf_psp_tx_prep - Get the PSP parameters of a TX packet
 * @vport: vport the packet is transmitted on
 * @tx_q: TX queue of the packet
 * @skb: the packet
 * @pas: PSP association of the packet
 * @psp: filled with the PSP parameters of the packet
 *
 * Called from idpf_tx_start() with the RCU read lock held, see
 * idpf_psp_tx_prep().
 *
 * Return: IDPF_PSP_TX_SEND if the packet can be transmitted with @psp,
 * IDPF_PSP_TX_CONSUMED if it was queued until the SA index of its TX key is
 * known, or dropped.
 */
enum idpf_psp_tx_verdict
__idpf_psp_tx_prep(const struct idpf_vport *vport, struct idpf_tx_queue *tx_q,
		   struct sk_buff *skb, struct psp_assoc *pas,
		   struct idpf_psp_tx *psp)
{
	struct idpf_psp_tx_key *key;
	u32 idx;

	/* PSP dev-assoc lets any netdev use a PSP device: only the
	 * associations of the PSP device registered for this netdev have a TX
	 * key of the adapter as driver data, see idpf_psp_register()
	 */
	if (unlikely(pas->psd->main_netdev != vport->netdev))
		goto drop;

	/* Only the splitq TX path encrypts, see idpf_psp_register() */
	if (unlikely(!idpf_is_queue_model_split(vport->dflt_qv_rsrc.txq_model)))
		goto drop;

	psp->spi = pas->tx.spi;
	psp->version = pas->version;

	key = rcu_dereference(*idpf_psp_assoc_key(pas));
	if (unlikely(!key))
		goto drop;

	psp->key = key;

	/* Read the SA index once, it can be published concurrently */
	idx = READ_ONCE(key->idx);
	if (likely(idpf_psp_idx_valid(idx))) {
		psp->saidx = idx;

		return IDPF_PSP_TX_SEND;
	}

	return idpf_psp_tx_queue_skb(vport->adapter, tx_q, key, skb, psp);

drop:
	return idpf_psp_tx_drop(vport->adapter, tx_q, skb);
}

/**
 * idpf_psp_tx_ctx_desc - Build the context descriptor of a PSP packet
 * @desc: the context descriptor
 * @off: offload parameters of the packet, see idpf_tso()
 * @tso: whether the packet uses TSO
 * @saidx: SA index of the TX key of the packet
 *
 * PSP packets use the TX native "with SA with Host offload" TSO context
 * descriptor (DTYPE 9), with or without TSO. Its split-DMA fields (FTYPE,
 * FNUM, PFNUM and HOST) are 0, a 0 FTYPE is FTYPE_VF, except for the bits of 26
 * bit SA indexes: SA index bits 21 to 24 are in the PFNUM field and bit 25 in
 * bit 0 of the HOST field.
 */
void idpf_psp_tx_ctx_desc(union idpf_flex_tx_ctx_desc *desc,
			  const struct idpf_tx_offload_params *off, bool tso,
			  u32 saidx)
{
	struct idpf_flex_tx_hs_ctx_desc *ctx = (void *)desc;
	u64 qw1 = IDPF_TX_DESC_DTYPE_FLEX_HOSTSPLIT_SA_TSO_CTX;
	u32 host_fnum_tlen = 0;

	static_assert(sizeof(*ctx) == sizeof(*desc));

	memset(ctx, 0, sizeof(*ctx));

	if (tso) {
		qw1 |= IDPF_TX_FLEX_CTX_DESC_CMD_TSO;
		host_fnum_tlen = off->tso_len & IDPF_TXD_FLEX_CTX_TLEN_M;
		ctx->qw0.tso.ftype_mss_rt =
			cpu_to_le16(off->mss & IDPF_TXD_FLEX_CTX_MSS_RT_M);
		ctx->qw0.tso.hdr_len = off->tso_hdr_len;
	}

	/* Parser tag 1, for the benefit of the FXP */
	ctx->qw0.tso.ptag = 1;

	host_fnum_tlen |= ((saidx >> IDPF_PSP_SAIDX_HOST_S) & 1) <<
			  IDPF_TXD_FLEX_CTX_HOST_S;
	ctx->qw0.tso.host_fnum_tlen = cpu_to_le32(host_fnum_tlen);

	qw1 |= ((u64)(saidx & IDPF_TXD_FLEX_CTX_QW1_SAIDX_M) <<
		IDPF_TXD_FLEX_CTX_QW1_SAIDX_S) |
	       ((u64)((saidx >> IDPF_PSP_SAIDX_PFNUM_S) &
		      IDPF_TXD_FLEX_CTX_QW1_PFNUM_M) <<
		IDPF_TXD_FLEX_CTX_QW1_PFNUM_S) |
	       IDPF_TXD_FLEX_CTX_QW1_SAIDX_VALID;
	ctx->qw1_cmd_dtype = cpu_to_le64(qw1);
}

/**
 * idpf_psp_tx_encap - Add the UDP and PSP headers to a PSP packet
 * @tx_q: TX queue of the packet
 * @skb: the packet
 * @psp: PSP parameters of the packet
 *
 * Called once the TX resources of the packet are reserved, so that a packet
 * that is requeued after NETDEV_TX_BUSY isn't encapsulated twice. The HW
 * encrypts the packet and appends the ICV.
 *
 * Return: true on success, false if the packet must be dropped.
 */
bool idpf_psp_tx_encap(struct idpf_tx_queue *tx_q, struct sk_buff *skb,
		       const struct idpf_psp_tx *psp)
{
	if (likely(psp_dev_encapsulate(sock_net(skb->sk), skb, psp->spi,
				       psp->version, 0)))
		return true;

	atomic_inc(&idpf_netdev_to_adapter(tx_q->netdev)->psp.tx_drops);

	return false;
}

/**
 * idpf_psp_set_config - Set the PSP device configuration
 * @psd: PSP device
 * @conf: new configuration
 * @extack: netlink extended ack for error reporting
 *
 * The configuration is applied by the PSP core. The CP has no command to
 * enable or disable the PSP RX processing: the HW decrypts the PSP packets
 * whatever the configuration, so the RX datapath must drop them while no PSP
 * version is enabled, instead of delivering them as plain UDP.
 * See idpf_psp_rx_process_skb().
 *
 * Return: 0.
 */
static int idpf_psp_set_config(struct psp_dev *psd, struct psp_dev_config *conf,
			       struct netlink_ext_ack *extack)
{
	return 0;
}

/**
 * idpf_psp_gen_sync - Make the PSP device generation follow the CP
 * @adapter: private data struct
 * @psd: PSP device, locked
 * @cp_gen: master key generation reported by the CP
 *
 * The CP owns the two master keys which derive the RX keys. It rotates them
 * when the PSP device asks, see idpf_psp_key_rotate(), and on its own: a
 * function may not even be allowed to ask. It reports the generation of the
 * master key with each RX key, and the new one in its reply to a rotation
 * request.
 *
 * The PSP device generation advances when the master key generation of the CP
 * does, so that the generation which the PSP core gives to an association
 * identifies the master key of its RX key, whoever rotated the master keys.
 * It advances by one whatever the number of rotations of the CP: the PSP core
 * only compares generations, and a multiple of the 7 bit range of the PSP
 * device generation must not look like no rotation.
 *
 * The CP then holds the master keys @cp_gen and @cp_gen - 1. The entry of an
 * older master key in rx_gen is invalidated: its associations must not match
 * the packets of its key phase, which a newer master key decrypts now, see
 * idpf_psp_rx_process_skb().
 *
 * Return: true if the PSP device generation advanced.
 */
static bool idpf_psp_gen_sync(struct idpf_adapter *adapter,
			      struct psp_dev *psd, u32 cp_gen)
{
	struct idpf_adapter_psp *psp = &adapter->psp;
	struct idpf_psp_rx_gen *rx_gen;
	u32 i;

	lockdep_assert_held(&psd->lock);

	if (!psp->cp_gen_valid) {
		psp->cp_gen = cp_gen;
		psp->cp_gen_valid = true;
		return false;
	}

	/* Not newer, e.g. an RX key of the master key already known */
	if ((s32)(cp_gen - psp->cp_gen) <= 0)
		return false;

	psp->cp_gen = cp_gen;
	psp->generation = (psp->generation + 1) & PSP_GEN_VALID_MASK;
	psd->generation = psp->generation;

	for (i = 0; i < ARRAY_SIZE(psp->rx_gen); i++) {
		rx_gen = &psp->rx_gen[i];
		if (rx_gen->gen != IDPF_PSP_GEN_UNKNOWN &&
		    cp_gen - rx_gen->cp_gen > 1)
			WRITE_ONCE(rx_gen->gen, IDPF_PSP_GEN_UNKNOWN);
	}

	return true;
}

/**
 * idpf_psp_rx_spi_alloc - Allocate a PSP RX SPI and key
 * @psd: PSP device
 * @version: PSP version
 * @key: filled with the allocated SPI and key
 * @extack: netlink extended ack for error reporting
 *
 * Allocate one RX key with a synchronous VIRTCHNL2_OP_PSP_ALLOCATE_KEYS
 * request.
 *
 * The PSP core gave the generation of the PSP device to the association
 * before calling this op. If the CP rotated the master keys on its own since
 * the last RX key, that generation isn't the one of the master key of the new
 * RX key, whose packets would be dropped: fail with -EAGAIN. The generation of
 * the PSP device was updated, so the next allocation succeeds.
 * An RX key of a master key older than the one already known is refused.
 *
 * Return: 0 on success, negative error code on failure.
 */
static int idpf_psp_rx_spi_alloc(struct psp_dev *psd, u32 version,
				 struct psp_key_parsed *key,
				 struct netlink_ext_ack *extack)
{
	struct idpf_adapter *adapter = idpf_netdev_to_adapter(psd->main_netdev);
	struct idpf_psp_rx_gen *rx_gen;
	struct idpf_psp_rx_key rx_key;
	u8 gen = psd->generation;
	bool phase;
	int err;

	/* Only version 0 keys are allocated, see idpf_psp_register() */
	if (psp_key_size(version) != sizeof(rx_key.key)) {
		NL_SET_ERR_MSG_MOD(extack, "Unsupported PSP version");
		return -EOPNOTSUPP;
	}

	err = idpf_send_allocate_psp_key(adapter, &rx_key);
	if (err) {
		NL_SET_ERR_MSG_MOD(extack, "Failed to allocate RX SPI and key");
		return err;
	}

	idpf_psp_gen_sync(adapter, psd, rx_key.generation);
	if (rx_key.generation != adapter->psp.cp_gen) {
		memzero_explicit(&rx_key, sizeof(rx_key));
		NL_SET_ERR_MSG_MOD(extack, "PSP RX key of a stale master key");
		return -EIO;
	}

	/* The key phase bit of an SPI selects one of the two master keys of
	 * the CP, a rotation replaces the older one. Record the generation of
	 * the associations of the master key: the RX path reports it for the
	 * packets of the key phase, see idpf_psp_rx_process_skb(). Before the
	 * check below: the associations of the master key that it replaced
	 * stop matching even if the allocation isn't tried again. The entry of
	 * the other key phase was invalidated by idpf_psp_gen_sync() if its
	 * master key was replaced as well.
	 */
	phase = !!(rx_key.spi & cpu_to_be32(PSP_SPI_KEY_PHASE));
	rx_gen = &adapter->psp.rx_gen[phase];
	if (rx_gen->gen == IDPF_PSP_GEN_UNKNOWN ||
	    rx_gen->cp_gen != rx_key.generation) {
		rx_gen->cp_gen = rx_key.generation;
		WRITE_ONCE(rx_gen->gen, psd->generation);
	}

	if (psd->generation != gen) {
		memzero_explicit(&rx_key, sizeof(rx_key));
		NL_SET_ERR_MSG_MOD(extack, "PSP master keys rotated by CP, try again");
		return -EAGAIN;
	}

	key->spi = rx_key.spi;
	memcpy(key->key, rx_key.key, sizeof(rx_key.key));
	memzero_explicit(&rx_key, sizeof(rx_key));

	return 0;
}

/**
 * idpf_psp_key_rotate - Rotate the PSP master keys
 * @psd: PSP device
 * @extack: netlink extended ack for error reporting
 *
 * The PSP core suggests the next generation before calling this op. The
 * generation follows the master key generation of the CP instead, see
 * idpf_psp_gen_sync(). The rotation fails if the CP doesn't report a newer
 * master key generation than the one already known.
 *
 * If the request fails, the generation doesn't change. If it timed out, the CP
 * may still have rotated: the outcome is logged, see
 * idpf_psp_recv_late_reply(), and a rotation is handled as one that the CP did
 * on its own, see idpf_psp_rx_spi_alloc().
 *
 * Return: 0 on success, negative error code on failure.
 */
static int idpf_psp_key_rotate(struct psp_dev *psd,
			       struct netlink_ext_ack *extack)
{
	struct idpf_adapter *adapter = idpf_netdev_to_adapter(psd->main_netdev);
	struct idpf_adapter_psp *psp = &adapter->psp;
	bool known = psp->cp_gen_valid;
	u8 gen = psp->generation;
	u32 cp_gen;
	int err;

	psd->generation = gen;

	err = idpf_psp_rotation_request(adapter, &cp_gen);
	if (err) {
		if (err == -EOPNOTSUPP)
			NL_SET_ERR_MSG_MOD(extack, "PSP key rotation request not granted by CP");
		else
			NL_SET_ERR_MSG_MOD(extack, "PSP key rotation request failed");

		return err;
	}

	if (idpf_psp_gen_sync(adapter, psd, cp_gen))
		return 0;

	if (known) {
		NL_SET_ERR_MSG_MOD(extack, "PSP master key generation not advanced by CP");
		return -EIO;
	}

	/* The first master key generation that the CP reported, no RX key
	 * was allocated before: the rotation still starts a new generation
	 */
	psp->generation = (gen + 1) & PSP_GEN_VALID_MASK;
	psd->generation = psp->generation;

	return 0;
}

/**
 * idpf_psp_get_stats - Get the PSP device statistics
 * @psd: PSP device
 * @stats: statistics to fill in
 *
 * Read the PSP statistics with VIRTCHNL2_OP_GET_PSP_STATS. The
 * last statistics read are reported if they can't be read, e.g. during reset.
 * The CP only reports device-wide counters: they cover the PSP packets of the
 * whole device, not only the ones of this function.
 */
static void idpf_psp_get_stats(struct psp_dev *psd, struct psp_dev_stats *stats)
{
	struct idpf_adapter *adapter = idpf_netdev_to_adapter(psd->main_netdev);
	struct idpf_psp_dev_stats *cur = &adapter->psp.stats;
	struct virtchnl2_psp_global_stats_response resp;
	u32 supported;

	if (!idpf_send_get_psp_stats(adapter, &resp)) {
		supported = le32_to_cpu(resp.supported_stats);

		if (supported & VIRTCHNL2_PSP_STAT_COMMON) {
			const struct virtchnl2_psp_common_stats *cs =
				&resp.common_stats;

			cur->rx_packets = le64_to_cpu(cs->rx_decrypted_packets);
			cur->rx_bytes = le64_to_cpu(cs->rx_decrypted_bytes);
			cur->rx_auth_fail = le32_to_cpu(cs->rx_auth_failures);
			/* PSP spec: rx_error counts length/framing errors,
			 * rx_bad miscellaneous errors.
			 */
			cur->rx_error = le32_to_cpu(cs->rx_bad_packets);
			cur->rx_bad = le32_to_cpu(cs->rx_misc_errors);
			cur->tx_packets = le64_to_cpu(cs->tx_encrypted_packets);
			cur->tx_bytes = le64_to_cpu(cs->tx_encrypted_bytes);
			cur->tx_error = (u64)le32_to_cpu(cs->tx_misc_errors) +
					le32_to_cpu(cs->tx_bad_packets);
		}

		/* The stat groups are supported independently */
		if (supported & VIRTCHNL2_PSP_STAT_ADDON)
			cur->tx_inv_sa =
				le32_to_cpu(resp.addon_stats.tx_inv_sa_packets);
	}

	stats->rx_packets = cur->rx_packets;
	stats->rx_bytes = cur->rx_bytes;
	stats->rx_auth_fail = cur->rx_auth_fail;
	stats->rx_error = cur->rx_error;
	stats->rx_bad = cur->rx_bad;
	stats->tx_packets = cur->tx_packets;
	stats->tx_bytes = cur->tx_bytes;
	stats->tx_error = cur->tx_error + cur->tx_inv_sa;
}

/* PSP device operations, see idpf_psp_register() */
static struct psp_dev_ops idpf_psp_ops = {
	.set_config	= idpf_psp_set_config,
	.rx_spi_alloc	= idpf_psp_rx_spi_alloc,
	.tx_key_add	= idpf_psp_tx_key_add,
	.tx_key_del	= idpf_psp_tx_key_del,
	.key_rotate	= idpf_psp_key_rotate,
	.get_stats	= idpf_psp_get_stats,
};

/**
 * idpf_psp_register - Register the PSP device
 * @adapter: private data struct
 *
 * Register the PSP device of the first netdev if PSP offload was negotiated
 * and the netdev is registered.
 * Only the splitq TX path encrypts PSP packets: the PSP device is only
 * registered if vport 0 uses the splitq queue model.
 * The driver installs TX keys in the SADB: PSP core requires the netdev to be
 * "ops locked", see idpf_cfg_netdev(), and psp_dev_create() to be called
 * without the netdev instance lock.
 * Called from the virtchnl event task, see idpf_init_hard_reset().
 */
void idpf_psp_register(struct idpf_adapter *adapter)
{
	struct device *dev = &adapter->pdev->dev;
	struct idpf_vport *vport;
	struct psp_dev *psd;

	if (!idpf_is_psp_ena(adapter) || adapter->psp.psp_dev)
		return;

	if (!adapter->max_vports || !adapter->netdevs[0] ||
	    !test_bit(IDPF_VPORT_REG_NETDEV, adapter->vport_config[0]->flags))
		return;

	vport = adapter->vports[0];
	if (!vport) {
		dev_notice(dev, "PSP disabled, vport 0 not created\n");
		return;
	}

	if (!idpf_is_queue_model_split(vport->dflt_qv_rsrc.txq_model) ||
	    !idpf_is_queue_model_split(vport->dflt_qv_rsrc.rxq_model)) {
		dev_notice(dev, "PSP disabled, vport 0 doesn't use the splitq queue model\n");
		return;
	}

	/* The driver data of an association holds a pointer to its TX key */
	adapter->psp.caps.assoc_drv_spc = sizeof(struct idpf_psp_tx_key *);
	/* The driver only allocates and inserts PSP version 0 keys */
	adapter->psp.caps.versions = BIT(PSP_VERSION_HDR0_AES_GCM_128);

	psd = psp_dev_create(adapter->netdevs[0], &idpf_psp_ops,
			     &adapter->psp.caps, NULL);
	if (IS_ERR(psd)) {
		dev_err(dev, "PSP failed to register: %pe\n", psd);
		return;
	}

	adapter->psp.psp_dev = psd;
	dev_info(dev, "PSP Netlink device registered successfully: id=%u\n",
		 psd->id);
}

/**
 * idpf_psp_unregister - Unregister the PSP device
 * @adapter: private data struct
 *
 * The PSP core deletes the TX keys of all the associations, see
 * idpf_psp_tx_key_del(), without waiting for the TX descriptors that may use
 * them: called once the netdev of the PSP device is closed, on a hard reset,
 * or unregistered, before it is freed, and without the netdev instance lock.
 *
 * Also called before the mailbox is torn down, on a hard reset: the PSP core
 * only calls the PSP device ops while the PSP device is registered and with
 * the PSP device lock held, which psp_dev_unregister() takes, so it waits for
 * an op in progress and no op runs afterwards. This is also why the ops don't
 * check idpf_is_psp_ena(): the PSP device is only registered once PSP was
 * negotiated, and unregistered before the next negotiation.
 */
void idpf_psp_unregister(struct idpf_adapter *adapter)
{
	struct psp_dev *psd = adapter->psp.psp_dev;

	if (!psd)
		return;

	psp_dev_unregister(psd);
	adapter->psp.psp_dev = NULL;

	/* The PSP work may still transmit the packets it took off a TX key
	 * before the key was deleted: wait for it, as the netdev may be freed
	 * next
	 */
	idpf_cancel_psp_work(adapter);
}

/**
 * __idpf_psp_rx_process_skb - Decapsulate a packet with the PSP RX ptype
 * @rxq: RX queue the packet was received on
 * @skb: received packet, skb->data points to the network header
 *
 * Remove the UDP and PSP headers of a packet decrypted by the HW with
 * psp_dev_rcv(), which also attaches the PSP extension of the PSP device of
 * the netdev. The packet is dropped unless its PSP version is enabled: the HW
 * decrypts it anyway, it must not be delivered as plain UDP. It is also
 * dropped if the netdev has no PSP device of its own.
 *
 * Return: 0 on success, negative error code if the packet must be dropped.
 */
int __idpf_psp_rx_process_skb(struct idpf_rx_queue *rxq, struct sk_buff *skb)
{
	struct idpf_vport *vport = rxq->q_vector->vport;
	struct idpf_adapter_psp *psp = &vport->adapter->psp;
	struct psp_skb_ext *pse;
	struct psp_dev *psd;
	u32 versions = 0;
	u16 dev_id;
	int err;
	u8 gen;

	/* PSP dev-assoc lets any netdev use a PSP device: only report the PSP
	 * device registered for this netdev, see idpf_psp_register()
	 */
	rcu_read_lock();
	psd = rcu_dereference(vport->netdev->psp_dev);
	if (psd && psd->main_netdev == vport->netdev)
		versions = READ_ONCE(psd->config.versions);
	if (!versions) {
		rcu_read_unlock();
		goto drop;
	}
	dev_id = psd->id;
	rcu_read_unlock();

	/* psp_dev_rcv() expects skb->data at the MAC header, which
	 * eth_type_trans() already pulled. The ICV was removed by the HW.
	 */
	skb_push(skb, ETH_HLEN);
	skb->mac_len = ETH_HLEN;
	err = psp_dev_rcv(skb, dev_id, IDPF_PSP_GEN_UNKNOWN, false);
	if (!err) {
		/* psp_dev_rcv() moved the MAC header over the removed headers */
		skb_reset_mac_header(skb);
		skb->decrypted = 1;

		/* The RX descriptor doesn't tell which master key decrypted
		 * the packet, the packet does: the key phase bit of its SPI
		 * selected it. Report the generation of the associations of
		 * that master key, see idpf_psp_rx_spi_alloc().
		 */
		pse = skb_ext_find(skb, SKB_EXT_PSP);
		gen = READ_ONCE(psp->rx_gen[!!(pse->spi &
					       cpu_to_be32(PSP_SPI_KEY_PHASE))].gen);
		if (gen == IDPF_PSP_GEN_UNKNOWN ||
		    !(versions & BIT(pse->version)))
			err = -EINVAL;
		pse->generation = gen;
	}
	skb_pull(skb, ETH_HLEN);

	if (!err)
		return 0;

drop:
	atomic_inc(&psp->rx_drops);

	return -EINVAL;
}
