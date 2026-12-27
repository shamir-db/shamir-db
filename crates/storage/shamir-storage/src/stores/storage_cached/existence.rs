//! `CachedStore::get_many_existence` override (#2726): ordered existence
//! probes over the full-mirror cache, same sticky-failure, epoch-capture
//! and owner-barrier discipline as `get`.

use super::owner_health::storage_err;
use super::{CachedStore, Command};
use crate::error::DbResult;
use crate::types::RecordKey;

/// Mirror hits (including pending `Async` writes, already in the mirror)
/// answer directly; misses fall back to ONE batched
/// `inner.get_many_existence` call. Results are aligned to `keys`,
/// truncated at (and including) the first error. The owner barrier is one
/// `Fill { value: None }` command: it publishes nothing, no-ops on a
/// stale epoch capture, and fails with the sticky failure (see `get`).
pub(super) async fn get_many_existence(
    store: &CachedStore,
    keys: Vec<RecordKey>,
) -> Vec<DbResult<bool>> {
    if keys.is_empty() {
        return Vec::new();
    }
    // Trusted read: refuse terminally-failed stores outright.
    if let Some(msg) = store.sticky_failure() {
        return vec![Err(storage_err(msg))];
    }
    // Capture the epoch BEFORE the mirror probe and the inner probe.
    let captured = store.epoch.load(std::sync::atomic::Ordering::Acquire);

    let mut out = Vec::with_capacity(keys.len());
    let mut miss_slots: Vec<usize> = Vec::new();
    let mut miss_keys: Vec<RecordKey> = Vec::new();
    for key in &keys {
        if store.cache.peek_with(key, |_, _| ()).is_some() {
            out.push(Ok(true));
        } else {
            miss_slots.push(out.len());
            miss_keys.push(key.clone());
            out.push(Ok(false)); // placeholder, resolved below
        }
    }
    // Health re-check after the (lock-free) mirror probes: fail closed.
    if let Some(msg) = store.sticky_failure() {
        return vec![Err(storage_err(msg))];
    }
    if miss_keys.is_empty() {
        return out;
    }

    // ONE batched inner probe on the misses.
    let barrier_key = miss_keys[0].clone();
    let inner_results = store.inner.get_many_existence(miss_keys).await;
    for (slot, res) in miss_slots.iter().copied().zip(inner_results) {
        let failed = res.is_err();
        out[slot] = res;
        if failed {
            // Truncate at (and including) the error item: no later warm
            // hit or placeholder escapes.
            out.truncate(slot + 1);
            if slot == miss_slots[0] {
                return out;
            }
            break;
        }
    }

    // Owner barrier (publishes nothing).
    if let Err(e) = store
        .command(|reply| Command::Fill {
            epoch: captured,
            key: barrier_key,
            value: None,
            reply,
        })
        .await
    {
        out.truncate(miss_slots[0]);
        out.push(Err(e));
    }
    out
}
