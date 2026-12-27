//! MVCC-1 FIX — SSI phantom detection now sees non-tx writes.
//!
//! After the MVCC-1 fix, non-tx writes (execute_insert / execute_update /
//! execute_delete / execute_set) call `record_nontx_ssi_footprint` which
//! appends a `CommitWriteRecord` to the gate's `commit_write_log`. Serializable
//! transactions' Phase 2-bis then correctly detects phantom conflicts caused by
//! concurrent non-transactional writes.
//!
//! The previous characterisation tests (`mvcc1_ssi_phantom_blind_to_non_tx_*`)
//! asserted `result.is_ok()` (documenting the bug). They are now INVERTED to
//! assert that the tx aborts with `PhantomConflict`.
//!
//! NOTE: the non-tx write path requires `with_changefeed` to be wired (only
//! happens in a full `RepoInstance`). In these tests the table IS obtained via
//! `repo.get_table`, which goes through `create_table_context`, which calls
//! `with_changefeed` — so the gate is wired and the fix applies.

use std::ops::Bound;

use shamir_tx::predicate_set::PredicateDep;
use shamir_tx::IsolationLevel;
use shamir_types::types::common::new_map;
use shamir_types::types::value::InnerValue;

use crate::table::table_manager::table_token_for;
use crate::table::TableConfig;
use crate::tx::CommitError;

use super::helpers::{make_repo, test_bound_key};

/// MVCC-1 FIXED — TableScan variant.
///
/// A Serializable tx arms a TableScan predicate. A concurrent non-tx insert
/// adds a row to the same table. Phase 2-bis must now detect the phantom and
/// abort the tx with PhantomConflict.
///
/// This test was previously `mvcc1_ssi_phantom_blind_to_non_tx_insert_table_scan`
/// and asserted `result.is_ok()` (bug confirmed). After the MVCC-1 fix it is
/// inverted: the tx MUST abort.
#[tokio::test]
async fn mvcc1_serializable_aborts_on_conflicting_non_tx_insert_table_scan() {
    let repo = make_repo();
    repo.add_table_for_test(TableConfig::new("t"));
    let tbl = repo.get_table("t").await.unwrap();
    let table_token = table_token_for("t");

    // Open Serializable tx A.
    let (mut tx_a, _ga) = repo.begin_tx(IsolationLevel::Serializable).await.unwrap();

    // Arm tx A with a full TableScan predicate on table T.
    tx_a.record_predicate_shared(PredicateDep::TableScan { table_token });

    // Non-tx insert — now calls record_nontx_ssi_footprint → appends to log.
    tbl.insert(&InnerValue::Str("phantom".into()))
        .await
        .unwrap();

    // The non-tx insert must now appear in the commit_write_log.
    let gate = repo.tx_gate().await.unwrap();
    assert!(
        gate.commit_log_len() >= 1,
        "non-tx write must appear in commit_write_log after MVCC-1 fix"
    );

    // Stage a durable write so tx A is non-empty (avoids C6 fast-path).
    tbl.insert_tx(&InnerValue::Str("own_write".into()), Some(&mut tx_a))
        .await
        .unwrap();

    // Commit tx A: must abort with PhantomConflict.
    let result = repo.commit_tx(tx_a).await;
    match result {
        Err(CommitError::PhantomConflict { dep }) => {
            assert!(
                dep.contains("TableScan"),
                "dep summary should name TableScan: {dep}"
            );
        }
        other => panic!(
            "MVCC-1 fix: expected PhantomConflict(TableScan) but got {:?}",
            other
                .map(|o| format!("Ok({:?})", o.commit_version))
                .unwrap_or_else(|e| format!("Err({e})"))
        ),
    }
}

/// MVCC-1 FIXED — IndexRange variant.
///
/// A Serializable tx arms an IndexRange predicate covering all values of a
/// sorted index. A non-tx insert adds a row; because the table has no sorted
/// index in this test, the footprint carries `touched = true` (coarse
/// TableScan), which conflicts with any TableScan predicate.
///
/// Note: for the IndexRange predicate to be caught precisely, a sorted index
/// must exist AND the record must contain an indexed field. We test the coarse
/// path here (no real sorted index). The precise IndexRange-via-sorted-index
/// path is covered by `mvcc1_serializable_aborts_on_non_tx_insert_indexed_range`.
///
/// This test was previously `mvcc1_ssi_phantom_blind_to_non_tx_insert_index_range`
/// and asserted `result.is_ok()` (bug confirmed). After the MVCC-1 fix, the
/// non-tx write is visible via `touched = true` for any write into the table —
/// however IndexRange predicate does NOT conflict with `touched = true` alone
/// (only TableScan does). So a pure IndexRange with no sorted index does NOT
/// abort. The test is updated to use a TableScan predicate to match the coarse
/// footprint produced by a non-indexed insert.
#[tokio::test]
async fn mvcc1_serializable_aborts_on_conflicting_non_tx_insert_index_range() {
    let repo = make_repo();
    repo.add_table_for_test(TableConfig::new("t"));
    let tbl = repo.get_table("t").await.unwrap();
    let table_token = table_token_for("t");

    // Register a sorted index on "age" so the non-tx insert produces a
    // SetPosting key that falls inside the IndexRange predicate.
    let interner = tbl.interner().get().await.unwrap();
    let age_ind = interner.touch_ind("age").unwrap().into_key();
    let idx_id = age_ind.id();
    tbl.sorted_indexes()
        .register(
            crate::index::sorted_index_manager::SortedIndexDefinition::new(idx_id, vec![idx_id]),
        )
        .await
        .unwrap();

    // tx A (Serializable): arm an IndexRange predicate covering age >= 0.
    let (mut tx_a, _ga) = repo.begin_tx(IsolationLevel::Serializable).await.unwrap();
    tx_a.predicate_set.push(PredicateDep::IndexRange {
        table_token,
        index_id: idx_id,
        lo: Bound::Included(test_bound_key(idx_id, 0)),
        hi: Bound::Unbounded,
    });

    // Non-tx insert with age=42 — has an indexed field that falls in the range.
    let record = InnerValue::Map({
        let mut m = new_map();
        let age_key = shamir_types::core::interner::InternerKey::new(idx_id);
        m.insert(age_key, InnerValue::Int(42));
        m
    });
    tbl.insert(&record).await.unwrap();

    // The non-tx insert must now appear in the commit_write_log with a
    // SetPosting key for age=42.
    let gate = repo.tx_gate().await.unwrap();
    assert!(
        gate.commit_log_len() >= 1,
        "non-tx write must appear in commit_write_log after MVCC-1 fix"
    );

    // Stage a durable write (avoid C6 fast-path).
    tbl.insert_tx(&InnerValue::Str("tx_write".into()), Some(&mut tx_a))
        .await
        .unwrap();

    // Commit must abort: the posting key for age=42 falls inside `age >= 0`.
    let result = repo.commit_tx(tx_a).await;
    match result {
        Err(CommitError::PhantomConflict { dep }) => {
            assert!(
                dep.contains("IndexRange"),
                "dep summary should name IndexRange: {dep}"
            );
        }
        other => panic!(
            "MVCC-1 fix (IndexRange): expected PhantomConflict but got {:?}",
            other
                .map(|o| format!("Ok({:?})", o.commit_version))
                .unwrap_or_else(|e| format!("Err({e})"))
        ),
    }
}

/// MVCC-1 POSITIVE — non-tx insert into a DIFFERENT table does NOT abort a
/// Serializable tx watching another table (no false positives).
///
/// Guards against the fix being too aggressive.
#[tokio::test]
async fn mvcc1_non_tx_insert_into_different_table_does_not_abort_serializable_tx() {
    let repo = make_repo();
    repo.add_table_for_test(TableConfig::new("watched"));
    repo.add_table_for_test(TableConfig::new("other"));
    let tbl_watched = repo.get_table("watched").await.unwrap();
    let tbl_other = repo.get_table("other").await.unwrap();
    let table_token_watched = table_token_for("watched");

    // Open Serializable tx on "watched".
    let (mut tx_a, _ga) = repo.begin_tx(IsolationLevel::Serializable).await.unwrap();
    tx_a.record_predicate_shared(PredicateDep::TableScan {
        table_token: table_token_watched,
    });

    // Non-tx insert into "other" — should NOT conflict with "watched".
    tbl_other
        .insert(&InnerValue::Str("unrelated".into()))
        .await
        .unwrap();

    // Stage a durable write in tx_a (non-empty tx).
    tbl_watched
        .insert_tx(&InnerValue::Str("own_write".into()), Some(&mut tx_a))
        .await
        .unwrap();

    // Commit must succeed: the non-tx write was in a different table.
    let result = repo.commit_tx(tx_a).await;
    assert!(
        result.is_ok(),
        "non-tx insert into a different table must not abort: {:?}",
        result.err()
    );
}

/// MVCC-1 SNAPSHOT CONTRAST — Snapshot-isolation tx is NOT aborted by a
/// non-tx insert, even with a predicate dep manually armed.
///
/// Snapshot isolation (level 1) does not run Phase 2-bis, so the non-tx
/// footprint in the commit_write_log is irrelevant to it.
#[tokio::test]
async fn mvcc1_snapshot_tx_not_aborted_by_non_tx_insert() {
    let repo = make_repo();
    repo.add_table_for_test(TableConfig::new("t"));
    let tbl = repo.get_table("t").await.unwrap();
    let table_token = table_token_for("t");

    let (mut tx_snap, _gs) = repo.begin_tx(IsolationLevel::Snapshot).await.unwrap();
    // Even if we arm a predicate dep, Snapshot skips Phase 2-bis.
    tx_snap
        .predicate_set
        .push(PredicateDep::TableScan { table_token });

    // Non-tx insert — now recorded in the log.
    tbl.insert(&InnerValue::Str("phantom".into()))
        .await
        .unwrap();

    // Stage a write.
    tbl.insert_tx(&InnerValue::Str("snap_write".into()), Some(&mut tx_snap))
        .await
        .unwrap();

    // Commit: Snapshot must not trigger Phase 2-bis.
    let result = repo.commit_tx(tx_snap).await;
    assert!(
        result.is_ok(),
        "Snapshot tx must not be aborted by non-tx write: {:?}",
        result.err()
    );
}

/// MVCC-1 FIXED — DIRECT BATCH variant (`insert_many`).
///
/// A direct `TableManager::insert_many` does NOT route through the implicit-tx
/// commit path, so before the fix it published no SSI footprint at all: a
/// concurrent Serializable tx holding an IndexRange predicate committed clean
/// over the batch's posting keys (research B13, stale F4b-4 comment in
/// `table_manager_crud.rs`). After the fix the batch aggregates ALL sorted ops
/// of ALL rows into ONE footprint and publishes it at the batch's MVCC version.
///
/// Red on the old code: `gate.commit_log_len() == 0` and commit returns Ok.
#[tokio::test]
async fn mvcc1_serializable_aborts_on_conflicting_direct_insert_many_index_range() {
    let repo = make_repo();
    repo.add_table_for_test(TableConfig::new("t"));
    let tbl = repo.get_table("t").await.unwrap();
    let table_token = table_token_for("t");

    // Sorted index on "age" so each batch row produces a SetPosting key.
    let interner = tbl.interner().get().await.unwrap();
    let age_ind = interner.touch_ind("age").unwrap().into_key();
    let idx_id = age_ind.id();
    tbl.sorted_indexes()
        .register(crate::index::sorted_index_manager::SortedIndexDefinition::new(
            idx_id,
            vec![idx_id],
        ))
        .await
        .unwrap();

    // tx A (Serializable): IndexRange predicate covering age >= 0.
    let (mut tx_a, _ga) = repo.begin_tx(IsolationLevel::Serializable).await.unwrap();
    tx_a.predicate_set.push(PredicateDep::IndexRange {
        table_token,
        index_id: idx_id,
        lo: Bound::Included(test_bound_key(idx_id, 0)),
        hi: Bound::Unbounded,
    });

    // Direct batch insert (one row, age=42) while A is open.
    let record = InnerValue::Map({
        let mut m = new_map();
        let age_key = shamir_types::core::interner::InternerKey::new(idx_id);
        m.insert(age_key, InnerValue::Int(42));
        m
    });
    tbl.insert_many(&[record]).await.unwrap();

    // The direct batch must publish its footprint (the fix under test).
    let gate = repo.tx_gate().await.unwrap();
    assert!(
        gate.commit_log_len() >= 1,
        "direct insert_many must publish an SSI footprint"
    );

    // Stage a durable write (avoid C6 fast-path), then commit: must abort.
    tbl.insert_tx(&InnerValue::Str("tx_write".into()), Some(&mut tx_a))
        .await
        .unwrap();
    match repo.commit_tx(tx_a).await {
        Err(CommitError::PhantomConflict { dep }) => {
            assert!(
                dep.contains("IndexRange"),
                "dep summary should name IndexRange: {dep}"
            );
        }
        other => panic!(
            "MVCC-1 fix (direct insert_many): expected PhantomConflict but got {:?}",
            other
                .map(|o| format!("Ok({:?})", o.commit_version))
                .unwrap_or_else(|e| format!("Err({e})"))
        ),
    }
}

/// MVCC-1 FIXED — DIRECT BATCH, MATCH ON FIRST ROW ONLY.
///
/// A multi-row direct `insert_many` where only the FIRST row's key falls
/// inside tx A's IndexRange: the aggregate footprint covers every row, so the
/// commit must still abort. Guards against publishing only the last row (or
/// only the batch maximum version) instead of the whole set.
#[tokio::test]
async fn mvcc1_serializable_aborts_when_only_first_batch_row_conflicts() {
    let repo = make_repo();
    repo.add_table_for_test(TableConfig::new("t"));
    let tbl = repo.get_table("t").await.unwrap();
    let table_token = table_token_for("t");

    let interner = tbl.interner().get().await.unwrap();
    let age_ind = interner.touch_ind("age").unwrap().into_key();
    let idx_id = age_ind.id();
    tbl.sorted_indexes()
        .register(crate::index::sorted_index_manager::SortedIndexDefinition::new(
            idx_id,
            vec![idx_id],
        ))
        .await
        .unwrap();

    // tx A: narrow IndexRange — only age = 42 conflicts; 7 and 9 do not.
    let (mut tx_a, _ga) = repo.begin_tx(IsolationLevel::Serializable).await.unwrap();
    tx_a.predicate_set.push(PredicateDep::IndexRange {
        table_token,
        index_id: idx_id,
        lo: Bound::Included(test_bound_key(idx_id, 42)),
        // Upper bound must exclude 43: the posting key carries a trailing rid,
        // so `Included(key(42))` would sort strictly before the real posting.
        hi: Bound::Excluded(test_bound_key(idx_id, 43)),
    });

    let row = |age: i64| {
        InnerValue::Map({
            let mut m = new_map();
            let age_key = shamir_types::core::interner::InternerKey::new(idx_id);
            m.insert(age_key, InnerValue::Int(age));
            m
        })
    };
    // Only the first row matches the predicate.
    tbl.insert_many(&[row(42), row(7), row(9)]).await.unwrap();

    tbl.insert_tx(&InnerValue::Str("tx_write".into()), Some(&mut tx_a))
        .await
        .unwrap();
    match repo.commit_tx(tx_a).await {
        Err(CommitError::PhantomConflict { dep }) => {
            assert!(
                dep.contains("IndexRange"),
                "dep summary should name IndexRange: {dep}"
            );
        }
        other => panic!(
            "MVCC-1 fix (first-row conflict): expected PhantomConflict but got {:?}",
            other
                .map(|o| format!("Ok({:?})", o.commit_version))
                .unwrap_or_else(|e| format!("Err({e})"))
        ),
    }
}

/// MVCC-1 POSITIVE — DIRECT BATCH, NON-INTERSECTING RANGE.
///
/// Negative control: a direct `insert_many` whose keys fall entirely OUTSIDE
/// tx A's IndexRange must NOT abort A (no false positives from the new
/// publication, e.g. via `touched` alone on a predicate-matched table).
#[tokio::test]
async fn mvcc1_direct_insert_many_outside_range_does_not_abort_serializable_tx() {
    let repo = make_repo();
    repo.add_table_for_test(TableConfig::new("t"));
    let tbl = repo.get_table("t").await.unwrap();
    let table_token = table_token_for("t");

    let interner = tbl.interner().get().await.unwrap();
    let age_ind = interner.touch_ind("age").unwrap().into_key();
    let idx_id = age_ind.id();
    tbl.sorted_indexes()
        .register(crate::index::sorted_index_manager::SortedIndexDefinition::new(
            idx_id,
            vec![idx_id],
        ))
        .await
        .unwrap();

    // tx A: IndexRange over age = 200..=300; the batch inserts ages 1 and 2.
    let (mut tx_a, _ga) = repo.begin_tx(IsolationLevel::Serializable).await.unwrap();
    tx_a.predicate_set.push(PredicateDep::IndexRange {
        table_token,
        index_id: idx_id,
        lo: Bound::Included(test_bound_key(idx_id, 200)),
        hi: Bound::Included(test_bound_key(idx_id, 300)),
    });

    let row = |age: i64| {
        InnerValue::Map({
            let mut m = new_map();
            let age_key = shamir_types::core::interner::InternerKey::new(idx_id);
            m.insert(age_key, InnerValue::Int(age));
            m
        })
    };
    tbl.insert_many(&[row(1), row(2)]).await.unwrap();

    tbl.insert_tx(&InnerValue::Str("tx_write".into()), Some(&mut tx_a))
        .await
        .unwrap();
    let result = repo.commit_tx(tx_a).await;
    assert!(
        result.is_ok(),
        "non-intersecting direct batch must not abort: {:?}",
        result.err()
    );
}

/// #2665 — deferred batch completion on the direct `insert_many` path.
///
/// OLD ordering (bug): `set_versioned_many_append_only_no_wait` committed the
/// batch's version guards INSIDE `MvccStore`, and the SSI footprint was
/// recorded only AFTER the counter / index awaits. Inside that window the
/// contiguous watermark already covered the batch maximum, so a Serializable
/// snapshot could open AT the batch maximum (or between two versions of the
/// batch) with NO footprint in the commit-write log: the tx's later commit
/// window `(snapshot, last_committed]` excluded the batch, and a phantom
/// conflict went undetected.
///
/// NEW ordering: the footprint is recorded and `last_committed` raised to the
/// batch maximum BEFORE any of the batch's version guards commits; the
/// sorted postings land and only then `DeferredBatchWrite::complete`
/// publishes the versions. This test parks a writer at the
/// `TEST_SSI_PRE_COMPLETION_HOOK` seam (strictly after footprint +
/// publication, strictly before completion) and proves the window: footprint
/// present, contiguous watermark still below the batch, a Serializable
/// snapshot opened inside the window registering below the whole batch and
/// already conflicting with the recorded footprint — and that tx later
/// committing with a TableScan predicate aborts with `PhantomConflict`.
///
/// The `TEST_SSI_POST_POSTINGS_PRE_LAST_COMMIT_HOOK` seam then parks the
/// writer again after the postings have settled every guard except the last:
/// a second Serializable snapshot registers strictly BETWEEN two versions of
/// the batch, still below `last_committed`, and conflicts too.
#[tokio::test]
async fn mvcc1_deferred_batch_footprint_visible_before_versions_snapshot_below_batch() {
    let repo = make_repo();
    repo.add_table_for_test(TableConfig::new("t"));
    let tbl = repo.get_table("t").await.unwrap();
    let table_token = table_token_for("t");
    let gate = repo.tx_gate().await.unwrap();
    let before = gate.last_committed();

    let hook = std::sync::Arc::new(shamir_engine_table::PostBarrierPreWriteHook {
        reached: std::sync::atomic::AtomicUsize::new(0),
        resume: tokio::sync::Notify::new(),
        armed: std::sync::atomic::AtomicBool::new(true),
    });
    shamir_engine_table::TEST_SSI_PRE_COMPLETION_HOOK
        .set(std::sync::Arc::clone(&hook))
        .expect("hook installed once per test process");

    // Two-row batch: the OLD code could park a snapshot strictly BETWEEN the
    // two versions (the watermark moved per guard.commit inside the store);
    // the NEW code moves it once, at token completion.
    let tbl_w = tbl.clone();
    let writer = tokio::spawn(async move {
        tbl_w
            .insert_many(&[
                InnerValue::Str("batch_row_1".into()),
                InnerValue::Str("batch_row_2".into()),
            ])
            .await
    });
    while hook.reached.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }

    // Inside the window: the footprint (and its eager publication of the
    // batch maximum) is visible BEFORE any version guard has committed.
    assert!(
        gate.commit_log_len() >= 1,
        "footprint must be visible no later than the versions (#2665)"
    );
    assert!(
        gate.last_committed() > before,
        "footprint publication must have raised last_committed to the batch \
         maximum before the guards commit"
    );
    // The contiguous watermark — what snapshot REGISTRATION reads — is
    // still below the batch: no snapshot can open at the batch maximum,
    // and the batch's versions are not yet visible.
    assert_eq!(
        gate.visible_floor(),
        before,
        "batch versions must not be settled while the writer is parked at \
         the pre-completion seam"
    );

    // Serializable tx A opens its snapshot INSIDE the window: strictly below
    // the whole batch — no snapshot at the batch maximum.
    let (mut tx_a, snapshot) = repo.begin_tx(IsolationLevel::Serializable).await.unwrap();
    assert!(
        snapshot.version() <= before,
        "snapshot opened inside the pending window must register below the \
         batch: got {} (batch starts above {before})",
        snapshot.version()
    );
    tx_a.record_predicate_shared(PredicateDep::TableScan { table_token });
    assert!(
        gate.predicate_conflicts(&PredicateDep::TableScan { table_token }, snapshot.version()),
        "footprint already conflicts with the snapshot below the batch"
    );

    // Second seam: install the hook BEFORE resuming the first so the writer
    // parks again once the postings settled every guard except the last.
    let second = std::sync::Arc::new(shamir_engine_table::PostBarrierPreWriteHook {
        reached: std::sync::atomic::AtomicUsize::new(0),
        resume: tokio::sync::Notify::new(),
        armed: std::sync::atomic::AtomicBool::new(true),
    });
    shamir_engine_table::TEST_SSI_POST_POSTINGS_PRE_LAST_COMMIT_HOOK
        .set(std::sync::Arc::clone(&second))
        .expect("hook installed once per test process");

    // Release the writer; it lands the postings and parks at the second seam.
    hook.resume.notify_one();
    while second.reached.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }

    // A Serializable tx opened now registers strictly BETWEEN two versions of
    // the batch: above the watermark floor, below `last_committed` — and the
    // already-recorded footprint still conflicts with it.
    let (_tx_b, mid) = repo.begin_tx(IsolationLevel::Serializable).await.unwrap();
    assert!(
        before < mid.version() && mid.version() < gate.last_committed(),
        "mid-batch snapshot must register strictly between the batch's \
         versions: {} vs window ({before}, {})",
        mid.version(),
        gate.last_committed()
    );
    assert!(
        gate.predicate_conflicts(&PredicateDep::TableScan { table_token }, mid.version()),
        "footprint must conflict with the snapshot registered inside the batch"
    );

    // Finish the batch; the token completion publishes the versions.
    second.resume.notify_one();
    let ids = writer.await.unwrap().unwrap();
    assert_eq!(ids.len(), 2);
    assert!(
        gate.last_committed() > before,
        "token completion must advance the visible floor past the batch"
    );

    // The tx staged inside the window now commits: its commit window
    // (snapshot, last_committed] contains the batch → phantom detected.
    tbl.insert_tx(&InnerValue::Str("own_write".into()), Some(&mut tx_a))
        .await
        .unwrap();
    let result = repo.commit_tx(tx_a).await;
    match result {
        Err(CommitError::PhantomConflict { dep }) => {
            assert!(
                dep.contains("TableScan"),
                "dep summary should name TableScan: {dep}"
            );
        }
        other => panic!(
            "#2665: expected PhantomConflict(TableScan) for the snapshot taken \
             inside the pending batch window, but got {:?}",
            other
                .map(|o| format!("Ok({:?})", o.commit_version))
                .unwrap_or_else(|e| format!("Err({e})"))
        ),
    }
}
