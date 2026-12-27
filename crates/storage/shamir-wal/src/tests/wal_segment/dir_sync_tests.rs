//! F2 #1 regressions: an unconfirmable WAL directory entry must FAIL the
//! segment open (and thereby every `synced` ack that would follow it).
//! Unix only — the directory barrier exists there.
//!
//! The fault seam is PATH-KEYED (`arm_dir_sync_failure_for_test`), so tests
//! using distinct temp dirs can never steal each other's injected failures;
//! nothing arms it outside tests (no production / local use).
#![cfg(unix)]

use tempfile::TempDir;

use crate::segment::wal_segment::{arm_dir_sync_failure_for_test, WalSegment};

fn assert_io_cause(error: &shamir_storage::error::DbError, kind: std::io::ErrorKind) {
    let shamir_storage::error::DbError::Io(io) = error else {
        panic!("expected I/O error, got {error}");
    };
    assert_eq!(io.kind(), kind);
}

/// Red on the old code: open swallowed the dir error and succeeded, so the
/// first open below would have returned a segment whose name durability was
/// never confirmed. Now the open FAILS twice for the same path and only the
/// third attempt (fault budget drained) succeeds.
#[tokio::test]
async fn f2_open_fails_while_dir_entry_unconfirmable_then_succeeds() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("00000009.wal");
    arm_dir_sync_failure_for_test(&path, 2);

    for _attempt in 1..=2 {
        let err = WalSegment::open(path.clone())
            .await
            .err()
            .expect("open must fail while the dir barrier fails");
        assert_io_cause(&err, std::io::ErrorKind::PermissionDenied);
        assert!(
            path.exists(),
            "the failure is a dir-barrier failure, not a missing file"
        );
    }

    let seg = WalSegment::open(path.clone()).await.unwrap();
    // With the entry confirmed at the open boundary, `sync` is a plain file
    // fsync again and succeeds.
    seg.sync().await.unwrap();
}

/// Neighbour path: reopen of an EXISTING file also re-runs the barrier —
/// with an armed budget for that exact path the reopen FAILS (the old
/// `existed_before` short-circuit would have skipped the dir fsync and
/// succeeded), and without a budget it succeeds.
#[tokio::test]
async fn f2_reopen_of_existing_file_reconfirmfsyncs_the_dir_entry() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("00000010.wal");
    drop(WalSegment::open(path.clone()).await.unwrap());

    arm_dir_sync_failure_for_test(&path, 1);
    let err = WalSegment::open(path.clone())
        .await
        .err()
        .expect("reopen must re-run the dir barrier");
    assert_io_cause(&err, std::io::ErrorKind::PermissionDenied);

    let seg = WalSegment::open(path).await.unwrap();
    seg.sync().await.unwrap();
}
