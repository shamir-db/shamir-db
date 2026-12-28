//! Offline backup destination privacy guarantees.

use std::fs;

use crate::sync::durability::backup::backup;

#[test]
fn destination_inside_source_is_refused_before_copying() {
    let source = tempfile::tempdir().unwrap();
    let payload = source.path().join("payload");
    fs::write(&payload, b"source remains untouched").unwrap();
    let destination = source.path().join("nested").join("snapshots");

    assert!(backup(source.path(), &destination).is_err());

    assert_eq!(fs::read(payload).unwrap(), b"source remains untouched");
    assert!(!destination.exists(), "refusal must happen before copying");
}

#[test]
fn destination_creation_failure_happens_before_copying() {
    let source = tempfile::tempdir().unwrap();
    let payload = source.path().join("payload");
    fs::write(&payload, b"source remains untouched").unwrap();
    let destination = tempfile::tempdir().unwrap();
    let blocker = destination.path().join("not-a-directory");
    fs::write(&blocker, b"existing file").unwrap();
    let root = blocker.join("snapshots");

    assert!(backup(source.path(), &root).is_err());

    assert_eq!(fs::read(payload).unwrap(), b"source remains untouched");
    assert_eq!(fs::read(blocker).unwrap(), b"existing file");
    assert!(!root.exists(), "failed creation must happen before copying");
}

#[test]
fn missing_destination_parents_and_snapshot_are_private() {
    let source = tempfile::tempdir().unwrap();
    fs::write(source.path().join("payload"), b"backup bytes").unwrap();
    let destination = tempfile::tempdir().unwrap();
    let root = destination.path().join("missing").join("parents");

    let report = backup(source.path(), &root).expect("offline backup succeeds");

    shamir_private_dir::verify_private_dir(root.parent().unwrap()).unwrap();
    shamir_private_dir::verify_private_dir(&root).unwrap();
    shamir_private_dir::verify_private_dir(&report.dest_dir).unwrap();
}
