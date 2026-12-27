use crate::wire::codec::{wire_decode, wire_encode};
use serde::Serialize;

use crate::batch::{TransactionInfo, TransactionStatus, VisibilityPendingReason, VisibilityState};
use crate::read::{QueryResult, VisibilityDependencyCode, VisibilityDependencyPending};

#[derive(Serialize)]
struct MalformedReceipt {
    tx_id: u64,
    status: TransactionStatus,
    commit_version: u64,
    materialized: bool,
}

#[derive(Serialize)]
struct MalformedResult {
    records: Vec<u8>,
    receipt: MalformedReceipt,
}

/// Numeric-wire tests inspect declaration-indexed DTO shapes.
fn numeric(value: &impl Serialize) -> (Vec<u8>, rmpv::Value) {
    let bytes = wire_encode(value).expect("numeric encode");
    let value = rmpv::decode::read_value(&mut &bytes[..]).expect("numeric MessagePack");
    (bytes, value)
}

#[test]
fn receipts_roundtrip_absence_visible_pending_and_durability_warning() {
    for visibility in [
        VisibilityState::Visible,
        VisibilityState::Pending {
            visible_through: 41,
            blocking_version: 42,
            reason: VisibilityPendingReason::Timeout,
        },
    ] {
        let result = QueryResult {
            receipt: Some(
                TransactionInfo::committed_with_error(
                    7,
                    40,
                    43,
                    true,
                    crate::wire::WireFault::code(crate::wire::WireFaultCode::WalDurability),
                )
                .with_visibility(visibility),
            ),
            ..QueryResult::default()
        };
        let (bytes, wire) = numeric(&result);
        let rmpv::Value::Map(result_fields) = &wire else {
            panic!("QueryResult must encode as a numeric map");
        };
        assert!(result_fields.iter().any(|(key, value)| {
            key.as_u64() == Some(0) && matches!(value, rmpv::Value::Map(_))
        }));
        let decoded: QueryResult = wire_decode(&bytes).unwrap();
        assert_eq!(decoded, result);
        assert_eq!(
            decoded.receipt.as_ref().unwrap().status,
            TransactionStatus::Committed
        );
    }
    // Numeric QueryResult slot 1 is records; slot 0 (receipt) is absent.
    let legacy = [0x81, 0x01, 0x90];
    let result: QueryResult = wire_decode(&legacy).unwrap();
    assert!(result.receipt.is_none());
    let (_, wire) = numeric(&result);
    let map = wire.as_map().expect("QueryResult encodes as a map");
    assert!(map.iter().all(|(key, _)| key.as_u64() != Some(0)));
}

#[test]
fn dependency_failure_has_stable_code_and_lossless_positions() {
    let failure = VisibilityDependencyPending {
        code: VisibilityDependencyCode::VisibilityDependencyPending,
        commit_version: u64::MAX,
        visible_through: u64::MAX - 2,
    };
    let (_, wire) = numeric(&failure);
    let fields = wire.as_map().expect("dependency encodes as a map");
    assert!(fields
        .iter()
        .any(|(key, value)| { key.as_u64() == Some(0) && value.as_u64() == Some(0) }));
    let bytes = wire_encode(&failure).unwrap();
    let decoded: VisibilityDependencyPending = wire_decode(&bytes).unwrap();
    assert_eq!(decoded, failure);
    let malformed = wire_encode(&MalformedResult {
        records: Vec::new(),
        receipt: MalformedReceipt {
            tx_id: 7,
            status: TransactionStatus::Committed,
            commit_version: 43,
            materialized: false,
        },
    })
    .unwrap();
    assert!(wire_decode::<QueryResult>(&malformed).is_err());
}
// #2618 compatibility-contract tests (moved here to keep
// service_receipt_tests.rs within the 1000-line layout bound).

use crate::read::receipts::{
    AccessTreeReceipt, BackupReceiptDto, CancelBackupReceipt, TypedReplyDto,
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("test hex literal"))
        .collect::<Vec<u8>>()
}

fn repo_receipt() -> crate::read::receipts::RepoReceiptDto {
    crate::read::receipts::RepoReceiptDto::DescribeRepo(
        crate::read::receipts::DescribeRepoReceipt {
            describe_repo: "r".into(),
            repo: "d".into(),
            engine: "engine".into(),
            path: None,
            durability: crate::read::receipts::RepoDurability {
                wal_commit: Some(Some(crate::read::receipts::RepoWalCommit::Buffered)),
                wal_retention_max_bytes: Some(Some(4096)),
                on_wal_retention_exceeded: Some(Some(
                    crate::read::receipts::RepoRetentionOverflow::RefuseWrites,
                )),
                replication_serve: Some(Some(crate::read::receipts::RepoReplicationServe::Durable)),
                changelog_retention_max_age_secs: None,
                changelog_retention_max_bytes: None,
            },
            durability_override: Some(None),
            lineage_id: None,
            history_epoch: None,
        },
    )
}

fn access_tree() -> crate::read::receipts::AccessTreeReceipt {
    crate::read::receipts::AccessTreeReceipt {
        resources: crate::read::receipts::AccessTreeNode {
            name: "root".into(),
            kind: "root".into(),
            owner: 0,
            owner_name: None,
            group: None,
            group_name: None,
            mode: 511,
            setuid: true,
            children: Some(Some(vec![])),
            builtin: None,
        },
        functions: vec![crate::read::receipts::AccessTreeNode {
            name: "f".into(),
            kind: "function".into(),
            owner: 0,
            owner_name: None,
            group: None,
            group_name: None,
            mode: 511,
            setuid: false,
            children: None,
            builtin: Some(Some(true)),
        }],
        principals: crate::read::receipts::AccessPrincipals {
            users: vec![crate::read::receipts::AccessPrincipal {
                id: 1,
                name: "alice".into(),
            }],
            groups: vec![],
        },
    }
}

// #2618 tests: inside one query-version major a success reply only gains
// OPTIONAL members, so every client SKIPS an unknown member (including the
// whole value nested inside it) and refuses a duplicated member id, known
// or unknown. Each test below is RED on the old code: the hand visitors
// refused every id outside the known set, and the mirror structs refused
// unknown ids via `deny_unknown_fields` (with last-won duplicates).

#[test]
fn repo_receipt_hand_visitor_skips_unknown_member_with_nested_value() {
    // Golden repo receipt + unknown member id 9 whose value is a nested map
    // {1: "z", 2: [4096]}: the old hand visitor refused id 9 outright.
    let frame = hex("810f830000018500a17201a16402a6656e67696e650484000001cd10000200030005c0")
        .into_iter()
        .chain(hex("098201a17a0291cd1000"))
        .collect::<Vec<u8>>();
    assert_eq!(
        wire_decode::<TypedReplyDto>(&frame).unwrap(),
        TypedReplyDto::RepoReceipt(repo_receipt())
    );
}

#[test]
fn repo_receipt_hand_visitor_refuses_duplicate_unknown_and_known_members() {
    let mut base = hex("810f830000018500a17201a16402a6656e67696e650484000001cd10000200030005c0");
    // Repeated UNKNOWN id 9 — the seen-set must refuse it even though a
    // single id 9 is now skippable (old code refused only via the catch-all
    // `_` arm, i.e. also red, but for the wrong reason: the contract now
    // requires the duplicate refusal specifically).
    base[2] = 0x85; // receipt map grows 3 -> 5 entries
    let dup_unknown = base.into_iter().chain(hex("09c009c2")).collect::<Vec<u8>>();
    assert!(wire_decode::<TypedReplyDto>(&dup_unknown).is_err());
    // Repeated KNOWN id 0 — must stay refused (old-code behaviour kept).
    let mut base = hex("810f830000018500a17201a16402a6656e67696e650484000001cd10000200030005c0");
    base[2] = 0x84; // receipt map grows 3 -> 4 entries
    let dup_known = base.into_iter().chain(hex("0000")).collect::<Vec<u8>>();
    assert!(wire_decode::<TypedReplyDto>(&dup_known).is_err());
}

#[test]
fn backup_receipt_visitor_skips_unknown_member_with_nested_value() {
    // Cancel receipt + unknown member id 9 whose value is a nested array
    // [1, 2]: the old hand visitor refused id 9 outright.
    let frame = hex("811b830002018100c3")
        .into_iter()
        .chain(hex("09920102"))
        .collect::<Vec<u8>>();
    assert_eq!(
        wire_decode::<TypedReplyDto>(&frame).unwrap(),
        TypedReplyDto::BackupReceipt(BackupReceiptDto::Cancel(CancelBackupReceipt {
            cancelled: true
        }))
    );
    // Repeated UNKNOWN id 9 must be refused by the seen-set.
    let dup_unknown = hex("811b840002018100c309c309c2");
    assert!(wire_decode::<TypedReplyDto>(&dup_unknown).is_err());
    // Repeated KNOWN id 1 must stay refused (old-code behaviour kept):
    // receipt map 0x83 declares 3 entries — (0 -> 2), (1 -> {0: true}),
    // (1 -> true).
    let dup_known = hex("811b830002018100c30101");
    assert!(wire_decode::<TypedReplyDto>(&dup_known).is_err());
}

#[test]
fn access_tree_mirror_skips_unknown_member_with_nested_value() {
    // Direct mirror decode (wire_decode::<AccessTreeReceipt>): the golden
    // tree map with an extra unknown member id 12 whose value is a nested
    // map — the old `deny_unknown_fields` mirror refused it.
    let golden = hex("83008600a4726f6f7401a4726f6f74020006cd01ff07c3089001918600a16601a866756e6374696f6e020006cd01ff07c209c30282009182000101a5616c6963650190");
    // The golden bytes open with the tree map's OWN fixmap 0x83 (3 members:
    // resources, functions, principals); REPLACE it rather than prepending
    // another map header. Accept: 0x84 = 4 entries — the golden 3 plus
    // 12 -> {5: "z"} (nested map of 1 entry).
    let mut frame = golden.clone();
    frame[0] = 0x84;
    frame.extend_from_slice(&hex("0c8105a17a"));
    assert_eq!(
        wire_decode::<AccessTreeReceipt>(&frame).unwrap(),
        access_tree()
    );
    // Repeated UNKNOWN id 12 is refused by the unconditional seen-set —
    // red on the old code, which refused all unknown ids wholesale.
    // 0x85 = 5 entries: the golden 3 plus 12 -> true and 12 -> false.
    let mut dup_unknown = golden.clone();
    dup_unknown[0] = 0x85;
    dup_unknown.extend_from_slice(&hex("0cc20cc3"));
    assert!(wire_decode::<AccessTreeReceipt>(&dup_unknown).is_err());
    // Repeated KNOWN id 0 (resources) must stay refused: 0x84 = 4 entries —
    // the golden 3 plus the full re-encoding of member 0.
    let mut dup_known = golden;
    dup_known[0] = 0x84;
    dup_known.extend_from_slice(&hex("008600a4726f6f7401a4726f6f74020006cd01ff07c20890"));
    assert!(wire_decode::<AccessTreeReceipt>(&dup_known).is_err());
}

#[test]
fn changes_since_response_named_form_skips_unknown_member_with_nested_value() {
    // Named (string-keyed) form of a no-deny reply type: an unknown member
    // "extra" carrying a nested map is skipped; known members still decode.
    // Under the old contract discussion this named encoding was already
    // open, so this test pins the SKIP behaviour the numeric forms now
    // share (red only while a deny attr existed on numeric DTOs).
    let mut named = rmp_serde::to_vec_named(&crate::admin::ChangesSinceResponse {
        changes_since: 7,
        events: vec![],
        gap_at: None,
        visible_through: Some(9),
    })
    .expect("named encode");
    // The named form of ChangesSinceResponse has 4 members, so the leading
    // fixmap 0x84 grows to 0x85 BEFORE the extra entry is appended: the new
    // entry must land INSIDE the map, not after it.
    named[0] += 1;
    named.extend_from_slice(&[
        0xa5, b'e', b'x', b't', b'r', b'a', // unknown key "extra"
        0x81, 0xa1, b'z', 0x01, // nested map {"z": 1} (1 entry)
    ]);
    let decoded: crate::admin::ChangesSinceResponse =
        rmp_serde::from_slice(&named).expect("unknown member must be skipped");
    assert_eq!(decoded.changes_since, 7);
    assert!(decoded.events.is_empty());
    assert_eq!(decoded.gap_at, None);
    assert_eq!(decoded.visible_through, Some(9));
    // A duplicated UNKNOWN key is refused too (symmetry with the numeric
    // wire): the fixmap 0x84 grows to 0x86 and "extra" appears twice.
    let mut duplicate = rmp_serde::to_vec_named(&crate::admin::ChangesSinceResponse {
        changes_since: 7,
        events: vec![],
        gap_at: None,
        visible_through: Some(9),
    })
    .expect("named encode");
    duplicate[0] += 2;
    duplicate.extend_from_slice(&[
        0xa5, b'e', b'x', b't', b'r', b'a', 0xc0, // "extra" -> nil
        0xa5, b'e', b'x', b't', b'r', b'a', 0xc3, // "extra" -> true
    ]);
    assert!(
        rmp_serde::from_slice::<crate::admin::ChangesSinceResponse>(&duplicate).is_err(),
        "a duplicated unknown key must be refused"
    );
}

// ── #2618 nested extension vectors ──────────────────────────────────────
//
// The shared rows named 'typed-reply-*-nested-unknown-member' carry an
// unknown member INSIDE a nested value type of a success reply
// (BufferConfigDto, Retention, FieldRuleDto, CompareDto, ForeignKeyDto,
// SchemaMigrationMetadata, SchemaMigrationPredecessor, SchemaMigrationTarget,
// ResourceRef): the tolerant reply decode skips it with everything nested
// inside it and re-encodes the canonical form; the
// '-nested-duplicate-member' twins repeat the unknown id with a nested map
// and a nested array value under a header bumped by TWO and stay refused;
// and the same nested bytes stay refused in a REQUEST dto.

const NESTED_VECTORS: &str =
    include_str!("../../../wire/tests/wire_dictionary/vectors/numeric_vectors.json");

#[test]
fn nested_unknown_member_reply_vectors_skip_and_refuse_duplicates() {
    let vectors: serde_json::Value =
        serde_json::from_str(NESTED_VECTORS).expect("numeric_vectors.json must parse");
    let mut accept = 0;
    let mut reject = 0;
    for row in vectors.as_array().expect("vector array") {
        if row["type"].as_str() == Some("TypedReplyDto") {
            let name = row["name"].as_str().unwrap_or_default();
            if let Some(family) = name.strip_suffix("-nested-unknown-member") {
                let decoded: TypedReplyDto = wire_decode(&hex(row["hex"]
                    .as_str()
                    .expect("accept hex")))
                .unwrap_or_else(|e| panic!("{family}: nested unknown member must be skipped: {e}"));
                assert_eq!(
                    hex(row["canonicalHex"].as_str().expect("canonical hex")),
                    wire_encode(&decoded).expect("re-encode"),
                    "{family}: re-encode drops the skipped nested member"
                );
                accept += 1;
            } else if let Some(family) = name.strip_suffix("-nested-duplicate-member") {
                assert!(
                    wire_decode::<TypedReplyDto>(&hex(row["hex"].as_str().expect("reject hex")))
                        .is_err(),
                    "{family}: the duplicated nested member id must be refused"
                );
                reject += 1;
            }
        }
    }
    assert!(accept >= 10, "nested accept rows missing: {accept}");
    assert!(reject >= 10, "nested reject rows missing: {reject}");
}

/// One known buffer frame with the injected unknown member 03 carrying the
/// injected value between the fixed prefix and suffix: at a shallow nesting
/// the frame is accepted (the tolerant skip), one level past the actual
/// MessagePack nesting budget (rmp-serde starts every decode with a
/// 1024-slot budget) the same frame is refused - the skipped value's
/// containers count.
#[test]
fn skipped_nested_value_counts_towards_the_depth_limit() {
    const PREFIX: &str = "811484008300cd0400010203";
    const SUFFIX: &str = "010102a17403a172";
    let frame = |value: &[u8]| {
        let mut bytes = hex(PREFIX);
        bytes.extend_from_slice(value);
        bytes.extend_from_slice(&hex(SUFFIX));
        bytes
    };
    let shallow = frame(&hex("810191c0"));
    let decoded: TypedReplyDto = wire_decode(&shallow)
        .unwrap_or_else(|e| panic!("shallow nested unknown member must be skipped: {e}"));
    assert_eq!(
        wire_encode(&decoded).expect("re-encode"),
        hex("811484008200cd04000102010102a17403a172"),
        "re-encode drops the skipped nested member"
    );
    let mut over = vec![0x91; 1030];
    over.push(0xc0);
    assert!(
        wire_decode::<TypedReplyDto>(&frame(&over)).is_err(),
        "the deep nested unknown value must be refused"
    );
}
/// The SAME nested numeric value stays refused in the strict request DTO:
/// wire_decode of the nested type itself, control against unknown.
#[test]
fn nested_unknown_members_stay_refused_in_strict_request_dtos() {
    fn strict<T: serde::de::DeserializeOwned>(control: &str, nested: &str) {
        assert!(
            wire_decode::<T>(&hex(control)).is_ok(),
            "control must decode: {control}"
        );
        assert!(
            wire_decode::<T>(&hex(nested)).is_err(),
            "nested unknown member must be refused: {nested}"
        );
    }
    strict::<crate::admin::BufferConfigDto>("8200cd04000102", "8300cd040001020900");
    strict::<crate::admin::Retention>("810164", "8201640900");
    // FieldRuleDto declares members 0..=20; the unknown nested member is 21.
    strict::<crate::admin::FieldRuleDto>(
        "8300910101a6737472696e6703c3",
        "8400910101a6737472696e6703c315810191c0",
    );
    strict::<crate::admin::CompareDto>("8200910101a13e", "8300910101a13e0900");
    strict::<crate::admin::ForeignKeyDto>("8200a170019105", "8300a1700191050900");
    strict::<crate::admin::ResourceRef>("81008100a26462", "81008200a264620900");
    strict::<crate::admin::types::schema_migration::SchemaMigrationMetadata>(
        "8400a16d010102a16e0301",
        "8500a16d010102a16e03010900",
    );
    let zeros = "0".repeat(64);
    strict::<crate::admin::types::schema_migration::protocol::SchemaMigrationPredecessor>(
        &format!("82010002dc0020{zeros}"),
        &format!("83010002dc0020{zeros}0900"),
    );
    strict::<crate::admin::types::schema_migration::SchemaMigrationTarget>(
        "8100b5384466626a584c7468374150767433715150677466",
        "8200b5384466626a584c74683741507674337151506774660900",
    );
}
