//! #2836 — refusal and successful rename durability regressions.

use super::refused_rename_support::{Family, Stores};
use shamir_query_types::read::DdlOpState;
use shamir_types::types::common::new_map;
use shamir_types::types::record_id::RecordId;
use shamir_types::types::value::InnerValue;

/// An interrupted RENAME may still point at `old` in a captured store image;
/// the same request id must be retryable after recovery finishes that work.
#[tokio::test]
async fn refusal_reopen_and_same_id_retry_cover_all_families() {
    for family in [Family::Regular, Family::Unique, Family::Sorted, Family::Index2] {
        let stores = Stores::new();
        let (table, gate) = stores.open().await;
        let interner = table.interner().get().await.unwrap();
        let mut row = new_map();
        row.insert(interner.touch_ind("n").unwrap().into_key(), InnerValue::Int(1));
        table.insert(&InnerValue::Map(row)).await.unwrap();
        family.create(&table, "old").await;
        let permit = table.write_domain.admit().await.unwrap();
        let mut commit = gate.assign_next_version_guarded();
        commit.wal_accepted();
        drop(commit);
        let refused_id = RecordId::new();
        let result = table.rename_index_admitted("old", "new", Some(refused_id), &permit).await;
        assert!(matches!(result, Err(shamir_storage::error::DbError::ServerBusy(_))), "{family:?}: {result:?}");
        assert_eq!(stores.state(refused_id).await, None);
        drop(permit);
        drop(table);
        let (reopened, _gate) = stores.open().await;
        assert!(family.exists(&reopened, "old").await);
        assert!(!family.exists(&reopened, "new").await);
        let retry_id = RecordId::new();
        reopened.rename_index("old", "new", Some(retry_id)).await.unwrap();
        assert!(family.exists(&reopened, "new").await);
        assert!(matches!(stores.state(retry_id).await, Some(DdlOpState::Succeeded { .. })));
    }
}
