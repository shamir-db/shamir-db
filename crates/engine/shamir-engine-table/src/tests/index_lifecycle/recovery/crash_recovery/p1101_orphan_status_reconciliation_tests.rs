//! Fault injection guards scan and interner error propagation.

use async_trait::async_trait;
use bytes::Bytes;
use futures::Stream;
use shamir_index::base_index::ddl_op_log;
use shamir_query_types::read::{DdlOpKind, DdlOpState, DdlOpStatus};
use shamir_storage::error::{DbError, DbResult};
use shamir_storage::storage_in_memory::InMemoryStore;
use shamir_storage::types::{RecordKey, Store};
use shamir_types::types::record_id::RecordId;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::TableManager;

type TestStream = Pin<Box<dyn Stream<Item = DbResult<Vec<(RecordKey, Bytes)>>> + Send>>;

struct FailingPrefixStore {
    inner: Arc<dyn Store>,
    fail_prefix: Bytes,
    armed: AtomicBool,
}

impl FailingPrefixStore {
    fn new(inner: Arc<dyn Store>, fail_prefix: &[u8]) -> Self {
        Self {
            inner,
            fail_prefix: Bytes::copy_from_slice(fail_prefix),
            armed: AtomicBool::new(false),
        }
    }

    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl Store for FailingPrefixStore {
    async fn insert(&self, value: Bytes) -> DbResult<RecordKey> {
        self.inner.insert(value).await
    }

    async fn set(&self, key: RecordKey, value: Bytes) -> DbResult<bool> {
        self.inner.set(key, value).await
    }

    async fn get(&self, key: RecordKey) -> DbResult<Bytes> {
        self.inner.get(key).await
    }

    async fn remove(&self, key: RecordKey) -> DbResult<bool> {
        self.inner.remove(key).await
    }

    fn iter_stream(&self, batch_size: usize) -> TestStream {
        self.inner.iter_stream(batch_size)
    }

    fn scan_prefix_stream(&self, prefix: Bytes, batch_size: usize) -> TestStream {
        if prefix == self.fail_prefix && self.armed.swap(false, Ordering::SeqCst) {
            return Box::pin(futures::stream::once(async {
                Err(DbError::Storage(
                    "injected reconciliation scan failure".into(),
                ))
            }));
        }
        self.inner.scan_prefix_stream(prefix, batch_size)
    }

    async fn set_many(&self, items: Vec<(RecordKey, Bytes)>) -> DbResult<Vec<bool>> {
        self.inner.set_many(items).await
    }

    async fn remove_many(&self, keys: Vec<RecordKey>) -> DbResult<Vec<bool>> {
        self.inner.remove_many(keys).await
    }
}

async fn manager_with_fault_store(
    prefix: &[u8],
) -> (TableManager, Arc<FailingPrefixStore>, Arc<dyn Store>) {
    let base: Arc<dyn Store> = Arc::new(InMemoryStore::new());
    let faulty = Arc::new(FailingPrefixStore::new(Arc::clone(&base), prefix));
    let wrapped: Arc<dyn Store> = faulty.clone();
    let manager = TableManager::create(
        "reconcile_test".into(),
        Arc::new(InMemoryStore::new()),
        wrapped,
    )
    .await
    .expect("table setup succeeds before arming the fault");
    (manager, faulty, base)
}

async fn write_in_progress_drop(store: &Arc<dyn Store>, op_id: RecordId) {
    ddl_op_log::write_op_status(
        store,
        &DdlOpStatus {
            op_id,
            kind: DdlOpKind::DropHashIndex {
                index_name: "orphaned_index".into(),
            },
            state: DdlOpState::InProgress,
        },
    )
    .await
    .expect("seed status write succeeds");
}

async fn assert_status_remains_in_progress(store: &Arc<dyn Store>, op_id: &RecordId) {
    let status = ddl_op_log::read_op_status(store, op_id)
        .await
        .expect("status read succeeds")
        .expect("status remains present");
    assert!(matches!(status.state, DdlOpState::InProgress));
}

#[tokio::test]
async fn reconciliation_propagates_status_scan_failure_without_success_status() {
    let (manager, faulty, store) = manager_with_fault_store(b"ddl_op:").await;
    let op_id = RecordId::new();
    write_in_progress_drop(&store, op_id).await;

    faulty.arm();
    let error = manager
        .reconcile_orphan_ddl_statuses()
        .await
        .expect_err("status scan errors must fail reconciliation");

    assert!(matches!(error, DbError::Storage(_)));
    assert_status_remains_in_progress(&store, &op_id).await;
}

#[tokio::test]
async fn reconciliation_propagates_interner_failure_without_success_status() {
    let (manager, faulty, store) = manager_with_fault_store(b"\0\0\0\0i.d").await;
    let op_id = RecordId::new();
    write_in_progress_drop(&store, op_id).await;

    faulty.arm();
    let error = manager
        .reconcile_orphan_ddl_statuses()
        .await
        .expect_err("interner hydration errors must fail reconciliation");

    assert!(matches!(error, DbError::Storage(_)));
    assert_status_remains_in_progress(&store, &op_id).await;
}
