//! Exact caller-budget regression and existing abort-branch preservation.

use std::future::{poll_fn, Future};
use std::rc::Rc;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use shamir_connect::common::types::{BindingMode, TransportKind};
use shamir_connect::server::session::{Session, SessionPermissions};
use shamir_db::access::{principal64, Actor};
use shamir_db::engine::repo::{BoxRepoFactory, RepoConfig};
use shamir_db::engine::table::TableConfig;
use shamir_db::ShamirDb;
use shamir_query_builder::batch::Batch;
use shamir_query_builder::dict::{FieldResolver, LocalFieldDictionary};
use shamir_query_builder::doc;
use shamir_query_builder::filter::lte as filter_lte;
use shamir_query_builder::query::Query;
use shamir_query_builder::write::{insert, update};
use shamir_query_types::batch::{BatchLimits, BatchRequest};
use shamir_query_types::read::{FieldId, ScopeTable};

use crate::db_handler::declare_live_scopes;
use crate::db_handler::handler::{DbResponse, ShamirDbHandler};
use crate::tx_registry::{InteractiveTx, TxRegistryError};
use crate::version::CURRENT_QUERY_LANG_VERSION;

async fn fixture(lifetime: Duration) -> (ShamirDbHandler, Session, u64) {
    let session = Session::new(
        [0xAB; 16],
        "alice".into(),
        SessionPermissions::new(true, false, vec!["read_write".into()]),
        TransportKind::Tcp,
        BindingMode::TlsExporter,
        [0; 32],
        0,
    );
    let db = ShamirDb::init_memory().await.expect("init memory database");
    let owner = Actor::User(principal64(session.user_id));
    db.create_db_as("app", owner.clone())
        .await
        .expect("create_db");
    db.add_repo_as(
        "app",
        RepoConfig::new("main", BoxRepoFactory::in_memory()).add_table(TableConfig::new("items")),
        owner.clone(),
    )
    .await
    .expect("add repo");
    let (tx, snapshot, _) = db
        .tx_begin_as(owner, "app", "main", "snapshot")
        .await
        .expect("begin real transaction");
    let handle = tx.tx_id.0;
    // Freeze before constructing the handle, not after a wall-clock gap.
    tokio::time::pause();
    let handler = ShamirDbHandler::new(Arc::new(db));
    handler
        .tx_registry
        .register(
            handle,
            InteractiveTx::new(
                tx,
                snapshot,
                session.session_id,
                session.user_id,
                "app".into(),
                "main".into(),
                lifetime,
                handler.tx_abort_release("app", "main"),
            ),
        )
        .expect("park transaction");
    (handler, session, handle)
}

fn read(limits: BatchLimits) -> BatchRequest {
    let mut batch = Batch::new();
    batch.limits(limits);
    batch
        .try_query("read", Query::from("items"))
        .expect("query registers");
    batch.build()
}

async fn execute(
    handler: &ShamirDbHandler,
    session: &Session,
    handle: u64,
    mut batch: BatchRequest,
) -> DbResponse {
    declare_live_scopes(handler.db(), "app", &mut batch).await;
    handler
        .tx_execute(session, CURRENT_QUERY_LANG_VERSION, "app", handle, batch)
        .await
}

async fn assert_removed(handler: &ShamirDbHandler, session: &Session, handle: u64) {
    assert!(matches!(
        handler.tx_registry.get_owned(handle, &session.session_id),
        Err(TxRegistryError::TxNotFound),
    ));
    match execute(handler, session, handle, read(BatchLimits::default())).await {
        DbResponse::Error { fault } => {
            assert_eq!(
                fault.code,
                shamir_query_types::wire::WireFaultCode::TxNotFound
            )
        }
        other => panic!("removed handle remained executable: {other:?}"),
    }
    assert!(handler.tx_registry.is_empty());
}

async fn repo_scope(
    db: &ShamirDb,
    repo: &str,
    fields: &[&str],
) -> (Rc<dyn FieldResolver>, ScopeTable) {
    let db = db.get_db("app").expect("db exists");
    let instance = db
        .get_repo(repo)
        .unwrap_or_else(|| panic!("repo {repo} exists"));
    let permit = instance
        .write_domain()
        .admit()
        .await
        .expect("write admission");
    let fence = instance
        .dictionary_incarnation_admitted(&permit)
        .await
        .expect("dictionary fence");
    let mgr = instance.repo_interner().await.expect("repo interner");
    let interner = mgr.get().await.expect("interner");
    let mut dict = LocalFieldDictionary::new();
    for field in fields {
        let key = interner
            .touch_ind(field)
            .unwrap_or_else(|e| panic!("interner touch {field:?}: {e}"))
            .into_key();
        let id = FieldId::new(key.id()).expect("interner issued a zero id");
        dict.touch(field, id).expect("dictionary touch failed");
    }
    (
        Rc::new(dict),
        ScopeTable {
            repo: repo.to_string(),
            incarnation: fence.incarnation.to_vec(),
        },
    )
}

// Existing server fixture convention: deep engine futures need a roomy stack.
fn on_big_stack<F, Fut>(body: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test runtime")
                .block_on(body())
        })
        .expect("spawn test thread")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

/// Inferred red before this seam: the pre-lock rounded budget allows the read.
#[test]
fn tiny_remaining_lifetime_expires_while_waiting_for_context() {
    on_big_stack(|| async {
        let lifetime = Duration::from_nanos(123_456_789);
        let (handler, session, handle) = fixture(lifetime).await;
        let it = handler
            .tx_registry
            .get_owned(handle, &session.session_id)
            .expect("registered handle");
        let guard = it.ctx().lock().await;
        let mut call = Box::pin(execute(
            &handler,
            &session,
            handle,
            read(BatchLimits::default()),
        ));
        // One explicit poll proves execution reached the held context lock.
        poll_fn(|cx| {
            assert!(matches!(call.as_mut().poll(cx), Poll::Pending));
            Poll::Ready(())
        })
        .await;
        tokio::time::advance(lifetime).await;
        assert!(it.remaining_lifetime().is_zero());
        drop(guard);
        drop(it);
        match call.await {
            DbResponse::Error { fault } => {
                let (code, _) = crate::db_handler::db_fault_parts(&fault);
                assert_eq!(code, "timeout")
            }
            other => panic!("expected cooperative execution timeout, got {other:?}"),
        }
        assert_removed(&handler, &session, handle).await;
    });
}

/// The cooperative deadline cut also covers by-condition write batches —
/// the named control for the #2596 shape: a large by-condition write that
/// would run long inside an interactive transaction is cut by the deadline
/// (BatchError::ExecutionTimedOut → wire `timeout`), never silently
/// partially applied, and the handle is removed.
///
/// Red-reason: if the whole-batch deadline check skips by-condition write
/// batches, the expired tx would instead execute the UPDATE (answering
/// `TxBatch` and keeping the handle) — the `timeout` fault + removed handle
/// here is exactly the deadline cut reaching the conditional write batch.
#[test]
fn expired_deadline_cuts_a_by_condition_update_batch_and_removes_the_handle() {
    on_big_stack(|| async {
        let lifetime = Duration::from_secs(300);
        let (handler, session, handle) = fixture(lifetime).await;
        let (resolver, scope) = repo_scope(handler.db(), "main", &["id", "v"]).await;

        // Seed a few rows the by-condition UPDATE would match.
        let mut seed = Batch::new();
        seed.scopes([scope.clone()]);
        for i in 0..4i64 {
            let op = insert("items")
                .row(doc! { "id" => i, "v" => 1_i64 })
                .build(resolver.as_ref())
                .expect("seed insert builds");
            seed.insert(format!("s{i}"), op);
        }
        handler
            .db()
            .execute_as(Actor::System, "app", &seed.build())
            .await
            .expect("seed rows");

        let mut batch = Batch::new();
        batch.scopes([scope]);
        let filter = filter_lte(resolver.as_ref(), "id", 3i64).expect("filter lowers");
        batch
            .try_update(
                "u",
                update("items")
                    .where_(filter)
                    .set(doc! { "v" => 0_i64 })
                    .scoped(resolver),
            )
            .expect("update registers");

        // Expire the remaining lifetime, then run the WHOLE batch: the
        // cooperative deadline cut must fire before any op is applied.
        tokio::time::advance(lifetime).await;
        match execute(&handler, &session, handle, batch.build()).await {
            DbResponse::Error { fault } => {
                let (code, _) = crate::db_handler::db_fault_parts(&fault);
                assert_eq!(code, "timeout")
            }
            other => panic!("expected deadline cut on by-condition batch, got {other:?}"),
        }
        assert_removed(&handler, &session, handle).await;
    });
}

/// Already correct on the base; red if the LimitExceeded removal arm is removed.
#[test]
fn work_limit_error_removes_handle() {
    on_big_stack(|| async {
        let (handler, session, handle) = fixture(Duration::from_secs(300)).await;
        let limits = BatchLimits {
            max_total_work: 0,
            ..BatchLimits::default()
        };
        match execute(&handler, &session, handle, read(limits)).await {
            DbResponse::Error { fault } => {
                let (code, _) = crate::db_handler::db_fault_parts(&fault);
                assert_eq!(code, "validation")
            }
            other => panic!("expected work-limit error, got {other:?}"),
        }
        assert_removed(&handler, &session, handle).await;
    });
}
