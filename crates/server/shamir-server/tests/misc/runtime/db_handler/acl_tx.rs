//! Shomer DAC wire enforcement and per-tx staging byte budget (`tx_too_large`).

use shamir_query_builder::batch::Batch;
use shamir_query_builder::doc;
use shamir_query_builder::filter::eq as filter_eq;
use shamir_query_builder::write::{delete, insert, update, upsert};
use shamir_query_builder::Query;
use shamir_query_types::read::OpSlot;

use shamir_connect::common::types::{BindingMode, TransportKind};
use shamir_connect::server::conn_services::ConnectionServices;
use shamir_connect::server::dispatch::RequestHandler;
use shamir_connect::server::session::{Session, SessionPermissions};
use shamir_server::db_handler::{DbRequest, DbResponse, ShamirDbHandler, TxLimitsCap};
use shamir_server::version::CURRENT_QUERY_LANG_VERSION;

use super::common::{
    decode, encode, execute_built, make_db_with_table, repo_scope, root_session, user_session,
};

/// Build a non-superuser session with a specific username.
///
/// `principal64(session.user_id)` projects the session's directory-minted
/// 16-byte user_id (`[0xCC; 16]` here) into a stable u64, which must differ
/// from the resource owner id set via `set_resource_meta` for the deny path
/// to trigger.
fn named_user_session(username: &str) -> Session {
    Session::new(
        [0xCC; 16],
        username.into(),
        SessionPermissions::from_roles(vec!["read_write".into()]),
        TransportKind::Tcp,
        BindingMode::TlsExporter,
        [0u8; 32],
        1_000_000,
    )
}

/// Shomer DAC end-to-end through the handler wire path.
///
/// Proves that `session_actor` → `ShamirDb::execute_as` → `authorize_access`
/// → `permits` is live on the `ShamirDbHandler::execute` entry point:
///
///   1. Seed a table as System (superuser session).
///   2. `set_resource_meta` to owner=User(1), mode=0o700 (owner-only).
///   3. A non-superuser session whose `principal64(user_id)` != 1 is DENIED.
///   4. A superuser session (Actor::Admin) is ALLOWED.
///
/// If `session_actor` were removed (always System) or `execute_as` skipped
/// the `authorize_access` call, assertion (3) would fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shomer_dac_denies_non_owner_through_handler_wire() {
    use shamir_db::access::{Actor, ResourceMeta, ResourcePath};

    let shamir = make_db_with_table("acl", "main", "secret").await;

    // Seed a row so Read has something to return on the allow path.
    let (resolver, scope) = repo_scope(&shamir, "acl", "main", &["id", "data"]).await;
    let mut b = Batch::new();
    b.id(1);
    b.scopes([scope.clone()]);
    b.return_only(std::iter::empty::<String>());
    b.try_upsert(
        "s",
        upsert("secret")
            .scoped(resolver.clone())
            .key(doc! { "id" => 1 })
            .value(doc! { "id" => 1, "data" => "classified" }),
    )
    .unwrap();
    shamir.execute("acl", &b.build()).await.expect("seed");

    // Restrict the table: owner=User(1), mode=0o700 (owner rwx, nobody else).
    shamir
        .set_resource_meta(
            &ResourcePath::table("acl", "main", "secret"),
            &ResourceMeta {
                owner: Actor::User(1),
                group: None,
                mode: 0o700,
            },
        )
        .await
        .expect("set_resource_meta");

    let handler = ShamirDbHandler::new(shamir);

    // --- Non-owner, non-superuser session → DENIED ---
    // "eve" projects (via principal64 over her session's directory-minted
    // user_id bytes [0xCC;16]) to a principal id that is NOT 1.
    let eve = named_user_session("eve");
    assert_ne!(
        shamir_types::access::principal64(eve.user_id),
        1,
        "eve's principal64 must differ from owner 1"
    );

    let mut b = Batch::new();
    b.id(2);
    b.scopes([scope]);
    b.try_query("r", Query::from("secret").with_scope(resolver))
        .expect("query registers");
    let read = execute_built("acl", b.build());
    let res = decode(
        &handler
            .handle(&eve, &encode(&read), &ConnectionServices::without_push(0))
            .await
            .unwrap(),
    );
    match res {
        DbResponse::Error { fault } => {
            let (code, message) = shamir_server::db_handler::db_fault_parts(&fault);
            // db/store are open here and only the TABLE is closed: the
            // refusal carries the SAME `unknown_table` code and text an
            // absent table answers (read-refusal parity: no existence
            // oracle).
            assert_eq!(
                code, "unknown_table",
                "non-owner should be denied; got code={code}, msg={message}"
            );
        }
        other => panic!("expected unknown_table error for eve, got {:?}", other),
    }

    // --- Superuser session (Actor::System) → ALLOWED ---
    let su = root_session();
    let res = decode(
        &handler
            .handle(&su, &encode(&read), &ConnectionServices::without_push(0))
            .await
            .unwrap(),
    );
    match res {
        DbResponse::Batch { response } => {
            let rows = &response.results.get(&OpSlot(0)).expect("r result").records;
            assert_eq!(rows.len(), 1, "superuser should see the seeded row");
        }
        other => panic!("expected Batch for superuser, got {:?}", other),
    }
}

// --------------------------------------------------------------------------
// Phase B Stage 8 — per-tx staging byte budget (`tx_too_large` abort).
// --------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tx_too_large_aborts_and_removes_handle() {
    let shamir = make_db_with_table("prod", "main", "items").await;
    // Tiny cap (32 bytes) — a single insert of a non-trivial row blows past it.
    let handler =
        ShamirDbHandler::new(shamir.clone()).with_tx_limits(TxLimitsCap { max_tx_bytes: 32 });
    let session = user_session();

    // BEGIN
    let begin = DbRequest::TxBegin {
        query_version: shamir_server::version::CURRENT_QUERY_LANG_VERSION,
        db: "prod".into(),
        repo: "main".into(),
        isolation: None,
    };
    let opened = decode(
        &handler
            .handle(
                &session,
                &encode(&begin),
                &ConnectionServices::without_push(0),
            )
            .await
            .unwrap(),
    );
    let tx_handle = match opened {
        DbResponse::TxOpened { tx_handle, .. } => tx_handle,
        other => panic!("expected TxOpened, got {:?}", other),
    };

    // EXECUTE — insert one row (well above 32 bytes once MessagePack-encoded).
    let (resolver, scope) = repo_scope(&shamir, "prod", "main", &["name", "tag"]).await;
    let mut b = Batch::new();
    b.id(3);
    b.scopes([scope]);
    let op = insert("items")
        .row(doc! {
            "name" => "Alice the Great",
            "tag" => "padding-to-blow-past-32-bytes",
        })
        .build(resolver.as_ref())
        .expect("insert builder");
    b.insert("ins", op);
    let body = b.build();
    let exec = DbRequest::TxExecute {
        query_version: shamir_server::version::CURRENT_QUERY_LANG_VERSION,
        db: "prod".into(),
        tx_handle,
        batch: body,
    };
    let res = decode(
        &handler
            .handle(
                &session,
                &encode(&exec),
                &ConnectionServices::without_push(0),
            )
            .await
            .unwrap(),
    );
    match res {
        DbResponse::Error { fault } => {
            let (code, message) = shamir_server::db_handler::db_fault_parts(&fault);
            assert_eq!(
                code, "tx_too_large",
                "expected tx_too_large, got {:?}",
                message
            );
        }
        other => panic!("expected tx_too_large Error, got {:?}", other),
    }

    // Verify the handle is gone — a follow-up COMMIT on it should now
    // surface `tx_not_found`, proving the abort removed it from the registry.
    let commit = DbRequest::TxCommit {
        query_version: shamir_server::version::CURRENT_QUERY_LANG_VERSION,
        visibility_wait: None,
        db: "prod".into(),
        tx_handle,
    };
    let after = decode(
        &handler
            .handle(
                &session,
                &encode(&commit),
                &ConnectionServices::without_push(0),
            )
            .await
            .unwrap(),
    );
    match after {
        DbResponse::Error { fault } => {
            let (code, _message) = shamir_server::db_handler::db_fault_parts(&fault);
            assert_eq!(code, "tx_not_found")
        }
        other => panic!("expected tx_not_found after abort, got {:?}", other),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tx_under_cap_passes_through() {
    let shamir = make_db_with_table("prod", "main", "items").await;
    // Generous cap — same insert as above must succeed.
    let handler = ShamirDbHandler::new(shamir.clone()).with_tx_limits(TxLimitsCap {
        max_tx_bytes: 64 * 1024 * 1024,
    });
    let session = user_session();

    let begin = DbRequest::TxBegin {
        query_version: shamir_server::version::CURRENT_QUERY_LANG_VERSION,
        db: "prod".into(),
        repo: "main".into(),
        isolation: None,
    };
    let tx_handle = match decode(
        &handler
            .handle(
                &session,
                &encode(&begin),
                &ConnectionServices::without_push(0),
            )
            .await
            .unwrap(),
    ) {
        DbResponse::TxOpened { tx_handle, .. } => tx_handle,
        other => panic!("expected TxOpened, got {:?}", other),
    };
    let (resolver, scope) = repo_scope(&shamir, "prod", "main", &["name"]).await;
    let mut b = Batch::new();
    b.id(4);
    b.scopes([scope]);
    let op = insert("items")
        .row(doc! { "name" => "Alice" })
        .build(resolver.as_ref())
        .expect("insert builder");
    b.insert("ins", op);
    let body = b.build();
    let res = decode(
        &handler
            .handle(
                &session,
                &encode(&DbRequest::TxExecute {
                    query_version: shamir_server::version::CURRENT_QUERY_LANG_VERSION,
                    db: "prod".into(),
                    tx_handle,
                    batch: body,
                }),
                &ConnectionServices::without_push(0),
            )
            .await
            .unwrap(),
    );
    assert!(matches!(res, DbResponse::TxBatch { .. }), "got {:?}", res);
}

// --------------------------------------------------------------------------
// Interactive-tx byte budget reaching the CONDITIONAL write path
// (`tx.set_staged_limit` → engine `RowBudget` charges the rows a
// by-condition UPDATE / DELETE collects, refusing mid-scan with
// `tx_too_large` before the whole batch is staged).
// --------------------------------------------------------------------------

/// Seed `n` rows `{ id: i, data: <~130-byte value> }` — a handful of them
/// already overshoot a 512-byte staged budget.
async fn seed_padded_rows(shamir: &shamir_db::ShamirDb, db: &str, repo: &str, table: &str, n: i64) {
    let (resolver, scope) = repo_scope(shamir, db, repo, &["id", "data"]).await;
    let mut b = Batch::new();
    b.scopes([scope]);
    for i in 0..n {
        let op = insert(table)
            .row(doc! {
                "id" => i,
                "data" => format!("pad-{i:04}-{}", "x".repeat(120)),
            })
            .build(resolver.as_ref())
            .expect("seed insert builder");
        b.insert(format!("s{i}"), op);
    }
    shamir.execute(db, &b.build()).await.expect("seed rows");
}

/// BEGIN an interactive transaction, returning its handle.
async fn tx_begin(handler: &ShamirDbHandler, session: &Session, db: &str) -> u64 {
    let opened = decode(
        &handler
            .handle(
                session,
                &encode(&DbRequest::TxBegin {
                    query_version: CURRENT_QUERY_LANG_VERSION,
                    db: db.into(),
                    repo: "main".into(),
                    isolation: None,
                }),
                &ConnectionServices::without_push(0),
            )
            .await
            .unwrap(),
    );
    match opened {
        DbResponse::TxOpened { tx_handle, .. } => tx_handle,
        other => panic!("expected TxOpened, got {other:?}"),
    }
}

/// Run one batch inside the interactive transaction.
async fn tx_exec(
    handler: &ShamirDbHandler,
    session: &Session,
    db: &str,
    tx_handle: u64,
    batch: shamir_db::query::batch::BatchRequest,
) -> DbResponse {
    decode(
        &handler
            .handle(
                session,
                &encode(&DbRequest::TxExecute {
                    query_version: CURRENT_QUERY_LANG_VERSION,
                    db: db.into(),
                    tx_handle,
                    batch,
                }),
                &ConnectionServices::without_push(0),
            )
            .await
            .unwrap(),
    )
}

/// Assert the response is the staged-budget refusal.
fn assert_tx_too_large(res: &DbResponse) {
    match res {
        DbResponse::Error { fault } => {
            let (code, message) = shamir_server::db_handler::db_fault_parts(fault);
            assert_eq!(code, "tx_too_large", "expected tx_too_large, got {message}");
        }
        other => panic!("expected tx_too_large Error, got {other:?}"),
    }
}

/// A large UPDATE-by-condition inside an interactive transaction whose
/// staged rows exceed the interactive `max_tx_bytes` is refused.
///
/// Red-reason: before the interactive `max_tx_bytes` reached the conditional
/// write via `tx.set_staged_limit` (tx_handlers.rs:531 → engine
/// `RowBudget::of`/`charge`, row_budget.rs:17-27), a by-condition UPDATE
/// charged only the insert path: it collected and staged EVERY matched row
/// and any refusal could only come from the post-execution
/// `staged_bytes > max_tx_bytes` check (tx_handlers.rs:560) — i.e. at the
/// very end of the whole batch, after the full scan was staged, not from
/// the byte budget reaching the write path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tx_large_update_by_condition_refused_over_interactive_byte_budget() {
    let shamir = make_db_with_table("prod", "main", "items").await;
    seed_padded_rows(&shamir, "prod", "main", "items", 20).await;
    let handler =
        ShamirDbHandler::new(shamir.clone()).with_tx_limits(TxLimitsCap { max_tx_bytes: 512 });
    let session = user_session();
    let tx_handle = tx_begin(&handler, &session, "prod").await;

    let (resolver, scope) = repo_scope(&shamir, "prod", "main", &["id", "data"]).await;
    let mut b = Batch::new();
    b.scopes([scope]);
    let filter = filter_eq(resolver.as_ref(), "id", 0i64).expect("filter lowers");
    let op = update("items")
        .where_(filter)
        .set(doc! { "data" => "updated" })
        .scoped(resolver.clone())
        .build()
        .expect("update builder");
    b.try_update("u", op).expect("update registers");

    let res = tx_exec(&handler, &session, "prod", tx_handle, b.build()).await;
    assert_tx_too_large(&res);
}

/// Same red-reason as the UPDATE case, for DELETE-by-condition: before the
/// staged limit reached the conditional path, the whole-table match was
/// staged first and only the end-of-batch `staged_bytes` check could refuse.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tx_large_delete_by_condition_refused_over_interactive_byte_budget() {
    let shamir = make_db_with_table("prod", "main", "items").await;
    seed_padded_rows(&shamir, "prod", "main", "items", 20).await;
    let handler =
        ShamirDbHandler::new(shamir.clone()).with_tx_limits(TxLimitsCap { max_tx_bytes: 512 });
    let session = user_session();
    let tx_handle = tx_begin(&handler, &session, "prod").await;

    let (resolver, scope) = repo_scope(&shamir, "prod", "main", &["id", "data"]).await;
    let mut b = Batch::new();
    b.scopes([scope]);
    let filter = filter_eq(resolver.as_ref(), "id", 0i64).expect("filter lowers");
    let op = delete("items")
        .where_(filter)
        .scoped(resolver.clone())
        .build()
        .expect("delete builder");
    b.try_delete("d", op).expect("delete registers");

    let res = tx_exec(&handler, &session, "prod", tx_handle, b.build()).await;
    assert_tx_too_large(&res);
}

/// Named check that the interactive `max_tx_bytes` reaches the CONDITIONAL
/// write path: the SAME statement-by-condition is accepted while under the
/// budget and refused over it — a behaviour flip driven purely by
/// `set_staged_limit`, not by statement shape or wording.
///
/// Red-reason: on a build where the limit does not reach the conditional
/// write, the generous-cap leg behaves the same but the tiny-cap leg would
/// either succeed (nothing charges the budget) or refuse only via the
/// end-of-batch staged-size check — the under/over flip observed here is
/// exactly the `RowBudget` charge of the conditional write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tx_update_by_condition_accepted_under_budget_refused_over_it() {
    let shamir = make_db_with_table("prod", "main", "items").await;
    // Two small rows fit a 512-byte budget; twenty do not.
    seed_padded_rows(&shamir, "prod", "main", "items", 2).await;
    let session = user_session();

    let build = |max_tx_bytes: usize| {
        ShamirDbHandler::new(shamir.clone()).with_tx_limits(TxLimitsCap { max_tx_bytes })
    };

    // UNDER the budget: the same conditional UPDATE is accepted.
    let handler = build(512);
    let tx_handle = tx_begin(&handler, &session, "prod").await;
    let (resolver, scope) = repo_scope(&shamir, "prod", "main", &["id", "data"]).await;
    let mut b = Batch::new();
    b.scopes([scope]);
    let filter = filter_eq(resolver.as_ref(), "id", 0i64).expect("filter lowers");
    let op = update("items")
        .where_(filter)
        .set(doc! { "data" => "updated" })
        .scoped(resolver.clone())
        .build()
        .expect("update builder");
    b.try_update("u", op).expect("update registers");
    let res = tx_exec(&handler, &session, "prod", tx_handle, b.build()).await;
    assert!(
        matches!(res, DbResponse::TxBatch { .. }),
        "same statement must be accepted under the budget, got {res:?}"
    );

    // OVER the budget: the identical statement is refused.
    seed_padded_rows(&shamir, "prod", "main", "items", 18).await;
    let handler = build(512);
    let tx_handle = tx_begin(&handler, &session, "prod").await;
    let (resolver, scope) = repo_scope(&shamir, "prod", "main", &["id", "data"]).await;
    let mut b = Batch::new();
    b.scopes([scope]);
    let filter = filter_eq(resolver.as_ref(), "id", 0i64).expect("filter lowers");
    let op = update("items")
        .where_(filter)
        .set(doc! { "data" => "updated" })
        .scoped(resolver.clone())
        .build()
        .expect("update builder");
    b.try_update("u", op).expect("update registers");
    let res = tx_exec(&handler, &session, "prod", tx_handle, b.build()).await;
    assert_tx_too_large(&res);
}
