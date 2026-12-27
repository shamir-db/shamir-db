//! REST-session grant negotiation (#2618): `open_rest_session` negotiates
//! from the REST grant's OWN announced `[min,max]` range, before the session
//! is handed out — a grant that announces nothing or a disjoint range refuses
//! the session with the typed error, never the connection's negotiated major.

use shamir_connect::common::envelope::ResponseEnvelope;
use shamir_connect::common::time::UnixNanos;
use shamir_query_types::wire::codec::wire_encode;
use shamir_transport_tcp::framing::{read_frame, write_frame, MAX_FRAME_SIZE_DEFAULT};
use tokio::io::duplex;

use crate::client::{LifecycleHooks, TestRequestFrame};
use crate::error::ClientError;
use crate::{Client, DbResponse};

const AUTHORITY: &str = "db.example:7331";
const SERVER_VERSION: u64 = 7;
const TEST_PIN: [u8; 32] = [0x71; 32];

fn now_ns() -> u64 {
    UnixNanos::try_now().expect("clock").as_u64()
}

/// Hand the client the `RestSessionOpened` reply for its first (id-keyed)
/// application frame, with `query_version_min`/`query_version_max` in the
/// grant.
async fn answer_open_session(
    mut server_r: tokio::io::DuplexStream,
    mut server_w: tokio::io::DuplexStream,
    query_version_min: Option<u8>,
    query_version_max: Option<u8>,
) {
    let frame_bytes = read_frame(&mut server_r, MAX_FRAME_SIZE_DEFAULT)
        .await
        .expect("open session request");
    let frame = TestRequestFrame::from_msgpack(&frame_bytes).expect("proof frame");
    assert!(frame.proof_valid());
    let payload = wire_encode(&DbResponse::RestSessionOpened {
        handle: vec![0x21; 32],
        generation: 1,
        generation_nonce: vec![0x22; 32],
        certificate_sha256: vec![0x23; 32],
        expires_at_ns: now_ns().saturating_add(3600 * 1_000_000_000),
        query_version_min,
        query_version_max,
    })
    .expect("reply encode");
    let bytes = ResponseEnvelope::ok(frame.request_id, payload)
        .to_msgpack()
        .expect("envelope encode");
    write_frame(&mut server_w, &bytes)
        .await
        .expect("write reply");
}

/// A grant disjoint from this client's `[5,5]` range refuses the session
/// with the typed error that names both ranges.
#[tokio::test]
async fn a_disjoint_rest_grant_refuses_the_session_with_the_typed_error() {
    let (s2c_client, s2c_server) = duplex(64 * 1024);
    let (c2s_client, c2s_server) = duplex(64 * 1024);
    let client = Client::for_test_with_pin(
        s2c_client,
        c2s_client,
        LifecycleHooks::default(),
        TEST_PIN,
        SERVER_VERSION,
        None,
    );

    let server_task = tokio::spawn(answer_open_session(
        c2s_server,
        s2c_server,
        Some(1),
        Some(2),
    ));

    let result = client.open_rest_session(AUTHORITY).await;
    let Err(error) = result else {
        panic!("a disjoint REST grant must refuse the session");
    };
    match error {
        ClientError::QueryVersionIncompatible {
            client_min: 5,
            client_max: 5,
            server_min: Some(1),
            server_max: Some(2),
        } => {}
        other => panic!("expected QueryVersionIncompatible, got {other:?}"),
    }
    server_task.await.expect("server task");
}

/// A compatible grant negotiates from the GRANT, not the connection: the
/// session carries the grant's highest common major while the test client's
/// own connection slot stays at its 0 default.
#[tokio::test]
async fn a_compatible_rest_grant_negotiates_from_the_grant_not_the_connection() {
    let (s2c_client, s2c_server) = duplex(64 * 1024);
    let (c2s_client, c2s_server) = duplex(64 * 1024);
    let client = Client::for_test_with_pin(
        s2c_client,
        c2s_client,
        LifecycleHooks::default(),
        TEST_PIN,
        SERVER_VERSION,
        None,
    );
    assert_eq!(client.server_query_version(), 0);

    let server_task = tokio::spawn(answer_open_session(
        c2s_server,
        s2c_server,
        Some(5),
        Some(5),
    ));

    let session = client
        .open_rest_session(AUTHORITY)
        .await
        .expect("compatible REST grant must open the session");
    assert_eq!(session.query_version(), 5);
    // The value came from the GRANT's negotiation, not the connection's.
    assert_eq!(client.server_query_version(), 0);
    server_task.await.expect("server task");
}
