//! The transport, over real TLS sockets on loopback.

use std::time::{Duration, Instant};

use opensaic_client::testing::{FakeServer, Fault, Reply};
use opensaic_client::{Env, Timeouts, Trust};
use opensaic_protocol::{Effect, HttpMethod, ProtocolError, SaicRegion, WireRequest};

const HOST: &str = "gateway-mg-eu.soimt.com";

fn request(effect: Effect) -> WireRequest {
    WireRequest::new(HttpMethod::Post, HOST, "/x", vec![], b"{}".to_vec(), effect).unwrap()
}

#[tokio::test]
async fn the_header_case_of_a_real_request_arrives() {
    let server = FakeServer::builder()
        .start(|_| Reply::status(200, "{}"))
        .await
        .unwrap();
    let token = "synthetic".into();
    let session = opensaic_protocol::requests::Session {
        region: SaicRegion::Eu,
        token: &token,
    };
    let request = session.vehicle_list(1_798_099_509_123).unwrap();
    server.env().unwrap().send(&request).await.unwrap();
    let arrived = server.requests().remove(0);
    assert_eq!(arrived.host, HOST);
    let names: Vec<&str> = arrived.headers().iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        [
            "Host",
            "User-Agent",
            "Content-Type",
            "Accept",
            "Accept-Encoding",
            "REGION",
            "APP-SEND-DATE",
            "APP-CONTENT-ENCRYPTED",
            "tenant-id",
            "User-Type",
            "APP-LANGUAGE-TYPE",
            "blade-auth",
            "APP-VERIFICATION-STRING",
            "ORIGINAL-CONTENT-TYPE",
            "Connection",
        ]
    );
}

#[tokio::test]
async fn a_bad_certificate_stops_the_request() {
    for (fault, words) in [
        (Fault::UnknownAuthority, "public authority"),
        (Fault::WrongPrivateKey, "does not hold the key"),
        (Fault::Expired, "expired"),
        (Fault::NotYetValid, "not valid yet"),
        (Fault::WrongName, "another host"),
    ] {
        let server = FakeServer::builder()
            .fault(HOST, fault)
            .start(|_| Reply::status(200, "{}"))
            .await
            .unwrap();
        let env = server.env().unwrap();
        // Not a byte was sent, so even a command has a known outcome.
        let error = env.send(&request(Effect::Change)).await.unwrap_err();
        assert!(matches!(error, ProtocolError::Transport(_)), "{error:?}");
        assert!(error.to_string().contains(words), "{fault:?}: {error}");
        assert!(server.requests().is_empty());
    }
}

#[tokio::test]
async fn the_public_roots_do_not_accept_the_fake_server() {
    let server = FakeServer::builder()
        .start(|_| Reply::status(200, "{}"))
        .await
        .unwrap();
    let transport = server.transport(Trust::new());
    assert!(transport.send(&request(Effect::Read)).await.is_err());
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn a_lost_answer_means_more_for_a_command() {
    let short = Timeouts {
        connect: Duration::from_secs(10),
        read: Duration::from_millis(200),
        control: Duration::from_millis(200),
    };
    for reply in [
        Reply::drop_connection(),
        Reply::hang(),
        Reply::raw("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{"),
        Reply::raw("HTTP/1.1 302 Found\r\nLocation: https://example.com/\r\n\r\n"),
        Reply::raw("nonsense\r\n\r\n"),
    ] {
        let given = reply.clone();
        let server = FakeServer::builder()
            .start(move |_| given.clone())
            .await
            .unwrap();
        let transport = server
            .transport(server.trust().unwrap())
            .with_timeouts(short);
        let began = Instant::now();
        let read = transport.send(&request(Effect::Read)).await.unwrap_err();
        assert!(
            matches!(read, ProtocolError::Transport(_) | ProtocolError::Decode(_)),
            "{reply:?}: {read:?}"
        );
        let change = transport.send(&request(Effect::Change)).await.unwrap_err();
        assert!(
            matches!(change, ProtocolError::OutcomeUnknown(_)),
            "{reply:?}: {change:?}"
        );
        assert!(began.elapsed() < Duration::from_secs(8));
        assert_eq!(server.requests().len(), 2, "nothing is repeated");
    }
}

#[tokio::test]
async fn an_answer_after_a_pause_is_waited_for() {
    let server = FakeServer::builder()
        .start(|_| Reply::status(503, "late").after(Duration::from_millis(50)))
        .await
        .unwrap();
    let env = server.env().unwrap();
    let answer = env.send(&request(Effect::Change)).await.unwrap();
    assert_eq!((answer.status, answer.body.as_slice()), (503, &b"late"[..]));
}

#[tokio::test]
async fn a_long_answer_is_refused() {
    let server = FakeServer::builder()
        .start(|_| Reply::status(200, "0123456789"))
        .await
        .unwrap();
    let transport = server.transport(server.trust().unwrap()).with_max_body(9);
    let error = transport.send(&request(Effect::Read)).await.unwrap_err();
    assert!(matches!(error, ProtocolError::Decode(_)));
    assert!(format!("{transport:?}").contains("Timeouts"));
}

#[tokio::test]
async fn nobody_listening_is_a_transport_failure() {
    let server = FakeServer::builder()
        .start(|_| Reply::status(200, ""))
        .await
        .unwrap();
    let transport = server.transport(server.trust().unwrap());
    drop(server);
    // The listener goes away once its task has ended.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let error = transport.send(&request(Effect::Change)).await.unwrap_err();
    assert!(matches!(error, ProtocolError::Transport(_)), "{error:?}");
}
