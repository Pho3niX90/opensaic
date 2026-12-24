//! The client against a fake SAIC, over real TLS sockets on loopback.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use opensaic_client::testing::{Captured, FakeEnv, FakeSaic, FakeServer, Reply, self_test};
use opensaic_client::{
    CommandReply, Env, PasswordFuture, RenewalReason, SaicClient, SaicConfig, SaicCredentials,
    SaicSession, SaicVehicle, Username,
};
use opensaic_protocol::commands::{
    ChargeCurrentLimit, Command, SunroofAction, TailgateAction, TargetSoc, WindowsAction,
};
use opensaic_protocol::requests::{
    AlarmType, ChargingReservation, ClockTime, MessageAction, MessageGroup, ReservationMode,
    Session,
};
use opensaic_protocol::responses::decode_empty;
use opensaic_protocol::{ProtocolError, SaicRegion, Secret, WireRequest};
use serde_json::json;

/// Gives a password, and keeps why it was asked and what came of it.
struct Account {
    password: Secret,
    asked: Mutex<Vec<RenewalReason>>,
    sessions: Mutex<Vec<SaicSession>>,
}

impl SaicCredentials for Account {
    fn password(&self, reason: RenewalReason) -> PasswordFuture<'_> {
        self.asked.lock().unwrap().push(reason);
        Box::pin(async { Ok(self.password.clone()) })
    }

    fn session_changed(&self, session: &SaicSession) {
        self.sessions.lock().unwrap().push(session.clone());
    }
}

struct World {
    saic: Arc<FakeSaic>,
    server: FakeServer,
    env: Arc<FakeEnv>,
    account: Arc<Account>,
    client: SaicClient<Arc<FakeEnv>>,
}

type Rule = dyn Fn(&Captured, &FakeSaic) -> Option<Reply> + Send + Sync;

impl World {
    async fn new() -> Self {
        Self::with(|_, _| None).await
    }

    /// `rule` may answer a request instead of the fake SAIC.
    async fn with(
        rule: impl Fn(&Captured, &FakeSaic) -> Option<Reply> + Send + Sync + 'static,
    ) -> Self {
        Self::build(FakeSaic::password(), Box::new(rule)).await
    }

    async fn build(password: Secret, rule: Box<Rule>) -> Self {
        let saic = Arc::new(FakeSaic::new(SaicRegion::Eu));
        let answers = saic.clone();
        let server = FakeServer::builder()
            .start(move |r| rule(r, &answers).unwrap_or_else(|| answers.answer(r)))
            .await
            .unwrap();
        let env = Arc::new(server.env().unwrap());
        let account = Arc::new(Account {
            password,
            asked: Mutex::default(),
            sessions: Mutex::default(),
        });
        let client = SaicClient::new(env.clone(), config(), account.clone());
        Self {
            saic,
            server,
            env,
            account,
            client,
        }
    }

    fn car(&self) -> SaicVehicle<Arc<FakeEnv>> {
        self.car_of(FakeSaic::SERIES)
    }

    fn car_of(&self, series: &str) -> SaicVehicle<Arc<FakeEnv>> {
        self.client.vehicle_by_vin(FakeSaic::VIN, series)
    }

    /// The event id of each request to a path, in order.
    fn event_ids(&self, path: &str) -> Vec<String> {
        self.server
            .requests_for(path)
            .iter()
            .map(|r| r.header("event-id").unwrap().to_owned())
            .collect()
    }

    fn asked(&self) -> Vec<RenewalReason> {
        self.account.asked.lock().unwrap().clone()
    }
}

fn config() -> SaicConfig {
    SaicConfig {
        region: SaicRegion::Eu,
        username: Username::Email(FakeSaic::EMAIL.into()),
        oauth: FakeSaic::oauth().unwrap(),
        device: Some("a synthetic device".into()),
    }
}

const CONTROL: &str = "/vehicle/control";
const LOCK: Command = Command::LockDoors;
const OPENING: [Command; 5] = [
    Command::UnlockDoors,
    Command::OpenTailgateLatch,
    Command::Windows(WindowsAction::Open),
    Command::Windows(WindowsAction::Ventilate),
    Command::Sunroof(SunroofAction::Open),
];

fn is_control(request: &Captured) -> bool {
    request.path().ends_with(CONTROL)
}

fn starts(request: &Captured) -> bool {
    request.header("event-id") == Some("0")
}

// ------------------------------------------------------------------------------ session ----

#[tokio::test]
async fn ten_callers_share_one_sign_in() {
    let world = World::new().await;
    let calls = (0..10).map(|_| {
        let client = world.client.clone();
        tokio::spawn(async move { client.list_vehicles().await })
    });
    for call in calls.collect::<Vec<_>>() {
        assert_eq!(call.await.unwrap().unwrap().len(), 1);
    }
    assert_eq!(world.saic.sign_ins(), 1);
    assert_eq!(world.asked(), [RenewalReason::SignIn]);
    let stored = world.account.sessions.lock().unwrap().clone();
    assert_eq!(world.client.session().await.as_ref(), stored.first());
    assert_eq!(stored[0].expires_at_ms, 1_798_099_509_123 + 3_600_000);
}

#[tokio::test]
async fn ten_callers_try_a_wrong_password_once() {
    let world = World::build("wrong".into(), Box::new(|_, _| None)).await;
    let calls = (0..10).map(|_| {
        let client = world.client.clone();
        tokio::spawn(async move { client.list_vehicles().await })
    });
    // All of them come before the first answer: each one waits on this thread.
    for call in calls.collect::<Vec<_>>() {
        let error = call.await.unwrap().unwrap_err();
        assert!(matches!(error, ProtocolError::ServerRejected(_)));
    }
    assert_eq!(world.server.requests_for("/oauth/token").len(), 1);
    // A later call may try again.
    assert!(world.client.login().await.is_err());
    assert_eq!(world.server.requests_for("/oauth/token").len(), 2);
}

#[tokio::test]
async fn an_unknown_oauth_client_is_not_an_ended_session() {
    let world = World::new().await;
    let mut config = config();
    config.oauth = opensaic_protocol::keys::OAuthClientCredentials::new("other", "other").unwrap();
    let client = SaicClient::new(world.env.clone(), config, world.account.clone());
    let error = client.list_vehicles().await.unwrap_err();
    assert!(matches!(error, ProtocolError::ServerRejected(_)));
    assert_eq!(world.server.connections(), 1);
}

#[tokio::test]
async fn a_session_is_renewed_before_it_ends() {
    let world = World::new().await;
    world.client.list_vehicles().await.unwrap();
    world.env.advance(Duration::from_secs(3500));
    world.client.list_vehicles().await.unwrap();
    assert_eq!(world.saic.sign_ins(), 1);
    world.env.advance(Duration::from_secs(50));
    world.client.list_vehicles().await.unwrap();
    assert_eq!(world.saic.sign_ins(), 2);
    assert_eq!(
        world.asked(),
        [RenewalReason::SignIn, RenewalReason::Expiring]
    );
}

#[tokio::test]
async fn a_stored_session_needs_no_sign_in() {
    let world = World::new().await;
    world.client.login().await.unwrap();
    let session = world.client.session().await.unwrap();
    let client = SaicClient::new(world.env.clone(), config(), world.account.clone())
        .with_session(session.clone());
    client.list_vehicles().await.unwrap();
    assert_eq!(world.saic.sign_ins(), 1);
    let shown = format!("{client:?} {session:?} {:?}", world.car());
    for hidden in [
        "synthetic-token",
        FakeSaic::EMAIL,
        FakeSaic::VIN,
        "test_secret",
    ] {
        assert!(!shown.contains(hidden), "{shown}");
    }
}

#[tokio::test]
async fn an_evicted_read_signs_in_and_goes_on() {
    let world = World::new().await;
    world.client.list_vehicles().await.unwrap();
    world.saic.evict();
    world.client.list_vehicles().await.unwrap();
    world.saic.evict();
    world.car().status().await.unwrap();
    assert_eq!(world.saic.sign_ins(), 3);
    assert_eq!(
        world.asked(),
        [
            RenewalReason::SignIn,
            RenewalReason::Evicted,
            RenewalReason::Evicted
        ]
    );
}

/// The second refusal arrives when the first caller has signed in again already. It is about
/// the old session, and must not end the new one.
#[tokio::test]
async fn a_late_refusal_does_not_end_a_new_session() {
    let refused = AtomicU32::new(0);
    let world = World::with(move |r, _| {
        let old = r.header("blade-auth") == Some("synthetic-token-1");
        (old && r.path().ends_with("/vehicle/list")).then(|| {
            let nth = refused.fetch_add(1, Ordering::SeqCst);
            Reply::status(401, "").after(Duration::from_millis(400 * u64::from(nth)))
        })
    })
    .await;
    world.client.login().await.unwrap();
    let (a, b) = tokio::join!(world.client.list_vehicles(), world.client.list_vehicles());
    assert!(a.is_ok() && b.is_ok());
    assert_eq!(world.server.requests_for("/vehicle/list").len(), 4);
    assert_eq!(world.saic.sign_ins(), 2);
}

#[tokio::test]
async fn a_server_that_always_refuses_is_asked_twice() {
    let world = World::with(|r, _| {
        (!r.path().ends_with("/oauth/token")).then(|| Reply::status(403, "denied"))
    })
    .await;
    let error = world.client.list_vehicles().await.unwrap_err();
    assert!(matches!(error, ProtocolError::SessionExpired(_)));
    assert_eq!(world.server.requests_for("/vehicle/list").len(), 2);
    let error = world.car().status().await.unwrap_err();
    assert!(matches!(error, ProtocolError::SessionExpired(_)));
    assert_eq!(world.event_ids("/vehicle/status"), ["0", "0"]);
}

#[tokio::test]
async fn a_phone_account_signs_in() {
    let world = World::with(|r, saic| {
        r.path().ends_with("/oauth/token").then(|| {
            let data = json!({"access_token": "synthetic-token-9", "expires_in": 60});
            saic.seal(r, &json!({"code": 0, "data": data}), None)
        })
    })
    .await;
    let config = SaicConfig {
        username: Username::Phone {
            country_code: "49".into(),
            number: "5550001234".into(),
        },
        device: None,
        ..config()
    };
    assert_eq!(format!("{:?}", config.username), "Phone(***)");
    let client = SaicClient::new(world.env.clone(), config, world.account.clone());
    client.login().await.unwrap();
    let session = client.session().await.unwrap();
    assert_eq!(session.token.expose(), "synthetic-token-9");
}

/// The fake server must notice a wrong request, or the other tests prove little.
#[tokio::test]
async fn a_changed_request_is_refused() {
    let world = World::new().await;
    world.client.login().await.unwrap();
    let token = world.client.session().await.unwrap().token;
    let session = Session {
        region: SaicRegion::Eu,
        token: &token,
    };
    let build = || session.set_alarm_switches(FakeSaic::VIN, &[], 1_798_099_509_123);
    let send = async |request: WireRequest| {
        let answer = world.env.send(&request).await.unwrap();
        decode_empty(&answer)
    };
    send(build().unwrap()).await.unwrap();
    for name in [
        "APP-VERIFICATION-STRING",
        "APP-SEND-DATE",
        "tenant-id",
        "REGION",
        "blade-auth",
        "ORIGINAL-CONTENT-TYPE",
    ] {
        let mut changed = build().unwrap();
        let header = changed.headers.iter_mut().find(|(k, _)| k == name);
        header.unwrap().1.push('0');
        assert!(send(changed).await.is_err(), "{name}");
    }
    assert_eq!(world.saic.commands().len(), 1);
}

// ------------------------------------------------------------------------------- events ----

#[tokio::test]
async fn an_event_is_asked_about_until_the_car_answers() {
    let world = World::new().await;
    world.saic.answer_after(4);
    let status = world.car().status().await.unwrap();
    assert_eq!(status.soc_percent, Some(64.0));
    assert_eq!(
        world.event_ids("/vehicle/status"),
        ["0", "7001", "7001", "7001", "7001"]
    );
    world.saic.answer_after(0);
    let charging = world.car().charging_mgmt_data().await.unwrap();
    assert_eq!(charging.target_soc, Some(TargetSoc::P80));
    assert_eq!(world.event_ids("/vehicle/charging/mgmtData"), ["0"]);
}

#[tokio::test]
async fn a_stored_status_starts_no_event() {
    let world = World::new().await;
    let stored = world.car().status_cached().await.unwrap();
    assert_eq!(stored.online, Some(true));
    assert_eq!(stored.status.odometer_km, Some(12_345.0));
    let requests = world.server.requests_for("/vehicle/status/cache");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].header("event-id"), None);
}

#[tokio::test]
async fn a_car_that_never_answers_is_given_up_on() {
    let world = World::new().await;
    world.saic.answer_after(1000);
    let error = world.car().status().await.unwrap_err();
    assert!(
        matches!(error, ProtocolError::VehicleUnreachable(_)),
        "{error:?}"
    );
    // One question every three seconds, for thirty.
    assert_eq!(world.event_ids("/vehicle/status").len(), 11);

    let error = world.car().send_command(&LOCK).await.unwrap_err();
    assert!(
        matches!(error, ProtocolError::OutcomeUnknown(_)),
        "{error:?}"
    );
    let ids = world.event_ids(CONTROL);
    assert_eq!(ids.len(), 31);
    assert_eq!(ids.iter().filter(|id| *id == "0").count(), 1);
    assert_eq!(world.saic.commands().len(), 1);
}

#[tokio::test]
async fn an_error_while_asking_is_not_the_end() {
    // The first two questions are told that the car is out of reach.
    let asked = AtomicU32::new(0);
    let world = World::with(move |r, saic| {
        let question = is_control(r) && !starts(r);
        (question && asked.fetch_add(1, Ordering::SeqCst) < 2)
            .then(|| saic.seal(r, &json!({"code": 4, "message": "try again later"}), None))
    })
    .await;
    world.car().send_command(&LOCK).await.unwrap();
    assert_eq!(world.event_ids(CONTROL), ["0", "7001", "7001", "7001"]);
}

#[tokio::test]
async fn an_error_until_the_end_is_what_it_is() {
    let world = World::new().await;
    world.saic.refuse_polls(4, "try again later");
    let error = world.car().status().await.unwrap_err();
    assert!(matches!(error, ProtocolError::VehicleUnreachable(_)));
    // The car may be waking up, and act later.
    let error = world.car().send_command(&LOCK).await.unwrap_err();
    assert!(matches!(error, ProtocolError::OutcomeUnknown(_)));
    assert!(error.to_string().contains("code 4"), "{error}");
    // These say that it will not.
    world.saic.refuse_polls(8, "Vehicle not locked.");
    let error = world.car().send_command(&LOCK).await.unwrap_err();
    assert!(matches!(error, ProtocolError::VehicleNotLocked(_)));
    world.saic.refuse_polls(7, "no");
    let error = world.car().send_command(&LOCK).await.unwrap_err();
    assert_eq!(error.code(), Some("7"));
}

#[tokio::test]
async fn refusals_are_told_apart() {
    let world = World::new().await;
    for (code, message, fits) in [
        (
            4,
            "The remote control instruction failed",
            (|e| matches!(e, ProtocolError::VehicleUnreachable(_))) as fn(&ProtocolError) -> bool,
        ),
        (6, "Service not available", |e| {
            matches!(e, ProtocolError::ServiceUnavailable(_))
        }),
        (8, "Vehicle not locked.", |e| {
            matches!(e, ProtocolError::VehicleNotLocked(_))
        }),
        (8, "Too many commands, start the car with its key", |e| {
            matches!(e, ProtocolError::RequestRejected(_))
        }),
        (999, "odd", |e| {
            matches!(e, ProtocolError::ServerRejected(_))
        }),
    ] {
        world.saic.refuse_next(code, message);
        let error = world.car().send_command(&LOCK).await.unwrap_err();
        assert!(fits(&error), "{code}: {error:?}");
    }
    assert!(world.saic.commands().is_empty());
    assert_eq!(world.event_ids(CONTROL), ["0"; 5]);
    assert_eq!(world.saic.sign_ins(), 1);
}

// ----------------------------------------------------------------- commands are sent once ----

/// Every way an answer to the first request can be lost or unreadable, after the car acted.
#[tokio::test]
async fn a_command_with_an_unreadable_answer_is_never_sent_again() {
    type Answer = fn(&Captured, &FakeSaic) -> Reply;
    let answers: [(&str, Answer); 8] = [
        ("dropped", |_, _| Reply::drop_connection()),
        ("cut short", |_, _| {
            Reply::raw("HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n{")
        }),
        ("a gateway's page", |_, _| {
            Reply::status(502, "<html>bad gateway</html>")
        }),
        ("not JSON", |_, _| Reply::status(200, "<html>hello</html>")),
        ("no code", |r, saic| saic.seal(r, &json!({}), None)),
        ("no event and no data", |r, saic| {
            saic.seal(r, &json!({"code": 0}), None)
        }),
        ("an event id that would send it again", |r, saic| {
            saic.seal(r, &json!({"code": 0}), Some("0"))
        }),
        ("a redirect", |_, _| {
            Reply::raw("HTTP/1.1 307 Moved\r\nLocation: https://example.com/\r\n\r\n")
        }),
    ];
    for (name, reply) in answers {
        let world = World::with(move |r, saic| {
            is_control(r).then(|| {
                let _ = saic.answer(r);
                reply(r, saic)
            })
        })
        .await;
        for command in [LOCK, Command::UnlockDoors] {
            let before = world.event_ids(CONTROL).len();
            let error = world.car().send_command(&command).await.unwrap_err();
            assert!(
                matches!(error, ProtocolError::OutcomeUnknown(_)),
                "{name}: {error:?}"
            );
            assert_eq!(world.event_ids(CONTROL).len(), before + 1, "{name}");
        }
        assert_eq!(world.event_ids(CONTROL), ["0", "0"], "{name}");
        assert_eq!(world.saic.commands().len(), 2, "{name}");
        assert_eq!(world.saic.sign_ins(), 1, "{name}");
    }
}

#[tokio::test]
async fn a_lost_question_is_asked_again() {
    let asked = AtomicU32::new(0);
    let world = World::with(move |r, _| {
        if !is_control(r) || starts(r) {
            return None;
        }
        match asked.fetch_add(1, Ordering::SeqCst) {
            0 => Some(Reply::drop_connection()),
            1 => Some(Reply::status(502, "<html></html>")),
            2 => Some(Reply::status(200, "nonsense")),
            _ => None,
        }
    })
    .await;
    world
        .car()
        .send_command(&Command::UnlockDoors)
        .await
        .unwrap();
    assert_eq!(
        world.event_ids(CONTROL),
        ["0", "7001", "7001", "7001", "7001"]
    );
    assert_eq!(world.saic.commands().len(), 1);
}

#[tokio::test]
async fn questions_that_are_all_lost_leave_the_outcome_open() {
    let world =
        World::with(|r, _| (is_control(r) && !starts(r)).then(Reply::drop_connection)).await;
    let error = world.car().send_command(&LOCK).await.unwrap_err();
    assert!(matches!(error, ProtocolError::OutcomeUnknown(_)));
    let ids = world.event_ids(CONTROL);
    assert_eq!(ids.iter().filter(|id| *id == "0").count(), 1);
}

#[tokio::test]
async fn a_command_turned_away_with_its_session_is_sent_once_more() {
    let world = World::new().await;
    world.client.login().await.unwrap();
    world.saic.evict();
    let receipt = world.car().send_command(&LOCK).await.unwrap();
    assert!(!receipt.is_opening_action);
    assert!(matches!(receipt.reply, CommandReply::Control(_)));
    assert_eq!(world.event_ids(CONTROL), ["0", "0", "7001"]);
    assert_eq!(world.saic.commands().len(), 1);

    // And no more than once.
    let world = World::with(|r, _| is_control(r).then(|| Reply::status(401, ""))).await;
    let error = world.car().send_command(&LOCK).await.unwrap_err();
    assert!(matches!(error, ProtocolError::SessionExpired(_)));
    assert_eq!(world.event_ids(CONTROL), ["0", "0"]);
}

#[tokio::test]
async fn a_command_that_opens_the_car_is_not_sent_again_after_eviction() {
    let world = World::new().await;
    for (i, command) in OPENING.iter().enumerate() {
        world.client.login().await.unwrap();
        world.saic.evict();
        let error = world.car().send_command(command).await.unwrap_err();
        assert!(
            matches!(error, ProtocolError::SessionExpired(_)),
            "{command:?}: {error:?}"
        );
        assert_eq!(world.event_ids(CONTROL).len(), i + 1, "{command:?}");
    }
    world.client.login().await.unwrap();
    world.saic.evict();
    let unlock_port = Command::ChargingPortLock(false);
    let error = world.car().send_command(&unlock_port).await.unwrap_err();
    assert!(matches!(error, ProtocolError::SessionExpired(_)));
    assert_eq!(world.event_ids("/vehicle/charging/control"), ["0"]);
    world.client.login().await.unwrap();
    world.saic.evict();
    let tailgate = Command::PowerTailgate(TailgateAction::Open);
    let error = world.car_of("MIS3E").send_command(&tailgate).await;
    assert!(matches!(error, Err(ProtocolError::SessionExpired(_))));
    assert_eq!(world.event_ids(CONTROL).len(), OPENING.len() + 1);

    assert!(world.saic.commands().is_empty());
    // The next call signs in, so a person who asks again gets through.
    world
        .car()
        .send_command(&Command::UnlockDoors)
        .await
        .unwrap();
    assert_eq!(world.saic.commands().len(), 1);
    assert_eq!(world.asked().last(), Some(&RenewalReason::Evicted));
}

#[tokio::test]
async fn a_session_that_ends_while_asking_does_not_repeat_the_command() {
    let world = World::with(|r, saic| {
        if is_control(r) && !starts(r) {
            saic.evict();
        }
        None
    })
    .await;
    for command in [LOCK, Command::UnlockDoors] {
        let error = world.car().send_command(&command).await.unwrap_err();
        assert!(matches!(error, ProtocolError::OutcomeUnknown(_)));
    }
    assert_eq!(world.event_ids(CONTROL), ["0", "7001", "0", "7002"]);
    assert_eq!(world.saic.commands().len(), 2);
}

#[tokio::test]
async fn a_read_whose_session_ends_while_asking_starts_again() {
    let evicted = AtomicU32::new(0);
    let world = World::with(move |r, saic| {
        let question = r.path().ends_with("/vehicle/status") && !starts(r);
        if question && evicted.fetch_add(1, Ordering::SeqCst) == 0 {
            saic.evict();
        }
        None
    })
    .await;
    world.car().status().await.unwrap();
    assert_eq!(
        world.event_ids("/vehicle/status"),
        ["0", "7001", "0", "7002"]
    );
}

// ------------------------------------------------------------------------------ charging ----

#[tokio::test]
async fn a_current_limit_keeps_the_target_the_car_holds() {
    let world = World::new().await;
    let car = world.car();
    car.send_command(&Command::SetTargetSoc(TargetSoc::P60))
        .await
        .unwrap();
    let limit = Command::SetChargeCurrentLimit(ChargeCurrentLimit::A8);
    let receipt = car.send_command(&limit).await.unwrap();
    let CommandReply::Setting(echo) = receipt.reply else {
        panic!("another kind of answer");
    };
    assert_eq!(echo.current_limit(), Some(ChargeCurrentLimit::A8));
    let sent = world.saic.commands();
    assert_eq!(sent[0].1["onBdChrgTrgtSOCReq"], 3);
    assert_eq!(sent[0].1["altngChrgCrntReq"], 0);
    assert_eq!(sent[1].1["onBdChrgTrgtSOCReq"], 3);
    assert_eq!(sent[1].1["altngChrgCrntReq"], 2);
}

#[tokio::test]
async fn a_limit_the_car_ignores_is_an_error() {
    let world = World::new().await;
    world.saic.ignore_current_limit();
    let limit = Command::SetChargeCurrentLimit(ChargeCurrentLimit::A8);
    let error = world.car().send_command(&limit).await.unwrap_err();
    assert!(matches!(error, ProtocolError::NotApplied(_)), "{error:?}");
}

#[tokio::test]
async fn a_limit_is_not_sent_without_the_target() {
    let world = World::with(|r, saic| {
        r.path().ends_with("/vehicle/charging/mgmtData").then(|| {
            let data = json!({"chrgMgmtData": {"bmsOnBdChrgTrgtSOCDspCmd": 0}});
            saic.seal(r, &json!({"code": 0, "data": data}), None)
        })
    })
    .await;
    let limit = Command::SetChargeCurrentLimit(ChargeCurrentLimit::A8);
    let error = world.car().send_command(&limit).await.unwrap_err();
    assert!(matches!(error, ProtocolError::Unsupported(_)), "{error:?}");
    assert!(world.saic.commands().is_empty());
}

#[tokio::test]
async fn what_a_car_does_not_support_never_leaves() {
    let world = World::new().await;
    let limit = Command::SetChargeCurrentLimit(ChargeCurrentLimit::A8);
    for (series, command) in [
        ("EP21", limit),
        ("AS33P", Command::SetTargetSoc(TargetSoc::P80)),
        ("EH32", Command::PowerTailgate(TailgateAction::Close)),
    ] {
        let error = world.car_of(series).send_command(&command).await;
        assert!(matches!(error, Err(ProtocolError::Unsupported(_))));
    }
    assert_eq!(world.server.connections(), 0);
}

#[tokio::test]
async fn the_other_charging_commands_and_schedules_go_through() {
    let world = World::new().await;
    let car = world.car();
    let receipt = car.send_command(&Command::Charging(true)).await.unwrap();
    assert!(matches!(receipt.reply, CommandReply::Charging(_)));
    let heat = car.send_command(&Command::BatteryHeating(true)).await;
    assert!(matches!(heat.unwrap().reply, CommandReply::PtcHeat(_)));
    let reservation = ChargingReservation {
        start: ClockTime::new(22, 5).unwrap(),
        end: ClockTime::new(6, 30).unwrap(),
        mode: ReservationMode::UntilConfiguredTime,
    };
    let set = car.set_charging_reservation(&reservation).await.unwrap();
    assert_eq!(set.bms_reser_ctrl_dsp_cmd, Some(1));
    car.set_battery_heating_schedule(Some(1_798_099_509_123))
        .await
        .unwrap();
    assert!(!car.battery_heating_schedule().await.unwrap().is_enabled());
    car.set_alarm_switches(&[AlarmType::VehicleStart])
        .await
        .unwrap();
    let alarms = car.alarm_switches().await.unwrap();
    assert_eq!(alarms.alarm_switch_list.len(), 1);
    assert_eq!(world.saic.commands().len(), 5);
    assert_eq!(world.saic.sign_ins(), 1);
}

#[tokio::test]
async fn a_change_without_an_event_is_sent_once_too() {
    let world = World::with(|r, saic| {
        r.path().ends_with("/message/status").then(|| {
            let _ = saic.answer(r);
            Reply::status(502, "")
        })
    })
    .await;
    let delete = MessageAction::DeleteAll(MessageGroup::News);
    let error = world.client.update_messages(&delete).await.unwrap_err();
    assert!(matches!(error, ProtocolError::OutcomeUnknown(_)));
    assert_eq!(world.saic.commands().len(), 1);
}

#[tokio::test]
async fn the_account_is_read() {
    let world = World::new().await;
    let client = &world.client;
    let cars = client.list_vehicles().await.unwrap();
    let car = client.vehicle(&cars[0]);
    assert_eq!(car.vin().expose(), FakeSaic::VIN);
    assert_eq!(car.profile().name, "MG4 Electric");
    assert_eq!(
        client.timezone().await.unwrap().as_deref(),
        Some("Europe/London")
    );
    let unread = client.unread_messages().await.unwrap().unwrap();
    assert_eq!(unread.alarm_number, Some(2));
    let page = client.messages(MessageGroup::Alarm, 1, 20).await.unwrap();
    assert_eq!(page.unwrap().total_number, Some(0));
    let read = MessageAction::DeleteAll(MessageGroup::Alarm);
    client.update_messages(&read).await.unwrap();
}

#[tokio::test]
async fn the_self_test_passes() {
    let checks = self_test().await;
    assert_eq!(checks.len(), 10);
    for check in checks {
        assert_eq!(check.result, Ok(()), "{}", check.name);
    }
}
