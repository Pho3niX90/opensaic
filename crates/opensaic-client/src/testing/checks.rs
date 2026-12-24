//! The checks behind `opensaic self-test`.

use std::sync::Arc;

use opensaic_protocol::commands::Command;
use opensaic_protocol::{
    Effect, HttpMethod, ProtocolError, Result, SaicRegion, Secret, WireRequest,
};

use super::{FakeSaic, FakeServer, Fault, Reply};
use crate::client::{PasswordFuture, RenewalReason, SaicClient, SaicConfig, SaicCredentials};
use crate::client::{SaicVehicle, Username};
use crate::env::Env;
use crate::testing::FakeEnv;

/// One check, and what came of it.
#[derive(Debug)]
pub struct Check {
    /// What was checked.
    pub name: &'static str,
    /// What went wrong, if anything did.
    pub result: std::result::Result<(), String>,
}

const HOST: &str = "gateway-mg-eu.soimt.com";

/// Run the main checks of this crate against a [`FakeServer`]. Nothing leaves the machine.
///
/// Must run inside a Tokio runtime with I/O and time enabled.
pub async fn self_test() -> Vec<Check> {
    let check = |name, result: Result<()>| Check {
        name,
        result: result.map_err(|e| e.to_string()),
    };
    vec![
        check(
            "a trusted server gets the request byte for byte",
            trusted().await,
        ),
        check(
            "a certificate from an unknown authority is refused",
            refused(Fault::UnknownAuthority).await,
        ),
        check(
            "a certificate without its key is refused",
            refused(Fault::WrongPrivateKey).await,
        ),
        check(
            "an expired certificate is refused",
            refused(Fault::Expired).await,
        ),
        check(
            "a certificate for another host is refused",
            refused(Fault::WrongName).await,
        ),
        check("a redirect is refused", redirect().await),
        check(
            "MG, Europe: sign-in, cars, status, command",
            account(SaicRegion::Eu).await,
        ),
        check(
            "MAXUS, Europe: sign-in, cars, status, command",
            account(SaicRegion::MaxusEu).await,
        ),
        check(
            "an ended session is renewed once, but never to open the car",
            evicted().await,
        ),
        check(
            "a command whose answer is lost is not sent again",
            lost_command().await,
        ),
    ]
}

fn expect(holds: bool, what: &str) -> Result<()> {
    if holds {
        Ok(())
    } else {
        Err(ProtocolError::Decode(what.into()))
    }
}

fn a_request() -> Result<WireRequest> {
    let headers =
        [("APP-SEND-DATE", "a"), ("tenant-id", "b")].map(|(k, v)| (k.to_owned(), v.to_owned()));
    WireRequest::new(
        HttpMethod::Get,
        HOST,
        "/a?b=c",
        headers.to_vec(),
        Vec::new(),
        Effect::Read,
    )
}

async fn trusted() -> Result<()> {
    let server = FakeServer::builder()
        .start(|_| Reply::status(200, "{}"))
        .await?;
    server.env()?.send(&a_request()?).await?;
    let requests = server.requests();
    let expected = format!(
        "GET /a?b=c HTTP/1.1\r\nHost: {HOST}\r\nAPP-SEND-DATE: a\r\ntenant-id: b\r\nConnection: close\r\n\r\n"
    );
    expect(
        requests.len() == 1 && requests[0].head == expected.as_bytes(),
        "the request arrived changed",
    )
}

async fn refused(fault: Fault) -> Result<()> {
    let server = FakeServer::builder()
        .fault(HOST, fault)
        .start(|_| Reply::status(200, "{}"))
        .await?;
    let result = server.env()?.send(&a_request()?).await;
    expect(result.is_err(), "the server was accepted")?;
    expect(
        server.connections() == 1 && server.requests().is_empty(),
        "the request was sent",
    )
}

async fn redirect() -> Result<()> {
    let server = FakeServer::builder()
        .start(|_| Reply::raw("HTTP/1.1 302 Found\r\nLocation: http://example.com/\r\n\r\n"))
        .await?;
    let result = server.env()?.send(&a_request()?).await;
    expect(result.is_err(), "the redirect was accepted")?;
    expect(server.connections() == 1, "the redirect was followed")
}

struct Password;

impl SaicCredentials for Password {
    fn password(&self, _reason: RenewalReason) -> PasswordFuture<'_> {
        Box::pin(async { Ok::<Secret, _>(FakeSaic::password()) })
    }
}

/// A fake SAIC, its server, and its car. With `loses`, the answer to each command is lost
/// after the car acted.
async fn world(
    region: SaicRegion,
    loses: bool,
) -> Result<(Arc<FakeSaic>, FakeServer, SaicVehicle<FakeEnv>)> {
    let saic = Arc::new(FakeSaic::new(region));
    let answers = saic.clone();
    let server = FakeServer::builder()
        .start(move |request| {
            let reply = answers.answer(request);
            if loses && request.path().ends_with("/vehicle/control") {
                return Reply::drop_connection();
            }
            reply
        })
        .await?;
    let config = SaicConfig {
        region,
        username: Username::Email(FakeSaic::EMAIL.into()),
        oauth: FakeSaic::oauth()?,
        device: None,
    };
    let client = SaicClient::new(server.env()?, config, Arc::new(Password));
    let cars = client.list_vehicles().await?;
    let car = cars
        .first()
        .ok_or_else(|| ProtocolError::Decode("no car was listed".into()))?;
    let car = client.vehicle(car);
    Ok((saic, server, car))
}

async fn account(region: SaicRegion) -> Result<()> {
    let (saic, _server, car) = world(region, false).await?;
    let status = car.status().await?;
    expect(status.soc_percent == Some(64.0), "the status read wrong")?;
    let receipt = car.send_command(&Command::LockDoors).await?;
    expect(!receipt.is_opening_action, "locking is not opening")?;
    let stored = car.status_cached().await?.status;
    expect(stored.locked == Some(true), "the car was not locked")?;
    let charging = car.charging_mgmt_data().await?;
    expect(
        charging.power_kw == Some(4.0),
        "the charging data read wrong",
    )?;
    expect(saic.sign_ins() == 1, "it signed in again")
}

async fn evicted() -> Result<()> {
    let (saic, _server, car) = world(SaicRegion::Eu, false).await?;
    saic.evict();
    car.send_command(&Command::LockDoors).await?;
    expect(
        saic.sign_ins() == 2 && saic.commands().len() == 1,
        "the command was not sent once more after signing in",
    )?;
    saic.evict();
    let result = car.send_command(&Command::UnlockDoors).await;
    expect(
        matches!(result, Err(ProtocolError::SessionExpired(_))) && saic.commands().len() == 1,
        "a command that opens the car was sent again",
    )
}

async fn lost_command() -> Result<()> {
    let (saic, server, car) = world(SaicRegion::Eu, true).await?;
    let result = car.send_command(&Command::LockDoors).await;
    expect(
        matches!(result, Err(ProtocolError::OutcomeUnknown(_))),
        "the outcome was not reported as unknown",
    )?;
    expect(
        saic.commands().len() == 1 && server.requests_for("/vehicle/control").len() == 1,
        "the command was sent again",
    )
}
