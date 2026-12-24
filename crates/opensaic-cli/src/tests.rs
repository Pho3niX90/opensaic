//! The live commands, run against the fake server.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use clap::Parser;
use opensaic_client::testing::{Captured, FakeSaic, FakeServer, Reply};
use opensaic_protocol::{Result, SaicRegion, Secret};
use serde_json::{Value, json};

use crate::cli::Cli;
use crate::live::{self, Terminal};

/// Answers every question the same way, and keeps what is said.
struct Script {
    answer: &'static str,
    shown: Mutex<Vec<Value>>,
    notes: Mutex<Vec<String>>,
    asked: AtomicU32,
}

impl Terminal for Script {
    fn ask_secret(&self, _question: &str) -> Result<Secret> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Ok(self.answer.into())
    }

    fn show(&self, value: &Value) {
        self.shown.lock().unwrap().push(value.clone());
    }

    fn note(&self, text: &str) {
        self.notes.lock().unwrap().push(text.to_owned());
    }
}

struct World {
    server: FakeServer,
    saic: Arc<FakeSaic>,
    terminal: Arc<Script>,
    folder: PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

static WORLDS: AtomicU32 = AtomicU32::new(0);

impl World {
    async fn new() -> Self {
        Self::with(FakeSaic::PASSWORD, |_, _| None).await
    }

    /// `rule` may answer a request instead of the fake SAIC.
    async fn with(
        answer: &'static str,
        rule: impl Fn(&Captured, &FakeSaic) -> Option<Reply> + Send + Sync + 'static,
    ) -> Self {
        let saic = Arc::new(FakeSaic::new(SaicRegion::Eu));
        let answers = saic.clone();
        let server = FakeServer::builder()
            .start(move |r| rule(r, &answers).unwrap_or_else(|| answers.answer(r)))
            .await
            .unwrap();
        let n = WORLDS.fetch_add(1, Ordering::SeqCst);
        let folder = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/tmp")
            .join(format!("cli-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        // The invented client the fake server expects.
        let oauth = json!({"client_id": "test_client", "client_secret": "test_secret"});
        std::fs::write(folder.join("oauth.json"), oauth.to_string()).unwrap();
        Self {
            server,
            saic,
            terminal: Arc::new(Script {
                answer,
                shown: Mutex::default(),
                notes: Mutex::default(),
                asked: AtomicU32::new(0),
            }),
            folder,
        }
    }

    /// Run a command line. The two files are added to it.
    async fn run(&self, line: &str) -> std::result::Result<Vec<Value>, String> {
        let (action, rest) = line.split_once(' ').unwrap_or((line, ""));
        let (options, command) = rest.split_once("-- ").unwrap_or((rest, ""));
        let path = |name| self.folder.join(name).display().to_string();
        let (oauth, session) = (path("oauth.json"), path("session.json"));
        let mut words = vec!["opensaic", action, "--oauth", &oauth, "--session", &session];
        words.extend(options.split_whitespace());
        words.extend(command.split_whitespace());
        let cli = Cli::try_parse_from(words).map_err(|e| e.to_string())?;
        let env = self.server.env().unwrap();
        self.terminal.shown.lock().unwrap().clear();
        live::run(&cli.action, env, self.terminal.clone())
            .await
            .map_err(|failure| failure.0)?;
        Ok(self.terminal.shown.lock().unwrap().clone())
    }

    fn file(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.folder.join("session.json")).unwrap()).unwrap()
    }

    fn asked(&self) -> u32 {
        self.terminal.asked.load(Ordering::SeqCst)
    }

    fn notes(&self) -> String {
        self.terminal.notes.lock().unwrap().join("\n")
    }
}

const LOGIN: &str = "login --region eu --email someone@example.com";

#[tokio::test]
async fn an_account_from_login_to_command() {
    let world = World::new().await;
    let shown = world.run(LOGIN).await.unwrap();
    assert_eq!(shown[0][0]["vin"], "...2345");
    assert_eq!(shown[0][0]["profile"], "MG4 Electric");
    let first = world.file();
    assert!(first["session"]["token"].is_string());
    assert!(!first.to_string().contains(FakeSaic::PASSWORD));

    let shown = world.run("status --vin 2345").await.unwrap();
    assert_eq!(shown[0]["soc_percent"], 64.0);
    assert!(shown[0]["gps"].is_string());
    let shown = world.run("status-cached --show-position").await.unwrap();
    assert_eq!(shown[0]["online"], true);
    assert_eq!(shown[0]["status"]["gps"]["latitude"], 51.5);
    let shown = world.run("charging").await.unwrap();
    assert_eq!(shown[0]["power_kw"], 4.0);
    let shown = world.run("vehicles --show-vin").await.unwrap();
    assert_eq!(shown[0][0]["vin"], FakeSaic::VIN);
    assert!(world.run("status --vin 9999").await.is_err());

    let connections = world.server.connections();
    let refused = world.run("command -- unlock").await.unwrap_err();
    assert!(refused.contains("--confirm-open"), "{refused}");
    assert_eq!(world.server.connections(), connections);
    let shown = world.run("command --confirm-open -- unlock").await;
    assert_eq!(shown.unwrap()[0]["accepted"], true);
    world.run("command -- lock").await.unwrap();
    assert_eq!(world.saic.commands().len(), 2);

    // One session served every run, from the file.
    assert_eq!(world.saic.sign_ins(), 1);
    assert_eq!(world.file()["session"], first["session"]);
    assert_eq!(world.asked(), 1);
}

#[tokio::test]
async fn the_password_is_asked_for_at_every_sign_in() {
    let world = World::new().await;
    world.run(LOGIN).await.unwrap();
    let before = world.file();
    world.saic.evict();
    world.run("status").await.unwrap();
    assert_eq!(world.asked(), 2);
    assert!(world.notes().contains("ended the session"));
    let after = world.file();
    assert_ne!(after["session"], before["session"]);
    assert_eq!(after["device"], before["device"]);
}

#[tokio::test]
async fn a_failed_sign_in_writes_no_file() {
    let world = World::with("wrong", |_, _| None).await;
    let error = world.run(LOGIN).await.unwrap_err();
    assert!(error.contains("code 5"), "{error}");
    assert!(!world.folder.join("session.json").exists());
    assert_eq!(world.asked(), 1);
}

#[tokio::test]
async fn a_watch_counts_and_rides_out_a_lost_answer() {
    let reads = AtomicU32::new(0);
    let world = World::with(FakeSaic::PASSWORD, move |r, _| {
        let is_status = r.path().ends_with("/vehicle/status/cache");
        (is_status && reads.fetch_add(1, Ordering::SeqCst) == 1).then(Reply::drop_connection)
    })
    .await;
    world.run(LOGIN).await.unwrap();
    let shown = world.run("watch --interval 60 --count 4").await.unwrap();
    assert_eq!(shown.len(), 3);
    assert!(shown[0]["status"]["gps"].is_string());
    let notes = world.notes();
    assert!(notes.contains("This read failed"), "{notes}");
    // It never asks the car itself.
    assert!(world.server.requests_for("/vehicle/status").is_empty());
}

#[tokio::test]
async fn a_sign_in_does_not_overwrite_another_accounts_file() {
    let world = World::new().await;
    world.run(LOGIN).await.unwrap();
    let before = world.file();
    let connections = world.server.connections();
    for other in [
        "login --region eu --email another@example.com",
        "login --region au --email someone@example.com",
        "login --region eu --phone 5550001234 --country-code 49",
    ] {
        let error = world.run(other).await.unwrap_err();
        assert!(error.contains("another path"), "{error}");
    }
    assert_eq!(world.file(), before);
    assert_eq!(world.server.connections(), connections);
    // The same account keeps its device.
    world.run(LOGIN).await.unwrap();
    assert_eq!(world.file()["device"], before["device"]);
}

#[tokio::test]
async fn errors_name_no_account_car_or_token() {
    let world = World::with(FakeSaic::PASSWORD, |r, saic| {
        r.path().ends_with("/vehicle/status").then(|| {
            let token = r.header("blade-auth").unwrap_or_default();
            let words = format!("{} {} {token} test_secret", FakeSaic::VIN, FakeSaic::EMAIL);
            saic.seal(r, &json!({"code": 9999, "message": words}), None)
        })
    })
    .await;
    world.run(LOGIN).await.unwrap();
    let error = world.run("status").await.unwrap_err();
    assert!(error.contains("9999"), "{error}");
    let token = world.file()["session"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    for hidden in [FakeSaic::VIN, FakeSaic::EMAIL, &token, "test_secret"] {
        assert!(!error.contains(hidden), "{error}");
    }
}
