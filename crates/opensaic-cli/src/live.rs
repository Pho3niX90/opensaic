//! The commands that contact SAIC. Nothing here runs without `--allow-live`.

use std::sync::Arc;
use std::time::Duration;

use opensaic_client::{
    Env, PasswordFuture, RenewalReason, SaicClient, SaicConfig, SaicCredentials, SaicSession,
    SaicVehicle,
};
use opensaic_protocol::keys::OAuthClientCredentials;
use opensaic_protocol::models::Vehicle;
use opensaic_protocol::redact::{Hidden, ValueMask};
use opensaic_protocol::requests::simulator_device;
use opensaic_protocol::{ProtocolError, Result, SaicRegion, Secret};
use serde_json::{Value, json};

use crate::cli::{Account, Action, Car, Login, Watch, refuse_unconfirmed};
use crate::files::{KnownCar, OAuthFile, SessionFile, Store, StoredUsername, read_json};
use crate::output::{cached_json, status_json, to_json, vin};

/// The person at the keyboard.
pub trait Terminal: Send + Sync {
    /// Ask for something without showing it.
    fn ask_secret(&self, question: &str) -> Result<Secret>;
    /// Show a result.
    fn show(&self, value: &Value);
    /// Say something beside the result.
    fn note(&self, text: &str);
}

fn bad(what: &str) -> ProtocolError {
    ProtocolError::InvalidInput(what.into())
}

/// An error with everything the files hold masked, ready to print.
pub struct Failure(pub String);

/// Run a live command.
pub async fn run<E: Env + 'static>(
    action: &Action,
    env: E,
    terminal: Arc<dyn Terminal>,
) -> std::result::Result<(), Failure> {
    let account = match action {
        Action::Login(login) => &login.account,
        Action::Vehicles(account) => account,
        Action::Status { car, .. } | Action::StatusCached { car, .. } | Action::Charging(car) => {
            &car.account
        }
        Action::Watch(watch) => &watch.car.account,
        Action::Command(send) => &send.car.account,
        _ => return Ok(()),
    };
    let result = dispatch(action, account, Arc::new(env), terminal).await;
    result.map_err(|e| {
        // The errors hold no secrets by design. This is the second lock on the door.
        let mut hidden: Vec<Hidden> = Vec::new();
        if let Ok(oauth) = read_json::<OAuthFile>(&account.oauth) {
            hidden.extend(oauth.hidden());
        }
        if let Ok(session) = read_json::<SessionFile>(&account.session) {
            hidden.extend(session.hidden());
        }
        if let Action::Login(login) = action {
            hidden.push(username(login).hidden());
        }
        Failure(ValueMask::new(hidden).hide(&e.to_string()))
    })
}

async fn dispatch<E: Env + 'static>(
    action: &Action,
    account: &Account,
    env: Arc<E>,
    terminal: Arc<dyn Terminal>,
) -> Result<()> {
    if let Action::Command(send) = action {
        refuse_unconfirmed(send)?;
    }
    let oauth = read_json::<OAuthFile>(&account.oauth)?.credentials()?;
    let store = match action {
        Action::Login(login) => new_store(login, env.now_ms())?,
        _ => Store::open(&account.session)?,
    };
    let client = client(oauth, &store, env.clone(), terminal.clone())?;
    match action {
        Action::Login(_) | Action::Vehicles(_) => {
            if matches!(action, Action::Login(_)) {
                client.login().await?;
            }
            let cars = client.list_vehicles().await?;
            store.update(|data| data.cars = cars.iter().map(KnownCar::from).collect())?;
            show_cars(&*terminal, &cars, account.show_vin);
        }
        Action::Status { car, show_position } => {
            let status = choose(&client, &store, car)?.status().await?;
            terminal.show(&status_json(&status, *show_position)?);
        }
        Action::StatusCached { car, show_position } => {
            let cached = choose(&client, &store, car)?.status_cached().await?;
            terminal.show(&cached_json(&cached, *show_position)?);
        }
        Action::Charging(car) => {
            let data = choose(&client, &store, car)?.charging_mgmt_data().await?;
            terminal.show(&to_json(&data)?);
        }
        Action::Watch(watch) => {
            let car = choose(&client, &store, &watch.car)?;
            self::watch(watch, &car, &*env, &*terminal).await?;
        }
        Action::Command(send) => {
            let car = choose(&client, &store, &send.car)?;
            let receipt = car.send_command(&send.command.command()).await?;
            terminal.show(&json!({
                "accepted": true,
                "completed_at_ms": receipt.completed_at_ms,
                "note": "The car may still have refused. Read its status in a minute.",
            }));
        }
        _ => {}
    }
    Ok(())
}

fn show_cars(terminal: &dyn Terminal, cars: &[Vehicle], whole: bool) {
    let cars = cars
        .iter()
        .map(|car| {
            let raw_vin = car.vin.expose();
            let shown_vin = vin(raw_vin, whole);
            let name = car.name.as_ref().map(|n| {
                let text = n.expose();
                if whole || raw_vin.is_empty() {
                    text.to_owned()
                } else {
                    text.replace(raw_vin, &shown_vin)
                }
            });
            json!({
                "vin": shown_vin,
                "name": name,
                "brand": car.brand,
                "model": car.model,
                "model_year": car.model_year,
                "series": car.series,
                "profile": car.profile().name,
            })
        })
        .collect();
    terminal.show(&Value::Array(cars));
}

// --------------------------------------------------------------------------- sign-in ----

fn username(login: &Login) -> StoredUsername {
    match &login.username.phone {
        Some(number) => StoredUsername::Phone {
            country_code: login.country_code.clone().unwrap_or_default(),
            number: number.clone(),
        },
        None => StoredUsername::Email(login.username.email.clone().unwrap_or_default()),
    }
}

/// The store a sign-in writes to. A file that is there already must be the same account's,
/// and keeps its device: a new one looks like a new phone.
fn new_store(login: &Login, now_ms: i64) -> Result<Store> {
    let path = &login.account.session;
    let mut data = SessionFile {
        region: login.region.to_string(),
        username: username(login),
        device: simulator_device(now_ms / 1000),
        cars: Vec::new(),
        session: None,
    };
    if path.exists() {
        let old = read_json::<SessionFile>(path)
            .ok()
            .filter(|old| old.region == data.region && old.username.is(&data.username))
            .ok_or_else(|| bad("the session file holds something else: choose another path"))?;
        data.device = old.device;
        data.cars = old.cars;
    }
    Ok(Store::new(path, data))
}

/// Asks for the password at every sign-in, and stores the session it gives.
struct AskEachTime {
    terminal: Arc<dyn Terminal>,
    store: Store,
}

impl SaicCredentials for AskEachTime {
    fn password(&self, reason: RenewalReason) -> PasswordFuture<'_> {
        let why = match reason {
            RenewalReason::SignIn => "Signing in. This signs the phone app out.",
            RenewalReason::Expiring => "The session has run out, or is about to.",
            RenewalReason::Evicted => {
                "Another sign-in, perhaps the phone app's, ended the session. Signing in again signs that one out."
            }
        };
        Box::pin(async move {
            self.terminal.note(why);
            self.terminal.ask_secret("Password: ")
        })
    }

    fn session_changed(&self, session: &SaicSession) {
        let stored = self
            .store
            .update(|data| data.session = Some(session.into()));
        if let Err(e) = stored {
            self.terminal
                .note(&format!("The session is not stored: {e}"));
        }
    }
}

fn client<E: Env>(
    oauth: OAuthClientCredentials,
    store: &Store,
    env: Arc<E>,
    terminal: Arc<dyn Terminal>,
) -> Result<SaicClient<Arc<E>>> {
    let data = store.data();
    let config = SaicConfig {
        region: SaicRegion::parse(&data.region)?,
        username: (&data.username).into(),
        oauth,
        device: Some(data.device),
    };
    let credentials = AskEachTime {
        terminal,
        store: store.clone(),
    };
    let client = SaicClient::new(env, config, Arc::new(credentials));
    Ok(match &data.session {
        Some(session) => client.with_session(session.into()),
        None => client,
    })
}

// ------------------------------------------------------------------------------ cars ----

/// The one car whose VIN ends this way.
fn choose<E: Env>(
    client: &SaicClient<Arc<E>>,
    store: &Store,
    args: &Car,
) -> Result<SaicVehicle<Arc<E>>> {
    let ending = args.vin.as_deref().unwrap_or_default().to_ascii_uppercase();
    let data = store.data();
    let mut fits = data
        .cars
        .iter()
        .filter(|car| car.vin.to_ascii_uppercase().ends_with(&ending));
    match (fits.next(), fits.next()) {
        (Some(car), None) => Ok(client.vehicle_by_vin(car.vin.as_str(), &car.series)),
        (None, _) => Err(bad("no such car in the session file: run vehicles first")),
        (Some(_), Some(_)) => Err(bad("more than one car fits: say which with --vin")),
    }
}

/// Read the stored status until the count is reached, or something needs a person.
async fn watch<E: Env>(
    args: &Watch,
    car: &SaicVehicle<Arc<E>>,
    env: &E,
    terminal: &dyn Terminal,
) -> Result<()> {
    let mut reads = 0;
    loop {
        match car.status_cached().await {
            Ok(cached) => terminal.show(&cached_json(&cached, args.show_position)?),
            // These pass by themselves. Anything else needs a person.
            Err(
                e @ (ProtocolError::Transport(_)
                | ProtocolError::Decode(_)
                | ProtocolError::HttpStatus(_)
                | ProtocolError::VehicleUnreachable(_)
                | ProtocolError::ServiceUnavailable(_)),
            ) => terminal.note(&format!("This read failed: {e}")),
            Err(e) => return Err(e),
        }
        reads += 1;
        if args.count.is_some_and(|count| reads >= count) {
            return Ok(());
        }
        env.sleep(Duration::from_secs(args.interval)).await;
    }
}
