//! Signing in, keeping the session, and talking to a car.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::Duration;

use opensaic_protocol::commands::{Command, EncodedCommand, TargetSoc};
use opensaic_protocol::error::Refusal;
use opensaic_protocol::keys::OAuthClientCredentials;
use opensaic_protocol::models::{CachedVehicleStatus, ChargingData, Vehicle, VehicleStatus};
use opensaic_protocol::profiles::VehicleProfile;
use opensaic_protocol::requests::{
    AlarmType, ChargingReservation, MessageAction, MessageGroup, Session, login_email, login_phone,
    simulator_device,
};
use opensaic_protocol::responses::{
    AlarmSwitchResp, ChargingControlResp, ChargingSettingResp, ChrgMgmtDataResp, ChrgPtcHeatResp,
    EventId, EventPoll, LoginResp, MessageResp, Record, ScheduledBatteryHeatingResp,
    ScheduledChargingResp, UserTimezoneResp, VehicleControlResp, VehicleListResp,
    VehicleStatusCacheResp, VehicleStatusResp, decode, decode_empty, decode_event, decode_optional,
};
use opensaic_protocol::{
    Effect, ProtocolError, Result, SaicRegion, Secret, WireRequest, WireResponse,
};
use tokio::sync::Mutex;

use crate::env::Env;

/// How long to wait for a car to answer. The reference waits as long.
const EVENT_BUDGET: Duration = Duration::from_secs(30);
/// The pause between two questions about an event.
const POLL_PAUSE: Duration = Duration::from_secs(3);
/// The same after a command, which a car that is awake answers soon.
const COMMAND_PAUSE: Duration = Duration::from_secs(1);
/// A session this close to its end is replaced before it is used.
const SESSION_MARGIN_MS: i64 = 60_000;

// ------------------------------------------------------------------------ configuration ----

/// What an account signs in with.
#[derive(Clone)]
pub enum Username {
    /// An email address.
    Email(String),
    /// A phone number.
    Phone {
        /// The country code, digits only, such as `49`.
        country_code: String,
        /// The number, without the country code.
        number: String,
    },
}

impl fmt::Debug for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Email(_) => "Email(***)",
            Self::Phone { .. } => "Phone(***)",
        })
    }
}

/// An account, and the OAuth client it signs in through.
#[derive(Debug, Clone)]
pub struct SaicConfig {
    /// The account's region.
    pub region: SaicRegion,
    /// The account.
    pub username: Username,
    /// The app's OAuth client. This project does not ship one.
    pub oauth: OAuthClientCredentials,
    /// What the account's list of devices shows. `None` makes up a new one at each sign-in,
    /// as the reference does.
    pub device: Option<String>,
}

/// Why a sign-in is needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalReason {
    /// There is no session yet.
    SignIn,
    /// The session has run out, or is about to.
    Expiring,
    /// The server refused a session that should still work. Usually someone signed in with
    /// this account elsewhere, such as in the phone app: each sign-in ends the one before.
    Evicted,
}

/// What [`SaicCredentials::password`] returns.
pub type PasswordFuture<'a> = Pin<Box<dyn Future<Output = Result<Secret>> + Send + 'a>>;

/// Gives the password when a sign-in needs it, and hears about new sessions.
pub trait SaicCredentials: Send + Sync {
    /// The account's password, in the clear. Return an error to refuse this sign-in.
    ///
    /// Signing in ends the session of the phone app. Someone who uses it at the same time
    /// may prefer to refuse, or to wait, when the reason is [`RenewalReason::Evicted`].
    fn password(&self, reason: RenewalReason) -> PasswordFuture<'_>;

    /// A new session is in use. Store it to avoid a sign-in at the next start.
    ///
    /// This runs while other callers wait for the session, so it must be quick and must not
    /// call the client.
    fn session_changed(&self, session: &SaicSession) {
        let _ = session;
    }
}

/// A signed-in session. Whoever holds the token can open the car.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaicSession {
    /// The token.
    pub token: Secret,
    /// When it runs out, in milliseconds since the epoch.
    pub expires_at_ms: i64,
}

// ------------------------------------------------------------------------------- client ----

#[derive(Default)]
struct State {
    session: Option<SaicSession>,
    /// What the last sign-in ended with, when it failed.
    failed: Option<ProtocolError>,
    /// Whether the server refused the last session.
    evicted: bool,
}

struct Inner<E> {
    env: E,
    config: SaicConfig,
    credentials: Arc<dyn SaicCredentials>,
    state: Mutex<State>,
    /// How many sign-ins have ended.
    sign_ins: AtomicU64,
    /// Per-VIN lock serializing charging-setting read-modify-write updates.
    setting_locks: StdMutex<HashMap<String, Arc<Mutex<()>>>>,
}

/// A client for one account. Clones share the session.
pub struct SaicClient<E> {
    inner: Arc<Inner<E>>,
}

impl<E> Clone for SaicClient<E> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<E> fmt::Debug for SaicClient<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaicClient")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

/// How an event is followed.
#[derive(Clone, Copy)]
struct Follow {
    pause: Duration,
    /// Whether to start again after the server turned the first request away for its
    /// session.
    restart: bool,
}

/// Whether an answer leaves open what a command did. A code, or a 401, is the server's word
/// that it did nothing.
fn is_unclear(error: &ProtocolError) -> bool {
    matches!(
        error,
        ProtocolError::Decode(_) | ProtocolError::HttpStatus(_)
    )
}

/// An error for a request that was sent, given what the request does.
fn after_sending(effect: Effect, error: ProtocolError) -> ProtocolError {
    if effect == Effect::Change && is_unclear(&error) {
        return ProtocolError::OutcomeUnknown(format!("the request was sent, then: {error}"));
    }
    error
}

impl<E: Env> SaicClient<E> {
    /// A client that signs in at its first call.
    #[must_use]
    pub fn new(env: E, config: SaicConfig, credentials: Arc<dyn SaicCredentials>) -> Self {
        Self {
            inner: Arc::new(Inner {
                env,
                config,
                credentials,
                state: Mutex::default(),
                sign_ins: AtomicU64::new(0),
                setting_locks: StdMutex::default(),
            }),
        }
    }

    fn setting_lock(&self, vin: &str) -> Arc<Mutex<()>> {
        let mut map = self
            .inner
            .setting_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        map.entry(vin.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// The same, with a session stored earlier. Call this before the client is cloned: a
    /// client that is shared already stays as it is.
    #[must_use]
    pub fn with_session(mut self, session: SaicSession) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.state.get_mut().session = Some(session);
        }
        self
    }

    /// The session in use, if there is one.
    pub async fn session(&self) -> Option<SaicSession> {
        self.inner.state.lock().await.session.clone()
    }

    /// Sign in now, even when there is a session.
    pub async fn login(&self) -> Result<()> {
        let seen = self.inner.sign_ins.load(Ordering::SeqCst);
        let mut state = self.inner.state.lock().await;
        self.sign_in(&mut state, seen, RenewalReason::SignIn)
            .await?;
        Ok(())
    }

    /// The token to use. Signs in when there is no session, or it is about to end.
    async fn token(&self) -> Result<Secret> {
        // Before the lock, to notice a sign-in this caller waited for.
        let seen = self.inner.sign_ins.load(Ordering::SeqCst);
        let mut state = self.inner.state.lock().await;
        let reason = match &state.session {
            Some(s) if s.expires_at_ms - SESSION_MARGIN_MS > self.inner.env.now_ms() => {
                return Ok(s.token.clone());
            }
            Some(_) => RenewalReason::Expiring,
            None if state.evicted => RenewalReason::Evicted,
            None => RenewalReason::SignIn,
        };
        self.sign_in(&mut state, seen, reason).await
    }

    /// Drop a session the server refused, unless another caller replaced it already.
    async fn forget(&self, refused: &Secret) {
        let mut state = self.inner.state.lock().await;
        if state.session.as_ref().is_some_and(|s| s.token == *refused) {
            state.session = None;
            state.evicted = true;
        }
    }

    /// Sign in, holding the lock. `seen` is how many sign-ins had ended when the caller
    /// came: one that finished since then answers this caller as well. Ten calls that wait
    /// for one sign-in must not try a wrong password ten times or invalidate a fresh session.
    async fn sign_in(&self, state: &mut State, seen: u64, reason: RenewalReason) -> Result<Secret> {
        if self.inner.sign_ins.load(Ordering::SeqCst) != seen {
            if let Some(error) = &state.failed {
                return Err(error.clone());
            }
            if let Some(session) = &state.session {
                return Ok(session.token.clone());
            }
        }
        let result = self.fresh_session(reason).await;
        self.inner.sign_ins.fetch_add(1, Ordering::SeqCst);
        match result {
            Ok(session) => {
                let token = session.token.clone();
                self.inner.credentials.session_changed(&session);
                *state = State {
                    session: Some(session),
                    failed: None,
                    evicted: false,
                };
                Ok(token)
            }
            Err(e) => {
                state.failed = Some(e.clone());
                Err(e)
            }
        }
    }

    async fn fresh_session(&self, reason: RenewalReason) -> Result<SaicSession> {
        let SaicConfig {
            region,
            username,
            oauth,
            device,
        } = &self.inner.config;
        let password = self.inner.credentials.password(reason).await?;
        // After the password, which a person may take a while to type.
        let now = self.inner.env.now_ms();
        let made_up;
        let device = match device {
            Some(device) => device,
            None => {
                made_up = simulator_device(now / 1000);
                &made_up
            }
        };
        let request = match username {
            Username::Email(email) => login_email(*region, oauth, email, &password, device, now),
            Username::Phone {
                country_code,
                number,
            } => login_phone(*region, oauth, country_code, number, &password, device, now),
        }?;
        let answer = self.inner.env.send(&request).await?;
        let login = decode::<LoginResp>(&answer).map_err(|e| match e {
            // There was no session to refuse. The server refused the account.
            ProtocolError::SessionExpired(refusal) => ProtocolError::ServerRejected(refusal),
            other => other,
        })?;
        let (token, lifetime_s) = login.session()?;
        Ok(SaicSession {
            token,
            expires_at_ms: now.saturating_add(lifetime_s.saturating_mul(1000)),
        })
    }

    fn view<'a>(&self, token: &'a Secret) -> Session<'a> {
        Session {
            region: self.inner.config.region,
            token,
        }
    }

    /// Send a request that is answered at once. When the server refuses the session, sign in
    /// and send it again, once.
    async fn call<T>(
        &self,
        build: impl Fn(&Session<'_>, i64) -> Result<WireRequest>,
        read: impl Fn(&WireResponse) -> Result<T>,
    ) -> Result<T> {
        let mut renewed = false;
        loop {
            let token = self.token().await?;
            let request = build(&self.view(&token), self.inner.env.now_ms())?;
            let answer = self.inner.env.send(&request).await?;
            match read(&answer).map_err(|e| after_sending(request.effect, e)) {
                Err(ProtocolError::SessionExpired(refusal)) => {
                    self.forget(&token).await;
                    if renewed {
                        return Err(ProtocolError::SessionExpired(refusal));
                    }
                    renewed = true;
                }
                result => return result,
            }
        }
    }

    /// Start an event, then ask about it until the car has answered.
    ///
    /// `build` gives the request for an event id. The one for [`EventId::start`] acts, and
    /// is sent again only after the server refused the session, once, and only when
    /// `follow` allows it.
    async fn event<T: Record>(
        &self,
        follow: Follow,
        build: impl Fn(&Session<'_>, &EventId, i64) -> Result<WireRequest>,
    ) -> Result<T> {
        let mut renewed = false;
        loop {
            let token = self.token().await?;
            let started = self.inner.env.now_ms();
            let start = EventId::start();
            let request = build(&self.view(&token), &start, started)?;
            let effect = request.effect;
            let answer = self.inner.env.send(&request).await?;
            let first = decode_event::<T>(&answer, &start).map_err(|e| after_sending(effect, e));
            let refusal = match first {
                Ok(EventPoll::Complete(data)) => return Ok(data),
                Ok(EventPoll::Pending { event_id, refusal }) => {
                    let ask = |event: &EventId, now| build(&self.view(&token), event, now);
                    let running = Running {
                        event: event_id,
                        refusal,
                        started,
                        effect,
                    };
                    match self.follow(follow.pause, running, ask).await {
                        // The command went out before the session ended. What became of it
                        // cannot be asked any more, and sending it again would repeat it.
                        Err(ProtocolError::SessionExpired(_)) if effect == Effect::Change => {
                            self.forget(&token).await;
                            return Err(ProtocolError::OutcomeUnknown(
                                "the session ended before the car answered".into(),
                            ));
                        }
                        Err(ProtocolError::SessionExpired(refusal)) => refusal,
                        result => return result,
                    }
                }
                Err(ProtocolError::SessionExpired(refusal)) => refusal,
                Err(e) => return Err(e),
            };
            self.forget(&token).await;
            if renewed || !follow.restart {
                return Err(ProtocolError::SessionExpired(refusal));
            }
            renewed = true;
        }
    }

    /// Ask about a running event until it ends or time runs out. No request here starts
    /// anything: every id is one the server gave, and none of those can be `0`.
    async fn follow<T: Record>(
        &self,
        pause: Duration,
        running: Running,
        ask: impl Fn(&EventId, i64) -> Result<WireRequest>,
    ) -> Result<T> {
        let Running {
            mut event,
            refusal,
            started,
            effect,
        } = running;
        let mut last = refusal.map(ProtocolError::from_refusal);
        let budget = i64::try_from(EVENT_BUDGET.as_millis()).unwrap_or(i64::MAX);
        // Also counted, in case the clock is set back meanwhile.
        for _ in 0..=EVENT_BUDGET.as_millis() / pause.as_millis() {
            if self.inner.env.now_ms().saturating_sub(started) >= budget {
                break;
            }
            self.inner.env.sleep(pause).await;
            let request = match ask(&event, self.inner.env.now_ms()) {
                Ok(req) => req,
                Err(e) if effect == Effect::Change => {
                    return Err(ProtocolError::OutcomeUnknown(format!(
                        "the request was sent, then: {e}"
                    )));
                }
                Err(e) => return Err(e),
            };
            debug_assert!(!event.is_start() && request.effect == Effect::Read);
            let answer = match self.inner.env.send(&request).await {
                Ok(answer) => decode_event::<T>(&answer, &event),
                Err(e) => Err(e),
            };
            match answer {
                Ok(EventPoll::Complete(data)) => return Ok(data),
                Ok(EventPoll::Pending { event_id, refusal }) => {
                    event = event_id;
                    last = refusal.map(ProtocolError::from_refusal);
                }
                // The question was lost, not the event.
                Err(e) if is_unclear(&e) || matches!(e, ProtocolError::Transport(_)) => {
                    last = Some(e);
                }
                Err(e) => return Err(e),
            }
        }
        if effect == Effect::Change {
            return Err(match last {
                // The server will not do it. The usual reasons are its limit on commands,
                // and a car that is not locked.
                Some(
                    e @ (ProtocolError::RequestRejected(_) | ProtocolError::VehicleNotLocked(_)),
                ) => e,
                // Any other error is said of cars that are still waking up, too. One that
                // wakes late may yet act.
                Some(e) => ProtocolError::OutcomeUnknown(format!(
                    "the car did not answer in time; the last answer was: {e}"
                )),
                None => ProtocolError::OutcomeUnknown("the car did not answer in time".into()),
            });
        }
        Err(last.unwrap_or_else(|| {
            ProtocolError::VehicleUnreachable(Refusal::new("", "no answer in time"))
        }))
    }

    // ---------------------------------------------------------------------- the account ----

    /// The account's cars.
    pub async fn list_vehicles(&self) -> Result<Vec<Vehicle>> {
        let list = self
            .call(|s, now| s.vehicle_list(now), decode::<VehicleListResp>)
            .await?;
        Ok(Vehicle::all(&list))
    }

    /// One of the account's cars.
    #[must_use]
    pub fn vehicle(&self, vehicle: &Vehicle) -> SaicVehicle<E> {
        self.vehicle_by_vin(vehicle.vin.clone(), &vehicle.series)
    }

    /// A car by its VIN and series code, without listing the cars first. The series decides
    /// how commands are sent and readings are read: an empty one gets the safe default.
    #[must_use]
    pub fn vehicle_by_vin(&self, vin: impl Into<Secret>, series: &str) -> SaicVehicle<E> {
        SaicVehicle {
            client: self.clone(),
            vin: vin.into(),
            profile: VehicleProfile::for_series(series),
        }
    }

    /// A page of messages, from page 1. `None` when the server gives none.
    pub async fn messages(
        &self,
        group: MessageGroup,
        page: u32,
        size: u32,
    ) -> Result<Option<MessageResp>> {
        self.call(
            |s, now| s.message_list(group, page, size, now),
            decode_optional,
        )
        .await
    }

    /// How many messages are unread. `None` when the server does not say.
    pub async fn unread_messages(&self) -> Result<Option<MessageResp>> {
        self.call(|s, now| s.unread_count(now), decode_optional)
            .await
    }

    /// Mark or delete messages.
    pub async fn update_messages(&self, action: &MessageAction) -> Result<()> {
        self.call(|s, now| s.message_status(action, now), decode_empty)
            .await
    }

    /// The account's time zone.
    pub async fn timezone(&self) -> Result<Option<String>> {
        let answer: UserTimezoneResp = self.call(|s, now| s.user_timezone(now), decode).await?;
        Ok(answer.timezone)
    }
}

/// An event the server has named, and what is known about it.
struct Running {
    event: EventId,
    /// What the server said when it named the event, if that was an error.
    refusal: Option<Refusal>,
    /// When the request that started it went out.
    started: i64,
    /// What that request does.
    effect: Effect,
}

// ------------------------------------------------------------------------------ vehicle ----

/// What the car, or the server for it, answered a command with.
#[derive(Debug, Clone, PartialEq)]
#[allow(missing_docs)]
pub enum CommandReply {
    Control(Box<VehicleControlResp>),
    Charging(Box<ChargingControlResp>),
    Setting(ChargingSettingResp),
    PtcHeat(ChrgPtcHeatResp),
}

/// The server's word that a command was carried out.
///
/// It is not proof: a car may still have refused. Read the status later to see.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandReceipt {
    /// When the answer came, in milliseconds since the epoch.
    pub completed_at_ms: i64,
    /// Whether the command opens or unlocks something.
    pub is_opening_action: bool,
    /// The answer.
    pub reply: CommandReply,
}

/// One car. Clones share the client's session.
pub struct SaicVehicle<E> {
    client: SaicClient<E>,
    vin: Secret,
    profile: &'static VehicleProfile,
}

impl<E> Clone for SaicVehicle<E> {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            vin: self.vin.clone(),
            profile: self.profile,
        }
    }
}

impl<E> fmt::Debug for SaicVehicle<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaicVehicle")
            .field("vin", &self.vin)
            .field("model", &self.profile.name)
            .finish_non_exhaustive()
    }
}

const READ: Follow = Follow {
    pause: POLL_PAUSE,
    restart: true,
};

impl<E: Env> SaicVehicle<E> {
    /// The VIN.
    #[must_use]
    pub fn vin(&self) -> &Secret {
        &self.vin
    }

    /// What is known about the model.
    #[must_use]
    pub fn profile(&self) -> &'static VehicleProfile {
        self.profile
    }

    /// Ask the car for its status.
    ///
    /// **This wakes the car**, and may take half a minute. Asking a parked car often drains
    /// its 12 V battery: use [`Self::status_cached`] for that.
    pub async fn status(&self) -> Result<VehicleStatus> {
        let raw = self.status_raw().await?;
        Ok(VehicleStatus::new(&raw, None, self.profile))
    }

    /// The same, as raw numbers.
    pub async fn status_raw(&self) -> Result<VehicleStatusResp> {
        let vin = self.vin.expose();
        self.client
            .event(READ, |s, event, now| s.vehicle_status(vin, event, now))
            .await
    }

    /// The last status the server stored. This does not wake the car.
    pub async fn status_cached(&self) -> Result<CachedVehicleStatus> {
        let vin = self.vin.expose();
        let raw: VehicleStatusCacheResp = self
            .client
            .call(|s, now| s.vehicle_status_cached(vin, now), decode)
            .await?;
        Ok(CachedVehicleStatus::new(&raw, self.profile))
    }

    /// Ask the car about its battery and charging. This wakes the car.
    pub async fn charging_mgmt_data(&self) -> Result<ChargingData> {
        let raw = self.charging_mgmt_data_raw().await?;
        Ok(ChargingData::new(&raw, self.profile))
    }

    /// The same, as raw numbers. [`VehicleStatus::new`] takes them to fill in a status.
    pub async fn charging_mgmt_data_raw(&self) -> Result<ChrgMgmtDataResp> {
        let vin = self.vin.expose();
        self.client
            .event(READ, |s, event, now| s.charging_mgmt_data(vin, event, now))
            .await
    }

    /// Tell the car to do something, and wait for its answer.
    ///
    /// On [`ProtocolError::OutcomeUnknown`] the car may have acted. Read its status, and do
    /// not send the command again by itself.
    ///
    /// A current limit goes out together with the charging target the car holds, so this
    /// asks the car for the target first.
    pub async fn send_command(&self, command: &Command) -> Result<CommandReceipt> {
        let opens = command.is_opening_action();
        // Charging settings share one endpoint carrying both target SOC and current limit.
        // Serialize them per VIN so a concurrent target change is never overwritten.
        let _setting_guard = if matches!(
            command,
            Command::SetTargetSoc(_) | Command::SetChargeCurrentLimit(_)
        ) {
            Some(
                self.client
                    .setting_lock(self.vin.expose())
                    .lock_owned()
                    .await,
            )
        } else {
            None
        };

        let reply = if command.needs_held_target() {
            // Refuse a car without the setting before waking it.
            command.encode_with_target(self.profile, TargetSoc::P100)?;
            let mut renewed = false;
            loop {
                let held = self.charging_mgmt_data().await?.target_soc.ok_or_else(|| {
                    ProtocolError::Unsupported(
                        "the car does not report its charging target, and a current limit would change it"
                            .into(),
                    )
                })?;
                let encoded = command.encode_with_target(self.profile, held)?;
                let EncodedCommand::Setting(ref asked) = encoded else {
                    unreachable!("needs_held_target always encodes a Setting");
                };
                match self
                    .send_with_follow::<ChargingSettingResp>(
                        &encoded,
                        Follow {
                            pause: POLL_PAUSE,
                            restart: false,
                        },
                    )
                    .await
                {
                    Ok(echo) => {
                        asked.verify(&echo)?;
                        break CommandReply::Setting(echo);
                    }
                    Err(ProtocolError::SessionExpired(_)) if !renewed && !opens => {
                        // Refresh the held target under the new session before retrying once.
                        renewed = true;
                    }
                    Err(e) => return Err(e),
                }
            }
        } else {
            let encoded = command.encode(self.profile)?;
            match &encoded {
                EncodedCommand::Control(_) => CommandReply::Control(Box::new(
                    self.send(&encoded, opens, COMMAND_PAUSE).await?,
                )),
                EncodedCommand::Charging(_) => {
                    CommandReply::Charging(Box::new(self.send(&encoded, opens, POLL_PAUSE).await?))
                }
                EncodedCommand::Setting(asked) => {
                    let echo: ChargingSettingResp = self.send(&encoded, opens, POLL_PAUSE).await?;
                    asked.verify(&echo)?;
                    CommandReply::Setting(echo)
                }
                EncodedCommand::PtcHeat(_) => {
                    CommandReply::PtcHeat(self.send(&encoded, opens, POLL_PAUSE).await?)
                }
            }
        };
        Ok(CommandReceipt {
            completed_at_ms: self.client.inner.env.now_ms(),
            is_opening_action: opens,
            reply,
        })
    }

    async fn send<T: Record>(
        &self,
        command: &EncodedCommand,
        opens: bool,
        pause: Duration,
    ) -> Result<T> {
        self.send_with_follow(
            command,
            Follow {
                pause,
                restart: !opens,
            },
        )
        .await
    }

    async fn send_with_follow<T: Record>(
        &self,
        command: &EncodedCommand,
        follow: Follow,
    ) -> Result<T> {
        let vin = self.vin.expose();
        self.client
            .event(follow, |s, event, now| s.command(vin, command, event, now))
            .await
    }

    /// Set the charging schedule.
    pub async fn set_charging_reservation(
        &self,
        reservation: &ChargingReservation,
    ) -> Result<ScheduledChargingResp> {
        let vin = self.vin.expose();
        self.client
            .event(READ, |s, event, now| {
                s.charging_reservation(vin, reservation, event, now)
            })
            .await
    }

    /// The battery-heating schedule.
    pub async fn battery_heating_schedule(&self) -> Result<ScheduledBatteryHeatingResp> {
        let vin = self.vin.expose();
        self.client
            .call(|s, now| s.battery_heating_schedule(vin, now), decode)
            .await
    }

    /// Heat the battery at this time, in milliseconds since the epoch, or never.
    pub async fn set_battery_heating_schedule(&self, start_ms: Option<i64>) -> Result<()> {
        let vin = self.vin.expose();
        self.client
            .call(
                |s, now| s.set_battery_heating_schedule(vin, start_ms, now),
                decode_empty,
            )
            .await
    }

    /// The push alarms.
    pub async fn alarm_switches(&self) -> Result<AlarmSwitchResp> {
        let vin = self.vin.expose();
        self.client
            .call(|s, now| s.alarm_switches(vin, now), decode)
            .await
    }

    /// Switch these push alarms on.
    pub async fn set_alarm_switches(&self, on: &[AlarmType]) -> Result<()> {
        let vin = self.vin.expose();
        self.client
            .call(|s, now| s.set_alarm_switches(vin, on, now), decode_empty)
            .await
    }
}
