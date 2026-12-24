//! Every request, ready to send.
//!
//! [`login_email`], [`login_phone`] and [`refresh_token`] open a session. The rest are
//! methods of [`Session`]. Each takes the time it is sent at, as that is part of the key it
//! is encrypted with: build a request again to send it again.

use serde_json::{Value, json};

use crate::commands::EncodedCommand;
use crate::crypto::{Headers, Sealing, encrypt_request, set, sha1_hex, sha256_hex};
use crate::error::{ProtocolError, Result};
use crate::keys::OAuthClientCredentials;
use crate::redact::Secret;
use crate::regions::{PATH_PREFIX, SaicRegion};
use crate::responses::EventId;
use crate::wire::{Effect, HttpMethod, WireRequest};

// ------------------------------------------------------------------------ building ----

struct Draft<'a> {
    region: SaicRegion,
    token: &'a str,
    method: HttpMethod,
    /// The path from the endpoint on, with its query.
    path: &'a str,
    /// Headers that go before the others.
    headers: Headers,
    body: Option<String>,
    effect: Effect,
    timestamp_ms: i64,
}

impl Draft<'_> {
    fn build(self) -> Result<WireRequest> {
        let host = self.region.host();
        let mut headers: Headers = vec![("Host".into(), host.into())];
        headers.extend(self.headers);
        if self.body.is_some() {
            // The length follows once the body is encrypted.
            set(&mut headers, "Content-Length", "");
            if !headers.iter().any(|(k, _)| k == "Content-Type") {
                set(&mut headers, "Content-Type", "application/json");
            }
        }
        let sealing = Sealing {
            request_path: self.path,
            timestamp_ms: self.timestamp_ms,
            tenant_id: self.region.tenant_id(),
            user_token: self.token,
        };
        let text = self.body.as_deref().unwrap_or_default();
        let sealed = encrypt_request(&sealing, self.region.region_code(), &mut headers, text)?;
        if self.body.is_some() {
            set(&mut headers, "Content-Length", sealed.len().to_string());
        }
        WireRequest::new(
            self.method,
            host,
            format!("{PATH_PREFIX}{}", self.path.trim_start_matches('/')),
            headers,
            sealed.into_bytes(),
            self.effect,
        )
    }
}

/// `application/x-www-form-urlencoded`, as Python writes it.
fn form(fields: &[(&str, &str)]) -> String {
    let encode = |text: &str| {
        let mut out = String::new();
        for b in text.bytes() {
            match b {
                b' ' => out.push('+'),
                b if b.is_ascii_alphanumeric() || b"_.-~".contains(&b) => out.push(b.into()),
                b => out.push_str(&format!("%{b:02X}")),
            }
        }
        out
    };
    let pairs: Vec<String> = fields
        .iter()
        .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
        .collect();
    pairs.join("&")
}

// -------------------------------------------------------------------------- signing in ----

/// The first part of a device id, as the reference makes it up at each sign-in.
///
/// A sign-in adds the app's id to it. Any text will do: keep one per installation to look
/// like one device.
#[must_use]
pub fn simulator_device(now_s: i64) -> String {
    format!("simulator{}{now_s}", "*".repeat(45))
}

fn oauth(
    region: SaicRegion,
    client: &OAuthClientCredentials,
    fields: &[(&str, &str)],
    timestamp_ms: i64,
) -> Result<WireRequest> {
    let basic = client.basic_header();
    let headers = [
        ("Content-Type", "application/x-www-form-urlencoded"),
        ("Accept", "application/json"),
        ("Authorization", basic.expose()),
    ];
    Draft {
        region,
        token: "",
        method: HttpMethod::Post,
        path: "/oauth/token",
        headers: headers.map(|(k, v)| (k.into(), v.into())).to_vec(),
        body: Some(form(fields)),
        // It touches no car, and a lost answer is cured by signing in again.
        effect: Effect::Read,
        timestamp_ms,
    }
    .build()
}

fn filled(value: &str, what: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(ProtocolError::input(format!("the {what} is empty")));
    }
    Ok(())
}

fn login(
    region: SaicRegion,
    client: &OAuthClientCredentials,
    username: &str,
    password: &Secret,
    device: &str,
    kind: &[(&str, &str)],
    timestamp_ms: i64,
) -> Result<WireRequest> {
    filled(username, "account name")?;
    filled(device, "device id")?;
    if password.is_empty() {
        return Err(ProtocolError::input("the password is empty"));
    }
    let password = Secret::new(sha1_hex(password.expose()));
    let device = format!("{device}###{}", region.device_app_id());
    let mut fields = vec![
        ("grant_type", "password"),
        ("username", username),
        ("password", password.expose()),
        ("scope", "all"),
        ("deviceId", &device),
        ("deviceType", "0"),
        ("language", "EN"),
    ];
    fields.extend(kind);
    oauth(region, client, &fields, timestamp_ms)
}

/// Sign in with an email address. The password goes out as its SHA-1.
///
/// `device` is any text, such as [`simulator_device`] gives. The answer is a
/// [`LoginResp`](crate::responses::LoginResp).
pub fn login_email(
    region: SaicRegion,
    client: &OAuthClientCredentials,
    email: &str,
    password: &Secret,
    device: &str,
    timestamp_ms: i64,
) -> Result<WireRequest> {
    let kind = [("loginType", "2")];
    login(region, client, email, password, device, &kind, timestamp_ms)
}

/// Sign in with a phone number. The country code is digits, such as `49`.
pub fn login_phone(
    region: SaicRegion,
    client: &OAuthClientCredentials,
    country_code: &str,
    phone: &str,
    password: &Secret,
    device: &str,
    timestamp_ms: i64,
) -> Result<WireRequest> {
    if country_code.is_empty() || !country_code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtocolError::input("the country code is not digits"));
    }
    let kind = [("loginType", "1"), ("countryCode", country_code)];
    login(region, client, phone, password, device, &kind, timestamp_ms)
}

/// Trade a refresh token for a new session.
///
/// **Unverified.** The reference never does this: it signs in again. The fields are those of
/// the OAuth 2.0 standard, and no recorded request covers them.
pub fn refresh_token(
    region: SaicRegion,
    client: &OAuthClientCredentials,
    refresh_token: &Secret,
    timestamp_ms: i64,
) -> Result<WireRequest> {
    filled(refresh_token.expose(), "refresh token")?;
    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token.expose()),
        ("scope", "all"),
    ];
    oauth(region, client, &fields, timestamp_ms)
}

// ---------------------------------------------------------------------- request bodies ----

/// A time of day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockTime {
    hour: u8,
    minute: u8,
}

impl ClockTime {
    /// A time of day, from 00:00 to 23:59.
    pub fn new(hour: u8, minute: u8) -> Result<Self> {
        if hour > 23 || minute > 59 {
            return Err(ProtocolError::input("not a time of day"));
        }
        Ok(Self { hour, minute })
    }

    /// The hour.
    #[must_use]
    pub fn hour(self) -> u8 {
        self.hour
    }

    /// The minute.
    #[must_use]
    pub fn minute(self) -> u8 {
        self.minute
    }
}

/// What a charging schedule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationMode {
    /// Charge from the start to the end time.
    UntilConfiguredTime,
    /// The schedule is off.
    Disabled,
    /// Charge from the start time until the target is reached.
    UntilConfiguredSoc,
}

impl ReservationMode {
    /// The mode's number in a request.
    #[must_use]
    pub fn code(self) -> i64 {
        match self {
            Self::UntilConfiguredTime => 1,
            Self::Disabled => 2,
            Self::UntilConfiguredSoc => 3,
        }
    }

    /// The mode with this number.
    #[must_use]
    pub fn from_code(code: i64) -> Option<Self> {
        [
            Self::UntilConfiguredTime,
            Self::Disabled,
            Self::UntilConfiguredSoc,
        ]
        .into_iter()
        .find(|m| m.code() == code)
    }
}

/// A charging schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargingReservation {
    /// When to start.
    pub start: ClockTime,
    /// When to stop.
    pub end: ClockTime,
    /// What the schedule does.
    pub mode: ReservationMode,
}

/// The kinds of message in the app's inbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageGroup {
    /// Alarms, such as the car being started.
    Alarm,
    /// The results of remote commands.
    Command,
    /// News.
    News,
}

impl MessageGroup {
    /// The group's name in a request.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alarm => "ALARM",
            Self::Command => "COMMAND",
            Self::News => "NEWS",
        }
    }
}

/// A message's id, which servers write as text or as a number.
pub use crate::responses::TextOrNumber as MessageId;

/// What to do with messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageAction {
    /// Mark one as read.
    Read(MessageId),
    /// Delete one.
    Delete(MessageId),
    /// Delete every message of a kind.
    DeleteAll(MessageGroup),
}

/// The push alarms an account can switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmType {
    /// The car reports a fault.
    VehicleFault,
    /// The car left an area.
    Geofence,
    /// The car was started.
    VehicleStart,
}

impl AlarmType {
    /// The alarm's number in a request.
    #[must_use]
    pub fn code(self) -> i64 {
        match self {
            Self::VehicleFault => 0,
            Self::Geofence => 2,
            Self::VehicleStart => 3,
        }
    }
}

// ----------------------------------------------------------------------------- session ----

/// Builds the requests of a signed-in account.
#[derive(Debug, Clone, Copy)]
pub struct Session<'a> {
    /// The account's region.
    pub region: SaicRegion,
    /// The token from the sign-in.
    pub token: &'a Secret,
}

impl Session<'_> {
    fn draft<'d>(&'d self, method: HttpMethod, path: &'d str, timestamp_ms: i64) -> Draft<'d> {
        Draft {
            region: self.region,
            token: self.token.expose(),
            method,
            path,
            headers: Vec::new(),
            body: None,
            effect: Effect::Read,
            timestamp_ms,
        }
    }

    fn get(&self, path: &str, timestamp_ms: i64) -> Result<WireRequest> {
        self.draft(HttpMethod::Get, path, timestamp_ms).build()
    }

    fn get_event(&self, path: &str, event: &EventId, timestamp_ms: i64) -> Result<WireRequest> {
        Draft {
            headers: vec![("event-id".into(), event.as_str().into())],
            ..self.draft(HttpMethod::Get, path, timestamp_ms)
        }
        .build()
    }

    fn send(
        &self,
        method: HttpMethod,
        path: &str,
        body: &Value,
        timestamp_ms: i64,
    ) -> Result<WireRequest> {
        Draft {
            body: Some(body.to_string()),
            effect: Effect::Change,
            ..self.draft(method, path, timestamp_ms)
        }
        .build()
    }

    /// Only the request that starts the event changes anything. The later ones ask what
    /// came of it.
    fn send_event(
        &self,
        path: &str,
        body: &Value,
        event: &EventId,
        timestamp_ms: i64,
    ) -> Result<WireRequest> {
        Draft {
            headers: vec![("event-id".into(), event.as_str().into())],
            body: Some(body.to_string()),
            effect: if event.is_start() {
                Effect::Change
            } else {
                Effect::Read
            },
            ..self.draft(HttpMethod::Post, path, timestamp_ms)
        }
        .build()
    }

    /// The account's cars. [`VehicleListResp`](crate::responses::VehicleListResp).
    pub fn vehicle_list(&self, timestamp_ms: i64) -> Result<WireRequest> {
        self.get("/vehicle/list", timestamp_ms)
    }

    /// Ask the car for its status. An event.
    /// [`VehicleStatusResp`](crate::responses::VehicleStatusResp).
    ///
    /// **This wakes the car.** Doing it often drains the 12 V battery of a parked car.
    /// [`Self::vehicle_status_cached`] does not.
    pub fn vehicle_status(
        &self,
        vin: &str,
        event: &EventId,
        timestamp_ms: i64,
    ) -> Result<WireRequest> {
        let path = format!("/vehicle/status?vin={}&vehStatusReqType=2", hashed(vin)?);
        self.get_event(&path, event, timestamp_ms)
    }

    /// The last status the server stored, without waking the car.
    /// [`VehicleStatusCacheResp`](crate::responses::VehicleStatusCacheResp).
    pub fn vehicle_status_cached(&self, vin: &str, timestamp_ms: i64) -> Result<WireRequest> {
        let vin = hashed(vin)?;
        let path = format!("/vehicle/status/cache?vin={vin}&vehStatusReqType=2");
        self.get(&path, timestamp_ms)
    }

    /// Ask the car about its battery and charging. An event, which wakes the car.
    /// [`ChrgMgmtDataResp`](crate::responses::ChrgMgmtDataResp).
    pub fn charging_mgmt_data(
        &self,
        vin: &str,
        event: &EventId,
        timestamp_ms: i64,
    ) -> Result<WireRequest> {
        let path = format!("/vehicle/charging/mgmtData?vin={}", hashed(vin)?);
        self.get_event(&path, event, timestamp_ms)
    }

    /// Ask the car about its charging session, the older way. An event.
    /// [`ChargeStatusResp`](crate::responses::ChargeStatusResp).
    pub fn charging_status(
        &self,
        vin: &str,
        event: &EventId,
        timestamp_ms: i64,
    ) -> Result<WireRequest> {
        let path = format!("/vehicle/charging/status?vin={}", hashed(vin)?);
        self.get_event(&path, event, timestamp_ms)
    }

    /// The battery-heating schedule.
    /// [`ScheduledBatteryHeatingResp`](crate::responses::ScheduledBatteryHeatingResp).
    pub fn battery_heating_schedule(&self, vin: &str, timestamp_ms: i64) -> Result<WireRequest> {
        let path = format!("/charging/batteryHeating?vin={}", hashed(vin)?);
        self.get(&path, timestamp_ms)
    }

    /// Heat the battery at this time, in milliseconds since the epoch, or never.
    pub fn set_battery_heating_schedule(
        &self,
        vin: &str,
        start_ms: Option<i64>,
        timestamp_ms: i64,
    ) -> Result<WireRequest> {
        let body = json!({
            "startTime": start_ms.unwrap_or(0),
            "status": i64::from(start_ms.is_some()),
            "vin": hashed(vin)?,
        });
        let path = "/charging/batteryHeating";
        self.send(HttpMethod::Post, path, &body, timestamp_ms)
    }

    /// Send an encoded command. An event: with [`EventId::start`] this **is** the command,
    /// and with an id from the server it asks what came of it.
    ///
    /// The path and the shape of the answer go with the command: see
    /// [`EncodedCommand`].
    pub fn command(
        &self,
        vin: &str,
        command: &EncodedCommand,
        event: &EventId,
        timestamp_ms: i64,
    ) -> Result<WireRequest> {
        let body = command.body(&hashed(vin)?);
        self.send_event(command.path(), &body, event, timestamp_ms)
    }

    /// Set the charging schedule. An event.
    /// [`ScheduledChargingResp`](crate::responses::ScheduledChargingResp).
    pub fn charging_reservation(
        &self,
        vin: &str,
        reservation: &ChargingReservation,
        event: &EventId,
        timestamp_ms: i64,
    ) -> Result<WireRequest> {
        // The names are spelled as the server spells them.
        let body = json!({
            "rsvanSpHour": reservation.end.hour,
            "rsvanSpMintue": reservation.end.minute,
            "rsvanStHour": reservation.start.hour,
            "rsvanStMintue": reservation.start.minute,
            "tboxAdpPubChrgSttnReq": 1,
            "tboxReserCtrlReq": reservation.mode.code(),
            "vin": hashed(vin)?,
        });
        let path = "/vehicle/charging/reservation";
        self.send_event(path, &body, event, timestamp_ms)
    }

    /// Read the charging target and current limit, by asking for no change. An event.
    /// [`ChargingSettingResp`](crate::responses::ChargingSettingResp).
    pub fn read_charging_settings(
        &self,
        vin: &str,
        event: &EventId,
        timestamp_ms: i64,
    ) -> Result<WireRequest> {
        let settings = EncodedCommand::Setting(crate::commands::ChargingSettingRequest::default());
        let request = self.command(vin, &settings, event, timestamp_ms)?;
        Ok(WireRequest {
            effect: Effect::Read,
            ..request
        })
    }

    /// A page of messages, from page 1. [`MessageResp`](crate::responses::MessageResp),
    /// which may be missing.
    pub fn message_list(
        &self,
        group: MessageGroup,
        page: u32,
        size: u32,
        timestamp_ms: i64,
    ) -> Result<WireRequest> {
        let group = group.as_str();
        let path = format!("/message/list?pageNum={page}&pageSize={size}&messageGroup={group}");
        self.get(&path, timestamp_ms)
    }

    /// A page of alarms. The same as [`Self::message_list`] for [`MessageGroup::Alarm`].
    pub fn alarm_list(&self, page: u32, size: u32, timestamp_ms: i64) -> Result<WireRequest> {
        self.message_list(MessageGroup::Alarm, page, size, timestamp_ms)
    }

    /// How many messages are unread. [`MessageResp`](crate::responses::MessageResp), which
    /// may be missing.
    pub fn unread_count(&self, timestamp_ms: i64) -> Result<WireRequest> {
        self.get("/message/unreadCount", timestamp_ms)
    }

    /// Mark or delete messages. The answer holds no data.
    pub fn message_status(&self, action: &MessageAction, timestamp_ms: i64) -> Result<WireRequest> {
        let (name, id) = match action {
            MessageAction::Read(id) => ("READ", Some(id)),
            MessageAction::Delete(id) => ("DELETE", Some(id)),
            MessageAction::DeleteAll(MessageGroup::Alarm) => ("DELETE_ALARM", None),
            MessageAction::DeleteAll(MessageGroup::Command) => ("DELETE_COMMAND", None),
            MessageAction::DeleteAll(MessageGroup::News) => ("DELETE_NEWS", None),
        };
        let id = match id {
            None => Value::Null,
            Some(MessageId::Text(text)) => text.as_str().into(),
            Some(MessageId::Number(number)) => (*number).into(),
        };
        let body = json!({
            "actionType": name,
            "deviceId": null,
            "messageGroup": null,
            "messageId": id,
            "notificationCount": null,
            "pageNum": null,
            "pageSize": null,
        });
        self.send(HttpMethod::Put, "/message/status", &body, timestamp_ms)
    }

    /// The push alarms. [`AlarmSwitchResp`](crate::responses::AlarmSwitchResp).
    pub fn alarm_switches(&self, vin: &str, timestamp_ms: i64) -> Result<WireRequest> {
        let path = format!("/vehicle/alarmSwitch?vin={}", hashed(vin)?);
        self.get(&path, timestamp_ms)
    }

    /// Switch these push alarms on. The answer holds no data.
    pub fn set_alarm_switches(
        &self,
        vin: &str,
        on: &[AlarmType],
        timestamp_ms: i64,
    ) -> Result<WireRequest> {
        let switches: Vec<Value> = on
            .iter()
            .map(|a| json!({"alarmType": a.code(), "functionSwitch": 1, "alarmSwitch": 1}))
            .collect();
        let body = json!({"vin": hashed(vin)?, "alarmSwitchList": switches});
        self.send(HttpMethod::Put, "/vehicle/alarmSwitch", &body, timestamp_ms)
    }

    /// The account's time zone. [`UserTimezoneResp`](crate::responses::UserTimezoneResp).
    pub fn user_timezone(&self, timestamp_ms: i64) -> Result<WireRequest> {
        self.get("/user/timezone", timestamp_ms)
    }
}

/// A VIN as every request sends it.
fn hashed(vin: &str) -> Result<String> {
    if vin.is_empty() || !vin.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(ProtocolError::input("the VIN is not letters and digits"));
    }
    Ok(sha256_hex(vin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::decrypt_request;

    const NOW: i64 = 1_798_099_509_123;

    fn client() -> OAuthClientCredentials {
        OAuthClientCredentials::new("test_client", "test_secret").unwrap()
    }

    #[test]
    fn unusable_input_is_refused() {
        let password = Secret::from("synthetic");
        let email = |name: &str, password: &Secret, device: &str| {
            login_email(SaicRegion::Eu, &client(), name, password, device, NOW)
        };
        assert!(email("a@example.com", &password, "device").is_ok());
        assert!(email("", &password, "device").is_err());
        assert!(email("a@example.com", &Secret::from(""), "device").is_err());
        assert!(email("a@example.com", &password, " ").is_err());
        for code in ["", "+49", "4 9"] {
            let made = login_phone(SaicRegion::Eu, &client(), code, "555", &password, "d", NOW);
            assert!(made.is_err(), "{code}");
        }
        assert!(refresh_token(SaicRegion::Eu, &client(), &Secret::from(""), NOW).is_err());
        assert!(ClockTime::new(24, 0).is_err());
        assert!(ClockTime::new(0, 60).is_err());
        let token = Secret::from("synthetic");
        let session = Session {
            region: SaicRegion::Eu,
            token: &token,
        };
        for vin in ["", "TESTVN 0000012345", "TESTVN&vin=1"] {
            assert!(session.vehicle_status_cached(vin, NOW).is_err(), "{vin}");
        }
    }

    /// The reference has no such call, so this only holds what is written here still.
    #[test]
    fn a_refresh_is_a_standard_oauth_one() {
        let request = refresh_token(
            SaicRegion::Eu,
            &client(),
            &Secret::from("synthetic+refresh"),
            NOW,
        )
        .unwrap();
        assert_eq!(request.path_and_query, "/api.app/v1/oauth/token");
        let body = std::str::from_utf8(&request.body).unwrap();
        assert_eq!(
            decrypt_request("/oauth/token", &request.headers, body).unwrap(),
            "grant_type=refresh_token&refresh_token=synthetic%2Brefresh&scope=all"
        );
    }

    #[test]
    fn only_the_first_request_of_a_command_changes_anything() {
        let token = Secret::from("synthetic");
        let session = Session {
            region: SaicRegion::Eu,
            token: &token,
        };
        let vin = "TESTVN00000012345";
        let lock = crate::commands::Command::LockDoors
            .encode(crate::profiles::VehicleProfile::for_series("EH32"))
            .unwrap();
        let effect = |event: &EventId| session.command(vin, &lock, event, NOW).unwrap().effect;
        assert_eq!(effect(&EventId::start()), Effect::Change);
        assert_eq!(effect(&EventId::from_server("7").unwrap()), Effect::Read);
        let read = session.vehicle_status(vin, &EventId::start(), NOW).unwrap();
        assert_eq!(read.effect, Effect::Read);
    }

    #[test]
    fn a_request_shows_no_secret() {
        let request = login_email(
            SaicRegion::Eu,
            &client(),
            "driver@example.com",
            &Secret::from("synthetic"),
            "device",
            NOW,
        )
        .unwrap();
        let shown = format!("{request:?}");
        assert!(
            !shown.contains("Basic") && !shown.contains("driver"),
            "{shown}"
        );
    }
}
