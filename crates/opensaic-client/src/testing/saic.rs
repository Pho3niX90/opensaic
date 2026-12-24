//! Answers that look like SAIC's.

use std::sync::Mutex;

use opensaic_protocol::crypto::{
    Headers, Sealing, app_verification_string, decrypt_request, encrypt_response, sha1_hex,
    sha256_hex,
};
use opensaic_protocol::keys::OAuthClientCredentials;
use opensaic_protocol::{Result, SaicRegion, Secret};
use serde_json::{Value, json};

use super::{Captured, Reply, lock};

/// What the fake servers hold.
struct State {
    token: Option<String>,
    sign_ins: u32,
    polls: u32,
    events: u32,
    running: Option<Running>,
    refuse_start: Option<(i64, String)>,
    refuse_polls: Option<(i64, String)>,
    takes_limit: bool,
    commands: Vec<(String, Value)>,
    locked: i64,
    target: i64,
    limit: i64,
}

struct Running {
    id: String,
    path: String,
    polls_left: u32,
    data: Value,
}

/// A fake SAIC with one account and one car.
///
/// It checks what the real servers check: that a request decrypts, and that its
/// `APP-VERIFICATION-STRING`, region, tenant and token fit. It keeps every command it
/// carried out, so a test can see that one was not sent twice.
pub struct FakeSaic {
    region: SaicRegion,
    state: Mutex<State>,
}

impl FakeSaic {
    /// The email address of the account.
    pub const EMAIL: &str = "someone@example.com";
    /// Its password.
    pub const PASSWORD: &str = "a synthetic password";
    /// The VIN of its car.
    pub const VIN: &str = "TESTVN00000012345";
    /// The series code of its car.
    pub const SERIES: &str = "EH32 S";

    /// Servers of this region.
    #[must_use]
    pub fn new(region: SaicRegion) -> Self {
        Self {
            region,
            state: Mutex::new(State {
                token: None,
                sign_ins: 0,
                polls: 1,
                events: 7000,
                running: None,
                refuse_start: None,
                refuse_polls: None,
                takes_limit: true,
                commands: Vec::new(),
                locked: 0,
                target: 5,
                limit: 4,
            }),
        }
    }

    /// The OAuth client these servers expect. It is made up.
    pub fn oauth() -> Result<OAuthClientCredentials> {
        OAuthClientCredentials::new("test_client", "test_secret")
    }

    /// Answer each event after this many questions about it. 0 answers at once.
    pub fn answer_after(&self, polls: u32) {
        lock(&self.state).polls = polls;
    }

    /// End the session, as a sign-in elsewhere does.
    pub fn evict(&self) {
        lock(&self.state).token = None;
    }

    /// Refuse the next request that starts an event.
    pub fn refuse_next(&self, code: i64, message: &str) {
        lock(&self.state).refuse_start = Some((code, message.to_owned()));
    }

    /// Answer every question about an event with an error.
    pub fn refuse_polls(&self, code: i64, message: &str) {
        lock(&self.state).refuse_polls = Some((code, message.to_owned()));
    }

    /// Accept a charging current limit and ignore it, as some cars do.
    pub fn ignore_current_limit(&self) {
        lock(&self.state).takes_limit = false;
    }

    /// How many sign-ins succeeded.
    #[must_use]
    pub fn sign_ins(&self) -> u32 {
        lock(&self.state).sign_ins
    }

    /// Every command that was carried out: the endpoint, and the decrypted body.
    #[must_use]
    pub fn commands(&self) -> Vec<(String, Value)> {
        lock(&self.state).commands.clone()
    }

    /// Answer a request.
    #[must_use]
    pub fn answer(&self, request: &Captured) -> Reply {
        let body = match self.check(request) {
            Ok(body) => body,
            Err(why) => return self.refuse(request, 400, why),
        };
        let path = endpoint(request);
        let path = path.split('?').next().unwrap_or_default();
        if path == "/oauth/token" {
            return self.sign_in(request, &body);
        }
        {
            let state = lock(&self.state);
            if state.token.is_none() || request.header("blade-auth") != state.token.as_deref() {
                drop(state);
                return self.refuse(request, 401, "token expired");
            }
        }
        let body: Value = serde_json::from_str(&body).unwrap_or_default();
        let vin = sha256_hex(Self::VIN);
        let named = request
            .query()
            .split('&')
            .find_map(|pair| pair.strip_prefix("vin="))
            .or_else(|| body["vin"].as_str());
        if named.is_some_and(|named| named != vin) {
            return self.refuse(request, 500, "no such car");
        }
        if let Some(id) = request.header("event-id") {
            return self.event(request, path, id, &body);
        }
        let data = match (request.method(), path) {
            ("GET", "/vehicle/list") => json!({"vinList": [{
                "vin": Self::VIN, "series": Self::SERIES, "modelName": "MG4 Electric",
                "brandName": "MG", "modelYear": "2023", "isActivate": true,
            }]}),
            ("GET", "/vehicle/status/cache") => {
                let mut data = self.status();
                data["onlineStatus"] = 1.into();
                data
            }
            ("GET", "/charging/batteryHeating") => json!({"startTime": 0, "status": 0}),
            ("GET", "/vehicle/alarmSwitch") => json!({"alarmSwitchList": [
                {"alarmType": 3, "functionSwitch": 1, "alarmSwitch": 1},
            ]}),
            ("GET", "/user/timezone") => json!({"timezone": "Europe/London"}),
            ("GET", "/message/unreadCount") => json!({"alarmNumber": 2}),
            ("GET", "/message/list") => json!({"messages": [], "totalNumber": 0}),
            (
                "POST" | "PUT",
                "/charging/batteryHeating" | "/vehicle/alarmSwitch" | "/message/status",
            ) => {
                lock(&self.state).commands.push((path.to_owned(), body));
                return self.seal(request, &json!({"code": 0, "message": "success"}), None);
            }
            _ => return self.refuse(request, 404, "no such endpoint"),
        };
        self.accept(request, &data)
    }

    /// The decrypted body of a request whose headers fit it.
    fn check(&self, request: &Captured) -> std::result::Result<String, &'static str> {
        if request.host != self.region.host() {
            return Err("another host");
        }
        let header = |name| request.header(name).ok_or("a header is missing");
        for (name, expected) in [
            ("REGION", self.region.region_code()),
            ("tenant-id", self.region.tenant_id()),
            ("APP-CONTENT-ENCRYPTED", "1"),
            ("User-Type", "app"),
            ("APP-LANGUAGE-TYPE", "en"),
        ] {
            if header(name)? != expected {
                return Err("a header does not fit the region");
            }
        }
        let path = endpoint(request);
        let sealed = std::str::from_utf8(&request.body).map_err(|_| "not text")?;
        let headers = owned(request);
        let body =
            decrypt_request(path, &headers, sealed).map_err(|_| "the body does not decrypt")?;
        let expected = app_verification_string(
            path,
            header("APP-SEND-DATE")?,
            self.region.tenant_id(),
            header("ORIGINAL-CONTENT-TYPE")?,
            &body,
            request.header("blade-auth").unwrap_or_default(),
        )
        .map_err(|_| "the request cannot be verified")?;
        if header("APP-VERIFICATION-STRING")? != expected {
            return Err("the verification string is wrong");
        }
        Ok(body)
    }

    fn sign_in(&self, request: &Captured, body: &str) -> Reply {
        let oauth = Self::oauth().map(|c| c.basic_header());
        let known = oauth.is_ok_and(|basic| {
            request.header("Authorization") == Some(basic.expose())
                && request.header("blade-auth").is_none()
        });
        if !known {
            return self.refuse(request, 401, "an unknown client");
        }
        let password = format!("password={}", sha1_hex(Self::PASSWORD));
        let fields: Vec<&str> = body.split('&').collect();
        if !fields.contains(&"username=someone%40example.com") || !fields.contains(&&*password) {
            return self.refuse(request, 5, "the account or password is wrong");
        }
        let token = {
            let mut state = lock(&self.state);
            state.sign_ins += 1;
            let token = format!("synthetic-token-{}", state.sign_ins);
            state.token = Some(token.clone());
            token
        };
        let data = json!({"access_token": token, "expires_in": 3600, "token_type": "bearer"});
        self.accept(request, &data)
    }

    fn event(&self, request: &Captured, path: &str, id: &str, body: &Value) -> Reply {
        if id != "0" {
            return self.poll(request, path, id);
        }
        let refused = lock(&self.state).refuse_start.take();
        if let Some((code, message)) = refused {
            return self.refuse(request, code, &message);
        }
        let Some(data) = self.carry_out(request, path, body) else {
            return self.refuse(request, 404, "no such endpoint");
        };
        let mut state = lock(&self.state);
        if state.polls == 0 {
            drop(state);
            return self.accept(request, &data);
        }
        state.events += 1;
        let id = state.events.to_string();
        state.running = Some(Running {
            id: id.clone(),
            path: path.to_owned(),
            polls_left: state.polls - 1,
            data,
        });
        drop(state);
        self.seal(
            request,
            &json!({"code": 0, "message": "success"}),
            Some(&id),
        )
    }

    fn poll(&self, request: &Captured, path: &str, id: &str) -> Reply {
        let mut state = lock(&self.state);
        if let Some((code, message)) = state.refuse_polls.clone() {
            drop(state);
            return self.refuse(request, code, &message);
        }
        let Some(running) = state
            .running
            .as_mut()
            .filter(|r| r.id == id && r.path == path)
        else {
            drop(state);
            return self.refuse(request, 500, "no such event");
        };
        if running.polls_left > 0 {
            running.polls_left -= 1;
            drop(state);
            return self.seal(request, &json!({"code": 0, "message": "success"}), Some(id));
        }
        let data = running.data.clone();
        drop(state);
        self.accept(request, &data)
    }

    /// Do what a request says, and give the data that answers it.
    fn carry_out(&self, request: &Captured, path: &str, body: &Value) -> Option<Value> {
        if request.method() == "GET" {
            return match path {
                "/vehicle/status" => Some(self.status()),
                "/vehicle/charging/mgmtData" => {
                    let state = lock(&self.state);
                    Some(json!({
                        "chrgMgmtData": {
                            "bmsChrgSts": 1, "bmsPackVol": 1600, "bmsPackCrnt": 19_800,
                            "bmsPackSOCDsp": 645, "bmsOnBdChrgTrgtSOCDspCmd": state.target,
                            "bmsAltngChrgCrntDspCmd": state.limit,
                        },
                        "rvsChargeStatus": {"chargingGunState": 1, "fuelRangeElec": 2500},
                    }))
                }
                _ => None,
            };
        }
        let mut state = lock(&self.state);
        let data = match path {
            "/vehicle/control" => {
                match body["rvcReqType"].as_str() {
                    Some("1") => state.locked = 1,
                    Some("2") => state.locked = 0,
                    _ => {}
                }
                json!({"rvcReqSts": "AQ==", "rvcReqType": body["rvcReqType"]})
            }
            "/vehicle/charging/setting" => {
                if let Some(target) = body["onBdChrgTrgtSOCReq"].as_i64().filter(|t| *t > 0) {
                    state.target = target;
                }
                if let Some(limit) = body["altngChrgCrntReq"].as_i64().filter(|l| *l > 0) {
                    state.limit = if state.takes_limit { limit } else { 0 };
                }
                json!({
                    "bmsOnBdChrgTrgtSOCDspCmd": state.target,
                    "bmsAltngChrgCrntDspCmd": state.limit,
                })
            }
            "/vehicle/charging/control" => json!({"chrgCtrlDspCmd": body["chrgCtrlReq"]}),
            "/vehicle/charging/ptcHeat" => json!({"ptcHeatReqDspCmd": body["ptcHeatReq"]}),
            "/vehicle/charging/reservation" => {
                json!({"bmsReserCtrlDspCmd": body["tboxReserCtrlReq"]})
            }
            _ => return None,
        };
        state.commands.push((path.to_owned(), body.clone()));
        Some(data)
    }

    fn status(&self) -> Value {
        json!({
            "basicVehicleStatus": {
                "extendedData1": 64, "lockStatus": lock(&self.state).locked,
                "mileage": 123_450, "interiorTemperature": 21, "fuelRangeElec": 2500,
            },
            "gpsPosition": {"gpsStatus": 3, "wayPoint": {"position": {
                "latitude": 51_500_000, "longitude": -120_000}}},
            "statusTime": 1_798_099_500,
        })
    }

    fn accept(&self, request: &Captured, data: &Value) -> Reply {
        let body = json!({"code": 0, "message": "success", "data": data});
        self.seal(request, &body, None)
    }

    fn refuse(&self, request: &Captured, code: i64, message: &str) -> Reply {
        self.seal(request, &json!({"code": code, "message": message}), None)
    }

    /// An answer to this request, encrypted, naming an event if one is given.
    #[must_use]
    pub fn seal(&self, request: &Captured, body: &Value, event: Option<&str>) -> Reply {
        let sealing = Sealing {
            request_path: endpoint(request),
            timestamp_ms: 1_798_099_509_200,
            tenant_id: self.region.tenant_id(),
            user_token: request.header("blade-auth").unwrap_or_default(),
        };
        let mut headers: Headers = vec![("Content-Type".into(), "application/json".into())];
        let sealed = encrypt_response(&sealing, &mut headers, &body.to_string());
        let Ok(sealed) = sealed else {
            return Reply::status(500, "");
        };
        if let Some(event) = event {
            headers.push(("event-id".into(), event.into()));
        }
        headers.push(("Content-Length".into(), sealed.len().to_string()));
        let head: String = headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}\r\n"))
            .collect();
        Reply::raw(format!("HTTP/1.1 200 OK\r\n{head}\r\n{sealed}"))
    }

    /// The account's password, as a [`SaicCredentials`](crate::SaicCredentials) gives it.
    #[must_use]
    pub fn password() -> Secret {
        Secret::from(Self::PASSWORD)
    }
}

/// The path from the endpoint on, with its query. This is what a request is encrypted with.
fn endpoint(request: &Captured) -> &str {
    let target = request.target();
    target.strip_prefix("/api.app/v1").unwrap_or(target)
}

fn owned(request: &Captured) -> Headers {
    request
        .headers()
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}
