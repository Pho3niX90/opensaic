//! Reading the answers (`api/base.py`).
//!
//! Most calls that reach a car do not answer at once. The first request goes out with event
//! id `0` and the server names an event. The same request with that event's id is then sent
//! until the car has answered. [`decode_event`] reads one such answer.

use serde_json::Value;

use crate::crypto::decrypt_response;
use crate::error::{ProtocolError, Refusal, Result};
use crate::wire::{WireResponse, no_line_break};

mod records;

pub use records::*;

/// The id of a running event, as sent in the `event-id` header.
///
/// `0` is special: it starts a new event, which for a command means sending the command. An
/// id the server gives can never be `0`, so asking about an event cannot repeat it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventId(String);

impl EventId {
    /// The id that starts an event.
    #[must_use]
    pub fn start() -> Self {
        Self("0".into())
    }

    /// An id the server gave.
    pub fn from_server(id: &str) -> Result<Self> {
        let id = id.trim();
        if id.bytes().any(|b| b.is_ascii_control()) {
            return Err(ProtocolError::decode("a malformed event id"));
        }
        no_line_break(id, "event id").map_err(|_| ProtocolError::decode("a malformed event id"))?;
        if id.trim_start_matches(['0', '+', '-']).is_empty() {
            return Err(ProtocolError::decode("the server gave no usable event id"));
        }
        Ok(Self(id.to_owned()))
    }

    /// Whether this starts an event.
    #[must_use]
    pub fn is_start(&self) -> bool {
        self.0 == "0"
    }

    /// The id as it is sent.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What one answer of an event says.
#[derive(Debug, Clone, PartialEq)]
pub enum EventPoll<T> {
    /// The car has not answered yet. Ask again with this id.
    Pending {
        /// The event to ask about.
        event_id: EventId,
        /// What the server said when it answered with an error. The reference keeps asking
        /// all the same, and gives this error when time runs out.
        refusal: Option<Refusal>,
    },
    /// The event has ended.
    Complete(T),
}

struct Envelope {
    /// The code. `None` when the answer has none.
    code: Option<String>,
    message: String,
    data: Option<Value>,
}

impl Envelope {
    fn refusal(&self) -> Refusal {
        Refusal::new(self.code.clone().unwrap_or_default(), self.message.as_str())
    }

    fn is_ok(&self) -> bool {
        self.code.as_deref() == Some("0")
    }

    /// The error for a code that is not success.
    fn error(&self) -> ProtocolError {
        if self.code.is_none() {
            return ProtocolError::decode("the answer has no code");
        }
        ProtocolError::from_refusal(self.refusal())
    }
}

/// Decrypt an answer, read its envelope, and raise what ends any call.
fn open(response: &WireResponse) -> Result<Envelope> {
    let rejected = |message: &str| {
        let refusal = Refusal::new(response.status.to_string(), message);
        Err(ProtocolError::SessionExpired(refusal))
    };
    let envelope = read_envelope(response);
    if matches!(response.status, 401 | 403) {
        return rejected(envelope.as_ref().map_or("", |e| e.message.as_str()));
    }
    let envelope = match envelope {
        Err(_) if !response.is_success() => {
            return Err(ProtocolError::HttpStatus(response.status));
        }
        other => other?,
    };
    match envelope.code.as_deref() {
        Some("401" | "403" | "2" | "3" | "7") => Err(envelope.error()),
        _ => Ok(envelope),
    }
}

fn read_envelope(response: &WireResponse) -> Result<Envelope> {
    let text = std::str::from_utf8(&response.body)
        .map_err(|_| ProtocolError::decode("the answer is not text"))?;
    // The reference decrypts successful answers only. An error arrives in the clear.
    let text = if response.is_success() {
        decrypt_response(&response.headers, text)?
    } else {
        text.to_owned()
    };
    let Ok(Value::Object(mut map)) = serde_json::from_str(&text) else {
        return Err(ProtocolError::decode("the answer is not a JSON object"));
    };
    let code = match map.get("code") {
        Some(Value::Number(n)) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        Some(Value::String(s)) if !s.trim().is_empty() => {
            let trimmed = s.trim();
            trimmed
                .parse::<i64>()
                .map(|n| Some(n.to_string()))
                .map_err(|_| ProtocolError::decode("the answer has a malformed code"))?
        }
        Some(Value::Null) | None => None,
        Some(Value::String(_)) => None,
        Some(_) => return Err(ProtocolError::decode("the answer has a malformed code")),
    };
    let message = map.get("message").and_then(Value::as_str);
    Ok(Envelope {
        code,
        message: message.unwrap_or_default().to_owned(),
        data: map.remove("data"),
    })
}

fn read_data<T: Record>(data: &Value) -> Result<T> {
    T::from_json(data)
        .ok_or_else(|| ProtocolError::decode("the answer's data is not a JSON object"))
}

/// Read an answer that must hold data.
pub fn decode<T: Record>(response: &WireResponse) -> Result<T> {
    decode_optional(response)?.ok_or_else(|| ProtocolError::decode("the answer has no data"))
}

/// Read an answer that may hold no data.
pub fn decode_optional<T: Record>(response: &WireResponse) -> Result<Option<T>> {
    let envelope = open(response)?;
    if !envelope.is_ok() {
        return Err(envelope.error());
    }
    envelope
        .data
        .as_ref()
        .filter(|d| !d.is_null())
        .map(read_data)
        .transpose()
}

/// Read an answer that only says whether the request was taken.
pub fn decode_empty(response: &WireResponse) -> Result<()> {
    let envelope = open(response)?;
    if envelope.is_ok() {
        Ok(())
    } else {
        Err(envelope.error())
    }
}

/// Read one answer of an event. `asked` is the id the request went out with.
///
/// An error code ends the event only on the request that started it, or when it is one of
/// `2`, `3`, `7`, `401` and `403`. Any other while polling is [`EventPoll::Pending`]: the
/// server often says that a car cannot be reached while the car is still waking up.
pub fn decode_event<T: Record>(response: &WireResponse, asked: &EventId) -> Result<EventPoll<T>> {
    let envelope = open(response)?;
    let refusal = || (!envelope.is_ok()).then(|| envelope.refusal());
    if envelope.data.is_none()
        && let Some(id) = response.header("event-id")
    {
        return Ok(EventPoll::Pending {
            event_id: EventId::from_server(id)?,
            refusal: refusal(),
        });
    }
    if !envelope.is_ok() {
        if asked.is_start() {
            return Err(envelope.error());
        }
        return Ok(EventPoll::Pending {
            event_id: asked.clone(),
            refusal: refusal(),
        });
    }
    match &envelope.data {
        Some(data) if !data.is_null() => read_data(data).map(EventPoll::Complete),
        _ => Err(ProtocolError::decode("the answer has no data")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn answer(status: u16, headers: &[(&str, &str)], body: &Value) -> WireResponse {
        let headers = headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        WireResponse::new(status, headers, body.to_string())
    }

    #[test]
    fn a_server_cannot_make_a_poll_start_an_event() {
        for bad in [
            "",
            " ",
            "0",
            "00",
            "+0",
            "-0",
            " 0 ",
            "1\r\nX: 1",
            "1\0x",
            "1\x07",
        ] {
            assert!(EventId::from_server(bad).is_err(), "{bad:?}");
        }
        assert_eq!(EventId::from_server(" 100 ").unwrap().as_str(), "100");
        let pending = answer(200, &[("event-id", "0")], &json!({"code": 0}));
        let read = decode_event::<VehicleStatusResp>(&pending, &EventId::start());
        assert!(matches!(read, Err(ProtocolError::Decode(_))));
    }

    #[test]
    fn a_code_may_be_text() {
        let read = |code: Value| decode_empty(&answer(200, &[], &json!({"code": code})));
        assert_eq!(read(json!("0")), Ok(()));
        assert!(matches!(
            read(json!("401")),
            Err(ProtocolError::SessionExpired(_))
        ));
        assert!(matches!(read(json!(null)), Err(ProtocolError::Decode(_))));
        assert!(matches!(
            read(json!("not-a-number")),
            Err(ProtocolError::Decode(_))
        ));
        assert!(matches!(read(json!(1.5)), Err(ProtocolError::Decode(_))));
    }

    #[test]
    fn data_that_is_not_an_object_is_an_error() {
        for data in [json!([]), json!("x"), json!(5)] {
            let response = answer(200, &[], &json!({"code": 0, "data": data}));
            assert!(decode::<VehicleListResp>(&response).is_err());
            let read = decode_event::<VehicleListResp>(&response, &EventId::start());
            assert!(read.is_err());
        }
        let null = answer(200, &[], &json!({"code": 0, "data": null}));
        assert_eq!(decode_optional::<MessageResp>(&null), Ok(None));
        assert!(decode::<MessageResp>(&null).is_err());
    }

    #[test]
    fn a_body_that_does_not_decrypt_is_an_error() {
        let response = WireResponse::new(
            200,
            vec![
                ("APP-SEND-DATE".into(), "1".into()),
                ("ORIGINAL-CONTENT-TYPE".into(), "application/json".into()),
            ],
            r#"{"code":0}"#,
        );
        assert!(matches!(
            decode_empty(&response),
            Err(ProtocolError::Decode(_))
        ));
        let binary = WireResponse::new(200, vec![], vec![0xff]);
        assert!(decode_empty(&binary).is_err());
    }
}
