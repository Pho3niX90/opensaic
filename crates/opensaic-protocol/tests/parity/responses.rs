//! What each answer, or run of answers, leads to.

use opensaic_protocol::ProtocolError;
use opensaic_protocol::responses::{
    EventId, EventPoll, MessageResp, Record, VehicleStatusResp, decode_empty, decode_event,
    decode_optional,
};
use serde_json::{Value, json};

use crate::support::{Vectors, answer, same, text};

/// Ask as a client does: with the id the last answer gave, until the event ends. Also
/// returns the ids that went out.
fn poll(answers: &[Value]) -> (Result<Value, ProtocolError>, Vec<String>) {
    let mut event = EventId::start();
    let mut asked = vec![];
    for given in answers {
        asked.push(event.as_str().to_owned());
        match decode_event::<VehicleStatusResp>(&answer(given), &event) {
            Ok(EventPoll::Complete(data)) => return (Ok(data.to_json()), asked),
            Ok(EventPoll::Pending { event_id, .. }) => event = event_id,
            Err(e) => return (Err(e), asked),
        }
    }
    panic!("the reference stopped after {} answers", answers.len());
}

fn compare_error(ours: &ProtocolError, theirs: &Value) -> Result<(), String> {
    let is = |name: &str| theirs[name].as_bool().unwrap();
    let expired = matches!(ours, ProtocolError::SessionExpired(_));
    same("signed out", expired, is("logged_out"))?;
    let unreachable = matches!(ours, ProtocolError::VehicleUnreachable(_));
    same("unreachable", unreachable, is("unreachable"))?;
    let not_locked = matches!(ours, ProtocolError::VehicleNotLocked(_));
    same("not locked", not_locked, is("not_locked"))?;
    if expired {
        // The reference puts the whole answer in the message, and 0 as the code when only
        // the HTTP status said no. Ours has the status.
        return Ok(());
    }
    match theirs["code"].as_i64() {
        // An answer that cannot be read. The reference also makes up -1 for one without a
        // code; here that is an answer that cannot be read as well.
        None | Some(-1) => same("unreadable", matches!(ours, ProtocolError::Decode(_)), true),
        Some(code) => {
            if let ProtocolError::HttpStatus(status) = ours {
                return same("status", i64::from(*status), code);
            }
            let refusal = ours.refusal().ok_or("the reference has a code")?;
            same("code", refusal.code.as_str(), &code.to_string())?;
            same("message", refusal.message.expose(), text(theirs, "message"))
        }
    }
}

#[test]
fn responses() {
    Vectors::load("responses").check(|case| {
        let named = |e: String| format!("{}: {e}", case["name"]);
        let answers = case["answers"].as_array().unwrap();
        let only = || {
            assert_eq!(answers.len(), 1);
            answer(&answers[0])
        };
        let ours = match text(case, "call") {
            "status" => {
                let (ours, asked) = poll(answers);
                same("event ids", json!(asked), case["event_ids"].clone()).map_err(named)?;
                // One pause before each question but the first.
                let waits = vec![3.0; asked.len() - 1];
                same("pauses", json!(waits), case["waited"].clone()).map_err(named)?;
                ours
            }
            "optional" => decode_optional::<MessageResp>(&only())
                .map(|data| data.map_or(Value::Null, |d| d.to_json())),
            "no_result" => decode_empty(&only()).map(|()| Value::Null),
            other => return Err(format!("no comparison for {other}")),
        };
        let outcome = &case["outcome"];
        match ours {
            Ok(data) if outcome.get("data").is_some() => {
                same("data", data, outcome["data"].clone())
            }
            Err(e) if outcome.get("error").is_some() => compare_error(&e, outcome),
            other => Err(format!("ours: {other:?}\n    theirs: {outcome}")),
        }
        .map_err(named)
    });
}
