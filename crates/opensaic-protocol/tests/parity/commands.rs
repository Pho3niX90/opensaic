//! Every command, byte for byte, on the models that send it differently.

use opensaic_protocol::commands::{
    ChargeCurrentLimit, Command, Seat, SunroofAction, TailgateAction, TargetSoc, WindowsAction,
};
use opensaic_protocol::crypto::decrypt_request;
use opensaic_protocol::profiles::VehicleProfile;
use opensaic_protocol::requests::Session;
use opensaic_protocol::responses::EventId;
use opensaic_protocol::{Effect, SaicRegion};
use serde_json::Value;

use crate::support::{Vectors, same, same_request, text};

fn target(value: &Value) -> TargetSoc {
    TargetSoc::from_percent(value.as_u64().unwrap().try_into().unwrap()).unwrap()
}

/// The command, and the target it is sent with when it needs one.
fn command(value: &Value) -> Result<(Command, Option<TargetSoc>), String> {
    if let Some(name) = value.as_str() {
        let command = match name {
            "LockDoors" => Command::LockDoors,
            "UnlockDoors" => Command::UnlockDoors,
            "FindCar" => Command::FindCar,
            "OpenTailgateLatch" => Command::OpenTailgateLatch,
            "ClimateOff" => Command::ClimateOff,
            "FrontDefrost" => Command::FrontDefrost,
            other => return Err(format!("no command {other}")),
        };
        return Ok((command, None));
    }
    let (name, with) = value.as_object().unwrap().iter().next().unwrap();
    let on = || with.as_bool().unwrap();
    let mut held = None;
    let command = match (name.as_str(), with.as_str()) {
        ("PowerTailgate", Some("Open")) => Command::PowerTailgate(TailgateAction::Open),
        ("PowerTailgate", Some("Close")) => Command::PowerTailgate(TailgateAction::Close),
        ("Windows", Some("Close")) => Command::Windows(WindowsAction::Close),
        ("Windows", Some("Ventilate")) => Command::Windows(WindowsAction::Ventilate),
        ("Windows", Some("Open")) => Command::Windows(WindowsAction::Open),
        ("Sunroof", Some("Open")) => Command::Sunroof(SunroofAction::Open),
        ("Sunroof", Some("Close")) => Command::Sunroof(SunroofAction::Close),
        ("ClimateOn", _) => Command::ClimateOn {
            temperature_c: with.as_f64().unwrap(),
        },
        ("RearWindowHeat", _) => Command::RearWindowHeat(on()),
        ("HeatedSteeringWheel", _) => Command::HeatedSteeringWheel(on()),
        ("HeatedSeat", _) => Command::HeatedSeat {
            seat: match text(with, "seat") {
                "FrontLeft" => Seat::FrontLeft,
                "FrontRight" => Seat::FrontRight,
                "RearLeft" => Seat::RearLeft,
                "RearRight" => Seat::RearRight,
                other => return Err(format!("no seat {other}")),
            },
            level: with["level"].as_u64().unwrap().try_into().unwrap(),
        },
        ("Charging", _) => Command::Charging(on()),
        ("ChargingPortLock", _) => Command::ChargingPortLock(on()),
        ("BatteryHeating", _) => Command::BatteryHeating(on()),
        ("SetTargetSoc", _) => Command::SetTargetSoc(target(with)),
        ("SetChargeCurrentLimit", _) => {
            held = Some(target(&with["held_soc"]));
            let limit = ChargeCurrentLimit::parse(text(with, "limit")).unwrap();
            Command::SetChargeCurrentLimit(limit)
        }
        other => return Err(format!("no command {other:?}")),
    };
    Ok((command, held))
}

#[test]
fn commands() {
    let file = Vectors::load("commands");
    let token = file.token();
    let session = Session {
        region: SaicRegion::Eu,
        token: &token,
    };
    file.check(|case| {
        let describe = |e: opensaic_protocol::ProtocolError| format!("{}: {e}", case["command"]);
        let (command, held) = command(&case["command"])?;
        let profile = VehicleProfile::for_series(text(case, "series"));
        let encoded = match held {
            Some(held) => command.encode_with_target(profile, held),
            None => command.encode(profile),
        }
        .map_err(describe)?;
        let ours = session
            .command(
                file.input("vin"),
                &encoded,
                &EventId::start(),
                file.now_ms(),
            )
            .map_err(describe)?;
        // The text inside first: it says more than a sealed body that differs.
        let path = ours.path_and_query.strip_prefix("/api.app/v1").unwrap();
        let body = std::str::from_utf8(&ours.body).unwrap();
        let plain = decrypt_request(path, &ours.headers, body).map_err(describe)?;
        same("plain text", plain.as_str(), text(case, "plain"))
            .map_err(|e| format!("{} on {}: {e}", case["command"], case["series"]))?;
        same("effect", ours.effect, Effect::Change)?;
        same_request(&ours, case)
    });
}
