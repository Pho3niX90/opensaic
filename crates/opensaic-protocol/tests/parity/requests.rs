//! Every request that is not a command, byte for byte.

use opensaic_protocol::requests::{
    AlarmType, ChargingReservation, ClockTime, MessageAction, MessageGroup, MessageId,
    ReservationMode, Session, login_email, login_phone, simulator_device,
};
use opensaic_protocol::responses::EventId;
use serde_json::Value;

use crate::support::{Vectors, region, same_request, text};

fn group(name: &str) -> MessageGroup {
    [
        MessageGroup::Alarm,
        MessageGroup::Command,
        MessageGroup::News,
    ]
    .into_iter()
    .find(|g| g.as_str() == name)
    .unwrap()
}

fn clock(value: &str) -> ClockTime {
    let (hour, minute) = value.split_once(':').unwrap();
    ClockTime::new(hour.parse().unwrap(), minute.parse().unwrap()).unwrap()
}

fn action(args: &Value) -> MessageAction {
    let id = || match &args["id"] {
        Value::String(s) => MessageId::Text(s.clone()),
        n => MessageId::Number(n.as_i64().unwrap()),
    };
    match text(args, "action") {
        "READ" => MessageAction::Read(id()),
        "DELETE" => MessageAction::Delete(id()),
        all => MessageAction::DeleteAll(group(all.strip_prefix("DELETE_").unwrap())),
    }
}

#[test]
fn requests() {
    let file = Vectors::load("requests");
    let (vin, now, token) = (file.input("vin"), file.now_ms(), file.token());
    file.check(|case| {
        let session = Session {
            region: region(case),
            token: &token,
        };
        let args = &case["args"];
        let start = EventId::start();
        let number = |name: &str| u32::try_from(args[name].as_u64().unwrap()).unwrap();
        let device = simulator_device(now / 1000);
        let password = file.input("password").into();
        let ours = match text(case, "call") {
            "login_email" => login_email(
                session.region,
                &file.oauth(),
                file.input("email"),
                &password,
                &device,
                now,
            ),
            "login_phone" => login_phone(
                session.region,
                &file.oauth(),
                file.input("country_code"),
                file.input("phone"),
                &password,
                &device,
                now,
            ),
            "vehicle_list" => session.vehicle_list(now),
            "vehicle_status" => session.vehicle_status(vin, &start, now),
            "vehicle_status_cached" => session.vehicle_status_cached(vin, now),
            "charging_status" => session.charging_status(vin, &start, now),
            "charging_mgmt_data" => session.charging_mgmt_data(vin, &start, now),
            "battery_heating_schedule" => session.battery_heating_schedule(vin, now),
            "set_battery_heating_schedule" => {
                session.set_battery_heating_schedule(vin, args["start_ms"].as_i64(), now)
            }
            "alarm_switches" => session.alarm_switches(vin, now),
            "set_alarm_switches" => {
                let on: Vec<AlarmType> = args["on"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|name| match name.as_str().unwrap() {
                        "vehicle_fault" => AlarmType::VehicleFault,
                        "geofence" => AlarmType::Geofence,
                        "vehicle_start" => AlarmType::VehicleStart,
                        other => panic!("no alarm {other}"),
                    })
                    .collect();
                session.set_alarm_switches(vin, &on, now)
            }
            "user_timezone" => session.user_timezone(now),
            "unread_count" => session.unread_count(now),
            "message_list" => {
                let group = group(text(args, "group"));
                session.message_list(group, number("page"), number("size"), now)
            }
            "message_status" => session.message_status(&action(args), now),
            "charging_reservation" => {
                let reservation = ChargingReservation {
                    start: clock(text(args, "start")),
                    end: clock(text(args, "end")),
                    mode: match text(args, "mode") {
                        "UNTIL_CONFIGURED_TIME" => ReservationMode::UntilConfiguredTime,
                        "DISABLED" => ReservationMode::Disabled,
                        "UNTIL_CONFIGURED_SOC" => ReservationMode::UntilConfiguredSoc,
                        other => return Err(format!("no mode {other}")),
                    },
                };
                session.charging_reservation(vin, &reservation, &start, now)
            }
            "read_charging_settings" => session.read_charging_settings(vin, &start, now),
            other => return Err(format!("no comparison for {other}")),
        };
        same_request(&ours.map_err(|e| e.to_string())?, case)
    });
}
