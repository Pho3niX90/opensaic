//! Every field of every answer, and the values the reference works out from them.

use opensaic_protocol::models::{ChargingState, ChargingStopReason, GpsFixKind, HeatingStopReason};
use opensaic_protocol::responses::{
    AlarmSwitchResp, BasicVehicleStatus, ChargeStatusResp, ChargingControlResp,
    ChargingSettingResp, ChrgMgmtDataResp, ChrgPtcHeatResp, GpsPosition, LoginResp, MessageResp,
    Record, ScheduledBatteryHeatingResp, ScheduledChargingResp, TextOrNumber, UserTimezoneResp,
    VehicleControlResp, VehicleListResp, VehicleStatusCacheResp, VehicleStatusResp,
};
use serde_json::{Value, json};

use crate::support::{Vectors, same, text};

fn read<T: Record>(value: &Value) -> T {
    T::from_json(value).unwrap()
}

fn both_ways<T: Record>(value: &Value) -> Value {
    read::<T>(value).to_json()
}

/// The reference's names for our values, by their numbers on the wire.
fn name(names: &[&str], code: Option<i64>) -> Value {
    code.map_or(Value::Null, |n| names[usize::try_from(n).unwrap()].into())
}

const TARGETS: [&str; 8] = [
    "P_IGNORE", "P_40", "P_50", "P_60", "P_70", "P_80", "P_90", "P_100",
];
const LIMITS: [&str; 5] = ["C_IGNORE", "C_6A", "C_8A", "C_16A", "C_MAX"];
const STATES: [&str; 14] = [
    "UNPLUGGED",
    "CHARGING_1",
    "CHARGE_DONE",
    "CHARGING_3",
    "CHARGE_FAULT",
    "CONNECTING",
    "CONNECTED_NOT_RECOGNIZED",
    "CONNECTED_NOT_CHARGING",
    "CHARGING_STOPPED",
    "SCHEDULED_CHARGING",
    "CHARGING_10",
    "SUPER_OFFBOARD_CHARGING",
    "CHARGING_12",
    "V2X_DISCHARGING",
];
const STOPS: [&str; 6] = [
    "NO_REASON",
    "CHARGER_STATUS_ABNORMAL",
    "CHARGER_PORT_OVER_TEMPERATURE",
    "CHARGING_GUN_NOT_PROPERLY_PLUGGED_IN",
    "CHARGER_VOLTAGE_MISMATCH",
    "OTHER_REASON",
];
const HEATING_STOPS: [&str; 8] = [
    "NO_REASON",
    "UNKNOWN_1",
    "LOW_BATTERY",
    "REACHED_STOP_CONDITION",
    "UNNECESSARY",
    "REACHED_STOP_TIME",
    "UNKNOWN_6",
    "HEATING_SYSTEM_FAILURE",
];
const FIXES: [&str; 4] = ["NO_SIGNAL", "TIME_FIX", "FIX_2D", "FIX_3d"];

/// A setting the car holds. The reference has a value for 0; here it is no setting.
fn setting(names: &[&str], ours: Option<u8>, raw: Option<i64>) -> Value {
    let zero = raw.filter(|n| *n == 0);
    name(names, ours.map(i64::from).or(zero))
}

/// Equal but for the last bit, as the reference multiplies in another order.
fn close(what: &str, ours: Option<f64>, theirs: &Value) -> Result<(), String> {
    match (ours, theirs.as_f64()) {
        (Some(a), Some(b)) if (a - b).abs() < 1e-9 => Ok(()),
        (ours, theirs) => same(what, ours, theirs),
    }
}

fn charging(case: &Value) -> Result<(), String> {
    let theirs = &case["result"];
    let Some(data) = read::<ChrgMgmtDataResp>(&case["data"]).chrg_mgmt_data else {
        return same("no data", theirs, &Value::Null);
    };
    close("current", data.decoded_current(), &theirs["current"])?;
    close("voltage", data.decoded_voltage(), &theirs["voltage"])?;
    close("power", data.decoded_power(), &theirs["power"])?;
    let state = data.charging_state().map(ChargingState::code);
    let stop = data.stop_reason().map(ChargingStopReason::code);
    let heating = data.heating_stop_reason().map(HeatingStopReason::code);
    let ours = json!({
        "current": theirs["current"],
        "voltage": theirs["voltage"],
        "power": theirs["power"],
        "target_soc": setting(
            &TARGETS,
            data.target_soc().map(|t| t.code()),
            data.bms_on_bd_chrg_trgt_soc_dsp_cmd,
        ),
        "current_limit": setting(
            &LIMITS,
            data.current_limit().map(|l| l.code()),
            data.bms_altng_chrg_crnt_dsp_cmd,
        ),
        "battery_heating": data.is_battery_heating(),
        "port_locked": data.is_port_locked(),
        "charging": data.is_charging(),
        "status": name(&STATES, state),
        "stop_reason": name(&STOPS, stop),
        "heating_stop_reason": name(&HEATING_STOPS, heating),
    });
    same("reading", &ours, theirs)
}

fn hex(value: Option<&TextOrNumber>) -> Value {
    let bytes = value.and_then(TextOrNumber::bytes);
    bytes.map_or(Value::Null, |bytes| {
        bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            .into()
    })
}

fn schema(case: &Value) -> Result<(), String> {
    let data = &case["data"];
    let ours = match text(case, "name") {
        "VehicleListResp" => both_ways::<VehicleListResp>(data),
        "VehicleStatusResp" => both_ways::<VehicleStatusResp>(data),
        "VehicleStatusCacheResp" => both_ways::<VehicleStatusCacheResp>(data),
        "VehicleControlResp" => both_ways::<VehicleControlResp>(data),
        "ChrgMgmtDataResp" => both_ways::<ChrgMgmtDataResp>(data),
        "ChargeStatusResp" => both_ways::<ChargeStatusResp>(data),
        "ChargingControlResp" => both_ways::<ChargingControlResp>(data),
        "ChargingSettingResp" => both_ways::<ChargingSettingResp>(data),
        "ScheduledChargingResp" => both_ways::<ScheduledChargingResp>(data),
        "ChrgPtcHeatResp" => both_ways::<ChrgPtcHeatResp>(data),
        "ScheduledBatteryHeatingResp" => both_ways::<ScheduledBatteryHeatingResp>(data),
        "AlarmSwitchResp" => both_ways::<AlarmSwitchResp>(data),
        "MessageResp" => both_ways::<MessageResp>(data),
        "UserTimezoneResp" => both_ways::<UserTimezoneResp>(data),
        "LoginResp" => both_ways::<LoginResp>(data),
        other => return Err(format!("no comparison for {other}")),
    };
    same(text(case, "name"), &ours, &case["result"])
}

#[test]
fn models() {
    Vectors::load("models").check(|case| {
        let (data, theirs) = (&case["data"], &case["result"]);
        match text(case, "call") {
            "charging" => charging(case),
            "basic" => {
                let read = read::<BasicVehicleStatus>(data);
                let ours = json!({
                    "parked": read.is_parked(),
                    "running": read.is_engine_running(),
                });
                same("reading", &ours, theirs)
            }
            "gps" => {
                let read = read::<GpsPosition>(&json!({"gpsStatus": data}));
                let ours = name(&FIXES, read.fix_kind().map(GpsFixKind::code));
                same("fix", &ours, theirs)
            }
            "control" => {
                let read = read::<VehicleControlResp>(data);
                let ours = json!([
                    hex(read.rvc_req_type.as_ref()),
                    hex(read.rvc_req_sts.as_ref())
                ]);
                same("reading", &ours, theirs)
            }
            "setting" => {
                let read = read::<ChargingSettingResp>(data);
                let ours = json!({
                    "status": hex(read.rvc_req_sts.as_ref()),
                    "target_soc": setting(
                        &TARGETS,
                        read.target_soc().map(|t| t.code()),
                        read.bms_on_bd_chrg_trgt_soc_dsp_cmd,
                    ),
                    "current_limit": setting(
                        &LIMITS,
                        read.current_limit().map(|l| l.code()),
                        read.bms_altng_chrg_crnt_dsp_cmd,
                    ),
                });
                same("reading", &ours, theirs)
            }
            "heating" => {
                let read = read::<ScheduledBatteryHeatingResp>(data);
                same("enabled", &json!(read.is_enabled()), theirs)
            }
            "schema" => schema(case),
            other => Err(format!("no comparison for {other}")),
        }
    });
}
