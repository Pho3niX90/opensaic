//! What a car can be told to do, and how to say it.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use crate::error::{ProtocolError, Result};
use crate::profiles::{ClimateStart, FrontDefrost, VehicleProfile};
use crate::responses::ChargingSettingResp;

/// A heated seat, by its side of the car: the front left seat is the driver's in some
/// countries and the passenger's in others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum Seat {
    FrontLeft,
    FrontRight,
    RearLeft,
    RearRight,
}

impl Seat {
    fn parameter(self) -> u8 {
        match self {
            Self::FrontLeft => 17,
            Self::FrontRight => 18,
            Self::RearLeft => 25,
            Self::RearRight => 26,
        }
    }

    fn is_rear(self) -> bool {
        matches!(self, Self::RearLeft | Self::RearRight)
    }
}

/// What a power tailgate does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum TailgateAction {
    Open,
    Close,
}

/// What the four door windows do, together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowsAction {
    /// Close them.
    Close,
    /// Open them a few centimetres.
    Ventilate,
    /// Open them fully. The number for this was checked on the MGS6 EV only.
    Open,
}

/// What the sunroof does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum SunroofAction {
    Open,
    Close,
}

/// The charge at which charging stops. Cars take tens only, from 40%.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum TargetSoc {
    P40,
    P50,
    P60,
    P70,
    P80,
    P90,
    P100,
}

impl TargetSoc {
    /// Every target, from the lowest.
    pub const ALL: [Self; 7] = [
        Self::P40,
        Self::P50,
        Self::P60,
        Self::P70,
        Self::P80,
        Self::P90,
        Self::P100,
    ];

    /// The target for a percentage.
    pub fn from_percent(percent: u8) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|t| t.percent() == percent)
            .ok_or_else(|| ProtocolError::input("a charging target is 40, 50, … or 100 percent"))
    }

    /// The percentage.
    #[must_use]
    pub fn percent(self) -> u8 {
        30 + 10 * self.code()
    }

    /// The target's number on the wire.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::P40 => 1,
            Self::P50 => 2,
            Self::P60 => 3,
            Self::P70 => 4,
            Self::P80 => 5,
            Self::P90 => 6,
            Self::P100 => 7,
        }
    }

    /// The target with this number. 0 means none was given.
    #[must_use]
    pub fn from_code(code: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|t| i64::from(t.code()) == code)
    }
}

/// The most current an AC charge may draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum ChargeCurrentLimit {
    A6,
    A8,
    A16,
    Max,
}

impl ChargeCurrentLimit {
    /// Every limit, from the lowest.
    pub const ALL: [Self; 4] = [Self::A6, Self::A8, Self::A16, Self::Max];

    /// The limit's number on the wire.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::A6 => 1,
            Self::A8 => 2,
            Self::A16 => 3,
            Self::Max => 4,
        }
    }

    /// The limit with this number. 0 means none was given.
    #[must_use]
    pub fn from_code(code: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|l| i64::from(l.code()) == code)
    }

    /// The limit as the app shows it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A6 => "6A",
            Self::A8 => "8A",
            Self::A16 => "16A",
            Self::Max => "Max",
        }
    }

    /// A limit from its text, in any case.
    pub fn parse(text: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|l| l.as_str().eq_ignore_ascii_case(text.trim()))
            .ok_or_else(|| ProtocolError::input("a current limit is 6A, 8A, 16A or Max"))
    }
}

impl fmt::Display for ChargeCurrentLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Something a car can be told to do.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum Command {
    /// Lock the car.
    LockDoors,
    /// Unlock the doors.
    UnlockDoors,
    /// Sound the horn and flash the lights.
    FindCar,
    /// Release the tailgate's latch.
    OpenTailgateLatch,
    /// Open or close a tailgate that moves by itself.
    PowerTailgate(TailgateAction),
    /// Move the door windows.
    Windows(WindowsAction),
    /// Move the sunroof.
    Sunroof(SunroofAction),
    /// Heat or cool the cabin.
    ClimateOn {
        /// The temperature, rounded to a whole degree and kept inside the car's range.
        temperature_c: f64,
    },
    /// Stop heating, cooling and defrosting.
    ClimateOff,
    /// Defrost the windscreen.
    FrontDefrost,
    /// Heat the rear window, or stop.
    RearWindowHeat(bool),
    /// Heat a seat.
    HeatedSeat {
        /// Which one.
        seat: Seat,
        /// 0 is off. Front seats go up to 3. A rear seat is on at any other level.
        level: u8,
    },
    /// Heat the steering wheel, or stop.
    HeatedSteeringWheel(bool),
    /// Start or stop charging.
    Charging(bool),
    /// Lock or unlock the charging cable.
    ChargingPortLock(bool),
    /// Stop charging at this charge.
    SetTargetSoc(TargetSoc),
    /// Draw no more than this from an AC charger.
    ///
    /// It goes out together with the target the car holds: see [`Self::encode_with_target`].
    SetChargeCurrentLimit(ChargeCurrentLimit),
    /// Heat the battery, or stop.
    BatteryHeating(bool),
}

impl Command {
    /// Whether the command opens or unlocks something.
    ///
    /// Such a command is never sent again by itself, whatever happened to the first: by the
    /// time a second one arrives, the owner may have walked away from a closed car.
    #[must_use]
    pub fn is_opening_action(&self) -> bool {
        matches!(
            self,
            Self::UnlockDoors
                | Self::OpenTailgateLatch
                | Self::PowerTailgate(TailgateAction::Open)
                | Self::Windows(WindowsAction::Open | WindowsAction::Ventilate)
                | Self::Sunroof(SunroofAction::Open)
                | Self::ChargingPortLock(false)
        )
    }

    /// Whether [`Self::encode_with_target`] has to be used, and not [`Self::encode`].
    #[must_use]
    pub fn needs_held_target(&self) -> bool {
        matches!(self, Self::SetChargeCurrentLimit(_))
    }

    /// Write the command for a car, or say that the car does not support it.
    pub fn encode(&self, profile: &VehicleProfile) -> Result<EncodedCommand> {
        self.encode_with(profile, None)
    }

    /// The same, for a command that repeats the charging target the car holds.
    ///
    /// The car takes a current limit and a target in one request. Read the target from
    /// [`ChargingData::target_soc`](crate::models::ChargingData::target_soc) first, so that
    /// it does not change.
    pub fn encode_with_target(
        &self,
        profile: &VehicleProfile,
        held: TargetSoc,
    ) -> Result<EncodedCommand> {
        self.encode_with(profile, Some(held))
    }

    fn encode_with(
        &self,
        profile: &VehicleProfile,
        held: Option<TargetSoc>,
    ) -> Result<EncodedCommand> {
        let supported = |holds: bool, what: &str| {
            if holds {
                return Ok(());
            }
            Err(ProtocolError::Unsupported(format!(
                "{} has no {what}",
                profile.name
            )))
        };
        let control = |kind, parameters| {
            Ok(EncodedCommand::Control(VehicleControlReq {
                kind,
                parameters: Some(parameters),
            }))
        };
        // The parameters, then the mark that ends them.
        let ended = |kind, parameters: &[(u8, u8)]| {
            let mut all = bytes(parameters);
            all.push((255, vec![0; 4]));
            control(kind, all)
        };
        match *self {
            Self::LockDoors => Ok(EncodedCommand::Control(VehicleControlReq {
                kind: 1,
                parameters: None,
            })),
            Self::UnlockDoors => ended(2, &[(4, 0), (5, 0), (6, 0), (7, 3)]),
            Self::OpenTailgateLatch => ended(2, &[(4, 0), (5, 0), (6, 0), (7, 2)]),
            Self::FindCar => ended(0, &[(1, 1), (2, 1), (3, 1)]),
            Self::PowerTailgate(action) => {
                supported(profile.power_tailgate, "power tailgate")?;
                let code = match action {
                    TailgateAction::Open => 1,
                    TailgateAction::Close => 2,
                };
                control(9, bytes(&[(31, code)]))
            }
            Self::Windows(action) => {
                let code = match action {
                    WindowsAction::Close => 0,
                    WindowsAction::Ventilate => 1,
                    WindowsAction::Open => 2,
                };
                let all = [(8, 0), (9, 1), (10, 1), (11, 1), (12, 1), (13, code)];
                control(3, bytes(&all))
            }
            Self::Sunroof(action) => {
                let code = match action {
                    SunroofAction::Open => 3,
                    SunroofAction::Close => 0,
                };
                let all = [(8, 1), (9, 0), (10, 0), (11, 0), (12, 0), (13, code)];
                control(3, bytes(&all))
            }
            Self::ClimateOn { temperature_c } => {
                if !temperature_c.is_finite() {
                    return Err(ProtocolError::input("the temperature is not a number"));
                }
                let index = profile.temperature_index(temperature_c);
                match profile.climate_start {
                    ClimateStart::FanSpeed(n) | ClimateStart::Mode(n) => {
                        ended(6, &[(19, n), (20, index), (22, 1)])
                    }
                    ClimateStart::Auto => ended(6, &[(19, 2), (20, index)]),
                }
            }
            Self::ClimateOff => ended(6, &[(19, 0), (22, 0)]),
            Self::FrontDefrost => {
                let ac = match profile.front_defrost {
                    FrontDefrost::AcOn => 1,
                    FrontDefrost::AcOff => 0,
                    FrontDefrost::None => {
                        return Err(supported(false, "remote front defroster").unwrap_err());
                    }
                };
                ended(6, &[(19, 5), (20, 8), (22, ac)])
            }
            Self::RearWindowHeat(on) => ended(32, &[(23, on.into())]),
            Self::HeatedSeat { seat, level } => {
                if level > 3 {
                    return Err(ProtocolError::input("a seat's heat level is 0 to 3"));
                }
                supported(
                    !seat.is_rear() || profile.rear_heated_seats,
                    "heated rear seats",
                )?;
                let level = match level {
                    1.. if seat.is_rear() => 3,
                    level => level,
                };
                ended(5, &[(seat.parameter(), level)])
            }
            Self::HeatedSteeringWheel(on) => ended(8, &[(24, on.into())]),
            Self::Charging(on) => {
                supported(profile.plug_in, "charging port")?;
                Ok(EncodedCommand::Charging(ChargingControlRequest {
                    charge: if on { 1 } else { 2 },
                    port_lock: 0,
                }))
            }
            Self::ChargingPortLock(locked) => {
                supported(profile.plug_in, "charging port")?;
                Ok(EncodedCommand::Charging(ChargingControlRequest {
                    charge: 0,
                    port_lock: if locked { 1 } else { 2 },
                }))
            }
            Self::SetTargetSoc(target) => {
                supported(profile.supports_target_soc, "charging target")?;
                Ok(EncodedCommand::Setting(ChargingSettingRequest {
                    current_limit: None,
                    target_soc: Some(target),
                }))
            }
            Self::SetChargeCurrentLimit(limit) => {
                supported(
                    profile.supports_charging_current_limit,
                    "charging current limit",
                )?;
                let held = held.ok_or_else(|| {
                    ProtocolError::input("a current limit is sent with the target the car holds")
                })?;
                Ok(EncodedCommand::Setting(ChargingSettingRequest {
                    current_limit: Some(limit),
                    target_soc: Some(held),
                }))
            }
            Self::BatteryHeating(on) => {
                supported(profile.plug_in, "battery heating")?;
                Ok(EncodedCommand::PtcHeat(ChargingPtcHeatRequest { on }))
            }
        }
    }
}

fn bytes(parameters: &[(u8, u8)]) -> Vec<(u8, Vec<u8>)> {
    parameters.iter().map(|(id, v)| (*id, vec![*v])).collect()
}

/// A remote command to the car's body: locks, windows and climate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VehicleControlReq {
    /// The number of the command.
    pub kind: u8,
    /// Its parameters, in order: a number, and some bytes.
    pub parameters: Option<Vec<(u8, Vec<u8>)>>,
}

/// Start or stop charging, or move the cable lock. 0 leaves one alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargingControlRequest {
    /// 1 starts charging and 2 stops it.
    pub charge: u8,
    /// 1 locks the cable and 2 unlocks it.
    pub port_lock: u8,
}

/// A new charging target and current limit. `None` leaves one alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChargingSettingRequest {
    /// The current limit.
    pub current_limit: Option<ChargeCurrentLimit>,
    /// The target.
    pub target_soc: Option<TargetSoc>,
}

impl ChargingSettingRequest {
    /// Check the car's echo of the settings.
    ///
    /// A car without a setting accepts it, reports 0 and does nothing, so the server's word
    /// is not enough. A value the answer leaves out proves nothing and passes.
    pub fn verify(&self, echo: &ChargingSettingResp) -> Result<()> {
        if let (Some(asked), Some(held)) = (
            self.target_soc,
            echo.bms_on_bd_chrg_trgt_soc_dsp_cmd.filter(|held| {
                self.target_soc
                    .is_some_and(|t| i64::from(t.code()) != *held)
            }),
        ) {
            let held = TargetSoc::from_code(held)
                .map_or("no target".to_owned(), |t| format!("{}%", t.percent()));
            return Err(ProtocolError::NotApplied(format!(
                "asked for a target of {}%, and the car reports {held}",
                asked.percent()
            )));
        }
        if let (Some(asked), Some(held)) = (
            self.current_limit,
            echo.bms_altng_chrg_crnt_dsp_cmd.filter(|held| {
                self.current_limit
                    .is_some_and(|l| i64::from(l.code()) != *held)
            }),
        ) {
            let held = ChargeCurrentLimit::from_code(held).map_or("no limit", |l| l.as_str());
            return Err(ProtocolError::NotApplied(format!(
                "asked for a current limit of {asked}, and the car reports {held}"
            )));
        }
        Ok(())
    }
}

/// Heat the battery, or stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargingPtcHeatRequest {
    /// Whether to heat it.
    pub on: bool,
}

/// A command written for one car, ready for
/// [`Session::command`](crate::requests::Session::command).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodedCommand {
    /// Answered by a [`VehicleControlResp`](crate::responses::VehicleControlResp).
    Control(VehicleControlReq),
    /// Answered by a [`ChargingControlResp`](crate::responses::ChargingControlResp).
    Charging(ChargingControlRequest),
    /// Answered by a [`ChargingSettingResp`].
    Setting(ChargingSettingRequest),
    /// Answered by a [`ChrgPtcHeatResp`](crate::responses::ChrgPtcHeatResp).
    PtcHeat(ChargingPtcHeatRequest),
}

impl EncodedCommand {
    /// The endpoint the command goes to.
    #[must_use]
    pub fn path(&self) -> &'static str {
        match self {
            Self::Control(_) => "/vehicle/control",
            Self::Charging(_) => "/vehicle/charging/control",
            Self::Setting(_) => "/vehicle/charging/setting",
            Self::PtcHeat(_) => "/vehicle/charging/ptcHeat",
        }
    }

    /// The request's body, for a car whose VIN has this SHA-256.
    #[must_use]
    pub fn body(&self, vin_sha256: &str) -> Value {
        match self {
            Self::Control(VehicleControlReq { kind, parameters }) => {
                let parameters = parameters.as_ref().map(|list| {
                    list.iter()
                        .map(|(id, value)| {
                            json!({"paramId": id, "paramValue": STANDARD.encode(value)})
                        })
                        .collect::<Vec<_>>()
                });
                json!({
                    "rvcParams": parameters,
                    "rvcReqType": kind.to_string(),
                    "vin": vin_sha256,
                })
            }
            Self::Charging(ChargingControlRequest { charge, port_lock }) => json!({
                "chrgCtrlReq": charge,
                "tboxEleccLckCtrlReq": port_lock,
                "tboxV2XReq": 0,
                "vin": vin_sha256,
            }),
            Self::Setting(ChargingSettingRequest {
                current_limit,
                target_soc,
            }) => json!({
                "altngChrgCrntReq": current_limit.map_or(0, ChargeCurrentLimit::code),
                "onBdChrgTrgtSOCReq": target_soc.map_or(0, TargetSoc::code),
                "tboxV2XSpSOCReq": 0,
                "vin": vin_sha256,
            }),
            Self::PtcHeat(ChargingPtcHeatRequest { on }) => json!({
                "ptcHeatReq": if *on { 1 } else { 2 },
                "vin": vin_sha256,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(series: &str) -> &'static VehicleProfile {
        VehicleProfile::for_series(series)
    }

    #[test]
    fn everything_that_opens_the_car_is_an_opening_action() {
        for (command, opens) in [
            (Command::UnlockDoors, true),
            (Command::OpenTailgateLatch, true),
            (Command::PowerTailgate(TailgateAction::Open), true),
            (Command::PowerTailgate(TailgateAction::Close), false),
            (Command::Windows(WindowsAction::Open), true),
            (Command::Windows(WindowsAction::Ventilate), true),
            (Command::Windows(WindowsAction::Close), false),
            (Command::Sunroof(SunroofAction::Open), true),
            (Command::Sunroof(SunroofAction::Close), false),
            (Command::ChargingPortLock(false), true),
            (Command::ChargingPortLock(true), false),
            (Command::LockDoors, false),
            (Command::FindCar, false),
            (Command::Charging(true), false),
            (Command::ClimateOff, false),
        ] {
            assert_eq!(command.is_opening_action(), opens, "{command:?}");
        }
    }

    #[test]
    fn a_car_without_a_feature_refuses_its_command() {
        let seat = |seat| Command::HeatedSeat { seat, level: 1 };
        let limit = Command::SetChargeCurrentLimit(ChargeCurrentLimit::A8);
        for (series, command) in [
            ("EH32", Command::PowerTailgate(TailgateAction::Open)),
            ("EH32", seat(Seat::RearLeft)),
            ("", seat(Seat::RearRight)),
            ("ZP22", Command::FrontDefrost),
            ("ZS32", Command::Charging(true)),
            ("ZS32", Command::ChargingPortLock(false)),
            ("ZP22", Command::BatteryHeating(true)),
            ("AS33P", Command::SetTargetSoc(TargetSoc::P80)),
            ("AS33P", limit),
            ("EP21", limit),
        ] {
            let made = command.encode_with_target(profile(series), TargetSoc::P80);
            assert!(
                matches!(made, Err(ProtocolError::Unsupported(_))),
                "{series} {command:?}"
            );
        }
        assert!(
            limit
                .encode_with_target(profile("EH32"), TargetSoc::P80)
                .is_ok()
        );
    }

    #[test]
    fn a_current_limit_needs_the_target_the_car_holds() {
        let limit = Command::SetChargeCurrentLimit(ChargeCurrentLimit::A8);
        assert!(limit.needs_held_target());
        assert!(matches!(
            limit.encode(profile("EH32")),
            Err(ProtocolError::InvalidInput(_))
        ));
        assert!(!Command::LockDoors.needs_held_target());
    }

    #[test]
    fn values_out_of_range_are_refused() {
        let seat = Command::HeatedSeat {
            seat: Seat::FrontLeft,
            level: 4,
        };
        assert!(seat.encode(profile("EH32")).is_err());
        for temperature_c in [f64::NAN, f64::INFINITY] {
            let climate = Command::ClimateOn { temperature_c };
            assert!(climate.encode(profile("EH32")).is_err());
        }
        for bad in [0, 30, 45, 110] {
            assert!(TargetSoc::from_percent(bad).is_err());
        }
        assert!(ChargeCurrentLimit::parse("10A").is_err());
        assert_eq!(
            ChargeCurrentLimit::parse(" max "),
            Ok(ChargeCurrentLimit::Max)
        );
        assert_eq!(ChargeCurrentLimit::from_code(0), None);
        assert_eq!(TargetSoc::from_code(8), None);
    }

    #[test]
    fn a_rear_seat_is_on_at_any_level() {
        let at = |level| {
            Command::HeatedSeat {
                seat: Seat::RearLeft,
                level,
            }
            .encode(profile("MIS3E"))
            .unwrap()
        };
        assert_eq!(at(1), at(3));
        assert_ne!(at(0), at(3));
    }

    #[test]
    fn a_setting_the_car_did_not_take_is_noticed() {
        let asked = ChargingSettingRequest {
            current_limit: Some(ChargeCurrentLimit::A8),
            target_soc: Some(TargetSoc::P80),
        };
        let echo = |target, limit| ChargingSettingResp {
            bms_on_bd_chrg_trgt_soc_dsp_cmd: target,
            bms_altng_chrg_crnt_dsp_cmd: limit,
            ..ChargingSettingResp::default()
        };
        assert_eq!(asked.verify(&echo(Some(5), Some(2))), Ok(()));
        assert_eq!(asked.verify(&echo(None, None)), Ok(()));
        // What a Marvel R answers.
        let error = asked.verify(&echo(Some(5), Some(0))).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the car did not apply the setting: asked for a current limit of 8A, and the car reports no limit"
        );
        let error = asked.verify(&echo(Some(7), Some(2))).unwrap_err();
        assert!(error.to_string().contains("reports 100%"), "{error}");
        let none = ChargingSettingRequest::default();
        assert_eq!(none.verify(&echo(Some(7), Some(1))), Ok(()));
    }
}
