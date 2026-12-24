//! What is known about each model, by its series code.
//!
//! The API does not say what a car can do, and some models report readings on another scale.
//! These tables are mg-saic-ha's (`const.py`), which its users confirmed on their own cars.
//! A car that is not listed gets [`VehicleProfile::DEFAULT`], which is safe on all of them.

use crate::models::ClimateMode;

/// How to start the climate control at a temperature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClimateStart {
    /// Send this fan speed, with the A/C on.
    ///
    /// It is never 4 or 5: on some cars those are heating and defrosting, not faster fans.
    FanSpeed(u8),
    /// Send this mode, with the A/C on. The car picks its own fan speed.
    Mode(u8),
    /// Send mode 2 and no A/C flag. The car heats or cools to reach the temperature.
    Auto,
}

/// How to start the front defroster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrontDefrost {
    /// The car has no remote front defroster.
    None,
    /// With the A/C flag on.
    AcOn,
    /// With the A/C flag off, as the app does for this car.
    AcOff,
}

/// What `remoteClimateStatus` values mean on a car. 0 is off and 6 is local control on all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClimateStatuses {
    /// Cooling.
    pub cool: &'static [i64],
    /// Heating.
    pub heat: &'static [i64],
    /// Fan only.
    pub fan_only: &'static [i64],
    /// Heating or cooling, whichever the temperature needs. The car does not say which.
    pub auto: &'static [i64],
}

/// What is known about one model.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VehicleProfile {
    /// The start of the series code. Empty for the default.
    pub series: &'static str,
    /// The model's name.
    pub name: &'static str,
    /// Whether the car can be plugged in. A full hybrid cannot.
    pub plug_in: bool,
    /// The lowest temperature the climate control takes, in °C.
    pub min_temperature_c: u8,
    /// The highest.
    pub max_temperature_c: u8,
    /// The number the car knows the lowest temperature by. Each degree adds one.
    temperature_offset: u8,
    /// Temperatures whose number does not follow that rule.
    temperature_exceptions: &'static [(u8, u8)],
    /// How the climate control is started.
    pub climate_start: ClimateStart,
    /// How the front defroster is started.
    pub front_defrost: FrontDefrost,
    /// What the climate status values mean.
    pub climate_statuses: ClimateStatuses,
    /// The usable battery capacity, where it is known. What the car reports is often wrong.
    pub battery_capacity_kwh: Option<f64>,
    /// The size of the fuel tank, in litres.
    pub fuel_tank_litres: Option<f64>,
    /// What to multiply two of the energy readings by, on a car that inflates them.
    pub energy_correction: f64,
    /// The slope and offset that turn the reported 12 V voltage into the real one.
    pub aux_voltage_correction: Option<(f64, f64)>,
    /// A tyre pressure that is no reading when all four tyres show it.
    pub tyre_pressure_filler: Option<i64>,
    /// Whether `fuelRangeElec` holds the electric range. Where it does not, the range is in
    /// the charging data.
    pub reliable_fuel_range_elec: bool,
    /// Whether the car takes a charging target.
    pub supports_target_soc: bool,
    /// Whether the car takes a charging current limit. One that does not still accepts the
    /// request, and ignores it.
    pub supports_charging_current_limit: bool,
    /// Whether the tailgate opens and closes by itself.
    pub power_tailgate: bool,
    /// Whether the rear seats are heated.
    pub rear_heated_seats: bool,
    /// Whether there are rear doors.
    pub has_rear_doors: bool,
    /// Whether the front passenger's window reports its state.
    pub has_front_passenger_window: bool,
    /// Whether the rear windows report their state.
    pub has_rear_windows: bool,
    /// The model year, for a car that reports the wrong one.
    pub model_year: Option<&'static str>,
}

/// Fan speed 2 is cooling at a middling speed on every car without a mode selector.
const STATUSES: ClimateStatuses = ClimateStatuses {
    cool: &[3],
    heat: &[],
    fan_only: &[2],
    auto: &[],
};
/// The cars with a mode selector whose mode 2 only cools.
const MODES: ClimateStatuses = ClimateStatuses {
    cool: &[2, 3],
    heat: &[4],
    fan_only: &[1],
    auto: &[],
};
/// Those whose mode 2 heats as well.
const MODES_AUTO: ClimateStatuses = ClimateStatuses {
    cool: &[3],
    heat: &[4],
    fan_only: &[1],
    auto: &[2],
};

/// The app of the MGS5 and MGS6 knows the ends of the scale as "low" and "high".
const MGS_EXCEPTIONS: &[(u8, u8)] = &[(16, 1), (29, 16), (30, 19)];

const DEFAULT: VehicleProfile = VehicleProfile {
    series: "",
    name: "Unknown model",
    plug_in: true,
    min_temperature_c: 16,
    max_temperature_c: 28,
    temperature_offset: 2,
    temperature_exceptions: &[],
    climate_start: ClimateStart::FanSpeed(2),
    front_defrost: FrontDefrost::AcOn,
    climate_statuses: STATUSES,
    battery_capacity_kwh: None,
    fuel_tank_litres: None,
    energy_correction: 1.0,
    aux_voltage_correction: None,
    tyre_pressure_filler: None,
    reliable_fuel_range_elec: true,
    supports_target_soc: true,
    supports_charging_current_limit: true,
    power_tailgate: false,
    rear_heated_seats: false,
    has_rear_doors: true,
    has_front_passenger_window: true,
    has_rear_windows: true,
    model_year: None,
};

/// The full hybrids: no plug, and a climate control with no mode byte.
const HYBRID: VehicleProfile = VehicleProfile {
    plug_in: false,
    max_temperature_c: 30,
    climate_start: ClimateStart::Auto,
    front_defrost: FrontDefrost::None,
    climate_statuses: ClimateStatuses {
        cool: &[],
        heat: &[],
        fan_only: &[],
        auto: &[2],
    },
    supports_target_soc: false,
    supports_charging_current_limit: false,
    has_front_passenger_window: false,
    has_rear_windows: false,
    ..DEFAULT
};

const PROFILES: &[VehicleProfile] = &[
    VehicleProfile {
        series: "P12L",
        name: "IM5",
        climate_start: ClimateStart::Auto,
        climate_statuses: MODES_AUTO,
        battery_capacity_kwh: Some(96.5),
        ..DEFAULT
    },
    VehicleProfile {
        series: "ZP22",
        name: "MG3 Hybrid+",
        fuel_tank_litres: Some(36.0),
        ..HYBRID
    },
    VehicleProfile {
        series: "ZS32",
        name: "MG ZS Hybrid+",
        min_temperature_c: 17,
        max_temperature_c: 33,
        temperature_offset: 3,
        temperature_exceptions: &[(17, 1)],
        fuel_tank_litres: Some(41.0),
        ..HYBRID
    },
    VehicleProfile {
        series: "EH32",
        name: "MG4 Electric",
        min_temperature_c: 17,
        max_temperature_c: 33,
        temperature_offset: 3,
        climate_statuses: ClimateStatuses {
            cool: &[3],
            heat: &[2],
            fan_only: &[4],
            auto: &[],
        },
        ..DEFAULT
    },
    VehicleProfile {
        series: "AH4EM",
        name: "MG4 EV Urban",
        min_temperature_c: 17,
        max_temperature_c: 33,
        temperature_offset: 3,
        climate_start: ClimateStart::Auto,
        climate_statuses: MODES_AUTO,
        aux_voltage_correction: Some((0.82, 4.85)),
        ..DEFAULT
    },
    VehicleProfile {
        series: "MIS3E",
        name: "MGS6 EV",
        max_temperature_c: 30,
        temperature_exceptions: MGS_EXCEPTIONS,
        climate_start: ClimateStart::Auto,
        front_defrost: FrontDefrost::AcOff,
        climate_statuses: MODES_AUTO,
        battery_capacity_kwh: Some(74.3),
        power_tailgate: true,
        rear_heated_seats: true,
        model_year: Some("2025"),
        ..DEFAULT
    },
    VehicleProfile {
        series: "MZS3E",
        name: "MGS5 EV",
        max_temperature_c: 30,
        temperature_exceptions: MGS_EXCEPTIONS,
        climate_start: ClimateStart::Mode(2),
        climate_statuses: MODES,
        battery_capacity_kwh: Some(62.1),
        ..DEFAULT
    },
    VehicleProfile {
        series: "EC32",
        name: "MG Cyberster",
        // Its fan speeds are 1, 3 and 5, and 5 is not used here.
        climate_start: ClimateStart::FanSpeed(3),
        climate_statuses: ClimateStatuses {
            cool: &[3],
            heat: &[2],
            fan_only: &[4],
            auto: &[],
        },
        reliable_fuel_range_elec: false,
        has_rear_doors: false,
        has_rear_windows: false,
        ..DEFAULT
    },
    VehicleProfile {
        series: "IS31P",
        name: "MG S9 PHEV",
        climate_start: ClimateStart::Mode(2),
        climate_statuses: MODES,
        fuel_tank_litres: Some(65.0),
        ..DEFAULT
    },
    VehicleProfile {
        series: "AS33P",
        name: "MG HS PHEV",
        max_temperature_c: 30,
        // The app always sends 2, and has no fan setting.
        climate_start: ClimateStart::FanSpeed(2),
        climate_statuses: ClimateStatuses {
            cool: &[2],
            heat: &[],
            fan_only: &[],
            auto: &[],
        },
        battery_capacity_kwh: Some(23.2),
        // 37 litres in Europe. The Australian car has 55, and the same series code.
        fuel_tank_litres: Some(37.0),
        energy_correction: 1.0 / 3.0,
        reliable_fuel_range_elec: false,
        supports_target_soc: false,
        supports_charging_current_limit: false,
        ..DEFAULT
    },
    VehicleProfile {
        series: "S12L",
        name: "IM6",
        battery_capacity_kwh: Some(96.5),
        ..DEFAULT
    },
    VehicleProfile {
        series: "EP21",
        name: "MG Marvel R",
        climate_start: ClimateStart::Auto,
        climate_statuses: MODES_AUTO,
        battery_capacity_kwh: Some(69.9),
        tyre_pressure_filler: Some(55),
        supports_charging_current_limit: false,
        ..DEFAULT
    },
];

impl VehicleProfile {
    /// The profile of a car that is not listed.
    pub const DEFAULT: Self = DEFAULT;

    /// Every listed model.
    #[must_use]
    pub fn all() -> &'static [Self] {
        PROFILES
    }

    /// The profile of a series code as the vehicle list gives it, such as `EH32 S`.
    #[must_use]
    pub fn for_series(series: &str) -> &'static Self {
        let series = series.to_ascii_uppercase();
        PROFILES
            .iter()
            .find(|p| series.contains(p.series))
            .unwrap_or(&DEFAULT)
    }

    /// The number the car knows a temperature by. One outside the car's range is moved to
    /// the nearest end.
    #[must_use]
    pub fn temperature_index(&self, celsius: f64) -> u8 {
        let (min, max) = (self.min_temperature_c, self.max_temperature_c);
        // Clamped to one byte's range, and a NaN becomes the lowest.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let whole = celsius.round().max(min.into()).min(max.into()) as u8;
        self.temperature_exceptions
            .iter()
            .find(|(at, _)| *at == whole)
            .map_or(self.temperature_offset + (whole - min), |(_, n)| *n)
    }

    /// What a `remoteClimateStatus` value means on this car.
    #[must_use]
    pub fn climate_mode(&self, status: i64) -> ClimateMode {
        let is = |list: &[i64]| list.contains(&status);
        match status {
            0 => ClimateMode::Off,
            5 => ClimateMode::FrontDefrost,
            6 => ClimateMode::LocalControl,
            _ if is(self.climate_statuses.auto) => ClimateMode::Auto,
            _ if is(self.climate_statuses.cool) => ClimateMode::Cool,
            _ if is(self.climate_statuses.heat) => ClimateMode::Heat,
            _ if is(self.climate_statuses.fan_only) => ClimateMode::FanOnly,
            other => ClimateMode::Other(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_series_code_finds_its_model() {
        for (series, name) in [
            ("EH32 S", "MG4 Electric"),
            ("AH4EM L", "MG4 EV Urban"),
            ("ep21", "MG Marvel R"),
            ("EC32", "MG Cyberster"),
            ("MZS3E S", "MGS5 EV"),
            ("MIS3E", "MGS6 EV"),
            ("AS33P S", "MG HS PHEV"),
            ("IS31P L", "MG S9 PHEV"),
            ("P12L", "IM5"),
            ("S12L", "IM6"),
            ("ZP22 EU", "MG3 Hybrid+"),
            ("ZS32 EU", "MG ZS Hybrid+"),
            ("ZS EV", "Unknown model"),
            ("", "Unknown model"),
        ] {
            assert_eq!(VehicleProfile::for_series(series).name, name, "{series}");
        }
        assert_eq!(VehicleProfile::all().len(), 12);
    }

    #[test]
    fn no_profile_sends_a_fan_speed_that_heats_or_defrosts() {
        for profile in VehicleProfile::all().iter().chain([&DEFAULT]) {
            let (ClimateStart::FanSpeed(sent) | ClimateStart::Mode(sent)) = profile.climate_start
            else {
                continue;
            };
            assert!((1..=3).contains(&sent), "{}", profile.name);
        }
    }

    #[test]
    fn temperatures_have_the_numbers_the_app_sends() {
        let index = |series, t| VehicleProfile::for_series(series).temperature_index(t);
        let s6: Vec<u8> = (16..=30).map(|t| index("MIS3E", f64::from(t))).collect();
        assert_eq!(s6, [1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 19]);
        let zs: Vec<u8> = (17..=33).map(|t| index("ZS32", f64::from(t))).collect();
        assert_eq!(
            zs,
            [1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]
        );
        assert_eq!((index("EH32", 17.0), index("EH32", 33.0)), (3, 19));
        assert_eq!((index("", 22.4), index("", 22.5)), (8, 9));
        assert_eq!((index("", -400.0), index("", f64::INFINITY)), (2, 14));
        assert_eq!(index("", f64::NAN), 2);
    }

    #[test]
    fn climate_statuses_depend_on_the_car() {
        let mode = |series, n| VehicleProfile::for_series(series).climate_mode(n);
        assert_eq!(mode("EH32", 2), ClimateMode::Heat);
        assert_eq!(mode("EH32", 4), ClimateMode::FanOnly);
        assert_eq!(mode("AS33P", 2), ClimateMode::Cool);
        assert_eq!(mode("EP21", 2), ClimateMode::Auto);
        assert_eq!(mode("ZP22", 2), ClimateMode::Auto);
        assert_eq!(mode("MZS3E", 4), ClimateMode::Heat);
        assert_eq!(mode("", 2), ClimateMode::FanOnly);
        for series in ["", "EH32", "MIS3E"] {
            assert_eq!(mode(series, 0), ClimateMode::Off);
            assert_eq!(mode(series, 5), ClimateMode::FrontDefrost);
            assert_eq!(mode(series, 6), ClimateMode::LocalControl);
            assert_eq!(mode(series, 9), ClimateMode::Other(9));
        }
    }
}
