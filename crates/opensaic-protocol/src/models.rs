//! A car's telemetry in plain units.
//!
//! The API mixes real readings with fillers: `-128`, `0`, `65535` and others stand for "not
//! known". A model never passes one on. A reading is `None` when the car did not give it, or
//! gave a filler. The rules are those of
//! [mg-saic-ha](https://github.com/townsmcp/mg-saic-ha) and
//! [saic-python-mqtt-gateway](https://github.com/SAIC-iSmart-API/saic-python-mqtt-gateway),
//! which have seen many cars.

use std::fmt;

use serde::{Serialize, Serializer};

use crate::commands::{ChargeCurrentLimit, TargetSoc};
use crate::profiles::VehicleProfile;
use crate::redact::Secret;
use crate::requests::{ChargingReservation, ClockTime, ReservationMode};
use crate::responses::{
    BasicVehicleStatus, ChargingControlResp, ChargingSettingResp, ChrgMgmtData, ChrgMgmtDataResp,
    GpsPosition, VehicleListResp, VehicleStatusCacheResp, VehicleStatusResp, VinInfo,
};

/// The value a 16-bit reading stops at. It is a counter that overflowed, or no reading.
const SATURATED: i64 = 65_535;

/// The capacity some servers give for any car, in tenths of a kWh.
const PLACEHOLDER_CAPACITY: i64 = 725;

#[allow(clippy::cast_precision_loss)]
fn float(raw: i64) -> f64 {
    raw as f64
}

fn round(value: f64, digits: i32) -> f64 {
    let scale = 10f64.powi(digits);
    (value * scale).round() / scale
}

/// A reading in tenths. Zero counts as a reading, a filler does not.
fn tenths(raw: Option<i64>) -> Option<f64> {
    raw.filter(|v| (0..SATURATED).contains(v))
        .map(|v| float(v) / 10.0)
}

/// Whether something is open or on. A negative value is a filler.
fn flag(raw: Option<i64>) -> Option<bool> {
    raw.filter(|v| *v >= 0).map(|v| v > 0)
}

/// A time, in seconds since 1970. 0 means there is none.
fn seconds(raw: Option<i64>) -> Option<i64> {
    raw.filter(|v| (1..=i64::from(i32::MAX)).contains(v))
}

// ------------------------------------------------------------------------------- codes ----

macro_rules! codes {
    ($(#[$doc:meta])* $name:ident {
        $($(#[$variant_doc:meta])* $variant:ident = $code:literal,)*
    }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($(#[$variant_doc])* $variant,)*
        }

        impl $name {
            /// The value's number on the wire.
            #[must_use]
            pub fn code(self) -> i64 {
                match self {
                    $(Self::$variant => $code,)*
                }
            }

            /// The value with this number.
            #[must_use]
            pub fn from_code(code: i64) -> Option<Self> {
                match code {
                    $($code => Some(Self::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

codes! {
    /// What the battery management system says about charging (`bmsChrgSts`).
    ChargingState {
        /// No cable.
        Unplugged = 0,
        /// Charging, usually from AC.
        ChargingAc = 1,
        /// The charge is complete.
        Done = 2,
        /// Charging. How it differs from the others is not known.
        Charging3 = 3,
        /// Charging failed.
        Fault = 4,
        /// The car and the charger are getting in touch.
        Connecting = 5,
        /// The charger is not recognised.
        NotRecognised = 6,
        /// Plugged in, and not charging.
        PluggedIn = 7,
        /// Charging was stopped.
        Stopped = 8,
        /// Waiting for the schedule.
        Scheduled = 9,
        /// Charging, usually from DC.
        ChargingDc = 10,
        /// An off-board charger. The reference does not count it as charging.
        SuperOffboard = 11,
        /// Charging. How it differs from the others is not known.
        Charging12 = 12,
        /// The car powers something else.
        Discharging = 13,
    }
}

codes! {
    /// Why charging stopped (`bmsChrgSpRsn`).
    ChargingStopReason {
        /// It did not, or the car gives no reason.
        None = 0,
        /// The charger's state is abnormal.
        ChargerAbnormal = 1,
        /// The charging port is too hot.
        PortTooHot = 2,
        /// The plug does not sit well.
        PlugLoose = 3,
        /// The charger's voltage does not fit.
        VoltageMismatch = 4,
        /// Something else.
        Other = 5,
    }
}

codes! {
    /// Why battery heating stopped or did not start (`bmsPTCHeatResp`).
    HeatingStopReason {
        /// It did not, or the car gives no reason.
        None = 0,
        /// Not known.
        Unknown1 = 1,
        /// The battery is too low.
        LowBattery = 2,
        /// A condition to stop was reached.
        ReachedCondition = 3,
        /// The battery is warm enough.
        Unnecessary = 4,
        /// The time to stop was reached.
        ReachedTime = 5,
        /// Not known.
        Unknown6 = 6,
        /// The heating failed.
        Failure = 7,
    }
}

codes! {
    /// How good a position fix is (`gpsStatus`).
    GpsFixKind {
        /// No satellites.
        NoSignal = 0,
        /// The time only.
        Time = 1,
        /// Latitude and longitude.
        Fix2d = 2,
        /// The altitude too.
        Fix3d = 3,
    }
}

impl ChargingState {
    /// Whether energy is going into the battery.
    #[must_use]
    pub fn is_charging(self) -> bool {
        matches!(
            self,
            Self::ChargingAc | Self::Charging3 | Self::ChargingDc | Self::Charging12
        )
    }
}

impl Serialize for TargetSoc {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_u8(self.percent())
    }
}

impl Serialize for ChargeCurrentLimit {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(self.as_str())
    }
}

// --------------------------------------------------------- decoding as the reference does ----

impl ChrgMgmtData {
    /// The battery's current in amperes: negative while it charges.
    #[must_use]
    pub fn decoded_current(&self) -> Option<f64> {
        self.bms_pack_crnt.map(|v| float(v) * 0.05 - 1000.0)
    }

    /// The battery's voltage.
    #[must_use]
    pub fn decoded_voltage(&self) -> Option<f64> {
        self.bms_pack_vol.map(|v| float(v) * 0.25)
    }

    /// The battery's power in kilowatts: negative while it charges.
    #[must_use]
    pub fn decoded_power(&self) -> Option<f64> {
        let watts = self.decoded_current()? * self.decoded_voltage()?;
        Some(watts / 1000.0)
    }

    /// What the battery management system says.
    #[must_use]
    pub fn charging_state(&self) -> Option<ChargingState> {
        self.bms_chrg_sts.and_then(ChargingState::from_code)
    }

    /// Whether the battery charges. An unknown state is no charging.
    #[must_use]
    pub fn is_charging(&self) -> bool {
        self.charging_state()
            .is_some_and(ChargingState::is_charging)
    }

    /// The target the car holds.
    #[must_use]
    pub fn target_soc(&self) -> Option<TargetSoc> {
        self.bms_on_bd_chrg_trgt_soc_dsp_cmd
            .and_then(TargetSoc::from_code)
    }

    /// The current limit the car holds.
    #[must_use]
    pub fn current_limit(&self) -> Option<ChargeCurrentLimit> {
        self.bms_altng_chrg_crnt_dsp_cmd
            .and_then(ChargeCurrentLimit::from_code)
    }

    /// Why charging stopped. A number that is not known is another reason.
    #[must_use]
    pub fn stop_reason(&self) -> Option<ChargingStopReason> {
        self.bms_chrg_sp_rsn
            .map(|n| ChargingStopReason::from_code(n).unwrap_or(ChargingStopReason::Other))
    }

    /// Why battery heating stopped.
    #[must_use]
    pub fn heating_stop_reason(&self) -> Option<HeatingStopReason> {
        self.bms_ptc_heat_resp
            .and_then(HeatingStopReason::from_code)
    }

    /// Whether the battery is being heated.
    #[must_use]
    pub fn is_battery_heating(&self) -> bool {
        self.bms_ptc_heat_req_dsp_cmd == Some(1)
    }

    /// Whether the charging cable is locked.
    #[must_use]
    pub fn is_port_locked(&self) -> bool {
        self.ccu_elecc_lck_ctrl_dsp_cmd == Some(1)
    }

    /// The charging schedule. `None` when the car gives none that makes sense.
    #[must_use]
    pub fn reservation(&self) -> Option<ChargingReservation> {
        let time = |hour: Option<i64>, minute: Option<i64>| {
            let part = |v: Option<i64>| u8::try_from(v?).ok();
            ClockTime::new(part(hour)?, part(minute)?).ok()
        };
        Some(ChargingReservation {
            start: time(
                self.bms_reser_st_hour_dsp_cmd,
                self.bms_reser_st_mintue_dsp_cmd,
            )?,
            end: time(
                self.bms_reser_sp_hour_dsp_cmd,
                self.bms_reser_sp_mintue_dsp_cmd,
            )?,
            mode: ReservationMode::from_code(self.bms_reser_ctrl_dsp_cmd?)?,
        })
    }
}

impl ChargingControlResp {
    /// What the battery management system says.
    #[must_use]
    pub fn charging_state(&self) -> Option<ChargingState> {
        self.bms_chrg_sts.and_then(ChargingState::from_code)
    }
}

impl ChargingSettingResp {
    /// The target the car holds.
    #[must_use]
    pub fn target_soc(&self) -> Option<TargetSoc> {
        self.bms_on_bd_chrg_trgt_soc_dsp_cmd
            .and_then(TargetSoc::from_code)
    }

    /// The current limit the car holds.
    #[must_use]
    pub fn current_limit(&self) -> Option<ChargeCurrentLimit> {
        self.bms_altng_chrg_crnt_dsp_cmd
            .and_then(ChargeCurrentLimit::from_code)
    }
}

impl GpsPosition {
    /// How good the fix is.
    #[must_use]
    pub fn fix_kind(&self) -> Option<GpsFixKind> {
        self.gps_status.and_then(GpsFixKind::from_code)
    }
}

// ------------------------------------------------------------------------------- vehicle ----

/// A car of the account.
#[derive(Debug, Clone, PartialEq)]
pub struct Vehicle {
    /// The VIN.
    pub vin: Secret,
    /// The series code, such as `EH32 S`. Empty when the server gives none.
    pub series: String,
    /// The name the owner gave the car.
    pub name: Option<Secret>,
    /// The brand.
    pub brand: Option<String>,
    /// The model, in the server's words.
    pub model: Option<String>,
    /// The model year. The profile's wins over the server's.
    pub model_year: Option<String>,
    /// The colour.
    pub color: Option<String>,
    /// Whether the remote services are active.
    pub is_active: Option<bool>,
    /// Whether another account shares the car with this one.
    pub is_shared: Option<bool>,
}

impl Vehicle {
    /// Read one entry of the list. `None` when it has no VIN.
    #[must_use]
    pub fn new(info: &VinInfo) -> Option<Self> {
        let text = |value: &Option<String>| {
            let value = value.as_deref().map(str::trim)?;
            (!value.is_empty()).then(|| value.to_owned())
        };
        let series = text(&info.series).unwrap_or_default();
        let known_year = VehicleProfile::for_series(&series).model_year;
        Some(Self {
            vin: info
                .vin
                .as_ref()
                .map(|v| Secret::from(v.expose().trim()))
                .filter(|v| !v.is_empty())?,
            series,
            name: info.name.clone().filter(|n| !n.is_empty()),
            brand: text(&info.brand_name),
            model: text(&info.model_name),
            model_year: known_year
                .map(ToOwned::to_owned)
                .or_else(|| text(&info.model_year)),
            color: text(&info.color_name),
            is_active: info.is_activate,
            is_shared: info.is_subaccount,
        })
    }

    /// Every car in an answer.
    #[must_use]
    pub fn all(list: &VehicleListResp) -> Vec<Self> {
        list.vin_list.iter().filter_map(Self::new).collect()
    }

    /// What is known about the model.
    #[must_use]
    pub fn profile(&self) -> &'static VehicleProfile {
        VehicleProfile::for_series(&self.series)
    }
}

// -------------------------------------------------------------------------------- status ----

/// What the climate control does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClimateMode {
    /// Nothing.
    Off,
    /// Heating or cooling: the car does not say which.
    Auto,
    /// Cooling.
    Cool,
    /// Heating.
    Heat,
    /// Blowing air.
    FanOnly,
    /// Defrosting the windscreen.
    FrontDefrost,
    /// Someone in the car set it.
    LocalControl,
    /// Something else, with its number.
    Other(i64),
}

impl ClimateMode {
    /// Whether the climate control runs.
    #[must_use]
    pub fn is_on(self) -> bool {
        self != Self::Off
    }
}

/// The tyre pressures in bar.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize)]
#[allow(missing_docs)]
pub struct TyrePressures {
    pub front_left: Option<f64>,
    pub front_right: Option<f64>,
    pub rear_left: Option<f64>,
    pub rear_right: Option<f64>,
}

impl TyrePressures {
    fn new(basic: &BasicVehicleStatus, profile: &VehicleProfile) -> Option<Self> {
        let raw = [
            basic.front_left_tyre_pressure,
            basic.front_right_tyre_pressure,
            basic.rear_left_tyre_pressure,
            basic.rear_right_tyre_pressure,
        ];
        // One tyre may really read what the filler is. Four at once do not.
        if let Some(filler) = profile.tyre_pressure_filler
            && raw.iter().all(|v| *v == Some(filler))
        {
            return None;
        }
        let bar = |v: Option<i64>| {
            v.filter(|v| (1..=254).contains(v))
                .map(|v| round(float(v) * 0.04, 2))
        };
        let [front_left, front_right, rear_left, rear_right] = raw.map(bar);
        let read = Self {
            front_left,
            front_right,
            rear_left,
            rear_right,
        };
        (read != Self::default()).then_some(read)
    }
}

/// What is open: doors, bonnet and tailgate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[allow(missing_docs)]
pub struct Doors {
    pub driver: Option<bool>,
    pub front_passenger: Option<bool>,
    pub rear_left: Option<bool>,
    pub rear_right: Option<bool>,
    pub bonnet: Option<bool>,
    pub tailgate: Option<bool>,
}

/// Which windows are open. `None` where the model does not report one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[allow(missing_docs)]
pub struct Windows {
    pub driver: Option<bool>,
    pub front_passenger: Option<bool>,
    pub rear_left: Option<bool>,
    pub rear_right: Option<bool>,
    pub sunroof: Option<bool>,
}

/// How warm the heated parts are set, from 0 for off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Heating {
    /// The front left seat.
    pub front_left_seat: Option<i64>,
    /// The front right seat.
    pub front_right_seat: Option<i64>,
    /// The rear left seat, on a car with heated rear seats.
    pub rear_left_seat: Option<i64>,
    /// The rear right seat, on a car with heated rear seats.
    pub rear_right_seat: Option<i64>,
    /// The steering wheel.
    pub steering_wheel: Option<i64>,
    /// Whether the rear window is heated.
    pub rear_window: Option<bool>,
}

/// Where the car is. `Debug` does not say.
#[derive(Clone, Copy, PartialEq, Serialize)]
pub struct GpsFix {
    /// Degrees north.
    pub latitude: f64,
    /// Degrees east.
    pub longitude: f64,
    /// Metres above the sea, with a 3D fix.
    pub altitude_m: Option<i64>,
    /// Degrees from north.
    pub heading: Option<i64>,
    /// The speed over ground.
    pub speed_kmh: Option<f64>,
    /// When the fix was made, in seconds since 1970.
    pub time_s: Option<i64>,
}

impl fmt::Debug for GpsFix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GpsFix(***)")
    }
}

impl GpsFix {
    /// Read a position. `None` unless the car has a 2D or 3D fix on a real place.
    #[must_use]
    pub fn new(gps: &GpsPosition) -> Option<Self> {
        let kind = gps
            .fix_kind()
            .filter(|k| matches!(k, GpsFixKind::Fix2d | GpsFixKind::Fix3d))?;
        let way = gps.way_point.as_ref()?;
        let position = way.position?;
        let degrees = |raw: Option<i64>, limit: i64| {
            raw.filter(|v| (-limit * 1_000_000..=limit * 1_000_000).contains(v))
        };
        let latitude = degrees(position.latitude, 90)?;
        let longitude = degrees(position.longitude, 180)?;
        if latitude == 0 && longitude == 0 {
            return None;
        }
        Some(Self {
            latitude: float(latitude) / 1e6,
            longitude: float(longitude) / 1e6,
            altitude_m: position
                .altitude
                .filter(|a| kind == GpsFixKind::Fix3d && (-500..=8900).contains(a)),
            heading: way.heading.filter(|h| (0..=360).contains(h)),
            speed_kmh: tenths(way.speed),
            // Clocks without a fix start before 2015.
            time_s: seconds(gps.time_stamp).filter(|t| *t >= 1_420_070_400),
        })
    }
}

/// A car's status.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VehicleStatus {
    /// When the car reported, in seconds since 1970.
    pub reported_at_s: Option<i64>,
    /// The battery's charge.
    pub soc_percent: Option<f64>,
    /// How far the car goes on its battery.
    pub electric_range_km: Option<f64>,
    /// How full the fuel tank is.
    pub fuel_percent: Option<f64>,
    /// How many litres that is, on a model whose tank is known.
    pub fuel_litres: Option<f64>,
    /// How far the car goes on its fuel.
    pub fuel_range_km: Option<f64>,
    /// The odometer.
    pub odometer_km: Option<f64>,
    /// The temperature inside.
    pub interior_temperature_c: Option<i64>,
    /// The temperature outside.
    pub exterior_temperature_c: Option<i64>,
    /// The voltage of the 12 V battery.
    pub aux_voltage: Option<f64>,
    /// Whether the car is locked.
    pub locked: Option<bool>,
    /// Whether the car is switched on.
    pub engine_running: Option<bool>,
    /// Whether the car is switched off, or its handbrake is on.
    pub parked: Option<bool>,
    /// What is open.
    pub doors: Doors,
    /// Which windows are open.
    pub windows: Windows,
    /// What the climate control does.
    pub climate: Option<ClimateMode>,
    /// The heated seats, steering wheel and rear window.
    pub heating: Heating,
    /// The tyre pressures.
    pub tyres: Option<TyrePressures>,
    /// Where the car is.
    pub gps: Option<GpsFix>,
}

impl VehicleStatus {
    /// Read a live status.
    ///
    /// The charging data makes it better: the charge is finer, and it fills in a range or
    /// odometer the status does not have.
    #[must_use]
    pub fn new(
        raw: &VehicleStatusResp,
        charging: Option<&ChrgMgmtDataResp>,
        profile: &VehicleProfile,
    ) -> Self {
        let empty = BasicVehicleStatus::default();
        let basic = raw.basic_vehicle_status.as_ref().unwrap_or(&empty);
        let gps = raw.gps_position.as_ref();
        Self::read(raw.status_time, basic, gps, charging, profile)
    }

    fn read(
        time: Option<i64>,
        basic: &BasicVehicleStatus,
        gps: Option<&GpsPosition>,
        charging: Option<&ChrgMgmtDataResp>,
        profile: &VehicleProfile,
    ) -> Self {
        let battery = charging.and_then(|c| c.chrg_mgmt_data.as_ref());
        let fuel_percent = basic
            .fuel_level_prc
            .filter(|v| (0..=100).contains(v))
            .map(float);
        let engine = basic.engine_status.filter(|v| *v >= 0);
        let rear_seat = |raw| level(raw).filter(|_| profile.rear_heated_seats);
        Self {
            reported_at_s: seconds(time),
            soc_percent: battery.and_then(fine_soc).or_else(|| {
                basic
                    .extended_data1
                    .filter(|v| (0..=100).contains(v))
                    .map(float)
            }),
            electric_range_km: electric_range(basic.fuel_range_elec, charging, profile),
            fuel_percent,
            fuel_litres: fuel_percent
                .zip(profile.fuel_tank_litres)
                .map(|(percent, tank)| round(percent * tank / 100.0, 1)),
            fuel_range_km: tenths(basic.fuel_range),
            odometer_km: odometer(basic.mileage).or_else(|| {
                let session = charging.and_then(|c| c.rvs_charge_status.as_ref())?;
                odometer(session.mileage)
            }),
            interior_temperature_c: temperature(basic.interior_temperature),
            exterior_temperature_c: temperature(basic.exterior_temperature),
            aux_voltage: aux_voltage(basic.battery_voltage, profile),
            locked: flag(basic.lock_status),
            engine_running: engine.map(|_| basic.is_engine_running()),
            parked: engine.map(|_| basic.is_parked()),
            doors: Doors {
                driver: flag(basic.driver_door),
                front_passenger: flag(basic.passenger_door),
                rear_left: flag(basic.rear_left_door).filter(|_| profile.has_rear_doors),
                rear_right: flag(basic.rear_right_door).filter(|_| profile.has_rear_doors),
                bonnet: flag(basic.bonnet_status),
                tailgate: flag(basic.boot_status),
            },
            windows: Windows {
                driver: flag(basic.driver_window),
                front_passenger: flag(basic.passenger_window)
                    .filter(|_| profile.has_front_passenger_window),
                rear_left: flag(basic.rear_left_window).filter(|_| profile.has_rear_windows),
                rear_right: flag(basic.rear_right_window).filter(|_| profile.has_rear_windows),
                sunroof: flag(basic.sunroof_status),
            },
            climate: basic
                .remote_climate_status
                .filter(|v| *v >= 0)
                .map(|v| profile.climate_mode(v)),
            heating: Heating {
                front_left_seat: level(basic.front_left_seat_heat_level),
                front_right_seat: level(basic.front_right_seat_heat_level),
                rear_left_seat: rear_seat(basic.second_row_left_seat_heat_level),
                rear_right_seat: rear_seat(basic.second_row_right_seat_heat_level),
                steering_wheel: level(basic.steering_heat_level),
                rear_window: flag(basic.rmt_htd_rr_wnd_st),
            },
            tyres: TyrePressures::new(basic, profile),
            gps: gps.and_then(GpsFix::new),
        }
    }
}

/// A status the server stored. Reading it does not wake the car.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CachedVehicleStatus {
    /// The readings. Some that a live status has are missing.
    pub status: VehicleStatus,
    /// Whether the server counts the car as online. It is reported to do so while the car
    /// sleeps, too.
    pub online: Option<bool>,
}

impl CachedVehicleStatus {
    /// Read a stored status.
    #[must_use]
    pub fn new(raw: &VehicleStatusCacheResp, profile: &VehicleProfile) -> Self {
        let empty = BasicVehicleStatus::default();
        let basic = raw.basic_vehicle_status.as_ref().unwrap_or(&empty);
        let gps = raw.gps_position.as_ref();
        Self {
            status: VehicleStatus::read(raw.status_time, basic, gps, None, profile),
            online: flag(raw.online_status),
        }
    }
}

/// The charge in tenths of a percent. 0 and -128 mean the car did not say.
fn fine_soc(battery: &ChrgMgmtData) -> Option<f64> {
    battery
        .bms_pack_soc_dsp
        .filter(|v| (1..=1000).contains(v))
        .map(|v| float(v) / 10.0)
}

fn electric_range(
    basic: Option<i64>,
    charging: Option<&ChrgMgmtDataResp>,
    profile: &VehicleProfile,
) -> Option<f64> {
    // In tenths of a kilometre, up to what no car reaches.
    let fine = |raw: Option<i64>| {
        raw.filter(|v| (1..=20_460).contains(v))
            .map(|v| float(v) / 10.0)
    };
    let whole = |raw: Option<i64>| raw.filter(|v| (1..=2046).contains(v)).map(float);
    let battery = charging.and_then(|c| c.chrg_mgmt_data.as_ref());
    if !profile.reliable_fuel_range_elec {
        // On these cars the usual field holds another number.
        let shown = battery.filter(|b| b.imcu_veh_elec_rng_v != Some(1));
        return shown
            .and_then(|b| whole(b.imcu_veh_elec_rng))
            .or_else(|| fine(basic));
    }
    let session = charging.and_then(|c| c.rvs_charge_status.as_ref());
    session
        .and_then(|s| fine(s.fuel_range_elec))
        .or_else(|| fine(basic))
        .or_else(|| whole(battery?.bms_estd_elec_rng))
}

fn odometer(raw: Option<i64>) -> Option<f64> {
    raw.filter(|v| *v > 0 && *v != SATURATED)
        .map(|v| float(v) / 10.0)
}

/// -40 and -128 are fillers, and 87 is what a sensor that is off reads.
fn temperature(raw: Option<i64>) -> Option<i64> {
    raw.filter(|v| (-126..=126).contains(v) && !matches!(v, -40 | 87))
}

fn aux_voltage(raw: Option<i64>, profile: &VehicleProfile) -> Option<f64> {
    let volts = tenths(raw).filter(|v| *v >= 1.0)?;
    Some(
        profile
            .aux_voltage_correction
            .map_or(volts, |(slope, offset)| round(volts * slope + offset, 2)),
    )
}

fn level(raw: Option<i64>) -> Option<i64> {
    raw.filter(|v| (0..=254).contains(v))
}

// ------------------------------------------------------------------------------ charging ----

/// Everything about the battery and the charger.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChargingData {
    /// What the battery management system says.
    pub state: Option<ChargingState>,
    /// Whether the battery charges.
    pub charging: bool,
    /// Whether a cable is plugged in.
    pub plugged_in: Option<bool>,
    /// The battery's charge.
    pub soc_percent: Option<f64>,
    /// How far the car goes on its battery.
    pub electric_range_km: Option<f64>,
    /// The battery's voltage.
    pub voltage: Option<f64>,
    /// The battery's current in amperes: negative while it charges.
    pub current: Option<f64>,
    /// How fast the battery charges. `None` while it does not.
    pub power_kw: Option<f64>,
    /// The charge at which charging stops.
    pub target_soc: Option<TargetSoc>,
    /// The current limit.
    pub current_limit: Option<ChargeCurrentLimit>,
    /// How long until the charge is complete.
    pub remaining_s: Option<i64>,
    /// How long this charge has run.
    pub duration_s: Option<i64>,
    /// When it started, in seconds since 1970.
    pub started_at_s: Option<i64>,
    /// When it ended, in seconds since 1970.
    pub ended_at_s: Option<i64>,
    /// Whether the cable is locked.
    pub port_locked: Option<bool>,
    /// Why charging stopped.
    pub stop_reason: Option<ChargingStopReason>,
    /// Whether the battery is being heated.
    pub battery_heating: Option<bool>,
    /// Why that stopped.
    pub heating_stop_reason: Option<HeatingStopReason>,
    /// The usable capacity, from the profile when it has one.
    pub capacity_kwh: Option<f64>,
    /// The energy in the battery now.
    pub stored_kwh: Option<f64>,
    /// The energy in the battery when the last charge ended.
    pub last_charge_ended_kwh: Option<f64>,
    /// The energy used since then.
    pub used_since_charge_kwh: Option<f64>,
    /// The energy used today.
    pub used_today_kwh: Option<f64>,
    /// The distance driven since the last charge.
    pub driven_since_charge_km: Option<f64>,
    /// The distance driven today.
    pub driven_today_km: Option<f64>,
    /// The odometer.
    pub odometer_km: Option<f64>,
    /// The schedule.
    #[serde(serialize_with = "reservation")]
    pub reservation: Option<ChargingReservation>,
}

/// As `22:05-06:30`, or null when the schedule is off or missing.
#[allow(clippy::ref_option)]
fn reservation<S: Serializer>(
    value: &Option<ChargingReservation>,
    to: S,
) -> Result<S::Ok, S::Error> {
    let clock = |t: ClockTime| format!("{:02}:{:02}", t.hour(), t.minute());
    match value {
        Some(r) if r.mode == ReservationMode::UntilConfiguredTime => {
            to.collect_str(&format_args!("{}-{}", clock(r.start), clock(r.end)))
        }
        Some(r) if r.mode == ReservationMode::UntilConfiguredSoc => {
            to.collect_str(&format_args!("{}-target", clock(r.start)))
        }
        _ => to.serialize_none(),
    }
}

impl ChargingData {
    /// Read the charging data.
    #[must_use]
    pub fn new(raw: &ChrgMgmtDataResp, profile: &VehicleProfile) -> Self {
        let battery = raw.chrg_mgmt_data.clone().unwrap_or_default();
        let session = raw.rvs_charge_status.clone().unwrap_or_default();
        let real = |v: Option<i64>| v.is_some_and(|v| (1..SATURATED).contains(&v));
        let charging = battery.is_charging();
        let voltage = battery
            .decoded_voltage()
            .filter(|_| real(battery.bms_pack_vol));
        let current = battery
            .decoded_current()
            .filter(|_| real(battery.bms_pack_crnt) && battery.bms_pack_crnt_v != Some(1))
            .map(|a| round(a, 2));
        let corrected = |raw| tenths(raw).map(|e| round(e * profile.energy_correction, 2));
        Self {
            state: battery.charging_state(),
            charging,
            plugged_in: flag(session.charging_gun_state),
            soc_percent: fine_soc(&battery),
            electric_range_km: electric_range(None, Some(raw), profile),
            voltage,
            current,
            power_kw: voltage
                .zip(current)
                .filter(|_| charging)
                .map(|(v, a)| round((-v * a / 1000.0).max(0.0), 3)),
            target_soc: battery.target_soc(),
            current_limit: battery.current_limit(),
            remaining_s: battery
                .chrgng_rmnng_time
                .filter(|m| (0..SATURATED).contains(m) && battery.chrgng_rmnng_time_v != Some(1))
                .map(|minutes| minutes * 60),
            duration_s: session.charging_duration.filter(|s| *s >= 0),
            started_at_s: seconds(session.start_time),
            ended_at_s: seconds(session.end_time),
            port_locked: battery
                .ccu_elecc_lck_ctrl_dsp_cmd
                .map(|_| battery.is_port_locked()),
            stop_reason: battery.stop_reason(),
            battery_heating: battery
                .bms_ptc_heat_req_dsp_cmd
                .map(|_| battery.is_battery_heating()),
            heating_stop_reason: battery.heating_stop_reason(),
            capacity_kwh: profile.battery_capacity_kwh.or_else(|| {
                tenths(
                    session
                        .total_battery_capacity
                        .filter(|v| *v > 0 && *v != PLACEHOLDER_CAPACITY),
                )
            }),
            stored_kwh: tenths(session.realtime_power),
            last_charge_ended_kwh: corrected(session.last_charge_ending_power),
            used_since_charge_kwh: corrected(session.power_usage_since_last_charge),
            used_today_kwh: tenths(session.power_usage_of_day),
            driven_since_charge_km: tenths(session.mileage_since_last_charge),
            driven_today_km: tenths(session.mileage_of_day),
            odometer_km: odometer(session.mileage),
            reservation: battery.reservation(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::responses::Record;
    use serde_json::{Value, json};

    fn status(series: &str, basic: Value) -> VehicleStatus {
        status_with(series, basic, None)
    }

    fn status_with(series: &str, basic: Value, charging: Option<Value>) -> VehicleStatus {
        let raw = VehicleStatusResp::from_json(&json!({"basicVehicleStatus": basic})).unwrap();
        let charging = charging.map(|c| ChrgMgmtDataResp::from_json(&c).unwrap());
        VehicleStatus::new(&raw, charging.as_ref(), VehicleProfile::for_series(series))
    }

    fn charging(series: &str, battery: Value, session: Value) -> ChargingData {
        let raw = json!({"chrgMgmtData": battery, "rvsChargeStatus": session});
        let raw = ChrgMgmtDataResp::from_json(&raw).unwrap();
        ChargingData::new(&raw, VehicleProfile::for_series(series))
    }

    #[test]
    fn a_status_is_read_in_plain_units() {
        let read = status(
            "MIS3E",
            json!({
                "extendedData1": 64, "fuelRangeElec": 2500, "mileage": 123_456,
                "interiorTemperature": 21, "exteriorTemperature": -3, "batteryVoltage": 128,
                "lockStatus": 1, "engineStatus": 0, "driverDoor": 1, "passengerDoor": 0,
                "rearLeftDoor": 0, "bootStatus": 0, "driverWindow": 0, "rearLeftWindow": 1,
                "remoteClimateStatus": 2, "frontLeftSeatHeatLevel": 2,
                "secondRowLeftSeatHeatLevel": 3, "rmtHtdRrWndSt": 1,
                "frontLeftTyrePressure": 65, "frontRightTyrePressure": 66,
                "rearLeftTyrePressure": -128,
            }),
        );
        assert_eq!(read.soc_percent, Some(64.0));
        assert_eq!(read.electric_range_km, Some(250.0));
        assert_eq!(read.odometer_km, Some(12_345.6));
        assert_eq!(read.interior_temperature_c, Some(21));
        assert_eq!(read.exterior_temperature_c, Some(-3));
        assert_eq!(read.aux_voltage, Some(12.8));
        assert_eq!(read.locked, Some(true));
        assert_eq!(
            (read.engine_running, read.parked),
            (Some(false), Some(true))
        );
        assert_eq!(read.doors.driver, Some(true));
        assert_eq!(read.doors.front_passenger, Some(false));
        assert_eq!(read.doors.bonnet, None);
        assert_eq!(read.windows.rear_left, Some(true));
        assert_eq!(read.climate, Some(ClimateMode::Auto));
        assert!(read.climate.unwrap().is_on());
        assert_eq!(read.heating.front_left_seat, Some(2));
        assert_eq!(read.heating.rear_left_seat, Some(3));
        assert_eq!(read.heating.rear_window, Some(true));
        let tyres = read.tyres.unwrap();
        assert_eq!(tyres.front_left, Some(2.6));
        assert_eq!(tyres.front_right, Some(2.64));
        assert_eq!((tyres.rear_left, tyres.rear_right), (None, None));
    }

    #[test]
    fn a_filler_is_no_reading() {
        let read = status(
            "",
            json!({
                "extendedData1": -128, "fuelRangeElec": 0, "mileage": 65_535,
                "interiorTemperature": -128, "exteriorTemperature": -40, "batteryVoltage": 0,
                "fuelLevelPrc": -1, "fuelRange": -128, "lockStatus": -1, "driverDoor": -128,
                "engineStatus": -128, "remoteClimateStatus": -1, "steeringHeatLevel": 255,
                "frontLeftTyrePressure": 0, "frontRightTyrePressure": 0,
                "rearLeftTyrePressure": 0, "rearRightTyrePressure": 0,
            }),
        );
        assert_eq!(read, status("", json!({})));
        assert_eq!(read.tyres, None);
        for off in [87, 127, -127] {
            let read = status("", json!({"interiorTemperature": off}));
            assert_eq!(read.interior_temperature_c, None);
        }
    }

    #[test]
    fn the_charging_data_fills_in_a_status() {
        let data = json!({
            "chrgMgmtData": {"bmsPackSOCDsp": 645, "bmsEstdElecRng": 240},
            "rvsChargeStatus": {"mileage": 700_001},
        });
        let basic = json!({"extendedData1": 64, "mileage": 65_535});
        let read = status_with("EH32", basic.clone(), Some(data));
        assert_eq!(read.soc_percent, Some(64.5));
        assert_eq!(read.odometer_km, Some(70_000.1));
        assert_eq!(read.electric_range_km, Some(240.0));

        for filler in [0, -128] {
            let data = json!({"chrgMgmtData": {"bmsPackSOCDsp": filler}});
            let read = status_with("EH32", basic.clone(), Some(data));
            assert_eq!(read.soc_percent, Some(64.0));
            assert_eq!(read.odometer_km, None);
        }
        let read = status_with(
            "EH32",
            json!({"fuelRangeElec": 2400}),
            Some(json!({"rvsChargeStatus": {"fuelRangeElec": 2510}})),
        );
        assert_eq!(read.electric_range_km, Some(251.0));
    }

    #[test]
    fn some_models_keep_their_range_elsewhere() {
        let data = |flag| {
            json!({
                "chrgMgmtData": {"imcuVehElecRng": 88, "imcuVehElecRngV": flag},
                "rvsChargeStatus": {"fuelRangeElec": 5000},
            })
        };
        let basic = json!({"fuelRangeElec": 4000});
        for series in ["AS33P", "EC32"] {
            let read = |flag| status_with(series, basic.clone(), Some(data(flag)));
            assert_eq!(read(0).electric_range_km, Some(88.0), "{series}");
            assert_eq!(read(1).electric_range_km, Some(400.0), "{series}");
        }
    }

    #[test]
    fn a_models_oddities_are_put_right() {
        let urban = status("AH4EM", json!({"batteryVoltage": 100}));
        assert_eq!(urban.aux_voltage, Some(13.05));

        let filler = json!({
            "frontLeftTyrePressure": 55, "frontRightTyrePressure": 55,
            "rearLeftTyrePressure": 55, "rearRightTyrePressure": 55,
        });
        assert_eq!(status("EP21", filler.clone()).tyres, None);
        assert_eq!(
            status("EH32", filler.clone()).tyres.unwrap().rear_right,
            Some(2.2)
        );
        let mut mixed = filler;
        mixed["rearRightTyrePressure"] = json!(60);
        assert_eq!(status("EP21", mixed).tyres.unwrap().front_left, Some(2.2));

        let all = json!({
            "driverDoor": 0, "rearLeftDoor": 0, "rearRightDoor": 0, "driverWindow": 0,
            "passengerWindow": 0, "rearLeftWindow": 0, "rearRightWindow": 0,
            "secondRowLeftSeatHeatLevel": 0, "fuelLevelPrc": 50, "fuelRange": 4000,
        });
        let cyberster = status("EC32", all.clone());
        assert_eq!(cyberster.doors.rear_left, None);
        assert_eq!(cyberster.windows.rear_right, None);
        assert_eq!(cyberster.windows.front_passenger, Some(false));
        assert_eq!(cyberster.heating.rear_left_seat, None);
        assert_eq!(cyberster.fuel_litres, None);
        let hybrid = status("ZP22", all);
        assert_eq!(hybrid.windows.front_passenger, None);
        assert_eq!(hybrid.doors.rear_left, Some(false));
        assert_eq!(hybrid.fuel_litres, Some(18.0));
        assert_eq!(hybrid.fuel_range_km, Some(400.0));
    }

    #[test]
    fn charging_is_read_in_plain_units() {
        let read = charging(
            "EH32",
            json!({
                "bmsChrgSts": 1, "bmsPackVol": 1649, "bmsPackCrnt": 19_915, "bmsPackCrntV": 0,
                "bmsPackSOCDsp": 786, "chrgngRmnngTime": 29, "chrgngRmnngTimeV": 0,
                "bmsOnBdChrgTrgtSOCDspCmd": 5, "bmsAltngChrgCrntDspCmd": 4,
                "ccuEleccLckCtrlDspCmd": 1, "bmsPTCHeatReqDspCmd": 2, "bmsPTCHeatResp": 4,
                "bmsReserCtrlDspCmd": 1, "bmsReserStHourDspCmd": 22,
                "bmsReserStMintueDspCmd": 5, "bmsReserSpHourDspCmd": 6,
                "bmsReserSpMintueDspCmd": 30,
            }),
            json!({
                "chargingGunState": 1, "chargingDuration": 1200, "fuelRangeElec": 3300,
                "mileage": 65_536, "realtimePower": 505, "totalBatteryCapacity": 640,
                "startTime": 1_798_098_309, "endTime": 0, "powerUsageOfDay": 12,
                "mileageOfDay": 80, "mileageSinceLastCharge": 0, "lastChargeEndingPower": 600,
                "powerUsageSinceLastCharge": 95,
            }),
        );
        assert_eq!(read.state, Some(ChargingState::ChargingAc));
        assert!(read.charging);
        assert_eq!(read.plugged_in, Some(true));
        assert_eq!(read.soc_percent, Some(78.6));
        assert_eq!(read.electric_range_km, Some(330.0));
        assert_eq!((read.voltage, read.current), (Some(412.25), Some(-4.25)));
        assert_eq!(read.power_kw, Some(1.752));
        assert_eq!(read.target_soc, Some(TargetSoc::P80));
        assert_eq!(read.current_limit, Some(ChargeCurrentLimit::Max));
        assert_eq!(
            (read.remaining_s, read.duration_s),
            (Some(1740), Some(1200))
        );
        assert_eq!(read.started_at_s, Some(1_798_098_309));
        assert_eq!(read.ended_at_s, None);
        assert_eq!(read.port_locked, Some(true));
        assert_eq!(read.battery_heating, Some(false));
        assert_eq!(
            read.heating_stop_reason,
            Some(HeatingStopReason::Unnecessary)
        );
        assert_eq!(
            (read.capacity_kwh, read.stored_kwh),
            (Some(64.0), Some(50.5))
        );
        assert_eq!(read.last_charge_ended_kwh, Some(60.0));
        assert_eq!(read.used_since_charge_kwh, Some(9.5));
        assert_eq!(
            (read.used_today_kwh, read.driven_today_km),
            (Some(1.2), Some(8.0))
        );
        assert_eq!(read.driven_since_charge_km, Some(0.0));
        assert_eq!(read.odometer_km, Some(6553.6));
        let shown = serde_json::to_value(&read).unwrap();
        assert_eq!(shown["reservation"], "22:05-06:30");
        assert_eq!(shown["target_soc"], 80);
        assert_eq!(shown["current_limit"], "Max");
        assert_eq!(shown["state"], "charging_ac");
    }

    #[test]
    fn a_charging_filler_is_no_reading() {
        let read = charging(
            "EH32",
            json!({
                "bmsChrgSts": 99, "bmsPackVol": 0, "bmsPackCrnt": 19_915, "bmsPackCrntV": 1,
                "bmsPackSOCDsp": 0, "chrgngRmnngTime": 1023, "chrgngRmnngTimeV": 1,
                "bmsOnBdChrgTrgtSOCDspCmd": 0, "bmsAltngChrgCrntDspCmd": 0,
                "bmsReserCtrlDspCmd": 1, "bmsReserStHourDspCmd": 31,
                "bmsReserStMintueDspCmd": 63, "bmsReserSpHourDspCmd": 6,
                "bmsReserSpMintueDspCmd": 30,
            }),
            json!({
                "chargingGunState": -1, "chargingDuration": -1, "fuelRangeElec": 0,
                "mileage": 65_535, "realtimePower": 65_535, "totalBatteryCapacity": 725,
                "startTime": 0, "powerUsageOfDay": -128,
            }),
        );
        assert_eq!(read, charging("EH32", json!({}), json!({})));
        for current in [0, 65_535] {
            let read = charging("", json!({"bmsPackCrnt": current}), json!({}));
            assert_eq!(read.current, None);
        }
        assert_eq!(read.reservation, None);
        assert_eq!(
            serde_json::to_value(&read).unwrap()["reservation"],
            Value::Null
        );
    }

    #[test]
    fn power_is_only_shown_while_the_battery_charges() {
        let at = |state, current| {
            let battery = json!({"bmsChrgSts": state, "bmsPackVol": 1600, "bmsPackCrnt": current});
            charging("", battery, json!({})).power_kw
        };
        for state in [1, 3, 10, 12] {
            assert_eq!(at(state, 19_000), Some(20.0));
        }
        for state in [0, 2, 7, 9, 11, 13] {
            assert_eq!(at(state, 19_000), None);
        }
        // The heater draws more than the charger gives.
        assert_eq!(at(1, 20_100), Some(0.0));
    }

    #[test]
    fn an_hs_reports_three_times_the_energy() {
        let session = json!({
            "lastChargeEndingPower": 690, "powerUsageSinceLastCharge": 90,
            "powerUsageOfDay": 90, "totalBatteryCapacity": 725,
        });
        let read = charging("AS33P", json!({}), session);
        assert_eq!(read.last_charge_ended_kwh, Some(23.0));
        assert_eq!(read.used_since_charge_kwh, Some(3.0));
        assert_eq!(read.used_today_kwh, Some(9.0));
        assert_eq!(read.capacity_kwh, Some(23.2));
    }

    #[test]
    fn a_position_needs_a_fix() {
        let fix = |status, latitude, longitude| {
            let raw = json!({"gpsPosition": {
                "gpsStatus": status, "timeStamp": 1_798_099_509,
                "wayPoint": {"heading": 90, "speed": 512, "position": {
                    "altitude": 35, "latitude": latitude, "longitude": longitude}},
            }});
            let raw = VehicleStatusCacheResp::from_json(&raw).unwrap();
            CachedVehicleStatus::new(&raw, &VehicleProfile::DEFAULT)
                .status
                .gps
        };
        let at = fix(3, 51_123_456, -1_500_000).unwrap();
        assert_eq!((at.latitude, at.longitude), (51.123_456, -1.5));
        assert_eq!((at.altitude_m, at.heading), (Some(35), Some(90)));
        assert_eq!(at.speed_kmh, Some(51.2));
        assert_eq!(at.time_s, Some(1_798_099_509));
        assert_eq!(format!("{at:?}"), "GpsFix(***)");
        assert_eq!(fix(2, 51_123_456, -1_500_000).unwrap().altitude_m, None);
        for status in [0, 1, 4, -1] {
            assert_eq!(fix(status, 51_123_456, -1_500_000), None);
        }
        for (latitude, longitude) in [(0, 0), (90_000_001, 0), (1, 180_000_001)] {
            assert_eq!(fix(3, latitude, longitude), None);
        }
        assert_eq!(GpsFix::new(&GpsPosition::default()), None);
    }

    #[test]
    fn a_stored_status_says_whether_the_car_is_online() {
        let raw = json!({
            "basicVehicleStatus": {"extendedData1": 50}, "statusTime": 1_798_099_509,
            "onlineStatus": 1,
        });
        let raw = VehicleStatusCacheResp::from_json(&raw).unwrap();
        let read = CachedVehicleStatus::new(&raw, &VehicleProfile::DEFAULT);
        assert_eq!(read.online, Some(true));
        assert_eq!(read.status.soc_percent, Some(50.0));
        assert_eq!(read.status.reported_at_s, Some(1_798_099_509));
    }

    #[test]
    fn a_vehicle_needs_a_vin() {
        let list = VehicleListResp::from_json(&json!({"vinList": [
            {"vin": "TESTVN00000012345", "series": "MIS3E ", "modelYear": "2019",
             "modelName": "MGS6 EV", "brandName": "", "isActivate": true},
            {"series": "EH32 S"},
            {"vin": " "},
            {"vin": "TESTVN00000067890", "modelYear": "2023"},
        ]}))
        .unwrap();
        let cars = Vehicle::all(&list);
        assert_eq!(cars.len(), 2);
        assert_eq!(cars[0].profile().name, "MGS6 EV");
        assert_eq!(cars[0].model_year.as_deref(), Some("2025"));
        assert_eq!(cars[0].brand, None);
        assert_eq!(cars[1].model_year.as_deref(), Some("2023"));
        assert_eq!(cars[1].profile(), &VehicleProfile::DEFAULT);
        assert!(!format!("{cars:?}").contains("TESTVN"));
    }
}
