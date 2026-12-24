//! The shapes of the answers, field by field (`schema.py`).
//!
//! Every reading is optional, as cars leave out what they do not have. A value of the wrong
//! type counts as missing, and fields this crate does not know are ignored. The numbers are
//! raw: [`crate::models`] turns them into units and drops the fillers.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Number, Value};

use crate::error::{ProtocolError, Result};
use crate::redact::Secret;

/// Something read from one JSON value.
trait Item: Sized {
    fn read(value: &Value) -> Option<Self>;
    fn write(&self) -> Value;
}

impl Item for i64 {
    /// A whole number, also when it is written as a decimal or as text.
    fn read(value: &Value) -> Option<Self> {
        match value {
            Value::Number(n) => n.as_i64().or_else(|| {
                let f = n
                    .as_f64()
                    .filter(|f| f.fract() == 0.0 && f.abs() < 9.0e15)?;
                #[allow(clippy::cast_possible_truncation)]
                Some(f as i64)
            }),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    fn write(&self) -> Value {
        Value::Number(Number::from(*self))
    }
}

impl Item for bool {
    fn read(value: &Value) -> Option<Self> {
        value.as_bool()
    }

    fn write(&self) -> Value {
        Value::Bool(*self)
    }
}

impl Item for String {
    fn read(value: &Value) -> Option<Self> {
        value.as_str().map(ToOwned::to_owned)
    }

    fn write(&self) -> Value {
        Value::String(self.clone())
    }
}

impl Item for Secret {
    fn read(value: &Value) -> Option<Self> {
        match value {
            Value::String(s) => Some(Self::from(s.as_str())),
            Value::Number(n) => Some(Self::new(n.to_string())),
            _ => None,
        }
    }

    fn write(&self) -> Value {
        Value::String(self.expose().to_owned())
    }
}

impl Item for Value {
    fn read(value: &Value) -> Option<Self> {
        Some(value.clone())
    }

    fn write(&self) -> Value {
        self.clone()
    }
}

/// A value some servers send as text and others as a number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextOrNumber {
    /// Text, which is base64 where the field holds bytes.
    Text(String),
    /// A number.
    Number(i64),
}

impl TextOrNumber {
    /// The bytes behind the value: base64 undone, or the number in as few bytes as it takes.
    /// Zero takes none.
    #[must_use]
    pub fn bytes(&self) -> Option<Vec<u8>> {
        match self {
            Self::Text(text) => STANDARD.decode(text).ok(),
            Self::Number(n) => {
                let all = u64::try_from(*n).ok()?.to_be_bytes();
                Some(all.into_iter().skip_while(|b| *b == 0).collect())
            }
        }
    }
}

impl Item for TextOrNumber {
    fn read(value: &Value) -> Option<Self> {
        match value {
            Value::String(s) => Some(Self::Text(s.clone())),
            Value::Number(n) => n.as_i64().map(Self::Number),
            _ => None,
        }
    }

    fn write(&self) -> Value {
        match self {
            Self::Text(s) => s.write(),
            Self::Number(n) => n.write(),
        }
    }
}

/// A field that may be missing.
trait Field: Sized {
    fn read_field(value: Option<&Value>) -> Self;
    fn write_field(&self) -> Value;
}

impl<T: Item> Field for Option<T> {
    fn read_field(value: Option<&Value>) -> Self {
        value.and_then(T::read)
    }

    fn write_field(&self) -> Value {
        self.as_ref().map_or(Value::Null, T::write)
    }
}

impl<T: Item> Field for Vec<T> {
    fn read_field(value: Option<&Value>) -> Self {
        let items = value.and_then(Value::as_array);
        items.map_or_else(Vec::new, |items| items.iter().filter_map(T::read).collect())
    }

    fn write_field(&self) -> Value {
        Value::Array(self.iter().map(T::write).collect())
    }
}

/// An answer's data.
pub trait Record: Sized {
    /// Read the data. `None` when it is not a JSON object.
    fn from_json(value: &Value) -> Option<Self>;

    /// The data under its names on the wire, with missing fields as null.
    ///
    /// Nothing is masked. Put it through [`crate::redact::redact`] before showing it.
    fn to_json(&self) -> Value;
}

macro_rules! record {
    ($(#[$doc:meta])* $name:ident { $($field:ident: $kind:ty = $wire:literal,)* }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Default, PartialEq)]
        #[allow(missing_docs)]
        pub struct $name {
            $(pub $field: $kind,)*
        }

        impl Item for $name {
            fn read(value: &Value) -> Option<Self> {
                let map = value.as_object()?;
                Some(Self { $($field: Field::read_field(map.get($wire)),)* })
            }

            fn write(&self) -> Value {
                let mut map = Map::new();
                $(map.insert($wire.into(), self.$field.write_field());)*
                Value::Object(map)
            }
        }

        impl Record for $name {
            fn from_json(value: &Value) -> Option<Self> {
                Self::read(value)
            }

            fn to_json(&self) -> Value {
                self.write()
            }
        }
    };
}

/// A place, in millionths of a degree and metres. `Debug` does not say where.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Position {
    pub altitude: Option<i64>,
    pub latitude: Option<i64>,
    pub longitude: Option<i64>,
}

impl fmt::Debug for Position {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Position(***)")
    }
}

impl Item for Position {
    fn read(value: &Value) -> Option<Self> {
        let map = value.as_object()?;
        let field = |name| Field::read_field(map.get(name));
        Some(Self {
            altitude: field("altitude"),
            latitude: field("latitude"),
            longitude: field("longitude"),
        })
    }

    fn write(&self) -> Value {
        let mut map = Map::new();
        for (name, value) in [
            ("altitude", self.altitude),
            ("latitude", self.latitude),
            ("longitude", self.longitude),
        ] {
            map.insert(name.into(), value.write_field());
        }
        Value::Object(map)
    }
}

record! {
    /// More about a signed-in account.
    LoginDetail {
        language_type: Option<String> = "languageType",
    }
}

record! {
    /// The answer to a sign-in. [`LoginResp::session`] takes the parts a client needs.
    LoginResp {
        access_token: Option<Secret> = "access_token",
        account: Option<Secret> = "account",
        avatar: Option<Secret> = "avatar",
        client_id: Option<Secret> = "client_id",
        dept_id: Option<String> = "dept_id",
        detail: Option<LoginDetail> = "detail",
        expires_in: Option<i64> = "expires_in",
        jti: Option<Secret> = "jti",
        language_type: Option<String> = "languageType",
        license: Option<Secret> = "license",
        oauth_id: Option<Secret> = "oauth_id",
        post_id: Option<String> = "post_id",
        refresh_token: Option<Secret> = "refresh_token",
        role_id: Option<String> = "role_id",
        role_name: Option<String> = "role_name",
        scope: Option<String> = "scope",
        tenant_id: Option<String> = "tenant_id",
        token_type: Option<String> = "token_type",
        user_id: Option<Secret> = "user_id",
        user_name: Option<Secret> = "user_name",
    }
}

record! {
    /// Where the car is, and how it moves.
    WayPoint {
        hdop: Option<i64> = "hdop",
        heading: Option<i64> = "heading",
        position: Option<Position> = "position",
        satellites: Option<i64> = "satellites",
        speed: Option<i64> = "speed",
    }
}

record! {
    /// A position, and how good the fix was.
    GpsPosition {
        gps_status: Option<i64> = "gpsStatus",
        time_stamp: Option<i64> = "timeStamp",
        way_point: Option<WayPoint> = "wayPoint",
    }
}

record! {
    /// Someone the owner shares the car with.
    SubAccount {
        authorization_card_type: Option<i64> = "authorizationCardType",
        bt_key_status: Option<i64> = "btKeyStatus",
        location_authorization: Option<i64> = "locationAuthorization",
        model_name: Option<String> = "modelName",
        operation_type: Option<i64> = "operationType",
        status: Option<i64> = "status",
        subaccount_id: Option<i64> = "subaccountId",
        subscriber_id: Option<i64> = "subscriberId",
        user_account: Option<Secret> = "userAccount",
        user_name: Option<Secret> = "userName",
        validity_end_time: Option<i64> = "validityEndTime",
        validity_start_time: Option<i64> = "validityStartTime",
        vin: Option<Secret> = "vin",
    }
}

record! {
    /// One feature code of a car.
    VehicleModelConfiguration {
        item_code: Option<String> = "itemCode",
        item_name: Option<String> = "itemName",
        item_value: Option<String> = "itemValue",
    }
}

record! {
    /// One car of the account.
    VinInfo {
        bind_time: Option<i64> = "bindTime",
        brand_name: Option<String> = "brandName",
        color_name: Option<String> = "colorName",
        is_activate: Option<bool> = "isActivate",
        is_current_vehicle: Option<bool> = "isCurrentVehicle",
        is_subaccount: Option<bool> = "isSubaccount",
        model_name: Option<String> = "modelName",
        model_year: Option<String> = "modelYear",
        name: Option<Secret> = "name",
        series: Option<String> = "series",
        vin: Option<Secret> = "vin",
        sub_account_list: Vec<SubAccount> = "subAccountList",
        vehicle_model_configuration: Vec<VehicleModelConfiguration> = "vehicleModelConfiguration",
    }
}

record! {
    /// The account's cars.
    VehicleListResp {
        vin_list: Vec<VinInfo> = "vinList",
    }
}

record! {
    /// The car's readings, as raw numbers.
    BasicVehicleStatus {
        battery_voltage: Option<i64> = "batteryVoltage",
        bonnet_status: Option<i64> = "bonnetStatus",
        boot_status: Option<i64> = "bootStatus",
        can_bus_active: Option<i64> = "canBusActive",
        clstr_dspd_fuel_lvl_sgmt: Option<i64> = "clstrDspdFuelLvlSgmt",
        current_journey_id: Option<i64> = "currentJourneyId",
        current_journey_distance: Option<i64> = "currentJourneyDistance",
        dipped_beam_status: Option<i64> = "dippedBeamStatus",
        driver_door: Option<i64> = "driverDoor",
        driver_window: Option<i64> = "driverWindow",
        engine_status: Option<i64> = "engineStatus",
        extended_data1: Option<i64> = "extendedData1",
        extended_data2: Option<i64> = "extendedData2",
        exterior_temperature: Option<i64> = "exteriorTemperature",
        front_left_seat_heat_level: Option<i64> = "frontLeftSeatHeatLevel",
        front_left_tyre_pressure: Option<i64> = "frontLeftTyrePressure",
        front_right_seat_heat_level: Option<i64> = "frontRightSeatHeatLevel",
        front_right_tyre_pressure: Option<i64> = "frontRightTyrePressure",
        fuel_level_prc: Option<i64> = "fuelLevelPrc",
        fuel_range: Option<i64> = "fuelRange",
        fuel_range_elec: Option<i64> = "fuelRangeElec",
        hand_brake: Option<i64> = "handBrake",
        interior_temperature: Option<i64> = "interiorTemperature",
        last_key_seen: Option<i64> = "lastKeySeen",
        lock_status: Option<i64> = "lockStatus",
        main_beam_status: Option<i64> = "mainBeamStatus",
        mileage: Option<i64> = "mileage",
        passenger_door: Option<i64> = "passengerDoor",
        passenger_window: Option<i64> = "passengerWindow",
        power_mode: Option<i64> = "powerMode",
        rear_left_door: Option<i64> = "rearLeftDoor",
        rear_left_tyre_pressure: Option<i64> = "rearLeftTyrePressure",
        rear_left_window: Option<i64> = "rearLeftWindow",
        rear_right_door: Option<i64> = "rearRightDoor",
        rear_right_tyre_pressure: Option<i64> = "rearRightTyrePressure",
        rear_right_window: Option<i64> = "rearRightWindow",
        remote_climate_status: Option<i64> = "remoteClimateStatus",
        rmt_htd_rr_wnd_st: Option<i64> = "rmtHtdRrWndSt",
        second_row_left_seat_heat_level: Option<i64> = "secondRowLeftSeatHeatLevel",
        second_row_right_seat_heat_level: Option<i64> = "secondRowRightSeatHeatLevel",
        side_light_status: Option<i64> = "sideLightStatus",
        steering_heat_level: Option<i64> = "steeringHeatLevel",
        steering_wheel_heat_failure_reason: Option<i64> = "steeringWheelHeatFailureReason",
        sunroof_status: Option<i64> = "sunroofStatus",
        time_of_last_canbus_activity: Option<i64> = "timeOfLastCANBUSActivity",
        veh_elec_rng_dsp: Option<i64> = "vehElecRngDsp",
        vehicle_alarm_status: Option<i64> = "vehicleAlarmStatus",
        wheel_tyre_monitor_status: Option<i64> = "wheelTyreMonitorStatus",
    }
}

record! {
    /// The car's alerts.
    ExtendedVehicleStatus {
        alert_data_sum: Vec<Value> = "alertDataSum",
    }
}

record! {
    /// The status the car itself reported.
    VehicleStatusResp {
        basic_vehicle_status: Option<BasicVehicleStatus> = "basicVehicleStatus",
        extended_vehicle_status: Option<ExtendedVehicleStatus> = "extendedVehicleStatus",
        gps_position: Option<GpsPosition> = "gpsPosition",
        status_time: Option<i64> = "statusTime",
    }
}

record! {
    /// The last status the server stored. It has fewer readings than a live one.
    ///
    /// `online_status` is reported to stay at 1 while the car sleeps, so it does not say
    /// whether the car is awake.
    VehicleStatusCacheResp {
        basic_vehicle_status: Option<BasicVehicleStatus> = "basicVehicleStatus",
        gps_position: Option<GpsPosition> = "gpsPosition",
        status_time: Option<i64> = "statusTime",
        online_status: Option<i64> = "onlineStatus",
    }
}

record! {
    /// The answer to a remote command.
    VehicleControlResp {
        basic_vehicle_status: Option<BasicVehicleStatus> = "basicVehicleStatus",
        failure_type: Option<i64> = "failureType",
        gps_position: Option<GpsPosition> = "gpsPosition",
        rvc_req_sts: Option<TextOrNumber> = "rvcReqSts",
        rvc_req_type: Option<TextOrNumber> = "rvcReqType",
    }
}

record! {
    /// The battery's and charger's own readings, as raw numbers.
    ChrgMgmtData {
        bms_adp_pub_chrg_sttn_dsp_cmd: Option<i64> = "bmsAdpPubChrgSttnDspCmd",
        bms_altng_chrg_crnt_dsp_cmd: Option<i64> = "bmsAltngChrgCrntDspCmd",
        bms_chrg_ctrl_dsp_cmd: Option<i64> = "bmsChrgCtrlDspCmd",
        bms_chrg_otpt_crnt_req: Option<i64> = "bmsChrgOtptCrntReq",
        bms_chrg_otpt_crnt_req_v: Option<i64> = "bmsChrgOtptCrntReqV",
        bms_chrg_sp_rsn: Option<i64> = "bmsChrgSpRsn",
        bms_chrg_sts: Option<i64> = "bmsChrgSts",
        bms_ds_chrg_sp_rsn: Option<i64> = "bmsDsChrgSpRsn",
        bms_estd_elec_rng: Option<i64> = "bmsEstdElecRng",
        bms_on_bd_chrg_trgt_soc_dsp_cmd: Option<i64> = "bmsOnBdChrgTrgtSOCDspCmd",
        bms_pack_crnt: Option<i64> = "bmsPackCrnt",
        bms_pack_crnt_v: Option<i64> = "bmsPackCrntV",
        bms_pack_soc_dsp: Option<i64> = "bmsPackSOCDsp",
        bms_pack_vol: Option<i64> = "bmsPackVol",
        bms_ptc_heat_req_dsp_cmd: Option<i64> = "bmsPTCHeatReqDspCmd",
        bms_ptc_heat_resp: Option<i64> = "bmsPTCHeatResp",
        bms_ptc_heat_sp_rsn: Option<i64> = "bmsPTCHeatSpRsn",
        bms_reser_ctrl_dsp_cmd: Option<i64> = "bmsReserCtrlDspCmd",
        bms_reser_sp_hour_dsp_cmd: Option<i64> = "bmsReserSpHourDspCmd",
        bms_reser_sp_mintue_dsp_cmd: Option<i64> = "bmsReserSpMintueDspCmd",
        bms_reser_st_hour_dsp_cmd: Option<i64> = "bmsReserStHourDspCmd",
        bms_reser_st_mintue_dsp_cmd: Option<i64> = "bmsReserStMintueDspCmd",
        ccu_elecc_lck_ctrl_dsp_cmd: Option<i64> = "ccuEleccLckCtrlDspCmd",
        ccu_off_bd_chrgr_plug_on: Option<i64> = "ccuOffBdChrgrPlugOn",
        ccu_onbd_chrgr_plug_on: Option<i64> = "ccuOnbdChrgrPlugOn",
        chrgng_added_elec_rng: Option<i64> = "chrgngAddedElecRng",
        chrgng_added_elec_rng_v: Option<i64> = "chrgngAddedElecRngV",
        chrgng_door_open_cnd: Option<i64> = "chrgngDoorOpenCnd",
        chrgng_door_pos_sts: Option<i64> = "chrgngDoorPosSts",
        chrgng_rmnng_time: Option<i64> = "chrgngRmnngTime",
        chrgng_rmnng_time_v: Option<i64> = "chrgngRmnngTimeV",
        chrgng_spdng_time: Option<i64> = "chrgngSpdngTime",
        chrgng_spdng_time_v: Option<i64> = "chrgngSpdngTimeV",
        clstr_elec_rng_to_ept: Option<i64> = "clstrElecRngToEPT",
        dis_chrgng_rmnng_time: Option<i64> = "disChrgngRmnngTime",
        dis_chrgng_rmnng_time_v: Option<i64> = "disChrgngRmnngTimeV",
        imcu_chrgng_estd_elec_rng: Option<i64> = "imcuChrgngEstdElecRng",
        imcu_chrgng_estd_elec_rng_v: Option<i64> = "imcuChrgngEstdElecRngV",
        imcu_dschrgng_estd_elec_rng: Option<i64> = "imcuDschrgngEstdElecRng",
        imcu_dschrgng_estd_elec_rng_v: Option<i64> = "imcuDschrgngEstdElecRngV",
        imcu_veh_elec_rng: Option<i64> = "imcuVehElecRng",
        imcu_veh_elec_rng_v: Option<i64> = "imcuVehElecRngV",
        on_bd_chrgr_altr_crnt_inpt_crnt: Option<i64> = "onBdChrgrAltrCrntInptCrnt",
        on_bd_chrgr_altr_crnt_inpt_vol: Option<i64> = "onBdChrgrAltrCrntInptVol",
    }
}

record! {
    /// The charging session, as raw numbers.
    RvsChargeStatus {
        charging_duration: Option<i64> = "chargingDuration",
        charging_electricity_phase: Option<i64> = "chargingElectricityPhase",
        charging_gun_state: Option<i64> = "chargingGunState",
        charging_pile_id: Option<String> = "chargingPileID",
        charging_pile_supplier: Option<String> = "chargingPileSupplier",
        charging_type: Option<i64> = "chargingType",
        end_time: Option<i64> = "endTime",
        extended_data1: Option<i64> = "extendedData1",
        extended_data2: Option<i64> = "extendedData2",
        extended_data3: Option<String> = "extendedData3",
        extended_data4: Option<String> = "extendedData4",
        fota_lowest_voltage: Option<i64> = "fotaLowestVoltage",
        fuel_range_elec: Option<i64> = "fuelRangeElec",
        last_charge_ending_power: Option<i64> = "lastChargeEndingPower",
        mileage: Option<i64> = "mileage",
        mileage_of_day: Option<i64> = "mileageOfDay",
        mileage_since_last_charge: Option<i64> = "mileageSinceLastCharge",
        power_usage_of_day: Option<i64> = "powerUsageOfDay",
        power_usage_since_last_charge: Option<i64> = "powerUsageSinceLastCharge",
        realtime_power: Option<i64> = "realtimePower",
        start_time: Option<i64> = "startTime",
        static_energy_consumption: Option<i64> = "staticEnergyConsumption",
        total_battery_capacity: Option<i64> = "totalBatteryCapacity",
        working_current: Option<i64> = "workingCurrent",
        working_voltage: Option<i64> = "workingVoltage",
    }
}

record! {
    /// Everything about charging.
    ChrgMgmtDataResp {
        chrg_mgmt_data: Option<ChrgMgmtData> = "chrgMgmtData",
        rvs_charge_status: Option<RvsChargeStatus> = "rvsChargeStatus",
    }
}

record! {
    /// The charging session as the older endpoint gives it.
    ChargingStatus {
        charging_current: Option<i64> = "chargingCurrent",
        charging_duration: Option<i64> = "chargingDuration",
        charging_electricity_phase: Option<i64> = "chargingElectricityPhase",
        charging_gun_state: Option<i64> = "chargingGunState",
        charging_pile_id: Option<String> = "chargingPileID",
        charging_pile_supplier: Option<String> = "chargingPileSupplier",
        charging_state: Option<i64> = "chargingState",
        charging_time_level_prc: Option<i64> = "chargingTimeLevelPrc",
        charging_type: Option<i64> = "chargingType",
        charging_voltage: Option<i64> = "chargingVoltage",
        end_time: Option<i64> = "endTime",
        fota_lowest_voltage: Option<i64> = "fotaLowestVoltage",
        fuel_range_elec: Option<i64> = "fuelRangeElec",
        last_charge_ending_power: Option<i64> = "lastChargeEndingPower",
        mileage: Option<i64> = "mileage",
        mileage_of_day: Option<i64> = "mileageOfDay",
        mileage_since_last_charge: Option<i64> = "mileageSinceLastCharge",
        power_level_prc: Option<i64> = "powerLevelPrc",
        power_usage_of_day: Option<i64> = "powerUsageOfDay",
        power_usage_since_last_charge: Option<i64> = "powerUsageSinceLastCharge",
        realtime_power: Option<i64> = "realtimePower",
        start_time: Option<i64> = "startTime",
        static_energy_consumption: Option<i64> = "staticEnergyConsumption",
        total_battery_capacity: Option<i64> = "totalBatteryCapacity",
        working_current: Option<i64> = "workingCurrent",
        working_voltage: Option<i64> = "workingVoltage",
    }
}

record! {
    /// The answer of the older charging endpoint.
    ChargeStatusResp {
        charging_status: Option<ChargingStatus> = "chargingStatus",
        gps_position: Option<GpsPosition> = "gpsPosition",
        status_time: Option<i64> = "statusTime",
    }
}

record! {
    /// The answer to a charging or port-lock command.
    ChargingControlResp {
        bms_adp_pub_chrg_sttn_dsp_cmd: Option<i64> = "bmsAdpPubChrgSttnDspCmd",
        bms_altng_chrg_crnt_dsp_cmd: Option<i64> = "bmsAltngChrgCrntDspCmd",
        bms_altng_chrg_crnt_resp: Option<i64> = "bmsAltngChrgCrntResp",
        bms_chrg_ctrl_dsp_cmd: Option<i64> = "bmsChrgCtrlDspCmd",
        bms_chrg_otpt_crnt_req: Option<i64> = "bmsChrgOtptCrntReq",
        bms_chrg_otpt_crnt_req_v: Option<i64> = "bmsChrgOtptCrntReqV",
        bms_chrg_sp_rsn: Option<i64> = "bmsChrgSpRsn",
        bms_chrg_sts: Option<i64> = "bmsChrgSts",
        bms_chrg_trgt_soc_resp: Option<i64> = "bmsChrgTrgtSOCResp",
        bms_ds_chrg_ctrl_dsp_cmd: Option<i64> = "bmsDsChrgCtrlDspCmd",
        bms_ds_chrg_ctrl_resp: Option<i64> = "bmsDsChrgCtrlResp",
        bms_ds_chrg_sp_rsn: Option<i64> = "bmsDsChrgSpRsn",
        bms_estd_elec_rng: Option<i64> = "bmsEstdElecRng",
        bms_on_bd_chrg_trgt_soc_dsp_cmd: Option<i64> = "bmsOnBdChrgTrgtSOCDspCmd",
        bms_ptc_heat_req_dsp_cmd: Option<i64> = "bmsPTCHeatReqDspCmd",
        bms_ptc_heat_resp: Option<i64> = "bmsPTCHeatResp",
        bms_ptc_heat_sp_rsn: Option<i64> = "bmsPTCHeatSpRsn",
        bms_pack_crnt: Option<i64> = "bmsPackCrnt",
        bms_pack_crnt_v: Option<i64> = "bmsPackCrntV",
        bms_pack_soc_dsp: Option<i64> = "bmsPackSOCDsp",
        bms_pack_vol: Option<i64> = "bmsPackVol",
        bms_reser_chrg_ctrl_resp: Option<i64> = "bmsReserChrgCtrlResp",
        bms_reser_ctrl_dsp_cmd: Option<i64> = "bmsReserCtrlDspCmd",
        bms_reser_sp_hour_dsp_cmd: Option<i64> = "bmsReserSpHourDspCmd",
        bms_reser_sp_mintue_dsp_cmd: Option<i64> = "bmsReserSpMintueDspCmd",
        bms_reser_st_hour_dsp_cmd: Option<i64> = "bmsReserStHourDspCmd",
        bms_reser_st_mintue_dsp_cmd: Option<i64> = "bmsReserStMintueDspCmd",
        ccu_elecc_lck_ctrl_dsp_cmd: Option<i64> = "ccuEleccLckCtrlDspCmd",
        ccu_elecc_lck_ctrl_resp: Option<i64> = "ccuEleccLckCtrlResp",
        ccu_off_bd_chrgr_plug_on: Option<i64> = "ccuOffBdChrgrPlugOn",
        ccu_onbd_chrgr_plug_on: Option<i64> = "ccuOnbdChrgrPlugOn",
        chrg_ctrl_dsp_cmd: Option<i64> = "chrgCtrlDspCmd",
        chrg_ctrl_resp: Option<i64> = "chrgCtrlResp",
        chrgng_added_elec_rng: Option<i64> = "chrgngAddedElecRng",
        chrgng_added_elec_rng_v: Option<i64> = "chrgngAddedElecRngV",
        chrgng_door_open_cnd: Option<i64> = "chrgngDoorOpenCnd",
        chrgng_door_pos_sts: Option<i64> = "chrgngDoorPosSts",
        chrgng_rmnng_time: Option<i64> = "chrgngRmnngTime",
        chrgng_rmnng_time_v: Option<i64> = "chrgngRmnngTimeV",
        chrgng_spdng_time: Option<i64> = "chrgngSpdngTime",
        chrgng_spdng_time_v: Option<i64> = "chrgngSpdngTimeV",
        clstr_elec_rng_to_ept: Option<i64> = "clstrElecRngToEPT",
        dis_chrgng_rmnng_time: Option<i64> = "disChrgngRmnngTime",
        dis_chrgng_rmnng_time_v: Option<i64> = "disChrgngRmnngTimeV",
        imcu_chrgng_estd_elec_rng: Option<i64> = "imcuChrgngEstdElecRng",
        imcu_chrgng_estd_elec_rng_v: Option<i64> = "imcuChrgngEstdElecRngV",
        imcu_dschrg_trgt_soc_dsp_cmd: Option<i64> = "imcuDschrgTrgtSOCDspCmd",
        imcu_dschrg_trgt_soc_resp: Option<i64> = "imcuDschrgTrgtSOCResp",
        imcu_dschrgng_estd_elec_rng: Option<i64> = "imcuDschrgngEstdElecRng",
        imcu_dschrgng_estd_elec_rng_v: Option<i64> = "imcuDschrgngEstdElecRngV",
        imcu_veh_elec_rng: Option<i64> = "imcuVehElecRng",
        imcu_veh_elec_rng_v: Option<i64> = "imcuVehElecRngV",
        on_bd_chrgr_altr_crnt_inpt_crnt: Option<i64> = "onBdChrgrAltrCrntInptCrnt",
        on_bd_chrgr_altr_crnt_inpt_vol: Option<i64> = "onBdChrgrAltrCrntInptVol",
        rvc_req_sts: Option<TextOrNumber> = "rvcReqSts",
    }
}

record! {
    /// The answer to a target or current-limit command. It echoes what the car now holds.
    ChargingSettingResp {
        bms_altng_chrg_crnt_dsp_cmd: Option<i64> = "bmsAltngChrgCrntDspCmd",
        bms_altng_chrg_crnt_resp: Option<i64> = "bmsAltngChrgCrntResp",
        bms_chrg_trgt_soc_resp: Option<i64> = "bmsChrgTrgtSOCResp",
        bms_estd_elec_rng: Option<i64> = "bmsEstdElecRng",
        bms_on_bd_chrg_trgt_soc_dsp_cmd: Option<i64> = "bmsOnBdChrgTrgtSOCDspCmd",
        bms_pack_crnt: Option<i64> = "bmsPackCrnt",
        imcu_dschrg_trgt_soc_dsp_cmd: Option<i64> = "imcuDschrgTrgtSOCDspCmd",
        imcu_dschrg_trgt_soc_resp: Option<i64> = "imcuDschrgTrgtSOCResp",
        rvc_req_sts: Option<TextOrNumber> = "rvcReqSts",
    }
}

record! {
    /// The answer to a charging schedule.
    ScheduledChargingResp {
        bms_adp_pub_chrg_sttn_dsp_cmd: Option<i64> = "bmsAdpPubChrgSttnDspCmd",
        bms_reser_chrg_ctrl_resp: Option<i64> = "bmsReserChrgCtrlResp",
        bms_reser_ctrl_dsp_cmd: Option<i64> = "bmsReserCtrlDspCmd",
        bms_reser_sp_hour_dsp_cmd: Option<i64> = "bmsReserSpHourDspCmd",
        bms_reser_sp_mintue_dsp_cmd: Option<i64> = "bmsReserSpMintueDspCmd",
        bms_reser_st_hour_dsp_cmd: Option<i64> = "bmsReserStHourDspCmd",
        bms_reser_st_mintue_dsp_cmd: Option<i64> = "bmsReserStMintueDspCmd",
        rvc_req_sts: Option<TextOrNumber> = "rvcReqSts",
    }
}

record! {
    /// The answer to a battery-heating command.
    ChrgPtcHeatResp {
        ptc_heat_req_dsp_cmd: Option<i64> = "ptcHeatReqDspCmd",
        ptc_heat_resp: Option<i64> = "ptcHeatResp",
        rvc_req_sts: Option<TextOrNumber> = "rvcReqSts",
    }
}

record! {
    /// The battery-heating schedule.
    ScheduledBatteryHeatingResp {
        start_time: Option<i64> = "startTime",
        status: Option<i64> = "status",
    }
}

record! {
    /// One kind of push alarm, and whether it is on.
    AlarmSwitch {
        alarm_type: Option<i64> = "alarmType",
        function_switch: Option<i64> = "functionSwitch",
        alarm_switch: Option<i64> = "alarmSwitch",
    }
}

record! {
    /// The push alarms.
    AlarmSwitchResp {
        alarm_switch_list: Vec<AlarmSwitch> = "alarmSwitchList",
    }
}

record! {
    /// One message of the app's inbox.
    MessageEntity {
        content: Option<String> = "content",
        content_id: Option<String> = "contentId",
        content_id_list: Vec<Value> = "contentIdList",
        create_time: Option<i64> = "createTime",
        message_id: Option<TextOrNumber> = "messageId",
        message_time: Option<String> = "messageTime",
        message_type: Option<String> = "messageType",
        read_status: Option<i64> = "readStatus",
        sender: Option<String> = "sender",
        show_check_button: Option<bool> = "showCheckButton",
        title: Option<String> = "title",
        vin: Option<Secret> = "vin",
    }
}

record! {
    /// A page of messages, or the unread counts.
    MessageResp {
        alarm_number: Option<i64> = "alarmNumber",
        command_number: Option<i64> = "commandNumber",
        messages: Vec<MessageEntity> = "messages",
        news_number: Option<i64> = "newsNumber",
        records_number: Option<i64> = "recordsNumber",
        total_number: Option<i64> = "totalNumber",
    }
}

record! {
    /// The account's time zone.
    UserTimezoneResp {
        timezone: Option<String> = "timezone",
    }
}

impl LoginResp {
    /// The session's token, and how many seconds it lasts. An answer without either is an
    /// error, as it is in the reference.
    pub fn session(&self) -> Result<(Secret, i64)> {
        let token = self.access_token.clone().filter(|t| !t.is_empty());
        let lifetime = self.expires_in.filter(|s| *s > 0);
        token
            .zip(lifetime)
            .ok_or_else(|| ProtocolError::decode("the sign-in gave no session"))
    }
}

impl BasicVehicleStatus {
    /// Whether the car is switched on.
    #[must_use]
    pub fn is_engine_running(&self) -> bool {
        self.engine_status == Some(1)
    }

    /// Whether the car is switched off or its handbrake is on.
    #[must_use]
    pub fn is_parked(&self) -> bool {
        !self.is_engine_running() || self.hand_brake == Some(1)
    }
}

impl ScheduledBatteryHeatingResp {
    /// Whether the schedule is on.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.status == Some(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn odd_values_do_not_fail_an_answer() {
        let read = BasicVehicleStatus::from_json(&json!({
            "mileage": "123", "fuelRange": 12.0, "lockStatus": 1.5, "engineStatus": [1],
            "driverDoor": null, "somethingNew": {},
        }))
        .unwrap();
        assert_eq!(read.mileage, Some(123));
        assert_eq!(read.fuel_range, Some(12));
        assert_eq!(read.lock_status, None);
        assert_eq!(read.engine_status, None);
        assert_eq!(BasicVehicleStatus::from_json(&json!([])), None);
        assert_eq!(BasicVehicleStatus::from_json(&json!(1e300)), None);
    }

    #[test]
    fn what_identifies_someone_does_not_print() {
        let list = VehicleListResp::from_json(&json!({"vinList": [
            {"vin": "TESTVN00000012345", "subAccountList": [{"userName": "Synthetic Name"}]}
        ]}))
        .unwrap();
        let position = Position::read(&json!({"latitude": 51_123_456})).unwrap();
        let login = LoginResp::from_json(&json!({"access_token": "synthetic", "user_id": 77_123}));
        let shown = format!("{list:?} {position:?} {login:?}");
        for hidden in ["12345", "Synthetic", "51123456", "synthetic", "77123"] {
            assert!(!shown.contains(hidden), "{shown}");
        }
    }

    #[test]
    fn a_sign_in_must_give_a_token_and_its_lifetime() {
        let session = |value| LoginResp::from_json(&value).unwrap().session();
        let (token, lifetime) =
            session(json!({"access_token": "synthetic", "expires_in": 60})).unwrap();
        assert_eq!((token.expose(), lifetime), ("synthetic", 60));
        for bad in [
            json!({}),
            json!({"access_token": "", "expires_in": 60}),
            json!({"access_token": "synthetic"}),
            json!({"access_token": "synthetic", "expires_in": 0}),
        ] {
            assert!(session(bad).is_err());
        }
    }

    #[test]
    fn bytes_that_are_not_base64_are_none() {
        assert_eq!(TextOrNumber::Text("*".into()).bytes(), None);
        assert_eq!(TextOrNumber::Number(-1).bytes(), None);
        assert_eq!(TextOrNumber::Number(0).bytes(), Some(vec![]));
        assert_eq!(TextOrNumber::Number(258).bytes(), Some(vec![1, 2]));
    }
}
