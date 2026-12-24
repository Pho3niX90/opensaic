//! What reaches the screen.

use opensaic_protocol::models::{CachedVehicleStatus, VehicleStatus};
use opensaic_protocol::redact::shorten_vin;
use opensaic_protocol::{ProtocolError, Result};
use serde::Serialize;
use serde_json::Value;

pub fn to_json(value: &impl Serialize) -> Result<Value> {
    serde_json::to_value(value)
        .map_err(|_| ProtocolError::Decode("the result cannot be written as JSON".into()))
}

pub fn print(value: &Value) {
    println!("{value:#}");
}

/// A status, without the car's position unless it was asked for.
pub fn status_json(status: &VehicleStatus, show_position: bool) -> Result<Value> {
    let mut value = to_json(status)?;
    if status.gps.is_some() && !show_position {
        value["gps"] = "hidden, see --show-position".into();
    }
    Ok(value)
}

/// The same for a stored status.
pub fn cached_json(cached: &CachedVehicleStatus, show_position: bool) -> Result<Value> {
    let mut value = to_json(cached)?;
    value["status"] = status_json(&cached.status, show_position)?;
    Ok(value)
}

pub fn vin(vin: &str, whole: bool) -> String {
    if whole {
        vin.to_owned()
    } else {
        shorten_vin(vin, vin)
    }
}
