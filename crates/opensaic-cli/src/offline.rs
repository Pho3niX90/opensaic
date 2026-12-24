//! The commands that never use the network.

use std::path::Path;

use opensaic_client::testing::{self, FakeSaic};
use opensaic_protocol::commands::Command;
use opensaic_protocol::crypto::decrypt_request;
use opensaic_protocol::models::{CachedVehicleStatus, ChargingData, VehicleStatus};
use opensaic_protocol::profiles::VehicleProfile;
use opensaic_protocol::redact::{mask_path, redact};
use opensaic_protocol::requests::Session;
use opensaic_protocol::responses::{ChrgMgmtDataResp, EventId, Record};
use opensaic_protocol::{ProtocolError, Result, Secret, WireRequest};
use serde_json::{Value, json};

use crate::cli::{EncodeCommand, Saved};
use crate::files::read_json;
use crate::output::{cached_json, print, status_json, to_json};

pub async fn self_test() -> Result<()> {
    let checks = testing::self_test().await;
    let mut failed = 0;
    for check in &checks {
        match &check.result {
            Ok(()) => println!("ok      {}", check.name),
            Err(why) => {
                failed += 1;
                println!("FAILED  {}: {why}", check.name);
            }
        }
    }
    println!(
        "{} of {} checks passed",
        checks.len() - failed,
        checks.len()
    );
    if failed == 0 {
        Ok(())
    } else {
        Err(ProtocolError::Decode("the self-test failed".into()))
    }
}

/// The record in a saved answer. A file that holds only the data is taken as it is.
fn record<T: Record>(path: &Path) -> Result<T> {
    let mut saved: Value = read_json(path)?;
    let data = if saved.get("code").is_some() || saved.get("data").is_some() {
        saved.get_mut("data").map(Value::take).unwrap_or_default()
    } else {
        saved
    };
    T::from_json(&data)
        .ok_or_else(|| ProtocolError::Decode("the file holds no answer with data".into()))
}

pub fn inspect_status(saved: &Saved, charging: Option<&Path>, show_position: bool) -> Result<()> {
    let charging = charging.map(record::<ChrgMgmtDataResp>).transpose()?;
    let status = VehicleStatus::new(
        &record(&saved.file)?,
        charging.as_ref(),
        VehicleProfile::for_series(&saved.series),
    );
    print(&status_json(&status, show_position)?);
    Ok(())
}

pub fn inspect_cached(saved: &Saved, show_position: bool) -> Result<()> {
    let profile = VehicleProfile::for_series(&saved.series);
    let cached = CachedVehicleStatus::new(&record(&saved.file)?, profile);
    print(&cached_json(&cached, show_position)?);
    Ok(())
}

pub fn inspect_charging(saved: &Saved) -> Result<()> {
    let profile = VehicleProfile::for_series(&saved.series);
    print(&to_json(&ChargingData::new(
        &record(&saved.file)?,
        profile,
    ))?);
    Ok(())
}

/// Headers whose values say nothing about an account. Any other value is hidden.
const PLAIN_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "app-content-encrypted",
    "app-language-type",
    "app-send-date",
    "content-length",
    "content-type",
    "event-id",
    "host",
    "original-content-type",
    "region",
    "tenant-id",
    "user-agent",
    "user-type",
];

pub fn encode_command(args: &EncodeCommand) -> Result<()> {
    let command = args.command.command();
    let profile = VehicleProfile::for_series(&args.series);
    let encoded = match args.held_target {
        Some(held) if command.needs_held_target() => command.encode_with_target(profile, held),
        _ => command.encode(profile),
    }?;
    // Neither works anywhere.
    let token = Secret::from("example-token");
    let session = Session {
        region: args.region,
        token: &token,
    };
    let request = session.command(FakeSaic::VIN, &encoded, &EventId::start(), 0)?;
    print(&show_request(&request, encoded.path(), &command)?);
    Ok(())
}

/// A request as JSON, decrypted, with every secret and identifier hidden.
fn show_request(request: &WireRequest, path: &str, command: &Command) -> Result<Value> {
    let headers: Vec<Value> = request
        .headers
        .iter()
        .map(|(name, value)| {
            let plain = PLAIN_HEADERS.contains(&name.to_ascii_lowercase().as_str());
            json!(format!("{name}: {}", if plain { value } else { "***" }))
        })
        .collect();
    let sealed = String::from_utf8_lossy(&request.body);
    let body = decrypt_request(path, &request.headers, &sealed)?;
    let body: Value = serde_json::from_str(&body)
        .map_err(|_| ProtocolError::Decode("the request does not hold JSON".into()))?;
    Ok(json!({
        "method": request.method.as_str(),
        "host": request.host,
        "path": mask_path(&request.path_and_query),
        "headers": headers,
        "body_before_encryption": redact(&body),
        "opens_the_car": command.is_opening_action(),
    }))
}
