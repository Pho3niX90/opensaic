//! The wire protocol of SAIC's iSMART overseas API, used by the MG and MAXUS apps, with no
//! I/O.
//!
//! This crate builds the exact requests the reference client sends, reads the answers, and
//! turns a car's telemetry into typed models.
//!
//! # The pure contract
//!
//! Nothing here opens a socket, reads the clock or draws a random number. Timestamps, device
//! ids and credentials are always arguments, so the same call always gives the same bytes.
//!
//! # The OAuth client
//!
//! A sign-in needs an OAuth client id and secret. They are not in this crate. Callers build
//! [`keys::OAuthClientCredentials`] from their own values.
//!
//! # Example
//!
//! ```
//! use opensaic_protocol::models::VehicleStatus;
//! use opensaic_protocol::profiles::VehicleProfile;
//! use opensaic_protocol::requests::Session;
//! use opensaic_protocol::responses::{EventId, EventPoll, VehicleStatusResp, decode_event};
//! use opensaic_protocol::{SaicRegion, Secret, WireResponse};
//!
//! let token = Secret::from("the session token");
//! let session = Session { region: SaicRegion::Eu, token: &token };
//! let event = EventId::start();
//! let request = session.vehicle_status("TESTVN00000012345", &event, 1_798_099_509_123)?;
//! assert_eq!(request.host, "gateway-mg-eu.soimt.com");
//!
//! // Send `request` exactly as it is, then read the answer. While it is `Pending`, build
//! // the request again with the event id it gives.
//! let answer = br#"{"code": 0, "data": {"basicVehicleStatus": {"extendedData1": 64}}}"#;
//! let answer = WireResponse::new(200, vec![], answer.to_vec());
//! let EventPoll::Complete(raw) = decode_event::<VehicleStatusResp>(&answer, &event)? else {
//!     panic!("the car has not answered yet");
//! };
//! let status = VehicleStatus::new(&raw, None, VehicleProfile::for_series("EH32 S"));
//! assert_eq!(status.soc_percent, Some(64.0));
//! # Ok::<(), opensaic_protocol::ProtocolError>(())
//! ```
//!
//! The protocol is ported from
//! [saic-python-client-ng](https://github.com/SAIC-iSmart-API/saic-python-client-ng); see
//! `THIRD-PARTY-NOTICES.md`.

#![forbid(unsafe_code)]

pub mod commands;
pub mod crypto;
pub mod error;
pub mod keys;
pub mod models;
pub mod profiles;
pub mod redact;
pub mod regions;
pub mod requests;
pub mod responses;
pub mod wire;

pub use error::{ProtocolError, Result};
pub use redact::Secret;
pub use regions::SaicRegion;
pub use wire::{Effect, HttpMethod, WireRequest, WireResponse};
