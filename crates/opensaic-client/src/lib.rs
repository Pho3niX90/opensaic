//! An async client for SAIC's iSMART overseas API, used by the MG and MAXUS apps.
//!
//! [`opensaic_protocol`] says what to send and how to read the answer. This crate sends it:
//! over TLS that fails closed, with one session shared by every caller, and it waits for
//! the car to answer.
//!
//! | Module | Holds |
//! |---|---|
//! | [`client`] | [`SaicClient`]: sign-in, sessions, cars, commands |
//! | [`mod@env`] | [`Env`], the only way a client reaches the network or the clock |
//! | [`http`] | HTTP/1.1 that writes a request exactly as it was built |
//! | [`tls`] | Which servers are trusted |
//!
//! # Commands are sent once
//!
//! The first request of a command, with event id `0`, is the command. The later ones carry
//! the id the server gave, and only ask what came of it. So asking again is safe, and
//! sending the first one again is not.
//!
//! When the connection drops or times out after the first byte of a command, or the answer
//! cannot be read, the result is
//! [`ProtocolError::OutcomeUnknown`](opensaic_protocol::ProtocolError::OutcomeUnknown): the
//! car may have acted. The one case in which a command is sent again is when the server
//! turned it away because the session had ended, and then once only. A command that opens
//! the car is not sent again even then.
//!
//! # Example
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use opensaic_client::protocol::commands::Command;
//! use opensaic_client::protocol::Result;
//! use opensaic_client::{LiveEnv, SaicClient, SaicConfig, SaicCredentials};
//!
//! /// `config` holds the region, the account's name and the OAuth client you bring.
//! /// `credentials` gives the password when a sign-in needs it.
//! async fn lock_the_car(
//!     config: SaicConfig,
//!     credentials: Arc<dyn SaicCredentials>,
//! ) -> Result<()> {
//!     let client = SaicClient::new(LiveEnv::default(), config, credentials);
//!     for car in client.list_vehicles().await? {
//!         let car = client.vehicle(&car);
//!         // This one does not wake the car.
//!         let status = car.status_cached().await?.status;
//!         if status.locked == Some(false) {
//!             car.send_command(&Command::LockDoors).await?;
//!         }
//!     }
//!     Ok(())
//! }
//! ```

#![forbid(unsafe_code)]

pub mod client;
pub mod env;
pub mod http;
#[cfg(feature = "testing")]
pub mod testing;
pub mod tls;

pub use client::{
    CommandReceipt, CommandReply, PasswordFuture, RenewalReason, SaicClient, SaicConfig,
    SaicCredentials, SaicSession, SaicVehicle, Username,
};
pub use env::{Env, LiveEnv};
pub use http::{HttpsTransport, Timeouts};
pub use opensaic_protocol as protocol;
pub use tls::Trust;
