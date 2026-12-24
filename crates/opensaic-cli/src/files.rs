//! The caller's files: the OAuth client, and the stored session.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use opensaic_client::{SaicSession, Username};
use opensaic_protocol::keys::OAuthClientCredentials;
use opensaic_protocol::models::Vehicle;
use opensaic_protocol::redact::Hidden;
use opensaic_protocol::{ProtocolError, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

fn bad(what: String) -> ProtocolError {
    ProtocolError::InvalidInput(what)
}

/// Read a JSON file. An error names the file and the place, and never quotes the content.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let shown = path.display();
    let bytes = fs::read(path).map_err(|e| bad(format!("cannot read {shown}: {}", e.kind())))?;
    serde_json::from_slice(&bytes).map_err(|e| {
        bad(format!(
            "{shown} does not have the right form (line {}, column {})",
            e.line(),
            e.column()
        ))
    })
}

/// The OAuth client file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthFile {
    client_id: String,
    client_secret: String,
}

impl OAuthFile {
    pub fn credentials(&self) -> Result<OAuthClientCredentials> {
        OAuthClientCredentials::new(self.client_id.as_str(), self.client_secret.as_str())
    }

    /// Every value that must not be printed.
    pub fn hidden(&self) -> Vec<Hidden> {
        let mut hidden = vec![
            Hidden::exact(&self.client_id),
            Hidden::exact(&self.client_secret),
        ];
        if let Ok(credentials) = self.credentials() {
            let header = credentials.basic_header();
            let encoded = header.expose().trim_start_matches("Basic ");
            hidden.push(Hidden::exact(encoded));
        }
        hidden
    }
}

/// What the account signs in with, as it is stored.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoredUsername {
    Email(String),
    Phone {
        country_code: String,
        number: String,
    },
}

impl StoredUsername {
    pub fn is(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Email(a), Self::Email(b)) => a.eq_ignore_ascii_case(b),
            _ => self == other,
        }
    }

    pub fn hidden(&self) -> Hidden {
        Hidden::exact(match self {
            Self::Email(email) => email,
            Self::Phone { number, .. } => number,
        })
    }
}

impl From<&StoredUsername> for Username {
    fn from(stored: &StoredUsername) -> Self {
        match stored.clone() {
            StoredUsername::Email(email) => Self::Email(email),
            StoredUsername::Phone {
                country_code,
                number,
            } => Self::Phone {
                country_code,
                number,
            },
        }
    }
}

/// A car of the account.
#[derive(Clone, Serialize, Deserialize)]
pub struct KnownCar {
    pub vin: String,
    pub series: String,
}

impl From<&Vehicle> for KnownCar {
    fn from(car: &Vehicle) -> Self {
        Self {
            vin: car.vin.expose().to_owned(),
            series: car.series.clone(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredSession {
    token: String,
    expires_at_ms: i64,
}

impl From<&SaicSession> for StoredSession {
    fn from(session: &SaicSession) -> Self {
        Self {
            token: session.token.expose().to_owned(),
            expires_at_ms: session.expires_at_ms,
        }
    }
}

impl From<&StoredSession> for SaicSession {
    fn from(stored: &StoredSession) -> Self {
        Self {
            token: stored.token.as_str().into(),
            expires_at_ms: stored.expires_at_ms,
        }
    }
}

/// The session file. The password is not in it.
#[derive(Clone, Serialize, Deserialize)]
pub struct SessionFile {
    pub region: String,
    pub username: StoredUsername,
    /// What the account's list of devices shows.
    pub device: String,
    pub cars: Vec<KnownCar>,
    pub session: Option<StoredSession>,
}

impl SessionFile {
    /// Every value that must not be printed.
    pub fn hidden(&self) -> Vec<Hidden> {
        let mut hidden = vec![self.username.hidden(), Hidden::exact(&self.device)];
        hidden.extend(self.cars.iter().map(|car| Hidden::any_case(&car.vin)));
        hidden.extend(self.session.iter().map(|s| Hidden::exact(&s.token)));
        hidden
    }
}

/// The session file, open. Clones share it.
#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    data: Arc<Mutex<SessionFile>>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        Ok(Self::new(path, read_json(path)?))
    }

    pub fn new(path: &Path, data: SessionFile) -> Self {
        Self {
            path: path.to_owned(),
            data: Arc::new(Mutex::new(data)),
        }
    }

    pub fn data(&self) -> SessionFile {
        self.data
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Change the data and write the file. The old file stays whole until the new one is.
    pub fn update(&self, change: impl FnOnce(&mut SessionFile)) -> Result<()> {
        let mut data = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        change(&mut data);
        let text = serde_json::to_vec_pretty(&*data)
            .map_err(|_| bad("the session cannot be written as JSON".into()))?;
        write_private(&self.path, &text).map_err(|e| {
            bad(format!(
                "cannot write {}: {}",
                self.path.display(),
                e.kind()
            ))
        })
    }
}

/// Write a file that only its owner can read, where the system has such a thing.
///
/// It is written beside the old one under a new name, which `create_new` refuses to share
/// with a file or link that is there already, and then takes the old one's place. On
/// Windows it inherits the permissions of its folder.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut name = path.as_os_str().to_owned();
    name.push(format!(
        ".tmp.{}.{nanos}.{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let beside = PathBuf::from(name);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&beside)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let done = written.and_then(|()| fs::rename(&beside, path));
    if done.is_err() {
        let _ = fs::remove_file(&beside);
    }
    done
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_mistyped_field_is_an_error() {
        let read = |value| serde_json::from_value::<OAuthFile>(value);
        assert!(read(json!({"client_id": "a", "client_secret": "b"})).is_ok());
        assert!(read(json!({"client_id": "a", "clientsecret": "b"})).is_err());
        assert!(read(json!({"client_id": "a", "client_secret": "b", "x": 1})).is_err());
        let empty = read(json!({"client_id": "", "client_secret": "b"})).unwrap();
        assert!(empty.credentials().is_err());
    }

    #[test]
    fn the_same_account_in_another_case() {
        let email = |e: &str| StoredUsername::Email(e.into());
        let phone = |code: &str| StoredUsername::Phone {
            country_code: code.into(),
            number: "5550001234".into(),
        };
        assert!(email("A@example.com").is(&email("a@example.com")));
        assert!(!email("a@example.com").is(&email("b@example.com")));
        assert!(phone("49").is(&phone("49")));
        assert!(!phone("49").is(&phone("44")));
        assert!(!phone("49").is(&email("5550001234")));
    }
}
