//! The OAuth client credentials, supplied by the caller.
//!
//! A sign-in names the app with a client id and secret. This crate ships neither: callers
//! bring their own. They cannot be printed or serialised.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::error::{ProtocolError, Result};
pub use crate::redact::Secret;

/// The client id and secret a sign-in is made with.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthClientCredentials {
    client_id: Secret,
    client_secret: Secret,
}

impl OAuthClientCredentials {
    /// Check and keep the credentials. Neither may be empty or hold a control character,
    /// and the id may not hold a colon, which ends it in the header.
    pub fn new(client_id: impl Into<Secret>, client_secret: impl Into<Secret>) -> Result<Self> {
        let made = Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
        };
        for (value, name) in [
            (&made.client_id, "client_id"),
            (&made.client_secret, "client_secret"),
        ] {
            if value.expose().trim().is_empty() {
                return Err(ProtocolError::CredentialsUnavailable(format!(
                    "{name} is empty"
                )));
            }
            if value.expose().chars().any(char::is_control) {
                return Err(ProtocolError::CredentialsUnavailable(format!(
                    "{name} holds a control character"
                )));
            }
        }
        if made.client_id.expose().contains(':') {
            return Err(ProtocolError::CredentialsUnavailable(
                "client_id holds a colon".into(),
            ));
        }
        Ok(made)
    }

    /// The client id.
    #[must_use]
    pub fn client_id(&self) -> &Secret {
        &self.client_id
    }

    /// The client secret.
    #[must_use]
    pub fn client_secret(&self) -> &Secret {
        &self.client_secret
    }

    /// The value of the `Authorization` header of a sign-in.
    #[must_use]
    pub fn basic_header(&self) -> Secret {
        let pair = Secret::new(format!(
            "{}:{}",
            self.client_id.expose(),
            self.client_secret.expose()
        ));
        Secret::new(format!("Basic {}", STANDARD.encode(pair.expose())))
    }
}

impl fmt::Debug for OAuthClientCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OAuthClientCredentials(***)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unusable_credentials_are_refused() {
        for (id, secret) in [
            ("", "test_secret"),
            ("test_client", ""),
            (" ", "test_secret"),
            ("test:client", "test_secret"),
            ("test_client", "test\r\nsecret"),
        ] {
            assert!(matches!(
                OAuthClientCredentials::new(id, secret),
                Err(ProtocolError::CredentialsUnavailable(_))
            ));
        }
    }

    #[test]
    fn credentials_never_print() {
        let made = OAuthClientCredentials::new("test_client", "test_secret").unwrap();
        assert_eq!(format!("{made:?}"), "OAuthClientCredentials(***)");
        assert_eq!(
            made.basic_header().expose(),
            "Basic dGVzdF9jbGllbnQ6dGVzdF9zZWNyZXQ="
        );
        assert_eq!(made.client_id().expose(), "test_client");
        assert_eq!(made.client_secret().expose(), "test_secret");
    }
}
