//! Which servers are trusted.
//!
//! SAIC's gateways have ordinary certificates, which must validate against the public roots.
//! Nothing is learned on first use, no check can be switched off, and no failure falls back
//! to a weaker one.

use std::fmt;
use std::sync::Arc;

use opensaic_protocol::{ProtocolError, Result};
use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::{CertificateError, ClientConfig, RootCertStore};

/// The authorities whose certificates are accepted.
#[derive(Clone)]
pub struct Trust {
    config: Arc<ClientConfig>,
}

impl fmt::Debug for Trust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Trust").finish_non_exhaustive()
    }
}

impl Default for Trust {
    fn default() -> Self {
        Self::new()
    }
}

/// Ring, chosen by name so that no feature of another crate can change it.
// Rustls marks it deprecated because it has no post-quantum key exchange. Its other
// provider needs cmake and a C compiler on every target.
#[allow(deprecated)]
pub(crate) fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

impl Trust {
    /// The public roots, as Mozilla ships them.
    ///
    /// # Panics
    ///
    /// Never: ring has the protocol versions this asks for.
    #[must_use]
    pub fn new() -> Self {
        let roots = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
        Self::with_roots(roots).expect("ring speaks TLS 1.2 and 1.3")
    }

    fn with_roots(roots: RootCertStore) -> Result<Self> {
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| ProtocolError::Transport(format!("TLS setup: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // A resumed session would skip the certificate checks.
        config.resumption = Resumption::disabled();
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Trust only this root.
    #[cfg(feature = "testing")]
    pub(crate) fn only_root(der: rustls::pki_types::CertificateDer<'static>) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots
            .add(der)
            .map_err(|_| ProtocolError::InvalidInput("not a root certificate".into()))?;
        Self::with_roots(roots)
    }

    pub(crate) fn config(&self) -> Arc<ClientConfig> {
        self.config.clone()
    }
}

/// Put a failed handshake into words, without repeating anything the server said.
pub(crate) fn handshake_error(host: &str, error: &std::io::Error) -> ProtocolError {
    let tls = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>());
    let what = match tls {
        Some(rustls::Error::InvalidCertificate(why)) => match why {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                "its certificate has expired"
            }
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                "its certificate is not valid yet"
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                "its certificate is for another host"
            }
            CertificateError::UnknownIssuer => "its certificate is not from a public authority",
            CertificateError::BadSignature => "it does not hold the key of its certificate",
            _ => "its certificate is not valid",
        },
        Some(rustls::Error::AlertReceived(alert)) => {
            return ProtocolError::Transport(format!(
                "{host}: it refused the handshake ({alert:?})"
            ));
        }
        Some(_) => "the TLS handshake failed",
        None => "the connection was lost during the TLS handshake",
    };
    ProtocolError::Transport(format!("{host}: {what}"))
}

/// The reason a server gave for ending a connection that was already up.
pub(crate) fn alert(error: &std::io::Error) -> Option<String> {
    match error.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::AlertReceived(alert) => Some(format!("{alert:?}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_handshake_says_why() {
        let said =
            |error: rustls::Error| handshake_error("h", &std::io::Error::other(error)).to_string();
        for (why, words) in [
            (CertificateError::Expired, "expired"),
            (CertificateError::NotValidYet, "not valid yet"),
            (CertificateError::NotValidForName, "another host"),
            (CertificateError::UnknownIssuer, "public authority"),
            (CertificateError::BadSignature, "does not hold the key"),
            (CertificateError::Revoked, "not valid"),
        ] {
            let text = said(rustls::Error::InvalidCertificate(why));
            assert!(text.contains(words), "{text}");
        }
        let alert_received =
            || rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure);
        assert!(said(alert_received()).contains("HandshakeFailure"));
        assert!(said(rustls::Error::DecryptError).contains("handshake failed"));
        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert!(handshake_error("h", &reset).to_string().contains("lost"));

        let ended = alert(&std::io::Error::other(alert_received()));
        assert_eq!(ended.as_deref(), Some("HandshakeFailure"));
        assert_eq!(alert(&reset), None);
        let other = std::io::Error::other(rustls::Error::DecryptError);
        assert_eq!(alert(&other), None);
    }

    #[test]
    fn debug_is_short() {
        assert_eq!(format!("{:?}", Trust::default()), "Trust { .. }");
    }
}
