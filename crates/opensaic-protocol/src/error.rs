//! The one error type of this crate.

use std::fmt;

use crate::redact::ValueMask;

/// The result type of every fallible call in this crate.
pub type Result<T> = std::result::Result<T, ProtocolError>;

/// Words a server wrote.
///
/// A gateway may name the car, the account or a token in its message, so neither
/// `Debug` nor `Display` prints it. Mask it with the values the session holds before
/// showing or logging it.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ServerText(String);

impl ServerText {
    /// Wrap a server's words.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The text with every value `mask` holds masked.
    #[must_use]
    pub fn masked(&self, mask: &ValueMask) -> String {
        mask.hide(&self.0)
    }

    /// The text as the server wrote it. It may name a VIN, an account or a token.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether the server said nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for ServerText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            f.write_str("ServerText(empty)")
        } else {
            f.write_str("ServerText(***)")
        }
    }
}

/// What a server answered with when it refused a call.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Refusal {
    /// The code in the answer, as text. Empty when there was none.
    pub code: String,
    /// The words beside it.
    pub message: ServerText,
}

impl Refusal {
    /// A refusal with its code and words.
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: ServerText::new(message),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.code.is_empty() {
            f.write_str("no code")
        } else {
            write!(f, "code {}", self.code)
        }
    }
}

/// Everything that can go wrong between a caller and the servers.
///
/// `Transport` and `OutcomeUnknown` are only raised by a client. They live here so a
/// client has one error type from end to end.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProtocolError {
    /// The server no longer accepts this session (`401` or `403`, in the answer or as the
    /// HTTP status). It did nothing with the request.
    #[error("the server rejected the session ({0})")]
    SessionExpired(Refusal),
    /// The server could not reach the car (`4`), or the car did not answer in time. It may
    /// be asleep or out of coverage.
    #[error("the car could not be reached ({0})")]
    VehicleUnreachable(Refusal),
    /// The service is not available (`6`).
    #[error("the service is not available ({0})")]
    ServiceUnavailable(Refusal),
    /// The server refused the request because the car is not locked (`8`, with words that
    /// say so). The same command works once the car is locked.
    #[error("the car is not locked ({0})")]
    VehicleNotLocked(Refusal),
    /// The server refused the request for another reason (`8`), which only its words
    /// tell. The usual one is the limit on remote commands, which starting the car with
    /// its key lifts.
    #[error("the server turned the request down ({0})")]
    RequestRejected(Refusal),
    /// The server refused the request with any other code.
    #[error("the server refused the request ({0})")]
    ServerRejected(Refusal),
    /// The answer had an error status and no readable body.
    #[error("the server answered with HTTP {0}")]
    HttpStatus(u16),
    /// The command was sent, and nothing says whether the car acted. Never resend it.
    #[error("the outcome of the command is unknown: {0}")]
    OutcomeUnknown(String),
    /// The server accepted a setting, and the car reports another value: it may not have
    /// the setting.
    #[error("the car did not apply the setting: {0}")]
    NotApplied(String),
    /// The OAuth client credentials this call needs are not usable.
    #[error("OAuth client credentials unavailable: {0}")]
    CredentialsUnavailable(String),
    /// The car does not support this.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// The call never completed.
    #[error("transport failure: {0}")]
    Transport(String),
    /// The answer does not have the shape it should.
    #[error("could not read the answer: {0}")]
    Decode(String),
    /// A caller's value cannot go into a request.
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

impl ProtocolError {
    /// The server's refusal, when there was one.
    #[must_use]
    pub fn refusal(&self) -> Option<&Refusal> {
        match self {
            Self::SessionExpired(r)
            | Self::VehicleUnreachable(r)
            | Self::ServiceUnavailable(r)
            | Self::VehicleNotLocked(r)
            | Self::RequestRejected(r)
            | Self::ServerRejected(r) => Some(r),
            _ => None,
        }
    }

    /// The server's code, when it gave one.
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        self.refusal()
            .map(|r| r.code.as_str())
            .filter(|c| !c.is_empty())
    }

    /// The error for a code that is not success, with the words beside it.
    #[must_use]
    pub fn from_refusal(refusal: Refusal) -> Self {
        match refusal.code.as_str() {
            "401" | "403" => Self::SessionExpired(refusal),
            "4" => Self::VehicleUnreachable(refusal),
            "6" => Self::ServiceUnavailable(refusal),
            "8" if refusal
                .message
                .expose()
                .to_lowercase()
                .contains("not locked") =>
            {
                Self::VehicleNotLocked(refusal)
            }
            "8" => Self::RequestRejected(refusal),
            _ => Self::ServerRejected(refusal),
        }
    }

    pub(crate) fn input(what: impl Into<String>) -> Self {
        Self::InvalidInput(what.into())
    }

    pub(crate) fn decode(what: impl Into<String>) -> Self {
        Self::Decode(what.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::Hidden;

    #[test]
    fn a_servers_words_are_only_shown_on_request() {
        let error = ProtocolError::from_refusal(Refusal::new("8", "Vehicle X-SYNTHETIC-1 busy"));
        assert_eq!(
            error.to_string(),
            "the server turned the request down (code 8)"
        );
        assert!(!format!("{error:?}").contains("SYNTHETIC"));
        assert_eq!(error.code(), Some("8"));
        let words = &error.refusal().unwrap().message;
        assert!(words.expose().contains("SYNTHETIC"));
        let mask = ValueMask::new([Hidden::exact("X-SYNTHETIC-1")]);
        assert_eq!(words.masked(&mask), "Vehicle X*XXXXXXXXX*X busy");
        assert_eq!(format!("{:?}", ServerText::default()), "ServerText(empty)");
    }

    #[test]
    fn an_error_without_a_refusal_has_no_code() {
        assert_eq!(ProtocolError::HttpStatus(502).code(), None);
        let odd = ProtocolError::from_refusal(Refusal::new("", "odd"));
        assert_eq!(odd.code(), None);
        assert_eq!(odd.to_string(), "the server refused the request (no code)");
    }
}
