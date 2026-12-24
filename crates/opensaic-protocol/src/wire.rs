//! A request ready to be written to a socket, and an answer read from one.
//!
//! Header names keep the exact casing and order the reference client uses. Common HTTP
//! libraries lower-case names, so a transport must write a [`WireRequest`] as HTTP/1.1
//! exactly as it stands.

use std::fmt;

use crate::error::{ProtocolError, Result};
use crate::redact::mask_path;

/// The HTTP methods the APIs use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// `GET`
    Get,
    /// `POST`
    Post,
    /// `PUT`
    Put,
}

impl HttpMethod {
    /// The method as it is written on the request line.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a request does at the other end, which decides what a lost answer means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Effect {
    /// Nothing that matters. A lost answer is a transport failure, and the request may be
    /// sent again.
    ///
    /// Asking about an event that was already started is a read as well, even when the
    /// event is a command: only the request with event id `0` starts one.
    Read,
    /// It may move a car or change a setting. Once any of it was sent, a lost answer is
    /// `OutcomeUnknown`, and the request must not be sent again.
    Change,
}

/// A complete HTTPS request to port 443 of `host`.
///
/// `headers` holds every header to send, `Host` and `Content-Length` included, in order.
/// `Debug` prints the shape only: header values and the body carry tokens.
#[derive(Clone, PartialEq, Eq)]
pub struct WireRequest {
    /// The method.
    pub method: HttpMethod,
    /// The host to connect to.
    pub host: String,
    /// The path, with its query.
    pub path_and_query: String,
    /// Every header, in the order and casing to write.
    pub headers: Vec<(String, String)>,
    /// The body, as encrypted.
    pub body: Vec<u8>,
    /// What the request does.
    pub effect: Effect,
}

impl WireRequest {
    /// Build a request, refusing anything that could split or smuggle one.
    pub fn new(
        method: HttpMethod,
        host: impl Into<String>,
        path_and_query: impl Into<String>,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        effect: Effect,
    ) -> Result<Self> {
        let request = Self {
            method,
            host: host.into(),
            path_and_query: path_and_query.into(),
            headers,
            body,
            effect,
        };
        request.validate()?;
        Ok(request)
    }

    /// Check the request again. The fields are public, so a transport calls this before
    /// it writes one.
    pub fn validate(&self) -> Result<()> {
        no_line_break(&self.host, "host")?;
        no_line_break(&self.path_and_query, "request path")?;
        if self.host.is_empty()
            || !self
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(ProtocolError::input("the host is not a host name"));
        }
        if !self.path_and_query.starts_with('/')
            || !self.path_and_query.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(ProtocolError::input(
                "the request path must start with / and hold no spaces or controls",
            ));
        }
        for (name, value) in &self.headers {
            no_line_break(name, "header name")?;
            no_line_break(value, "header value")?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            {
                return Err(ProtocolError::input("illegal character in header name"));
            }
            if value.contains('\0') {
                return Err(ProtocolError::input("illegal NUL in header value"));
            }
        }
        Ok(())
    }

    /// The value of a header, by name in any case.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

impl fmt::Debug for WireRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.path_and_query.split('?').next().unwrap_or_default();
        let names: Vec<&str> = self.headers.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("WireRequest")
            .field("method", &self.method)
            .field("host", &self.host)
            .field("path", &mask_path(path))
            .field("header_names", &names)
            .field("body_len", &self.body.len())
            .field("effect", &self.effect)
            .finish()
    }
}

pub(crate) fn no_line_break(value: &str, what: &str) -> Result<()> {
    if value.contains(['\r', '\n']) {
        return Err(ProtocolError::input(format!("illegal CR/LF in {what}")));
    }
    Ok(())
}

/// An answer: the HTTP status, the headers and the body, with any transfer and content
/// encoding undone. The body may still be encrypted.
///
/// `Debug` prints the shape only, since a body may carry tokens.
#[derive(Clone, PartialEq, Eq)]
pub struct WireResponse {
    /// The HTTP status.
    pub status: u16,
    /// Every header, in the order it arrived. Decryption and event polling read them.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl WireResponse {
    /// An answer with its status, headers and body.
    #[must_use]
    pub fn new(status: u16, headers: Vec<(String, String)>, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers,
            body: body.into(),
        }
    }

    /// The value of a header, by name in any case.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Whether the status is one of the 200s.
    #[must_use]
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

impl fmt::Debug for WireResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("WireResponse")
            .field("status", &self.status)
            .field("header_names", &names)
            .field("body_len", &self.body.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(host: &str, path: &str, name: &str, value: &str) -> Result<WireRequest> {
        WireRequest::new(
            HttpMethod::Get,
            host,
            path,
            vec![(name.into(), value.into())],
            vec![],
            Effect::Read,
        )
    }

    #[test]
    fn line_breaks_are_refused_everywhere() {
        assert!(build("a.example", "/x", "X-Ok", "v").is_ok());
        for bad in ["\r", "\n", "\r\nX: 1"] {
            for made in [
                build(&format!("a.example{bad}"), "/x", "X", "v"),
                build("a.example", &format!("/x{bad}"), "X", "v"),
                build("a.example", "/x", &format!("X{bad}"), "v"),
                build("a.example", "/x", "X", &format!("v{bad}")),
            ] {
                assert!(matches!(made, Err(ProtocolError::InvalidInput(_))));
            }
        }
    }

    #[test]
    fn a_space_in_the_path_or_a_strange_host_is_refused() {
        assert!(build("a.example", "/x y", "X", "v").is_err());
        assert!(build("a.example", "x", "X", "v").is_err());
        assert!(build("a.example/evil", "/x", "X", "v").is_err());
        assert!(build("user@a.example", "/x", "X", "v").is_err());
        assert!(build("a.example", "/x", "X: Y", "v").is_err());
    }

    #[test]
    fn header_casing_and_order_are_kept() {
        let r = WireRequest::new(
            HttpMethod::Post,
            "a.example",
            "/",
            vec![
                ("APP-SEND-DATE".into(), "1".into()),
                ("tenant-id".into(), "2".into()),
            ],
            vec![],
            Effect::Change,
        )
        .unwrap();
        assert_eq!(r.headers[0].0, "APP-SEND-DATE");
        assert_eq!(r.header("app-send-date"), Some("1"));
    }

    #[test]
    fn debug_shows_no_values() {
        let r = WireRequest::new(
            HttpMethod::Get,
            "a.example",
            "/v/TESTVIN0000001234?userId=synthetic-user",
            vec![("Authorization".into(), "synthetic-token".into())],
            b"synthetic-body".to_vec(),
            Effect::Read,
        )
        .unwrap();
        let shown = format!("{r:?}");
        assert!(shown.contains("...1234"));
        for hidden in ["TESTVIN0000001234", "synthetic"] {
            assert!(!shown.contains(hidden), "{shown}");
        }
    }

    #[test]
    fn an_answer_finds_its_headers_and_shows_no_values() {
        let r = WireResponse::new(
            204,
            vec![("Event-Id".into(), "synthetic-7".into())],
            "synthetic",
        );
        assert_eq!(r.header("event-id"), Some("synthetic-7"));
        assert_eq!(r.header("other"), None);
        assert!(r.is_success());
        assert!(!format!("{r:?}").contains("synthetic"));
    }
}
