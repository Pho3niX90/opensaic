//! HTTP/1.1, one request to a connection.
//!
//! The app sends its headers in a mix of cases, such as `APP-SEND-DATE` and `tenant-id`, and
//! common HTTP libraries change that. This writes a [`WireRequest`] exactly as it stands. It
//! adds `Host`, `Connection` and `Content-Length` only where the request has none.
//!
//! A redirect is an error and is never followed, on HTTPS or off it: requests carry a
//! session token, or the sign-in itself, and belong to the host they were made for.

use std::fmt;
use std::io::Read;
use std::time::Duration;

use flate2::read::MultiGzDecoder;
use opensaic_protocol::{Effect, HttpMethod, ProtocolError, Result, WireRequest, WireResponse};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::tls::{Trust, alert, handshake_error};

/// How long each step may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// Finding the host, connecting, and the TLS handshake.
    pub connect: Duration,
    /// From the first byte sent to the last received, for a read.
    pub read: Duration,
    /// The same for a request that changes something. It is longer, as giving up early
    /// leaves the outcome unknown.
    pub control: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(15),
            read: Duration::from_secs(15),
            control: Duration::from_secs(60),
        }
    }
}

const DEFAULT_MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_HEAD: usize = 64 * 1024;
const MAX_LINE: usize = 16 * 1024;

/// Sends requests over TLS.
#[derive(Clone)]
pub struct HttpsTransport {
    trust: Trust,
    timeouts: Timeouts,
    max_body: usize,
    #[cfg(feature = "testing")]
    loopback: Option<std::net::SocketAddr>,
}

impl Default for HttpsTransport {
    fn default() -> Self {
        Self::new(Trust::new())
    }
}

impl fmt::Debug for HttpsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsTransport")
            .field("trust", &self.trust)
            .field("timeouts", &self.timeouts)
            .finish_non_exhaustive()
    }
}

impl HttpsTransport {
    /// A transport that accepts the servers in `trust`.
    #[must_use]
    pub fn new(trust: Trust) -> Self {
        Self {
            trust,
            timeouts: Timeouts::default(),
            max_body: DEFAULT_MAX_BODY,
            #[cfg(feature = "testing")]
            loopback: None,
        }
    }

    /// The same, with other timeouts.
    #[must_use]
    pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// The same, refusing an answer with a longer body. 4 MiB unless set.
    #[must_use]
    pub fn with_max_body(mut self, bytes: usize) -> Self {
        self.max_body = bytes;
        self
    }

    /// Connect here instead, whatever the host. The host is still what the certificate
    /// must name.
    #[cfg(feature = "testing")]
    pub(crate) fn with_loopback(mut self, address: std::net::SocketAddr) -> Self {
        self.loopback = Some(address);
        self
    }

    /// Send a request once and read the answer. See [`crate::Env::send`].
    pub async fn send(&self, request: &WireRequest) -> Result<WireResponse> {
        let head = write_head(request)?;
        let connect = self.connect(&request.host, TlsConnector::from(self.trust.config()));
        let mut stream = timeout(self.timeouts.connect, connect)
            .await
            .map_err(|_| lost(&request.host, "connecting timed out"))??;

        // From here on the server may have the request.
        let limit = match request.effect {
            Effect::Read => self.timeouts.read,
            Effect::Change => self.timeouts.control,
        };
        let exchange = async {
            // A server may answer and close before it has read everything, and may say why
            // it closed. So a failed write is not an error yet: reading tells.
            let _ = async {
                stream.write_all(&head).await?;
                stream.write_all(&request.body).await?;
                stream.flush().await
            }
            .await;
            read_response(&mut stream, self.max_body, &request.host).await
        };
        let answer = timeout(limit, exchange)
            .await
            .unwrap_or_else(|_| Err(lost(&request.host, "the answer timed out")));
        match (answer, request.effect) {
            (Err(e), Effect::Change) => Err(ProtocolError::OutcomeUnknown(format!(
                "the request was sent, then: {e}"
            ))),
            (answer, _) => answer,
        }
    }

    async fn connect(&self, host: &str, tls: TlsConnector) -> Result<TlsStream<TcpStream>> {
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| ProtocolError::InvalidInput("the host is not a host name".into()))?;
        #[cfg(feature = "testing")]
        let tcp = match self.loopback {
            Some(address) => TcpStream::connect(address).await,
            None => TcpStream::connect((host, 443)).await,
        };
        #[cfg(not(feature = "testing"))]
        let tcp = TcpStream::connect((host, 443)).await;
        let tcp = tcp.map_err(|e| lost(host, &format!("cannot connect ({})", e.kind())))?;
        let _ = tcp.set_nodelay(true);
        tls.connect(name, tcp)
            .await
            .map_err(|e| handshake_error(host, &e))
    }
}

fn lost(host: &str, what: &str) -> ProtocolError {
    ProtocolError::Transport(format!("{host}: {what}"))
}

/// The request line and headers, as bytes.
fn write_head(request: &WireRequest) -> Result<Vec<u8>> {
    request.validate()?;
    let bad = |what: &str| Err(ProtocolError::InvalidInput(what.to_owned()));
    let length = request.body.len().to_string();
    for (name, expected) in [
        ("host", request.host.as_str()),
        ("content-length", &length),
        ("connection", "close"),
    ] {
        let mut given = request
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name));
        if given.next().is_some_and(|(_, v)| v != expected) || given.next().is_some() {
            return bad(&format!("the request's {name} header does not fit it"));
        }
    }
    if request.header("transfer-encoding").is_some() {
        return bad("a request is sent with its length");
    }

    let mut head = format!("{} {} HTTP/1.1\r\n", request.method, request.path_and_query);
    let mut add = |name: &str, value: &str| {
        for part in [name, ": ", value, "\r\n"] {
            head.push_str(part);
        }
    };
    if request.header("host").is_none() {
        add("Host", &request.host);
    }
    for (name, value) in &request.headers {
        add(name, value);
    }
    if request.header("connection").is_none() {
        add("Connection", "close");
    }
    let has_length = request.header("content-length").is_some();
    if !has_length && (request.method != HttpMethod::Get || !request.body.is_empty()) {
        add("Content-Length", &length);
    }
    head.push_str("\r\n");
    Ok(head.into_bytes())
}

// --------------------------------------------------------------------- the answer ----

/// Bytes read from a connection and not used yet.
struct Incoming<'a, S> {
    stream: &'a mut S,
    host: &'a str,
    buffer: Vec<u8>,
}

impl<S: AsyncRead + Unpin> Incoming<'_, S> {
    fn malformed<T>(&self, what: &str) -> Result<T> {
        Err(ProtocolError::Decode(format!("{}: {what}", self.host)))
    }

    /// Read more. False at the end of the stream.
    async fn more(&mut self) -> Result<bool> {
        let mut chunk = [0; 8192];
        match self.stream.read(&mut chunk).await {
            Ok(n) => {
                self.buffer.extend_from_slice(&chunk[..n]);
                Ok(n > 0)
            }
            // Many servers close without the TLS goodbye. Whether anything is missing
            // shows from the length, or from JSON that doesn't parse.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
            Err(e) => Err(lost(
                self.host,
                &match alert(&e) {
                    Some(why) => format!("it ended the connection ({why})"),
                    None => "the connection was lost".into(),
                },
            )),
        }
    }

    async fn need_more(&mut self) -> Result<()> {
        if self.more().await? {
            Ok(())
        } else {
            Err(lost(
                self.host,
                "the connection closed before the answer ended",
            ))
        }
    }

    /// The next line, without its CRLF.
    async fn line(&mut self) -> Result<Vec<u8>> {
        let mut searched = 0;
        loop {
            let end = find_crlf(&self.buffer[searched..]).map(|i| searched + i);
            if end.unwrap_or(self.buffer.len()) > MAX_LINE {
                return self.malformed("a line in the answer is too long");
            }
            if let Some(end) = end {
                let mut line: Vec<u8> = self.buffer.drain(..end + 2).collect();
                line.truncate(line.len() - 2);
                return Ok(line);
            }
            searched = self.buffer.len().saturating_sub(1);
            self.need_more().await?;
        }
    }

    async fn exactly(&mut self, n: usize) -> Result<Vec<u8>> {
        while self.buffer.len() < n {
            self.need_more().await?;
        }
        Ok(self.buffer.drain(..n).collect())
    }
}

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|w| w == b"\r\n")
}

/// How the end of a body is known.
enum Framing {
    Length(usize),
    Chunked,
    UntilClose,
}

async fn read_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_body: usize,
    host: &str,
) -> Result<WireResponse> {
    let mut incoming = Incoming {
        stream,
        host,
        buffer: Vec::new(),
    };
    let Head {
        status,
        framing,
        headers,
    } = loop {
        let head = read_head(&mut incoming).await?;
        // 100 and 103 come before the real answer.
        if !(100..200).contains(&head.status) || head.status == 101 {
            break head;
        }
    };
    if (300..400).contains(&status) && status != 304 {
        return Err(lost(host, &format!("refused a redirect (HTTP {status})")));
    }
    let too_long = "the answer is too long";
    let body = match framing {
        _ if matches!(status, 101 | 204 | 304) => Vec::new(),
        Framing::Length(n) if n > max_body => return incoming.malformed(too_long),
        Framing::Length(n) => incoming.exactly(n).await?,
        Framing::Chunked => read_chunks(&mut incoming, max_body).await?,
        Framing::UntilClose => {
            while incoming.more().await? {
                if incoming.buffer.len() > max_body {
                    return incoming.malformed(too_long);
                }
            }
            if incoming.buffer.len() > max_body {
                return incoming.malformed(too_long);
            }
            incoming.buffer
        }
    };
    let mut answer = WireResponse::new(status, headers, body);
    let packed = match answer.header("content-encoding") {
        _ if answer.body.is_empty() => false,
        None => false,
        Some(name) if name.eq_ignore_ascii_case("identity") => false,
        Some(name) if name.eq_ignore_ascii_case("gzip") => true,
        Some(_) => {
            return Err(ProtocolError::Decode(format!(
                "{host}: the answer has an unknown content encoding"
            )));
        }
    };
    if packed {
        answer.body = unpack(&answer.body, max_body, host)?;
    }
    Ok(answer)
}

/// Undo gzip, which the app asks for. A small body can unpack to a huge one, so this stops
/// at the same limit.
fn unpack(packed: &[u8], max_body: usize, host: &str) -> Result<Vec<u8>> {
    let failed = |what: &str| Err(ProtocolError::Decode(format!("{host}: {what}")));
    let limit = u64::try_from(max_body).unwrap_or(u64::MAX);
    let mut body = Vec::new();
    let mut reader = MultiGzDecoder::new(packed).take(limit.saturating_add(1));
    if reader.read_to_end(&mut body).is_err() {
        return failed("the answer does not unpack");
    }
    if body.len() > max_body {
        return failed("the answer is too long");
    }
    Ok(body)
}

struct Head {
    status: u16,
    framing: Framing,
    headers: Vec<(String, String)>,
}

async fn read_head<S: AsyncRead + Unpin>(incoming: &mut Incoming<'_, S>) -> Result<Head> {
    let line = incoming.line().await?;
    let Some(status) = status_code(&line) else {
        return incoming.malformed("the answer is not HTTP/1.1");
    };
    let mut size = line.len();
    let mut length: Option<usize> = None;
    let mut chunked = false;
    let mut headers = Vec::new();
    loop {
        let line = incoming.line().await?;
        if line.is_empty() {
            break;
        }
        size += line.len();
        if size > MAX_HEAD {
            return incoming.malformed("the answer's headers are too long");
        }
        let Some((name, value)) = header(&line) else {
            return incoming.malformed("the answer has a malformed header");
        };
        if name.eq_ignore_ascii_case("content-length") {
            let Some(n) = decimal(value) else {
                return incoming.malformed("the answer's length is not a number");
            };
            if length.is_some_and(|before| before != n) {
                return incoming.malformed("the answer has two lengths");
            }
            length = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return incoming.malformed("the answer has an unknown transfer encoding");
            }
            chunked = true;
        }
        headers.push((name.to_owned(), value.to_owned()));
    }
    let framing = match (chunked, length) {
        (true, Some(_)) => {
            return incoming.malformed("the answer is chunked and has a length");
        }
        (true, None) => Framing::Chunked,
        (false, Some(n)) => Framing::Length(n),
        (false, None) => Framing::UntilClose,
    };
    Ok(Head {
        status,
        framing,
        headers,
    })
}

fn status_code(line: &[u8]) -> Option<u16> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))?;
    let (code, after) = rest.split_at_checked(3)?;
    if !matches!(after.first(), None | Some(b' ')) {
        return None;
    }
    let code = u16::try_from(decimal(std::str::from_utf8(code).ok()?)?).ok()?;
    (100..600).contains(&code).then_some(code)
}

fn header(line: &[u8]) -> Option<(&str, &str)> {
    let colon = line.iter().position(|b| *b == b':')?;
    let name = std::str::from_utf8(&line[..colon]).ok()?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    // Every header that is used is ASCII.
    let value = std::str::from_utf8(&line[colon + 1..]).unwrap_or_default();
    Some((name, value.trim_matches([' ', '\t'])))
}

/// Digits only: `parse` would also take a sign.
fn decimal(text: &str) -> Option<usize> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// The size on a chunk's first line: one to eight hexadecimal digits, then nothing, or
/// blanks and an extension after a semicolon.
fn chunk_size(line: &[u8]) -> Option<usize> {
    let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    if !(1..=8).contains(&digits) {
        return None;
    }
    let blank = |b: &&u8| matches!(**b, b' ' | b'\t');
    let after = line[digits..].iter().skip_while(blank).copied().next();
    if !matches!(after, None | Some(b';')) {
        return None;
    }
    usize::from_str_radix(std::str::from_utf8(&line[..digits]).ok()?, 16).ok()
}

async fn read_chunks<S: AsyncRead + Unpin>(
    incoming: &mut Incoming<'_, S>,
    max_body: usize,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let Some(size) = chunk_size(&incoming.line().await?) else {
            return incoming.malformed("the answer has a malformed chunk");
        };
        if size == 0 {
            // Trailers, which nothing here uses.
            let mut trailers = 0;
            loop {
                let line = incoming.line().await?;
                trailers += line.len();
                if line.is_empty() {
                    return Ok(body);
                }
                if trailers > MAX_HEAD {
                    return incoming.malformed("the answer's trailers are too long");
                }
            }
        }
        if size > max_body.saturating_sub(body.len()) {
            return incoming.malformed("the answer is too long");
        }
        body.extend(incoming.exactly(size).await?);
        if incoming.exactly(2).await? != b"\r\n" {
            return incoming.malformed("the answer has a malformed chunk");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    /// Read an answer, one byte at a time and then all at once: both must agree.
    fn read(raw: &[u8], max: usize) -> Result<WireResponse> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let whole = read_response(&mut &raw[..], max, "h").await;
            let (mut client, mut server) = tokio::io::duplex(1);
            let write = async {
                let _ = server.write_all(raw).await;
                drop(server);
            };
            let bit_by_bit = async {
                let answer = read_response(&mut client, max, "h").await;
                drop(client);
                answer
            };
            let (_, slow) = tokio::join!(write, bit_by_bit);
            assert_eq!(whole, slow);
            whole
        })
    }

    fn body(raw: &str) -> Result<String> {
        read(raw.as_bytes(), 100).map(|r| String::from_utf8(r.body).unwrap())
    }

    #[test]
    fn a_body_ends_where_its_framing_says() {
        for (raw, expected) in [
            ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokmore", "ok"),
            ("HTTP/1.1 200 OK\r\ncontent-length:2 \r\n\r\nok", "ok"),
            ("HTTP/1.1 200\r\n\r\nuntil the end", "until the end"),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n3\r\nabc\r\n0A ;x=y\r\n0123456789\r\n0\r\nT: 1\r\n\r\n",
                "abc0123456789",
            ),
            (
                "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx",
                "x",
            ),
            ("HTTP/1.1 204 No Content\r\n\r\n", ""),
        ] {
            assert_eq!(body(raw).as_deref(), Ok(expected), "{raw}");
        }
    }

    #[test]
    fn a_malformed_answer_is_an_error() {
        let chunked =
            |rest: &str| format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{rest}");
        for raw in [
            "SSH-2.0\r\n\r\n".to_owned(),
            "HTTP/2 200\r\n\r\n".into(),
            "HTTP/1.1 +20 OK\r\n\r\n".into(),
            "HTTP/1.1 2000 OK\r\n\r\n".into(),
            "HTTP/1.1 200 OK\r\nno colon\r\n\r\n".into(),
            "HTTP/1.1 200 OK\r\nContent-Length : 1\r\n\r\nx".into(),
            "HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\nx".into(),
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nxx".into(),
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n".into(),
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\nx".into(),
            chunked("-6\r\nabc\r\n0\r\n\r\n"),
            chunked("+3\r\nabc\r\n0\r\n\r\n"),
            chunked("0x3\r\nabc\r\n0\r\n\r\n"),
            chunked("3_\r\nabc\r\n0\r\n\r\n"),
            chunked(" 3\r\nabc\r\n0\r\n\r\n"),
            chunked("000000003\r\nabc\r\n0\r\n\r\n"),
            chunked("\r\nabc\r\n0\r\n\r\n"),
            chunked("3\r\nabcX\r\n0\r\n\r\n"),
        ] {
            assert!(matches!(body(&raw), Err(ProtocolError::Decode(_))), "{raw}");
        }
    }

    #[test]
    fn a_cut_answer_is_a_lost_one() {
        for raw in [
            "",
            "HTTP/1.1 200 OK\r\nContent-Le",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n",
        ] {
            let got = body(raw);
            assert!(matches!(got, Err(ProtocolError::Transport(_))), "{raw}");
        }
    }

    #[test]
    fn a_long_answer_is_refused() {
        let long = "x".repeat(101);
        for raw in [
            format!("HTTP/1.1 200 OK\r\nContent-Length: 101\r\n\r\n{long}"),
            format!("HTTP/1.1 200 OK\r\n\r\n{long}"),
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n65\r\n{long}\r\n0\r\n\r\n"
            ),
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFF\r\n".into(),
            format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "x".repeat(MAX_LINE + 1)),
        ] {
            assert!(matches!(body(&raw), Err(ProtocolError::Decode(_))));
        }
    }

    fn packed(text: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(text).unwrap();
        encoder.finish().unwrap()
    }

    fn answer_with(encoding: &str, body: &[u8]) -> Vec<u8> {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: {encoding}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        [head.as_bytes(), body].concat()
    }

    #[test]
    fn a_packed_answer_is_unpacked() {
        let text = |raw: &[u8]| read(raw, 100).map(|r| String::from_utf8(r.body).unwrap());
        assert_eq!(
            text(&answer_with("GZIP", &packed(b"hello"))).as_deref(),
            Ok("hello")
        );
        assert_eq!(text(&answer_with("identity", b"hi")).as_deref(), Ok("hi"));
        assert_eq!(text(&answer_with("gzip", b"")).as_deref(), Ok(""));
        let mut cut = packed(b"hello");
        cut.truncate(12);
        for bad in [
            answer_with("gzip", &cut),
            answer_with("gzip", b"hello"),
            answer_with("br", b"hello"),
            // A few bytes that unpack to more than the limit.
            answer_with("gzip", &packed(&[0; 5000])),
        ] {
            assert!(matches!(text(&bad), Err(ProtocolError::Decode(_))));
        }
    }

    #[test]
    fn an_answers_headers_are_kept() {
        let raw =
            "HTTP/1.1 200 OK\r\nevent-id: 7001\r\nAPP-SEND-DATE:  5\r\nContent-Length: 0\r\n\r\n";
        let answer = read(raw.as_bytes(), 100).unwrap();
        assert_eq!(answer.header("Event-Id"), Some("7001"));
        assert_eq!(answer.header("app-send-date"), Some("5"));
    }

    #[test]
    fn redirects_are_refused_without_repeating_the_target() {
        for (status, target) in [
            (302, "http://evil.example/token"),
            (307, "https://gateway-mg-eu.soimt.com/other"),
            (308, "ftp://evil.example"),
        ] {
            let raw = format!("HTTP/1.1 {status} Moved\r\nLocation: {target}\r\n\r\n");
            let error = body(&raw).unwrap_err().to_string();
            assert!(error.contains("redirect"), "{error}");
            assert!(!error.contains("evil") && !error.contains("other"));
        }
    }

    fn request(method: HttpMethod, headers: &[(&str, &str)], body: &str) -> WireRequest {
        WireRequest {
            method,
            host: "a.example.com".into(),
            path_and_query: "/x?y=1".into(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            body: body.into(),
            effect: Effect::Read,
        }
    }

    #[test]
    fn headers_are_written_as_they_stand() {
        let full = [
            ("APP-SEND-DATE", "a"),
            ("host", "a.example.com"),
            ("tenant-id", "b"),
            ("connection", "close"),
            ("content-length", "2"),
        ];
        let head = write_head(&request(HttpMethod::Post, &full, "{}")).unwrap();
        assert_eq!(
            String::from_utf8(head).unwrap(),
            "POST /x?y=1 HTTP/1.1\r\nAPP-SEND-DATE: a\r\nhost: a.example.com\r\ntenant-id: b\r\nconnection: close\r\ncontent-length: 2\r\n\r\n"
        );
    }

    #[test]
    fn only_what_is_missing_is_added() {
        let head = |method, body| {
            let head = write_head(&request(method, &[("A", "b")], body)).unwrap();
            String::from_utf8(head).unwrap()
        };
        assert_eq!(
            head(HttpMethod::Get, ""),
            "GET /x?y=1 HTTP/1.1\r\nHost: a.example.com\r\nA: b\r\nConnection: close\r\n\r\n"
        );
        assert!(head(HttpMethod::Post, "").ends_with("Content-Length: 0\r\n\r\n"));
        assert!(head(HttpMethod::Put, "abc").ends_with("Content-Length: 3\r\n\r\n"));
    }

    #[test]
    fn a_request_that_contradicts_itself_is_refused() {
        for headers in [
            [("Host", "b.example.com")].as_slice(),
            &[("Content-Length", "3")],
            &[("Content-Length", "2"), ("content-length", "2")],
            &[("Connection", "keep-alive")],
            &[("Transfer-Encoding", "chunked")],
            &[("X", "a\r\nY: b")],
        ] {
            let request = request(HttpMethod::Post, headers, "{}");
            assert!(write_head(&request).is_err(), "{headers:?}");
        }
    }
}
