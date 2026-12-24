//! A fake SAIC, on loopback, for tests. Behind the `testing` feature.
//!
//! [`FakeServer`] speaks real TLS and HTTP/1.1 as whichever host a client asks for. It makes
//! its own authority and certificates in memory, and keeps each request as the bytes that
//! arrived. [`FakeServer::env`] gives the client an [`Env`] that trusts this one server and
//! no other, so a test cannot reach the internet.
//!
//! [`FakeSaic`] answers as the real servers do, and [`self_test`] runs the main checks of
//! the crate against it.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use opensaic_protocol::{ProtocolError, Result, WireRequest, WireResponse};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, date_time_ymd};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::Acceptor;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::LazyConfigAcceptor;

use crate::env::Env;
use crate::http::{HttpsTransport, Timeouts};
use crate::tls::{Trust, provider};

mod checks;
mod saic;

pub use checks::{Check, self_test};
pub use saic::FakeSaic;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn setup(e: impl std::fmt::Display) -> ProtocolError {
    ProtocolError::InvalidInput(format!("the fake server could not be set up: {e}"))
}

// ------------------------------------------------------------------- certificates ----

struct Authority {
    certificate: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

impl Authority {
    fn new(name: &str) -> Result<Self> {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().map_err(setup)?;
        let certificate = params.self_signed(&key).map_err(setup)?.der().clone();
        Ok(Self {
            certificate,
            issuer: Issuer::new(params, key),
        })
    }
}

/// Something wrong with a host's certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// It is from an authority nobody trusts.
    UnknownAuthority,
    /// It is the right certificate, shown by a server that does not hold its key.
    WrongPrivateKey,
    /// It ran out years ago.
    Expired,
    /// It is not valid for years yet.
    NotYetValid,
    /// It names another host. Its common name is still the right one.
    WrongName,
}

// --------------------------------------------------------------- requests, answers ----

/// A request as it arrived.
#[derive(Clone)]
pub struct Captured {
    /// The host the client asked for in the TLS handshake.
    pub host: String,
    /// The request line and headers, byte for byte, with the empty line that ends them.
    pub head: Vec<u8>,
    /// The body.
    pub body: Vec<u8>,
}

impl Captured {
    fn lines(&self) -> impl Iterator<Item = &str> {
        std::str::from_utf8(&self.head)
            .unwrap_or_default()
            .split("\r\n")
            .take_while(|line| !line.is_empty())
    }

    /// The method.
    #[must_use]
    pub fn method(&self) -> &str {
        let line = self.lines().next().unwrap_or_default();
        line.split(' ').next().unwrap_or_default()
    }

    /// The path and query.
    #[must_use]
    pub fn target(&self) -> &str {
        let line = self.lines().next().unwrap_or_default();
        line.split(' ').nth(1).unwrap_or_default()
    }

    /// The path.
    #[must_use]
    pub fn path(&self) -> &str {
        self.target().split('?').next().unwrap_or_default()
    }

    /// The query, or nothing.
    #[must_use]
    pub fn query(&self) -> &str {
        self.target().split_once('?').map_or("", |(_, query)| query)
    }

    /// Every header, in the order and case it arrived in.
    #[must_use]
    pub fn headers(&self) -> Vec<(&str, &str)> {
        self.lines()
            .skip(1)
            .filter_map(|line| line.split_once(": "))
            .collect()
    }

    /// The value of a header by its exact name, case and all.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers()
            .into_iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
    }
}

/// What to do with a request.
#[derive(Debug, Clone)]
pub struct Reply {
    after: Duration,
    what: What,
}

#[derive(Debug, Clone)]
enum What {
    Bytes(Vec<u8>),
    Drop,
    Hang,
}

impl Reply {
    fn of(what: What) -> Self {
        Self {
            after: Duration::ZERO,
            what,
        }
    }

    /// Answer 200 with JSON.
    #[must_use]
    pub fn json(value: &Value) -> Self {
        Self::status(200, value.to_string())
    }

    /// Answer with a status and a body.
    #[must_use]
    pub fn status(status: u16, body: impl AsRef<[u8]>) -> Self {
        let body = body.as_ref();
        let head = format!(
            "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        Self::raw([head.as_bytes(), body].concat())
    }

    /// Answer with these bytes.
    #[must_use]
    pub fn raw(bytes: impl Into<Vec<u8>>) -> Self {
        Self::of(What::Bytes(bytes.into()))
    }

    /// Read the request, then close the connection.
    #[must_use]
    pub fn drop_connection() -> Self {
        Self::of(What::Drop)
    }

    /// Read the request, then say nothing.
    #[must_use]
    pub fn hang() -> Self {
        Self::of(What::Hang)
    }

    /// The same, after a pause.
    #[must_use]
    pub fn after(self, pause: Duration) -> Self {
        Self {
            after: pause,
            ..self
        }
    }
}

type Handler = Box<dyn Fn(&Captured) -> Reply + Send + Sync>;

// ------------------------------------------------------------------------- server ----

struct Shared {
    authority: Authority,
    stranger: Authority,
    faults: BTreeMap<String, Fault>,
    handler: Handler,
    requests: Mutex<Vec<Captured>>,
    connections: AtomicUsize,
}

/// How to set up a [`FakeServer`].
#[derive(Default)]
pub struct FakeServerBuilder {
    faults: BTreeMap<String, Fault>,
}

impl FakeServerBuilder {
    /// Give a host a faulty certificate.
    #[must_use]
    pub fn fault(mut self, host: &str, fault: Fault) -> Self {
        self.faults.insert(host.to_owned(), fault);
        self
    }

    /// Start listening, and answer every request with `handler`.
    pub async fn start(
        self,
        handler: impl Fn(&Captured) -> Reply + Send + Sync + 'static,
    ) -> Result<FakeServer> {
        let shared = Arc::new(Shared {
            authority: Authority::new("a fake public authority")?,
            stranger: Authority::new("an authority nobody trusts")?,
            faults: self.faults,
            handler: Box::new(handler),
            requests: Mutex::default(),
            connections: AtomicUsize::new(0),
        });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(setup)?;
        let address = listener.local_addr().map_err(setup)?;
        let serving = shared.clone();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                serving.connections.fetch_add(1, Ordering::SeqCst);
                let shared = serving.clone();
                tokio::spawn(async move { shared.serve(tcp).await });
            }
        });
        Ok(FakeServer {
            address,
            shared,
            task,
        })
    }
}

/// A TLS server on loopback that plays every host.
pub struct FakeServer {
    address: SocketAddr,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeServer {
    /// Set a server up.
    #[must_use]
    pub fn builder() -> FakeServerBuilder {
        FakeServerBuilder::default()
    }

    /// What a client of this server trusts: its authority, and no other.
    pub fn trust(&self) -> Result<Trust> {
        Trust::only_root(self.shared.authority.certificate.clone())
    }

    /// A transport that sends everything here, whatever the host.
    #[must_use]
    pub fn transport(&self, trust: Trust) -> HttpsTransport {
        HttpsTransport::new(trust)
            .with_loopback(self.address)
            .with_timeouts(Timeouts {
                connect: Duration::from_secs(10),
                read: Duration::from_secs(10),
                control: Duration::from_secs(10),
            })
    }

    /// An environment that sends everything here, with a clock that stands still.
    pub fn env(&self) -> Result<FakeEnv> {
        Ok(FakeEnv::new(self.transport(self.trust()?)))
    }

    /// Every request so far.
    #[must_use]
    pub fn requests(&self) -> Vec<Captured> {
        lock(&self.shared.requests).clone()
    }

    /// The requests so far for a path, from the endpoint on.
    #[must_use]
    pub fn requests_for(&self, path: &str) -> Vec<Captured> {
        let mut requests = self.requests();
        requests.retain(|r| r.path().strip_prefix("/api.app/v1") == Some(path));
        requests
    }

    /// How many connections were made, whatever came of them.
    #[must_use]
    pub fn connections(&self) -> usize {
        self.shared.connections.load(Ordering::SeqCst)
    }
}

impl Shared {
    fn config(&self, host: &str) -> Result<ServerConfig> {
        let certified = self.certified(host)?;
        Ok(ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .map_err(setup)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified))))
    }

    fn certified(&self, host: &str) -> Result<CertifiedKey> {
        let fault = self.faults.get(host).copied();
        let name = match fault {
            Some(Fault::WrongName) => "another.example.com",
            _ => host,
        };
        let mut params = CertificateParams::new(vec![name.to_owned()]).map_err(setup)?;
        params.distinguished_name.push(DnType::CommonName, host);
        let (from, to) = match fault {
            Some(Fault::Expired) => (2001, 2002),
            Some(Fault::NotYetValid) => (2901, 2902),
            _ => (2001, 2901),
        };
        params.not_before = date_time_ymd(from, 1, 1);
        params.not_after = date_time_ymd(to, 1, 1);
        let authority = match fault {
            Some(Fault::UnknownAuthority) => &self.stranger,
            _ => &self.authority,
        };
        let named = KeyPair::generate().map_err(setup)?;
        let certificate = params.signed_by(&named, &authority.issuer).map_err(setup)?;
        let held = match fault {
            Some(Fault::WrongPrivateKey) => KeyPair::generate().map_err(setup)?,
            _ => named,
        };
        let held = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(held.serialize_der()));
        let held = provider()
            .key_provider
            .load_private_key(held)
            .map_err(setup)?;
        // Built by hand, as `from_der` would refuse a key that is not the certificate's.
        Ok(CertifiedKey::new(vec![certificate.der().clone()], held))
    }

    /// Serve one connection. A failure ends it, as it would on a real server.
    async fn serve(&self, tcp: TcpStream) -> Option<()> {
        let hello = LazyConfigAcceptor::new(Acceptor::default(), tcp)
            .await
            .ok()?;
        let host = hello.client_hello().server_name()?.to_owned();
        let config = self.config(&host).ok()?;
        let mut stream = hello.into_stream(Arc::new(config)).await.ok()?;
        let (head, body) = read_request(&mut stream).await?;
        let request = Captured { host, head, body };
        lock(&self.requests).push(request.clone());
        let reply = (self.handler)(&request);
        tokio::time::sleep(reply.after).await;
        match reply.what {
            What::Bytes(bytes) => {
                stream.write_all(&bytes).await.ok()?;
                stream.shutdown().await.ok()
            }
            What::Drop => None,
            What::Hang => {
                // Until the client gives up.
                let _ = stream.read(&mut [0; 1]).await;
                None
            }
        }
    }
}

async fn read_request(stream: &mut (impl AsyncRead + Unpin)) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.ok()?);
    }
    let text = std::str::from_utf8(&head).ok()?;
    let length = text
        .split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map_or(Some(0), |(_, value)| value.trim().parse().ok())?;
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.ok()?;
    Some((head, body))
}

// -------------------------------------------------------------------- environment ----

/// An [`Env`] whose network is a [`FakeServer`], and whose clock only moves when told to.
pub struct FakeEnv {
    transport: HttpsTransport,
    now_ms: AtomicI64,
}

impl FakeEnv {
    /// An environment over this transport, at a fixed time in December 2026.
    #[must_use]
    pub fn new(transport: HttpsTransport) -> Self {
        Self {
            transport,
            now_ms: AtomicI64::new(1_798_099_509_123),
        }
    }

    /// Move the clock on.
    pub fn advance(&self, by: Duration) {
        let ms = i64::try_from(by.as_millis()).unwrap_or(i64::MAX);
        self.now_ms.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Env for FakeEnv {
    fn send(&self, request: &WireRequest) -> impl Future<Output = Result<WireResponse>> + Send {
        self.transport.send(request)
    }

    fn now_ms(&self) -> i64 {
        self.now_ms.load(Ordering::SeqCst)
    }

    /// Moves the clock on and returns at once.
    async fn sleep(&self, duration: Duration) {
        self.advance(duration);
    }
}
