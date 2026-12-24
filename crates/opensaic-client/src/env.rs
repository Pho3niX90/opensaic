//! What a client needs from outside: the network, the clock, and time to pass.
//!
//! [`SaicClient`](crate::SaicClient) is generic over [`Env`] and reaches the world only
//! through it, so a test can hold all of it still. [`LiveEnv`] is the real one.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use opensaic_protocol::{Result, WireRequest, WireResponse};

use crate::http::HttpsTransport;

/// The environment a client runs in.
pub trait Env: Send + Sync {
    /// Send a request once, and return the answer whatever its status.
    ///
    /// An implementation must not repeat a request, follow a redirect, or change a byte. It
    /// reports a request whose effect is [`Change`](opensaic_protocol::Effect::Change) and
    /// whose answer was lost as `OutcomeUnknown`. It uses `Transport` for one only when not
    /// a byte of it was sent.
    fn send(&self, request: &WireRequest) -> impl Future<Output = Result<WireResponse>> + Send;

    /// The time, in milliseconds since the epoch.
    fn now_ms(&self) -> i64;

    /// Wait.
    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send;
}

impl<T: Env> Env for Arc<T> {
    fn send(&self, request: &WireRequest) -> impl Future<Output = Result<WireResponse>> + Send {
        (**self).send(request)
    }

    fn now_ms(&self) -> i64 {
        (**self).now_ms()
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send {
        (**self).sleep(duration)
    }
}

/// The real network and the system clock.
#[derive(Debug, Clone, Default)]
pub struct LiveEnv {
    transport: HttpsTransport,
}

impl LiveEnv {
    /// An environment that sends through `transport`.
    #[must_use]
    pub fn new(transport: HttpsTransport) -> Self {
        Self { transport }
    }
}

impl Env for LiveEnv {
    fn send(&self, request: &WireRequest) -> impl Future<Output = Result<WireResponse>> + Send {
        self.transport.send(request)
    }

    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .unwrap_or_default()
    }

    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_real_clock_runs() {
        let env = Arc::new(LiveEnv::new(HttpsTransport::default()));
        let before = env.now_ms();
        assert!(before > 1_700_000_000_000);
        env.sleep(Duration::from_millis(20)).await;
        assert!(env.now_ms() > before);
    }
}
