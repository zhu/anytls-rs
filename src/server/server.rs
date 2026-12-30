//! AnyTLS Server implementation

use crate::padding::PaddingFactory;
use crate::server::handler::TcpProxyHandler;
use crate::session::Session;
use crate::session::flow_control::InboundByteBudget;
use crate::session::server_metrics::{AdmissionLimit, ServerMetrics};
use crate::util::{
    AnyTlsError, Result, StringMap, authenticate_client, configure_tcp_stream, hash_password,
};
use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{self, MissedTickBehavior};
use tokio_rustls::TlsAcceptor;
use tracing::{Instrument, field, info_span};

const DEFAULT_MAX_CONNECTIONS: usize = 1024;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub use crate::session::flow_control::{DEFAULT_MAX_STREAMS, DEFAULT_MAX_STREAMS_PER_SESSION};
const MAX_CONCURRENT_HANDSHAKES: usize = 128;
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(100);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// Control-plane role for a server using an externally managed listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedPhase {
    Prepared,
    Active,
    Paused,
    Trial,
    Retired,
}

/// Current managed role and the per-instance retirement deadline, if retired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManagedServerState {
    pub phase: ManagedPhase,
    pub retirement_timeout: Option<Duration>,
    pub retirement_deadline: Option<time::Instant>,
}

/// Control-plane transition acknowledged by the server's accept loop.
pub struct ManagedTransition {
    pub state: ManagedServerState,
    pub observed: oneshot::Sender<ManagedServerState>,
    pub response_finished: oneshot::Receiver<()>,
}

type StreamCallback = Arc<dyn Fn(Arc<crate::session::Stream>) + Send + Sync + 'static>;

struct ConnectionContext {
    tls_config: Arc<TlsAcceptor>,
    password_hash: [u8; 32],
    padding: Arc<PaddingFactory>,
    on_new_stream: Option<StreamCallback>,
    udp_init_timeout: Duration,
    metrics: Arc<ServerMetrics>,
    server_settings: Option<StringMap>,
    handshake_timeout: Duration,
    shutdown: watch::Receiver<bool>,
    max_streams_per_session: usize,
    total_streams: Arc<AdmissionLimit>,
    inbound_bytes: Arc<InboundByteBudget>,
}

/// Server manages AnyTLS server connections
pub struct Server {
    password_hash: [u8; 32],
    tls_config: Arc<RwLock<Arc<TlsAcceptor>>>,
    padding: Arc<PaddingFactory>,
    on_new_stream: Option<StreamCallback>,
    udp_init_timeout: Duration,
    metrics: Arc<ServerMetrics>,
    server_settings: Option<StringMap>,
    started: time::Instant,
    connection_limit: AdmissionLimit,
    handshake_timeout: Duration,
    max_streams_per_session: usize,
    stream_limit: Arc<AdmissionLimit>,
    inbound_bytes: Arc<InboundByteBudget>,
}

impl Server {
    /// Create a new server
    pub fn new(
        password: &str,
        tls_config: Arc<TlsAcceptor>,
        padding: Arc<PaddingFactory>,
        server_settings: Option<StringMap>,
    ) -> Self {
        Self::new_with_reloadable_tls(
            password,
            Arc::new(RwLock::new(tls_config)),
            padding,
            server_settings,
        )
    }

    /// Create a new server with reloadable TLS config
    pub fn new_with_reloadable_tls(
        password: &str,
        tls_config: Arc<RwLock<Arc<TlsAcceptor>>>,
        padding: Arc<PaddingFactory>,
        server_settings: Option<StringMap>,
    ) -> Self {
        let password_hash = hash_password(password);

        Self {
            password_hash,
            tls_config,
            padding,
            on_new_stream: None,
            udp_init_timeout: Duration::ZERO,
            metrics: Arc::new(ServerMetrics::default()),
            server_settings,
            started: time::Instant::now(),
            connection_limit: AdmissionLimit::new(DEFAULT_MAX_CONNECTIONS),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            max_streams_per_session: DEFAULT_MAX_STREAMS_PER_SESSION,
            stream_limit: Arc::new(AdmissionLimit::new(DEFAULT_MAX_STREAMS)),
            inbound_bytes: Arc::new(InboundByteBudget::default()),
        }
    }

    /// Limit how long the built-in proxy waits for the first UoT v2 request byte.
    /// Zero (the default) allows clients to defer the request until their first datagram.
    pub fn with_udp_init_timeout(mut self, timeout: Duration) -> Self {
        self.udp_init_timeout = timeout;
        self
    }

    /// Enable aggregate UoT stream admission observation.
    pub fn with_uot_pressure_observation(self, enabled: bool) -> Self {
        self.metrics.observe_uot(enabled);
        self
    }

    /// Set callback for new streams
    pub fn with_stream_handler<F>(mut self, callback: F) -> Self
    where
        F: Fn(Arc<crate::session::Stream>) + Send + Sync + 'static,
    {
        self.on_new_stream = Some(Arc::new(callback));
        self
    }

    /// Configure the maximum live connections and the combined TLS/auth deadline.
    pub fn with_connection_limits(
        mut self,
        max_connections: usize,
        handshake_timeout: Duration,
    ) -> Result<Self> {
        if max_connections == 0 || max_connections > Semaphore::MAX_PERMITS {
            return Err(AnyTlsError::Config(
                "max_connections is out of range".into(),
            ));
        }
        if handshake_timeout.is_zero() {
            return Err(AnyTlsError::Config(
                "handshake_timeout must be positive".into(),
            ));
        }
        self.connection_limit = AdmissionLimit::new(max_connections);
        self.handshake_timeout = handshake_timeout;
        Ok(self)
    }

    /// Configure the maximum live proxy streams per TLS session and per server.
    pub fn with_stream_limits(
        mut self,
        max_streams_per_session: usize,
        max_streams: usize,
    ) -> Result<Self> {
        if max_streams_per_session == 0
            || max_streams_per_session > Semaphore::MAX_PERMITS
            || max_streams == 0
            || max_streams > Semaphore::MAX_PERMITS
        {
            return Err(AnyTlsError::Config("stream limits are out of range".into()));
        }
        self.max_streams_per_session = max_streams_per_session;
        self.stream_limit = Arc::new(AdmissionLimit::new(max_streams));
        Ok(self)
    }

    /// Read this server's aggregate counters and gauges. Concurrent activity
    /// may change gauges between reads. Detailed UoT samples are opt-in.
    pub fn metrics(&self) -> BTreeMap<&'static str, u64> {
        let mut metrics = self.metrics.snapshot();
        let streams = self.stream_limit.active();
        metrics.extend([
            ("uptime_seconds", self.started.elapsed().as_secs()),
            ("max_connections", self.connection_limit.capacity as u64),
            ("connections_active", self.connection_limit.active() as u64),
            ("connections_total", self.connection_limit.total()),
            ("connections_peak", self.connection_limit.peak()),
            ("max_streams", self.stream_limit.capacity as u64),
            (
                "max_streams_per_session",
                self.max_streams_per_session.min(u32::MAX as usize) as u64,
            ),
            ("streams_active", streams as u64),
            (
                "streams_available",
                (self.stream_limit.capacity - streams) as u64,
            ),
            ("streams_total", self.stream_limit.total()),
            ("streams_peak", self.stream_limit.peak()),
        ]);
        metrics
    }

    /// Start the server and listen for connections.
    pub async fn listen(&self, addr: &str) -> Result<()> {
        self.serve(TcpListener::bind(addr).await?).await
    }

    /// Serve an existing listener. Dropping this future cancels its connections.
    pub async fn serve(&self, listener: TcpListener) -> Result<()> {
        self.serve_until(listener, std::future::pending(), Duration::ZERO)
            .await
    }

    /// Stop accepting when the shutdown future completes, then drain active
    /// connections until they close or the shared deadline expires.
    pub async fn serve_until(
        &self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()>,
        drain_timeout: Duration,
    ) -> Result<()> {
        self.serve_loop(listener, shutdown, drain_timeout, None)
            .await
    }

    fn spawn_connection(
        &self,
        connections: &mut JoinSet<()>,
        handshake_slots: &Arc<Semaphore>,
        shutdown: watch::Receiver<bool>,
        stream: tokio::net::TcpStream,
        addr: SocketAddr,
    ) {
        let Ok(permit) = self.connection_limit.permits.clone().try_acquire_owned() else {
            tracing::debug!("[Server] Connection limit reached; rejecting {}", addr);
            return;
        };
        self.connection_limit.admitted();
        let Some(handshake_permit) = try_acquire_handshake_permit(handshake_slots) else {
            tracing::debug!("[Server] Handshake limit reached; rejecting {}", addr);
            return;
        };
        let context = ConnectionContext {
            tls_config: self.tls_config.read().unwrap().clone(),
            password_hash: self.password_hash,
            padding: Arc::clone(&self.padding),
            on_new_stream: self.on_new_stream.clone(),
            udp_init_timeout: self.udp_init_timeout,
            metrics: self.metrics.clone(),
            server_settings: self.server_settings.clone(),
            handshake_timeout: self.handshake_timeout,
            shutdown,
            max_streams_per_session: self.max_streams_per_session,
            total_streams: self.stream_limit.clone(),
            inbound_bytes: self.inbound_bytes.clone(),
        };
        let span = info_span!(
            "anytls.connection",
            peer_addr = %addr,
            session_id = field::Empty
        );
        connections.spawn(
            async move {
                // The permit covers TLS, authentication, and the complete session.
                let _permit = permit;
                if let Err(error) =
                    handle_connection((stream, addr), handshake_permit, context).await
                {
                    tracing::debug!("[Server] Connection ended: {}", error);
                }
            }
            .instrument(span),
        );
    }

    /// Serve an externally managed listener while control-plane state changes.
    pub async fn serve_managed(
        &self,
        listener: TcpListener,
        transitions: mpsc::UnboundedReceiver<ManagedTransition>,
        shutdown: impl Future<Output = ()>,
        drain_timeout: Duration,
    ) -> Result<()> {
        self.serve_loop(listener, shutdown, drain_timeout, Some(transitions))
            .await
    }

    async fn serve_loop(
        &self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()>,
        drain_timeout: Duration,
        mut transitions: Option<mpsc::UnboundedReceiver<ManagedTransition>>,
    ) -> Result<()> {
        let managed = transitions.is_some();
        if managed {
            tracing::info!(
                "[Server] Managed listener ready on {}",
                listener.local_addr()?
            );
        } else {
            tracing::info!("[Server] Listening on {}", listener.local_addr()?);
        }
        if self.metrics.detailed() {
            tracing::info!("[Server] UoT pressure observation enabled");
        }

        let mut state = ManagedServerState {
            phase: if managed {
                ManagedPhase::Prepared
            } else {
                ManagedPhase::Active
            },
            retirement_timeout: None,
            retirement_deadline: None,
        };
        let mut connections = JoinSet::new();
        let handshake_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let second = Duration::from_secs(1);
        let mut observation_interval = time::interval_at(time::Instant::now() + second, second);
        observation_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        tokio::pin!(shutdown);
        let mut accept_backoff = ACCEPT_BACKOFF_MIN;
        let mut retirement_transition = None;
        let mut ordinary_shutdown = loop {
            if state.phase == ManagedPhase::Retired {
                break false;
            }
            let accepting = matches!(state.phase, ManagedPhase::Active | ManagedPhase::Trial);
            tokio::select! {
                biased;
                _ = &mut shutdown => break true,
                transition = async {
                    match transitions.as_mut() {
                        Some(receiver) => receiver.recv().await,
                        None => std::future::pending().await,
                    }
                }, if managed => {
                    let Some(transition) = transition else {
                        break true;
                    };
                    state = transition.state;
                    if state.phase == ManagedPhase::Retired {
                        if let Some(duration) = state.retirement_timeout {
                            let now = time::Instant::now();
                            state.retirement_deadline =
                                Some(now.checked_add(duration).unwrap_or(now));
                        }
                        state.retirement_timeout = None;
                        retirement_transition = Some(transition);
                    } else {
                        let _ = transition.observed.send(state);
                    }
                }
                _ = observation_interval.tick() => {
                    self.metrics.pressure.tick(&self.stream_limit.permits, self.metrics.detailed());
                }
                result = connections.join_next(), if !connections.is_empty() => {
                    if let Some(Err(error)) = result {
                        tracing::error!("[Server] Connection task failed: {}", error);
                    }
                }
                accepted = listener.accept(), if accepting => {
                    let (stream, addr) = match accepted {
                        Ok(connection) => connection,
                        Err(error) => {
                            tracing::warn!("[Server] Accept failed: {}", error);
                            tokio::select! {
                                biased;
                                _ = &mut shutdown => break true,
                                _ = tokio::time::sleep(accept_backoff) => {}
                            }
                            accept_backoff = next_accept_backoff(accept_backoff);
                            continue;
                        }
                    };
                    accept_backoff = ACCEPT_BACKOFF_MIN;
                    self.spawn_connection(
                        &mut connections,
                        &handshake_slots,
                        shutdown_rx.clone(),
                        stream,
                        addr,
                    );
                }
            }
        };

        drop(listener);
        if let Some(transition) = retirement_transition {
            // The accept branch has been disabled and the inherited descriptor
            // is released before the control command is acknowledged.
            let _ = transition.observed.send(state);
            let _ = transition.response_finished.await;
        }
        let before_drain = tracing::enabled!(target: "anytls_metrics", tracing::Level::INFO)
            .then(|| self.metrics());
        if ordinary_shutdown {
            shutdown_tx.send_replace(true);
        }
        tracing::info!(
            ordinary_shutdown,
            managed,
            deadline = ?state.retirement_deadline,
            "Server stopped accepting connections; draining active sessions"
        );

        let deadline_expired = {
            let drain = async {
                while let Some(result) = connections.join_next().await {
                    if let Err(error) = result {
                        tracing::error!("[Server] Connection task failed during drain: {}", error);
                    }
                }
            };
            tokio::pin!(drain);
            if ordinary_shutdown {
                tokio::time::timeout(drain_timeout, &mut drain)
                    .await
                    .is_err()
            } else {
                let retirement_deadline = state.retirement_deadline;
                let deadline_expired = async move {
                    match retirement_deadline {
                        Some(deadline) => time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::pin!(deadline_expired);
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut shutdown => {
                            ordinary_shutdown = true;
                            shutdown_tx.send_replace(true);
                            let timeout = retirement_deadline.map_or(drain_timeout, |deadline| {
                                drain_timeout.min(deadline.saturating_duration_since(time::Instant::now()))
                            });
                            break time::timeout(timeout, &mut drain).await.is_err();
                        }
                        _ = &mut deadline_expired => break true,
                        _ = observation_interval.tick() => {
                            self.metrics.pressure.tick(
                                &self.stream_limit.permits,
                                self.metrics.detailed(),
                            );
                        }
                        _ = &mut drain => break false,
                    }
                }
            }
        };

        if deadline_expired {
            tracing::warn!(
                remaining_connections = connections.len(),
                ordinary_shutdown,
                "Server drain deadline expired; terminating remaining sessions"
            );
            connections.abort_all();
        }
        while connections.join_next().await.is_some() {}
        self.metrics.pressure.settle(&shutdown_rx);
        if let Some(before_drain) = before_drain {
            self.log_final_metrics(before_drain, deadline_expired);
        }
        Ok(())
    }

    fn log_final_metrics(&self, before: BTreeMap<&str, u64>, forced_shutdown: bool) {
        use std::fmt::Write;
        let mut totals = String::new();
        for (key, value) in self.metrics() {
            if key.ends_with("_total") || key.ends_with("_peak") || key == "uot_pending" {
                write!(totals, " {key}={value}").unwrap();
            }
        }
        tracing::info!(
            target: "anytls_metrics",
            forced_shutdown,
            uptime_seconds = self.started.elapsed().as_secs(),
            connections_at_shutdown = before["connections_active"],
            streams_at_shutdown = before["streams_active"],
            tcp_at_shutdown = before["tcp_active"],
            uot_at_shutdown = before["uot_active"],
            uot_initializing_at_shutdown = before["uot_initializing"],
            pressure_at_shutdown = before["pressure_active"],
            pressure_duration_seconds = before["pressure_duration_seconds"],
            uot_observation_enabled = before["uot_observation_enabled"],
            "Server metrics final{totals}"
        );
    }
}

fn try_acquire_handshake_permit(slots: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    Arc::clone(slots).try_acquire_owned().ok()
}

fn next_accept_backoff(current: Duration) -> Duration {
    (current * 2).min(ACCEPT_BACKOFF_MAX)
}

/// Handle a single TCP connection
async fn handle_connection(
    (tcp_stream, peer_addr): (tokio::net::TcpStream, SocketAddr),
    handshake_permit: OwnedSemaphorePermit,
    context: ConnectionContext,
) -> Result<()> {
    let ConnectionContext {
        tls_config,
        password_hash,
        padding,
        on_new_stream,
        udp_init_timeout,
        metrics,
        server_settings,
        handshake_timeout,
        mut shutdown,
        max_streams_per_session,
        total_streams,
        inbound_bytes,
    } = context;
    configure_tcp_stream(&tcp_stream, &peer_addr.to_string());
    let handshake_span = info_span!(
        "anytls.handshake",
        peer_addr = %peer_addr,
        session_id = field::Empty,
        tls_version = field::Empty,
        cipher_suite = field::Empty
    );
    tracing::info!("[Server] New connection from {}", peer_addr);
    let handshake = tokio::time::timeout(
        handshake_timeout,
        async {
            let tls_stream = tls_config
                .accept(tcp_stream)
                .await
                .map_err(|error| AnyTlsError::Tls(format!("TLS handshake failed: {}", error)))?;
            let (_, connection) = tls_stream.get_ref();
            if let Some(protocol) = connection.protocol_version() {
                handshake_span.record("tls_version", field::debug(protocol));
            }
            if let Some(suite) = connection.negotiated_cipher_suite() {
                handshake_span.record("cipher_suite", field::debug(suite.suite()));
            }
            let (mut reader, writer) = tokio::io::split(tls_stream);
            authenticate_client(&mut reader, &password_hash, &padding).await?;
            Ok::<_, AnyTlsError>((reader, writer))
        }
        .instrument(handshake_span.clone()),
    );
    let (reader, writer) = tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown) => return Err(AnyTlsError::SessionClosed),
        result = handshake => result
            .map_err(|_| {
                AnyTlsError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "TLS/authentication deadline exceeded",
                ))
            })??,
    };
    drop(handshake_permit);

    // Create callback channel for new streams
    let (stream_callback_tx, stream_callback_rx) =
        tokio::sync::mpsc::unbounded_channel::<Arc<crate::session::Stream>>();

    // Create server session
    let mut session = Session::new_server_with_limits(
        reader,
        writer,
        padding,
        max_streams_per_session,
        total_streams,
        inbound_bytes,
        metrics,
    );
    session.set_peer_addr(peer_addr);
    session.set_shutdown_receiver(shutdown);
    session.set_server_settings(server_settings.clone());

    // Set callback channel in session
    session.set_stream_callback(stream_callback_tx);

    let session = Arc::new(session);
    let session_id = session.id();
    tracing::Span::current().record("session_id", session_id);
    handshake_span.record("session_id", field::display(session_id));

    tracing::info!(
        session_id = session_id,
        peer_addr = %peer_addr,
        "[Server] Session {} created",
        session_id
    );

    run_session(session, stream_callback_rx, on_new_stream, udp_init_timeout).await
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

/// Own every task for this connection so a closed peer cannot retain its session.
async fn run_session(
    session: Arc<Session>,
    stream_callback_rx: mpsc::UnboundedReceiver<Arc<crate::session::Stream>>,
    callback: Option<StreamCallback>,
    udp_init_timeout: Duration,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    let receiver = session.clone();
    tasks.spawn(async move { receiver.recv_loop().await });
    let writer = session.clone();
    tasks.spawn(async move { writer.process_stream_data().await });
    tasks.spawn(run_stream_handlers(
        session.clone(),
        stream_callback_rx,
        callback,
        udp_init_timeout,
    ));

    let result = tokio::select! {
        _ = session.closed() => Ok(()),
        _ = session.wait_for_shutdown_and_drain() => Ok(()),
        result = tasks.join_next() => match result {
            Some(Ok(result)) => result,
            Some(Err(error)) => Err(AnyTlsError::Io(std::io::Error::other(error))),
            None => Ok(()),
        }
    };
    // close() cancels blocked reads/writes and wakes every live stream.
    session.close().await?;
    // Allow the task that initiated close to finish cleanup before cancellation.
    // Session shutdown itself bounds its transport work to one second.
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    match result {
        Err(AnyTlsError::SessionClosed) => Ok(()),
        other => other,
    }
}

async fn run_stream_handlers(
    session: Arc<Session>,
    mut streams: mpsc::UnboundedReceiver<Arc<crate::session::Stream>>,
    callback: Option<StreamCallback>,
    udp_init_timeout: Duration,
) -> Result<()> {
    let mut handlers = JoinSet::new();
    loop {
        tokio::select! {
            _ = session.closed() => return Ok(()),
            result = handlers.join_next(), if !handlers.is_empty() => {
                if let Some(Err(error)) = result {
                    tracing::error!("[Server] Stream task failed: {}", error);
                }
            }
            stream = streams.recv() => {
                let Some(stream) = stream else { return Ok(()); };
                if stream.is_overloaded() || stream.peer_fin_drain_expired() {
                    continue;
                }
                let session = session.clone();
                let callback = callback.clone();
                let span = info_span!("anytls.stream.proxy", session_id = session.id(), stream_id = stream.id());
                handlers.spawn({
                    let stream = stream.clone();
                    async move {
                        if stream.wait_until_slow().await {
                            tracing::debug!(stream_id = stream.id(), "Closing stalled inbound stream");
                            stream.terminate_overload();
                        }
                    }
                });
                handlers.spawn(async move {
                    let admission_lease = stream.admission_lease();
                    if stream.is_overloaded() || stream.peer_fin_drain_expired() {
                        return;
                    }
                    if let Some(callback) = callback {
                        callback(stream.clone());
                        if admission_lease.is_some() {
                            stream.closed().await;
                            stream.wait_for_admission_release().await;
                        }
                    } else {
                        let _admission_lease = admission_lease;
                        let handler_stream = stream.clone();
                        if let Err(error) = TcpProxyHandler::new()
                            .handle_stream_with_udp_timeout(stream, session, udp_init_timeout)
                            .await
                        {
                            tracing::debug!("[Proxy] Handler ended: {}", error);
                        }
                        if handler_stream.has_peer_fin() {
                            handler_stream.release_admission();
                        }
                    }
                }.instrument(span));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Command, Frame, FrameCodec, MAX_FRAME_PAYLOAD_SIZE};
    use crate::util::tls::default_crypto_provider;
    use crate::util::{create_server_config, generate_key_pair};
    use bytes::{Bytes, BytesMut};
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex, sink};
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;
    use tokio::time::timeout;
    use tokio_rustls::TlsConnector;
    use tokio_util::codec::{Decoder, Encoder};

    const TEST_DEADLINE: Duration = Duration::from_secs(3);

    fn server() -> Server {
        Server::new(
            "test-password",
            Arc::new(TlsAcceptor::from(create_server_config().unwrap())),
            PaddingFactory::default(),
            None,
        )
    }

    fn test_handshake_permit() -> OwnedSemaphorePermit {
        try_acquire_handshake_permit(&Arc::new(Semaphore::new(1))).unwrap()
    }

    fn test_context(
        tls_config: Arc<TlsAcceptor>,
        handshake_timeout: Duration,
    ) -> (ConnectionContext, watch::Sender<bool>) {
        let (shutdown_tx, shutdown) = watch::channel(false);
        (
            ConnectionContext {
                tls_config,
                password_hash: hash_password("test-password"),
                padding: PaddingFactory::default(),
                on_new_stream: None,
                udp_init_timeout: Duration::ZERO,
                metrics: Arc::new(ServerMetrics::default()),
                server_settings: None,
                handshake_timeout,
                shutdown,
                max_streams_per_session: DEFAULT_MAX_STREAMS_PER_SESSION,
                total_streams: Arc::new(AdmissionLimit::new(DEFAULT_MAX_STREAMS)),
                inbound_bytes: Arc::new(InboundByteBudget::default()),
            },
            shutdown_tx,
        )
    }

    fn tls_configs() -> (Arc<TlsAcceptor>, Arc<rustls::ClientConfig>) {
        let (certificate, key) = generate_key_pair().unwrap();
        let server_config = rustls::ServerConfig::builder_with_provider(default_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(default_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (
            Arc::new(TlsAcceptor::from(Arc::new(server_config))),
            Arc::new(client_config),
        )
    }

    async fn send_frame(stream: &mut tokio_rustls::client::TlsStream<TcpStream>, frame: Frame) {
        let mut bytes = BytesMut::new();
        FrameCodec.encode(frame, &mut bytes).unwrap();
        stream.write_all(&bytes).await.unwrap();
    }

    async fn read_frame(
        stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
        bytes: &mut BytesMut,
    ) -> Frame {
        let mut codec = FrameCodec;
        loop {
            if let Some(frame) = codec.decode(bytes).unwrap() {
                return frame;
            }
            assert_ne!(stream.read_buf(bytes).await.unwrap(), 0);
        }
    }

    struct RunningServer {
        address: std::net::SocketAddr,
        client_config: Arc<rustls::ClientConfig>,
        shutdown: Option<oneshot::Sender<()>>,
        serving: tokio::task::JoinHandle<Result<()>>,
    }

    impl RunningServer {
        async fn start(server: Server, client_config: Arc<rustls::ClientConfig>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
            let serving = tokio::spawn(async move {
                server
                    .serve_until(
                        listener,
                        async move {
                            let _ = shutdown_rx.await;
                        },
                        Duration::from_secs(1),
                    )
                    .await
            });
            Self {
                address,
                client_config,
                shutdown: Some(shutdown_tx),
                serving,
            }
        }

        async fn connect(&self) -> TestClient {
            TestClient::connect(self.address, self.client_config.clone()).await
        }

        async fn stop(self) {
            let _ = self.shutdown.unwrap().send(());
            timeout(TEST_DEADLINE, self.serving)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }

    async fn start_server_until(
        server: Arc<Server>,
        drain_timeout: Duration,
    ) -> (
        std::net::SocketAddr,
        oneshot::Sender<()>,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let serving = tokio::spawn(async move {
            server
                .serve_until(
                    listener,
                    async move {
                        let _ = shutdown_rx.await;
                    },
                    drain_timeout,
                )
                .await
        });
        (address, shutdown_tx, serving)
    }

    struct TestClient {
        stream: tokio_rustls::client::TlsStream<TcpStream>,
        buffered: BytesMut,
    }

    impl TestClient {
        async fn connect(
            address: std::net::SocketAddr,
            client_config: Arc<rustls::ClientConfig>,
        ) -> Self {
            let tcp = TcpStream::connect(address).await.unwrap();
            let connector = TlsConnector::from(client_config);
            let mut stream = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            stream
                .write_all(&hash_password("test-password"))
                .await
                .unwrap();
            stream.write_all(&0u16.to_be_bytes()).await.unwrap();
            Self {
                stream,
                buffered: BytesMut::new(),
            }
        }

        async fn settings(&mut self) {
            send_frame(
                &mut self.stream,
                Frame::with_data(Command::Settings, 0, Bytes::from_static(b"v=2")),
            )
            .await;
        }

        async fn send(&mut self, frame: Frame) {
            send_frame(&mut self.stream, frame).await;
        }

        async fn flush(&mut self) {
            self.stream.flush().await.unwrap();
        }

        async fn next_frame(&mut self) -> Frame {
            timeout(
                TEST_DEADLINE,
                read_frame(&mut self.stream, &mut self.buffered),
            )
            .await
            .unwrap()
        }

        async fn frame_for(&mut self, command: Command, stream_id: u32) -> Frame {
            loop {
                let frame = self.next_frame().await;
                if frame.cmd == command && frame.stream_id == stream_id {
                    return frame;
                }
            }
        }

        async fn rejected_syn(&mut self, stream_id: u32) {
            let frame = self.frame_for(Command::SynAck, stream_id).await;
            assert!(!frame.data.is_empty());
        }
    }

    async fn expect_accepted(receiver: &mut mpsc::UnboundedReceiver<u32>, stream_id: u32) {
        assert_eq!(
            timeout(TEST_DEADLINE, receiver.recv())
                .await
                .unwrap()
                .unwrap(),
            stream_id
        );
    }

    #[tokio::test]
    async fn udp_init_timeout_sends_fin_and_frees_the_only_slot_for_another_stream() {
        let (tls_acceptor, client_config) = tls_configs();
        let server = Server::new(
            "test-password",
            tls_acceptor,
            PaddingFactory::default(),
            None,
        )
        .with_udp_init_timeout(Duration::from_millis(100))
        .with_stream_limits(1, 1)
        .unwrap();
        let metrics = server.metrics.clone();
        let running = RunningServer::start(server, client_config).await;
        let mut client = running.connect().await;
        client.settings().await;

        // Both streams stop after the outer SOCKS address, before the UoT mode.
        let address = Bytes::from_static(b"\x03\x17sp.v2.udp-over-tcp.arpa\0\0");
        for id in [1, 2] {
            client.send(Frame::control(Command::Syn, id)).await;
            client.send(Frame::data(id, address.clone())).await;
            assert!(client.frame_for(Command::SynAck, id).await.data.is_empty());
            client.frame_for(Command::Fin, id).await;
        }
        running.stop().await;
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot["uot_initializing"], 0);
        assert_eq!(snapshot["uot_first_byte_timeouts_total"], 2);
        assert_eq!(snapshot["uot_header_timeouts_total"], 0);
    }

    #[test]
    fn handshake_admission_is_bounded_and_released() {
        let slots = Arc::new(Semaphore::new(1));
        let permit = try_acquire_handshake_permit(&slots).unwrap();
        assert!(try_acquire_handshake_permit(&slots).is_none());

        drop(permit);
        assert!(try_acquire_handshake_permit(&slots).is_some());
    }

    #[test]
    fn accept_backoff_grows_to_a_bounded_maximum() {
        let mut backoff = ACCEPT_BACKOFF_MIN;
        for expected_ms in [200, 400, 800, 1000, 1000] {
            backoff = next_accept_backoff(backoff);
            assert_eq!(backoff, Duration::from_millis(expected_ms));
        }
    }

    #[tokio::test]
    async fn incomplete_tls_handshake_has_a_deadline() {
        let server = server();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let accepted = listener.accept().await.unwrap();
        let tls_config = server.tls_config.read().unwrap().clone();
        let (context, _shutdown_tx) = test_context(tls_config, Duration::from_millis(50));
        let result = timeout(
            TEST_DEADLINE,
            handle_connection(accepted, test_handshake_permit(), context),
        )
        .await
        .unwrap();
        assert!(
            matches!(result, Err(AnyTlsError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
        );
        assert_eq!(
            timeout(TEST_DEADLINE, client.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn completed_tls_without_authentication_has_a_deadline() {
        let (acceptor, client_config) = tls_configs();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let accepted = listener.accept().await.unwrap();
        let (context, _shutdown_tx) = test_context(acceptor, Duration::from_millis(500));
        let handler = tokio::spawn(handle_connection(
            accepted,
            test_handshake_permit(),
            context,
        ));
        let connector = TlsConnector::from(client_config);
        let _tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let result = timeout(TEST_DEADLINE, handler).await.unwrap().unwrap();
        assert!(
            matches!(result, Err(AnyTlsError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut)
        );
    }

    #[tokio::test]
    async fn peer_eof_releases_session_and_callback_cycle() {
        let (reader, mut peer) = duplex(64);
        let (tx, rx) = mpsc::unbounded_channel();
        let mut session = Session::new_server(reader, sink(), PaddingFactory::default());
        session.set_stream_callback(tx);
        let session = Arc::new(session);
        let weak = Arc::downgrade(&session);
        let handler = tokio::spawn(run_session(session, rx, None, Duration::ZERO));
        peer.shutdown().await.unwrap();
        timeout(TEST_DEADLINE, handler)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            weak.upgrade().is_none(),
            "server tasks retained a closed session"
        );
    }

    async fn wait_for_permits(server: &Server, count: usize) {
        timeout(TEST_DEADLINE, async {
            while server.connection_limit.permits.available_permits() != count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    async fn wait_for_stream_permits(server: &Server, count: usize) {
        timeout(TEST_DEADLINE, async {
            while server.stream_limit.permits.available_permits() != count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn connection_limit_rejects_excess_and_recovers_after_timeout() {
        let server = Arc::new(
            server()
                .with_connection_limits(1, Duration::from_millis(500))
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let serving = tokio::spawn({
            let server = server.clone();
            async move { server.serve(listener).await }
        });
        let mut first = TcpStream::connect(address).await.unwrap();
        wait_for_permits(&server, 0).await;
        let mut excess = TcpStream::connect(address).await.unwrap();
        assert_eq!(
            timeout(TEST_DEADLINE, excess.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(
            timeout(TEST_DEADLINE, first.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        wait_for_permits(&server, 1).await;
        let mut next = TcpStream::connect(address).await.unwrap();
        wait_for_permits(&server, 0).await;
        let metrics = server.metrics();
        assert_eq!(metrics["connections_active"], 1);
        assert_eq!(metrics["connections_total"], 2);
        assert_eq!(metrics["connections_peak"], 1);
        // Dropping the serving future also owns and cancels accepted connections.
        serving.abort();
        let _ = serving.await;
        wait_for_permits(&server, 1).await;
        assert_eq!(server.metrics()["connections_active"], 0);
        assert_eq!(
            timeout(TEST_DEADLINE, next.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_rejects_new_streams_and_drains_existing_streams_through_fin() {
        let (tls_acceptor, client_config) = tls_configs();
        let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
        let server = Server::new(
            "test-password",
            tls_acceptor,
            PaddingFactory::default(),
            None,
        )
        .with_stream_handler(move |stream| {
            accepted_tx.send(stream.id()).unwrap();
            tokio::spawn(async move {
                for payload_len in [b"before drain".len(), b"still draining".len()] {
                    let mut buffer = vec![0; payload_len];
                    let result = {
                        let mut reader = stream.reader().lock().await;
                        reader.read_exact(&mut buffer).await
                    };
                    if result.is_err() || stream.send_data(Bytes::from(buffer)).await.is_err() {
                        return;
                    }
                }
                stream.close();
            });
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let (shutdown_seen_tx, shutdown_seen_rx) = oneshot::channel::<()>();
        let serving = tokio::spawn(async move {
            server
                .serve_until(
                    listener,
                    async move {
                        let _ = shutdown_rx.await;
                        let _ = shutdown_seen_tx.send(());
                    },
                    Duration::from_secs(2),
                )
                .await
        });

        let tcp = TcpStream::connect(address).await.unwrap();
        let connector = TlsConnector::from(client_config);
        let mut client = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        client
            .write_all(&hash_password("test-password"))
            .await
            .unwrap();
        client.write_all(&0u16.to_be_bytes()).await.unwrap();
        send_frame(
            &mut client,
            Frame::with_data(Command::Settings, 0, Bytes::from_static(b"v=2")),
        )
        .await;
        send_frame(&mut client, Frame::control(Command::Syn, 1)).await;
        assert_eq!(
            timeout(TEST_DEADLINE, accepted_rx.recv())
                .await
                .unwrap()
                .unwrap(),
            1
        );

        send_frame(
            &mut client,
            Frame::data(1, Bytes::from_static(b"before drain")),
        )
        .await;
        let mut buffered = BytesMut::new();
        loop {
            let frame = timeout(TEST_DEADLINE, read_frame(&mut client, &mut buffered))
                .await
                .unwrap();
            if frame.cmd == Command::Push && frame.stream_id == 1 {
                assert_eq!(frame.data, Bytes::from_static(b"before drain"));
                break;
            }
        }

        let started = tokio::time::Instant::now();
        shutdown_tx.send(()).unwrap();
        timeout(TEST_DEADLINE, shutdown_seen_rx)
            .await
            .unwrap()
            .unwrap();
        let listener_probe = tokio::spawn(async move { TcpStream::connect(address).await });

        send_frame(&mut client, Frame::control(Command::Syn, 2)).await;
        let rejection = timeout(TEST_DEADLINE, async {
            loop {
                let frame = read_frame(&mut client, &mut buffered).await;
                if frame.cmd == Command::SynAck && frame.stream_id == 2 {
                    break frame;
                }
            }
        })
        .await
        .unwrap();
        assert!(!rejection.data.is_empty());
        send_frame(&mut client, Frame::data(2, Bytes::from_static(b"rejected"))).await;
        send_frame(
            &mut client,
            Frame::data(1, Bytes::from_static(b"still draining")),
        )
        .await;
        let mut saw_existing_stream_data = false;
        let mut saw_existing_stream_fin = false;
        timeout(TEST_DEADLINE, async {
            while !saw_existing_stream_data || !saw_existing_stream_fin {
                let frame = read_frame(&mut client, &mut buffered).await;
                if frame.cmd == Command::Push && frame.stream_id == 1 {
                    assert_eq!(frame.data, Bytes::from_static(b"still draining"));
                    saw_existing_stream_data = true;
                } else if frame.cmd == Command::Fin && frame.stream_id == 1 {
                    assert!(
                        saw_existing_stream_data,
                        "the server should write queued stream data before its FIN"
                    );
                    saw_existing_stream_fin = true;
                }
            }
        })
        .await
        .unwrap();

        timeout(TEST_DEADLINE, serving)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "a session should finish draining after its stream FIN is written"
        );
        assert!(
            match timeout(TEST_DEADLINE, client.read(&mut [0])).await.unwrap() {
                Ok(0) => true,
                Err(error) => matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                ),
                Ok(_) => false,
            },
            "a drained session should close its TLS connection"
        );
        assert!(
            timeout(Duration::from_secs(10), listener_probe)
                .await
                .expect("listener-close probe timed out")
                .expect("listener-close probe task panicked")
                .is_err(),
            "listener should reject a connection after shutdown"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_closes_an_idle_session_without_waiting_for_the_deadline() {
        let (tls_acceptor, client_config) = tls_configs();
        let server = Arc::new(Server::new(
            "test-password",
            tls_acceptor,
            PaddingFactory::default(),
            None,
        ));
        let (address, shutdown_tx, serving) =
            start_server_until(server, Duration::from_secs(2)).await;
        let mut client = TestClient::connect(address, client_config).await;
        client.settings().await;
        client.frame_for(Command::ServerSettings, 0).await;

        let started = tokio::time::Instant::now();
        shutdown_tx.send(()).unwrap();
        timeout(TEST_DEADLINE, serving)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        assert!(
            started.elapsed() < Duration::from_secs(1),
            "an idle session should close immediately after shutdown"
        );
        assert!(
            matches!(
                timeout(TEST_DEADLINE, client.stream.read(&mut [0]))
                    .await
                    .unwrap(),
                Ok(0) | Err(_)
            ),
            "shutdown should close the idle TLS connection"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_force_closes_a_session_with_an_unfinished_stream_at_deadline() {
        let (tls_acceptor, client_config) = tls_configs();
        let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
        let server = Arc::new(
            Server::new(
                "test-password",
                tls_acceptor,
                PaddingFactory::default(),
                None,
            )
            // Even a configured limit larger than the SID space must wait for this stream.
            .with_stream_limits(Semaphore::MAX_PERMITS, 1)
            .unwrap()
            .with_stream_handler(move |stream| {
                accepted_tx.send(stream.id()).unwrap();
            }),
        );
        let drain_timeout = Duration::from_millis(200);
        let (address, shutdown_tx, serving) = start_server_until(server, drain_timeout).await;
        let mut client = TestClient::connect(address, client_config).await;
        client.settings().await;
        client.frame_for(Command::ServerSettings, 0).await;
        client.send(Frame::control(Command::Syn, 1)).await;
        expect_accepted(&mut accepted_rx, 1).await;

        let started = tokio::time::Instant::now();
        shutdown_tx.send(()).unwrap();
        timeout(TEST_DEADLINE, serving)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        assert!(
            started.elapsed() >= drain_timeout.saturating_sub(Duration::from_millis(50)),
            "an unfinished stream should remain admitted until the drain deadline"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "an unfinished stream should be terminated at the shared drain deadline"
        );
        assert!(
            matches!(
                timeout(TEST_DEADLINE, client.stream.read(&mut [0]))
                    .await
                    .unwrap(),
                Ok(0) | Err(_)
            ),
            "the shared deadline should close the remaining TLS connection"
        );
    }

    #[tokio::test]
    async fn shutdown_cancels_an_accepted_stalled_handshake_before_the_drain_deadline() {
        let server = Arc::new(
            server()
                .with_connection_limits(1, Duration::from_secs(1))
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let serving_server = server.clone();
        let serving = tokio::spawn(async move {
            serving_server
                .serve_until(
                    listener,
                    async move {
                        let _ = shutdown_rx.await;
                    },
                    Duration::from_secs(1),
                )
                .await
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        wait_for_permits(&server, 0).await;
        client.write_all(&[0x16]).await.unwrap();
        let started = tokio::time::Instant::now();
        shutdown_tx.send(()).unwrap();
        timeout(TEST_DEADLINE, serving)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "accepted handshake should be canceled without consuming the drain grace"
        );
        assert!(
            matches!(
                timeout(TEST_DEADLINE, client.read(&mut [0])).await.unwrap(),
                Ok(0) | Err(_)
            ),
            "the stalled handshake must be terminated"
        );
    }

    #[tokio::test]
    async fn active_stream_limit_rejects_the_seventeenth_syn() {
        let (tls_acceptor, client_config) = tls_configs();
        let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
        let server = Server::new(
            "test-password",
            tls_acceptor,
            PaddingFactory::default(),
            None,
        )
        .with_stream_handler(move |stream| {
            accepted_tx.send(stream.id()).unwrap();
        });
        let running = RunningServer::start(server, client_config).await;
        let mut client = running.connect().await;
        client.settings().await;

        for stream_id in 1..=16 {
            client.send(Frame::control(Command::Syn, stream_id)).await;
            expect_accepted(&mut accepted_rx, stream_id).await;
        }

        client.send(Frame::control(Command::Syn, 17)).await;
        let outcome = timeout(TEST_DEADLINE, async {
            loop {
                tokio::select! {
                    Some(stream_id) = accepted_rx.recv() => {
                        if stream_id == 17 {
                            break "accepted";
                        }
                    }
                    frame = client.next_frame() => {
                        if frame.cmd == Command::SynAck && frame.stream_id == 17 {
                            break "rejected";
                        }
                    }
                }
            }
        })
        .await;

        drop(client);
        running.stop().await;

        assert_eq!(
            outcome.unwrap(),
            "rejected",
            "the seventeenth active SYN should be rejected without creating a stream"
        );
    }

    #[tokio::test]
    async fn stalled_stream_does_not_block_a_healthy_stream() {
        let (tls_acceptor, client_config) = tls_configs();
        let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
        let server = Server::new(
            "test-password",
            tls_acceptor,
            PaddingFactory::default(),
            None,
        )
        .with_stream_handler(move |stream| {
            accepted_tx.send(stream.id()).unwrap();
            if stream.id() == 2 {
                tokio::spawn(async move {
                    let mut payload = [0; 4];
                    let read = {
                        let mut reader = stream.reader().lock().await;
                        reader.read_exact(&mut payload).await
                    };
                    if read.is_ok() {
                        let _ = stream.send_data(Bytes::copy_from_slice(&payload)).await;
                    }
                    stream.close();
                });
            }
        });
        let running = RunningServer::start(server, client_config).await;
        let mut client = running.connect().await;
        client.settings().await;
        for stream_id in [1, 2] {
            client.send(Frame::control(Command::Syn, stream_id)).await;
            expect_accepted(&mut accepted_rx, stream_id).await;
        }

        let large_frame = Bytes::from(vec![0x41; MAX_FRAME_PAYLOAD_SIZE]);
        let sent = timeout(TEST_DEADLINE, async {
            // Sixteen maximum-sized frames are just under the 1 MiB per-stream
            // cap; the seventeenth must overload only stream 1. Do not send a
            // much larger burst after that decision, since it only measures
            // TLS throughput instead of stream isolation.
            for _ in 0..17 {
                client.send(Frame::data(1, large_frame.clone())).await;
            }
            client
                .send(Frame::data(2, Bytes::from_static(b"live")))
                .await;
            client.flush().await;
        })
        .await;

        let response = timeout(TEST_DEADLINE, async {
            loop {
                let frame = client.next_frame().await;
                if frame.cmd == Command::Push && frame.stream_id == 2 {
                    break frame.data;
                }
            }
        })
        .await;

        drop(client);
        running.stop().await;

        sent.expect("slow-stream burst should not block the client writer");
        assert_eq!(
            response.expect("healthy stream should continue while another stream is stalled"),
            Bytes::from_static(b"live")
        );
    }

    #[tokio::test]
    async fn overloaded_stream_releases_admission_without_waiting_for_reader_lock() {
        let (tls_acceptor, client_config) = tls_configs();
        let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
        let server = Server::new(
            "test-password",
            tls_acceptor,
            PaddingFactory::default(),
            None,
        )
        .with_stream_limits(1, 1)
        .unwrap()
        .with_stream_handler(move |stream| {
            accepted_tx.send(stream.id()).unwrap();
            tokio::spawn(async move {
                let _reader = stream.reader().lock().await;
                stream.closed().await;
            });
        });
        let running = RunningServer::start(server, client_config).await;
        let mut client = running.connect().await;
        client.settings().await;
        client.send(Frame::control(Command::Syn, 1)).await;
        expect_accepted(&mut accepted_rx, 1).await;

        let large_frame = Bytes::from(vec![0x52; MAX_FRAME_PAYLOAD_SIZE]);
        for _ in 0..17 {
            client.send(Frame::data(1, large_frame.clone())).await;
        }
        client.frame_for(Command::Fin, 1).await;

        client.send(Frame::control(Command::Syn, 2)).await;
        expect_accepted(&mut accepted_rx, 2).await;

        client.send(Frame::control(Command::Fin, 2)).await;
        drop(client);
        running.stop().await;
    }

    #[tokio::test]
    async fn session_and_server_stream_limits_release_after_peer_fin_drain() {
        let (tls_acceptor, client_config) = tls_configs();
        let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
        let server = Server::new(
            "test-password",
            tls_acceptor,
            PaddingFactory::default(),
            None,
        )
        .with_stream_limits(1, 1)
        .unwrap()
        .with_stream_handler(move |stream| {
            accepted_tx.send(stream.id()).unwrap();
            tokio::spawn(async move {
                let _reader = stream.reader().lock().await;
                stream.closed().await;
            });
        });
        let running = RunningServer::start(server, client_config).await;
        let mut first = running.connect().await;
        first.settings().await;
        first.send(Frame::control(Command::Syn, 1)).await;
        expect_accepted(&mut accepted_rx, 1).await;
        first.send(Frame::control(Command::Syn, 2)).await;
        first.rejected_syn(2).await;

        let mut second = running.connect().await;
        second.settings().await;
        second.send(Frame::control(Command::Syn, 1)).await;
        second.rejected_syn(1).await;

        first.send(Frame::control(Command::Fin, 1)).await;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        first.send(Frame::control(Command::Syn, 3)).await;
        expect_accepted(&mut accepted_rx, 3).await;
        second.send(Frame::control(Command::Syn, 2)).await;
        second.rejected_syn(2).await;

        first.send(Frame::control(Command::Fin, 3)).await;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        second.send(Frame::control(Command::Syn, 3)).await;
        expect_accepted(&mut accepted_rx, 3).await;

        second.send(Frame::control(Command::Fin, 3)).await;
        drop(first);
        drop(second);
        running.stop().await;
    }

    #[tokio::test]
    async fn uot_pressure_observation_keeps_admission_protocol_and_reuses_released_slots() {
        let (tls_acceptor, client_config) = tls_configs();
        let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
        let server = Server::new(
            "test-password",
            tls_acceptor,
            PaddingFactory::default(),
            None,
        )
        .with_stream_limits(1, 1)
        .unwrap()
        .with_uot_pressure_observation(true)
        .with_stream_handler(move |stream| {
            accepted_tx.send(stream.clone()).unwrap();
            tokio::spawn(async move {
                stream.closed().await;
                stream.release_admission();
            });
        });
        let metrics = server.metrics.clone();
        let total_streams = server.stream_limit.permits.clone();
        let running = RunningServer::start(server, client_config).await;
        let mut first = running.connect().await;
        let mut second = running.connect().await;
        first.settings().await;
        second.settings().await;

        first.send(Frame::control(Command::Syn, 1)).await;
        let accepted = timeout(TEST_DEADLINE, accepted_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted.id(), 1);
        drop(accepted);

        first.send(Frame::control(Command::Syn, 2)).await;
        let local_rejection = first.frame_for(Command::SynAck, 2).await;
        assert_eq!(
            local_rejection.data,
            Bytes::from_static(b"server stream limit reached")
        );

        second.send(Frame::control(Command::Syn, 1)).await;
        let global_rejection = second.frame_for(Command::SynAck, 1).await;
        assert_eq!(
            global_rejection.data,
            Bytes::from_static(b"server stream limit reached")
        );
        assert_eq!(metrics.pressure.rejection_counts(), (1, 1, 0));

        first.send(Frame::control(Command::Fin, 1)).await;
        timeout(TEST_DEADLINE, async {
            while total_streams.available_permits() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("peer FIN should release the global stream permit");

        second.send(Frame::control(Command::Syn, 2)).await;
        let reused = timeout(TEST_DEADLINE, accepted_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reused.id(), 2);
        assert_eq!(metrics.pressure.rejection_counts(), (1, 1, 0));
        drop(reused);

        second.send(Frame::control(Command::Fin, 2)).await;
        drop(first);
        drop(second);
        running.stop().await;
    }

    #[tokio::test]
    async fn hard_connection_cancellation_releases_retained_reader_resources_on_server_reuse() {
        let (tls_acceptor, client_config) = tls_configs();
        let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
        let server = Arc::new(
            Server::new(
                "test-password",
                tls_acceptor,
                PaddingFactory::default(),
                None,
            )
            .with_stream_limits(1, 1)
            .unwrap()
            .with_stream_handler(move |stream| {
                accepted_tx.send(stream).unwrap();
            }),
        );

        let (address, stop, serving) =
            start_server_until(server.clone(), Duration::from_millis(40)).await;
        let mut first = TestClient::connect(address, client_config.clone()).await;
        first.settings().await;
        first.send(Frame::control(Command::Syn, 1)).await;
        let retained_stream = timeout(TEST_DEADLINE, accepted_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let retained_reader = retained_stream.reader().clone();
        drop(retained_stream);
        first
            .send(Frame::data(1, Bytes::from_static(b"unread")))
            .await;
        timeout(TEST_DEADLINE, async {
            while server.inbound_bytes.used() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        stop.send(()).unwrap();
        timeout(TEST_DEADLINE, serving)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        wait_for_stream_permits(&server, 1).await;
        assert_eq!(server.inbound_bytes.used(), 0);
        let mut buffer = [0; 16];
        assert_eq!(
            timeout(TEST_DEADLINE, async {
                retained_reader.lock().await.read(&mut buffer).await
            })
            .await
            .unwrap()
            .unwrap(),
            0,
            "session cancellation should wake a retained reader after the Stream handle is dropped"
        );

        // Reuse the same Server, global semaphore, and byte budget while the
        // first Arc<Stream> remains alive in this test.
        let (address, stop, serving) =
            start_server_until(server.clone(), Duration::from_millis(40)).await;
        let mut second = TestClient::connect(address, client_config).await;
        second.settings().await;
        second.send(Frame::control(Command::Syn, 1)).await;
        let next_stream = timeout(TEST_DEADLINE, accepted_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(next_stream.id(), 1);

        stop.send(()).unwrap();
        timeout(TEST_DEADLINE, serving)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        wait_for_stream_permits(&server, 1).await;
        assert_eq!(server.inbound_bytes.used(), 0);
        drop(first);
        drop(second);
    }

    #[tokio::test]
    async fn managed_pause_and_retire_preserve_established_sessions() {
        let (tls_acceptor, client_config) = tls_configs();
        let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
        let server = Server::new(
            "test-password",
            tls_acceptor,
            PaddingFactory::default(),
            None,
        )
        .with_stream_handler(move |stream| {
            accepted_tx.send(stream.id()).unwrap();
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (transition_tx, transition_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let serving = tokio::spawn(async move {
            server
                .serve_managed(
                    listener,
                    transition_rx,
                    async move {
                        let _ = stop_rx.await;
                    },
                    Duration::from_secs(1),
                )
                .await
        });

        apply_managed_transition(
            &transition_tx,
            ManagedServerState {
                phase: ManagedPhase::Trial,
                retirement_timeout: None,
                retirement_deadline: None,
            },
        )
        .await;
        let mut established = TestClient::connect(address, client_config.clone()).await;
        established.settings().await;
        established.send(Frame::control(Command::Syn, 1)).await;
        assert_eq!(
            timeout(TEST_DEADLINE, accepted_rx.recv()).await.unwrap(),
            Some(1)
        );

        apply_managed_transition(
            &transition_tx,
            ManagedServerState {
                phase: ManagedPhase::Paused,
                retirement_timeout: None,
                retirement_deadline: None,
            },
        )
        .await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let waiting_tcp = TcpStream::connect(address).await.unwrap();
        let connector = TlsConnector::from(client_config);
        assert!(
            timeout(
                Duration::from_millis(50),
                connector.connect(ServerName::try_from("localhost").unwrap(), waiting_tcp)
            )
            .await
            .is_err(),
            "paused listener must leave new TLS handshakes queued"
        );

        established.send(Frame::control(Command::Syn, 2)).await;
        assert_eq!(
            timeout(TEST_DEADLINE, accepted_rx.recv()).await.unwrap(),
            Some(2)
        );

        apply_managed_transition(
            &transition_tx,
            ManagedServerState {
                phase: ManagedPhase::Retired,
                retirement_timeout: Some(Duration::from_secs(2)),
                retirement_deadline: None,
            },
        )
        .await;
        established.send(Frame::control(Command::Syn, 3)).await;
        assert_eq!(
            timeout(TEST_DEADLINE, accepted_rx.recv()).await.unwrap(),
            Some(3)
        );
        drop(established);
        timeout(TEST_DEADLINE, serving)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        drop(stop_tx);
    }

    #[tokio::test]
    async fn managed_retirement_keeps_uot_pressure_sampling_until_sessions_drain() {
        let (tls_acceptor, client_config) = tls_configs();
        let server = Arc::new(
            Server::new(
                "test-password",
                tls_acceptor,
                PaddingFactory::default(),
                None,
            )
            .with_uot_pressure_observation(true),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (transition_tx, transition_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let serving = {
            let server = server.clone();
            tokio::spawn(async move {
                server
                    .serve_managed(
                        listener,
                        transition_rx,
                        async move {
                            let _ = stop_rx.await;
                        },
                        Duration::from_secs(1),
                    )
                    .await
            })
        };

        apply_managed_transition(
            &transition_tx,
            ManagedServerState {
                phase: ManagedPhase::Trial,
                retirement_timeout: None,
                retirement_deadline: None,
            },
        )
        .await;
        let mut established = TestClient::connect(address, client_config).await;
        established.settings().await;

        let rejection = crate::session::flow_control::AdmissionFailure::Global;
        server.metrics.pressure.reject(rejection);
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        server.metrics.pressure.reject(rejection);
        timeout(Duration::from_secs(4), async {
            while server.metrics()["pressure_active"] == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("server should observe sustained global stream pressure");

        apply_managed_transition(
            &transition_tx,
            ManagedServerState {
                phase: ManagedPhase::Retired,
                retirement_timeout: None,
                retirement_deadline: None,
            },
        )
        .await;
        tokio::time::sleep(Duration::from_millis(6_500)).await;
        assert_eq!(
            server.metrics()["pressure_active"],
            0,
            "pressure should recover while the retired session is still draining"
        );

        drop(established);
        timeout(TEST_DEADLINE, serving)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        drop(stop_tx);
    }

    async fn apply_managed_transition(
        sender: &mpsc::UnboundedSender<ManagedTransition>,
        state: ManagedServerState,
    ) {
        let (observed, observed_rx) = oneshot::channel();
        let (response_finished, response_finished_rx) = oneshot::channel();
        assert!(
            sender
                .send(ManagedTransition {
                    state,
                    observed,
                    response_finished: response_finished_rx,
                })
                .is_ok()
        );
        let observed_state = timeout(TEST_DEADLINE, observed_rx).await.unwrap().unwrap();
        assert_eq!(observed_state.phase, state.phase);
        let _ = response_finished.send(());
    }
}
