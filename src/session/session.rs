//! Session implementation for AnyTLS protocol

use crate::padding::PaddingFactory;
use crate::protocol::{Command, Frame, FrameCodec, MAX_FRAME_PAYLOAD_SIZE};
use crate::session::flow_control::{
    EnqueueResult, InboundByteBudget, InboundFlow, ServerFlowRegistry, StreamAdmission,
};
use crate::session::server_metrics::{AdmissionLimit, ServerMetrics};
use crate::session::uot_observer::UotObserver;
use crate::session::{STREAM_CHANNEL_CAPACITY, Stream};
use crate::util::{AnyTlsError, Result, StringMap};
use bytes::{Bytes, BytesMut};
use md5;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{RwLock, Semaphore, mpsc, watch};
use tokio::time::{self, Duration, Instant, MissedTickBehavior};
use tracing::{field, info_span};

static SESSION_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
use tokio_util::codec::Decoder;

/// Type alias for new stream callback channel
type NewStreamCallback =
    Arc<tokio::sync::Mutex<Option<tokio::sync::mpsc::UnboundedSender<Arc<Stream>>>>>;

#[derive(Clone)]
pub struct SessionHeartbeatConfig {
    pub interval: Duration,
    pub timeout: Duration,
}

struct HeartbeatState {
    interval: Duration,
    timeout: Duration,
    last_received: tokio::sync::Mutex<Instant>,
}

enum FrameWrite {
    Encoded(BytesMut),
    LargeData {
        header: [u8; crate::protocol::HEADER_OVERHEAD_SIZE],
        payload: Bytes,
    },
}

/// Session manages multiple streams over a single TLS connection
type StreamDataReceiver = mpsc::Receiver<(u32, Bytes)>;
const CONTROL_FRAME_QUEUE_CAPACITY: usize = 32;

#[derive(Clone)]
enum StreamReceiver {
    Channel(mpsc::Sender<Bytes>),
    Flow(Arc<InboundFlow>),
}

struct ServerStreamLimits {
    per_session: Arc<Semaphore>,
    capacity: u32,
    total: Arc<AdmissionLimit>,
    inbound_bytes: Arc<InboundByteBudget>,
    flows: Arc<ServerFlowRegistry>,
    metrics: Arc<ServerMetrics>,
}

pub struct Session {
    id: u64,
    peer_addr: Option<SocketAddr>,
    // Connection reader and writer (split TLS stream)
    reader: Arc<tokio::sync::Mutex<Box<dyn AsyncRead + Send + Unpin>>>,
    writer: Arc<tokio::sync::Mutex<Box<dyn AsyncWrite + Send + Unpin>>>,

    // Stream management - using Arc for sharing
    streams: Arc<RwLock<HashMap<u32, Arc<Stream>>>>,
    stream_id: Arc<std::sync::atomic::AtomicU32>,

    // Channel for receiving data from streams
    stream_data_tx: mpsc::Sender<(u32, Bytes)>,
    stream_data_rx: Arc<tokio::sync::Mutex<Option<StreamDataReceiver>>>,
    control_frame_tx: mpsc::Sender<Frame>,
    control_frame_rx: Arc<tokio::sync::Mutex<Option<mpsc::Receiver<Frame>>>>,

    // Channel for sending data to streams (stream_id -> sender)
    stream_receive_tx: Arc<RwLock<HashMap<u32, StreamReceiver>>>,

    // Session state
    is_closed: Arc<std::sync::atomic::AtomicBool>,
    received_settings: std::sync::atomic::AtomicBool,
    settings_lock: tokio::sync::Mutex<()>,
    last_peer_stream_id: std::sync::atomic::AtomicU32,
    last_rejected_stream_id: std::sync::atomic::AtomicU32,
    shutdown: watch::Receiver<bool>,

    // Server-side admission and queued-payload budgets. Clients keep their
    // existing bounded channel behavior.
    server_stream_limits: Option<ServerStreamLimits>,

    // Padding factory (wrapped in Arc for potential updates)
    padding: Arc<RwLock<Arc<PaddingFactory>>>,

    // Client/Server specific
    is_client: bool,
    send_padding: bool,
    pkt_counter: Arc<std::sync::atomic::AtomicU32>,

    // Peer version
    #[allow(dead_code)]
    peer_version: Arc<std::sync::atomic::AtomicU8>,

    // Session sequence number (for pool ordering)
    seq: Arc<std::sync::atomic::AtomicU64>,

    // Buffering state
    buffering: Arc<std::sync::atomic::AtomicBool>,
    buffer: Arc<tokio::sync::Mutex<Vec<u8>>>,

    // Server callback for new streams (optional)
    on_new_stream: Option<NewStreamCallback>,

    // Optional server settings to send to client
    server_settings: Option<StringMap>,

    // Heartbeat configuration (client side)
    heartbeat: Option<Arc<HeartbeatState>>,
    close_notify: watch::Sender<bool>,
    close_complete: tokio::sync::Mutex<bool>,
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(limits) = &self.server_stream_limits {
            limits.flows.cancel_all();
        }
    }
}

/// A cancelled shared-transport write may have emitted a partial frame. Never
/// let another stream reuse that byte stream; the session owner observes this
/// durable close notification and completes teardown.
struct TransportWriteGuard<'a> {
    session: &'a Session,
    complete: bool,
}

impl Drop for TransportWriteGuard<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.session
                .is_closed
                .store(true, std::sync::atomic::Ordering::Release);
            self.session.close_notify.send_replace(true);
        }
    }
}

impl Session {
    async fn handle_io_error(&self, context: &str, error: std::io::Error) -> AnyTlsError {
        tracing::error!(
            session_id = self.id(),
            peer_addr = self.peer_addr.as_ref().map(tracing::field::display),
            ctx = context,
            "[Session] IO error during {}: {}",
            context,
            error
        );
        if let Err(close_err) = self.close().await {
            tracing::warn!(
                session_id = self.id(),
                "[Session] Failed to close session after IO error: {}",
                close_err
            );
        }
        AnyTlsError::Io(error)
    }

    /// Create a new client session
    pub fn new_client<R, W>(
        reader: R,
        writer: W,
        padding: Arc<PaddingFactory>,
        heartbeat: Option<SessionHeartbeatConfig>,
    ) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (stream_data_tx, stream_data_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let (control_frame_tx, control_frame_rx) = mpsc::channel(CONTROL_FRAME_QUEUE_CAPACITY);
        let id = SESSION_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let heartbeat_state = heartbeat.map(|cfg| {
            Arc::new(HeartbeatState {
                interval: cfg.interval,
                timeout: cfg.timeout,
                last_received: tokio::sync::Mutex::new(Instant::now()),
            })
        });

        Self {
            id,
            peer_addr: None,
            reader: Arc::new(tokio::sync::Mutex::new(Box::new(reader))),
            writer: Arc::new(tokio::sync::Mutex::new(Box::new(writer))),
            streams: Arc::new(RwLock::new(HashMap::new())),
            stream_id: Arc::new(std::sync::atomic::AtomicU32::new(1)),
            stream_data_tx,
            stream_data_rx: Arc::new(tokio::sync::Mutex::new(Some(stream_data_rx))),
            control_frame_tx,
            control_frame_rx: Arc::new(tokio::sync::Mutex::new(Some(control_frame_rx))),
            stream_receive_tx: Arc::new(RwLock::new(HashMap::new())),
            is_closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            received_settings: std::sync::atomic::AtomicBool::new(false),
            settings_lock: tokio::sync::Mutex::new(()),
            last_peer_stream_id: std::sync::atomic::AtomicU32::new(0),
            last_rejected_stream_id: std::sync::atomic::AtomicU32::new(0),
            shutdown: watch::channel(false).1,
            server_stream_limits: None,
            padding: Arc::new(RwLock::new(padding)),
            is_client: true,
            send_padding: true,
            pkt_counter: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            peer_version: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            buffering: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            buffer: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            on_new_stream: None,
            server_settings: None,
            heartbeat: heartbeat_state,
            close_notify: watch::channel(false).0,
            close_complete: tokio::sync::Mutex::new(false),
        }
    }

    /// Create a new server session
    pub fn new_server<R, W>(reader: R, writer: W, padding: Arc<PaddingFactory>) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        Self::new_server_with_policy(reader, writer, padding, None)
    }

    pub(crate) fn new_server_with_limits<R, W>(
        reader: R,
        writer: W,
        padding: Arc<PaddingFactory>,
        max_streams_per_session: usize,
        total_streams: Arc<AdmissionLimit>,
        inbound_bytes: Arc<InboundByteBudget>,
        metrics: Arc<ServerMetrics>,
    ) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let max_streams_per_session = max_streams_per_session.min(u32::MAX as usize);
        Self::new_server_with_policy(
            reader,
            writer,
            padding,
            Some(ServerStreamLimits {
                per_session: Arc::new(Semaphore::new(max_streams_per_session)),
                capacity: max_streams_per_session as u32,
                total: total_streams,
                inbound_bytes,
                flows: ServerFlowRegistry::new(),
                metrics,
            }),
        )
    }

    fn new_server_with_policy<R, W>(
        reader: R,
        writer: W,
        padding: Arc<PaddingFactory>,
        server_stream_limits: Option<ServerStreamLimits>,
    ) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (stream_data_tx, stream_data_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let (control_frame_tx, control_frame_rx) = mpsc::channel(CONTROL_FRAME_QUEUE_CAPACITY);
        let id = SESSION_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        Self {
            id,
            peer_addr: None,
            reader: Arc::new(tokio::sync::Mutex::new(Box::new(reader))),
            writer: Arc::new(tokio::sync::Mutex::new(Box::new(writer))),
            streams: Arc::new(RwLock::new(HashMap::new())),
            stream_id: Arc::new(std::sync::atomic::AtomicU32::new(1)),
            stream_data_tx,
            stream_data_rx: Arc::new(tokio::sync::Mutex::new(Some(stream_data_rx))),
            control_frame_tx,
            control_frame_rx: Arc::new(tokio::sync::Mutex::new(Some(control_frame_rx))),
            stream_receive_tx: Arc::new(RwLock::new(HashMap::new())),
            is_closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            received_settings: std::sync::atomic::AtomicBool::new(false),
            settings_lock: tokio::sync::Mutex::new(()),
            last_peer_stream_id: std::sync::atomic::AtomicU32::new(0),
            last_rejected_stream_id: std::sync::atomic::AtomicU32::new(0),
            shutdown: watch::channel(false).1,
            server_stream_limits,
            padding: Arc::new(RwLock::new(padding)),
            is_client: false,
            send_padding: false,
            pkt_counter: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            peer_version: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            buffering: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            buffer: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            on_new_stream: None,
            server_settings: None,
            heartbeat: None,
            close_notify: watch::channel(false).0,
            close_complete: tokio::sync::Mutex::new(false),
        }
    }

    /// Session identifier (unique per runtime)
    pub fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn set_peer_addr(&mut self, peer_addr: SocketAddr) {
        self.peer_addr = Some(peer_addr);
    }

    pub(crate) fn set_shutdown_receiver(&mut self, shutdown: watch::Receiver<bool>) {
        self.shutdown = shutdown;
    }

    pub(crate) fn shutdown_receiver(&self) -> watch::Receiver<bool> {
        self.shutdown.clone()
    }

    pub(crate) fn metrics(&self) -> Option<&ServerMetrics> {
        self.server_stream_limits
            .as_ref()
            .map(|limits| limits.metrics.as_ref())
    }

    pub(crate) fn uot_observer(&self) -> Option<&UotObserver> {
        self.metrics()
            .filter(|metrics| metrics.detailed())
            .map(|metrics| &metrics.pressure)
    }

    pub(crate) async fn wait_for_shutdown_and_drain(&self) {
        let Some(limits) = &self.server_stream_limits else {
            std::future::pending::<()>().await;
            return;
        };

        let mut shutdown = self.shutdown.clone();
        while !*shutdown.borrow() {
            if shutdown.changed().await.is_err() {
                // A lost sender is not a shutdown request. Keep the session
                // alive until its owner closes it or sends the real signal.
                std::future::pending::<()>().await;
            }
        }

        let _all_streams = limits
            .per_session
            .acquire_many(limits.capacity)
            .await
            .expect("session lifecycle semaphore is never closed");
    }

    fn reject_stream_during_shutdown(&self, stream_id: u32) {
        self.last_rejected_stream_id
            .fetch_max(stream_id, std::sync::atomic::Ordering::Relaxed);
        let frame = if self.peer_version.load(std::sync::atomic::Ordering::Relaxed) >= 2 {
            Frame::with_data(
                Command::SynAck,
                stream_id,
                Bytes::from_static(b"server is shutting down"),
            )
        } else {
            Frame::control(Command::Fin, stream_id)
        };
        if self.control_frame_tx.try_send(frame).is_err() {
            tracing::debug!(
                session_id = self.id,
                stream_id,
                "Could not queue a stream rejection while the server is draining"
            );
        }
    }

    fn reject_stream_limit(&self, stream_id: u32) {
        self.last_rejected_stream_id
            .fetch_max(stream_id, std::sync::atomic::Ordering::Relaxed);
        let frame = if self.peer_version.load(std::sync::atomic::Ordering::Relaxed) >= 2 {
            Frame::with_data(
                Command::SynAck,
                stream_id,
                Bytes::from_static(b"server stream limit reached"),
            )
        } else {
            Frame::control(Command::Fin, stream_id)
        };
        if self.control_frame_tx.try_send(frame).is_err() {
            tracing::debug!(
                session_id = self.id,
                stream_id,
                "Could not queue a stream-limit rejection"
            );
        }
    }

    /// Set callback for new streams (server side only)
    pub fn set_stream_callback(
        &mut self,
        callback: tokio::sync::mpsc::UnboundedSender<Arc<Stream>>,
    ) {
        if !self.is_client {
            self.on_new_stream = Some(Arc::new(tokio::sync::Mutex::new(Some(callback))));
        }
    }

    /// Set server settings to send back to clients during handshake (server side)
    pub fn set_server_settings(&mut self, settings: Option<StringMap>) {
        self.server_settings = settings;
    }

    /// Check if session is closed
    pub fn is_closed(&self) -> bool {
        self.is_closed.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Wait until the session closes, including when it closed before this call.
    pub async fn closed(&self) {
        let mut closed = self.close_notify.subscribe();
        let _ = closed.wait_for(|closed| *closed).await;
    }

    /// Whether the session currently carries any open streams.
    ///
    /// Used by the session pool's cleanup task to avoid closing a pooled
    /// session that is still serving traffic (e.g. a long-running download).
    /// Accurate now that client streams are evicted on close (`Stream::close`
    /// emits a FIN and removes the maps).
    pub async fn has_active_streams(&self) -> bool {
        !self.streams.read().await.is_empty()
    }

    /// Close the session
    pub async fn close(&self) -> Result<()> {
        self.is_closed
            .store(true, std::sync::atomic::Ordering::Release);
        self.close_notify.send_replace(true);
        if let Some(limits) = &self.server_stream_limits {
            limits.flows.cancel_all();
        }

        // A close notification means cancellation has started, not that cleanup
        // has finished. Serialize concurrent closers and leave this false if a
        // closer is cancelled, allowing the next caller to finish the work.
        let mut complete = self.close_complete.lock().await;
        if *complete {
            return Ok(());
        }

        // Dropping a receiver that has not been started also releases queued
        // data and wakes blocked stream writers. An active processor observes
        // the durable close notification and drops its receiver itself.
        self.stream_data_rx.lock().await.take();
        if let Some(callback) = &self.on_new_stream {
            callback.lock().await.take();
        }
        self.buffer.lock().await.clear();

        {
            let mut streams = self.streams.write().await;
            for (_, stream) in streams.drain() {
                // No await between removal and marking closed: cancellation
                // must not strand externally held stream handles.
                stream.close_after_session();
            }
        }
        self.stream_receive_tx.write().await.clear();

        // Include lock acquisition in the timeout. In-flight writes are
        // cancelled above and release the writer before shutdown starts.
        let shutdown = async {
            let mut writer = self.writer.lock().await;
            writer.shutdown().await
        };
        match time::timeout(Duration::from_secs(1), shutdown).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::debug!(session_id = self.id, %e, "Writer shutdown failed"),
            Err(_) => tracing::debug!(session_id = self.id, "Writer shutdown timed out"),
        }

        *complete = true;
        Ok(())
    }

    /// Start the receive loop (should be run in a tokio task)
    pub async fn recv_loop(&self) -> Result<()> {
        let result = self.recv_loop_inner().await;
        let _ = self.close().await;
        result
    }

    async fn recv_loop_inner(&self) -> Result<()> {
        let session_id = self.id();
        let role = if self.is_client { "client" } else { "server" };
        let recv_span = info_span!(
            "anytls.session.recv",
            session_id,
            role = %role,
            bytes_in = field::Empty,
            iterations = field::Empty
        );
        let _recv_guard = recv_span.enter();
        tracing::debug!(
            session_id = session_id,
            is_client = self.is_client,
            "[Session] recv_loop started"
        );
        let mut codec = FrameCodec;
        let mut buffer = BytesMut::with_capacity(8192);
        let mut iteration = 0u64;
        let mut total_bytes_in: usize = 0;

        loop {
            iteration += 1;
            if self.is_closed() {
                tracing::debug!(
                    session_id = session_id,
                    "[Session] recv_loop: Session closed (iteration {})",
                    iteration
                );
                break;
            }

            // Read data from connection
            tracing::trace!(
                session_id = session_id,
                "[Session] recv_loop: Acquiring reader lock (iteration {})",
                iteration
            );
            let read_result = tokio::select! {
                biased;
                _ = self.closed() => break,
                result = async {
                    let mut reader = self.reader.lock().await;
                    reader.read_buf(&mut buffer).await
                } => result,
            };
            let n = match read_result {
                Ok(n) => {
                    tracing::trace!(
                        session_id = session_id,
                        "[Session] recv_loop: read_buf returned {} bytes (iteration {})",
                        n,
                        iteration
                    );
                    n
                }
                Err(e) => {
                    // Check if this is a "close_notify" error (common and harmless)
                    let error_msg = e.to_string();
                    let is_close_notify_error = error_msg.contains("close_notify")
                        || error_msg.contains("unexpected EOF")
                        || e.kind() == std::io::ErrorKind::UnexpectedEof;

                    if is_close_notify_error {
                        // This is a normal connection close without TLS close_notify
                        // Many clients (especially HTTP clients) do this
                        tracing::debug!(
                            session_id = session_id,
                            "[Session] recv_loop: Connection closed by peer (no close_notify) - this is normal (iteration {})",
                            iteration
                        );
                        let _ = self.close().await;
                        break;
                    } else {
                        // This is a real error
                        let err = self.handle_io_error("recv_loop_read", e).await;
                        return Err(err);
                    }
                }
            };
            tracing::trace!(
                session_id = session_id,
                "[Session] recv_loop: Reader lock released (iteration {})",
                iteration
            );

            if n == 0 {
                // Connection closed
                tracing::debug!(
                    session_id = session_id,
                    "[Session] recv_loop: Connection closed (read 0 bytes, iteration {})",
                    iteration
                );
                let _ = self.close().await;
                break;
            }

            tracing::debug!(
                session_id = session_id,
                "[Session] recv_loop: Read {} bytes, buffer size={} (iteration {})",
                n,
                buffer.len(),
                iteration
            );

            total_bytes_in += n;

            // Decode frames
            let mut frame_count = 0u32;
            let buffer_before_decode = buffer.len();
            while let Some(frame) = codec.decode(&mut buffer)? {
                frame_count += 1;
                tracing::debug!(
                    session_id = session_id,
                    "[Session] recv_loop: Decoded frame #{}: cmd={:?}, stream_id={}, data_len={} (iteration {}, buffer before={}, after={})",
                    frame_count,
                    frame.cmd,
                    frame.stream_id,
                    frame.data.len(),
                    iteration,
                    buffer_before_decode,
                    buffer.len()
                );
                self.handle_frame(frame).await?;
            }
            if frame_count == 0 && n > 0 {
                tracing::debug!(
                    session_id = session_id,
                    "[Session] recv_loop: No frames decoded from {} bytes read (iteration {}, buffer size={})",
                    n,
                    iteration,
                    buffer.len()
                );
            }
        }

        tracing::debug!(
            session_id = session_id,
            "[Session] recv_loop: Exiting after {} iterations",
            iteration
        );
        tracing::debug!(
            session_id = session_id,
            bytes_in = total_bytes_in as u64,
            iterations = iteration,
            "[Session] recv_loop completed"
        );
        recv_span.record("bytes_in", total_bytes_in as u64);
        recv_span.record("iterations", iteration);
        Ok(())
    }

    /// Handle an incoming frame from connection
    async fn handle_frame(&self, frame: Frame) -> Result<()> {
        let session_id = self.id();
        tracing::debug!(
            session_id = session_id,
            "[Session] handle_frame: Processing frame cmd={:?}, stream_id={}, data_len={}",
            frame.cmd,
            frame.stream_id,
            frame.data.len()
        );
        match frame.cmd {
            Command::Push => {
                // A zero-length PSH carries no stream data; only FIN is EOF.
                if frame.data.is_empty() {
                    return Ok(());
                }
                // Data frame - forward to stream
                let data_len = frame.data.len();
                tracing::debug!(
                    session_id = session_id,
                    "[Session] handle_frame: Received PSH frame for stream {}, length={}",
                    frame.stream_id,
                    data_len
                );

                let receiver = {
                    let receive_map = self.stream_receive_tx.read().await;
                    tracing::trace!(
                        session_id = session_id,
                        "[Session] handle_frame: Acquired stream_receive_tx read lock for stream {}",
                        frame.stream_id
                    );

                    match receive_map.get(&frame.stream_id) {
                        Some(receiver) => {
                            tracing::trace!(
                                session_id = session_id,
                                "[Session] handle_frame: Found receiver for stream {}, sending {} bytes",
                                frame.stream_id,
                                data_len
                            );
                            Some(receiver.clone())
                        }
                        None => {
                            let rejected_through = self
                                .last_rejected_stream_id
                                .load(std::sync::atomic::Ordering::Relaxed);
                            if !*self.shutdown.borrow() && frame.stream_id > rejected_through {
                                tracing::warn!(
                                    session_id = session_id,
                                    "[Session] handle_frame: No receiver found for stream {} (available streams: {:?})",
                                    frame.stream_id,
                                    receive_map.keys().collect::<Vec<_>>()
                                );
                            }
                            None
                        }
                    }
                };

                tracing::trace!(
                    session_id = session_id,
                    "[Session] handle_frame: Released stream_receive_tx read lock"
                );

                let stream = self.streams.read().await.get(&frame.stream_id).cloned();
                if let (Some(receiver), Some(stream)) = (receiver, stream) {
                    if self.is_closed() {
                        return Err(AnyTlsError::SessionClosed);
                    }
                    match receiver {
                        StreamReceiver::Flow(flow) => match flow.enqueue(frame.data) {
                            EnqueueResult::Queued | EnqueueResult::Closed => {}
                            EnqueueResult::LimitExceeded => {
                                tracing::debug!(
                                    session_id,
                                    stream_id = frame.stream_id,
                                    data_len,
                                    "Closing stream after inbound flow budget was exhausted"
                                );
                                stream.terminate_overload();
                            }
                        },
                        StreamReceiver::Channel(tx) => {
                            tokio::select! {
                                biased;
                                _ = stream.closed() => {},
                                result = tx.send(frame.data) => {
                                    match result {
                                        Ok(_) => {
                                            tracing::debug!(
                                                session_id = session_id,
                                                "[Session] handle_frame: Successfully sent {} bytes to stream {} via channel",
                                                data_len,
                                                frame.stream_id
                                            );
                                        }
                                        Err(e) => {
                                            tracing::error!(
                                                session_id = session_id,
                                                "[Session] handle_frame: Failed to send {} bytes to stream {} via channel: {}",
                                                data_len,
                                                frame.stream_id,
                                                e
                                            );
                                        }
                                    }
                                }
                                _ = self.closed() => {
                                    tracing::debug!(
                                        session_id = session_id,
                                        "[Session] handle_frame: Session closed while sending {} bytes to stream {}",
                                        data_len,
                                        frame.stream_id
                                    );
                                    return Err(AnyTlsError::SessionClosed);
                                }
                            }
                        }
                    }
                }
            }
            Command::Syn => {
                // Stream open (server side)
                if !self.is_client {
                    let stream_id = frame.stream_id;
                    if !self
                        .received_settings
                        .load(std::sync::atomic::Ordering::Acquire)
                    {
                        return self
                            .reject_protocol("client did not send its settings")
                            .await;
                    }
                    let last_id = self
                        .last_peer_stream_id
                        .load(std::sync::atomic::Ordering::Relaxed);
                    if stream_id == 0 || stream_id <= last_id {
                        return self
                            .reject_protocol(
                                "stream IDs must be nonzero and monotonically increasing",
                            )
                            .await;
                    }
                    self.last_peer_stream_id
                        .store(stream_id, std::sync::atomic::Ordering::Relaxed);
                    let admission = {
                        // Hold this watch borrow through try_acquire so shutdown
                        // cannot race past a SYN that has already been admitted.
                        let shutdown = self.shutdown.borrow();
                        if *shutdown {
                            if let Some(metrics) = self.metrics() {
                                metrics.pressure.reject_shutdown();
                            }
                            self.reject_stream_during_shutdown(stream_id);
                            return Ok(());
                        }
                        match &self.server_stream_limits {
                            Some(limits) => {
                                let admission = match StreamAdmission::acquire(
                                    &limits.per_session,
                                    &limits.total.permits,
                                ) {
                                    Ok(admission) => admission,
                                    Err(reason) => {
                                        limits.metrics.pressure.reject(reason);
                                        self.reject_stream_limit(stream_id);
                                        return Ok(());
                                    }
                                };
                                limits.total.admitted();
                                Some((limits, admission))
                            }
                            None => None,
                        }
                    };
                    tracing::debug!(
                        session_id = session_id,
                        "[Session] Received SYN for stream {} (server side)",
                        stream_id
                    );
                    let (reader, receiver) = if let Some((limits, admission)) = admission {
                        let flow = InboundFlow::new(limits.inbound_bytes.clone(), Some(admission));
                        (
                            crate::session::StreamReader::new_with_flow(stream_id, flow.clone()),
                            StreamReceiver::Flow(flow),
                        )
                    } else {
                        let (receive_tx, receive_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
                        (
                            crate::session::StreamReader::new(stream_id, receive_rx),
                            StreamReceiver::Channel(receive_tx),
                        )
                    };

                    // Server side: create stream without waiting for SYNACK
                    // The receiver is discarded since server doesn't need it
                    let (stream, _synack_rx) = if self.server_stream_limits.is_some() {
                        Stream::new_with_queued_output(
                            stream_id,
                            reader,
                            self.stream_data_tx.clone(),
                        )
                    } else {
                        Stream::new(stream_id, reader, self.stream_data_tx.clone())
                    };

                    let stream = Arc::new(stream);
                    if let (Some(limits), StreamReceiver::Flow(flow)) =
                        (&self.server_stream_limits, &receiver)
                    {
                        limits.flows.register(&stream, flow);
                    }

                    self.register_stream(stream_id, stream.clone(), receiver)
                        .await?;

                    tracing::trace!(
                        session_id = session_id,
                        "[Session] Stream {} stored and ready for callback",
                        stream_id
                    );

                    // Notify callback if set
                    if let Some(callback_guard) = &self.on_new_stream {
                        let callback = callback_guard.lock().await;
                        if let Some(tx) = callback.as_ref() {
                            tracing::debug!(
                                session_id = session_id,
                                "[Session] Sending stream {} to callback",
                                stream_id
                            );
                            let _ = tx.send(stream.clone());
                        } else {
                            tracing::warn!(
                                session_id = session_id,
                                "[Session] No callback set for stream {}",
                                stream_id
                            );
                        }
                    } else {
                        tracing::warn!(
                            session_id = session_id,
                            "[Session] No callback guard for stream {}",
                            stream_id
                        );
                    }
                } else {
                    tracing::warn!(
                        session_id = session_id,
                        "[Session] Received SYN on client side (unexpected)"
                    );
                }
            }
            Command::SynAck => {
                // Server acknowledges stream open (client side)
                if self.is_client {
                    tracing::debug!(
                        session_id = session_id,
                        "[Session] Received SYNACK for stream {}",
                        frame.stream_id
                    );

                    let streams = self.streams.read().await;
                    if let Some(stream) = streams.get(&frame.stream_id) {
                        // If data is present, it's an error message
                        if !frame.data.is_empty() {
                            let error_msg = String::from_utf8_lossy(&frame.data).to_string();
                            tracing::error!(
                                session_id = session_id,
                                "[Session] Stream {} error from server: {}",
                                frame.stream_id,
                                error_msg
                            );

                            // Notify stream about the error
                            let error =
                                AnyTlsError::Protocol(format!("Server error: {}", error_msg));
                            stream.close_with_error(error).await;
                        } else {
                            tracing::info!(
                                session_id = session_id,
                                "[Session] Stream {} SYNACK received (success) - stream is ready",
                                frame.stream_id
                            );
                            // Notify stream about success
                            stream.notify_synack(Ok(())).await;
                        }
                    } else {
                        tracing::warn!(
                            session_id = session_id,
                            "[Session] Received SYNACK for unknown stream {}",
                            frame.stream_id
                        );
                    }
                } else {
                    tracing::warn!(
                        session_id = session_id,
                        "[Session] Received SYNACK on server side (unexpected)"
                    );
                }
            }
            Command::Fin => {
                // Stream close
                tracing::debug!(
                    session_id = session_id,
                    "[Session] FIN received for stream {}, closing",
                    frame.stream_id
                );
                let stream = self.streams.write().await.remove(&frame.stream_id);
                // Notify before another await can cancel cleanup of a stream
                // that has already left the session map.
                if let Some(stream) = stream {
                    stream.close_locally(AnyTlsError::Io(std::io::ErrorKind::BrokenPipe.into()));
                }
                self.stream_receive_tx
                    .write()
                    .await
                    .remove(&frame.stream_id);
            }
            Command::Settings => {
                // Client settings (server side)
                if !self.is_client && !frame.data.is_empty() {
                    self.received_settings
                        .store(true, std::sync::atomic::Ordering::Release);
                    let settings = StringMap::from_bytes(&frame.data);

                    // Check padding-md5
                    if let Some(client_md5) = settings.get("padding-md5") {
                        let padding_guard = self.padding.read().await;
                        let server_md5 = padding_guard.md5();
                        if client_md5 != server_md5 {
                            // Send UpdatePaddingScheme
                            tracing::debug!(
                                "[Session] Client padding-md5 mismatch, sending update"
                            );
                            let raw_scheme = padding_guard.raw_scheme();
                            let update_frame = Frame::with_data(
                                Command::UpdatePaddingScheme,
                                0,
                                Bytes::copy_from_slice(raw_scheme),
                            );
                            self.write_control_frame(update_frame).await?;
                        }
                    }

                    // Check client version
                    if let Some(v_str) = settings.get("v")
                        && let Ok(v) = v_str.parse::<u8>()
                        && v >= 2
                    {
                        self.peer_version
                            .store(v, std::sync::atomic::Ordering::Relaxed);

                        // Send ServerSettings
                        let mut server_settings = StringMap::new();
                        server_settings.insert("v", "2");
                        if let Some(extra) = &self.server_settings {
                            for (k, v) in extra.clone().into_vec() {
                                server_settings.insert(k, v);
                            }
                        }
                        let server_settings_frame = Frame::with_data(
                            Command::ServerSettings,
                            0,
                            Bytes::from(server_settings.to_bytes()),
                        );
                        self.write_control_frame(server_settings_frame).await?;
                    }
                }
            }
            Command::ServerSettings => {
                // Server settings (client side)
                if self.is_client && !frame.data.is_empty() {
                    let settings = StringMap::from_bytes(&frame.data);
                    if let Some(v_str) = settings.get("v")
                        && let Ok(v) = v_str.parse::<u8>()
                    {
                        self.peer_version
                            .store(v, std::sync::atomic::Ordering::Relaxed);
                        tracing::debug!("[Session] Server version: {}", v);
                    }
                }
            }
            Command::UpdatePaddingScheme => {
                // Server updates padding scheme (client side)
                if self.is_client && !frame.data.is_empty() {
                    let raw_scheme = frame.data.as_ref();
                    match PaddingFactory::update_default(raw_scheme) {
                        Ok(_) => {
                            let md5_hash = md5::compute(raw_scheme);
                            tracing::info!("[Session] Padding scheme updated: {:x}", md5_hash);
                            // Update the session's padding factory
                            let mut padding_guard = self.padding.write().await;
                            *padding_guard = PaddingFactory::default();
                        }
                        Err(e) => {
                            let md5_hash = md5::compute(raw_scheme);
                            tracing::warn!(
                                "[Session] Failed to update padding scheme {:x}: {}",
                                md5_hash,
                                e
                            );
                        }
                    }
                }
            }
            Command::Alert => {
                // Alert message - fatal error, should close session
                let alert_msg = if !frame.data.is_empty() {
                    String::from_utf8_lossy(&frame.data).to_string()
                } else {
                    "Unknown alert".to_string()
                };
                tracing::error!("[Session] Received Alert frame (fatal): {}", alert_msg);
                self.close().await?;
                return Err(AnyTlsError::Protocol(format!("Alert: {}", alert_msg)));
            }
            Command::HeartRequest => {
                // Heartbeat request - respond with HeartResponse
                tracing::debug!(
                    "[Session] Received HeartRequest (stream_id={})",
                    frame.stream_id
                );

                // Send HeartResponse immediately
                let response = Frame::control(Command::HeartResponse, frame.stream_id);

                if let Err(e) = self.write_control_frame(response).await {
                    tracing::error!("[Session] Failed to send HeartResponse: {}", e);
                    return Err(e);
                }

                tracing::debug!(
                    "[Session] Sent HeartResponse (stream_id={})",
                    frame.stream_id
                );
            }
            Command::HeartResponse => {
                // Heartbeat response - log for now
                tracing::debug!(
                    "[Session] Received HeartResponse (stream_id={})",
                    frame.stream_id
                );

                if let Some(heartbeat_state) = &self.heartbeat {
                    let mut last = heartbeat_state.last_received.lock().await;
                    *last = Instant::now();
                }
            }
            _ => {
                // Unhandled command - log and ignore
                tracing::debug!(
                    "[Session] Unhandled command: {:?} (stream_id={})",
                    frame.cmd,
                    frame.stream_id
                );
            }
        }
        Ok(())
    }

    /// Create a new stream (client side)
    /// Returns the stream and SYNACK receiver for timeout detection
    pub async fn open_stream(
        &self,
    ) -> Result<(Arc<Stream>, tokio::sync::oneshot::Receiver<Result<()>>)> {
        if self.is_closed() {
            tracing::warn!("[Session] Attempted to open stream on closed session");
            return Err(AnyTlsError::SessionClosed);
        }
        if self.is_client {
            self.ensure_client_settings().await?;
        }

        let stream_id = next_stream_id(&self.stream_id)
            .ok_or_else(|| AnyTlsError::Protocol("stream ID space exhausted".into()))?;
        tracing::debug!(
            "[Session] Opening new stream {} (client={})",
            stream_id,
            self.is_client
        );

        // Create channels for this stream
        let (receive_tx, receive_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);

        // 创建 StreamReader
        let reader = crate::session::StreamReader::new(stream_id, receive_rx);

        let (stream, synack_rx) = Stream::new(stream_id, reader, self.stream_data_tx.clone());

        let stream = Arc::new(stream);

        self.register_stream(
            stream_id,
            stream.clone(),
            StreamReceiver::Channel(receive_tx),
        )
        .await?;

        tracing::trace!("[Session] Stream {} stored in session", stream_id);

        // Send SYN frame
        tracing::trace!("[Session] Sending SYN frame for stream {}", stream_id);
        let frame = Frame::control(Command::Syn, stream_id);
        self.write_control_frame(frame).await?;
        tracing::debug!("[Session] SYN frame sent for stream {}", stream_id);

        Ok((stream, synack_rx))
    }

    async fn reject_protocol(&self, reason: &str) -> Result<()> {
        let _ = self
            .write_control_frame(Frame::with_data(
                Command::Alert,
                0,
                Bytes::copy_from_slice(reason.as_bytes()),
            ))
            .await;
        Err(AnyTlsError::Protocol(reason.to_owned()))
    }

    async fn register_stream(
        &self,
        stream_id: u32,
        stream: Arc<Stream>,
        receiver: StreamReceiver,
    ) -> Result<()> {
        // Serialize registration with close() draining the map. An early
        // is_closed() check alone can leave a stream behind after that drain.
        let mut streams = self.streams.write().await;
        if self.is_closed() {
            stream.close_after_session();
            return Err(AnyTlsError::SessionClosed);
        }
        let mut receive_map = self.stream_receive_tx.write().await;
        streams.insert(stream_id, stream);
        receive_map.insert(stream_id, receiver);
        Ok(())
    }

    async fn ensure_client_settings(&self) -> Result<()> {
        if self
            .received_settings
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(());
        }

        let _settings_guard = self.settings_lock.lock().await;
        if self
            .received_settings
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(());
        }

        let mut settings = StringMap::new();
        settings.insert("v", "2");
        settings.insert("client", "anytls-rs/0.1.0");
        let padding_md5 = self.padding.read().await.md5().to_string();
        settings.insert("padding-md5", padding_md5);

        self.write_control_frame(Frame::with_data(
            Command::Settings,
            0,
            Bytes::from(settings.to_bytes()),
        ))
        .await?;
        self.received_settings
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// Disable buffering (this will flush buffer on next write)
    pub fn disable_buffering(&self) {
        self.buffering
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }

    /// Write a data frame to connection
    pub async fn write_data_frame(&self, stream_id: u32, data: Bytes) -> Result<()> {
        tracing::trace!(
            session_id = self.id(),
            stream_id,
            bytes = data.len(),
            "[Session] write_data_frame: stream_id={}, data_len={}",
            stream_id,
            data.len()
        );
        // Larger application writes must become several complete PSH frames;
        // truncating the length field would desynchronize the entire session.
        let mut remaining = data;
        while !remaining.is_empty() {
            let chunk = remaining.split_to(remaining.len().min(MAX_FRAME_PAYLOAD_SIZE));
            self.write_frame(Frame::data(stream_id, chunk)).await?;
        }
        Ok(())
    }

    /// Write a control frame to connection
    pub async fn write_control_frame(&self, frame: Frame) -> Result<()> {
        // Match anytls-go's five-second control-frame write deadline. Closing
        // the whole session on timeout prevents a partial frame being reused.
        match time::timeout(Duration::from_secs(5), self.write_frame(frame)).await {
            Ok(result) => result,
            Err(_) => {
                let _ = self.close().await;
                Err(AnyTlsError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "control frame write timed out (5s)",
                )))
            }
        }
    }

    /// Write a frame to the connection
    pub async fn write_frame(&self, frame: Frame) -> Result<()> {
        if self.is_closed() {
            return Err(AnyTlsError::SessionClosed);
        }
        use tokio_util::codec::Encoder;
        let frame_cmd = frame.cmd;
        let frame_stream_id = frame.stream_id;
        let frame_data_len = frame.data.len();
        // Large server replies benefit from avoiding a second payload copy.
        // Keep small frames and any buffered prefix on the contiguous path.
        if frame_cmd == Command::Push
            && frame_data_len > 8192
            && !self.send_padding
            && !self.buffering.load(std::sync::atomic::Ordering::Relaxed)
            && self.buffer.lock().await.is_empty()
        {
            let header = FrameCodec::encode_header(&frame)?;
            return self
                .write_transport(FrameWrite::LargeData {
                    header,
                    payload: frame.data,
                })
                .await;
        }

        let mut codec = FrameCodec;
        let mut buffer = BytesMut::new();
        codec.encode(frame, &mut buffer)?;
        tracing::trace!(
            session_id = self.id(),
            cmd = ?frame_cmd,
            stream_id = frame_stream_id,
            data_len = frame_data_len,
            buffer_len = buffer.len(),
            "[Session] write_frame: encoded frame"
        );

        // Check if buffering
        if self.buffering.load(std::sync::atomic::Ordering::Relaxed) {
            tracing::trace!(
                "[Session] write_frame: Buffering frame cmd={:?}, stream_id={}",
                frame_cmd,
                frame_stream_id
            );
            let mut buf = self.buffer.lock().await;
            let old_len = buf.len();
            buf.extend_from_slice(&buffer);
            tracing::debug!(
                "[Session] write_frame: Buffered frame (buffer size: {} -> {})",
                old_len,
                buf.len()
            );
            return Ok(());
        }

        // Flush buffer if any
        {
            let mut buf = self.buffer.lock().await;
            if !buf.is_empty() {
                let buffered_len = buf.len();
                tracing::debug!(
                    "[Session] write_frame: Flushing {} buffered bytes along with new frame ({} bytes)",
                    buffered_len,
                    buffer.len()
                );

                // Log first frame's header for debugging
                if buffered_len >= 7 {
                    tracing::debug!(
                        "[Session] First buffered frame header: cmd={}, stream_id={:?}, data_len={:?}",
                        buf[0],
                        u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]),
                        u16::from_be_bytes([buf[5], buf[6]])
                    );
                }

                let mut combined = BytesMut::from(&buf[..]);
                combined.extend_from_slice(&buffer);
                buffer = combined;
                buf.clear();
            }
        }

        // Write with padding if enabled
        self.write_transport(FrameWrite::Encoded(buffer)).await
    }

    async fn write_transport(&self, frame: FrameWrite) -> Result<()> {
        let result = tokio::select! {
            biased;
            _ = self.closed() => return Err(AnyTlsError::SessionClosed),
            result = self.write_transport_inner(frame) => result,
        };
        // The inner future (and its writer guard) has been dropped before
        // closing. Closing while holding that mutex would deadlock.
        match result {
            Ok(()) => Ok(()),
            Err(error) => Err(self.handle_io_error("write_frame", error).await),
        }
    }

    async fn write_transport_inner(&self, frame: FrameWrite) -> std::io::Result<()> {
        use crate::padding::CHECK_MARK;
        use crate::protocol::{Command, HEADER_OVERHEAD_SIZE};
        use bytes::BufMut;

        let mut writer = self.writer.lock().await;
        // A previous write can be cancelled while this one waits for the lock.
        // Its guard marks closed before releasing the lock; recheck here.
        if self.is_closed() {
            return Err(std::io::ErrorKind::NotConnected.into());
        }
        let mut write_guard = TransportWriteGuard {
            session: self,
            complete: false,
        };

        let mut buffer = match frame {
            FrameWrite::LargeData { header, payload } => {
                let mut parts = bytes::Buf::chain(header.as_slice(), payload);
                writer.write_all_buf(&mut parts).await?;
                writer.flush().await?;
                write_guard.complete = true;
                return Ok(());
            }
            FrameWrite::Encoded(buffer) if !self.send_padding => {
                writer.write_all(&buffer).await?;
                writer.flush().await?;
                write_guard.complete = true;
                return Ok(());
            }
            FrameWrite::Encoded(buffer) => buffer,
        };

        // Increment packet counter
        let pkt = self
            .pkt_counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let padding_factory = {
            let padding_guard = self.padding.read().await;
            padding_guard.clone()
        };
        let stop = padding_factory.stop();

        if pkt >= stop {
            // Stop padding after stop packets
            // Note: We should probably disable send_padding, but that requires mutable access
            // For now, just write directly
            writer.write_all(&buffer).await?;
            writer.flush().await?;
            write_guard.complete = true;
            return Ok(());
        }

        // Get padding sizes for this packet
        let pkt_sizes = padding_factory.generate_record_payload_sizes(pkt);

        // If no sizes defined, write directly
        if pkt_sizes.is_empty() {
            writer.write_all(&buffer).await?;
            writer.flush().await?;
            write_guard.complete = true;
            return Ok(());
        }

        for size in pkt_sizes {
            let remain_payload_len = buffer.len();

            if size == CHECK_MARK {
                // Check mark: if no remaining payload, return early
                if remain_payload_len == 0 {
                    break;
                }
                // Otherwise continue to next size
                continue;
            }

            if size < 0 || size as usize > MAX_FRAME_PAYLOAD_SIZE {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("padding payload exceeds {MAX_FRAME_PAYLOAD_SIZE} bytes"),
                ));
            }
            let size = size as usize;

            tracing::trace!(
                "[Session] write_with_padding: Processing size={}, remain_payload_len={}",
                size,
                remain_payload_len
            );

            if remain_payload_len > size {
                // This packet is all payload - send exactly size bytes
                // Note: This may split a frame in the middle, but that's okay for TLS records
                // The receiver will reassemble frames from the stream
                tracing::debug!(
                    "[Session] write_with_padding: Splitting payload: sending {} bytes (remain={})",
                    size,
                    remain_payload_len
                );
                writer.write_all(&buffer[..size]).await?;
                buffer = buffer.split_off(size);
            } else if remain_payload_len > 0 {
                // This packet contains payload + padding
                let padding_len = size.saturating_sub(remain_payload_len + HEADER_OVERHEAD_SIZE);

                if padding_len > MAX_FRAME_PAYLOAD_SIZE {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("padding payload exceeds {MAX_FRAME_PAYLOAD_SIZE} bytes"),
                    ));
                }

                if padding_len > 0 {
                    // Create padding frame (cmdWaste)
                    let mut padding_frame =
                        BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + padding_len);
                    padding_frame.put_u8(Command::Waste as u8);
                    padding_frame.put_u32(0); // stream_id = 0
                    padding_frame.put_u16(padding_len as u16);
                    padding_frame.put_slice(&vec![0u8; padding_len]); // padding data (zeros)

                    // Combine payload and padding
                    buffer.put_slice(&padding_frame);
                }

                writer.write_all(&buffer).await?;
                buffer.clear();
            } else {
                // This packet is all padding
                let mut padding_frame = BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + size);
                padding_frame.put_u8(Command::Waste as u8);
                padding_frame.put_u32(0); // stream_id = 0
                padding_frame.put_u16(size as u16);
                padding_frame.put_slice(&vec![0u8; size]); // padding data (zeros)

                writer.write_all(&padding_frame).await?;
            }
        }

        // Write any remaining payload
        if !buffer.is_empty() {
            tracing::trace!(
                "[Session] write_with_padding: Writing {} remaining payload bytes",
                buffer.len()
            );
            writer.write_all(&buffer).await?;
        }

        tracing::trace!("[Session] write_with_padding: Flushing writer");
        writer.flush().await?;
        tracing::debug!("[Session] write_with_padding: Successfully wrote and flushed data");
        write_guard.complete = true;
        Ok(())
    }

    /// Start the client session (send settings and start recv loop)
    pub async fn start_client(self: Arc<Self>) -> Result<()> {
        if !self
            .received_settings
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.buffering
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.ensure_client_settings().await?;

        // The receive and writer loops share a transport. Once either exits,
        // close the session and stop its sibling before the socket can linger.
        let mut transport_tasks = tokio::task::JoinSet::new();
        let recv_session = Arc::clone(&self);
        transport_tasks.spawn(async move { recv_session.recv_loop().await });
        let process_session = Arc::clone(&self);
        transport_tasks.spawn(async move { process_session.process_stream_data().await });
        let supervisor_session = Arc::clone(&self);
        tokio::spawn(async move {
            if let Some(result) = transport_tasks.join_next().await {
                match result {
                    Err(error) => tracing::error!(
                        session_id = supervisor_session.id(),
                        "[Session] Client transport task panicked: {}",
                        error
                    ),
                    Ok(Err(error)) => tracing::debug!(
                        session_id = supervisor_session.id(),
                        "[Session] Client transport ended: {}",
                        error
                    ),
                    Ok(Ok(())) => {}
                }
            }
            let _ = supervisor_session.close().await;
            transport_tasks.abort_all();
            while transport_tasks.join_next().await.is_some() {}
        });

        if let Some(heartbeat_state) = self.heartbeat.as_ref().map(Arc::clone) {
            let session = Arc::clone(&self);
            tokio::spawn(async move {
                let session_id = session.id();
                let mut ticker = time::interval(heartbeat_state.interval);
                ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

                loop {
                    tokio::select! {
                        biased;
                        _ = session.closed() => break,
                        _ = ticker.tick() => {}
                    }

                    if session.is_closed() {
                        tracing::debug!(
                            session_id = session_id,
                            "[Session] Heartbeat loop exiting because session is closed"
                        );
                        break;
                    }

                    let last_seen = {
                        let guard = heartbeat_state.last_received.lock().await;
                        Instant::now().saturating_duration_since(*guard)
                    };

                    if last_seen > heartbeat_state.timeout {
                        tracing::warn!(
                            session_id = session_id,
                            elapsed_ms = last_seen.as_millis() as u64,
                            "[Session] Heartbeat timeout detected; closing session"
                        );
                        if let Err(e) = session.close().await {
                            tracing::error!(
                                session_id = session_id,
                                "[Session] Failed to close session after heartbeat timeout: {}",
                                e
                            );
                        }
                        break;
                    }

                    if let Err(e) = session
                        .write_control_frame(Frame::control(Command::HeartRequest, 0))
                        .await
                    {
                        tracing::error!(
                            session_id = session_id,
                            "[Session] Failed to send HeartRequest: {}",
                            e
                        );
                        if let Err(close_err) = session.close().await {
                            tracing::warn!(
                                session_id = session_id,
                                "[Session] Failed to close session after heartbeat error: {}",
                                close_err
                            );
                        }
                        break;
                    }

                    tracing::trace!(
                        session_id = session_id,
                        "[Session] Heartbeat request sent successfully"
                    );
                }
            });
        }

        Ok(())
    }

    /// Process stream data from channels (should be run in a task)
    pub async fn process_stream_data(&self) -> Result<()> {
        let session_id = self.id();
        let role = if self.is_client { "client" } else { "server" };
        let process_span = info_span!(
            "anytls.session.process_stream_data",
            session_id,
            role = %role,
            bytes_out = field::Empty,
            iterations = field::Empty
        );
        let _process_guard = process_span.enter();
        tracing::debug!(
            session_id = session_id,
            is_client = self.is_client,
            "[Session] process_stream_data started"
        );
        let mut iteration = 0u64;
        let mut total_bytes_out: usize = 0;
        let receiver = {
            let mut guard = self.stream_data_rx.lock().await;
            guard.take()
        };

        let Some(mut receiver) = receiver else {
            tracing::debug!(
                session_id = session_id,
                "[Session] process_stream_data: Receiver already taken, nothing to process"
            );
            return Ok(());
        };
        let control_receiver = {
            let mut guard = self.control_frame_rx.lock().await;
            guard.take()
        };
        let Some(mut control_receiver) = control_receiver else {
            tracing::debug!(
                session_id,
                "[Session] process_stream_data: Control frame receiver already taken"
            );
            return Ok(());
        };
        enum Outgoing {
            Control(Option<Frame>),
            Stream(Option<(u32, Bytes)>),
        }
        // Process data from streams and send as frames
        loop {
            iteration += 1;
            tracing::trace!(
                session_id = session_id,
                "[Session] process_stream_data: Waiting for data from streams (iteration {})",
                iteration
            );
            let result = tokio::select! {
                biased;
                _ = self.closed() => {
                    tracing::debug!(
                        session_id = session_id,
                        "[Session] process_stream_data: Received close notification (iteration {})",
                        iteration
                    );
                    break;
                }
                // Keep peer closure prompt while letting data and rejection
                // frames compete fairly below.
                outgoing = async {
                    tokio::select! {
                        control = control_receiver.recv() => Outgoing::Control(control),
                        data = receiver.recv() => Outgoing::Stream(data),
                    }
                } => outgoing,
            };

            match result {
                Outgoing::Control(Some(frame)) => {
                    // Rejection is best effort; the shared drain deadline
                    // bounds this write without closing unrelated streams
                    // after the ordinary five-second control-frame timeout.
                    self.write_frame(frame).await?;
                }
                Outgoing::Control(None) => break,
                Outgoing::Stream(Some((stream_id, data))) if data.is_empty() => {
                    tracing::debug!(
                        session_id = session_id,
                        "[Session] process_stream_data: closing stream {} (FIN)",
                        stream_id
                    );
                    let (removed, release_admission) = {
                        let mut streams = self.streams.write().await;
                        let release_admission = streams
                            .get(&stream_id)
                            .map(|stream| stream.admission_release_guard());
                        (streams.remove(&stream_id), release_admission)
                    };
                    let _release_admission = release_admission;
                    if let Some(stream) = &removed {
                        stream.prepare_fin_write();
                    }
                    self.stream_receive_tx.write().await.remove(&stream_id);
                    if let Some(stream) = removed {
                        stream.write_terminal_fin(self).await?;
                    }
                }
                Outgoing::Stream(Some((stream_id, data))) => {
                    if self.is_closed() {
                        tracing::debug!(
                            session_id = session_id,
                            "[Session] process_stream_data: Session closed, breaking (iteration {})",
                            iteration
                        );
                        break;
                    }
                    // Send data frame. Limited server streams resolve the
                    // channel notification through their per-stream FIFO.
                    let stream = {
                        let streams = self.streams.read().await;
                        streams.get(&stream_id).cloned()
                    };
                    let Some(stream) = stream else {
                        continue;
                    };
                    let Some(data) = stream.take_queued_output(data) else {
                        continue;
                    };
                    let data_len = data.len();
                    tracing::debug!(
                        session_id = session_id,
                        "[Session] process_stream_data: Received {} bytes from stream {} (iteration {})",
                        data_len,
                        stream_id,
                        iteration
                    );
                    let write_result = stream.write_data_if_open(self, data).await;
                    match write_result {
                        Ok(true) => {
                            total_bytes_out += data_len;
                            tracing::debug!(
                                session_id = session_id,
                                "[Session] process_stream_data: Successfully wrote data frame for stream {} (iteration {})",
                                stream_id,
                                iteration
                            );
                        }
                        Ok(false) => {}
                        Err(e) => {
                            tracing::error!(
                                session_id = session_id,
                                "[Session] process_stream_data: Failed to write data frame for stream {}: {} (iteration {})",
                                stream_id,
                                e,
                                iteration
                            );
                            return Err(e);
                        }
                    }
                }
                Outgoing::Stream(None) => {
                    tracing::debug!(
                        session_id = session_id,
                        "[Session] process_stream_data: Channel closed, exiting after {} iterations",
                        iteration
                    );
                    break;
                }
            }
        }

        tracing::debug!(
            session_id = session_id,
            "[Session] process_stream_data: Exiting after {} iterations",
            iteration
        );
        tracing::info!(
            session_id = session_id,
            bytes_out = total_bytes_out as u64,
            iterations = iteration,
            "[Session] process_stream_data completed"
        );
        process_span.record("bytes_out", total_bytes_out as u64);
        process_span.record("iterations", iteration);
        Ok(())
    }

    /// Get session sequence number
    pub fn seq(&self) -> u64 {
        self.seq.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Set session sequence number
    pub fn set_seq(&self, seq: u64) {
        self.seq.store(seq, std::sync::atomic::Ordering::Relaxed);
    }

    /// Get peer version
    pub fn peer_version(&self) -> u8 {
        self.peer_version.load(std::sync::atomic::Ordering::Relaxed)
    }
}

fn next_stream_id(counter: &std::sync::atomic::AtomicU32) -> Option<u32> {
    loop {
        let current = counter.load(std::sync::atomic::Ordering::Relaxed);
        if current == 0 || current == u32::MAX {
            return None;
        }
        if counter
            .compare_exchange(
                current,
                current + 1,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
        {
            return Some(current);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::padding::PaddingFactory;
    use tokio::io::{DuplexStream, duplex};

    /// 创建一对连接的双工流（用于测试）
    fn create_connected_streams() -> (DuplexStream, DuplexStream) {
        duplex(8192)
    }

    /// 创建测试用的 PaddingFactory
    fn create_test_padding() -> Arc<PaddingFactory> {
        use crate::padding::DEFAULT_PADDING_SCHEME;
        Arc::new(PaddingFactory::new(DEFAULT_PADDING_SCHEME.as_bytes()).unwrap())
    }

    #[test]
    fn local_stream_ids_do_not_wrap_to_zero() {
        let counter = std::sync::atomic::AtomicU32::new(u32::MAX - 1);

        assert_eq!(next_stream_id(&counter), Some(u32::MAX - 1));
        assert_eq!(next_stream_id(&counter), None);
        assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), u32::MAX);
    }

    #[tokio::test(start_paused = true)]
    async fn standalone_session_without_stream_limits_does_not_finish_shutdown_drain() {
        let mut session =
            Session::new_server(tokio::io::empty(), tokio::io::sink(), create_test_padding());
        let (shutdown_tx, shutdown) = watch::channel(false);
        session.set_shutdown_receiver(shutdown);
        shutdown_tx.send_replace(true);

        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                session.wait_for_shutdown_and_drain()
            )
            .await
            .is_err(),
            "a standalone session without admission limits has no drain permit source"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn lost_shutdown_sender_does_not_finish_session_drain() {
        let mut session = Session::new_server_with_limits(
            tokio::io::empty(),
            tokio::io::sink(),
            create_test_padding(),
            1,
            Arc::new(AdmissionLimit::new(1)),
            Arc::new(InboundByteBudget::default()),
            Arc::new(ServerMetrics::default()),
        );
        let (shutdown_tx, shutdown) = watch::channel(false);
        session.set_shutdown_receiver(shutdown);
        drop(shutdown_tx);

        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                session.wait_for_shutdown_and_drain()
            )
            .await
            .is_err(),
            "sender closure must not be interpreted as a shutdown request"
        );
    }

    #[tokio::test]
    async fn peer_fin_releases_queued_output_before_writer_resumes_and_preserves_other_stream() {
        let (writer, mut wire) = duplex(256);
        let session = Session::new_server_with_limits(
            tokio::io::empty(),
            writer,
            create_test_padding(),
            2,
            Arc::new(AdmissionLimit::new(2)),
            Arc::new(InboundByteBudget::default()),
            Arc::new(ServerMetrics::default()),
        );
        session
            .handle_frame(Frame::with_data(
                Command::Settings,
                0,
                Bytes::from_static(b"v=1"),
            ))
            .await
            .unwrap();
        for id in [1, 2] {
            session
                .handle_frame(Frame::control(Command::Syn, id))
                .await
                .unwrap();
        }
        let first = session.streams.read().await[&1].clone();
        let other = session.streams.read().await[&2].clone();

        // Leave the session writer stopped so it cannot release any owners.
        let payload: Arc<[u8]> = vec![42; 60_000].into();
        let retained = Arc::downgrade(&payload);
        first.send_data(Bytes::from_owner(payload)).await.unwrap();
        other.send_data(Bytes::from_static(b"one")).await.unwrap();
        other.send_data(Bytes::from_static(b"two")).await.unwrap();
        other.close();
        assert!(retained.upgrade().is_some());
        session
            .handle_frame(Frame::control(Command::Fin, 1))
            .await
            .unwrap();
        assert!(
            retained.upgrade().is_none(),
            "peer FIN retained pending data"
        );
        assert!(first.is_closed());

        let receive = async {
            let mut buf = BytesMut::new();
            for expected in [
                Frame::with_data(Command::Push, 2, Bytes::from_static(b"one")),
                Frame::with_data(Command::Push, 2, Bytes::from_static(b"two")),
                Frame::control(Command::Fin, 2),
            ] {
                loop {
                    if let Some(frame) = FrameCodec.decode(&mut buf).unwrap() {
                        assert_eq!(frame, expected);
                        break;
                    }
                    assert_ne!(wire.read_buf(&mut buf).await.unwrap(), 0);
                }
            }
        };
        tokio::select! {
            result = session.process_stream_data() => panic!("unexpected writer exit: {result:?}"),
            result = time::timeout(Duration::from_secs(1), receive) => result.unwrap(),
        }
    }

    #[tokio::test]
    async fn fin_notifies_retained_stream_before_waiting_for_receiver_map() {
        let session = Arc::new(Session::new_server(
            tokio::io::empty(),
            tokio::io::sink(),
            create_test_padding(),
        ));
        session
            .handle_frame(Frame::with_data(
                Command::Settings,
                0,
                Bytes::from_static(b"v=2"),
            ))
            .await
            .unwrap();
        session
            .handle_frame(Frame::control(Command::Syn, 1))
            .await
            .unwrap();
        let stream = session.streams.read().await.get(&1).unwrap().clone();
        let receive_guard = session.stream_receive_tx.write().await;
        let handling_fin = tokio::spawn({
            let session = session.clone();
            async move { session.handle_frame(Frame::control(Command::Fin, 1)).await }
        });
        // Cleanup is deliberately blocked after map removal. A retained handle
        // must already observe closure even if the handling task is cancelled.
        tokio::time::timeout(Duration::from_secs(1), stream.closed())
            .await
            .unwrap();
        handling_fin.abort();
        let _ = handling_fin.await;
        drop(receive_guard);
        session.close().await.unwrap();
        assert!(stream.is_closed());
    }

    #[tokio::test]
    async fn session_close_reaches_stream_while_its_shared_transport_write_is_blocked() {
        let (wire_writer, mut wire_reader) = duplex(128);
        let session = Arc::new(Session::new_server(
            tokio::io::empty(),
            wire_writer,
            create_test_padding(),
        ));
        session
            .handle_frame(Frame::with_data(
                Command::Settings,
                0,
                Bytes::from_static(b"v=2"),
            ))
            .await
            .unwrap();
        assert_ne!(wire_reader.read(&mut [0; 256]).await.unwrap(), 0);
        session
            .handle_frame(Frame::control(Command::Syn, 1))
            .await
            .unwrap();
        session
            .writer
            .lock()
            .await
            .write_all(&[0; 128])
            .await
            .unwrap();
        let stream = session.streams.read().await.get(&1).unwrap().clone();
        stream
            .send_data(Bytes::from_static(b"pending output"))
            .await
            .unwrap();
        let processor = tokio::spawn({
            let session = session.clone();
            async move { session.process_stream_data().await }
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if session.writer.try_lock().is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("stream processor should be blocked while writing the frame");

        let closing = tokio::spawn({
            let session = session.clone();
            async move { session.close().await }
        });
        tokio::time::timeout(Duration::from_millis(100), stream.closed())
            .await
            .expect("close should not wait for the blocked writer to release the stream map");

        let drain = tokio::spawn(async move {
            let mut buffer = [0; 256];
            while wire_reader.read(&mut buffer).await.unwrap_or(0) > 0 {}
        });
        tokio::time::timeout(Duration::from_secs(2), closing)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let processor_result = tokio::time::timeout(Duration::from_secs(2), processor)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            processor_result,
            Ok(()) | Err(AnyTlsError::SessionClosed)
        ));
        tokio::time::timeout(Duration::from_secs(2), drain)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn test_heartbeat_request_response() {
        // 初始化日志
        let _ = tracing_subscriber::fmt::try_init();

        // 创建一对连接的流
        let (client_stream, server_stream) = create_connected_streams();
        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);

        let padding = create_test_padding();

        // 创建客户端和服务器 Session
        let client_session = Arc::new(Session::new_client(
            client_read,
            client_write,
            padding.clone(),
            None,
        ));

        let server_session = Arc::new(Session::new_server(server_read, server_write, padding));

        // 手动启动 recv_loop 任务
        let client_clone = client_session.clone();
        tokio::spawn(async move {
            let _ = client_clone.recv_loop().await;
        });

        let server_clone = server_session.clone();
        tokio::spawn(async move {
            let _ = server_clone.recv_loop().await;
        });

        // 启动 process_stream_data 任务
        let client_clone2 = client_session.clone();
        tokio::spawn(async move {
            let _ = client_clone2.process_stream_data().await;
        });

        let server_clone2 = server_session.clone();
        tokio::spawn(async move {
            let _ = server_clone2.process_stream_data().await;
        });

        // 等待一下让任务启动
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // 客户端发送 HeartRequest
        let heart_request = Frame::control(Command::HeartRequest, 0);
        client_session
            .write_control_frame(heart_request)
            .await
            .unwrap();

        // 等待服务器处理和响应
        tokio::time::sleep(tokio::time::Duration::from_millis(300)).await;

        // 测试通过标准：Session 没有关闭
        assert!(
            !client_session.is_closed(),
            "Client session should not be closed"
        );
        assert!(
            !server_session.is_closed(),
            "Server session should not be closed"
        );

        tracing::debug!("Heartbeat request-response test passed");
    }

    #[tokio::test]
    async fn test_heartbeat_multiple_requests() {
        let _ = tracing_subscriber::fmt::try_init();

        let (client_stream, server_stream) = create_connected_streams();
        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);

        let padding = create_test_padding();

        let client_session = Arc::new(Session::new_client(
            client_read,
            client_write,
            padding.clone(),
            None,
        ));

        let server_session = Arc::new(Session::new_server(server_read, server_write, padding));

        // 启动任务
        let client_clone = client_session.clone();
        tokio::spawn(async move {
            let _ = client_clone.recv_loop().await;
        });
        let server_clone = server_session.clone();
        tokio::spawn(async move {
            let _ = server_clone.recv_loop().await;
        });
        let client_clone2 = client_session.clone();
        tokio::spawn(async move {
            let _ = client_clone2.process_stream_data().await;
        });
        let server_clone2 = server_session.clone();
        tokio::spawn(async move {
            let _ = server_clone2.process_stream_data().await;
        });

        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // 发送多个心跳请求
        for i in 0..5 {
            let heart_request = Frame::control(Command::HeartRequest, i);
            client_session
                .write_control_frame(heart_request)
                .await
                .unwrap();

            // 等待响应
            tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
        }

        // 额外等待确保所有响应都被处理
        tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;

        // Session 应该仍然正常
        assert!(
            !client_session.is_closed(),
            "Client session should not be closed after multiple heartbeats"
        );
        assert!(
            !server_session.is_closed(),
            "Server session should not be closed after multiple heartbeats"
        );

        tracing::debug!("Multiple heartbeat requests test passed");
    }

    #[tokio::test]
    async fn test_heartbeat_bidirectional() {
        let _ = tracing_subscriber::fmt::try_init();

        let (stream1, stream2) = create_connected_streams();
        let (read1, write1) = tokio::io::split(stream1);
        let (read2, write2) = tokio::io::split(stream2);

        let padding = create_test_padding();

        let session1 = Arc::new(Session::new_client(read1, write1, padding.clone(), None));

        let session2 = Arc::new(Session::new_server(read2, write2, padding));

        // 启动任务
        let s1_clone = session1.clone();
        tokio::spawn(async move {
            let _ = s1_clone.recv_loop().await;
        });
        let s2_clone = session2.clone();
        tokio::spawn(async move {
            let _ = s2_clone.recv_loop().await;
        });
        let s1_clone2 = session1.clone();
        tokio::spawn(async move {
            let _ = s1_clone2.process_stream_data().await;
        });
        let s2_clone2 = session2.clone();
        tokio::spawn(async move {
            let _ = s2_clone2.process_stream_data().await;
        });

        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Session 1 发送心跳给 Session 2
        session1
            .write_control_frame(Frame::control(Command::HeartRequest, 0))
            .await
            .unwrap();
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Session 2 发送心跳给 Session 1
        session2
            .write_control_frame(Frame::control(Command::HeartRequest, 1))
            .await
            .unwrap();
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // 双方都应该正常
        assert!(!session1.is_closed());
        assert!(!session2.is_closed());

        tracing::debug!("Bidirectional heartbeat test passed");
    }
}
