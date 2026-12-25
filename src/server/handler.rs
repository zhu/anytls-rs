//! Server connection handlers

use crate::protocol::{Command, Frame};
use crate::session::server_metrics::Traffic;
use crate::session::{Session, Stream};
use crate::util::{AnyTlsError, Result, configure_tcp_stream, resolve_host_addresses_with_cache};
use bytes::Bytes;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Duration, Instant, timeout};

/// Handler trait for processing new streams
pub trait StreamHandler: Send + Sync {
    /// Handle a new stream
    fn handle_stream(
        &self,
        stream: Arc<Stream>,
        session: Arc<crate::session::Session>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>>;
}

/// Default stream handler that proxies TCP connections
pub struct TcpProxyHandler {
    // Destination will be read from stream
}

impl Default for TcpProxyHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpProxyHandler {
    /// Create a new TCP proxy handler
    pub fn new() -> Self {
        Self {}
    }

    pub(super) async fn handle_stream_with_udp_timeout(
        &self,
        stream: Arc<Stream>,
        session: Arc<Session>,
        udp_init_timeout: Duration,
    ) -> Result<()> {
        // FIN is queued behind all successfully queued data, including when
        // the handler is cancelled. Remote FIN/session close suppresses it.
        let _close = CloseStreamOnDrop(stream.clone());
        handle_proxy_stream(stream, session, udp_init_timeout).await
    }
}

impl StreamHandler for TcpProxyHandler {
    fn handle_stream(
        &self,
        stream: Arc<Stream>,
        session: Arc<crate::session::Session>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        Box::pin(self.handle_stream_with_udp_timeout(stream, session, Duration::ZERO))
    }
}

struct CloseStreamOnDrop(Arc<Stream>);

impl Drop for CloseStreamOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UotVersion {
    Legacy,
    V2,
}

fn uot_version(host: &str) -> Option<UotVersion> {
    if host.eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa") {
        Some(UotVersion::V2)
    } else if host.eq_ignore_ascii_case("sp.udp-over-tcp.arpa") {
        Some(UotVersion::Legacy)
    } else {
        None
    }
}

async fn handle_proxy_stream(
    stream: Arc<Stream>,
    session: Arc<Session>,
    udp_init_timeout: Duration,
) -> Result<()> {
    let stream_id = stream.id();
    let peer_version = session.peer_version();
    let mut acknowledged = false;
    let mut close_deadline = None;
    let result = async {
        let destination = run_stream_operation(&stream, &session, &mut close_deadline, async {
            timeout(Duration::from_secs(15), read_socks_addr(stream.clone()))
                .await
                .map_err(|_| AnyTlsError::Protocol("SOCKS address timeout (15s)".into()))?
        }).await?;
        tracing::info!(stream_id, host = %destination.addr, port = destination.port, "Proxy destination");
        let version = uot_version(&destination.addr);
        let metrics = session.metrics();
        let _active = metrics.map(|metrics| metrics.pressure.active_proxy(version.is_some()));
        if let Some(version) = version {
            if peer_version >= 2 && !stream.is_closed() {
                finish_control_frame(&stream, &session, &mut close_deadline,
                    Frame::control(Command::SynAck, stream_id)).await?;
            }
            acknowledged = true;
            run_stream_operation(&stream, &session, &mut close_deadline, async {
                match version {
                    UotVersion::Legacy => crate::server::udp_proxy::handle_udp_over_tcp_v1_with_session(
                        stream.clone(),
                        &session,
                    ).await,
                    UotVersion::V2 => crate::server::udp_proxy::handle_udp_over_tcp_with_timeout(
                        stream.clone(),
                        udp_init_timeout,
                        &session,
                    ).await,
                }
            }).await
        } else {
            // One deadline covers resolution and every fallback attempt.
            let outbound = run_stream_operation(&stream, &session, &mut close_deadline, async {
                timeout(Duration::from_secs(15), async {
                    let addresses = resolve_host_addresses_with_cache(&destination.addr, destination.port).await?;
                    Ok::<_, AnyTlsError>(connect_candidates(addresses, TcpStream::connect).await?)
                }).await.map_err(|_| AnyTlsError::Protocol(format!("Connection timeout (15s) to {}:{}", destination.addr, destination.port)))?
            }).await?;
            configure_tcp_stream(&outbound, &format!("{}:{}", destination.addr, destination.port));
            stream.set_target_delivery_input().await;
            if peer_version >= 2 && !stream.is_closed() {
                finish_control_frame(&stream, &session, &mut close_deadline,
                    Frame::control(Command::SynAck, stream_id)).await?;
            }
            acknowledged = true;
            run_stream_operation(&stream, &session, &mut close_deadline,
                proxy_tcp_connection_data_forwarding(
                    stream.clone(),
                    outbound,
                    destination,
                    metrics.map(|metrics| &metrics.tcp),
                )).await
        }
    }.await;

    // Parsing and DNS failures need the same v2 failure report as connect
    // failures. After a success report, subsequent relay failures only close.
    if let Err(error) = &result
        && peer_version >= 2
        && !acknowledged
        && !stream.is_closed()
        && !session.is_closed()
    {
        let error_frame =
            Frame::with_data(Command::SynAck, stream_id, Bytes::from(error.to_string()));
        let _ = finish_control_frame(&stream, &session, &mut close_deadline, error_frame).await;
    }
    if stream.is_closed() && matches!(result, Err(AnyTlsError::SessionClosed)) {
        Ok(())
    } else {
        result
    }
}

/// Cancel only operations that do not write shared-session frames. All phases
/// share the same one-second deadline after peer FIN; session shutdown wins
/// immediately. A target that cannot drain cannot hold the stream indefinitely.
async fn run_stream_operation<T>(
    stream: &Stream,
    session: &Session,
    close_deadline: &mut Option<Instant>,
    operation: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::pin!(operation);
    loop {
        let deadline = *close_deadline;
        tokio::select! {
            biased;
            _ = session.closed() => return Err(AnyTlsError::SessionClosed),
            _ = stream.overloaded() => return Err(AnyTlsError::SessionClosed),
            _ = stream.closed(), if deadline.is_none() => {
                *close_deadline = Some(Instant::now() + Duration::from_secs(1));
            }
            _ = async {
                match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                tracing::debug!(stream_id = stream.id(), "Stream close drain timed out");
                return Err(AnyTlsError::SessionClosed);
            }
            result = &mut operation => return result,
        }
    }
}

/// Record peer FIN without interrupting a frame already being written to the
/// shared transport. Dropping a partially written SYNACK would corrupt every
/// subsequent frame. The session's five-second control-write deadline applies.
async fn finish_control_frame(
    stream: &Stream,
    session: &Session,
    close_deadline: &mut Option<Instant>,
    frame: Frame,
) -> Result<()> {
    let write = stream.write_control_if_open(session, frame);
    tokio::pin!(write);
    loop {
        tokio::select! {
            biased;
            _ = stream.closed(), if close_deadline.is_none() => {
                *close_deadline = Some(Instant::now() + Duration::from_secs(1));
            }
            result = &mut write => return result.map(|_| ()),
        }
    }
}

/// Start another address after 250ms, or immediately if all current attempts
/// failed. The first success aborts and joins every losing attempt.
async fn connect_candidates<F, Fut>(addresses: Vec<SocketAddr>, connect: F) -> io::Result<TcpStream>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let mut addresses = addresses.into_iter();
    let first = addresses
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no destination addresses"))?;
    let mut attempts = JoinSet::new();
    attempts.spawn(connect(first));
    let stagger = Duration::from_millis(250);
    let delay = tokio::time::sleep(stagger);
    tokio::pin!(delay);
    loop {
        tokio::select! {
            result = attempts.join_next() => {
                let error = match result.expect("at least one connect attempt") {
                    Ok(Ok(stream)) => {
                        attempts.shutdown().await;
                        return Ok(stream);
                    }
                    Ok(Err(error)) => error,
                    Err(error) => io::Error::other(error),
                };
                if attempts.is_empty() {
                    if let Some(address) = addresses.next() {
                        attempts.spawn(connect(address));
                        delay.as_mut().reset(Instant::now() + stagger);
                    } else {
                        return Err(error);
                    }
                }
            }
            _ = &mut delay, if addresses.len() > 0 => {
                attempts.spawn(connect(addresses.next().unwrap()));
                delay.as_mut().reset(Instant::now() + stagger);
            }
        }
    }
}

/// SOCKS5 address (similar to Go's M.Socksaddr)
#[derive(Debug, Clone)]
struct SocksAddr {
    addr: String,
    port: u16,
}

/// Read SOCKS5 address format from stream
/// Format: [ATYP (1 byte) | ADDR (variable) | PORT (2 bytes)]
///
/// 新实现：直接使用 StreamReader，无需额外的 Mutex 包装
async fn read_socks_addr(stream: Arc<Stream>) -> Result<SocksAddr> {
    let stream_id = stream.id();
    tracing::debug!(
        "[Proxy] read_socks_addr: Starting to read SOCKS5 address from stream {}",
        stream_id
    );

    // 获取 reader 的引用
    let reader_mutex = stream.reader();

    // Read ATYP byte first
    tracing::trace!(
        "[Proxy] read_socks_addr: Reading ATYP byte from stream {}",
        stream_id
    );
    let mut atyp_buf = [0u8; 1];
    {
        let mut reader = reader_mutex.lock().await;
        reader
            .read_exact(&mut atyp_buf)
            .await
            .map_err(|e| AnyTlsError::Protocol(format!("Failed to read address type: {}", e)))?;
    }
    tracing::trace!(
        "[Proxy] read_socks_addr: Read ATYP={:02x} from stream {}",
        atyp_buf[0],
        stream_id
    );

    let atyp = atyp_buf[0];
    let addr =
        match atyp {
            0x01 => {
                // IPv4: 4 bytes
                tracing::trace!(
                    "[Proxy] read_socks_addr: Reading IPv4 address (stream {})",
                    stream_id
                );
                let mut ip_buf = [0u8; 4];
                {
                    let mut reader = reader_mutex.lock().await;
                    reader.read_exact(&mut ip_buf).await.map_err(|e| {
                        AnyTlsError::Protocol(format!("Failed to read IPv4: {}", e))
                    })?;
                }
                IpAddr::V4(Ipv4Addr::from(ip_buf)).to_string()
            }
            0x03 => {
                // Domain name: [LEN (1 byte) | DOMAIN (LEN bytes)]
                tracing::trace!(
                    "[Proxy] read_socks_addr: Reading domain name (stream {})",
                    stream_id
                );
                let mut len_buf = [0u8; 1];
                {
                    let mut reader = reader_mutex.lock().await;
                    reader.read_exact(&mut len_buf).await.map_err(|e| {
                        AnyTlsError::Protocol(format!("Failed to read domain length: {}", e))
                    })?;
                }

                let domain_len = len_buf[0] as usize;
                tracing::trace!(
                    "[Proxy] read_socks_addr: Domain length={} (stream {})",
                    domain_len,
                    stream_id
                );
                if domain_len == 0 || domain_len > 255 {
                    return Err(AnyTlsError::Protocol("Invalid domain length".to_string()));
                }

                let mut domain_buf = vec![0u8; domain_len];
                {
                    let mut reader = reader_mutex.lock().await;
                    reader.read_exact(&mut domain_buf).await.map_err(|e| {
                        AnyTlsError::Protocol(format!("Failed to read domain: {}", e))
                    })?;
                }

                String::from_utf8(domain_buf)
                    .map_err(|e| AnyTlsError::Protocol(format!("Invalid domain name: {}", e)))?
            }
            0x04 => {
                // IPv6: 16 bytes
                tracing::trace!(
                    "[Proxy] read_socks_addr: Reading IPv6 address (stream {})",
                    stream_id
                );
                let mut ip_buf = [0u8; 16];
                {
                    let mut reader = reader_mutex.lock().await;
                    reader.read_exact(&mut ip_buf).await.map_err(|e| {
                        AnyTlsError::Protocol(format!("Failed to read IPv6: {}", e))
                    })?;
                }
                IpAddr::V6(Ipv6Addr::from(ip_buf)).to_string()
            }
            _ => {
                return Err(AnyTlsError::Protocol(format!(
                    "Unsupported address type: 0x{:02x}",
                    atyp
                )));
            }
        };

    // Read port (2 bytes, big-endian)
    tracing::trace!(
        "[Proxy] read_socks_addr: Reading port (stream {})",
        stream_id
    );
    let mut port_buf = [0u8; 2];
    {
        let mut reader = reader_mutex.lock().await;
        reader
            .read_exact(&mut port_buf)
            .await
            .map_err(|e| AnyTlsError::Protocol(format!("Failed to read port: {}", e)))?;
    }
    let port = u16::from_be_bytes(port_buf);

    tracing::debug!(
        "[Proxy] read_socks_addr: Successfully read address {}:{} from stream {}",
        addr,
        port,
        stream_id
    );
    Ok(SocksAddr { addr, port })
}

/// Relay both directions as scoped futures. Cancelling the handler drops both
/// TCP halves; neither forwarding loop can outlive its stream.
async fn proxy_tcp_connection_data_forwarding(
    stream: Arc<Stream>,
    outbound: TcpStream,
    destination: SocksAddr,
    traffic: Option<&Traffic>,
) -> Result<()> {
    let (mut outbound_read, mut outbound_write) = outbound.into_split();
    let mut bytes_to_outbound = 0u64;
    let mut bytes_to_client = 0u64;
    let result = {
        let to_outbound = async {
            let mut reader = stream.reader().lock().await;
            let mut buffer = vec![0; 8192];
            loop {
                let n = reader.read(&mut buffer).await?;
                if n == 0 {
                    outbound_write.shutdown().await?;
                    return Ok::<_, AnyTlsError>(());
                }
                let mut written = 0;
                while written < n {
                    let amount = outbound_write.write(&buffer[written..n]).await?;
                    if amount == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "target accepted no TCP payload bytes",
                        )
                        .into());
                    }
                    stream.acknowledge_input_delivery(amount);
                    if let Some(traffic) = traffic {
                        traffic.upload(amount);
                    }
                    written += amount;
                }
                bytes_to_outbound += n as u64;
            }
        };
        let to_client = async {
            let mut buffer = vec![0; 8192];
            loop {
                let n = outbound_read.read(&mut buffer).await?;
                if n == 0 {
                    return Ok::<_, AnyTlsError>(());
                }
                stream
                    .send_data(Bytes::copy_from_slice(&buffer[..n]))
                    .await
                    .map_err(|_| AnyTlsError::SessionClosed)?;
                if let Some(traffic) = traffic {
                    traffic.download(n);
                }
                bytes_to_client += n as u64;
            }
        };
        tokio::pin!(to_outbound, to_client);
        tokio::select! {
            biased;
            // Stop delivering responses after peer FIN, but drain the bytes that
            // arrived before it. The stream-operation deadline bounds the drain.
            _ = stream.closed() => to_outbound.await,
            result = &mut to_outbound => result,
            result = &mut to_client => result,
        }
    };
    tracing::debug!(stream_id = stream.id(), host = %destination.addr,
        port = destination.port, bytes_to_outbound, bytes_to_client, "Proxy connection closed");
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::padding::PaddingFactory;
    use crate::session::StreamReader;
    use crate::session::flow_control::{InboundByteBudget, InboundFlow};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{empty, sink};
    use tokio::net::{TcpListener, TcpSocket};
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn overload_cancels_stream_operation_without_peer_fin_drain_delay() {
        let (writer, _outgoing) = mpsc::channel(1);
        let flow = InboundFlow::new(Arc::new(InboundByteBudget::default()), None);
        let (stream, _) = Stream::new(1, StreamReader::new_with_flow(1, flow), writer);
        let session = Session::new_server(empty(), sink(), PaddingFactory::default());
        let mut close_deadline = None;
        {
            let operation = run_stream_operation(
                &stream,
                &session,
                &mut close_deadline,
                std::future::pending::<Result<()>>(),
            );
            tokio::pin!(operation);

            assert!(
                timeout(Duration::from_millis(20), &mut operation)
                    .await
                    .is_err()
            );
            stream.terminate_overload();

            assert!(
                timeout(Duration::from_millis(100), &mut operation)
                    .await
                    .unwrap()
                    .is_err()
            );
        }
        assert_eq!(close_deadline, None);
    }

    #[tokio::test]
    async fn missing_and_truncated_socks_addresses_report_eof() {
        for bytes in [Bytes::new(), Bytes::from_static(&[1, 127, 0])] {
            let (data_tx, data_rx) = mpsc::channel(1);
            if !bytes.is_empty() {
                data_tx.send(bytes).await.unwrap();
            }
            drop(data_tx);
            let (writer, _receiver) = mpsc::channel(1);
            let (stream, _) = Stream::new(1, StreamReader::new(1, data_rx), writer);
            let error = timeout(Duration::from_secs(1), read_socks_addr(Arc::new(stream)))
                .await
                .unwrap()
                .unwrap_err();
            assert!(error.to_string().contains("Failed to read"));
            assert!(!error.to_string().contains("Unsupported address type"));
        }
    }

    #[test]
    fn udp_magic_names_require_exact_hosts() {
        assert_eq!(uot_version("sp.v2.udp-over-tcp.arpa"), Some(UotVersion::V2));
        assert_eq!(
            uot_version("SP.UDP-OVER-TCP.ARPA"),
            Some(UotVersion::Legacy)
        );
        for host in [
            "udp-over-tcp.arpa",
            "sp.v2.udp-over-tcp.arpa.example",
            "prefix-sp.v2.udp-over-tcp.arpa",
        ] {
            assert_eq!(uot_version(host), None);
        }
    }

    #[tokio::test]
    async fn connection_tries_next_address_after_refusal() {
        let refused = TcpSocket::new_v4().unwrap();
        refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let refused_address = refused.local_addr().unwrap();
        // Drop the reservation: Darwin/Windows need not immediately refuse a
        // bound, non-listening socket as Linux does.
        drop(refused);
        let stream = timeout(
            Duration::from_secs(2),
            connect_candidates(vec![refused_address, address], TcpStream::connect),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), address);
    }

    #[tokio::test]
    async fn stalled_first_address_does_not_block_later_address() {
        struct Cancelled(Arc<AtomicBool>);
        impl Drop for Cancelled {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let stalled: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let stream = timeout(
            Duration::from_secs(2),
            connect_candidates(vec![stalled, address], |candidate| {
                let cancelled = cancelled.clone();
                async move {
                    if candidate == stalled {
                        let _cancelled = Cancelled(cancelled);
                        std::future::pending().await
                    } else {
                        TcpStream::connect(candidate).await
                    }
                }
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), address);
        assert!(
            cancelled.load(Ordering::SeqCst),
            "losing connect attempt must be joined"
        );
    }
}
