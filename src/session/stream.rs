//! Stream implementation for AnyTLS protocol
//!
//! Stream provides a duplex communication channel that implements AsyncRead and AsyncWrite

use crate::protocol::{Command, Frame};
use crate::session::StreamReader;
use crate::session::flow_control::{InboundFlow, StreamAdmission};
use crate::util::{AnyTlsError, Result};
use bytes::Bytes;
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};

pub(crate) struct AdmissionReleaseGuard(Option<Arc<InboundFlow>>);

impl AdmissionReleaseGuard {
    pub(crate) fn new(flow: Option<Arc<InboundFlow>>) -> Self {
        Self(flow)
    }
}

impl Drop for AdmissionReleaseGuard {
    fn drop(&mut self) {
        if let Some(flow) = &self.0 {
            flow.release_admission();
        }
    }
}

/// Stream represents a single data stream within a Session
/// It implements AsyncRead and AsyncWrite to be used as a connection
pub struct Stream {
    id: u32,

    // ===== 读取部分：使用独立的 StreamReader =====
    // Arc<Mutex<>> 是为了在 poll_read 中获取 &mut
    reader: Arc<tokio::sync::Mutex<StreamReader>>,

    writer_tx: mpsc::Sender<(u32, Bytes)>,
    // Limited server streams own pending payloads so peer FIN can release them
    // even while another frame is blocked in the transport.
    outbound_queue: Option<std::sync::Mutex<VecDeque<Bytes>>>,

    // ===== SYNACK 通知 (用于超时检测) =====
    synack_tx: std::sync::Mutex<Option<oneshot::Sender<Result<()>>>>,

    // ===== 状态管理 =====
    is_closed: Arc<AtomicBool>,
    close_notify: watch::Sender<bool>,

    // Guards the one-shot stream-close sentinel so a FIN is emitted at most
    // once regardless of how many times `close()`/`poll_shutdown` fire.
    fin_sent: Arc<AtomicBool>,

    // Server streams coordinate every stream-scoped frame with terminal FIN.
    // A control/data frame already holding this gate finishes before FIN;
    // later frames observe output_terminated and are discarded.
    outbound_gate: tokio::sync::Mutex<()>,
    output_terminated: AtomicBool,
    abort_output: AtomicBool,
    overload_termination: AtomicBool,
    peer_fin: AtomicBool,
    overload_notify: watch::Sender<bool>,
    inbound_flow: Option<Arc<InboundFlow>>,
}

impl Stream {
    /// Create a new stream
    ///
    /// # Arguments
    /// * `id` - Stream ID
    /// * `reader` - StreamReader 用于读取数据
    /// * `writer_tx` - 发送数据到 Session 的 channel
    ///
    /// # Returns
    /// (Stream, Receiver) - The receiver can be used to wait for SYNACK
    pub fn new(
        id: u32,
        mut reader: StreamReader,
        writer_tx: mpsc::Sender<(u32, Bytes)>,
    ) -> (Self, oneshot::Receiver<Result<()>>) {
        let inbound_flow = reader.flow();
        let (synack_tx, synack_rx) = oneshot::channel();
        let (close_notify, close_rx) = watch::channel(false);
        let (overload_notify, _) = watch::channel(false);
        reader.set_close_notification(close_rx);

        let stream = Self {
            id,
            reader: Arc::new(tokio::sync::Mutex::new(reader)),
            writer_tx,
            outbound_queue: None,
            synack_tx: std::sync::Mutex::new(Some(synack_tx)),
            is_closed: Arc::new(AtomicBool::new(false)),
            close_notify,
            fin_sent: Arc::new(AtomicBool::new(false)),
            outbound_gate: tokio::sync::Mutex::new(()),
            output_terminated: AtomicBool::new(false),
            abort_output: AtomicBool::new(false),
            overload_termination: AtomicBool::new(false),
            peer_fin: AtomicBool::new(false),
            overload_notify,
            inbound_flow,
        };

        (stream, synack_rx)
    }

    pub(crate) fn new_with_queued_output(
        id: u32,
        reader: StreamReader,
        writer_tx: mpsc::Sender<(u32, Bytes)>,
    ) -> (Self, oneshot::Receiver<Result<()>>) {
        let (mut stream, rx) = Self::new(id, reader, writer_tx);
        stream.outbound_queue = Some(Default::default());
        (stream, rx)
    }

    /// Notify that SYNACK has been received
    ///
    /// # Arguments
    /// * `result` - Ok(()) for success, Err for error
    pub async fn notify_synack(&self, result: Result<()>) {
        self.finish_synack(result);
    }

    fn finish_synack(&self, result: Result<()>) {
        if let Some(tx) = self.synack_tx.lock().expect("SYNACK mutex poisoned").take() {
            let _ = tx.send(result);
        }
    }

    fn mark_closed(&self, error: AnyTlsError) {
        self.is_closed.store(true, Ordering::Release);
        if let Some(queue) = &self.outbound_queue {
            // Synchronize with publish() before enqueueing a local FIN. Only
            // terminal paths discard data. Drop arbitrary Bytes owners unlocked.
            let pending = {
                let mut queue = queue.lock().expect("stream output queue poisoned");
                (self.abort_output.load(Ordering::Acquire)
                    || self.output_terminated.load(Ordering::Acquire))
                .then(|| std::mem::take(&mut *queue))
            };
            drop(pending);
        }
        self.close_notify.send_replace(true);
        self.finish_synack(Err(error));
    }

    /// Close after a peer FIN, preserving queued input for the existing drain.
    pub(crate) fn close_locally(&self, error: AnyTlsError) {
        self.peer_fin.store(true, Ordering::Release);
        self.output_terminated.store(true, Ordering::Release);
        self.fin_sent.store(true, Ordering::Release);
        self.mark_closed(error);
        if let Some(flow) = &self.inbound_flow {
            flow.cancel_terminal_waiters();
            flow.close_gracefully();
            let flow = flow.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    tokio::select! {
                        _ = flow.wait_for_admission_release() => {}
                        _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {
                            flow.abort();
                            flow.release_admission();
                        }
                    }
                });
            }
        }
    }

    /// Terminate a stream because its input exceeded the bounded flow budget.
    pub(crate) fn terminate_overload(&self) {
        self.abort_output.store(true, Ordering::Release);
        self.overload_termination.store(true, Ordering::Release);
        self.overload_notify.send_replace(true);
        if let Some(flow) = &self.inbound_flow {
            flow.abort();
        }
        self.mark_closed(AnyTlsError::Protocol(
            "stream exceeded server flow limits".into(),
        ));
        self.enqueue_fin();
    }

    /// Close all stream resources after the session itself has ended.
    pub(crate) fn close_after_session(&self) {
        self.output_terminated.store(true, Ordering::Release);
        self.abort_output.store(true, Ordering::Release);
        if let Some(flow) = &self.inbound_flow {
            flow.cancel_terminal_waiters();
            flow.abort();
            flow.release_admission();
        }
        self.mark_closed(AnyTlsError::SessionClosed);
        self.fin_sent.store(true, Ordering::Release);
    }

    /// Complete a locally requested close after its final FIN is written.
    pub(crate) fn close_after_fin_write(&self) {
        self.output_terminated.store(true, Ordering::Release);
        self.abort_output.store(true, Ordering::Release);
        if let Some(flow) = &self.inbound_flow {
            flow.abort();
            flow.release_admission();
        }
        self.mark_closed(AnyTlsError::Io(std::io::ErrorKind::BrokenPipe.into()));
    }

    pub(crate) fn prepare_fin_write(&self) {
        self.abort_output.store(true, Ordering::Release);
        if let Some(flow) = &self.inbound_flow {
            flow.abort();
        }
        self.mark_closed(AnyTlsError::Io(std::io::ErrorKind::BrokenPipe.into()));
    }

    pub(crate) fn release_admission(&self) {
        if let Some(flow) = &self.inbound_flow {
            flow.release_admission();
        }
    }

    pub(crate) fn admission_release_guard(&self) -> AdmissionReleaseGuard {
        AdmissionReleaseGuard::new(self.inbound_flow.clone())
    }

    pub(crate) fn admission_lease(&self) -> Option<StreamAdmission> {
        self.inbound_flow
            .as_ref()
            .and_then(|flow| flow.admission_lease())
    }

    pub(crate) async fn wait_for_admission_release(&self) {
        if let Some(flow) = &self.inbound_flow {
            flow.wait_for_admission_release().await;
        }
    }

    pub(crate) fn is_overloaded(&self) -> bool {
        self.overload_termination.load(Ordering::Acquire)
    }

    pub(crate) fn peer_fin_drain_expired(&self) -> bool {
        self.peer_fin.load(Ordering::Acquire)
            && self
                .inbound_flow
                .as_ref()
                .is_some_and(|flow| flow.is_aborted())
    }

    pub(crate) async fn overloaded(&self) {
        let mut overloaded = self.overload_notify.subscribe();
        let _ = overloaded.wait_for(|overloaded| *overloaded).await;
    }

    pub(crate) async fn wait_until_slow(&self) -> bool {
        match &self.inbound_flow {
            Some(flow) => flow.wait_until_slow().await,
            None => false,
        }
    }

    pub(crate) async fn set_target_delivery_input(&self) {
        self.reader.lock().await.set_target_delivery();
    }

    pub(crate) fn acknowledge_input_delivery(&self, amount: usize) {
        if let Some(flow) = &self.inbound_flow {
            flow.acknowledge_delivery(amount);
        }
    }

    pub(crate) fn acknowledge_all_input_delivery(&self) {
        if let Some(flow) = &self.inbound_flow {
            flow.acknowledge_all_delivery();
        }
    }

    pub(crate) async fn write_control_if_open(
        &self,
        session: &crate::session::Session,
        frame: Frame,
    ) -> Result<bool> {
        let _gate = self.outbound_gate.lock().await;
        if self.output_terminated.load(Ordering::Acquire)
            || self.abort_output.load(Ordering::Acquire)
        {
            return Ok(false);
        }
        session.write_control_frame(frame).await?;
        Ok(true)
    }

    pub(crate) async fn write_data_if_open(
        &self,
        session: &crate::session::Session,
        data: Bytes,
    ) -> Result<bool> {
        let _gate = self.outbound_gate.lock().await;
        if self.output_terminated.load(Ordering::Acquire)
            || self.abort_output.load(Ordering::Acquire)
        {
            return Ok(false);
        }
        session.write_data_frame(self.id, data).await?;
        Ok(true)
    }

    pub(crate) async fn write_terminal_fin(&self, session: &crate::session::Session) -> Result<()> {
        let _release_on_cancel = AdmissionReleaseGuard(self.inbound_flow.clone());
        let _gate = self.outbound_gate.lock().await;
        self.output_terminated.store(true, Ordering::Release);
        let fin = Frame::control(Command::Fin, self.id);
        if self.overload_termination.load(Ordering::Acquire) {
            session.write_frame(fin).await?;
        } else {
            session.write_control_frame(fin).await?;
        }
        self.close_after_fin_write();
        Ok(())
    }

    /// Wait for local, remote, or session closure, without losing early closes.
    pub async fn closed(&self) {
        let mut closed = self.close_notify.subscribe();
        let _ = closed.wait_for(|closed| *closed).await;
    }

    /// Get stream ID
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Close the stream with error (can be called with `Arc<Stream>`)
    pub async fn close_with_error(&self, err: AnyTlsError) {
        self.mark_closed(err);
        self.close();
    }

    /// Check if stream is closed
    pub fn is_closed(&self) -> bool {
        self.is_closed.load(Ordering::Relaxed)
    }

    pub(crate) fn has_peer_fin(&self) -> bool {
        self.peer_fin.load(Ordering::Acquire)
    }

    /// Close this stream and enqueue its FIN after all previously queued data.
    ///
    /// Signals the owning session to emit a `Fin` frame for this stream id and
    /// evict it from the session's stream maps. An empty `Bytes` value marks
    /// the FIN in the internal writer channel; public empty data writes are
    /// ignored before they reach that channel.
    ///
    /// Synchronous and idempotent, so it is safe to call from `poll_shutdown`
    /// or a `Drop` impl on a wrapper type.
    pub fn close(&self) {
        if let Some(flow) = &self.inbound_flow {
            flow.abort();
        }
        self.mark_closed(AnyTlsError::Io(std::io::ErrorKind::BrokenPipe.into()));
        if self.peer_fin.load(Ordering::Acquire) {
            self.release_admission();
            return;
        }
        self.enqueue_fin();
    }

    fn enqueue_fin(&self) {
        let admission_lease = self.admission_lease();
        if self.inbound_flow.is_some() && admission_lease.is_none() {
            self.fin_sent.store(true, Ordering::Release);
            return;
        }
        if self
            .fin_sent
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }

        let fin = (self.id, Bytes::new());
        match self.writer_tx.try_send(fin) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
            Err(mpsc::error::TrySendError::Full(fin)) => {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let writer_tx = self.writer_tx.clone();
                    let cancellation = self
                        .inbound_flow
                        .as_ref()
                        .map(|flow| flow.terminal_cancellation());
                    handle.spawn(async move {
                        let _admission_lease = admission_lease;
                        if let Some(mut cancellation) = cancellation {
                            tokio::select! {
                                _ = cancellation.wait_for(|cancelled| *cancelled) => {},
                                _ = writer_tx.send(fin) => {},
                            }
                        } else {
                            let _ = writer_tx.send(fin).await;
                        }
                    });
                } else {
                    self.fin_sent.store(false, Ordering::Release);
                }
            }
        }
    }

    /// Get a reference to the reader (for direct access in handlers)
    pub fn reader(&self) -> &Arc<tokio::sync::Mutex<StreamReader>> {
        &self.reader
    }

    // The shared channel still orders writes and limits all streams together.
    // In queued mode any nonempty message signals one payload. Only FIN is empty.
    fn publish(
        &self,
        permit: mpsc::Permit<'_, (u32, Bytes)>,
        data: Bytes,
    ) -> std::result::Result<(), mpsc::error::SendError<(u32, Bytes)>> {
        if let Some(queue) = &self.outbound_queue {
            let mut queue = queue.lock().expect("stream output queue poisoned");
            if self.is_closed() {
                return Err(mpsc::error::SendError((self.id, data)));
            }
            queue.push_back(data);
            permit.send((self.id, Bytes::from_static(&[1])));
        } else {
            permit.send((self.id, data));
        }
        Ok(())
    }

    pub(crate) fn take_queued_output(&self, message: Bytes) -> Option<Bytes> {
        match &self.outbound_queue {
            Some(queue) => queue
                .lock()
                .expect("stream output queue poisoned")
                .pop_front(),
            None => Some(message),
        }
    }

    /// Wait for a session slot or stream closure before publishing data.
    pub async fn send_data(
        &self,
        data: Bytes,
    ) -> std::result::Result<(), mpsc::error::SendError<(u32, Bytes)>> {
        if self.is_closed() {
            return Err(mpsc::error::SendError((self.id, data)));
        }
        // Empty data is not a close request. Only close()/shutdown() enqueue
        // the internal FIN sentinel.
        if data.is_empty() {
            return Ok(());
        }
        // Most relays can publish immediately. Queued streams recheck
        // closure under the FIFO lock, including on this fast path.
        if self.outbound_queue.is_some()
            && let Ok(permit) = self.writer_tx.try_reserve()
        {
            return self.publish(permit, data);
        }
        let permit = tokio::select! {
            biased;
            _ = self.closed() => return Err(mpsc::error::SendError((self.id, data))),
            permit = self.writer_tx.reserve() => permit,
        };
        match permit {
            Ok(permit) => self.publish(permit, data),
            Err(_) => Err(mpsc::error::SendError((self.id, data))),
        }
    }
}

// Stream is not meant to be cloned - use Arc<Stream> instead
// This implementation is only for compatibility with HashMap storage

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let stream_id = self.id;
        let remaining = buf.remaining();

        // 使用 tokio::task::block_in_place 同步读取
        // 这避免了复杂的 Future polling 和借用问题
        let reader = Arc::clone(&self.reader);

        // 创建读取 future
        let mut read_fut = std::pin::pin!(async move {
            let mut reader_guard = reader.lock().await;
            let mut temp_buf = vec![0u8; remaining];
            let n = reader_guard.read(&mut temp_buf).await?;
            Ok::<(usize, Vec<u8>), std::io::Error>((n, temp_buf))
        });

        // Poll the future
        match read_fut.as_mut().poll(cx) {
            Poll::Ready(Ok((n, temp_buf))) => {
                if n > 0 {
                    buf.put_slice(&temp_buf[..n]);
                    tracing::trace!(
                        "[Stream] poll_read: Read {} bytes (stream_id={})",
                        n,
                        stream_id
                    );
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                tracing::error!(
                    "[Stream] poll_read: Error reading (stream_id={}): {}",
                    stream_id,
                    e
                );
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let stream_id = self.id;
        let buf_len = buf.len();
        tracing::trace!(
            "[Stream] poll_write: stream_id={}, buf_len={}",
            stream_id,
            buf_len
        );

        if self.is_closed.load(Ordering::Relaxed) {
            tracing::warn!("[Stream] poll_write: Stream {} is closed", stream_id);
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "stream closed",
            )));
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        match self.writer_tx.try_reserve() {
            Ok(permit) => {
                self.publish(permit, Bytes::copy_from_slice(buf))
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
                Poll::Ready(Ok(buf.len()))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let writer_tx = self.writer_tx.clone();
                    let waker = cx.waker().clone();
                    let mut closed = self.close_notify.subscribe();
                    handle.spawn(async move {
                        tokio::select! {
                            _ = writer_tx.reserve() => {},
                            _ = closed.wait_for(|closed| *closed) => {},
                        }
                        waker.wake();
                    });
                } else {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(e)) => {
                tracing::error!(
                    "[Stream] poll_write: Failed to send {} bytes to channel for stream {}: {:?}",
                    buf_len,
                    stream_id,
                    e
                );
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "session channel closed",
                )))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Some(flow) = &self.inbound_flow {
            flow.abort();
        }
        self.mark_closed(AnyTlsError::Io(std::io::ErrorKind::BrokenPipe.into()));
        if self.peer_fin.load(Ordering::Acquire) {
            self.release_admission();
            return Poll::Ready(Ok(()));
        }
        if self.fin_sent.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }

        match self.writer_tx.try_send((self.id, Bytes::new())) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {
                self.fin_sent.store(true, Ordering::Release);
                Poll::Ready(Ok(()))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let writer_tx = self.writer_tx.clone();
                    let waker = cx.waker().clone();
                    let cancellation = self
                        .inbound_flow
                        .as_ref()
                        .map(|flow| flow.terminal_cancellation());
                    handle.spawn(async move {
                        if let Some(mut cancellation) = cancellation {
                            tokio::select! {
                                _ = cancellation.wait_for(|cancelled| *cancelled) => {},
                                _ = writer_tx.reserve() => {},
                            }
                        } else {
                            let _ = writer_tx.reserve().await;
                        }
                        waker.wake();
                    });
                } else {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::StreamReader;
    use crate::session::flow_control::InboundByteBudget;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn remote_close_wakes_read_and_synack_without_echo_fin() {
        let (tx, mut rx) = mpsc::channel(1);
        let (_reader_tx, reader_rx) = mpsc::channel(1);
        let (stream, synack) = Stream::new(1, StreamReader::new(1, reader_rx), tx);
        let stream = Arc::new(stream);
        let read = tokio::spawn({
            let stream = stream.clone();
            async move { stream.reader().lock().await.read(&mut [0; 1]).await }
        });
        tokio::task::yield_now().await;
        stream.close_locally(AnyTlsError::SessionClosed);
        stream.close();
        assert!(stream.is_closed());
        assert!(synack.await.unwrap().is_err());
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), read)
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            0
        );
        assert!(rx.try_recv().is_err(), "a received FIN must not be echoed");
    }

    #[tokio::test]
    async fn local_close_aborts_and_wakes_a_flow_controlled_reader() {
        let (writer, _receiver) = mpsc::channel(1);
        let flow = InboundFlow::new(Arc::new(InboundByteBudget::default()), None);
        let (stream, _) = Stream::new(1, StreamReader::new_with_flow(1, flow), writer);
        let stream = Arc::new(stream);
        let reading = tokio::spawn({
            let stream = stream.clone();
            async move { stream.reader().lock().await.read(&mut [0; 1]).await }
        });
        tokio::task::yield_now().await;

        stream.close();

        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), reading)
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn session_cancellation_releases_a_backpressured_terminal_fin_lease() {
        let per_session = Arc::new(tokio::sync::Semaphore::new(1));
        let total = Arc::new(tokio::sync::Semaphore::new(1));
        let admission = StreamAdmission::acquire(&per_session, &total).unwrap();
        let flow = InboundFlow::new(Arc::new(InboundByteBudget::default()), Some(admission));
        let (writer, _receiver) = mpsc::channel(1);
        writer
            .send((9, Bytes::from_static(b"queued")))
            .await
            .unwrap();
        let (stream, _) = Stream::new(1, StreamReader::new_with_flow(1, flow), writer);

        stream.close();
        assert_eq!(per_session.available_permits(), 0);
        assert_eq!(total.available_permits(), 0);

        stream.close_after_session();
        tokio::time::timeout(std::time::Duration::from_millis(100), async {
            while per_session.available_permits() == 0 || total.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("session cancellation should cancel the queued FIN sender and release its lease");
        assert!(stream.is_closed());
    }

    #[tokio::test]
    async fn closing_stream_cancels_backpressured_send() {
        let (tx, _rx) = mpsc::channel(1);
        let (_reader_tx, reader_rx) = mpsc::channel(1);
        let (stream, _) = Stream::new(1, StreamReader::new(1, reader_rx), tx);
        stream
            .send_data(Bytes::from_static(b"first"))
            .await
            .unwrap();
        let send = stream.send_data(Bytes::from_static(b"second"));
        tokio::pin!(send);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut send)
                .await
                .is_err()
        );
        stream.close_locally(AnyTlsError::SessionClosed);
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), send)
                .await
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test]
    async fn queued_writes_and_shutdown_preserve_order_across_both_write_apis() {
        let (tx, mut rx) = mpsc::channel(3);
        let flow = InboundFlow::new(Arc::new(InboundByteBudget::default()), None);
        let (mut stream, _) =
            Stream::new_with_queued_output(1, StreamReader::new_with_flow(1, flow), tx);
        stream.write_all(b"first").await.unwrap();
        stream
            .send_data(Bytes::from_static(b"second"))
            .await
            .unwrap();
        stream.shutdown().await.unwrap();

        for expected in [b"first".as_slice(), b"second"] {
            let (id, message) = rx.try_recv().unwrap();
            assert_eq!(id, 1);
            assert!(!message.is_empty());
            assert_eq!(stream.take_queued_output(message).unwrap(), expected);
        }
        assert_eq!(rx.try_recv().unwrap(), (1, Bytes::new()));
    }

    #[tokio::test]
    async fn abort_releases_pending_data_and_cancels_sender_waiting_for_a_slot() {
        for abort in [Stream::terminate_overload, Stream::close_after_session] {
            let (tx, _rx) = mpsc::channel(1);
            let flow = InboundFlow::new(Arc::new(InboundByteBudget::default()), None);
            let (stream, _) =
                Stream::new_with_queued_output(1, StreamReader::new_with_flow(1, flow), tx);
            let data: Arc<[u8]> = Arc::from(&b"pending"[..]);
            let owner = Arc::downgrade(&data);
            stream.send_data(Bytes::from_owner(data)).await.unwrap();
            let send = stream.send_data(Bytes::from_static(b"waiting"));
            tokio::pin!(send);
            tokio::select! {
                biased;
                result = &mut send => panic!("unexpected send result: {result:?}"),
                _ = std::future::ready(()) => {}
            }
            abort(&stream);
            assert!(owner.upgrade().is_none());
            let err = tokio::time::timeout(std::time::Duration::from_secs(1), send)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(err.0, (1, Bytes::from_static(b"waiting")));
        }
    }

    #[tokio::test]
    async fn empty_writes_do_not_enqueue_fin() {
        let (tx, mut rx) = mpsc::channel(1);
        let (_reader_tx, reader_rx) = mpsc::channel(1);
        let (mut stream, _) = Stream::new(1, StreamReader::new(1, reader_rx), tx);
        stream.send_data(Bytes::new()).await.unwrap();
        assert_eq!(stream.write(&[]).await.unwrap(), 0);
        assert!(rx.try_recv().is_err());
        assert!(!stream.is_closed());
    }

    #[tokio::test]
    async fn test_stream_write() {
        let (tx, mut rx) = mpsc::channel(1);
        let (_reader_tx, reader_rx) = mpsc::channel(1);

        let reader = StreamReader::new(1, reader_rx);
        let (mut stream, _synack_rx) = Stream::new(1, reader, tx);

        // 写入数据
        stream.write_all(b"hello").await.unwrap();

        // 验证数据发送到 channel
        assert!(matches!(
            rx.recv().await,
            Some((1, data)) if data.as_ref() == b"hello"
        ));
    }

    #[tokio::test]
    async fn test_send_data_waits_when_session_channel_is_full() {
        let (tx, mut rx) = mpsc::channel(1);
        let (_reader_tx, reader_rx) = mpsc::channel(1);

        let reader = StreamReader::new(1, reader_rx);
        let (stream, _synack_rx) = Stream::new(1, reader, tx);

        stream
            .send_data(Bytes::from_static(b"first"))
            .await
            .unwrap();

        let second_send = stream.send_data(Bytes::from_static(b"second"));
        tokio::pin!(second_send);

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut second_send)
                .await
                .is_err(),
            "send_data should wait instead of queueing unbounded data"
        );

        assert!(matches!(
            rx.recv().await,
            Some((1, data)) if data.as_ref() == b"first"
        ));

        second_send.await.unwrap();
        assert!(matches!(
            rx.recv().await,
            Some((1, data)) if data.as_ref() == b"second"
        ));
    }

    #[tokio::test]
    async fn test_shutdown_waits_until_fin_can_be_queued() {
        let (tx, mut rx) = mpsc::channel(1);
        let (_reader_tx, reader_rx) = mpsc::channel(1);

        let reader = StreamReader::new(1, reader_rx);
        let (mut stream, _synack_rx) = Stream::new(1, reader, tx);

        stream
            .send_data(Bytes::from_static(b"first"))
            .await
            .unwrap();

        let shutdown = stream.shutdown();
        tokio::pin!(shutdown);

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut shutdown)
                .await
                .is_err(),
            "shutdown should wait until the FIN sentinel can be queued"
        );

        assert!(matches!(
            rx.recv().await,
            Some((1, data)) if data.as_ref() == b"first"
        ));

        shutdown.await.unwrap();
        assert!(matches!(rx.recv().await, Some((1, data)) if data.is_empty()));
    }

    #[tokio::test]
    async fn test_stream_read() {
        let (tx, _rx) = mpsc::channel(1);
        let (reader_tx, reader_rx) = mpsc::channel(1);

        let reader = StreamReader::new(1, reader_rx);
        let (mut stream, _synack_rx) = Stream::new(1, reader, tx);

        // 发送数据到 reader
        reader_tx.send(Bytes::from("world")).await.unwrap();

        // 读取数据
        let mut buf = vec![0u8; 10];
        let n = stream.read(&mut buf).await.unwrap();

        assert_eq!(n, 5);
        assert_eq!(&buf[..n], b"world");
    }

    #[tokio::test]
    async fn test_stream_read_write() {
        let (tx, mut rx) = mpsc::channel(1);
        let (reader_tx, reader_rx) = mpsc::channel(1);

        let reader = StreamReader::new(1, reader_rx);
        let (mut stream, _synack_rx) = Stream::new(1, reader, tx);

        // 同时读写
        reader_tx.send(Bytes::from("input")).await.unwrap();
        stream.write_all(b"output").await.unwrap();

        // 验证读取
        let mut buf = vec![0u8; 10];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, 5);
        assert_eq!(&buf[..n], b"input");

        // 验证写入
        assert!(matches!(
            rx.recv().await,
            Some((1, data)) if data.as_ref() == b"output"
        ));
    }

    #[tokio::test]
    async fn async_write_applies_backpressure_until_session_queue_has_room() {
        let (tx, mut rx) = mpsc::channel(1);
        let (_reader_tx, reader_rx) = mpsc::channel(1);
        let (mut stream, _synack_rx) = Stream::new(1, StreamReader::new(1, reader_rx), tx);

        stream.write_all(b"first").await.unwrap();
        let blocked = tokio::spawn(async move {
            stream.write_all(b"second").await.unwrap();
        });
        tokio::task::yield_now().await;
        assert!(
            !blocked.is_finished(),
            "write should wait for queue capacity"
        );

        assert!(matches!(
            rx.recv().await,
            Some((1, data)) if data.as_ref() == b"first"
        ));
        blocked.await.unwrap();
        assert!(matches!(
            rx.recv().await,
            Some((1, data)) if data.as_ref() == b"second"
        ));
    }
}
