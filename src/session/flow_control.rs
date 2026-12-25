use crate::session::Stream;
use crate::session::uot_observer::UotActivity;
use bytes::{Buf, Bytes, BytesMut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Instant;

pub(crate) const MAX_STREAM_BUFFERED_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_TOTAL_BUFFERED_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const STREAM_HIGH_WATER_BYTES: usize = 512 * 1024;
pub(crate) const STREAM_STALL_TIMEOUT: Duration = Duration::from_secs(5);

pub const DEFAULT_MAX_STREAMS_PER_SESSION: usize = 16;
pub const DEFAULT_MAX_STREAMS: usize = 256;

#[derive(Default)]
pub(crate) struct InboundByteBudget {
    bytes: AtomicUsize,
}

impl InboundByteBudget {
    pub(crate) fn try_reserve(&self, amount: usize) -> bool {
        let mut current = self.bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(amount) else {
                return false;
            };
            if next > MAX_TOTAL_BUFFERED_BYTES {
                return false;
            }
            match self.bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    pub(crate) fn release(&self, amount: usize) {
        if amount > 0 {
            let previous = self.bytes.fetch_sub(amount, Ordering::AcqRel);
            debug_assert!(previous >= amount, "inbound byte budget underflow");
        }
    }

    #[cfg(test)]
    pub(crate) fn used(&self) -> usize {
        self.bytes.load(Ordering::Acquire)
    }
}

struct AdmissionPermits {
    _per_session: OwnedSemaphorePermit,
    _total: OwnedSemaphorePermit,
}

#[derive(Clone)]
pub(crate) struct StreamAdmission {
    _permits: Arc<AdmissionPermits>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum AdmissionFailure {
    Session,
    Global,
}

impl StreamAdmission {
    pub(crate) fn acquire(
        per_session: &Arc<Semaphore>,
        total: &Arc<Semaphore>,
    ) -> Result<Self, AdmissionFailure> {
        let per_session = Arc::clone(per_session)
            .try_acquire_owned()
            .map_err(|_| AdmissionFailure::Session)?;
        let total = Arc::clone(total)
            .try_acquire_owned()
            .map_err(|_| AdmissionFailure::Global)?;
        Ok(Self {
            _permits: Arc::new(AdmissionPermits {
                _per_session: per_session,
                _total: total,
            }),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnqueueResult {
    Queued,
    Closed,
    LimitExceeded,
}

struct State {
    buffer: BytesMut,
    pending_bytes: usize,
    in_flight_bytes: usize,
    closed: bool,
    aborted: bool,
    slow_since: Option<Instant>,
    uot: Option<Box<UotActivity>>,
}

/// A non-blocking, byte-accounted input queue for one server stream.
///
/// The session reader only holds the state lock while it appends a frame. A
/// slow consumer therefore cannot stall frames for other streams.
pub(crate) struct InboundFlow {
    state: Mutex<State>,
    changed: watch::Sender<u64>,
    terminal_cancelled: watch::Sender<bool>,
    global_budget: Arc<InboundByteBudget>,
    admission: Mutex<Option<StreamAdmission>>,
    admission_released: watch::Sender<bool>,
}

impl InboundFlow {
    pub(crate) fn new(
        global_budget: Arc<InboundByteBudget>,
        admission: Option<StreamAdmission>,
    ) -> Arc<Self> {
        let (changed, _) = watch::channel(0);
        let (terminal_cancelled, _) = watch::channel(false);
        let (admission_released, _) = watch::channel(admission.is_none());
        Arc::new(Self {
            state: Mutex::new(State {
                buffer: BytesMut::new(),
                pending_bytes: 0,
                in_flight_bytes: 0,
                closed: false,
                aborted: false,
                slow_since: None,
                uot: None,
            }),
            changed,
            terminal_cancelled,
            global_budget,
            admission: Mutex::new(admission),
            admission_released,
        })
    }

    // Check eligibility and install a sample under the same lock as input.
    // A fragment must either prevent selection or count as subsequent activity.
    pub(crate) fn with_uot<T>(
        &self,
        f: impl FnOnce(&mut Option<Box<UotActivity>>, bool) -> T,
    ) -> T {
        let mut state = self.state.lock().expect("inbound flow poisoned");
        let idle = !state.closed && state.pending_bytes == 0 && state.in_flight_bytes == 0;
        f(&mut state.uot, idle)
    }

    pub(crate) fn enqueue(&self, data: Bytes) -> EnqueueResult {
        if data.is_empty() {
            return EnqueueResult::Queued;
        }
        let mut state = self.state.lock().expect("inbound flow poisoned");
        if state.closed {
            return EnqueueResult::Closed;
        }
        // A new fragment is evidence of reuse even when the byte budget is full.
        if let Some(activity) = state.uot.as_mut() {
            activity.input();
        }
        let Some(next_pending) = state.pending_bytes.checked_add(data.len()) else {
            state.uot.take();
            return EnqueueResult::LimitExceeded;
        };
        let outstanding = next_pending + state.in_flight_bytes;
        if outstanding > MAX_STREAM_BUFFERED_BYTES || !self.global_budget.try_reserve(data.len()) {
            // The caller terminates overload after unlocking. Do not let a
            // concurrent sweep sample this already rejected stream meanwhile.
            state.uot.take();
            return EnqueueResult::LimitExceeded;
        }

        let previous_outstanding = state.pending_bytes + state.in_flight_bytes;
        state.pending_bytes = next_pending;
        state.buffer.extend_from_slice(&data);
        let outstanding = state.pending_bytes + state.in_flight_bytes;
        if previous_outstanding < STREAM_HIGH_WATER_BYTES && outstanding >= STREAM_HIGH_WATER_BYTES
        {
            state.slow_since = Some(Instant::now());
        }
        drop(state);
        self.changed
            .send_modify(|revision| *revision = revision.wrapping_add(1));
        EnqueueResult::Queued
    }

    pub(crate) async fn read(
        &self,
        buf: &mut [u8],
        target_delivery: bool,
    ) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut changed = self.changed.subscribe();
        loop {
            changed.borrow_and_update();
            let result = {
                let mut state = self.state.lock().expect("inbound flow poisoned");
                if !state.buffer.is_empty() {
                    let amount = buf.len().min(state.buffer.len());
                    buf[..amount].copy_from_slice(&state.buffer[..amount]);
                    state.buffer.advance(amount);
                    state.pending_bytes -= amount;
                    if state.buffer.is_empty() {
                        // Drop high-water allocations as soon as their queued
                        // bytes have been consumed.
                        state.buffer = BytesMut::new();
                    } else if state.buffer.capacity() > state.buffer.len().saturating_mul(2) {
                        let compact = BytesMut::from(&state.buffer[..]);
                        state.buffer = compact;
                    }
                    if target_delivery {
                        state.in_flight_bytes += amount;
                    } else {
                        self.global_budget.release(amount);
                        Self::record_progress(&mut state);
                    }
                    Self::clear_stall_if_below_water(&mut state);
                    Some(amount)
                } else if state.closed {
                    Some(0)
                } else {
                    None
                }
            };
            if let Some(amount) = result {
                self.changed
                    .send_modify(|revision| *revision = revision.wrapping_add(1));
                return Ok(amount);
            }
            changed.changed().await.map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "stream input closed")
            })?;
        }
    }

    pub(crate) fn acknowledge_delivery(&self, amount: usize) {
        if amount == 0 {
            return;
        }
        let mut state = self.state.lock().expect("inbound flow poisoned");
        let released = amount.min(state.in_flight_bytes);
        state.in_flight_bytes -= released;
        self.global_budget.release(released);
        Self::record_progress(&mut state);
        Self::clear_stall_if_below_water(&mut state);
        drop(state);
        self.changed
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub(crate) fn acknowledge_all_delivery(&self) {
        let amount = {
            self.state
                .lock()
                .expect("inbound flow poisoned")
                .in_flight_bytes
        };
        self.acknowledge_delivery(amount);
    }

    pub(crate) fn close_gracefully(&self) {
        let mut state = self.state.lock().expect("inbound flow poisoned");
        state.closed = true;
        state.uot.take();
        drop(state);
        self.changed
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub(crate) fn abort(&self) {
        let pending = {
            let mut state = self.state.lock().expect("inbound flow poisoned");
            if state.aborted {
                return;
            }
            let pending = state.pending_bytes + state.in_flight_bytes;
            state.closed = true;
            state.aborted = true;
            state.uot.take();
            state.slow_since = None;
            state.in_flight_bytes = 0;
            state.pending_bytes = 0;
            state.buffer = BytesMut::new();
            drop(state);
            pending
        };
        self.global_budget.release(pending);
        self.changed
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub(crate) fn release_admission(&self) {
        let admission = self
            .admission
            .lock()
            .expect("stream admission poisoned")
            .take();
        if admission.is_some() {
            self.admission_released.send_replace(true);
        }
        drop(admission);
    }

    pub(crate) fn terminal_cancellation(&self) -> watch::Receiver<bool> {
        self.terminal_cancelled.subscribe()
    }

    pub(crate) fn cancel_terminal_waiters(&self) {
        self.terminal_cancelled.send_replace(true);
    }

    pub(crate) fn admission_lease(&self) -> Option<StreamAdmission> {
        self.admission
            .lock()
            .expect("stream admission poisoned")
            .clone()
    }

    pub(crate) async fn wait_for_admission_release(&self) {
        let mut released = self.admission_released.subscribe();
        while !*released.borrow() {
            if released.changed().await.is_err() {
                return;
            }
        }
    }

    pub(crate) async fn wait_until_slow(&self) -> bool {
        self.wait_until_slow_for(STREAM_STALL_TIMEOUT).await
    }

    async fn wait_until_slow_for(&self, stall_timeout: Duration) -> bool {
        let mut changed = self.changed.subscribe();
        loop {
            changed.borrow_and_update();
            let slow_since = {
                let state = self.state.lock().expect("inbound flow poisoned");
                if state.closed {
                    return false;
                }
                state.slow_since
            };
            match slow_since {
                None => {
                    if changed.changed().await.is_err() {
                        return false;
                    }
                }
                Some(since) => {
                    let deadline = since + stall_timeout;
                    tokio::select! {
                        _ = tokio::time::sleep_until(deadline) => {
                            let state = self.state.lock().expect("inbound flow poisoned");
                            if !state.closed
                                && state.slow_since == Some(since)
                                && Instant::now() >= deadline
                            {
                                return true;
                            }
                        }
                        result = changed.changed() => {
                            if result.is_err() {
                                return false;
                            }
                        }
                    }
                }
            }
        }
    }

    fn record_progress(state: &mut State) {
        if state.pending_bytes + state.in_flight_bytes >= STREAM_HIGH_WATER_BYTES {
            state.slow_since = Some(Instant::now());
        }
    }

    fn clear_stall_if_below_water(state: &mut State) {
        if state.pending_bytes + state.in_flight_bytes < STREAM_HIGH_WATER_BYTES {
            state.slow_since = None;
        }
    }

    pub(crate) fn pending_bytes(&self) -> usize {
        self.state
            .lock()
            .expect("inbound flow poisoned")
            .pending_bytes
    }

    pub(crate) fn is_aborted(&self) -> bool {
        self.state.lock().expect("inbound flow poisoned").aborted
    }

    pub(crate) fn resources_released(&self) -> bool {
        let state = self.state.lock().expect("inbound flow poisoned");
        state.closed
            && state.pending_bytes == 0
            && state.in_flight_bytes == 0
            && self
                .admission
                .lock()
                .expect("stream admission poisoned")
                .is_none()
    }
}

impl Drop for InboundFlow {
    fn drop(&mut self) {
        let state = self.state.get_mut().expect("inbound flow poisoned");
        self.global_budget
            .release(state.pending_bytes + state.in_flight_bytes);
        state.pending_bytes = 0;
        state.in_flight_bytes = 0;
        state.buffer = BytesMut::new();
        if let Some(admission) = self
            .admission
            .get_mut()
            .expect("stream admission poisoned")
            .take()
        {
            drop(admission);
        }
    }
}

/// Tracks server-owned flows so dropping a connection cancels resources even
/// when a handler retained a public `Arc<Stream>` handle.
pub(crate) struct ServerFlowRegistry {
    cancelled: std::sync::atomic::AtomicBool,
    flows: Mutex<Vec<RegisteredServerFlow>>,
}

struct RegisteredServerFlow {
    stream: Weak<Stream>,
    flow: Weak<InboundFlow>,
}

impl ServerFlowRegistry {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            cancelled: std::sync::atomic::AtomicBool::new(false),
            flows: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn register(&self, stream: &Arc<Stream>, flow: &Arc<InboundFlow>) {
        let mut flows = self.flows.lock().expect("server flow registry poisoned");
        flows.retain(|registered| {
            registered
                .flow
                .upgrade()
                .is_some_and(|flow| !flow.resources_released())
        });
        if self.cancelled.load(Ordering::Acquire) {
            drop(flows);
            Self::cancel_flow(flow);
            stream.close_after_session();
        } else {
            flows.push(RegisteredServerFlow {
                stream: Arc::downgrade(stream),
                flow: Arc::downgrade(flow),
            });
        }
    }

    pub(crate) fn cancel_all(&self) {
        self.cancelled.store(true, Ordering::Release);
        let flows = self
            .flows
            .lock()
            .expect("server flow registry poisoned")
            .drain(..)
            .collect::<Vec<_>>();
        for registered in flows {
            if let Some(flow) = registered.flow.upgrade() {
                Self::cancel_flow(&flow);
            }
            if let Some(stream) = registered.stream.upgrade() {
                stream.close_after_session();
            }
        }
    }

    fn cancel_flow(flow: &InboundFlow) {
        flow.cancel_terminal_waiters();
        flow.abort();
        flow.release_admission();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::StreamReader;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn small_frame_burst_is_coalesced_and_accounted_by_bytes() {
        let budget = Arc::new(InboundByteBudget::default());
        let flow = InboundFlow::new(budget.clone(), None);

        for _ in 0..65 {
            assert_eq!(
                flow.enqueue(Bytes::from_static(b"x")),
                EnqueueResult::Queued
            );
        }
        assert_eq!(flow.pending_bytes(), 65);
        assert_eq!(budget.used(), 65);

        let mut received = [0; 65];
        assert_eq!(flow.read(&mut received, false).await.unwrap(), 65);
        assert_eq!(&received, &[b'x'; 65]);
        assert_eq!(flow.pending_bytes(), 0);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn dropping_flow_releases_unread_global_reservation() {
        let budget = Arc::new(InboundByteBudget::default());
        let flow = InboundFlow::new(budget.clone(), None);
        assert_eq!(
            flow.enqueue(Bytes::from_static(b"unread")),
            EnqueueResult::Queued
        );
        assert_eq!(budget.used(), 6);

        drop(flow);

        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn aggregate_budget_reopens_after_another_flow_consumes_bytes() {
        let budget = Arc::new(InboundByteBudget::default());
        let reserved = MAX_TOTAL_BUFFERED_BYTES - 2;
        assert!(budget.try_reserve(reserved));
        let first = InboundFlow::new(budget.clone(), None);
        let second = InboundFlow::new(budget.clone(), None);

        assert_eq!(
            first.enqueue(Bytes::from_static(b"ab")),
            EnqueueResult::Queued
        );
        assert_eq!(
            second.enqueue(Bytes::from_static(b"c")),
            EnqueueResult::LimitExceeded
        );
        assert_eq!(budget.used(), MAX_TOTAL_BUFFERED_BYTES);

        assert_eq!(first.read(&mut [0; 2], false).await.unwrap(), 2);
        assert_eq!(
            second.enqueue(Bytes::from_static(b"c")),
            EnqueueResult::Queued
        );
        assert_eq!(budget.used(), MAX_TOTAL_BUFFERED_BYTES - 1);

        drop(first);
        drop(second);
        budget.release(reserved);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn registry_prunes_retained_streams_after_their_resources_are_released() {
        let registry = ServerFlowRegistry::new();
        let (old_writer, _old_receiver) = mpsc::channel(1);
        let old_flow = InboundFlow::new(Arc::new(InboundByteBudget::default()), None);
        let (old, _) = Stream::new(
            1,
            StreamReader::new_with_flow(1, old_flow.clone()),
            old_writer,
        );
        let old = Arc::new(old);
        registry.register(&old, &old_flow);
        assert_eq!(registry.flows.lock().unwrap().len(), 1);

        old.close_after_session();
        let (new_writer, _new_receiver) = mpsc::channel(1);
        let new_flow = InboundFlow::new(Arc::new(InboundByteBudget::default()), None);
        let (new, _) = Stream::new(
            2,
            StreamReader::new_with_flow(2, new_flow.clone()),
            new_writer,
        );
        let new = Arc::new(new);
        registry.register(&new, &new_flow);

        assert_eq!(registry.flows.lock().unwrap().len(), 1);
        assert!(old.is_closed());
        assert!(!new.is_closed());
    }

    #[tokio::test]
    async fn target_read_stays_in_flight_until_delivery_and_progress_restarts_stall_timer() {
        let budget = Arc::new(InboundByteBudget::default());
        let flow = InboundFlow::new(budget.clone(), None);
        let total = 600 * 1024;
        assert_eq!(
            flow.enqueue(Bytes::from(vec![0x44; total])),
            EnqueueResult::Queued
        );

        let watching = flow.clone();
        let mut stalled = tokio::spawn(async move {
            watching
                .wait_until_slow_for(Duration::from_millis(200))
                .await
        });
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut in_flight = vec![0; 128 * 1024];
        assert_eq!(
            flow.read(&mut in_flight, true).await.unwrap(),
            in_flight.len()
        );
        assert!(flow.pending_bytes() < STREAM_HIGH_WATER_BYTES);
        assert_eq!(budget.used(), total);
        flow.acknowledge_delivery(1);
        assert_eq!(budget.used(), total - 1);

        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut stalled)
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut stalled)
                .await
                .unwrap()
                .unwrap()
        );
        flow.abort();
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn abort_releases_pending_bytes_and_buffer_capacity() {
        let budget = Arc::new(InboundByteBudget::default());
        let flow = InboundFlow::new(budget.clone(), None);
        let bytes = Bytes::from(vec![1; 128 * 1024]);
        assert_eq!(flow.enqueue(bytes), EnqueueResult::Queued);
        assert_eq!(budget.used(), 128 * 1024);

        flow.abort();
        assert_eq!(budget.used(), 0);
        assert_eq!(flow.pending_bytes(), 0);
        assert_eq!(flow.state.lock().unwrap().buffer.capacity(), 0);
    }

    #[test]
    fn handler_lease_keeps_admission_until_the_handler_finishes_or_is_cancelled() {
        let per_session = Arc::new(Semaphore::new(1));
        let total = Arc::new(Semaphore::new(1));
        let admission = StreamAdmission::acquire(&per_session, &total).unwrap();
        let flow = InboundFlow::new(Arc::new(InboundByteBudget::default()), Some(admission));
        let handler_lease = flow.admission_lease().unwrap();

        flow.release_admission();
        assert_eq!(per_session.available_permits(), 0);
        assert_eq!(total.available_permits(), 0);

        drop(handler_lease);
        assert_eq!(per_session.available_permits(), 1);
        assert_eq!(total.available_permits(), 1);
    }
}
