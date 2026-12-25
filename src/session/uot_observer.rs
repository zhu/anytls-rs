//! Aggregate, read-only UoT pressure sampling. No authority over admission or FIN.

use super::flow_control::{AdmissionFailure, InboundFlow};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{Semaphore, watch};
use tokio::time::Instant;

type Key = (u64, u32); // session and stream, only used in memory
const HORIZONS: [u64; 4] = [5, 30, 60, 300];
const WINDOW: Duration = Duration::from_secs(300);
const MAX_PER_MINUTE: usize = 32;

#[derive(Default)]
pub(crate) struct UotObserver {
    windows: Mutex<Windows>,
    flows: Mutex<HashMap<Key, Weak<InboundFlow>>>,
    scan: Mutex<Scan>,
    summary: Arc<Mutex<Summary>>,
    tcp: AtomicUsize,
    uot: AtomicUsize,
}

#[derive(Default, Clone, Copy)]
struct Summary {
    session_rejected: u64,
    global_rejected: u64,
    tcp_at_last_rejection: usize,
    uot_at_last_rejection: usize,
    shutdown_rejected: u64,
    pressure_ticks: u64,
    pressure_with_candidates: u64,
    peak_pressure_candidates: usize,
    proposed: u64,
    selected: u64,
    stale: u64,
    censored: u64,
    quiet: u64,
    up: [u64; 4],
    down: [u64; 4],
}

struct Windows {
    start: Instant,
    // Two completed seconds followed by the current, incomplete second.
    rejected: [usize; 3],
}

impl Default for Windows {
    fn default() -> Self {
        Self {
            start: Instant::now(),
            rejected: [0; 3],
        }
    }
}

impl Windows {
    fn advance(&mut self, now: Instant) {
        let seconds = now.duration_since(self.start).as_secs();
        if seconds > 0 {
            self.start += Duration::from_secs(seconds);
            let n = seconds.min(3) as usize;
            self.rejected.rotate_left(n);
            self.rejected[3 - n..].fill(0);
        }
    }
}

#[derive(Default)]
struct Scan {
    last: Option<Instant>,
    reported: Option<Instant>,
    proposals: VecDeque<Instant>,
    candidates: usize,
    replied_idle: usize,
}

pub(crate) struct ActiveProxy<'a>(&'a AtomicUsize);

impl Drop for ActiveProxy<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl UotObserver {
    pub(crate) fn active_proxy(&self, udp: bool) -> ActiveProxy<'_> {
        let counter = if udp { &self.uot } else { &self.tcp };
        counter.fetch_add(1, Ordering::Relaxed);
        ActiveProxy(counter)
    }

    pub(crate) fn reject(&self, reason: AdmissionFailure) {
        match reason {
            AdmissionFailure::Session => self.summary.lock().unwrap().session_rejected += 1,
            AdmissionFailure::Global => {
                let mut windows = self.windows.lock().unwrap();
                windows.advance(Instant::now());
                windows.rejected[2] = (windows.rejected[2] + 1).min(4);
                drop(windows);
                let mut s = self.summary.lock().unwrap();
                s.global_rejected += 1;
                s.tcp_at_last_rejection = self.tcp.load(Ordering::Relaxed);
                s.uot_at_last_rejection = self.uot.load(Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn reject_shutdown(&self) {
        self.summary.lock().unwrap().shutdown_rejected += 1;
    }

    fn summary(&self) -> Summary {
        *self.summary.lock().unwrap()
    }

    #[cfg(test)]
    pub(crate) fn rejection_counts(&self) -> (u64, u64, u64) {
        let s = self.summary();
        (s.session_rejected, s.global_rejected, s.shutdown_rejected)
    }

    pub(crate) fn register(
        &self,
        key: Key,
        flow: Arc<InboundFlow>,
        shutdown: watch::Receiver<bool>,
    ) -> Registration<'_> {
        flow.with_uot(|slot, _| *slot = Some(Box::new(UotActivity::new(shutdown))));
        self.flows
            .lock()
            .unwrap()
            .insert(key, Arc::downgrade(&flow));
        Registration {
            observer: self,
            active: AtomicBool::new(true),
            key,
            flow,
        }
    }

    // Concurrent listeners share the sweep and rate limit. Admission never takes
    // this lock. Do not hold the registry lock while inspecting individual flows.
    pub(crate) fn tick(&self, total: &Semaphore) {
        let Ok(mut scan) = self.scan.try_lock() else {
            return;
        };
        let (start, demand) = {
            let mut windows = self.windows.lock().unwrap();
            windows.advance(Instant::now());
            let [previous, current, _] = windows.rejected;
            (windows.start, if previous > 0 { current } else { 0 })
        };
        if scan.last == Some(start) {
            return;
        }
        scan.last = Some(start);
        let now = Instant::now();
        let flows: Vec<_> = self
            .flows
            .lock()
            .unwrap()
            .iter()
            .map(|(&key, flow)| (key, flow.clone()))
            .collect();
        let mut candidates = Vec::new();
        scan.replied_idle = 0;
        for (key, weak) in flows {
            let Some(flow) = weak.upgrade() else { continue };
            flow.with_uot(|slot, idle| {
                let Some(activity) = slot.as_mut() else {
                    return;
                };
                activity.expire(now);
                if idle && activity.eligible(now) {
                    candidates.push((activity.last, key, weak));
                } else if idle && activity.replied_idle(now) {
                    scan.replied_idle += 1;
                }
            });
        }
        scan.candidates = candidates.len();
        if demand > 0 {
            self.sample(&mut scan, candidates, demand, start, total);
        }
        if now.duration_since(*scan.reported.get_or_insert(now)) >= Duration::from_secs(60) {
            scan.reported = Some(now);
            self.log(total, &scan);
        }
    }

    fn sample(
        &self,
        scan: &mut Scan,
        mut candidates: Vec<(Instant, Key, Weak<InboundFlow>)>,
        demand: usize,
        start: Instant,
        total: &Semaphore,
    ) {
        let now = Instant::now();
        {
            let mut s = self.summary.lock().unwrap();
            s.pressure_ticks += 1;
            if !candidates.is_empty() {
                s.pressure_with_candidates += 1;
                s.peak_pressure_candidates = s.peak_pressure_candidates.max(candidates.len());
            }
        }
        scan.proposals
            .retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        let available = total.available_permits();
        let limit = demand
            .saturating_sub(available)
            .min(MAX_PER_MINUTE - scan.proposals.len());
        tracing::debug!(
            component = "uot_pressure",
            demand,
            available,
            limit,
            candidates = candidates.len(),
            replied_idle = scan.replied_idle,
            "UoT pressure scan"
        );
        candidates.sort_unstable_by_key(|(time, key, _)| (*time, *key));
        let mut sessions = Vec::with_capacity(limit);
        for (last, (session, _), weak) in candidates {
            if sessions.len() == limit || total.available_permits() >= demand {
                break;
            }
            if sessions.contains(&session) {
                continue;
            }
            let selected_at = Instant::now();
            if selected_at >= start + Duration::from_secs(1) {
                break;
            }
            sessions.push(session);
            scan.proposals.push_back(selected_at);
            let result = weak.upgrade().ok_or("ended").and_then(|flow| {
                flow.with_uot(|slot, idle| {
                    let activity = slot.as_mut().ok_or("unregistered")?;
                    let checked = Instant::now();
                    if !idle || activity.last != last {
                        return Err("active");
                    }
                    if !activity.eligible(checked) {
                        return Err("shutdown");
                    }
                    if checked >= start + Duration::from_secs(1) {
                        return Err("expired");
                    }
                    if total.available_permits() >= demand {
                        return Err("capacity_restored");
                    }
                    activity.sample = Some(Sample {
                        start: checked,
                        summary: self.summary.clone(),
                    });
                    Ok(())
                })
            });
            if let Err(reason) = result {
                tracing::debug!(
                    component = "uot_pressure",
                    reason,
                    "UoT pressure sample skipped"
                );
            }
            let mut s = self.summary.lock().unwrap();
            s.proposed += 1;
            if result.is_ok() {
                s.selected += 1;
            } else {
                s.stale += 1;
            }
        }
    }

    pub(crate) fn report(&self, total: &Semaphore, listener: &watch::Receiver<bool>) {
        // A forced drain can drop inner JoinSets before their cancelled tasks
        // run destructors. Settle only this listener, without awaiting handlers.
        let scan = self.scan.lock().unwrap();
        let flows: Vec<_> = self.flows.lock().unwrap().values().cloned().collect();
        for flow in flows.iter().filter_map(Weak::upgrade) {
            flow.with_uot(|slot, _| {
                if let Some(activity) = slot.as_mut()
                    && activity.shutdown.same_channel(listener)
                {
                    activity.finish(Outcome::End, Instant::now());
                }
            });
        }
        self.log(total, &scan);
    }

    fn log(&self, total: &Semaphore, scan: &Scan) {
        let s = self.summary();
        tracing::info!(
            component = "uot_pressure",
            mode = "observe",
            available = total.available_permits(),
            tcp_active = self.tcp.load(Ordering::Relaxed),
            uot_active = self.uot.load(Ordering::Relaxed),
            tcp_at_last_global_reject = s.tcp_at_last_rejection,
            uot_at_last_global_reject = s.uot_at_last_rejection,
            last_scan_candidates = scan.candidates,
            last_scan_replied_idle = scan.replied_idle,
            session_rejected = s.session_rejected,
            global_rejected = s.global_rejected,
            shutdown_rejected = s.shutdown_rejected,
            pressure_ticks = s.pressure_ticks,
            pressure_with_candidates = s.pressure_with_candidates,
            peak_pressure_candidates = s.peak_pressure_candidates,
            proposed = s.proposed,
            selected = s.selected,
            stale = s.stale,
            up_5s = s.up[0],
            up_30s = s.up[1],
            up_60s = s.up[2],
            up_300s = s.up[3],
            down_5s = s.down[0],
            down_30s = s.down[1],
            down_60s = s.down[2],
            down_300s = s.down[3],
            pending = s.selected - s.up[3] - s.down[3] - s.quiet - s.censored,
            quiet_300s = s.quiet,
            censored = s.censored,
            "UoT pressure observation"
        );
    }
}

pub(crate) struct Registration<'a> {
    observer: &'a UotObserver,
    active: AtomicBool,
    key: Key,
    flow: Arc<InboundFlow>,
}

impl Registration<'_> {
    pub(crate) fn sent(&self, bytes: usize) {
        self.record(|activity| {
            activity.sent += 1;
            activity.bytes += bytes;
        });
    }

    pub(crate) fn received(&self) {
        self.record(|activity| {
            activity.received += 1;
            activity.finish(Outcome::Downlink, activity.last);
        });
    }

    // Once neither idle cohort is possible, the hot path no longer takes a
    // flow lock or reads the clock. The first fragment already counted as
    // activity, even for an upload that takes the stream over the limit.
    fn record(&self, update: impl FnOnce(&mut UotActivity)) {
        if !self.active.load(Ordering::Relaxed) {
            return;
        }
        let keep = self.flow.with_uot(|slot, _| {
            let Some(activity) = slot.as_mut() else {
                return false;
            };
            activity.last = Instant::now();
            update(activity);
            activity.sent <= 3 && activity.received <= 3 && activity.bytes <= 4096
        });
        if !keep {
            self.unregister();
        }
    }

    fn unregister(&self) {
        if self.active.swap(false, Ordering::Relaxed) {
            self.flow.with_uot(|slot, _| *slot = None);
            self.observer.flows.lock().unwrap().remove(&self.key);
        }
    }
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.unregister();
    }
}

struct Sample {
    start: Instant,
    summary: Arc<Mutex<Summary>>,
}

enum Outcome {
    Uplink,
    Downlink,
    End,
}

pub(crate) struct UotActivity {
    shutdown: watch::Receiver<bool>,
    sent: u8,
    received: u8,
    bytes: usize,
    last: Instant,
    sample: Option<Sample>,
    finished: bool,
}

impl UotActivity {
    fn new(shutdown: watch::Receiver<bool>) -> Self {
        Self {
            shutdown,
            sent: 0,
            received: 0,
            bytes: 0,
            last: Instant::now(),
            sample: None,
            finished: false,
        }
    }

    fn small(&self) -> bool {
        (1..=3).contains(&self.sent) && self.bytes <= 4096 && !*self.shutdown.borrow()
    }

    fn eligible(&self, now: Instant) -> bool {
        self.received == 0
            && !self.finished
            && self.sample.is_none()
            && self.small()
            && now.duration_since(self.last) >= Duration::from_secs(60)
    }

    fn replied_idle(&self, now: Instant) -> bool {
        (1..=3).contains(&self.received)
            && self.small()
            && now.duration_since(self.last) >= Duration::from_secs(120)
    }

    pub(super) fn input(&mut self) {
        if self.sample.is_some() {
            self.finish(Outcome::Uplink, Instant::now());
        }
    }

    fn expire(&mut self, now: Instant) {
        if self
            .sample
            .as_ref()
            .is_some_and(|s| now.duration_since(s.start) > WINDOW)
        {
            self.finish(Outcome::End, now);
        }
    }

    fn finish(&mut self, outcome: Outcome, now: Instant) {
        let Some(sample) = self.sample.take() else {
            return;
        };
        self.finished = true;
        let elapsed = now.duration_since(sample.start);
        let mut s = sample.summary.lock().unwrap();
        if elapsed > WINDOW {
            s.quiet += 1;
        } else if matches!(outcome, Outcome::End) {
            s.censored += 1;
        } else {
            let buckets = if matches!(outcome, Outcome::Uplink) {
                &mut s.up
            } else {
                &mut s.down
            };
            for (count, horizon) in buckets.iter_mut().zip(HORIZONS) {
                if elapsed <= Duration::from_secs(horizon) {
                    *count += 1;
                }
            }
        }
    }
}

impl Drop for UotActivity {
    fn drop(&mut self) {
        self.finish(Outcome::End, Instant::now());
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::flow_control::{EnqueueResult, InboundByteBudget};
    use bytes::Bytes;
    use tokio::time::advance;

    fn flow() -> Arc<InboundFlow> {
        InboundFlow::new(Arc::new(InboundByteBudget::default()), None)
    }

    async fn reject_window(observer: &UotObserver, total: &Semaphore) {
        observer.reject(AdmissionFailure::Global);
        advance(Duration::from_secs(1)).await;
        observer.tick(total);
    }

    #[tokio::test(start_paused = true)]
    async fn pressure_needs_consecutive_global_rejections_and_no_spare_capacity() {
        let observer = UotObserver::default();
        let total = Semaphore::new(0);
        let (_tx, shutdown) = watch::channel(false);
        let registration = observer.register((1, 1), flow(), shutdown);
        registration.sent(2);
        advance(Duration::from_secs(60)).await;
        reject_window(&observer, &total).await;
        observer.reject(AdmissionFailure::Session);
        advance(Duration::from_secs(1)).await;
        observer.tick(&total);
        reject_window(&observer, &total).await;
        assert_eq!(observer.summary().selected, 0);
        total.add_permits(1);
        reject_window(&observer, &total).await;
        assert_eq!(observer.summary().selected, 0);
        let _permit = total.try_acquire().unwrap();
        reject_window(&observer, &total).await;
        assert_eq!(observer.summary().selected, 1);
        assert_eq!(observer.rejection_counts(), (1, 4, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn pending_and_unacknowledged_fragments_prevent_sampling_then_count_as_reuse() {
        let observer = UotObserver::default();
        let total = Semaphore::new(0);
        let (_tx, shutdown) = watch::channel(false);
        let input = flow();
        let registration = observer.register((1, 1), input.clone(), shutdown);
        registration.sent(0);
        advance(Duration::from_secs(60)).await;
        let fragment = Bytes::from_static(b"x");
        assert_eq!(input.enqueue(fragment.clone()), EnqueueResult::Queued);
        reject_window(&observer, &total).await;
        reject_window(&observer, &total).await;
        assert_eq!(observer.summary().selected, 0);
        input.read(&mut [0], true).await.unwrap();
        reject_window(&observer, &total).await;
        assert_eq!(observer.summary().selected, 0);
        input.acknowledge_all_delivery();
        reject_window(&observer, &total).await;
        assert_eq!(observer.summary().selected, 1);
        advance(Duration::from_secs(6)).await;
        assert_eq!(input.enqueue(fragment), EnqueueResult::Queued);
        registration.received();
        let mut out = [0];
        input.read(&mut out, false).await.unwrap();
        assert_eq!(out, *b"x");
        assert_eq!(observer.summary().up, [0, 1, 1, 1]);
        assert_eq!(observer.summary().down, [0; 4]);
        drop(registration);
        assert_eq!(observer.summary().censored, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn small_connected_flows_are_sampled_once_and_classified_by_first_activity() {
        let observer = UotObserver::default();
        let total = Semaphore::new(0);
        let (tx, shutdown) = watch::channel(false);
        let registrations: Vec<_> = (0..8)
            .map(|session| observer.register((session, 1), flow(), shutdown.clone()))
            .collect();
        for (i, r) in registrations.iter().enumerate() {
            match i {
                0 => {
                    r.sent(0);
                    r.sent(4096);
                    r.sent(0);
                }
                1 | 2 => r.sent(1),
                3 => r.sent(4097),
                4 => {
                    for _ in 0..4 {
                        r.sent(0);
                    }
                }
                5 => {
                    r.sent(1);
                    r.received();
                }
                6 => (), // No upload.
                _ => r.sent(2),
            }
        }
        advance(Duration::from_secs(58)).await;
        for _ in 0..2 {
            for _ in 0..5 {
                observer.reject(AdmissionFailure::Global);
            }
            advance(Duration::from_secs(1)).await;
            observer.tick(&total);
        }
        assert_eq!(observer.summary().selected, 4);
        registrations[0].received();
        registrations[1].flow.close_gracefully();
        registrations[2].flow.abort();
        advance(Duration::from_secs(61)).await;
        observer.tick(&total);
        assert_eq!(observer.scan.lock().unwrap().replied_idle, 1);
        advance(Duration::from_secs(240)).await;
        observer.tick(&total);
        reject_window(&observer, &total).await;
        reject_window(&observer, &total).await;
        let s = observer.summary();
        assert_eq!(s.selected, 4);
        assert_eq!(s.down, [1; 4]);
        assert_eq!(s.censored, 2);
        assert_eq!(s.quiet, 1);
        tx.send_replace(true);
        drop(registrations);
        assert!(observer.flows.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn sweep_is_shared_and_limits_one_per_session_and_32_per_minute() {
        let observer = UotObserver::default();
        let total = Semaphore::new(0);
        let (tx, shutdown) = watch::channel(false);
        let mut streams = Vec::new();
        for session in 0..4 {
            for sid in 1..=12 {
                let r = observer.register((session, sid), flow(), shutdown.clone());
                r.sent(1);
                streams.push(r);
            }
        }
        advance(Duration::from_secs(60)).await;
        for n in 0..12 {
            for _ in 0..8 {
                observer.reject(AdmissionFailure::Global);
            }
            advance(Duration::from_secs(1)).await;
            observer.tick(&total);
            observer.tick(&total);
            assert_eq!(observer.summary().selected, (n * 4).min(32));
            if n == 1 {
                for s in streams.iter().step_by(12) {
                    s.received();
                }
                assert_eq!(observer.summary().down[0], 4);
            }
        }
        advance(Duration::from_secs(48)).await;
        reject_window(&observer, &total).await;
        reject_window(&observer, &total).await;
        assert_eq!(observer.summary().selected, 33);
        tx.send_replace(true);
        reject_window(&observer, &total).await;
        assert_eq!(observer.summary().selected, 33);
    }

    #[tokio::test(start_paused = true)]
    async fn final_report_settles_only_the_stopped_listeners_unfinished_samples() {
        let observer = UotObserver::default();
        let total = Semaphore::new(0);
        let (first_tx, first_rx) = watch::channel(false);
        let (second_tx, second_rx) = watch::channel(false);
        let first = observer.register((1, 1), flow(), first_rx.clone());
        let second = observer.register((2, 1), flow(), second_rx);
        first.sent(1);
        second.sent(1);
        advance(Duration::from_secs(60)).await;
        reject_window(&observer, &total).await;
        observer.reject(AdmissionFailure::Global);
        reject_window(&observer, &total).await;
        assert_eq!(observer.summary().selected, 2);

        // The other listener may still be draining successfully.
        first_tx.send_replace(true);
        second_tx.send_replace(true);
        observer.report(&total, &first_rx);
        assert_eq!(observer.summary().censored, 1);
        second.received();
        drop(first);
        assert_eq!(observer.summary().down[0], 1);
        assert_eq!(observer.summary().censored, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn input_rejected_by_the_byte_budget_still_counts_as_reuse() {
        use crate::session::flow_control::MAX_TOTAL_BUFFERED_BYTES;
        let observer = UotObserver::default();
        let total = Semaphore::new(0);
        let (_tx, shutdown) = watch::channel(false);
        let budget = Arc::new(InboundByteBudget::default());
        let input = InboundFlow::new(budget.clone(), None);
        let registration = observer.register((1, 1), input.clone(), shutdown);
        registration.sent(1);
        advance(Duration::from_secs(60)).await;
        reject_window(&observer, &total).await;
        reject_window(&observer, &total).await;
        assert!(budget.try_reserve(MAX_TOTAL_BUFFERED_BYTES));
        assert_eq!(
            input.enqueue(Bytes::from_static(b"x")),
            EnqueueResult::LimitExceeded
        );
        input.abort();
        assert_eq!(observer.summary().up[0], 1);
        assert_eq!(observer.summary().censored, 0);
        assert_eq!(budget.used(), MAX_TOTAL_BUFFERED_BYTES);
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_input_prevents_sampling_before_overload_termination() {
        use crate::session::flow_control::MAX_TOTAL_BUFFERED_BYTES;
        let observer = UotObserver::default();
        let total = Semaphore::new(0);
        let (_tx, shutdown) = watch::channel(false);
        let budget = Arc::new(InboundByteBudget::default());
        let input = InboundFlow::new(budget.clone(), None);
        let registration = observer.register((1, 1), input.clone(), shutdown);
        registration.sent(1);
        advance(Duration::from_secs(60)).await;
        reject_window(&observer, &total).await;
        assert!(budget.try_reserve(MAX_TOTAL_BUFFERED_BYTES));
        assert_eq!(
            input.enqueue(Bytes::from_static(b"x")),
            EnqueueResult::LimitExceeded
        );
        reject_window(&observer, &total).await;
        input.abort();
        assert_eq!(observer.summary().selected, 0);
    }
}
