//! Aggregate, read-only UoT pressure sampling. No authority over admission or FIN.

use super::flow_control::{AdmissionFailure, InboundFlow};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{Semaphore, watch};
use tokio::time::Instant;

type Key = (u64, u32); // session and stream, only used in memory
const HORIZONS: [u64; 4] = [5, 30, 60, 300];
const WINDOW: Duration = Duration::from_secs(300);
const MAX_PER_MINUTE: usize = 32;
const REJECTION_BUCKETS: usize = 60;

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
    total: RejectCounts,
    tcp_at_last_rejection: usize,
    uot_at_last_rejection: usize,
    start: Instant,
    rejected: [RejectCounts; REJECTION_BUCKETS],
}

#[derive(Default)]
struct Pressure {
    started: Option<Instant>,
    elapsed: Duration,
    episodes: u64,
}

#[derive(Clone, Copy, Default)]
struct RejectCounts {
    session: u64,
    global: u64,
    shutdown: u64,
}

#[derive(Clone, Copy)]
enum PressureTransition {
    Started { rejected: u64 },
    Recovered { duration_seconds: u64 },
}

impl Default for Windows {
    fn default() -> Self {
        Self {
            total: RejectCounts::default(),
            tcp_at_last_rejection: 0,
            uot_at_last_rejection: 0,
            start: Instant::now(),
            rejected: [RejectCounts::default(); REJECTION_BUCKETS],
        }
    }
}

impl Windows {
    fn advance(&mut self, now: Instant) {
        let seconds = now.duration_since(self.start).as_secs();
        if seconds == 0 {
            return;
        }
        self.start += Duration::from_secs(seconds);
        if seconds >= REJECTION_BUCKETS as u64 {
            self.rejected.fill(RejectCounts::default());
        } else {
            let elapsed = seconds as usize;
            self.rejected.rotate_left(elapsed);
            self.rejected[REJECTION_BUCKETS - elapsed..].fill(RejectCounts::default());
        }
    }

    fn rejected_in_window(&self) -> RejectCounts {
        self.rejected
            .iter()
            .fold(RejectCounts::default(), |mut total, bucket| {
                total.session += bucket.session;
                total.global += bucket.global;
                total.shutdown += bucket.shutdown;
                total
            })
    }
}

impl Pressure {
    fn duration(&self, now: Instant) -> Duration {
        self.elapsed
            + self.started.map_or(Duration::ZERO, |started| {
                now.saturating_duration_since(started)
            })
    }

    fn update(&mut self, windows: &Windows) -> (usize, Option<PressureTransition>) {
        // The newest bucket is still open. Only the two preceding complete
        // seconds can create demand, even when a scan is delayed.
        let [.., previous, current, _] = &windows.rejected;
        if previous.global > 0 && current.global > 0 {
            let transition = self.started.is_none().then(|| {
                self.started = Some(windows.start);
                self.episodes += 1;
                PressureTransition::Started {
                    rejected: previous.global + current.global,
                }
            });
            return (current.global.min(4) as usize, transition);
        }
        if let Some(started) = self.started
            && windows.rejected[REJECTION_BUCKETS - 6..REJECTION_BUCKETS - 1]
                .iter()
                .all(|bucket| bucket.global == 0)
        {
            let duration = windows.start.duration_since(started);
            self.elapsed += duration;
            self.started = None;
            return (
                0,
                Some(PressureTransition::Recovered {
                    duration_seconds: duration.as_secs(),
                }),
            );
        }
        (0, None)
    }
}

#[derive(Default)]
struct Scan {
    last: Option<Instant>,
    proposals: VecDeque<Instant>,
    candidates: usize,
    replied_idle: usize,
    pressure: Pressure,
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
        let mut windows = self.windows.lock().unwrap();
        windows.advance(Instant::now());
        match reason {
            AdmissionFailure::Session => {
                windows.rejected[REJECTION_BUCKETS - 1].session += 1;
                windows.total.session += 1;
            }
            AdmissionFailure::Global => {
                windows.rejected[REJECTION_BUCKETS - 1].global += 1;
                windows.total.global += 1;
                windows.tcp_at_last_rejection = self.tcp.load(Ordering::Relaxed);
                windows.uot_at_last_rejection = self.uot.load(Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn reject_shutdown(&self) {
        let mut windows = self.windows.lock().unwrap();
        windows.advance(Instant::now());
        windows.rejected[REJECTION_BUCKETS - 1].shutdown += 1;
        windows.total.shutdown += 1;
    }

    fn summary(&self) -> Summary {
        *self.summary.lock().unwrap()
    }

    #[cfg(test)]
    pub(crate) fn rejection_counts(&self) -> (u64, u64, u64) {
        let total = self.windows.lock().unwrap().total;
        (total.session, total.global, total.shutdown)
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
    pub(crate) fn tick(&self, total: &Semaphore, detailed: bool) {
        let Ok(mut scan) = self.scan.try_lock() else {
            return;
        };
        let (start, demand, transition) = {
            let mut windows = self.windows.lock().unwrap();
            windows.advance(Instant::now());
            let (demand, transition) = scan.pressure.update(&windows);
            (windows.start, demand, transition)
        };
        if detailed && scan.last != Some(start) {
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
        }
        drop(scan);
        if let Some(transition) = transition {
            Self::log_transition(transition);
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
            let mut s = self.summary.lock().unwrap();
            s.proposed += 1;
            if result.is_ok() {
                s.selected += 1;
            } else {
                s.stale += 1;
            }
        }
    }

    pub(crate) fn settle(&self, listener: &watch::Receiver<bool>) {
        // A forced drain can drop inner JoinSets before their cancelled tasks
        // run destructors. Settle only this listener, without awaiting handlers.
        let _scan = self.scan.lock().unwrap();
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
    }

    fn log_transition(transition: PressureTransition) {
        match transition {
            PressureTransition::Started { rejected } => tracing::warn!(
                target: "anytls_metrics",
                component = "stream_pressure",
                global_rejected_2s = rejected,
                "Stream pressure started"
            ),
            PressureTransition::Recovered { duration_seconds } => tracing::info!(
                target: "anytls_metrics",
                component = "stream_pressure",
                pressure_active = false,
                duration_seconds,
                "Stream pressure recovered"
            ),
        }
    }

    pub(crate) fn append_metrics(&self, metrics: &mut BTreeMap<&'static str, u64>, detailed: bool) {
        let scan = self.scan.lock().unwrap();
        let mut windows = self.windows.lock().unwrap();
        windows.advance(Instant::now());
        let rejected_60s = windows.rejected_in_window();
        let total = windows.total;
        let tcp_at_last_rejection = windows.tcp_at_last_rejection;
        let uot_at_last_rejection = windows.uot_at_last_rejection;
        drop(windows);
        let pressure_active = scan.pressure.started.is_some();
        let pressure_duration_seconds = scan.pressure.duration(Instant::now()).as_secs();
        let pressure_events = scan.pressure.episodes;
        let candidates = scan.candidates;
        let replied_idle = scan.replied_idle;
        let s = self.summary();
        drop(scan);
        metrics.extend([
            ("tcp_active", self.tcp.load(Ordering::Relaxed) as u64),
            ("uot_active", self.uot.load(Ordering::Relaxed) as u64),
            ("session_rejected_total", total.session),
            ("global_rejected_total", total.global),
            ("shutdown_rejected_total", total.shutdown),
            ("session_rejected_60s", rejected_60s.session),
            ("global_rejected_60s", rejected_60s.global),
            ("shutdown_rejected_60s", rejected_60s.shutdown),
            ("tcp_at_last_global_reject", tcp_at_last_rejection as u64),
            ("uot_at_last_global_reject", uot_at_last_rejection as u64),
            ("pressure_active", u64::from(pressure_active)),
            ("pressure_duration_seconds", pressure_duration_seconds),
            ("pressure_events_total", pressure_events),
        ]);

        if detailed {
            let pending = s
                .selected
                .saturating_sub(s.up[3] + s.down[3] + s.quiet + s.censored);
            metrics.extend([
                ("uot_last_scan_candidates", candidates as u64),
                ("uot_last_scan_replied_idle", replied_idle as u64),
                ("uot_pressure_ticks_total", s.pressure_ticks),
                (
                    "uot_pressure_with_candidates_total",
                    s.pressure_with_candidates,
                ),
                (
                    "uot_peak_pressure_candidates",
                    s.peak_pressure_candidates as u64,
                ),
                ("uot_proposed_total", s.proposed),
                ("uot_selected_total", s.selected),
                ("uot_stale_total", s.stale),
                ("uot_pending", pending),
                ("uot_quiet_300s_total", s.quiet),
                ("uot_censored_total", s.censored),
                ("uot_up_5s_total", s.up[0]),
                ("uot_up_30s_total", s.up[1]),
                ("uot_up_60s_total", s.up[2]),
                ("uot_up_300s_total", s.up[3]),
                ("uot_down_5s_total", s.down[0]),
                ("uot_down_30s_total", s.down[1]),
                ("uot_down_60s_total", s.down[2]),
                ("uot_down_300s_total", s.down[3]),
            ]);
        }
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
        observer.tick(total, true);
    }

    #[tokio::test(start_paused = true)]
    async fn exact_rejection_window_and_pressure_transitions_use_complete_seconds() {
        let observer = UotObserver::default();
        let total = Semaphore::new(0);
        observer.reject(AdmissionFailure::Session);
        observer.reject_shutdown();
        observer.reject(AdmissionFailure::Global);

        advance(Duration::from_secs(1)).await;
        observer.tick(&total, false);
        let mut metrics = BTreeMap::new();
        observer.append_metrics(&mut metrics, false);
        assert_eq!(metrics["global_rejected_60s"], 1);
        assert_eq!(metrics["session_rejected_60s"], 1);
        assert_eq!(metrics["shutdown_rejected_60s"], 1);
        assert_eq!(metrics["pressure_active"], 0);

        observer.reject(AdmissionFailure::Global);
        advance(Duration::from_secs(1)).await;
        observer.tick(&total, false);
        metrics.clear();
        observer.append_metrics(&mut metrics, false);
        assert_eq!(metrics["pressure_active"], 1);
        assert_eq!(metrics["pressure_events_total"], 1);
        assert_eq!(metrics["pressure_duration_seconds"], 0);

        advance(Duration::from_secs(5)).await;
        observer.tick(&total, false);
        metrics.clear();
        observer.append_metrics(&mut metrics, false);
        assert_eq!(metrics["pressure_active"], 0);
        assert_eq!(metrics["pressure_events_total"], 1);
        assert_eq!(metrics["pressure_duration_seconds"], 5);

        advance(Duration::from_secs(53)).await;
        observer.tick(&total, false);
        metrics.clear();
        observer.append_metrics(&mut metrics, false);
        assert_eq!(metrics["global_rejected_60s"], 1);
        assert_eq!(metrics["session_rejected_60s"], 0);
        assert_eq!(metrics["shutdown_rejected_60s"], 0);
        advance(Duration::from_secs(1)).await;
        observer.tick(&total, false);
        metrics.clear();
        observer.append_metrics(&mut metrics, false);
        assert_eq!(metrics["global_rejected_60s"], 0);
    }

    #[tokio::test(start_paused = true)]
    async fn disabled_detailed_mode_skips_flow_scan_and_detailed_metrics() {
        let observer = UotObserver::default();
        let total = Semaphore::new(0);
        let (_tx, shutdown) = watch::channel(false);
        let registration = observer.register((1, 1), flow(), shutdown);
        registration.sent(1);
        advance(Duration::from_secs(60)).await;
        observer.reject(AdmissionFailure::Global);
        advance(Duration::from_secs(1)).await;
        observer.tick(&total, false);

        let mut metrics = BTreeMap::new();
        observer.append_metrics(&mut metrics, false);
        assert!(metrics.contains_key("uot_active"));
        assert!(metrics.contains_key("pressure_active"));
        assert!(!metrics.contains_key("uot_selected_total"));
        assert_eq!(observer.summary().selected, 0);

        observer.append_metrics(&mut metrics, true);
        assert_eq!(metrics["uot_last_scan_candidates"], 0);
        assert!(metrics.contains_key("uot_selected_total"));
        assert!(metrics.contains_key("uot_pending"));
        assert!(metrics.contains_key("uot_up_300s_total"));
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
        observer.tick(&total, true);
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
            observer.tick(&total, true);
        }
        assert_eq!(observer.summary().selected, 4);
        registrations[0].received();
        registrations[1].flow.close_gracefully();
        registrations[2].flow.abort();
        advance(Duration::from_secs(61)).await;
        observer.tick(&total, true);
        assert_eq!(observer.scan.lock().unwrap().replied_idle, 1);
        advance(Duration::from_secs(240)).await;
        observer.tick(&total, true);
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
            observer.tick(&total, true);
            observer.tick(&total, true);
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
        observer.settle(&first_rx);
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
