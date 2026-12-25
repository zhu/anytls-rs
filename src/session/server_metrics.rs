//! In-memory counters shared by the listeners of one Server.
use crate::session::uot_observer::UotObserver;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use tokio::sync::Semaphore;

/// Read occupancy directly from the permits. A second live count could drift
/// when a task is cancelled or a handler retains its stream after returning.
pub(crate) struct AdmissionLimit {
    pub(crate) permits: Arc<Semaphore>,
    pub(crate) capacity: usize,
    total: AtomicU64,
    peak: AtomicUsize,
}

impl AdmissionLimit {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(capacity)),
            capacity,
            total: AtomicU64::new(0),
            peak: AtomicUsize::new(0),
        }
    }

    pub(crate) fn active(&self) -> usize {
        self.capacity - self.permits.available_permits()
    }

    pub(crate) fn admitted(&self) {
        self.total.fetch_add(1, Relaxed);
        self.peak.fetch_max(self.active(), Relaxed);
    }

    pub(crate) fn total(&self) -> u64 {
        self.total.load(Relaxed)
    }

    pub(crate) fn peak(&self) -> u64 {
        self.peak.load(Relaxed) as u64
    }
}

#[derive(Default)]
pub(crate) struct Traffic {
    upload: AtomicU64,
    download: AtomicU64,
}

impl Traffic {
    pub(crate) fn upload(&self, bytes: usize) {
        self.upload.fetch_add(bytes as u64, Relaxed);
    }

    pub(crate) fn download(&self, bytes: usize) {
        self.download.fetch_add(bytes as u64, Relaxed);
    }
}

#[derive(Default)]
pub(crate) struct ServerMetrics {
    pub(crate) pressure: UotObserver,
    pub(crate) tcp: Traffic,
    pub(crate) uot: Traffic,
    detailed: AtomicBool,
    initializing: AtomicUsize,
    first_byte_timeouts: AtomicU64,
    header_timeouts: AtomicU64,
}

pub(crate) struct Initializing<'a>(&'a AtomicUsize);

impl Drop for Initializing<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

impl ServerMetrics {
    pub(crate) fn observe_uot(&self, enabled: bool) {
        self.detailed.store(enabled, Relaxed);
    }

    pub(crate) fn detailed(&self) -> bool {
        self.detailed.load(Relaxed)
    }

    pub(crate) fn initializing(&self) -> Initializing<'_> {
        self.initializing.fetch_add(1, Relaxed);
        Initializing(&self.initializing)
    }

    pub(crate) fn first_byte_timeout(&self) {
        self.first_byte_timeouts.fetch_add(1, Relaxed);
    }

    pub(crate) fn header_timeout(&self) {
        self.header_timeouts.fetch_add(1, Relaxed);
    }

    pub(crate) fn snapshot(&self) -> BTreeMap<&'static str, u64> {
        let detailed = self.detailed();
        let mut metrics = BTreeMap::from([
            ("uot_observation_enabled", u64::from(detailed)),
            ("uot_initializing", self.initializing.load(Relaxed) as u64),
            (
                "uot_first_byte_timeouts_total",
                self.first_byte_timeouts.load(Relaxed),
            ),
            (
                "uot_header_timeouts_total",
                self.header_timeouts.load(Relaxed),
            ),
            ("tcp_upload_bytes_total", self.tcp.upload.load(Relaxed)),
            ("tcp_download_bytes_total", self.tcp.download.load(Relaxed)),
            ("uot_upload_bytes_total", self.uot.upload.load(Relaxed)),
            ("uot_download_bytes_total", self.uot.download.load(Relaxed)),
        ]);
        self.pressure.append_metrics(&mut metrics, detailed);
        metrics
    }
}
