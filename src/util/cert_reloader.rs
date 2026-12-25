//! Certificate reloader with file watching and hot reload support

use crate::util::tls::create_server_config_from_files_with_leaf;
use crate::util::{AnyTlsError, CertStatus, CertificateInfo, Result};
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, warn};

/// Certificate reloader configuration
#[derive(Debug, Clone)]
pub struct CertReloaderConfig {
    /// Path to certificate file
    pub cert_path: PathBuf,
    /// Path to private key file
    pub key_path: PathBuf,
    /// Enable file watching
    pub watch_enabled: bool,
    /// Debounce time in milliseconds
    pub debounce_ms: u64,
    /// Monitor expiry and warn when the active certificate is close to expiration.
    /// A reload always requires the replacement certificate to be currently valid.
    pub check_expiry: bool,
    /// Warning threshold in days
    pub expiry_warning_days: u64,
}

impl Default for CertReloaderConfig {
    fn default() -> Self {
        Self {
            cert_path: PathBuf::from("cert.pem"),
            key_path: PathBuf::from("key.pem"),
            watch_enabled: true,
            debounce_ms: 500,
            check_expiry: true,
            expiry_warning_days: 30,
        }
    }
}

/// Certificate reloader
pub struct CertReloader {
    config: CertReloaderConfig,
    tls_acceptor: Arc<RwLock<Arc<TlsAcceptor>>>,
    cert_info: Arc<RwLock<Option<CertificateInfo>>>,
    reload_count: Arc<RwLock<u64>>,
    last_reload: Arc<RwLock<Option<Instant>>>,
    reload_lock: Mutex<()>,
}

impl CertReloader {
    /// Create a new certificate reloader
    pub fn new(config: CertReloaderConfig) -> Result<Self> {
        // Keep TLS and certificate metadata tied to the same file read.
        let (tls_config, leaf_cert) =
            create_server_config_from_files_with_leaf(&config.cert_path, &config.key_path)?;
        let tls_acceptor = Arc::new(TlsAcceptor::from(tls_config));

        let cert_info = CertificateInfo::from_der(leaf_cert.as_ref()).ok();

        if let Some(ref info) = cert_info {
            info!(
                "[CertReloader] Initial certificate loaded: {}",
                info.summary()
            );

            // Check expiry
            if config.check_expiry {
                if info.is_expired() {
                    error!("[CertReloader] WARNING: Certificate has expired!");
                } else if info.is_expiring_soon(config.expiry_warning_days) {
                    warn!(
                        "[CertReloader] WARNING: Certificate expiring in {} days",
                        info.days_remaining()
                    );
                }
            }

            // Display full info
            debug!("[CertReloader] Certificate details:\n{}", info.display());
        }

        Ok(Self {
            config,
            tls_acceptor: Arc::new(RwLock::new(tls_acceptor)),
            cert_info: Arc::new(RwLock::new(cert_info)),
            reload_count: Arc::new(RwLock::new(0)),
            last_reload: Arc::new(RwLock::new(None)),
            reload_lock: Mutex::new(()),
        })
    }

    /// Get current TLS acceptor (snapshot)
    pub fn get_acceptor(&self) -> Arc<TlsAcceptor> {
        self.tls_acceptor.read().unwrap().clone()
    }

    /// Get TLS acceptor reference for hot-reloading
    pub fn get_acceptor_ref(&self) -> Arc<RwLock<Arc<TlsAcceptor>>> {
        self.tls_acceptor.clone()
    }

    /// Get current certificate info
    pub fn get_cert_info(&self) -> Option<CertificateInfo> {
        self.cert_info.read().unwrap().clone()
    }

    /// Get reload count
    pub fn get_reload_count(&self) -> u64 {
        *self.reload_count.read().unwrap()
    }

    /// Get last reload time
    pub fn get_last_reload(&self) -> Option<Instant> {
        *self.last_reload.read().unwrap()
    }

    /// Reload certificates without blocking the current async runtime worker.
    pub async fn reload_async(self: &Arc<Self>) -> Result<()> {
        let reloader = Arc::clone(self);
        tokio::task::spawn_blocking(move || reloader.reload())
            .await
            .map_err(|error| AnyTlsError::Tls(format!("Certificate reload task failed: {error}")))?
    }

    /// Reload certificate manually
    pub fn reload(&self) -> Result<()> {
        // Serialize the full read, validation, and publish operation per reloader.
        let _reload_guard = self.reload_lock.lock().unwrap();
        let start = Instant::now();
        info!("[CertReloader] Reloading certificate...");

        // Load TLS config and metadata from one certificate-chain read.
        let (new_config, leaf_cert) = create_server_config_from_files_with_leaf(
            &self.config.cert_path,
            &self.config.key_path,
        )?;
        let new_acceptor = Arc::new(TlsAcceptor::from(new_config));
        let new_cert_info = CertificateInfo::from_der(leaf_cert.as_ref())?;

        // Validate both validity bounds before replacing the working acceptor.
        let status = new_cert_info.status_at(SystemTime::now(), self.config.expiry_warning_days);
        validate_renewal_status(&status)?;
        if let CertStatus::ExpiringWarning(days) = status
            && self.config.check_expiry
        {
            warn!(
                "[CertReloader] WARNING: New certificate expiring in {} days",
                days
            );
        }

        // Log changes
        if let Some(ref old_info) = *self.cert_info.read().unwrap() {
            if old_info.serial_number != new_cert_info.serial_number {
                info!(
                    "[CertReloader] Certificate changed: {} -> {}",
                    old_info.summary(),
                    new_cert_info.summary()
                );
            } else {
                debug!("[CertReloader] Certificate reloaded (same serial number)");
            }
        }

        let new_cert_summary = new_cert_info.summary();

        // Publish all state while holding its write locks together. File I/O and
        // certificate validation above leave the current acceptor available.
        {
            let mut tls_acceptor = self.tls_acceptor.write().unwrap();
            let mut cert_info = self.cert_info.write().unwrap();
            let mut reload_count = self.reload_count.write().unwrap();
            let mut last_reload = self.last_reload.write().unwrap();
            *tls_acceptor = new_acceptor;
            *cert_info = Some(new_cert_info);
            *reload_count += 1;
            *last_reload = Some(Instant::now());
        }

        let elapsed = start.elapsed();
        info!(
            "[CertReloader] Certificate reload completed in {:?}",
            elapsed
        );
        info!("[CertReloader] New certificate: {}", new_cert_summary);

        Ok(())
    }

    /// Start watching certificate files for changes
    pub fn start_watching(self: Arc<Self>) -> Result<()> {
        if !self.config.watch_enabled {
            debug!("[CertReloader] File watching is disabled");
            return Ok(());
        }

        info!(
            "[CertReloader] Starting file watcher for: {:?} and {:?}",
            self.config.cert_path, self.config.key_path
        );

        let (cert_entry_directory, cert_entry_path) = watch_location(&self.config.cert_path)?;
        let (key_entry_directory, key_entry_path) = watch_location(&self.config.key_path)?;
        let entry_directories = unique_paths([cert_entry_directory, key_entry_directory]);
        let entry_paths = vec![cert_entry_path, key_entry_path];
        let target_locations = [
            watch_target(&entry_paths[0])?,
            watch_target(&entry_paths[1])?,
        ];
        let target_directories = unique_paths(
            target_locations
                .iter()
                .map(|(directory, _)| directory.clone()),
        );
        let target_paths = target_locations
            .into_iter()
            .map(|(_, path)| path)
            .collect::<Vec<_>>();
        let watched_paths = Arc::new(RwLock::new(paths_to_watch(&entry_paths, &target_paths)));
        let mut watched_directories = entry_directories.clone();
        for directory in &target_directories {
            if !watched_directories.contains(directory) {
                watched_directories.push(directory.clone());
            }
        }

        let (tx, mut rx) = mpsc::channel(1);
        let debounce_duration = Duration::from_millis(self.config.debounce_ms);
        let event_paths = Arc::clone(&watched_paths);

        // Create watcher
        let mut watcher = RecommendedWatcher::new(
            move |res: notify::Result<Event>| {
                if let Ok(event) = res
                    && matches!(
                        event.kind,
                        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
                    )
                    && event
                        .paths
                        .iter()
                        .any(|path| event_paths.read().unwrap().contains(path))
                {
                    let _ = tx.try_send(());
                }
            },
            Config::default(),
        )
        .map_err(|e| AnyTlsError::Tls(format!("Failed to create file watcher: {}", e)))?;

        // Watch configured entry directories for atomic replacement, and target directories
        // for in-place writes or atomic replacement of a file reached through a symlink.
        for directory in &watched_directories {
            watcher
                .watch(directory, RecursiveMode::NonRecursive)
                .map_err(|e| {
                    AnyTlsError::Tls(format!(
                        "Failed to watch certificate directory {:?}: {}",
                        directory, e
                    ))
                })?;
        }

        // Spawn watcher task
        let reloader = Arc::clone(&self);
        tokio::spawn(async move {
            let mut watcher = watcher; // Keep watcher alive and refresh target directories.
            let mut target_directories = target_directories;

            loop {
                if rx.recv().await.is_none() {
                    break;
                }

                loop {
                    match tokio::time::timeout(debounce_duration, rx.recv()).await {
                        Ok(Some(())) => {}
                        Ok(None) => return,
                        Err(_) => break,
                    }
                }

                debug!("[CertReloader] Certificate files settled, reloading...");
                if let Err(error) = refresh_target_watches(
                    &mut watcher,
                    &entry_directories,
                    &entry_paths,
                    &mut target_directories,
                    &watched_paths,
                ) {
                    warn!("[CertReloader] Failed to refresh certificate target watches: {error}");
                }
                match reloader.reload_async().await {
                    Ok(()) => info!("[CertReloader] Certificate reloaded successfully"),
                    Err(e) => {
                        error!("[CertReloader] Failed to reload certificate: {}", e);
                        warn!("[CertReloader] Keeping current certificate active");
                    }
                }
            }
        });

        Ok(())
    }

    /// Check certificate expiry periodically
    pub fn start_expiry_checker(self: Arc<Self>, check_interval: Duration) {
        if !self.config.check_expiry {
            return;
        }

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(check_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                interval.tick().await;

                if let Some(ref info) = *self.cert_info.read().unwrap() {
                    if info.is_expired() {
                        error!(
                            "[CertReloader] CRITICAL: Certificate has expired! {}",
                            info.summary()
                        );
                    } else if info.is_expiring_soon(self.config.expiry_warning_days) {
                        warn!(
                            "[CertReloader] WARNING: Certificate expiring in {} days! {}",
                            info.days_remaining(),
                            info.summary()
                        );
                    } else {
                        debug!(
                            "[CertReloader] Certificate status: {} days until expiry",
                            info.days_remaining()
                        );
                    }
                }
            }
        });
    }

    /// Display current certificate information
    pub fn show_cert_info(&self) {
        if let Some(ref info) = *self.cert_info.read().unwrap() {
            println!("\n=== TLS Certificate Information ===\n");
            print!("{}", info.display());
            println!("===================================\n");
        } else {
            println!("No certificate information available");
        }
    }
}

fn watch_target(path: &std::path::Path) -> Result<(PathBuf, PathBuf)> {
    let target_path = path.canonicalize().map_err(|error| {
        AnyTlsError::Tls(format!(
            "Failed to resolve certificate target for {:?}: {error}",
            path
        ))
    })?;
    let directory = target_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("/"))
        .to_path_buf();
    Ok((directory, target_path))
}

fn unique_paths(paths: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut unique = Vec::new();
    for path in paths {
        if !unique.contains(&path) {
            unique.push(path);
        }
    }
    unique
}

fn paths_to_watch(entry_paths: &[PathBuf], target_paths: &[PathBuf]) -> Vec<PathBuf> {
    unique_paths(entry_paths.iter().chain(target_paths).cloned())
}

fn refresh_target_watches(
    watcher: &mut RecommendedWatcher,
    entry_directories: &[PathBuf],
    entry_paths: &[PathBuf],
    target_directories: &mut Vec<PathBuf>,
    watched_paths: &RwLock<Vec<PathBuf>>,
) -> Result<()> {
    let target_locations = entry_paths
        .iter()
        .map(|path| watch_target(path))
        .collect::<Result<Vec<_>>>()?;
    let next_target_directories = unique_paths(
        target_locations
            .iter()
            .map(|(directory, _)| directory.clone()),
    );
    let next_target_paths = target_locations
        .into_iter()
        .map(|(_, path)| path)
        .collect::<Vec<_>>();

    let added_directories = next_target_directories
        .iter()
        .filter(|directory| {
            !entry_directories.contains(directory) && !target_directories.contains(directory)
        })
        .cloned()
        .collect::<Vec<_>>();
    let mut registered_directories: Vec<PathBuf> = Vec::new();
    for directory in &added_directories {
        if let Err(error) = watcher.watch(directory, RecursiveMode::NonRecursive) {
            for registered in &registered_directories {
                let _ = watcher.unwatch(registered);
            }
            return Err(AnyTlsError::Tls(format!(
                "Failed to watch certificate target directory {:?}: {}",
                directory, error
            )));
        }
        registered_directories.push(directory.clone());
    }

    for directory in target_directories.iter() {
        if !entry_directories.contains(directory) && !next_target_directories.contains(directory) {
            let _ = watcher.unwatch(directory);
        }
    }

    *watched_paths.write().unwrap() = paths_to_watch(entry_paths, &next_target_paths);
    *target_directories = next_target_directories;
    Ok(())
}

fn watch_location(path: &std::path::Path) -> Result<(PathBuf, PathBuf)> {
    let absolute_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| {
                AnyTlsError::Tls(format!("Failed to resolve certificate path: {error}"))
            })?
            .join(path)
    };
    let file_name = absolute_path.file_name().ok_or_else(|| {
        AnyTlsError::Tls(format!("Certificate path has no file name: {:?}", path))
    })?;
    let directory = absolute_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("/"))
        .canonicalize()
        .map_err(|error| {
            AnyTlsError::Tls(format!(
                "Failed to resolve certificate directory for {:?}: {error}",
                path
            ))
        })?;
    Ok((directory.clone(), directory.join(file_name)))
}

fn validate_renewal_status(status: &CertStatus) -> Result<()> {
    match status {
        CertStatus::Expired => Err(AnyTlsError::Tls("New certificate has expired".into())),
        CertStatus::Invalid(reason) => Err(AnyTlsError::Tls(format!(
            "New certificate is invalid: {reason}"
        ))),
        CertStatus::Valid | CertStatus::ExpiringWarning(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cert_reloader_config_default() {
        let config = CertReloaderConfig::default();
        assert!(config.watch_enabled);
        assert_eq!(config.debounce_ms, 500);
        assert!(config.check_expiry);
        assert_eq!(config.expiry_warning_days, 30);
    }

    #[test]
    fn test_cert_reloader_config_custom() {
        let config = CertReloaderConfig {
            cert_path: PathBuf::from("/custom/cert.pem"),
            key_path: PathBuf::from("/custom/key.pem"),
            watch_enabled: false,
            debounce_ms: 1000,
            check_expiry: false,
            expiry_warning_days: 15,
        };

        assert!(!config.watch_enabled);
        assert_eq!(config.debounce_ms, 1000);
        assert!(!config.check_expiry);
        assert_eq!(config.expiry_warning_days, 15);
    }

    #[test]
    fn renewal_rejects_expired_and_not_yet_valid_certificates() {
        assert!(validate_renewal_status(&CertStatus::Expired).is_err());
        assert!(
            validate_renewal_status(&CertStatus::Invalid("Certificate is not valid yet".into()))
                .is_err()
        );
        assert!(validate_renewal_status(&CertStatus::Valid).is_ok());
    }

    // Integration test with actual certificate files would require:
    // 1. Creating valid test certificates
    // 2. Writing them to temp files
    // 3. Testing the reload mechanism
    // This is better suited for integration tests rather than unit tests
}
