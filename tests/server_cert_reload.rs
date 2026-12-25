//! A failed rotation must leave the existing certificate usable by TLS clients.

use anytls_rs::util::{CertReloader, CertReloaderConfig, CertificateInfo};
use rcgen::{CertificateParams, KeyPair, date_time_ymd};
use rustls::pki_types::{CertificateDer, ServerName};
use std::sync::Arc;
use std::time::Duration;
use tokio_rustls::TlsConnector;

#[cfg(unix)]
fn create_fifo(path: &std::path::Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: the CString owns a NUL-terminated path for the duration of mkfifo.
    let result = unsafe { libc::mkfifo(path.as_ptr(), 0o600) };
    assert_eq!(result, 0, "failed to create private-key FIFO");
}

#[cfg(unix)]
fn open_fifo_writer(path: &std::path::Path) -> std::fs::File {
    use std::os::unix::fs::OpenOptionsExt;

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        match std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => return file,
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "certificate reload did not open the private-key FIFO"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("failed to open private-key FIFO: {error}"),
        }
    }
}

fn current_year() -> i32 {
    i32::from(
        jiff::Timestamp::now()
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .year(),
    )
}

fn manual_reload_config(directory: &tempfile::TempDir) -> CertReloaderConfig {
    CertReloaderConfig {
        cert_path: directory.path().join("cert.pem"),
        key_path: directory.path().join("key.pem"),
        watch_enabled: false,
        ..Default::default()
    }
}

fn write_certificate(
    config: &CertReloaderConfig,
    not_before_year: i32,
    not_after_year: i32,
) -> CertificateDer<'static> {
    let (certificate_pem, private_key_pem, certificate) =
        certificate_pair(not_before_year, not_after_year);
    std::fs::write(&config.cert_path, certificate_pem).unwrap();
    std::fs::write(&config.key_path, private_key_pem).unwrap();
    certificate
}

fn certificate_pair(
    not_before_year: i32,
    not_after_year: i32,
) -> (String, String, CertificateDer<'static>) {
    let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.not_before = date_time_ymd(not_before_year, 1, 1);
    params.not_after = date_time_ymd(not_after_year, 1, 1);
    let key = KeyPair::generate().unwrap();
    let certificate = params.self_signed(&key).unwrap();
    (
        certificate.pem(),
        key.serialize_pem(),
        certificate.der().clone(),
    )
}

fn replace_file(path: &std::path::Path, contents: &str) {
    let replacement = path.with_extension("new");
    std::fs::write(&replacement, contents).unwrap();
    #[cfg(windows)]
    std::fs::remove_file(path).unwrap();
    std::fs::rename(replacement, path).unwrap();
}

#[cfg(unix)]
fn replace_symlink(link: &std::path::Path, target: &std::path::Path) {
    let replacement = link.with_extension("new");
    std::os::unix::fs::symlink(target, &replacement).unwrap();
    std::fs::rename(replacement, link).unwrap();
}

fn certificate_serial_number(certificate_pem: &str) -> String {
    CertificateInfo::from_pem_bytes(certificate_pem.as_bytes())
        .unwrap()
        .serial_number
}

async fn wait_for_certificate_serial(reloader: &CertReloader, expected_serial: &str) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while reloader
            .get_cert_info()
            .is_none_or(|info| info.serial_number != expected_serial)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("certificate watcher did not load the expected certificate in time");
}

async fn assert_served_certificate(reloader: &CertReloader, expected: CertificateDer<'static>) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(expected.clone()).unwrap();
    let acceptor = reloader.get_acceptor();
    let provider = Arc::clone(acceptor.config().crypto_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("server TLS provider must support the safe protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let (client, server) = tokio::io::duplex(16 * 1024);
    let (client, server) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            connector.connect(ServerName::try_from("localhost").unwrap(), client),
            acceptor.accept(server),
        )
    })
    .await
    .expect("TLS handshake timed out");
    let client = client.expect("client must still verify the active certificate");
    server.expect("server TLS handshake failed");
    assert_eq!(client.get_ref().1.peer_certificates().unwrap(), &[expected]);
}

async fn rejected_reload_keeps_active_certificate(
    not_before_year: i32,
    not_after_year: i32,
    error_message: &str,
) {
    let directory = tempfile::tempdir().unwrap();
    let config = manual_reload_config(&directory);
    let year = current_year();
    let original = write_certificate(&config, year - 1, year + 5);
    let reloader = CertReloader::new(config.clone()).unwrap();
    let original_acceptor = reloader.get_acceptor();
    let original_info = reloader.get_cert_info().unwrap();

    write_certificate(&config, not_before_year, not_after_year);
    let error = reloader.reload().expect_err("invalid rotation must fail");
    assert!(error.to_string().contains(error_message), "{error}");
    assert!(Arc::ptr_eq(&original_acceptor, &reloader.get_acceptor()));
    assert_eq!(
        reloader.get_cert_info().unwrap().serial_number,
        original_info.serial_number
    );
    assert_eq!(reloader.get_reload_count(), 0);
    assert!(reloader.get_last_reload().is_none());
    assert_served_certificate(&reloader, original).await;

    // Rejection must not prevent a later valid renewal from being installed.
    let replacement = write_certificate(&config, year - 1, year + 6);
    reloader.reload().unwrap();
    assert!(!Arc::ptr_eq(&original_acceptor, &reloader.get_acceptor()));
    assert_eq!(reloader.get_reload_count(), 1);
    assert!(reloader.get_last_reload().is_some());
    assert_served_certificate(&reloader, replacement).await;
}

#[tokio::test]
async fn future_dated_reload_preserves_the_current_certificate() {
    let year = current_year();
    rejected_reload_keeps_active_certificate(year + 1, year + 2, "not valid yet").await;
}

#[tokio::test]
async fn expired_reload_preserves_the_current_certificate() {
    let year = current_year();
    rejected_reload_keeps_active_certificate(year - 2, year - 1, "has expired").await;
}

#[tokio::test]
async fn async_reload_rejects_a_mismatched_key_without_replacing_the_active_certificate() {
    let directory = tempfile::tempdir().unwrap();
    let config = manual_reload_config(&directory);
    let year = current_year();
    let original = write_certificate(&config, year - 1, year + 5);
    let reloader = Arc::new(CertReloader::new(config.clone()).unwrap());
    let original_acceptor = reloader.get_acceptor();
    let original_info = reloader.get_cert_info().unwrap();

    let (replacement_pem, _, _) = certificate_pair(year - 1, year + 6);
    let (_, unrelated_key, _) = certificate_pair(year - 1, year + 7);
    std::fs::write(&config.cert_path, replacement_pem).unwrap();
    std::fs::write(&config.key_path, unrelated_key).unwrap();

    assert!(reloader.reload_async().await.is_err());
    assert!(Arc::ptr_eq(&original_acceptor, &reloader.get_acceptor()));
    assert_eq!(
        reloader.get_cert_info().unwrap().serial_number,
        original_info.serial_number
    );
    assert_eq!(reloader.get_reload_count(), 0);
    assert!(reloader.get_last_reload().is_none());
    assert_served_certificate(&reloader, original).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_async_reloads_publish_each_successful_request() {
    use std::io::Write;

    let directory = tempfile::tempdir().unwrap();
    let config = manual_reload_config(&directory);
    let year = current_year();
    write_certificate(&config, year - 1, year + 5);
    let reloader = Arc::new(CertReloader::new(config.clone()).unwrap());
    let (first_pem, first_key, _) = certificate_pair(year - 1, year + 6);
    let (second_pem, second_key, second_certificate) = certificate_pair(year - 1, year + 7);
    let second_serial = certificate_serial_number(&second_pem);
    std::fs::write(&config.cert_path, first_pem).unwrap();
    std::fs::remove_file(&config.key_path).unwrap();
    create_fifo(&config.key_path);

    let slow_reload = {
        let reloader = Arc::clone(&reloader);
        std::thread::spawn(move || reloader.reload())
    };
    let mut first_key_writer = open_fifo_writer(&config.key_path);

    replace_file(&config.cert_path, &second_pem);
    replace_file(&config.key_path, &second_key);

    let second_reload = {
        let reloader = Arc::clone(&reloader);
        tokio::spawn(async move { reloader.reload_async().await })
    };
    tokio::pin!(second_reload);
    let second_result = tokio::time::timeout(Duration::from_millis(100), &mut second_reload).await;
    let second_finished_while_first_waited = second_result.is_ok();

    first_key_writer.write_all(first_key.as_bytes()).unwrap();
    drop(first_key_writer);
    slow_reload.join().unwrap().unwrap();
    match second_result {
        Ok(result) => result.unwrap().unwrap(),
        Err(_) => second_reload.await.unwrap().unwrap(),
    }

    assert_eq!(reloader.get_reload_count(), 2);
    assert!(reloader.get_last_reload().is_some());
    assert!(!second_finished_while_first_waited);
    assert_eq!(
        reloader.get_cert_info().unwrap().serial_number,
        second_serial
    );
    assert_served_certificate(&reloader, second_certificate).await;
}

#[tokio::test]
async fn watcher_reloads_after_atomic_certificate_and_key_replacements_settle() {
    let directory = tempfile::tempdir().unwrap();
    let config = CertReloaderConfig {
        cert_path: directory.path().join("cert.pem"),
        key_path: directory.path().join("key.pem"),
        watch_enabled: true,
        debounce_ms: 500,
        ..Default::default()
    };
    let year = current_year();
    write_certificate(&config, year - 1, year + 5);
    let reloader = Arc::new(CertReloader::new(config.clone()).unwrap());
    reloader.clone().start_watching().unwrap();

    // Confirm the watcher is active by rotating to a known certificate. This also
    // establishes a baseline after any platform-specific startup notifications.
    let (certificate_pem, private_key_pem, baseline_certificate) =
        certificate_pair(year - 1, year + 6);
    let baseline_serial = certificate_serial_number(&certificate_pem);
    replace_file(&config.cert_path, &certificate_pem);
    replace_file(&config.key_path, &private_key_pem);
    wait_for_certificate_serial(&reloader, &baseline_serial).await;
    assert_served_certificate(&reloader, baseline_certificate.clone()).await;
    let baseline_reload_count = reloader.get_reload_count();
    let baseline_acceptor = reloader.get_acceptor();

    std::fs::write(directory.path().join("unrelated.txt"), "ignore").unwrap();
    tokio::time::sleep(Duration::from_millis(550)).await;
    assert_eq!(reloader.get_reload_count(), baseline_reload_count);
    assert!(Arc::ptr_eq(&baseline_acceptor, &reloader.get_acceptor()));
    assert_served_certificate(&reloader, baseline_certificate).await;

    let (certificate_pem, private_key_pem, replacement) = certificate_pair(year - 1, year + 7);
    let replacement_serial = certificate_serial_number(&certificate_pem);
    replace_file(&config.cert_path, &certificate_pem);
    tokio::time::sleep(Duration::from_millis(300)).await;
    replace_file(&config.key_path, &private_key_pem);
    tokio::time::sleep(Duration::from_millis(250)).await;

    assert_eq!(reloader.get_reload_count(), baseline_reload_count);
    assert!(Arc::ptr_eq(&baseline_acceptor, &reloader.get_acceptor()));
    wait_for_certificate_serial(&reloader, &replacement_serial).await;
    assert!(reloader.get_reload_count() > baseline_reload_count);
    assert_served_certificate(&reloader, replacement).await;
}

#[tokio::test]
async fn watcher_keeps_old_certificate_after_invalid_rotation_and_accepts_next_rotation() {
    let directory = tempfile::tempdir().unwrap();
    let config = CertReloaderConfig {
        cert_path: directory.path().join("cert.pem"),
        key_path: directory.path().join("key.pem"),
        watch_enabled: true,
        debounce_ms: 150,
        ..Default::default()
    };
    let year = current_year();
    write_certificate(&config, year - 1, year + 5);
    let reloader = Arc::new(CertReloader::new(config.clone()).unwrap());
    reloader.clone().start_watching().unwrap();

    // Establish a known active certificate through the watcher instead of relying
    // on a fixed startup delay to drain platform-specific notifications.
    let (certificate_pem, private_key_pem, baseline_certificate) =
        certificate_pair(year - 1, year + 6);
    let baseline_serial = certificate_serial_number(&certificate_pem);
    replace_file(&config.cert_path, &certificate_pem);
    replace_file(&config.key_path, &private_key_pem);
    wait_for_certificate_serial(&reloader, &baseline_serial).await;
    assert_served_certificate(&reloader, baseline_certificate.clone()).await;
    let baseline_reload_count = reloader.get_reload_count();
    let baseline_acceptor = reloader.get_acceptor();

    let (invalid_certificate_pem, _, _) = certificate_pair(year - 1, year + 6);
    replace_file(&config.cert_path, &invalid_certificate_pem);
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(reloader.get_reload_count(), baseline_reload_count);
    assert!(Arc::ptr_eq(&baseline_acceptor, &reloader.get_acceptor()));
    assert_served_certificate(&reloader, baseline_certificate).await;

    let (certificate_pem, private_key_pem, replacement) = certificate_pair(year - 1, year + 7);
    let replacement_serial = certificate_serial_number(&certificate_pem);
    replace_file(&config.cert_path, &certificate_pem);
    replace_file(&config.key_path, &private_key_pem);
    wait_for_certificate_serial(&reloader, &replacement_serial).await;
    assert!(reloader.get_reload_count() > baseline_reload_count);
    assert_served_certificate(&reloader, replacement).await;
}

#[cfg(unix)]
#[tokio::test]
async fn watcher_observes_symlink_target_writes_and_atomic_replacements() {
    let directory = tempfile::tempdir().unwrap();
    let links = directory.path().join("links");
    let targets = directory.path().join("targets");
    std::fs::create_dir(&links).unwrap();
    std::fs::create_dir(&targets).unwrap();

    let config = CertReloaderConfig {
        cert_path: links.join("cert.pem"),
        key_path: links.join("key.pem"),
        watch_enabled: true,
        debounce_ms: 200,
        ..Default::default()
    };
    let year = current_year();
    let (certificate_pem, private_key_pem, _) = certificate_pair(year - 1, year + 5);
    let target_cert = targets.join("cert.pem");
    let target_key = targets.join("key.pem");
    std::fs::write(&target_cert, certificate_pem).unwrap();
    std::fs::write(&target_key, private_key_pem).unwrap();
    std::os::unix::fs::symlink(&target_cert, &config.cert_path).unwrap();
    std::os::unix::fs::symlink(&target_key, &config.key_path).unwrap();

    let reloader = Arc::new(CertReloader::new(config.clone()).unwrap());
    reloader.clone().start_watching().unwrap();

    let (certificate_pem, private_key_pem, replacement) = certificate_pair(year - 1, year + 6);
    let replacement_serial = certificate_serial_number(&certificate_pem);
    std::fs::write(&target_cert, certificate_pem).unwrap();
    std::fs::write(&target_key, private_key_pem).unwrap();

    wait_for_certificate_serial(&reloader, &replacement_serial).await;
    assert_served_certificate(&reloader, replacement).await;

    let replacement_targets = directory.path().join("replacement-targets");
    std::fs::create_dir(&replacement_targets).unwrap();
    let replacement_target_cert = replacement_targets.join("cert.pem");
    let replacement_target_key = replacement_targets.join("key.pem");
    let (certificate_pem, private_key_pem, replacement) = certificate_pair(year - 1, year + 7);
    std::fs::write(&replacement_target_cert, certificate_pem).unwrap();
    std::fs::write(&replacement_target_key, private_key_pem).unwrap();
    let replacement_serial =
        certificate_serial_number(&std::fs::read_to_string(&replacement_target_cert).unwrap());
    replace_symlink(&config.cert_path, &replacement_target_cert);
    replace_symlink(&config.key_path, &replacement_target_key);

    wait_for_certificate_serial(&reloader, &replacement_serial).await;
    assert_served_certificate(&reloader, replacement).await;

    let (certificate_pem, private_key_pem, replacement) = certificate_pair(year - 1, year + 8);
    let replacement_serial = certificate_serial_number(&certificate_pem);
    replace_file(&replacement_target_cert, &certificate_pem);
    replace_file(&replacement_target_key, &private_key_pem);
    wait_for_certificate_serial(&reloader, &replacement_serial).await;
    assert_served_certificate(&reloader, replacement).await;

    let (certificate_pem, private_key_pem, replacement) = certificate_pair(year - 1, year + 9);
    let replacement_serial = certificate_serial_number(&certificate_pem);
    std::fs::write(&replacement_target_cert, certificate_pem).unwrap();
    std::fs::write(&replacement_target_key, private_key_pem).unwrap();
    wait_for_certificate_serial(&reloader, &replacement_serial).await;
    assert_served_certificate(&reloader, replacement).await;
}

#[cfg(unix)]
#[tokio::test]
async fn reload_uses_one_certificate_snapshot_for_tls_and_metadata() {
    use std::io::Write;

    let directory = tempfile::tempdir().unwrap();
    let config = manual_reload_config(&directory);
    let year = current_year();
    write_certificate(&config, year - 1, year + 5);
    let reloader = Arc::new(CertReloader::new(config.clone()).unwrap());

    let (first_pem, first_key, first_certificate) = certificate_pair(year - 1, year + 6);
    let (second_pem, _, _) = certificate_pair(year - 1, year + 7);
    std::fs::write(&config.cert_path, &first_pem).unwrap();
    std::fs::remove_file(&config.key_path).unwrap();
    create_fifo(&config.key_path);

    let reload = {
        let reloader = Arc::clone(&reloader);
        std::thread::spawn(move || reloader.reload())
    };
    let mut key_writer = open_fifo_writer(&config.key_path);
    replace_file(&config.cert_path, &second_pem);
    key_writer.write_all(first_key.as_bytes()).unwrap();
    drop(key_writer);
    reload.join().unwrap().unwrap();

    assert_served_certificate(&reloader, first_certificate).await;
    assert_eq!(
        reloader.get_cert_info().unwrap().serial_number,
        certificate_serial_number(&first_pem)
    );
}
