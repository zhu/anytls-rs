//! AnyTLS Server binary

#[cfg(target_os = "linux")]
mod managed;
#[cfg(unix)]
mod metrics;

use anyhow::{Context, Result};
use anytls_rs::padding::PaddingFactory;
use anytls_rs::server::{DEFAULT_MAX_STREAMS, DEFAULT_MAX_STREAMS_PER_SESSION, Server};
#[cfg(target_os = "linux")]
use anytls_rs::util::CertStatus;
use anytls_rs::util::{
    CertReloader, CertReloaderConfig, StringMap, create_server_config, set_custom_dns_servers,
};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const APP_NAME: &str = "anytls-server";

fn main() -> Result<()> {
    #[cfg(unix)]
    if std::env::args().nth(1).as_deref() == Some("metric") {
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(metrics::query(std::env::args().skip(2)));
    }

    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(run());
    // A cancelled system DNS lookup may still be running in the blocking pool.
    runtime.shutdown_background();
    result
}

async fn run() -> Result<()> {
    // Parse command line arguments first to get log level
    let mut args = std::env::args().skip(1);
    let mut listen_addr = "0.0.0.0:8443".to_string();
    #[cfg(target_os = "linux")]
    let mut listen_explicit = false;
    let mut password = None;
    let mut password_file = None;
    let mut padding_scheme_file = None;
    let mut cert_path = None;
    let mut key_path = None;
    let mut idle_session_check_interval: Option<u64> = None;
    let mut idle_session_timeout: Option<u64> = None;
    let mut min_idle_session: Option<usize> = None;
    let mut log_level = "info".to_string();
    let mut watch_cert = false;
    let mut show_cert_info = false;
    let mut expiry_warning_days: u64 = 30;
    let mut dns_servers: Vec<String> = Vec::new();
    let mut max_connections = 1024;
    let mut max_streams_per_session = DEFAULT_MAX_STREAMS_PER_SESSION;
    let mut max_streams = DEFAULT_MAX_STREAMS;
    let mut handshake_timeout_secs = 15;
    let mut udp_init_timeout_secs: u64 = 0;
    #[cfg(unix)]
    let mut metrics_socket = None;
    #[cfg(target_os = "linux")]
    let mut managed_path = None;
    #[cfg(target_os = "linux")]
    let mut managed_check = false;
    let mut observe_uot_pressure = false;
    let mut drain_timeout_secs: u64 = 30;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-l" | "--listen" => {
                listen_addr = args.next().context("Expected listen address after -l")?;
                #[cfg(target_os = "linux")]
                {
                    listen_explicit = true;
                }
            }
            "-p" | "--password" => {
                password = Some(args.next().context("Expected password after -p")?);
            }
            "--password-file" => {
                password_file = Some(PathBuf::from(
                    args.next().context("Expected path after --password-file")?,
                ));
            }
            "--padding-scheme" => {
                padding_scheme_file = Some(
                    args.next()
                        .context("Expected padding scheme file after --padding-scheme")?,
                );
            }
            "--cert" => {
                cert_path = Some(
                    args.next()
                        .context("Expected certificate path after --cert")?,
                );
            }
            "--key" => {
                key_path = Some(
                    args.next()
                        .context("Expected private key path after --key")?,
                );
            }
            "-I" | "--idle-session-check-interval" => {
                let value = args
                    .next()
                    .context("Expected seconds after --idle-session-check-interval")?;
                idle_session_check_interval =
                    Some(parse_u64(&value, "--idle-session-check-interval")?);
            }
            "-T" | "--idle-session-timeout" => {
                let value = args
                    .next()
                    .context("Expected seconds after --idle-session-timeout")?;
                idle_session_timeout = Some(parse_u64(&value, "--idle-session-timeout")?);
            }
            "-M" | "--min-idle-session" => {
                let value = args
                    .next()
                    .context("Expected value after --min-idle-session")?;
                min_idle_session = Some(parse_usize(&value, "--min-idle-session")?);
            }
            "-L" | "--log-level" => {
                log_level = args
                    .next()
                    .context("Expected log level after --log-level")?;
            }
            "--watch-cert" => {
                watch_cert = true;
            }
            "--show-cert-info" => {
                show_cert_info = true;
            }
            #[cfg(unix)]
            "--metrics-socket" => {
                metrics_socket = Some(PathBuf::from(
                    args.next()
                        .context("Expected path after --metrics-socket")?,
                ));
            }
            #[cfg(target_os = "linux")]
            "--managed" => {
                managed_path = Some(PathBuf::from(
                    args.next().context("Expected path after --managed")?,
                ));
            }
            #[cfg(target_os = "linux")]
            "--managed-check" => {
                managed_check = true;
            }
            "--observe-uot-pressure" => {
                observe_uot_pressure = true;
            }
            "--expiry-warning-days" => {
                let value = args
                    .next()
                    .context("Expected days after --expiry-warning-days")?;
                expiry_warning_days = parse_u64(&value, "--expiry-warning-days")?;
            }
            "--max-connections" => {
                let value = args
                    .next()
                    .context("Expected count after --max-connections")?;
                max_connections = parse_usize(&value, "--max-connections")?;
            }
            "--handshake-timeout" => {
                let value = args
                    .next()
                    .context("Expected seconds after --handshake-timeout")?;
                handshake_timeout_secs = parse_u64(&value, "--handshake-timeout")?;
            }
            "--max-streams" | "--max-streams-per-session" => {
                let value = args
                    .next()
                    .with_context(|| format!("Expected count after {arg}"))?;
                let count = parse_usize(&value, &arg)?;
                if arg == "--max-streams" {
                    max_streams = count;
                } else {
                    max_streams_per_session = count;
                }
            }
            "--drain-timeout" | "--udp-init-timeout" => {
                let seconds = args
                    .next()
                    .with_context(|| format!("Expected seconds after {arg}"))?
                    .parse()
                    .with_context(|| format!("{arg} expects a non-negative integer"))?;
                if arg == "--drain-timeout" {
                    drain_timeout_secs = seconds;
                } else {
                    udp_init_timeout_secs = seconds;
                }
            }
            "--dns" => {
                let value = args.next().context("Expected DNS server after --dns")?;
                dns_servers.extend(parse_dns_entries(&value));
            }
            "-V" | "--version" => {
                println!("{APP_NAME} {VERSION}");
                return Ok(());
            }
            "-h" | "--help" => {
                println!("Usage: anytls-server [OPTIONS]");
                #[cfg(unix)]
                println!(
                    "       anytls-server metric [uot] [--socket PATH] [--format text|prometheus]"
                );
                #[cfg(target_os = "linux")]
                println!("       anytls-server --managed-check [SERVER OPTIONS]");
                println!();
                println!("Options:");
                println!("  -l, --listen ADDRESS      Listen address (default: 0.0.0.0:8443)");
                println!("  -p, --password PASSWORD    Server password");
                println!("      --password-file FILE   Read server password from a UTF-8 file");
                println!("      --cert FILE            Path to PEM encoded TLS certificate");
                println!("      --key  FILE            Path to PEM encoded TLS private key");
                println!("      --padding-scheme FILE  Path to padding scheme file");
                println!(
                    "  -I, --idle-session-check-interval SECS  Hint for clients (default: 30)"
                );
                println!(
                    "  -T, --idle-session-timeout SECS         Hint for clients (default: 60)"
                );
                println!("  -M, --min-idle-session COUNT            Hint for clients (default: 1)");
                println!(
                    "      --max-connections COUNT  Maximum live TLS sessions (default: 1024)"
                );
                println!(
                    "      --max-streams COUNT     Concurrent proxy streams across all sessions (default: {DEFAULT_MAX_STREAMS})"
                );
                println!(
                    "      --max-streams-per-session COUNT  Concurrent proxy streams per TLS session (default: {DEFAULT_MAX_STREAMS_PER_SESSION})"
                );
                println!(
                    "      --handshake-timeout SECS  Combined TLS/auth deadline (default: 15)"
                );
                println!(
                    "      --udp-init-timeout SECS  Wait for the first UoT v2 header byte (default: 0, unlimited)"
                );
                #[cfg(unix)]
                println!(
                    "      --metrics-socket PATH  Serve read-only metrics in a private directory (default: disabled)"
                );
                #[cfg(target_os = "linux")]
                {
                    println!(
                        "      --managed PATH        Enable root-controlled managed mode via this private socket"
                    );
                    println!(
                        "      --managed-check       Validate server settings and certificates without listening"
                    );
                }
                println!(
                    "      --observe-uot-pressure  Sample idle UoT streams under pressure (default: disabled)"
                );
                println!(
                    "      --drain-timeout SECS    Shutdown grace period (default: 30, 0 exits immediately)"
                );
                println!(
                    "  -L, --log-level LEVEL     Log level: error|warn|info|debug|trace (default: info)"
                );
                println!();
                println!("Certificate Options:");
                println!(
                    "      --watch-cert          Watch certificate files for changes and auto-reload"
                );
                println!("      --show-cert-info      Display certificate information at startup");
                println!(
                    "      --expiry-warning-days DAYS  Certificate expiry warning threshold (default: 30)"
                );
                println!(
                    "      --dns SERVER           Custom DNS resolver (repeatable, comma-separated)"
                );
                #[cfg(unix)]
                {
                    println!();
                    println!("Signal Handling:");
                    println!("      SIGHUP                Manually reload TLS certificates");
                    println!(
                        "      SIGTERM, SIGINT       Stop accepting and drain existing streams"
                    );
                }
                println!();
                println!("Other:");
                println!("  -V, --version             Show version information");
                println!("  -h, --help                Show this help message");
                return Ok(());
            }
            _ => {
                error!("Unknown argument: {}", arg);
                return Err(anyhow::anyhow!("Unknown argument: {}", arg));
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if managed_path.is_some() && managed_check {
            anyhow::bail!("Specify only one of --managed and --managed-check");
        }
        if let Some(control_path) = managed_path.as_deref() {
            if password_file.is_none() || password.is_some() {
                anyhow::bail!("--managed requires --password-file and does not accept --password");
            }
            let metrics_path = metrics_socket
                .as_deref()
                .context("--managed requires --metrics-socket")?;
            if listen_explicit {
                anyhow::bail!("--managed uses the inherited systemd listener; remove --listen");
            }
            if control_path == metrics_path {
                anyhow::bail!("--managed and --metrics-socket must use different paths");
            }
            managed::validate_path(control_path)?;
            managed::validate_path(metrics_path)?;
        }
        if managed_check {
            listen_addr
                .parse::<std::net::SocketAddr>()
                .with_context(|| format!("Invalid listen address {listen_addr}"))?;
        }
    }
    #[cfg(target_os = "linux")]
    let managed_readiness = managed_path.is_some() || managed_check;
    #[cfg(not(target_os = "linux"))]
    let managed_readiness = false;

    // Initialize tracing with configured log level
    tracing_subscriber::fmt()
        .with_ansi(
            std::io::stdout().is_terminal()
                && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty()),
        )
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&log_level)),
        )
        .init();

    let password = resolve_password(password, password_file)?;

    // Load padding scheme if provided
    let padding = if let Some(file_path) = padding_scheme_file {
        let scheme_bytes = std::fs::read(&file_path)
            .with_context(|| format!("Failed to read padding scheme file: {}", file_path))?;
        let factory = PaddingFactory::new(&scheme_bytes)
            .map_err(|e| anyhow::anyhow!("Failed to parse padding scheme: {}", e))?;
        info!("[Server] Loaded padding scheme from: {}", file_path);
        Arc::new(factory)
    } else {
        PaddingFactory::default()
    };

    if !dns_servers.is_empty() {
        set_custom_dns_servers(&dns_servers)
            .await
            .map_err(|err| anyhow::anyhow!("Failed to configure DNS resolver: {}", err))?;
        info!("Custom DNS servers: {}", dns_servers.join(", "));
    }

    info!("{APP_NAME} v{VERSION}");

    // Create TLS acceptor with optional certificate reloading
    let (tls_acceptor_ref, cert_reloader) = match (cert_path.as_deref(), key_path.as_deref()) {
        (Some(cert), Some(key)) => {
            info!("[Server] Loading TLS certificate from {}", cert);

            // Create certificate reloader
            let config = CertReloaderConfig {
                cert_path: PathBuf::from(cert),
                key_path: PathBuf::from(key),
                watch_enabled: watch_cert,
                debounce_ms: 500,
                check_expiry: true,
                expiry_warning_days,
            };

            let reloader = CertReloader::new(config)
                .with_context(|| format!("Failed to load certificate/key: {cert}, {key}"))?;

            // Show certificate info if requested
            if show_cert_info {
                reloader.show_cert_info();
            }

            let acceptor_ref = reloader.get_acceptor_ref();
            (acceptor_ref, Some(Arc::new(reloader)))
        }
        (None, None) => {
            info!("[Server] No certificate provided, generating self-signed certificate");
            let tls_config =
                create_server_config().context("Failed to create TLS server config")?;
            let tls_acceptor = Arc::new(TlsAcceptor::from(tls_config));
            (Arc::new(std::sync::RwLock::new(tls_acceptor)), None)
        }
        _ => {
            anyhow::bail!("Both --cert and --key must be provided together");
        }
    };

    #[cfg(target_os = "linux")]
    if (managed_path.is_some() || managed_check)
        && let Some(reloader) = &cert_reloader
    {
        validate_managed_certificate(reloader, expiry_warning_days)?;
    }

    let mut server_settings_map = StringMap::new();
    if let Some(interval) = idle_session_check_interval {
        server_settings_map.insert("idle_session_check_interval", interval.to_string());
    }
    if let Some(timeout) = idle_session_timeout {
        server_settings_map.insert("idle_session_timeout", timeout.to_string());
    }
    if let Some(min_idle) = min_idle_session {
        server_settings_map.insert("min_idle_session", min_idle.to_string());
    }
    let server_settings = if server_settings_map.is_empty() {
        None
    } else {
        Some(server_settings_map)
    };

    // Create and start server
    let server =
        Server::new_with_reloadable_tls(&password, tls_acceptor_ref, padding, server_settings)
            .with_connection_limits(max_connections, Duration::from_secs(handshake_timeout_secs))?
            .with_udp_init_timeout(Duration::from_secs(udp_init_timeout_secs))
            .with_stream_limits(max_streams_per_session, max_streams)?
            .with_uot_pressure_observation(observe_uot_pressure);

    if let Some(ref reloader) = cert_reloader {
        if watch_cert {
            match reloader.clone().start_watching() {
                Ok(()) => info!("[Server] Certificate file watching enabled"),
                Err(error) => {
                    if managed_readiness {
                        return Err(error.into());
                    }
                    warn!(
                        "[Server] Failed to start certificate file watching: {}",
                        error
                    );
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        reloader
            .clone()
            .start_expiry_checker(Duration::from_secs(3600));
        #[cfg(target_os = "linux")]
        if !managed_check {
            // Expiry checks also cover manually reloaded certificates, even when
            // filesystem watching is disabled.
            reloader
                .clone()
                .start_expiry_checker(Duration::from_secs(3600));
        }
    }

    // Setup SIGHUP signal handler for manual reload (Unix only)
    #[cfg(unix)]
    if let Some(reloader) = cert_reloader.clone() {
        start_certificate_signal_handler(reloader, managed_readiness)?;
    }

    #[cfg(not(unix))]
    if cert_reloader.is_some() {
        info!(
            "[Server] Note: SIGHUP signal reload not available on Windows. Use --watch-cert for automatic reload."
        );
    }

    #[cfg(target_os = "linux")]
    if managed_check {
        info!("Managed server settings and certificate are valid");
        return Ok(());
    }

    #[cfg(unix)]
    let shutdown = {
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        async move {
            tokio::select! {
                _ = terminate.recv() => (),
                _ = interrupt.recv() => (),
            }
        }
    };
    #[cfg(windows)]
    let shutdown = {
        let mut interrupt = tokio::signal::windows::ctrl_c()?;
        async move {
            interrupt.recv().await;
        }
    };
    #[cfg(not(any(unix, windows)))]
    let shutdown = std::future::pending();
    tokio::pin!(shutdown);

    #[cfg(target_os = "linux")]
    if let Some(control_path) = managed_path {
        let listener = managed::activation_listener()?;
        let metrics_path = metrics_socket.context("--managed requires --metrics-socket")?;
        if control_path == metrics_path {
            anyhow::bail!("--managed and --metrics-socket must use different paths");
        }
        let metrics = metrics::MetricsSocket::bind(metrics_path)?;
        let control = managed::ManagedSocket::bind(control_path)?;
        let (transition_tx, transition_rx) = tokio::sync::mpsc::unbounded_channel();
        let serving = server.serve_managed(
            listener,
            transition_rx,
            shutdown,
            Duration::from_secs(drain_timeout_secs),
        );
        return tokio::select! {
            biased;
            result = serving => result.context("Failed to start managed server"),
            never = control.serve(transition_tx, cert_reloader.clone()) => never,
            never = metrics.serve(&server) => never,
        };
    }

    let listener = tokio::select! {
        biased;
        _ = &mut shutdown => return Ok(()),
        result = tokio::net::TcpListener::bind(&listen_addr) => {
            result.with_context(|| format!("Failed to listen on {listen_addr}"))?
        }
    };
    let serving = server.serve_until(listener, shutdown, Duration::from_secs(drain_timeout_secs));
    #[cfg(unix)]
    if let Some(path) = metrics_socket {
        let socket = metrics::MetricsSocket::bind(path)?;
        return tokio::select! {
            biased;
            result = serving => result.context("Failed to start server"),
            never = socket.serve(&server) => never,
        };
    }
    serving.await.context("Failed to start server")?;

    Ok(())
}

fn parse_u64(value: &str, flag: &str) -> Result<u64> {
    let parsed = value
        .parse::<u64>()
        .map_err(|e| anyhow::anyhow!("{} expects a positive integer: {}", flag, e))?;
    if parsed == 0 {
        anyhow::bail!("{} expects a value greater than 0", flag);
    }
    Ok(parsed)
}

#[cfg(unix)]
fn start_certificate_signal_handler(reloader: Arc<CertReloader>, required: bool) -> Result<()> {
    let mut sighup = match signal(SignalKind::hangup()) {
        Ok(signal) => signal,
        Err(error) if required => {
            return Err(error)
                .context("Failed to setup required SIGHUP certificate reload handler");
        }
        Err(error) => {
            warn!("[Server] Failed to setup SIGHUP handler: {}", error);
            return Ok(());
        }
    };
    info!("[Server] SIGHUP handler ready (send SIGHUP to reload certificates)");
    tokio::spawn(async move {
        while sighup.recv().await.is_some() {
            info!("[Server] SIGHUP received, reloading certificates...");
            match reloader.reload_async().await {
                Ok(()) => info!("[Server] Certificate reload successful"),
                Err(error) => error!("[Server] Certificate reload failed: {}", error),
            }
        }
    });
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_managed_certificate(reloader: &CertReloader, warning_days: u64) -> Result<()> {
    let info = reloader
        .get_cert_info()
        .context("Failed to inspect the external TLS certificate")?;
    match info.status(warning_days) {
        CertStatus::Valid | CertStatus::ExpiringWarning(_) => Ok(()),
        CertStatus::Expired => anyhow::bail!("TLS certificate has expired"),
        CertStatus::Invalid(reason) => {
            anyhow::bail!("TLS certificate is not currently valid: {reason}")
        }
    }
}

fn parse_usize(value: &str, flag: &str) -> Result<usize> {
    value
        .parse::<usize>()
        .map_err(|e| anyhow::anyhow!("{} expects a non-negative integer: {}", flag, e))
}

fn parse_dns_entries(value: &str) -> Vec<String> {
    value
        .split([',', ';'])
        .map(|entry| entry.trim())
        .filter(|entry| !entry.is_empty())
        .map(|entry| entry.to_string())
        .collect()
}

fn read_password_file(path: &Path) -> Result<String> {
    let contents = std::fs::read(path)
        .with_context(|| format!("Failed to read password file: {}", path.display()))?;
    let mut password = String::from_utf8(contents)
        .map_err(|_| anyhow::anyhow!("Password file must contain valid UTF-8"))?;
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
    validate_password(password)
}

fn resolve_password(password: Option<String>, password_file: Option<PathBuf>) -> Result<String> {
    match (password, password_file) {
        (Some(_), Some(_)) => anyhow::bail!("Specify only one of --password and --password-file"),
        (Some(password), None) => validate_password(password),
        (None, Some(path)) => read_password_file(&path),
        (None, None) => {
            anyhow::bail!("Password is required (use -p, --password, or --password-file)")
        }
    }
}

fn validate_password(password: String) -> Result<String> {
    if password.is_empty() {
        anyhow::bail!("Password must not be empty");
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn password_file_removes_one_line_ending_and_preserves_spaces() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("password");
        fs::write(&path, b"  secret value  \r\n").unwrap();

        assert_eq!(read_password_file(&path).unwrap(), "  secret value  ");
    }

    #[test]
    fn password_file_removes_only_one_trailing_newline() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("password");
        fs::write(&path, b"secret\n\n").unwrap();

        assert_eq!(read_password_file(&path).unwrap(), "secret\n");
    }

    #[test]
    fn password_file_rejects_empty_and_invalid_utf8_without_disclosing_content() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("password");
        fs::write(&path, b"\r\n").unwrap();
        assert!(
            read_password_file(&path)
                .unwrap_err()
                .to_string()
                .contains("empty")
        );

        fs::write(&path, b"private\xffsecret").unwrap();
        let error = read_password_file(&path).unwrap_err().to_string();
        assert!(error.contains("UTF-8"));
        assert!(!error.contains("private"));
    }

    #[test]
    fn password_sources_are_exclusive_and_empty_passwords_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("password");

        let error = resolve_password(Some("direct".into()), Some(path))
            .unwrap_err()
            .to_string();
        assert!(error.contains("only one"));
        assert!(resolve_password(Some(String::new()), None).is_err());
        assert!(
            resolve_password(None, None)
                .unwrap_err()
                .to_string()
                .contains("required")
        );
    }
}
