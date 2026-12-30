use anyhow::{Context, Result, bail};
use anytls_rs::server::{ManagedPhase, ManagedServerState, ManagedTransition};
use anytls_rs::util::CertReloader;
#[cfg(test)]
use anytls_rs::util::CertReloaderConfig;
use std::fs;
use std::os::fd::FromRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep, timeout};
use tracing::{debug, warn};

const MAX_REQUEST_BYTES: usize = 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(250);
const VERSION: &str = env!("CARGO_PKG_VERSION");

pub(super) fn validate_path(path: &Path) -> Result<()> {
    private_directory(path).map(|_| ())
}

fn private_directory(path: &Path) -> Result<fs::Metadata> {
    let directory = crate::metrics::validate_private_socket_path(path)?;
    if directory.uid() != unsafe { libc::geteuid() } {
        bail!(
            "managed socket directory must be owned by the service user: {}",
            path.parent().unwrap_or(path).display()
        );
    }
    Ok(directory)
}

pub(super) fn activation_listener() -> Result<tokio::net::TcpListener> {
    let expected_pid = std::process::id();
    let listen_pid = std::env::var("LISTEN_PID")
        .context("managed mode requires systemd LISTEN_PID")?
        .parse::<u32>()
        .context("systemd LISTEN_PID must be a process ID")?;
    let listen_fds = std::env::var("LISTEN_FDS")
        .context("managed mode requires systemd LISTEN_FDS")?
        .parse::<usize>()
        .context("systemd LISTEN_FDS must be a descriptor count")?;
    if listen_pid != expected_pid || listen_fds != 1 {
        bail!(
            "managed mode requires LISTEN_PID={expected_pid} and exactly one listening descriptor"
        );
    }

    let fd = 3;
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error())
            .context("systemd listening descriptor 3 is not open");
    }
    if flags & libc::O_NONBLOCK == 0 {
        bail!("systemd listening descriptor 3 must be nonblocking");
    }
    if socket_option(fd, libc::SOL_SOCKET, libc::SO_TYPE)? != libc::SOCK_STREAM
        || socket_option(fd, libc::SOL_SOCKET, libc::SO_ACCEPTCONN)? != 1
    {
        bail!("systemd descriptor 3 must be a listening TCP stream socket");
    }
    if socket_option(fd, libc::SOL_SOCKET, libc::SO_PROTOCOL)? != libc::IPPROTO_TCP {
        bail!("systemd descriptor 3 must use TCP");
    }
    let family = socket_option(fd, libc::SOL_SOCKET, libc::SO_DOMAIN)?;
    if family != libc::AF_INET && family != libc::AF_INET6 {
        bail!("systemd descriptor 3 must use an IPv4 or IPv6 address");
    }

    // PID and descriptor count above establish that systemd passed ownership of
    // fd 3 to this process. Only the managed startup path consumes it, once.
    let listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
    tokio::net::TcpListener::from_std(listener)
        .context("failed to adopt the systemd listening descriptor")
}

fn socket_option(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    name: libc::c_int,
) -> Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to inspect systemd listening socket");
    }
    if length as usize != std::mem::size_of_val(&value) {
        bail!("kernel returned incomplete systemd socket metadata");
    }
    Ok(value)
}

pub(super) struct ManagedSocket {
    path: PathBuf,
    listener: UnixListener,
    device: u64,
    inode: u64,
}

impl ManagedSocket {
    pub(super) fn bind(path: PathBuf) -> Result<Self> {
        let directory = private_directory(&path)?;
        let listener = UnixListener::bind(&path)
            .with_context(|| format!("failed to bind managed control socket {}", path.display()))?;
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to inspect managed socket {}", path.display()))?;
        if !metadata.file_type().is_socket() {
            bail!(
                "managed socket path changed during bind: {}",
                path.display()
            );
        }
        let socket = Self {
            path,
            listener,
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        if metadata.uid() != directory.uid() {
            bail!(
                "service user must own the directory containing {}",
                socket.path.display()
            );
        }
        fs::set_permissions(&socket.path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to restrict access to {}", socket.path.display()))?;
        if !socket.is_own_socket() {
            bail!(
                "managed socket changed during setup: {}",
                socket.path.display()
            );
        }
        Ok(socket)
    }

    pub(super) async fn serve(
        self,
        transitions: mpsc::UnboundedSender<ManagedTransition>,
        cert_reloader: Option<Arc<CertReloader>>,
    ) -> ! {
        let mut state = ControlState::prepared();
        loop {
            match self.listener.accept().await {
                Ok((mut stream, _)) => {
                    if let Err(error) = handle_command(
                        &mut stream,
                        &transitions,
                        &mut state,
                        cert_reloader.as_ref(),
                    )
                    .await
                    {
                        debug!(%error, "managed control request was rejected");
                    }
                }
                Err(error) => {
                    warn!(%error, "failed to accept managed control connection; retrying");
                    sleep(ACCEPT_ERROR_BACKOFF).await;
                }
            }
        }
    }

    fn is_own_socket(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.file_type().is_socket()
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
        })
    }
}

impl Drop for ManagedSocket {
    fn drop(&mut self) {
        if self.is_own_socket()
            && let Err(error) = fs::remove_file(&self.path)
        {
            warn!(path = %self.path.display(), %error, "failed to remove managed control socket");
        }
    }
}

async fn handle_command(
    stream: &mut UnixStream,
    transitions: &mpsc::UnboundedSender<ManagedTransition>,
    state: &mut ControlState,
    cert_reloader: Option<&Arc<CertReloader>>,
) -> Result<()> {
    let uid = stream
        .peer_cred()
        .context("failed to inspect control peer")?
        .uid();
    if !root_peer(uid) {
        bail!("managed control peer is not root");
    }
    let command = read_command(stream).await?;
    let mut next = state.transition(&command)?;
    let reloaded = if command == Command::Reload {
        Some(reload_certificate(cert_reloader).await)
    } else {
        None
    };
    let acknowledge = if next.server_state() != state.server_state() {
        let (observed, observed_rx) = oneshot::channel();
        let (response_finished, response_finished_rx) = oneshot::channel();
        transitions
            .send(ManagedTransition {
                state: next.server_state(),
                observed,
                response_finished: response_finished_rx,
            })
            .map_err(|_| anyhow::anyhow!("managed accept loop is no longer available"))?;
        let observed_state = observed_rx
            .await
            .context("managed accept loop did not acknowledge the transition")?;
        next.retirement_deadline = observed_state.retirement_deadline;
        Some(response_finished)
    } else {
        None
    };
    *state = next;
    let response = state.response(std::process::id(), reloaded);
    let result = timeout(WRITE_TIMEOUT, stream.write_all(response.as_bytes()))
        .await
        .context("timed out writing managed control response")?;
    if let Some(finished) = acknowledge {
        let _ = finished.send(());
    }
    result.context("failed to write managed control response")?;
    Ok(())
}

async fn read_command(stream: &mut UnixStream) -> Result<Command> {
    timeout(REQUEST_TIMEOUT, async {
        let mut bytes = Vec::with_capacity(64);
        loop {
            let mut byte = [0u8; 1];
            if stream.read(&mut byte).await? == 0 {
                bail!("control request ended before its newline");
            }
            bytes.push(byte[0]);
            if bytes.len() > MAX_REQUEST_BYTES {
                bail!("control request exceeds {MAX_REQUEST_BYTES} bytes");
            }
            if byte[0] == b'\n' {
                break;
            }
        }
        parse_command(&bytes)
    })
    .await
    .context("timed out reading managed control request")?
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Command {
    Status,
    Reload,
    Pause(Option<u64>),
    Trial(Option<u64>),
    Activate,
    Resume,
    Retire,
}

fn parse_command(bytes: &[u8]) -> Result<Command> {
    let line = std::str::from_utf8(bytes).context("control request must be UTF-8")?;
    let line = line
        .strip_suffix('\n')
        .context("control request must end with a newline")?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
    match fields.as_slice() {
        ["status"] => Ok(Command::Status),
        ["reload"] => Ok(Command::Reload),
        ["pause", value] => Ok(Command::Pause(parse_timeout(value)?)),
        ["trial", value] => Ok(Command::Trial(parse_timeout(value)?)),
        ["activate"] => Ok(Command::Activate),
        ["resume"] => Ok(Command::Resume),
        ["retire"] => Ok(Command::Retire),
        _ => bail!("invalid managed control command"),
    }
}

fn parse_timeout(value: &str) -> Result<Option<u64>> {
    if value == "infinity" {
        return Ok(None);
    }
    value
        .parse::<u64>()
        .map(Some)
        .context("pause/trial duration must be non-negative seconds or infinity")
}

#[derive(Clone, Debug)]
struct ControlState {
    phase: ManagedPhase,
    timeout_secs: Option<u64>,
    retirement_deadline: Option<Instant>,
}

impl ControlState {
    fn prepared() -> Self {
        Self {
            phase: ManagedPhase::Prepared,
            timeout_secs: None,
            retirement_deadline: None,
        }
    }

    fn server_state(&self) -> ManagedServerState {
        ManagedServerState {
            phase: self.phase,
            retirement_timeout: if self.phase == ManagedPhase::Retired
                && self.retirement_deadline.is_none()
            {
                self.timeout_secs.map(Duration::from_secs)
            } else {
                None
            },
            retirement_deadline: self.retirement_deadline,
        }
    }

    fn transition(&self, command: &Command) -> Result<Self> {
        let mut next = self.clone();
        match command {
            Command::Status => {}
            Command::Reload if self.phase == ManagedPhase::Active => {}
            Command::Trial(timeout_secs)
                if matches!(self.phase, ManagedPhase::Prepared | ManagedPhase::Trial) =>
            {
                next.phase = ManagedPhase::Trial;
                next.timeout_secs = *timeout_secs;
                next.retirement_deadline = None;
            }
            Command::Pause(timeout_secs)
                if matches!(self.phase, ManagedPhase::Active | ManagedPhase::Paused) =>
            {
                next.phase = ManagedPhase::Paused;
                next.timeout_secs = *timeout_secs;
                next.retirement_deadline = None;
            }
            Command::Activate if self.phase == ManagedPhase::Trial => {
                next.phase = ManagedPhase::Active;
                next.timeout_secs = None;
                next.retirement_deadline = None;
            }
            Command::Activate if self.phase == ManagedPhase::Active => {}
            Command::Resume if self.phase == ManagedPhase::Paused => {
                next.phase = ManagedPhase::Active;
                next.timeout_secs = None;
                next.retirement_deadline = None;
            }
            Command::Resume if self.phase == ManagedPhase::Active => {}
            Command::Retire if self.phase == ManagedPhase::Retired => {}
            Command::Retire if matches!(self.phase, ManagedPhase::Paused | ManagedPhase::Trial) => {
                next.phase = ManagedPhase::Retired;
                if let Some(seconds) = self.timeout_secs {
                    Instant::now()
                        .checked_add(Duration::from_secs(seconds))
                        .context("retirement duration exceeds the monotonic clock range")?;
                }
                next.retirement_deadline = None;
            }
            _ => bail!("managed control command is invalid for the current state"),
        }
        Ok(next)
    }

    fn response(&self, pid: u32, reloaded: Option<bool>) -> String {
        let timeout = json_seconds(self.timeout_secs);
        let remaining = if self.phase == ManagedPhase::Retired {
            self.retirement_deadline
                .map(|deadline| deadline.saturating_duration_since(Instant::now()))
                .map(|duration| {
                    duration
                        .as_secs()
                        .saturating_add(u64::from(duration.subsec_nanos() > 0))
                })
        } else {
            None
        };
        let reload_result =
            reloaded.map_or_else(String::new, |reloaded| format!(",\"reloaded\":{reloaded}"));
        format!(
            "{{\"protocol\":1,\"pid\":{pid},\"state\":\"{}\",\"version\":\"{VERSION}\",\"timeout\":{timeout},\"remaining\":{}{reload_result}}}\n",
            state_name(self.phase),
            json_seconds(remaining),
        )
    }
}

async fn reload_certificate(cert_reloader: Option<&Arc<CertReloader>>) -> bool {
    let Some(cert_reloader) = cert_reloader else {
        tracing::error!(
            component = "managed",
            operation = "certificate_reload",
            outcome = "failed",
            cause = "external certificate reload is not configured",
            impact = "the active certificate was retained",
            "Managed certificate reload failed"
        );
        return false;
    };

    match cert_reloader.reload_async().await {
        Ok(()) => true,
        Err(error) => {
            tracing::error!(
                component = "managed",
                operation = "certificate_reload",
                outcome = "failed",
                cause = %error,
                impact = "the active certificate was retained",
                "Managed certificate reload failed"
            );
            false
        }
    }
}

fn json_seconds(seconds: Option<u64>) -> String {
    seconds.map_or_else(|| "null".to_string(), |seconds| seconds.to_string())
}

fn state_name(state: ManagedPhase) -> &'static str {
    match state {
        ManagedPhase::Prepared => "prepared",
        ManagedPhase::Active => "active",
        ManagedPhase::Paused => "paused",
        ManagedPhase::Trial => "trial",
        ManagedPhase::Retired => "retired",
    }
}

fn root_peer(uid: u32) -> bool {
    uid == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_accept_only_one_utf8_line_and_nonnegative_timeout() {
        assert_eq!(parse_command(b"status\n").unwrap(), Command::Status);
        assert_eq!(parse_command(b"reload\n").unwrap(), Command::Reload);
        assert_eq!(
            parse_command(b"pause infinity\r\n").unwrap(),
            Command::Pause(None)
        );
        assert_eq!(
            parse_command(b"trial 0\n").unwrap(),
            Command::Trial(Some(0))
        );
        assert!(parse_command(b"status\nresume\n").is_err());
        assert!(parse_command(b"pause -1\n").is_err());
        assert!(parse_command(b"status\xff\n").is_err());
    }

    #[test]
    fn retirement_keeps_its_first_deadline_and_reports_the_selected_limit() {
        let trial = ControlState::prepared()
            .transition(&Command::Trial(Some(14_400)))
            .unwrap();
        let mut paused = trial.transition(&Command::Retire).unwrap();
        paused.retirement_deadline = Some(Instant::now() + Duration::from_secs(14_400));
        let deadline = paused.retirement_deadline.unwrap();
        let repeated = paused.transition(&Command::Retire).unwrap();
        assert_eq!(repeated.retirement_deadline, Some(deadline));
        assert!(repeated.response(42, None).contains("\"timeout\":14400"));
        assert!(
            repeated
                .response(42, None)
                .contains("\"state\":\"retired\"")
        );
    }

    #[test]
    fn activation_and_resume_clear_the_saved_retirement_choice() {
        let active = ControlState::prepared()
            .transition(&Command::Trial(Some(3600)))
            .unwrap()
            .transition(&Command::Activate)
            .unwrap();
        assert_eq!(active.phase, ManagedPhase::Active);
        assert_eq!(active.timeout_secs, None);

        let paused = active.transition(&Command::Pause(Some(14_400))).unwrap();
        let resumed = paused.transition(&Command::Resume).unwrap();
        assert_eq!(resumed.phase, ManagedPhase::Active);
        assert_eq!(resumed.timeout_secs, None);
        assert!(resumed.transition(&Command::Retire).is_err());
    }

    #[test]
    fn reload_is_allowed_only_for_an_active_instance() {
        let prepared = ControlState::prepared();
        assert!(prepared.transition(&Command::Reload).is_err());

        let trial = prepared.transition(&Command::Trial(None)).unwrap();
        assert!(trial.transition(&Command::Reload).is_err());

        let active = trial.transition(&Command::Activate).unwrap();
        assert_eq!(
            active.transition(&Command::Reload).unwrap().phase,
            ManagedPhase::Active
        );

        let paused = active.transition(&Command::Pause(None)).unwrap();
        assert!(paused.transition(&Command::Reload).is_err());
        assert!(
            paused
                .transition(&Command::Retire)
                .unwrap()
                .transition(&Command::Reload)
                .is_err()
        );
    }

    #[test]
    fn reload_response_adds_only_the_per_request_result() {
        let active = ControlState::prepared()
            .transition(&Command::Trial(None))
            .unwrap()
            .transition(&Command::Activate)
            .unwrap();

        let status = active.response(42, None);
        assert!(status.contains("\"protocol\":1"));
        assert!(status.contains("\"pid\":42"));
        assert!(status.contains("\"version\":\""));
        assert!(status.contains("\"state\":\"active\""));
        assert!(!status.contains("reloaded"));

        let reload = active.response(42, Some(false));
        assert!(reload.contains("\"reloaded\":false"));
        assert!(!reload.contains("reason"));
    }

    #[tokio::test]
    async fn reload_result_reports_mismatched_key_failure_and_later_success() {
        use rcgen::{CertificateParams, KeyPair, date_time_ymd};

        fn certificate_pair() -> (String, String) {
            let year = i32::from(
                jiff::Timestamp::now()
                    .to_zoned_datetime(jiff::tz::TimeZone::UTC)
                    .year(),
            );
            let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
            params.not_before = date_time_ymd(year - 1, 1, 1);
            params.not_after = date_time_ymd(year + 5, 1, 1);
            let key = KeyPair::generate().unwrap();
            let certificate = params.self_signed(&key).unwrap();
            (certificate.pem(), key.serialize_pem())
        }

        let directory = tempfile::tempdir().unwrap();
        let config = CertReloaderConfig {
            cert_path: directory.path().join("cert.pem"),
            key_path: directory.path().join("key.pem"),
            watch_enabled: false,
            ..Default::default()
        };
        let (initial_certificate, initial_key) = certificate_pair();
        fs::write(&config.cert_path, initial_certificate).unwrap();
        fs::write(&config.key_path, initial_key).unwrap();
        let reloader = Arc::new(CertReloader::new(config.clone()).unwrap());
        let original_acceptor = reloader.get_acceptor();

        let (replacement_certificate, replacement_key) = certificate_pair();
        fs::write(&config.cert_path, replacement_certificate).unwrap();
        fs::write(&config.key_path, replacement_key).unwrap();
        let reloaded = reload_certificate(Some(&reloader)).await;
        assert!(reloaded);
        assert!(!Arc::ptr_eq(&original_acceptor, &reloader.get_acceptor()));
        assert_eq!(reloader.get_reload_count(), 1);
        let current_acceptor = reloader.get_acceptor();

        let (failed_certificate, failed_key) = certificate_pair();
        let (_, mismatched_key) = certificate_pair();
        fs::write(&config.cert_path, failed_certificate).unwrap();
        fs::write(&config.key_path, mismatched_key).unwrap();
        let reloaded = reload_certificate(Some(&reloader)).await;
        assert!(!reloaded);
        assert!(Arc::ptr_eq(&current_acceptor, &reloader.get_acceptor()));
        assert_eq!(reloader.get_reload_count(), 1);
        assert!(
            ControlState::prepared()
                .transition(&Command::Trial(None))
                .unwrap()
                .transition(&Command::Activate)
                .unwrap()
                .response(42, Some(reloaded))
                .contains("\"reloaded\":false")
        );

        fs::write(&config.key_path, failed_key).unwrap();
        let reloaded = reload_certificate(Some(&reloader)).await;
        assert!(reloaded);
        assert!(!Arc::ptr_eq(&current_acceptor, &reloader.get_acceptor()));
        assert_eq!(reloader.get_reload_count(), 2);
    }

    #[test]
    fn only_root_peer_credentials_are_authorized() {
        assert!(root_peer(0));
        assert!(!root_peer(1));
    }
}
