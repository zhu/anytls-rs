use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{sleep, timeout};
use tracing::{debug, warn};

const DEFAULT_SOCKET: &str = "/run/anytls/metrics.sock";
const MAX_RESPONSE_BYTES: usize = 16 * 1024;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(2);
const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(250);

pub(super) async fn query(args: impl Iterator<Item = String>) -> Result<()> {
    let mut args = args.peekable();
    let uot_only = args.next_if(|arg| arg == "uot").is_some();
    let mut path = PathBuf::from(DEFAULT_SOCKET);
    let mut prometheus = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                path = PathBuf::from(args.next().context("Expected path after --socket")?)
            }
            "--format" => {
                prometheus = match args.next().as_deref() {
                    Some("text") => false,
                    Some("prometheus") => true,
                    _ => bail!("Expected text or prometheus after --format"),
                };
            }
            "-h" | "--help" => {
                println!(
                    "Usage: anytls-server metric [uot] [--socket PATH] [--format text|prometheus]"
                );
                println!("Query the local read-only metrics socket (default: {DEFAULT_SOCKET}).");
                return Ok(());
            }
            _ => bail!("Unknown metric argument: {arg}"),
        }
    }

    let mut response = String::new();
    timeout(CLIENT_TIMEOUT, async {
        UnixStream::connect(&path)
            .await?
            .take((MAX_RESPONSE_BYTES + 1) as u64)
            .read_to_string(&mut response)
            .await
    })
    .await
    .context("Timed out querying metrics")?
    .with_context(|| format!("Failed to query metrics socket {}", path.display()))?;
    if response.len() > MAX_RESPONSE_BYTES {
        bail!("Metrics response exceeds {MAX_RESPONSE_BYTES} bytes");
    }

    let metrics = decode_snapshot(&response)?;
    for (name, value) in metrics {
        if uot_only && !name.starts_with("uot_") {
            continue;
        }
        if prometheus {
            println!("anytls_{name} {value}");
        } else {
            println!("{name:<36} {value}");
        }
    }
    Ok(())
}

// The last blank line distinguishes a complete snapshot from an interrupted
// write, including when the peer disconnects exactly at a line boundary.
fn encode_snapshot(metrics: BTreeMap<&str, u64>) -> String {
    use std::fmt::Write;
    let mut output = String::new();
    for (name, value) in metrics {
        writeln!(output, "{name} {value}").unwrap();
    }
    output.push('\n');
    output
}

fn decode_snapshot(response: &str) -> Result<BTreeMap<&str, u64>> {
    let snapshot = response
        .strip_suffix("\n\n")
        .context("Incomplete metrics snapshot")?;
    let mut metrics = BTreeMap::new();
    for line in snapshot.lines() {
        let (name, value) = line.split_once(' ').context("Malformed metrics snapshot")?;
        if !name.starts_with(|c: char| c.is_ascii_lowercase())
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            bail!("Invalid metric name");
        }
        let value = value.parse::<u64>().context("Invalid metric value")?;
        if metrics.insert(name, value).is_some() {
            bail!("Duplicate metric name");
        }
    }
    if metrics.is_empty() {
        bail!("Empty metrics snapshot");
    }
    Ok(metrics)
}

/// A read-only metrics endpoint bound inside a dedicated service-owned 0700
/// directory, such as `/run/anytls`. The parent must be trusted and private.
pub(super) struct MetricsSocket {
    path: PathBuf,
    listener: UnixListener,
    device: u64,
    inode: u64,
}

impl MetricsSocket {
    pub(super) fn bind(path: PathBuf) -> Result<Self> {
        let directory = validate_private_socket_path(&path)?;

        let listener = UnixListener::bind(&path)
            .with_context(|| format!("failed to bind metrics socket {}", path.display()))?;
        let metadata = fs::symlink_metadata(&path).with_context(|| {
            format!("failed to inspect bound metrics socket {}", path.display())
        })?;
        if !metadata.file_type().is_socket() {
            bail!(
                "metrics socket path changed during bind: {}",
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
                "Service user must own the directory containing {}",
                socket.path.display()
            );
        }
        fs::set_permissions(&socket.path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to restrict access to {}", socket.path.display()))?;
        if !socket.is_own_socket() {
            bail!(
                "Metrics socket changed during setup: {}",
                socket.path.display()
            );
        }
        Ok(socket)
    }

    pub(super) async fn serve(&self, server: &anytls_rs::server::Server) -> ! {
        loop {
            match self.listener.accept().await {
                Ok((stream, _)) => {
                    if let Err(error) = self.send_snapshot(stream, server).await {
                        debug!(%error, "metrics client disconnected before receiving snapshot");
                    }
                }
                Err(error) => {
                    warn!(%error, "failed to accept metrics client; retrying");
                    sleep(ACCEPT_ERROR_BACKOFF).await;
                }
            }
        }
    }

    async fn send_snapshot(
        &self,
        mut stream: UnixStream,
        server: &anytls_rs::server::Server,
    ) -> Result<()> {
        let response = encode_snapshot(server.metrics());
        if response.len() > MAX_RESPONSE_BYTES {
            bail!("metrics snapshot exceeds {MAX_RESPONSE_BYTES} bytes");
        }

        timeout(WRITE_TIMEOUT, stream.write_all(response.as_bytes()))
            .await
            .context("timed out writing metrics snapshot")??;
        Ok(())
    }

    fn is_own_socket(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.file_type().is_socket()
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
        })
    }
}

pub(super) fn validate_private_socket_path(path: &Path) -> Result<fs::Metadata> {
    if !path.is_absolute() {
        bail!("socket path must be absolute: {}", path.display());
    }
    let parent = path.parent().context("Expected a socket filename")?;
    let directory = fs::symlink_metadata(parent)
        .with_context(|| format!("Failed to inspect socket directory {}", parent.display()))?;
    if !directory.is_dir() || directory.mode() & 0o7777 != 0o700 {
        bail!(
            "Socket requires a private 0700 directory: {}",
            parent.display()
        );
    }
    Ok(directory)
}

impl Drop for MetricsSocket {
    fn drop(&mut self) {
        if !self.is_own_socket() {
            return;
        }
        if let Err(error) = fs::remove_file(&self.path) {
            warn!(path = %self.path.display(), %error, "failed to remove metrics socket");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_must_be_complete_and_unambiguous() {
        let metrics = BTreeMap::from([("max_streams", 11), ("uot_initializing", 0)]);
        let data = encode_snapshot(metrics.clone());
        assert_eq!(decode_snapshot(&data).unwrap(), metrics);
        assert!(decode_snapshot("max_streams 11\n").is_err());
        assert!(decode_snapshot("bad-key 1\n\n").is_err());
        assert!(decode_snapshot("streams_active 1\nstreams_active 2\n\n").is_err());
        assert!(decode_snapshot("streams_active 1 extra\n\n").is_err());
    }

    #[tokio::test]
    async fn requires_private_directory_and_preserves_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metrics.sock");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(MetricsSocket::bind(path.clone()).is_err());
        assert!(!path.exists());

        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let socket = MetricsSocket::bind(path.clone()).unwrap();
        fs::remove_file(&path).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();
        drop(socket);
        assert!(path.exists());
        drop(replacement);
    }
}
