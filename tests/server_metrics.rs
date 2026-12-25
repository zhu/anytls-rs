//! Exercise the installed CLI contract, including shutdown through the OS.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const SERVER: &str = env!("CARGO_BIN_EXE_anytls-server");

fn start(path: &Path) -> Child {
    Command::new(SERVER)
        .args(["-l", "127.0.0.1:0", "-p", "test", "--metrics-socket"])
        .arg(path)
        .args(["--max-streams", "11", "--max-streams-per-session", "3"])
        .env("RUST_LOG", "warn,anytls_metrics=info")
        .env_remove("NO_COLOR")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn finish(mut process: Child) -> Output {
    let deadline = Instant::now() + Duration::from_secs(10);
    while process.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = process.kill();
            let _ = process.wait();
            panic!("server did not exit");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    process.wait_with_output().unwrap()
}

fn query(path: &Path, args: &[&str]) -> String {
    let result = Command::new(SERVER)
        .arg("metric")
        .args(args)
        .arg("--socket")
        .arg(path)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

#[test]
fn local_metrics_and_shutdown_summary_work_without_detailed_sampling() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("metrics.sock");
    let mut process = start(&path);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !path.exists() {
        assert!(
            process.try_wait().unwrap().is_none(),
            "server exited during startup"
        );
        if Instant::now() >= deadline {
            let _ = process.kill();
            let output = finish(process);
            panic!("socket startup timed out: {output:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = std::panic::catch_unwind(|| {
        let metrics = query(&path, &["--format", "prometheus"]);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            metrics.lines().any(|line| line == "anytls_max_streams 11"),
            "{metrics}"
        );
        assert!(metrics.lines().any(|line| line == "anytls_streams_total 0"));
        let uot = query(&path, &["uot", "--format", "prometheus"]);
        assert!(
            uot.lines()
                .any(|line| line == "anytls_uot_observation_enabled 0"),
            "{uot}"
        );
        assert!(!uot.contains("anytls_connections_total"));
        assert!(!query(&path, &[]).is_empty());
    });
    Command::new("kill")
        .args(["-TERM", &process.id().to_string()])
        .status()
        .unwrap();
    let result = finish(process);
    output.unwrap();
    assert!(result.status.success());
    assert!(!path.exists());
    let log = String::from_utf8(result.stdout).unwrap();
    assert_eq!(log.matches("Server metrics final").count(), 1, "{log}");
    assert!(log.contains("forced_shutdown=false"), "{log}");
}

#[test]
fn startup_preserves_an_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("metrics.sock");
    fs::write(&path, "keep").unwrap();
    let output = finish(start(&path));
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(path.to_str().unwrap()),
        "{output:?}"
    );
    assert_eq!(fs::read_to_string(path).unwrap(), "keep");
}
