use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

fn bin() -> PathBuf {
    if let Some(path) = option_env!("CARGO_BIN_EXE_vz") {
        return PathBuf::from(path);
    }

    let mut path = std::env::current_exe().expect("current exe path should be available");
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    path.push("vz");

    path
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("vz-test-{label}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("temp dir should be creatable");
    dir
}

#[test]
fn remote_probe_wake_emits_valid_wake_with_remote_meta() {
    let output = Command::new(bin())
        .args([
            "--exec",
            "env",
            "--remote-mode",
            "probe",
            "--no-public-ip",
            "wake",
        ])
        .output()
        .expect("remote probe wake should succeed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be valid json");
    assert_eq!(value.get("schema_version").and_then(Value::as_u64), Some(1));
    assert_eq!(
        value
            .get("remote")
            .and_then(|r| r.get("mode"))
            .and_then(Value::as_str),
        Some("probe")
    );
    assert_eq!(
        value
            .get("remote")
            .and_then(|r| r.get("transport"))
            .and_then(Value::as_str),
        Some("cmd")
    );
    assert!(
        value
            .get("resources")
            .and_then(|r| r.get("cpu_cores"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
            >= 1
    );
    assert!(
        value
            .get("network_identity")
            .and_then(|n| n.get("public_ip"))
            .is_none()
    );
}

#[test]
fn remote_probe_default_command_is_pretty_and_tagged() {
    let output = Command::new(bin())
        .args(["--exec", "env", "--remote-mode", "probe"])
        .output()
        .expect("remote default snapshot should succeed");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout.clone()).expect("stdout should be utf8");
    assert!(stdout.contains("\n  \"schema_version\""));

    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be json");
    assert_eq!(
        value
            .get("remote")
            .and_then(|r| r.get("mode"))
            .and_then(Value::as_str),
        Some("probe")
    );
}

#[test]
fn remote_auto_mode_prefers_remote_vz_when_in_path_and_falls_back_to_probe() {
    let vz_path = bin();
    let vz_dir = vz_path.parent().expect("vz binary should have parent dir");
    let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());

    // With vz on PATH: auto should use remote-vz fast path
    let exec_with_vz = format!("env PATH='{}:{sys_path}'", vz_dir.display());
    let output_native = Command::new(&vz_path)
        .args([
            "--exec",
            &exec_with_vz,
            "--remote-mode",
            "auto",
            "--watch-path",
            "/tmp",
            "snapshot",
        ])
        .output()
        .expect("remote auto with vz on PATH should succeed");

    assert!(
        output_native.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output_native.stderr)
    );
    let native_json: Value =
        serde_json::from_slice(&output_native.stdout).expect("stdout should be valid json");
    assert_eq!(
        native_json
            .get("remote")
            .and_then(|r| r.get("mode"))
            .and_then(Value::as_str),
        Some("remote-vz")
    );

    // With minimal PATH lacking vz: auto should fall back to agentless probe
    let empty_bin_dir = unique_temp_dir("empty-path");
    let exec_no_vz = format!("env PATH='{}:/usr/bin:/bin'", empty_bin_dir.display());
    let has_system_vz = PathBuf::from("/usr/bin/vz").exists() || PathBuf::from("/bin/vz").exists();
    if !has_system_vz {
        let output_probe = Command::new(&vz_path)
            .args([
                "--exec",
                &exec_no_vz,
                "--remote-mode",
                "auto",
                "--watch-path",
                "/tmp",
                "snapshot",
            ])
            .output()
            .expect("remote auto without vz should succeed via probe");

        assert!(
            output_probe.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&output_probe.stderr)
        );
        let probe_json: Value =
            serde_json::from_slice(&output_probe.stdout).expect("stdout should be valid json");
        assert_eq!(
            probe_json
                .get("remote")
                .and_then(|r| r.get("mode"))
                .and_then(Value::as_str),
            Some("probe")
        );
    }
    let _ = fs::remove_dir_all(&empty_bin_dir);
}

#[test]
fn remote_watch_diff_uses_persistent_shell_and_detects_fs_events() {
    let watch_dir = unique_temp_dir("watch");
    let watch_str = watch_dir.display().to_string();

    let mut child = Command::new(bin())
        .args([
            "--exec",
            "env",
            "--remote-mode",
            "probe",
            "--watch-path",
            &watch_str,
            "watch",
            "--diff",
            "--interval",
            "120",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("remote watch should start");

    let stdout = child.stdout.take().expect("stdout should be piped");
    let mut reader = BufReader::new(stdout);

    let mut line1 = String::new();
    reader
        .read_line(&mut line1)
        .expect("first line should be readable");

    // Create a file in the watched directory between tick 1 and tick 2
    let new_file = watch_dir.join("hello.txt");
    fs::write(&new_file, b"homelab").expect("should write test file");

    let mut line2 = String::new();
    reader
        .read_line(&mut line2)
        .expect("second line should be readable");

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&watch_dir);

    let snap: Value = serde_json::from_str(line1.trim()).expect("first line should be json");
    let patch: Value = serde_json::from_str(line2.trim()).expect("second line should be json");

    assert_eq!(snap.get("schema_version").and_then(Value::as_u64), Some(1));
    assert_eq!(
        snap.get("remote")
            .and_then(|r| r.get("mode"))
            .and_then(Value::as_str),
        Some("probe")
    );
    let ops = patch
        .get("patch")
        .and_then(Value::as_array)
        .expect("second line should have patch array");
    assert!(!ops.is_empty());
    let patch_text = line2;
    assert!(
        patch_text.contains("hello.txt") && patch_text.contains("Create"),
        "expected fs_events Create diff for hello.txt, got: {patch_text}"
    );
}

#[test]
fn remote_upload_mode_stages_and_caches_binary() {
    let fake_home = unique_temp_dir("upload-home");
    let vz_path = bin();
    let exec_cmd = format!("env HOME='{}' XDG_CACHE_HOME=''", fake_home.display());

    // First run: stages binary into fake_home/.cache/vz/
    let first = Command::new(&vz_path)
        .args([
            "--exec",
            &exec_cmd,
            "--remote-mode",
            "upload",
            "--remote-bin",
            vz_path.to_str().unwrap(),
            "--watch-path",
            "/tmp",
            "snapshot",
        ])
        .output()
        .expect("first upload snapshot should run");

    assert!(
        first.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let json1: Value = serde_json::from_slice(&first.stdout).expect("stdout should be json");
    assert_eq!(
        json1
            .get("remote")
            .and_then(|r| r.get("mode"))
            .and_then(Value::as_str),
        Some("upload")
    );

    // Verify staged binary exists in cache
    let cache_dir = fake_home.join(".cache").join("vz");
    let staged_count = fs::read_dir(&cache_dir)
        .expect("cache dir should exist")
        .flatten()
        .count();
    assert_eq!(staged_count, 1);

    // Second run: hits staged cache
    let second = Command::new(&vz_path)
        .args([
            "--exec",
            &exec_cmd,
            "--remote-mode",
            "upload",
            "--remote-bin",
            vz_path.to_str().unwrap(),
            "--watch-path",
            "/tmp",
            "snapshot",
        ])
        .output()
        .expect("second upload snapshot should run");
    assert!(second.status.success());

    let _ = fs::remove_dir_all(&fake_home);
}

#[test]
fn target_and_exec_together_fail_cleanly() {
    let output = Command::new(bin())
        .args(["--target", "pi", "--exec", "env", "snapshot"])
        .output()
        .expect("command should run");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be used together"));
}
