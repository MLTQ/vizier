pub mod parse_posix;
pub mod probe_posix;
pub mod probe_windows;
pub mod transport;
pub mod upload;

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

use crate::observation::{Observation, RemoteMeta, WakeObservation};
use crate::observer::{Observer, ObserverConfig, WakeConfig, Waker};
use crate::remote::parse_posix::{
    WatchFileState, extract_native_json, parse_snapshot_probe, parse_wake_probe,
};
use crate::remote::probe_posix::{
    DONE_MARKER_PREFIX, build_oneshot_snapshot_script, build_persistent_snapshot_init_script,
    build_persistent_snapshot_tick_cmd, build_wake_script,
};
use crate::remote::probe_windows::{
    build_windows_snapshot_script, build_windows_wake_script, extract_windows_native_json,
    looks_like_windows_shell_error, parse_windows_snapshot, parse_windows_wake,
};
use crate::remote::transport::{PersistentShell, TransportSpec, shell_quote};
use crate::remote::upload::ensure_remote_binary;

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RemoteMode {
    #[default]
    Auto,
    Probe,
    RemoteVz,
    Upload,
}

impl RemoteMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Probe => "probe",
            Self::RemoteVz => "remote-vz",
            Self::Upload => "upload",
        }
    }
}

impl fmt::Display for RemoteMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct RemoteConfig {
    pub transport: TransportSpec,
    pub mode: RemoteMode,
    pub remote_bin: Option<PathBuf>,
    pub persistent: bool,
}

impl RemoteConfig {
    fn command_timeout(&self) -> Duration {
        Duration::from_secs(self.transport.timeout_secs.saturating_mul(2).max(10))
    }

    fn meta(&self, resolved_mode: &str) -> RemoteMeta {
        RemoteMeta {
            target: self.transport.display_target.clone(),
            transport: self.transport.kind.as_str().to_string(),
            mode: resolved_mode.to_string(),
        }
    }
}

pub fn create_remote_observer(
    observer_config: ObserverConfig,
    remote_config: RemoteConfig,
) -> Box<dyn Observer> {
    Box::new(RemoteObserver {
        observer_config,
        remote_config,
        started_at: Instant::now(),
        shell: None,
        is_windows: false,
        staged_bin: None,
        watch_state: None,
    })
}

pub fn create_remote_waker(wake_config: WakeConfig, remote_config: RemoteConfig) -> Box<dyn Waker> {
    Box::new(RemoteWaker {
        wake_config,
        remote_config,
    })
}

pub struct RemoteWaker {
    wake_config: WakeConfig,
    remote_config: RemoteConfig,
}

impl Waker for RemoteWaker {
    fn wake(&self) -> Result<WakeObservation> {
        let timeout = self.remote_config.command_timeout();

        match self.remote_config.mode {
            RemoteMode::Upload => {
                let remote_bin = ensure_remote_binary(
                    &self.remote_config.transport,
                    self.remote_config.remote_bin.as_deref(),
                    timeout,
                )?;
                let mut cmd = format!("{} --verbose", shell_quote(&remote_bin));
                if self.wake_config.no_public_ip {
                    cmd.push_str(" --no-public-ip");
                }
                cmd.push_str(" wake\n");
                let out = self.remote_config.transport.run_with_stdin(
                    &["sh", "-s"],
                    cmd.as_bytes(),
                    timeout,
                )?;
                if !out.success {
                    bail!(
                        "uploaded vz wake failed on '{}': {}",
                        self.remote_config.transport.display_target,
                        out.stderr.trim()
                    );
                }
                let mut wake: WakeObservation = serde_json::from_str(out.stdout.trim())
                    .context("failed to parse JSON from uploaded vz wake")?;
                wake.remote = Some(self.remote_config.meta("upload"));
                return Ok(wake);
            }
            RemoteMode::RemoteVz => {
                let mut args = vec!["vz", "--verbose"];
                if self.wake_config.no_public_ip {
                    args.push("--no-public-ip");
                }
                args.push("wake");
                let out = self
                    .remote_config
                    .transport
                    .run_with_stdin(&args, &[], timeout)?;
                if !out.success {
                    bail!(
                        "remote vz wake failed on '{}': {}",
                        self.remote_config.transport.display_target,
                        out.stderr.trim()
                    );
                }
                let mut wake: WakeObservation = serde_json::from_str(out.stdout.trim())
                    .context("failed to parse JSON from remote vz wake")?;
                wake.remote = Some(self.remote_config.meta("remote-vz"));
                return Ok(wake);
            }
            RemoteMode::Auto | RemoteMode::Probe => {}
        }

        let try_native = self.remote_config.mode == RemoteMode::Auto;
        let nonce = next_nonce();
        let script = build_wake_script(&nonce, try_native, self.wake_config.no_public_ip);
        let out = self.remote_config.transport.run_with_stdin(
            &["sh", "-s"],
            script.as_bytes(),
            timeout,
        )?;

        if looks_like_windows_shell_error(&out) {
            return self.wake_windows(try_native, timeout);
        }

        if let Some(native_json) = extract_native_json(&out.stdout, &nonce)
            && let Ok(mut wake) = serde_json::from_str::<WakeObservation>(&native_json)
        {
            wake.remote = Some(self.remote_config.meta("remote-vz"));
            return Ok(wake);
        }

        if !out.success && !out.stdout.contains(&format!("===VZ_SEC:{nonce}:META===")) {
            bail!(
                "remote wake failed on '{}': {}",
                self.remote_config.transport.display_target,
                non_empty_err(&out.stderr, &out.stdout)
            );
        }

        let mut wake = parse_wake_probe(&out.stdout, &nonce, self.wake_config.no_public_ip)?;
        wake.remote = Some(self.remote_config.meta("probe"));
        Ok(wake)
    }
}

impl RemoteWaker {
    fn wake_windows(&self, try_native: bool, timeout: Duration) -> Result<WakeObservation> {
        let nonce = next_nonce();
        let script = build_windows_wake_script(&nonce, try_native, self.wake_config.no_public_ip);
        let out = self.remote_config.transport.run_with_stdin(
            &[
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "-",
            ],
            script.as_bytes(),
            timeout,
        )?;

        if let Some(native_json) = extract_windows_native_json(&out.stdout, &nonce)
            && let Ok(mut wake) = serde_json::from_str::<WakeObservation>(&native_json)
        {
            wake.remote = Some(self.remote_config.meta("remote-vz"));
            return Ok(wake);
        }

        if !out.success && !out.stdout.contains(&format!("===VZ_WIN_JSON:{nonce}===")) {
            bail!(
                "remote Windows wake failed on '{}': {}",
                self.remote_config.transport.display_target,
                non_empty_err(&out.stderr, &out.stdout)
            );
        }

        let mut wake = parse_windows_wake(&out.stdout, &nonce, self.wake_config.no_public_ip)?;
        wake.remote = Some(self.remote_config.meta("probe-windows"));
        Ok(wake)
    }
}

pub struct RemoteObserver {
    observer_config: ObserverConfig,
    remote_config: RemoteConfig,
    started_at: Instant,
    shell: Option<PersistentShell>,
    is_windows: bool,
    staged_bin: Option<String>,
    watch_state: Option<WatchFileState>,
}

impl Observer for RemoteObserver {
    fn snapshot(&mut self) -> Result<Observation> {
        let timeout = self.remote_config.command_timeout();
        let monotonic_ms = self.started_at.elapsed().as_millis() as u64;
        let watch_path_str = self
            .observer_config
            .watch_path
            .as_ref()
            .map(|p| p.display().to_string());

        match self.remote_config.mode {
            RemoteMode::Upload => {
                let remote_bin = match &self.staged_bin {
                    Some(bin) => bin.clone(),
                    None => {
                        let bin = ensure_remote_binary(
                            &self.remote_config.transport,
                            self.remote_config.remote_bin.as_deref(),
                            timeout,
                        )?;
                        self.staged_bin = Some(bin.clone());
                        bin
                    }
                };
                let mut cmd = shell_quote(&remote_bin);
                if self.observer_config.all_connections {
                    cmd.push_str(" --all-connections");
                }
                if let Some(wp) = &watch_path_str {
                    cmd.push_str(" --watch-path ");
                    cmd.push_str(&shell_quote(wp));
                }
                cmd.push_str(" snapshot\n");
                let out = self.remote_config.transport.run_with_stdin(
                    &["sh", "-s"],
                    cmd.as_bytes(),
                    timeout,
                )?;
                if !out.success {
                    bail!(
                        "uploaded vz snapshot failed on '{}': {}",
                        self.remote_config.transport.display_target,
                        out.stderr.trim()
                    );
                }
                let mut obs: Observation = serde_json::from_str(out.stdout.trim())
                    .context("failed to parse JSON from uploaded vz snapshot")?;
                obs.monotonic_ms = monotonic_ms;
                obs.remote = Some(self.remote_config.meta("upload"));
                return Ok(obs);
            }
            RemoteMode::RemoteVz => {
                let mut args: Vec<String> = vec!["vz".to_string()];
                if self.observer_config.all_connections {
                    args.push("--all-connections".to_string());
                }
                if let Some(wp) = &watch_path_str {
                    args.push("--watch-path".to_string());
                    args.push(wp.clone());
                }
                args.push("snapshot".to_string());
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let out = self
                    .remote_config
                    .transport
                    .run_with_stdin(&arg_refs, &[], timeout)?;
                if !out.success {
                    bail!(
                        "remote vz snapshot failed on '{}': {}",
                        self.remote_config.transport.display_target,
                        out.stderr.trim()
                    );
                }
                let mut obs: Observation = serde_json::from_str(out.stdout.trim())
                    .context("failed to parse JSON from remote vz snapshot")?;
                obs.monotonic_ms = monotonic_ms;
                obs.remote = Some(self.remote_config.meta("remote-vz"));
                return Ok(obs);
            }
            RemoteMode::Auto | RemoteMode::Probe => {}
        }

        let try_native = self.remote_config.mode == RemoteMode::Auto;

        if self.is_windows {
            return self.snapshot_windows(try_native, monotonic_ms, timeout);
        }

        if self.remote_config.persistent {
            return self.snapshot_persistent_posix(
                try_native,
                monotonic_ms,
                watch_path_str.as_deref(),
                timeout,
            );
        }

        let nonce = next_nonce();
        let script = build_oneshot_snapshot_script(
            &nonce,
            try_native,
            self.observer_config.all_connections,
            watch_path_str.as_deref(),
        );
        let out = self.remote_config.transport.run_with_stdin(
            &["sh", "-s"],
            script.as_bytes(),
            timeout,
        )?;

        if looks_like_windows_shell_error(&out) {
            self.is_windows = true;
            return self.snapshot_windows(try_native, monotonic_ms, timeout);
        }

        if let Some(native_json) = extract_native_json(&out.stdout, &nonce)
            && let Ok(mut obs) = serde_json::from_str::<Observation>(&native_json)
        {
            obs.monotonic_ms = monotonic_ms;
            obs.remote = Some(self.remote_config.meta("remote-vz"));
            return Ok(obs);
        }

        if !out.success && !out.stdout.contains(&format!("===VZ_SEC:{nonce}:META===")) {
            bail!(
                "remote snapshot failed on '{}': {}",
                self.remote_config.transport.display_target,
                non_empty_err(&out.stderr, &out.stdout)
            );
        }

        let (mut obs, next_watch) = parse_snapshot_probe(
            &out.stdout,
            &nonce,
            monotonic_ms,
            self.observer_config.all_connections,
            self.watch_state.as_ref(),
        )?;
        self.watch_state = next_watch;
        obs.remote = Some(self.remote_config.meta("probe"));
        Ok(obs)
    }
}

impl RemoteObserver {
    fn snapshot_persistent_posix(
        &mut self,
        try_native: bool,
        monotonic_ms: u64,
        watch_path: Option<&str>,
        timeout: Duration,
    ) -> Result<Observation> {
        if self.shell.is_none() {
            let mut sh = self
                .remote_config
                .transport
                .spawn_persistent_shell(&["sh", "-s"])?;
            sh.write_script(&build_persistent_snapshot_init_script())?;
            self.shell = Some(sh);
        }

        let nonce = next_nonce();
        let tick_cmd = build_persistent_snapshot_tick_cmd(
            &nonce,
            try_native,
            self.observer_config.all_connections,
            watch_path,
        );
        let sentinel = format!("{DONE_MARKER_PREFIX}{nonce}===");

        let raw = match self
            .shell
            .as_mut()
            .unwrap()
            .exec_until_sentinel(&tick_cmd, &sentinel)
        {
            Ok(raw) => raw,
            Err(err) => {
                // Check if remote was actually Windows OpenSSH (no `sh`).
                let stderr = self
                    .shell
                    .as_ref()
                    .map(PersistentShell::recent_stderr)
                    .unwrap_or_default();
                self.shell = None;
                let probe_err = crate::remote::transport::CommandOutput {
                    status_code: None,
                    success: false,
                    stdout: String::new(),
                    stderr,
                };
                if looks_like_windows_shell_error(&probe_err) {
                    self.is_windows = true;
                    return self.snapshot_windows(try_native, monotonic_ms, timeout);
                }
                return Err(err);
            }
        };

        if let Some(native_json) = extract_native_json(&raw, &nonce)
            && let Ok(mut obs) = serde_json::from_str::<Observation>(&native_json)
        {
            obs.monotonic_ms = monotonic_ms;
            obs.remote = Some(self.remote_config.meta("remote-vz"));
            return Ok(obs);
        }

        let (mut obs, next_watch) = parse_snapshot_probe(
            &raw,
            &nonce,
            monotonic_ms,
            self.observer_config.all_connections,
            self.watch_state.as_ref(),
        )?;
        self.watch_state = next_watch;
        obs.remote = Some(self.remote_config.meta("probe"));
        Ok(obs)
    }

    fn snapshot_windows(
        &self,
        try_native: bool,
        monotonic_ms: u64,
        timeout: Duration,
    ) -> Result<Observation> {
        let nonce = next_nonce();
        let script =
            build_windows_snapshot_script(&nonce, try_native, self.observer_config.all_connections);
        let out = self.remote_config.transport.run_with_stdin(
            &[
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "-",
            ],
            script.as_bytes(),
            timeout,
        )?;

        if let Some(native_json) = extract_windows_native_json(&out.stdout, &nonce)
            && let Ok(mut obs) = serde_json::from_str::<Observation>(&native_json)
        {
            obs.monotonic_ms = monotonic_ms;
            obs.remote = Some(self.remote_config.meta("remote-vz"));
            return Ok(obs);
        }

        if !out.success && !out.stdout.contains(&format!("===VZ_WIN_JSON:{nonce}===")) {
            bail!(
                "remote Windows snapshot failed on '{}': {}",
                self.remote_config.transport.display_target,
                non_empty_err(&out.stderr, &out.stdout)
            );
        }

        let mut obs = parse_windows_snapshot(
            &out.stdout,
            &nonce,
            monotonic_ms,
            self.observer_config.all_connections,
        )?;
        obs.remote = Some(self.remote_config.meta("probe-windows"));
        Ok(obs)
    }
}

fn next_nonce() -> String {
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{}_{}_{}", std::process::id(), nanos, seq)
}

fn non_empty_err(stderr: &str, stdout: &str) -> String {
    let err = stderr.trim();
    if !err.is_empty() {
        return err.to_string();
    }
    let out = stdout.trim();
    if !out.is_empty() {
        return out.lines().take(5).collect::<Vec<_>>().join(" | ");
    }
    "transport exited with non-zero status and no output".to_string()
}
