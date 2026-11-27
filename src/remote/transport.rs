use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Ssh,
    Tailscale,
    Docker,
    Podman,
    Kubectl,
    Adb,
    Cmd,
}

impl TransportKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Tailscale => "tailscale",
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Kubectl => "kubectl",
            Self::Adb => "adb",
            Self::Cmd => "cmd",
        }
    }
}

impl fmt::Display for TransportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct TransportSpec {
    pub kind: TransportKind,
    pub destination: String,
    pub port: Option<u16>,
    pub ssh_options: Vec<String>,
    pub timeout_secs: u64,
    pub display_target: String,
}

#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub status_code: Option<i32>,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

impl TransportSpec {
    pub fn parse(
        target: &str,
        explicit_kind: Option<TransportKind>,
        ssh_options: Vec<String>,
        timeout_secs: u64,
    ) -> Result<Self> {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            bail!("remote target cannot be empty");
        }

        let (inferred_kind, rest) = split_scheme(trimmed);
        let kind = explicit_kind.unwrap_or(inferred_kind.unwrap_or(TransportKind::Ssh));

        let raw_dest = if kind == TransportKind::Cmd {
            if inferred_kind == Some(TransportKind::Cmd) {
                rest
            } else {
                trimmed
            }
        } else if inferred_kind.is_some() {
            rest
        } else {
            trimmed
        };

        let (destination, port) =
            if kind == TransportKind::Ssh && inferred_kind == Some(TransportKind::Ssh) {
                parse_ssh_uri_dest(raw_dest)
            } else {
                (raw_dest.to_string(), None)
            };

        if destination.is_empty() && kind != TransportKind::Adb {
            bail!("remote target destination cannot be empty: '{trimmed}'");
        }

        Ok(Self {
            kind,
            destination,
            port,
            ssh_options,
            timeout_secs: timeout_secs.max(1),
            display_target: trimmed.to_string(),
        })
    }

    pub fn build_command(&self, remote_argv: &[&str]) -> Command {
        match self.kind {
            TransportKind::Ssh => {
                let mut cmd = Command::new("ssh");
                cmd.arg("-T")
                    .args(["-o", "BatchMode=yes"])
                    .args(["-o", &format!("ConnectTimeout={}", self.timeout_secs)])
                    .args(["-o", "ServerAliveInterval=10"])
                    .args(["-o", "ServerAliveCountMax=3"]);

                if let Some(port) = self.port {
                    cmd.args(["-p", &port.to_string()]);
                }

                for opt in &self.ssh_options {
                    cmd.args(["-o", opt]);
                }

                cmd.arg(&self.destination);
                if !remote_argv.is_empty() {
                    cmd.arg("--");
                    cmd.arg(join_remote_command(remote_argv));
                }
                cmd
            }
            TransportKind::Tailscale => {
                let mut cmd = Command::new("tailscale");
                cmd.arg("ssh").arg(&self.destination);
                if !remote_argv.is_empty() {
                    cmd.arg(join_remote_command(remote_argv));
                }
                cmd
            }
            TransportKind::Docker => {
                let mut cmd = Command::new("docker");
                cmd.args(["exec", "-i", &self.destination]);
                cmd.args(remote_argv);
                cmd
            }
            TransportKind::Podman => {
                let mut cmd = Command::new("podman");
                cmd.args(["exec", "-i", &self.destination]);
                cmd.args(remote_argv);
                cmd
            }
            TransportKind::Kubectl => {
                let mut cmd = Command::new("kubectl");
                cmd.args(["exec", "-i"]);
                let parts: Vec<&str> = self.destination.split('/').collect();
                match parts.as_slice() {
                    [pod] => {
                        cmd.arg(pod);
                    }
                    [ns, pod] => {
                        cmd.args(["-n", ns, pod]);
                    }
                    [ns, pod, container, ..] => {
                        cmd.args(["-n", ns, pod, "-c", container]);
                    }
                    _ => {
                        cmd.arg(&self.destination);
                    }
                }
                cmd.arg("--");
                cmd.args(remote_argv);
                cmd
            }
            TransportKind::Adb => {
                let mut cmd = Command::new("adb");
                if !self.destination.is_empty() {
                    cmd.args(["-s", &self.destination]);
                }
                cmd.arg("shell");
                if !remote_argv.is_empty() {
                    cmd.arg(join_remote_command(remote_argv));
                }
                cmd
            }
            TransportKind::Cmd => {
                let mut full = self.destination.clone();
                for arg in remote_argv {
                    full.push(' ');
                    full.push_str(&shell_quote(arg));
                }

                #[cfg(windows)]
                let mut cmd = {
                    let mut c = Command::new("cmd");
                    c.args(["/C", &full]);
                    c
                };

                #[cfg(not(windows))]
                let cmd = {
                    let mut c = Command::new("sh");
                    c.args(["-c", &full]);
                    c
                };

                cmd
            }
        }
    }

    pub fn run_with_stdin(
        &self,
        remote_argv: &[&str],
        stdin_data: &[u8],
        command_timeout: Duration,
    ) -> Result<CommandOutput> {
        let mut cmd = self.build_command(remote_argv);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().with_context(|| {
            format!(
                "failed to spawn {} transport for '{}'",
                self.kind, self.display_target
            )
        })?;

        let mut stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let payload = stdin_data.to_vec();
        let writer_handle = thread::spawn(move || {
            if let Some(mut pipe) = stdin.take() {
                let _ = pipe.write_all(&payload);
                let _ = pipe.flush();
            }
        });

        let stdout_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stdout {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });

        let stderr_handle = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stderr {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });

        let deadline = Instant::now() + command_timeout;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = writer_handle.join();
                let _ = stdout_handle.join();
                let err_bytes = stderr_handle.join().unwrap_or_default();
                let err_text = String::from_utf8_lossy(&err_bytes).trim().to_string();
                bail!(
                    "remote command timed out after {}s on '{}'{}",
                    command_timeout.as_secs(),
                    self.display_target,
                    if err_text.is_empty() {
                        String::new()
                    } else {
                        format!(": {err_text}")
                    }
                );
            }
            thread::sleep(Duration::from_millis(15));
        };

        let _ = writer_handle.join();
        let stdout_bytes = stdout_handle.join().unwrap_or_default();
        let stderr_bytes = stderr_handle.join().unwrap_or_default();

        Ok(CommandOutput {
            status_code: status.code(),
            success: status.success(),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        })
    }

    pub fn spawn_persistent_shell(&self, remote_argv: &[&str]) -> Result<PersistentShell> {
        let mut cmd = self.build_command(remote_argv);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().with_context(|| {
            format!(
                "failed to open persistent {} session for '{}'",
                self.kind, self.display_target
            )
        })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("failed to open stdin on persistent remote session"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("failed to open stdout on persistent remote session"))?;
        let stderr = child.stderr.take();

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let stderr_clone = Arc::clone(&stderr_buf);
        let _stderr_thread = thread::spawn(move || {
            if let Some(mut pipe) = stderr {
                let mut text = String::new();
                let _ = pipe.read_to_string(&mut text);
                if let Ok(mut guard) = stderr_clone.lock() {
                    *guard = text;
                }
            }
        });

        Ok(PersistentShell {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            stderr_buf,
            display_target: self.display_target.clone(),
        })
    }
}

pub struct PersistentShell {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr_buf: Arc<Mutex<String>>,
    display_target: String,
}

impl PersistentShell {
    pub fn write_script(&mut self, script: &str) -> Result<()> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow!("persistent remote shell stdin is closed"))?;
        stdin.write_all(script.as_bytes())?;
        if !script.ends_with('\n') {
            stdin.write_all(b"\n")?;
        }
        stdin.flush()?;
        Ok(())
    }

    pub fn exec_until_sentinel(&mut self, command_line: &str, sentinel: &str) -> Result<String> {
        self.write_script(command_line)?;

        let mut output = String::new();
        let mut line = String::new();

        loop {
            line.clear();
            let bytes = self.stdout.read_line(&mut line)?;
            if bytes == 0 {
                let err = self.recent_stderr();
                bail!(
                    "remote session to '{}' closed unexpectedly{}",
                    self.display_target,
                    if err.is_empty() {
                        String::new()
                    } else {
                        format!(": {err}")
                    }
                );
            }

            if line.trim_end_matches(['\r', '\n']) == sentinel {
                break;
            }
            output.push_str(&line);
        }

        Ok(output)
    }

    pub fn recent_stderr(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|guard| guard.trim().to_string())
            .unwrap_or_default()
    }
}

impl Drop for PersistentShell {
    fn drop(&mut self) {
        self.stdin.take();
        let deadline = Instant::now() + Duration::from_millis(250);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn split_scheme(input: &str) -> (Option<TransportKind>, &str) {
    let Some((scheme, rest)) = input.split_once("://") else {
        return (None, input);
    };

    let kind = match scheme.to_ascii_lowercase().as_str() {
        "ssh" => Some(TransportKind::Ssh),
        "tailscale" | "ts" => Some(TransportKind::Tailscale),
        "docker" => Some(TransportKind::Docker),
        "podman" => Some(TransportKind::Podman),
        "kubectl" | "k8s" => Some(TransportKind::Kubectl),
        "adb" => Some(TransportKind::Adb),
        "cmd" | "exec" => Some(TransportKind::Cmd),
        _ => None,
    };

    (kind, rest)
}

fn parse_ssh_uri_dest(rest: &str) -> (String, Option<u16>) {
    let trimmed = rest.trim_end_matches('/');
    // Handle IPv6 brackets like user@[::1]:2222 or [::1]:2222
    if let Some(bracket_end) = trimmed.rfind(']') {
        let host_part = &trimmed[..=bracket_end];
        let after = &trimmed[bracket_end + 1..];
        if let Some(port_str) = after.strip_prefix(':')
            && let Ok(port) = port_str.parse::<u16>()
        {
            return (host_part.replace(['[', ']'], ""), Some(port));
        }
        return (host_part.replace(['[', ']'], ""), None);
    }

    if let Some((before_port, port_str)) = trimmed.rsplit_once(':')
        && !before_port.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (before_port.to_string(), Some(port));
    }

    (trimmed.to_string(), None)
}

fn join_remote_command(argv: &[&str]) -> String {
    argv.iter()
        .map(|arg| {
            if arg.is_empty()
                || arg
                    .bytes()
                    .any(|b| !(b.is_ascii_alphanumeric() || b"-_./:=@".contains(&b)))
            {
                shell_quote(arg)
            } else {
                (*arg).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn shell_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    let escaped = arg.replace('\'', "'\"'\"'");
    format!("'{escaped}'")
}

#[cfg(test)]
mod tests {
    use super::{TransportKind, TransportSpec};

    #[test]
    fn parses_plain_ssh_target() {
        let spec = TransportSpec::parse("pi@100.64.0.12", None, vec![], 15).unwrap();
        assert_eq!(spec.kind, TransportKind::Ssh);
        assert_eq!(spec.destination, "pi@100.64.0.12");
        assert_eq!(spec.port, None);
    }

    #[test]
    fn parses_ssh_uri_with_port() {
        let spec = TransportSpec::parse("ssh://admin@jetson:2222", None, vec![], 10).unwrap();
        assert_eq!(spec.kind, TransportKind::Ssh);
        assert_eq!(spec.destination, "admin@jetson");
        assert_eq!(spec.port, Some(2222));
    }

    #[test]
    fn parses_tailscale_and_container_schemes() {
        let ts = TransportSpec::parse("tailscale://mac-mini", None, vec![], 15).unwrap();
        assert_eq!(ts.kind, TransportKind::Tailscale);
        assert_eq!(ts.destination, "mac-mini");

        let docker = TransportSpec::parse("docker://plex", None, vec![], 15).unwrap();
        assert_eq!(docker.kind, TransportKind::Docker);
        assert_eq!(docker.destination, "plex");

        let kube = TransportSpec::parse("kubectl://prod/api-0/app", None, vec![], 15).unwrap();
        assert_eq!(kube.kind, TransportKind::Kubectl);
        assert_eq!(kube.destination, "prod/api-0/app");

        let adb = TransportSpec::parse("adb://192.168.1.40:5555", None, vec![], 15).unwrap();
        assert_eq!(adb.kind, TransportKind::Adb);
        assert_eq!(adb.destination, "192.168.1.40:5555");
    }

    #[test]
    fn builds_ssh_command_with_non_interactive_flags() {
        let spec = TransportSpec::parse(
            "ssh://m@homelab:2200",
            None,
            vec!["ProxyJump=bastion".to_string()],
            8,
        )
        .unwrap();
        let cmd = spec.build_command(&["sh", "-s"]);
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        assert_eq!(cmd.get_program().to_string_lossy(), "ssh");
        assert!(args.contains(&"-T".to_string()));
        assert!(args.contains(&"BatchMode=yes".to_string()));
        assert!(args.contains(&"ConnectTimeout=8".to_string()));
        assert!(args.contains(&"-p".to_string()));
        assert!(args.contains(&"2200".to_string()));
        assert!(args.contains(&"ProxyJump=bastion".to_string()));
        assert_eq!(args.last().map(String::as_str), Some("sh -s"));
    }

    #[test]
    fn builds_kubectl_namespace_and_container_args() {
        let spec =
            TransportSpec::parse("kubectl://media/jellyfin/server", None, vec![], 15).unwrap();
        let cmd = spec.build_command(&["sh", "-s"]);
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "exec", "-i", "-n", "media", "jellyfin", "-c", "server", "--", "sh", "-s"
            ]
        );
    }
}
