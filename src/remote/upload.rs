use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::remote::transport::{TransportSpec, shell_quote};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePlatform {
    pub os: String,
    pub arch: String,
}

impl RemotePlatform {
    pub fn target_triples(&self) -> Vec<&'static str> {
        match (self.os.as_str(), self.arch.as_str()) {
            ("Linux", "x86_64" | "amd64") => {
                vec!["x86_64-unknown-linux-musl", "x86_64-unknown-linux-gnu"]
            }
            ("Linux", "aarch64" | "arm64") => {
                vec!["aarch64-unknown-linux-musl", "aarch64-unknown-linux-gnu"]
            }
            ("Linux", "armv7l" | "armv7") => vec!["armv7-unknown-linux-musleabihf"],
            ("Darwin", "arm64" | "aarch64") => vec!["aarch64-apple-darwin"],
            ("Darwin", "x86_64") => vec!["x86_64-apple-darwin"],
            _ => Vec::new(),
        }
    }

    pub fn matches_local(&self) -> bool {
        let local_os = match env::consts::OS {
            "linux" => "Linux",
            "macos" => "Darwin",
            other => other,
        };
        let local_arch = env::consts::ARCH;
        let remote_arch = match self.arch.as_str() {
            "arm64" => "aarch64",
            "amd64" => "x86_64",
            other => other,
        };
        self.os == local_os && remote_arch == local_arch
    }
}

pub fn detect_remote_platform(
    transport: &TransportSpec,
    timeout: Duration,
) -> Result<RemotePlatform> {
    let output = transport.run_with_stdin(&["sh", "-s"], b"uname -s\nuname -m\n", timeout)?;
    if !output.success {
        bail!(
            "failed to detect remote platform on '{}': {}",
            transport.display_target,
            output.stderr.trim()
        );
    }
    let mut lines = output
        .stdout
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let os = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("remote uname -s returned empty output"))?
        .to_string();
    let arch = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("remote uname -m returned empty output"))?
        .to_string();
    Ok(RemotePlatform { os, arch })
}

pub fn resolve_local_binary(
    platform: &RemotePlatform,
    explicit_bin: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(path) = explicit_bin {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        bail!("--remote-bin path does not exist: {}", path.display());
    }

    let triples = platform.target_triples();
    if let Some(cache_root) = binary_cache_dir() {
        for triple in &triples {
            let candidate = cache_root.join(triple).join("vz");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    if platform.matches_local()
        && let Ok(exe) = env::current_exe()
        && exe.is_file()
    {
        return Ok(exe);
    }

    let expected = if triples.is_empty() {
        format!("{}/{}", platform.os, platform.arch)
    } else {
        triples.join(" or ")
    };
    let cache_hint = binary_cache_dir()
        .map(|d| d.display().to_string())
        .unwrap_or_else(|| "~/.cache/vz/bins".to_string());

    bail!(
        "no matching local vz binary found for remote platform {} {} (expected cached binary under {cache_hint}/<target>/vz for {expected}, or pass --remote-bin <path>; alternatively use --remote-mode auto or probe for zero-binary execution)",
        platform.os,
        platform.arch
    )
}

pub fn ensure_remote_binary(
    transport: &TransportSpec,
    explicit_bin: Option<&Path>,
    timeout: Duration,
) -> Result<String> {
    let platform = detect_remote_platform(transport, timeout)?;
    let local_bin = resolve_local_binary(&platform, explicit_bin)?;
    let bytes = fs::read(&local_bin)
        .with_context(|| format!("failed to read local vz binary {}", local_bin.display()))?;
    let fingerprint = fnv1a_fingerprint(&bytes);
    let file_name = format!("vz-{}-{fingerprint}", env!("CARGO_PKG_VERSION"));

    // First check if already staged on remote and executable
    let check_script = format!(
        "_dir=\"${{XDG_CACHE_HOME:-${{HOME:-/tmp}}/.cache}}/vz\"\n\
         if mkdir -p \"$_dir\" 2>/dev/null && [ -w \"$_dir\" ]; then\n\
           _dst=\"$_dir/{file_name}\"\n\
         else\n\
           _dst=\"${{TMPDIR:-/tmp}}/{file_name}\"\n\
         fi\n\
         if [ -x \"$_dst\" ]; then\n\
           printf 'HIT:%s\\n' \"$_dst\"\n\
         else\n\
           printf 'MISS:%s\\n' \"$_dst\"\n\
         fi\n"
    );

    let check = transport.run_with_stdin(&["sh", "-s"], check_script.as_bytes(), timeout)?;
    if !check.success {
        bail!(
            "failed to probe remote staging path on '{}': {}",
            transport.display_target,
            check.stderr.trim()
        );
    }

    let line = check.stdout.lines().last().unwrap_or("").trim();
    if let Some(hit_path) = line.strip_prefix("HIT:") {
        return Ok(hit_path.to_string());
    }
    let dst_path = line
        .strip_prefix("MISS:")
        .ok_or_else(|| anyhow::anyhow!("unexpected staging response from remote: '{line}'"))?
        .to_string();

    let tmp_path = format!("{dst_path}.tmp.$$");
    let upload_cmd = format!(
        "umask 077 && cat > {tmp} && chmod 700 {tmp} && mv -f {tmp} {dst}",
        tmp = shell_quote(&tmp_path),
        dst = shell_quote(&dst_path),
    );
    let upload_timeout = timeout.max(Duration::from_secs(60));
    let upload = transport.run_with_stdin(&["sh", "-c", &upload_cmd], &bytes, upload_timeout)?;
    if !upload.success {
        bail!(
            "failed to upload vz binary to '{}' ({}): {}",
            transport.display_target,
            dst_path,
            upload.stderr.trim()
        );
    }

    Ok(dst_path)
}

fn binary_cache_dir() -> Option<PathBuf> {
    if let Ok(xdg) = env::var("XDG_CACHE_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(PathBuf::from(xdg).join("vz").join("bins"));
    }
    dirs::home_dir().map(|h| h.join(".cache").join("vz").join("bins"))
}

fn fnv1a_fingerprint(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}-{}", bytes.len())
}

#[cfg(test)]
mod tests {
    use super::{RemotePlatform, fnv1a_fingerprint};

    #[test]
    fn maps_platform_to_musl_preferred_triples() {
        let linux_arm = RemotePlatform {
            os: "Linux".to_string(),
            arch: "aarch64".to_string(),
        };
        assert_eq!(
            linux_arm.target_triples(),
            vec!["aarch64-unknown-linux-musl", "aarch64-unknown-linux-gnu"]
        );

        let mac_arm = RemotePlatform {
            os: "Darwin".to_string(),
            arch: "arm64".to_string(),
        };
        assert_eq!(mac_arm.target_triples(), vec!["aarch64-apple-darwin"]);
    }

    #[test]
    fn fingerprint_changes_with_content() {
        let a = fnv1a_fingerprint(b"hello");
        let b = fnv1a_fingerprint(b"hello!");
        assert_ne!(a, b);
    }
}
