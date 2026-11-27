use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use chrono::{DateTime, Datelike, FixedOffset, Local, NaiveDateTime, TimeZone, Utc};
use serde_json::Value;

use crate::observation::{
    Bounds, ConnInfo, DateTimeInfo, DisplayInfo, FSEvent, FileActivityInfo, FilesystemInfo,
    GpuInfo, HomeTreeEntry, InstalledApp, ListeningPort, MachineInfo, MountInfo, NetworkIdentity,
    Observation, Point, RecentActivity, RecentFileInfo, ResourceInfo, RunningProcessInfo,
    SessionInfo, TerminalCtx, UserInfo, WakeObservation, WindowInfo,
};
use crate::remote::probe_posix::{DONE_MARKER_PREFIX, NATIVE_MARKER_PREFIX, SECTION_MARKER_PREFIX};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchFileEntry {
    pub created: Option<u64>,
    pub accessed: Option<u64>,
    pub modified: Option<u64>,
    pub size: u64,
}

pub type WatchFileState = BTreeMap<String, WatchFileEntry>;

pub fn extract_native_json(raw: &str, nonce: &str) -> Option<String> {
    let start_marker = format!("{NATIVE_MARKER_PREFIX}{nonce}===");
    let done_marker = format!("{DONE_MARKER_PREFIX}{nonce}===");
    let mut collecting = false;
    let mut lines = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed == start_marker {
            collecting = true;
            continue;
        }
        if collecting {
            if trimmed == done_marker {
                break;
            }
            lines.push(trimmed);
        }
    }

    if collecting {
        let joined = lines.join("\n").trim().to_string();
        if !joined.is_empty() {
            return Some(joined);
        }
    }

    None
}

pub fn parse_sections(raw: &str, nonce: &str) -> HashMap<String, String> {
    let prefix = format!("{SECTION_MARKER_PREFIX}{nonce}:");
    let done_marker = format!("{DONE_MARKER_PREFIX}{nonce}===");

    let mut sections: HashMap<String, String> = HashMap::new();
    let mut current_name: Option<String> = None;
    let mut current_buf = String::new();

    for line in raw.lines() {
        let clean = line.trim_end_matches('\r');
        if clean == done_marker {
            break;
        }
        if let Some(rest) = clean.strip_prefix(&prefix)
            && let Some(name) = rest.strip_suffix("===")
        {
            if let Some(prev) = current_name.replace(name.to_string()) {
                sections.insert(prev, std::mem::take(&mut current_buf));
            }
            continue;
        }
        if current_name.is_some() {
            if !current_buf.is_empty() {
                current_buf.push('\n');
            }
            current_buf.push_str(clean);
        }
    }

    if let Some(prev) = current_name {
        sections.insert(prev, current_buf);
    }

    sections
}

pub fn parse_wake_probe(raw: &str, nonce: &str, no_public_ip: bool) -> Result<WakeObservation> {
    let sections = parse_sections(raw, nonce);
    if !sections.contains_key("META") {
        bail!("remote wake probe did not return a META section");
    }

    let meta = parse_kv(sections.get("META").map(String::as_str).unwrap_or(""));
    let os_release = parse_kv(sections.get("OS_RELEASE").map(String::as_str).unwrap_or(""));
    let cgroup = sections.get("CGROUP").map(String::as_str).unwrap_or("");
    let cpuinfo = sections.get("CPUINFO").map(String::as_str).unwrap_or("");
    let meminfo = sections.get("MEMINFO").map(String::as_str).unwrap_or("");

    let now_ts = meta
        .get("ts")
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|ts| *ts > 946_684_800.0)
        .unwrap_or_else(local_now_ts);
    let now_u64 = now_ts as u64;

    let raw_os = meta.get("os").map(String::as_str).unwrap_or("unknown");
    let raw_kernel = meta.get("kernel").map(String::as_str).unwrap_or("unknown");
    let raw_arch = meta.get("arch").map(String::as_str).unwrap_or("unknown");
    let hostname = non_empty(meta.get("hostname")).unwrap_or_else(|| "unknown".to_string());
    let fqdn = non_empty(meta.get("fqdn")).unwrap_or_else(|| hostname.clone());

    let (os, os_version, kernel) = derive_os_info(raw_os, raw_kernel, &meta, &os_release);
    let arch = normalize_arch(raw_arch);
    let is_container = detect_container(&meta, cgroup);
    let (is_vm, hypervisor) = detect_vm(&meta, cpuinfo);
    let chassis = derive_chassis(raw_os, &meta, is_container, is_vm);

    let username = non_empty(meta.get("username")).unwrap_or_else(|| "unknown".to_string());
    let full_name = non_empty(meta.get("full_name")).unwrap_or_else(|| username.clone());
    let home_dir = non_empty(meta.get("home_dir")).unwrap_or_else(|| "~".to_string());
    let shell = non_empty(meta.get("shell")).unwrap_or_else(|| "unknown".to_string());
    let uid = meta
        .get("uid")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let groups: Vec<String> = meta
        .get("groups")
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();

    let utc_offset_seconds = meta
        .get("tz_offset")
        .and_then(|s| parse_tz_offset_seconds(s))
        .unwrap_or(0);
    let timezone = non_empty(meta.get("tz_name"))
        .map(|s| normalize_tz_name(&s))
        .unwrap_or_else(|| format_offset(utc_offset_seconds));
    let iso = format_iso_timestamp(now_ts, utc_offset_seconds);

    let uptime_seconds = if raw_os == "Darwin" {
        meta.get("boottime")
            .and_then(|s| parse_darwin_boottime(s, now_ts))
            .unwrap_or(0)
    } else {
        sections
            .get("UPTIME")
            .and_then(|s| parse_linux_uptime(s))
            .unwrap_or(0)
    };

    let other_sessions = parse_who(sections.get("WHO").map(String::as_str).unwrap_or(""));
    let mut login_ts = now_ts - uptime_seconds as f64;
    for s in &other_sessions {
        if s.login_ts > 0.0 && s.login_ts < login_ts {
            login_ts = s.login_ts;
        }
    }

    let home_tree = parse_home_tree(sections.get("HOME_TREE").map(String::as_str).unwrap_or(""));
    let recent_files = parse_recent_files(
        sections
            .get("RECENT_FILES")
            .map(String::as_str)
            .unwrap_or(""),
        now_u64,
    );
    let mounts = parse_mounts(
        sections.get("MOUNTS_DF").map(String::as_str).unwrap_or(""),
        sections
            .get("MOUNTS_TYPE")
            .map(String::as_str)
            .unwrap_or(""),
    );

    let installed_apps = parse_installed_apps(
        sections
            .get("INSTALLED_APPS")
            .map(String::as_str)
            .unwrap_or(""),
    );

    let (local_ips, vpn_active, vpn_interface) =
        parse_net_addrs(sections.get("NET_ADDRS").map(String::as_str).unwrap_or(""));
    let default_gateway =
        parse_default_gateway(sections.get("NET_ROUTE").map(String::as_str).unwrap_or(""));
    let dns_servers = parse_dns_servers(sections.get("NET_DNS").map(String::as_str).unwrap_or(""));
    let public_ip = if no_public_ip {
        None
    } else {
        sections
            .get("PUBLIC_IP")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.contains(' ') && (s.contains('.') || s.contains(':')))
    };

    let listening_ports = parse_listening_ports(
        sections
            .get("LISTEN_PORTS")
            .map(String::as_str)
            .unwrap_or(""),
    );

    let cpu_cores = meta
        .get("cpu_cores")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(1);
    let cpu_model = derive_cpu_model(&meta, cpuinfo);
    let (ram_total_gb, ram_free_gb) = parse_memory(raw_os, &meta, meminfo);
    let gpus = parse_gpus(
        sections.get("GPUS").map(String::as_str).unwrap_or(""),
        &meta,
    );

    let shell_history = parse_shell_history(
        sections
            .get("SHELL_HISTORY")
            .map(String::as_str)
            .unwrap_or(""),
    );
    let running_since_boot = parse_running_since_boot(
        sections.get("PROCS").map(String::as_str).unwrap_or(""),
        uptime_seconds,
    );

    Ok(WakeObservation {
        schema_version: 1,
        ts: now_ts,
        remote: None,
        machine: MachineInfo {
            hostname,
            os,
            os_version,
            kernel,
            arch,
            is_vm,
            is_container,
            hypervisor,
            chassis,
        },
        user: UserInfo {
            username,
            full_name,
            home_dir,
            shell,
            uid,
            groups,
        },
        datetime: DateTimeInfo {
            ts: now_ts,
            iso,
            timezone,
            utc_offset_seconds,
            uptime_seconds,
            login_ts,
        },
        filesystem: FilesystemInfo {
            home_tree,
            recent_files,
            mounts,
        },
        installed_apps,
        network_identity: NetworkIdentity {
            local_ips,
            public_ip,
            vpn_active,
            vpn_interface,
            default_gateway,
            dns_servers,
            hostname_fqdn: Some(fqdn),
        },
        listening_ports,
        resources: ResourceInfo {
            cpu_cores,
            cpu_model,
            ram_total_gb,
            ram_free_gb,
            gpus,
        },
        recent_activity: RecentActivity {
            shell_history,
            running_since_boot,
        },
        other_sessions,
    })
}

pub fn parse_snapshot_probe(
    raw: &str,
    nonce: &str,
    monotonic_ms: u64,
    all_connections: bool,
    prev_watch_state: Option<&WatchFileState>,
) -> Result<(Observation, Option<WatchFileState>)> {
    let sections = parse_sections(raw, nonce);
    if !sections.contains_key("META") {
        bail!("remote snapshot probe did not return a META section");
    }

    let meta = parse_kv(sections.get("META").map(String::as_str).unwrap_or(""));
    let ts = meta
        .get("ts")
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|ts| *ts > 946_684_800.0)
        .unwrap_or_else(local_now_ts);

    let raw_os = meta.get("os").map(String::as_str).unwrap_or("unknown");
    let mut idle_ms = 0_u64;
    let mut displays = Vec::new();
    let mut windows = Vec::new();
    let mut focus = None;
    let mut cursor = Point { x: 0, y: 0 };

    if raw_os == "Darwin" {
        if let Some(idle_raw) = sections.get("MAC_IDLE") {
            idle_ms = parse_mac_idle(idle_raw).unwrap_or(0);
        }
        if let Some(disp_raw) = sections.get("MAC_DISPLAYS") {
            displays = parse_mac_displays(disp_raw);
        }
        if let Some(front_raw) = sections.get("MAC_FRONT")
            && let Some(win) = parse_mac_front_app(front_raw)
        {
            focus = Some(win.clone());
            windows.push(win);
        }
    } else {
        // Hyprland
        if let Some(m_raw) = sections.get("HYPR_MONITORS") {
            displays = parse_hypr_monitors(m_raw);
        }
        if let Some(c_raw) = sections.get("HYPR_CLIENTS") {
            windows = parse_hypr_clients(c_raw);
        }
        if let Some(a_raw) = sections.get("HYPR_ACTIVE") {
            focus = parse_hypr_active(a_raw);
        }
        if let Some(cur_raw) = sections.get("HYPR_CURSOR")
            && let Some(pt) = parse_hypr_cursor(cur_raw)
        {
            cursor = pt;
        }

        // X11 fallback if no Hyprland data
        if displays.is_empty()
            && let Some(xr) = sections.get("X11_XRANDR")
        {
            displays = parse_xrandr(xr);
        }
        if windows.is_empty()
            && let Some(wm) = sections.get("X11_WMCTRL")
        {
            windows = parse_wmctrl(wm);
        }
        if let Some(act) = sections.get("X11_ACTIVE") {
            let kv = parse_kv(act);
            if focus.is_none()
                && let Some(id) = non_empty(kv.get("id"))
            {
                let pid = kv
                    .get("pid")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let title = non_empty(kv.get("title")).unwrap_or_else(|| "unknown".to_string());
                focus = windows
                    .iter()
                    .find(|w| w.pid == pid && pid > 0)
                    .cloned()
                    .or_else(|| {
                        Some(WindowInfo {
                            id,
                            title: title.clone(),
                            app: title,
                            pid,
                            bounds: Bounds {
                                x: 0,
                                y: 0,
                                w: 0,
                                h: 0,
                            },
                            workspace: 0,
                            is_minimized: false,
                            is_fullscreen: false,
                        })
                    });
            }
            if let Some(mouse) = kv.get("mouse")
                && let Some(pt) = parse_xdotool_mouse(mouse)
            {
                cursor = pt;
            }
        }
        if let Some(idle_raw) = sections.get("X11_IDLE")
            && let Ok(ms) = idle_raw.trim().parse::<u64>()
        {
            idle_ms = ms;
        }
    }

    let cwd = non_empty(meta.get("cwd"));
    let shell = non_empty(meta.get("shell")).unwrap_or_else(|| "unknown".to_string());
    let terminal_ctx = cwd.map(|cwd| TerminalCtx {
        cwd,
        shell: shell.clone(),
    });

    if windows.is_empty() && focus.is_none() && shell != "unknown" {
        let term_win = WindowInfo {
            id: "remote-shell".to_string(),
            title: non_empty(meta.get("term")).unwrap_or_else(|| "Terminal".to_string()),
            app: non_empty(meta.get("term_program")).unwrap_or_else(|| "Terminal".to_string()),
            pid: meta
                .get("pid")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0),
            bounds: Bounds {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            },
            workspace: 0,
            is_minimized: false,
            is_fullscreen: false,
        };
        focus = Some(term_win.clone());
        windows.push(term_win);
    }

    let net_connections = parse_active_connections(
        sections.get("NET_CONNS").map(String::as_str).unwrap_or(""),
        all_connections,
    );

    let (fs_events, next_watch_state) = if let Some(watch_raw) = sections.get("WATCH_FILES") {
        let current_state = parse_watch_files(watch_raw);
        let events = match prev_watch_state {
            Some(prev) => diff_watch_files(prev, &current_state, ts),
            None => Vec::new(),
        };
        (events, Some(current_state))
    } else {
        (Vec::new(), None)
    };

    Ok((
        Observation {
            schema_version: 1,
            ts,
            monotonic_ms,
            remote: None,
            idle_ms,
            focus,
            windows,
            cursor,
            displays,
            terminal_ctx,
            net_connections,
            fs_events,
        },
        next_watch_state,
    ))
}

fn parse_kv(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in input.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
        }
    }
    map
}

fn non_empty(opt: Option<&String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn local_now_ts() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn derive_os_info(
    raw_os: &str,
    raw_kernel: &str,
    meta: &HashMap<String, String>,
    os_release: &HashMap<String, String>,
) -> (String, String, String) {
    if raw_os == "Darwin" {
        let ver = non_empty(meta.get("sw_vers")).unwrap_or_else(|| "unknown".to_string());
        return ("macOS".to_string(), ver, format!("Darwin {raw_kernel}"));
    }

    if let Some(android_ver) = non_empty(meta.get("android_release")) {
        return ("Android".to_string(), android_ver, raw_kernel.to_string());
    }

    let os_name = if raw_os == "Linux" {
        "Linux".to_string()
    } else {
        raw_os.to_string()
    };

    let os_version = non_empty(os_release.get("PRETTY_NAME"))
        .or_else(|| non_empty(os_release.get("VERSION_ID")))
        .or_else(|| non_empty(os_release.get("DISTRIB_DESCRIPTION")))
        .or_else(|| non_empty(meta.get("tegra_release")).map(|t| format!("L4T ({t})")))
        .unwrap_or_else(|| "unknown".to_string());

    (os_name, os_version, raw_kernel.to_string())
}

fn normalize_arch(raw: &str) -> String {
    match raw.trim() {
        "arm64" => "aarch64".to_string(),
        "amd64" => "x86_64".to_string(),
        other if !other.is_empty() => other.to_string(),
        _ => "unknown".to_string(),
    }
}

fn detect_container(meta: &HashMap<String, String>, cgroup: &str) -> bool {
    if meta.get("dockerenv").map(String::as_str) == Some("1")
        || meta.get("containerenv").map(String::as_str) == Some("1")
    {
        return true;
    }
    if let Some(virt) = meta.get("detect_virt")
        && matches!(
            virt.trim(),
            "docker" | "podman" | "lxc" | "lxc-libvirt" | "systemd-nspawn" | "wsl"
        )
    {
        return true;
    }
    let cg = cgroup.to_ascii_lowercase();
    cg.contains("docker")
        || cg.contains("containerd")
        || cg.contains("kubepods")
        || cg.contains("libpod")
        || cg.contains("/lxc/")
}

fn detect_vm(meta: &HashMap<String, String>, cpuinfo: &str) -> (bool, Option<String>) {
    if let Some(virt) = non_empty(meta.get("detect_virt")) {
        let low = virt.to_ascii_lowercase();
        if low != "none"
            && !matches!(
                low.as_str(),
                "docker" | "podman" | "lxc" | "lxc-libvirt" | "systemd-nspawn"
            )
        {
            return (true, Some(virt));
        }
    }

    let vendor = meta
        .get("sys_vendor")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let product = meta
        .get("product_name")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let combined = format!("{vendor} {product}");

    for (needle, label) in [
        ("amazon ec2", "Amazon EC2"),
        ("google compute", "Google Compute Engine"),
        ("google", "Google Compute Engine"),
        ("microsoft corporation", "Hyper-V"),
        ("virtual machine", "Hyper-V"),
        ("vmware", "VMware"),
        ("virtualbox", "VirtualBox"),
        ("qemu", "KVM/QEMU"),
        ("kvm", "KVM"),
        ("xen", "Xen"),
        ("parallels", "Parallels"),
        ("bhyve", "bhyve"),
    ] {
        if combined.contains(needle) {
            return (true, Some(label.to_string()));
        }
    }

    if cpuinfo.contains("hypervisor")
        || meta
            .get("cpu_features")
            .map(|f| f.contains("VMM"))
            .unwrap_or(false)
    {
        return (true, Some("unknown".to_string()));
    }

    (false, None)
}

fn derive_chassis(
    raw_os: &str,
    meta: &HashMap<String, String>,
    is_container: bool,
    is_vm: bool,
) -> String {
    if raw_os == "Darwin"
        && let Some(model) = meta.get("hw_model")
    {
        return if model.starts_with("MacBook") {
            "Laptop".to_string()
        } else {
            "Desktop".to_string()
        };
    }

    if let Some(dt_model) = non_empty(meta.get("dt_model")) {
        let low = dt_model.to_ascii_lowercase();
        if low.contains("raspberry pi") || low.contains("jetson") || low.contains("quill") {
            return "SBC".to_string();
        }
    }

    if meta.get("android_model").is_some() {
        return "Embedded".to_string();
    }

    if let Some(code) = meta
        .get("chassis_type")
        .and_then(|s| s.trim().parse::<u32>().ok())
    {
        return match code {
            8..=14 | 31 => "Laptop",
            3 | 4 | 5 | 6 | 7 | 15 | 16 => "Desktop",
            17 | 23 | 28 | 29 => "Server",
            _ => "Unknown",
        }
        .to_string();
    }

    if is_container {
        return "Container".to_string();
    }
    if is_vm {
        return "VM".to_string();
    }

    "Unknown".to_string()
}

fn parse_tz_offset_seconds(raw: &str) -> Option<i32> {
    let s = raw.trim();
    if s.len() < 5 {
        return None;
    }
    let sign = match s.as_bytes()[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits: String = s[1..].chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 4 {
        return None;
    }
    let hours: i32 = digits[0..2].parse().ok()?;
    let mins: i32 = digits[2..4].parse().ok()?;
    Some(sign * (hours * 3600 + mins * 60))
}

fn normalize_tz_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((_, zone)) = trimmed.split_once("zoneinfo/") {
        return zone.to_string();
    }
    trimmed.to_string()
}

fn format_offset(seconds: i32) -> String {
    let sign = if seconds < 0 { '-' } else { '+' };
    let abs = seconds.unsigned_abs();
    let hours = abs / 3600;
    let mins = (abs % 3600) / 60;
    format!("{sign}{hours:02}:{mins:02}")
}

fn format_iso_timestamp(ts: f64, utc_offset_seconds: i32) -> String {
    let secs = ts as i64;
    let dt = DateTime::<Utc>::from_timestamp(secs, 0).unwrap_or_else(Utc::now);
    if let Some(offset) = FixedOffset::east_opt(utc_offset_seconds) {
        dt.with_timezone(&offset).to_rfc3339()
    } else {
        dt.to_rfc3339()
    }
}

fn parse_linux_uptime(raw: &str) -> Option<u64> {
    raw.split_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .map(|v| v as u64)
}

fn parse_darwin_boottime(raw: &str, now_ts: f64) -> Option<u64> {
    let sec_fragment = raw.split("sec = ").nth(1)?;
    let boot_sec = sec_fragment.split(',').next()?.trim().parse::<u64>().ok()?;
    let now = now_ts as u64;
    if boot_sec < 946_684_800 || boot_sec > now {
        return None;
    }
    Some(now.saturating_sub(boot_sec))
}

fn parse_home_tree(raw: &str) -> Vec<HomeTreeEntry> {
    let mut order = Vec::new();
    let mut children_map: HashMap<String, Vec<String>> = HashMap::new();

    for line in raw.lines() {
        let mut parts = line.split('\t');
        match parts.next() {
            Some("DIR") => {
                if let Some(dir) = parts.next() {
                    let dir = dir.to_string();
                    children_map.entry(dir.clone()).or_insert_with(|| {
                        order.push(dir);
                        Vec::new()
                    });
                }
            }
            Some("CHILD") => {
                if let (Some(dir), Some(child)) = (parts.next(), parts.next()) {
                    children_map
                        .entry(dir.to_string())
                        .or_default()
                        .push(child.to_string());
                }
            }
            _ => {}
        }
    }

    order
        .into_iter()
        .map(|dir| {
            let children = children_map.remove(&dir).unwrap_or_default();
            let (children_opt, entry_count) = if children.len() <= 20 {
                (Some(children), None)
            } else {
                (None, Some(children.len()))
            };
            HomeTreeEntry {
                path: format!("~/{dir}"),
                kind: "dir".to_string(),
                children: children_opt,
                entry_count,
            }
        })
        .collect()
}

fn parse_recent_files(raw: &str, now_ts: u64) -> Vec<RecentFileInfo> {
    let mut items = Vec::new();

    for line in raw.lines() {
        let mut parts = line.splitn(4, '|');
        let (Some(c_str), Some(a_str), Some(m_str), Some(path)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };

        let created = parse_epoch_opt(c_str).and_then(|t| now_ts.checked_sub(t));
        let accessed = parse_epoch_opt(a_str).and_then(|t| now_ts.checked_sub(t));
        let modified = parse_epoch_opt(m_str).and_then(|t| now_ts.checked_sub(t));

        let Some(activity) = build_file_activity(created, accessed, modified) else {
            continue;
        };

        items.push((activity.freshest_ago_s, path.to_string(), activity));
    }

    items.sort_by(|l, r| l.0.cmp(&r.0).then(l.1.cmp(&r.1)));
    items
        .into_iter()
        .take(10)
        .map(|(_, path, activity)| RecentFileInfo { path, activity })
        .collect()
}

fn parse_epoch_opt(s: &str) -> Option<u64> {
    let val = s.trim().parse::<i64>().ok()?;
    if val > 0 { Some(val as u64) } else { None }
}

fn build_file_activity(
    created_ago_s: Option<u64>,
    accessed_ago_s: Option<u64>,
    modified_ago_s: Option<u64>,
) -> Option<FileActivityInfo> {
    let mut freshest: Option<(&str, u64)> = None;
    for (kind, age) in [
        ("created", created_ago_s),
        ("accessed", accessed_ago_s),
        ("modified", modified_ago_s),
    ] {
        let Some(age) = age else {
            continue;
        };
        if freshest.map(|(_, best)| age < best).unwrap_or(true) {
            freshest = Some((kind, age));
        }
    }
    let (freshest_kind, freshest_ago_s) = freshest?;
    Some(FileActivityInfo {
        freshest_kind: freshest_kind.to_string(),
        freshest_ago_s,
        created_ago_s,
        accessed_ago_s,
        modified_ago_s,
    })
}

fn parse_mounts(df_raw: &str, mounts_type_raw: &str) -> Vec<MountInfo> {
    let mut fs_types: HashMap<String, String> = HashMap::new();

    for line in mounts_type_raw.lines() {
        // /proc/mounts: dev mountpoint fstype opts ...
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[1].starts_with('/') {
            fs_types.insert(cols[1].to_string(), cols[2].to_string());
        } else if let Some((_, rest)) = line.split_once(" on ")
            && let Some((mp, paren)) = rest.split_once(" (")
        {
            // macOS `mount`: /dev/disk3s1 on / (apfs, ...)
            let fs = paren.split([',', ')']).next().unwrap_or("unknown").trim();
            fs_types.insert(mp.trim().to_string(), fs.to_string());
        }
    }

    let mut mounts = Vec::new();
    let mut seen = HashSet::new();

    for line in df_raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let total_kb = match cols[1].parse::<u64>() {
            Ok(v) if v > 0 => v,
            _ => continue,
        };
        let avail_kb = cols[3].parse::<u64>().unwrap_or(0);
        let mount_path = cols[5..].join(" ");
        if !mount_path.starts_with('/') || !seen.insert(mount_path.clone()) {
            continue;
        }
        let fs_type = fs_types
            .get(&mount_path)
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());

        // Filter pseudo filesystems that aren't real storage mounts
        if matches!(
            fs_type.as_str(),
            "tmpfs" | "devtmpfs" | "squashfs" | "proc" | "sysfs" | "devfs"
        ) && mount_path != "/"
        {
            continue;
        }

        mounts.push(MountInfo {
            path: mount_path,
            fs_type,
            total_gb: kb_to_gb(total_kb),
            free_gb: kb_to_gb(avail_kb),
        });
    }

    mounts
}

fn parse_installed_apps(raw: &str) -> Vec<InstalledApp> {
    raw.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(4, '|');
            let name = parts.next()?.trim();
            let id = parts.next()?.trim();
            let kind = parts.next()?.trim();
            let version = parts
                .next()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
            if name.is_empty() || id.is_empty() {
                return None;
            }
            Some(InstalledApp {
                name: name.to_string(),
                id: id.to_string(),
                kind: kind.to_string(),
                version,
            })
        })
        .collect()
}

pub fn parse_net_addrs(raw: &str) -> (Vec<String>, bool, Option<String>) {
    let mut ips = Vec::new();
    let mut vpn_iface: Option<String> = None;
    let mut kind = "";

    let mut current_ifconfig_iface = String::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(k) = trimmed.strip_prefix("KIND:") {
            kind = k;
            continue;
        }
        if kind == "ip" {
            // 2: eth0    inet 192.168.1.42/24 brd ...
            let cols: Vec<&str> = trimmed.split_whitespace().collect();
            if cols.len() >= 4 {
                let iface = cols[1].trim_end_matches(':');
                check_vpn_iface(iface, &mut vpn_iface);
                if matches!(cols[2], "inet" | "inet6") {
                    let ip = cols[3].split('/').next().unwrap_or("");
                    if !ip.is_empty() && !is_loopback_or_link_local(ip) {
                        ips.push(ip.to_string());
                    }
                }
            }
        } else if kind == "ifconfig" {
            if !line.starts_with([' ', '\t']) && !trimmed.is_empty() {
                let iface = trimmed.split([':', ' ', '\t']).next().unwrap_or("").trim();
                current_ifconfig_iface = iface.to_string();
                check_vpn_iface(iface, &mut vpn_iface);
            }
            let cols: Vec<&str> = trimmed.split_whitespace().collect();
            if cols.len() >= 2 && matches!(cols[0], "inet" | "inet6") {
                let raw_ip = cols[1]
                    .strip_prefix("addr:")
                    .unwrap_or(cols[1])
                    .split(['/', '%'])
                    .next()
                    .unwrap_or("");
                if !raw_ip.is_empty()
                    && !is_loopback_or_link_local(raw_ip)
                    && current_ifconfig_iface != "lo"
                    && current_ifconfig_iface != "lo0"
                {
                    ips.push(raw_ip.to_string());
                }
            }
        }
    }

    ips.sort();
    ips.dedup();
    let vpn_active = vpn_iface.is_some();
    (ips, vpn_active, vpn_iface)
}

fn check_vpn_iface(iface: &str, vpn_iface: &mut Option<String>) {
    if vpn_iface.is_some() {
        return;
    }
    if iface.starts_with("tailscale")
        || iface.starts_with("wg")
        || iface.starts_with("tun")
        || iface.starts_with("utun")
        || iface.starts_with("zt")
    {
        *vpn_iface = Some(iface.to_string());
    }
}

fn is_loopback_or_link_local(ip: &str) -> bool {
    ip == "::1"
        || ip.starts_with("127.")
        || ip.starts_with("fe80:")
        || ip.starts_with("FE80:")
        || ip == "localhost"
}

pub fn parse_default_gateway(raw: &str) -> Option<String> {
    let mut kind = "";
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(k) = trimmed.strip_prefix("KIND:") {
            kind = k;
            continue;
        }
        match kind {
            "ip-route" => {
                let cols: Vec<&str> = trimmed.split_whitespace().collect();
                if let Some(pos) = cols.iter().position(|c| *c == "via")
                    && let Some(gw) = cols.get(pos + 1)
                {
                    return Some((*gw).to_string());
                }
            }
            "proc-route" => {
                let cols: Vec<&str> = trimmed.split_whitespace().collect();
                if cols.len() >= 3
                    && cols[1] == "00000000"
                    && cols[2] != "00000000"
                    && let Some(ip) = decode_proc_ipv4_hex(cols[2])
                {
                    return Some(ip.to_string());
                }
            }
            "netstat-nr" if trimmed.starts_with("default") || trimmed.starts_with("0.0.0.0") => {
                let cols: Vec<&str> = trimmed.split_whitespace().collect();
                if let Some(gw) = cols.get(1)
                    && !gw.starts_with("link#")
                    && *gw != "0.0.0.0"
                    && *gw != "*"
                {
                    return Some((*gw).to_string());
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_dns_servers(raw: &str) -> Vec<String> {
    let mut kind = "";
    let mut servers = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(k) = trimmed.strip_prefix("KIND:") {
            kind = k;
            continue;
        }
        if kind == "scutil" {
            if let Some((_, rest)) = trimmed.split_once("nameserver[")
                && let Some((_, val)) = rest.split_once(':')
            {
                let v = val.trim();
                if !v.is_empty() {
                    servers.push(v.to_string());
                }
            }
        } else if trimmed.starts_with("nameserver")
            && let Some(val) = trimmed.split_whitespace().nth(1)
        {
            servers.push(val.to_string());
        }
    }
    servers.sort();
    servers.dedup();
    servers
}

pub fn parse_listening_ports(raw: &str) -> Vec<ListeningPort> {
    let mut kind = "";
    let mut ports = Vec::new();
    let mut seen = HashSet::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(k) = trimmed.strip_prefix("KIND:") {
            kind = k;
            continue;
        }
        let parsed = match kind {
            "ss" => parse_ss_listen_line(trimmed),
            "lsof" => parse_lsof_listen_line(trimmed),
            "netstat" => parse_netstat_listen_line(trimmed),
            "proc-tcp" => parse_proc_net_tcp_listen(trimmed, false),
            "proc-tcp6" => parse_proc_net_tcp_listen(trimmed, true),
            _ => None,
        };
        if let Some(p) = parsed {
            let key = format!("{}:{}:{}:{}", p.app, p.pid, p.addr, p.port);
            if seen.insert(key) {
                ports.push(p);
            }
        }
    }

    ports
}

pub fn parse_active_connections(raw: &str, all_connections: bool) -> Vec<ConnInfo> {
    let mut kind = "";
    let mut conns = Vec::new();
    let mut seen = HashSet::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(k) = trimmed.strip_prefix("KIND:") {
            kind = k;
            continue;
        }
        let parsed = match kind {
            "ss" => parse_ss_estab_line(trimmed, all_connections),
            "lsof" => parse_lsof_estab_line(trimmed, all_connections),
            "netstat" => parse_netstat_estab_line(trimmed, all_connections),
            "proc-tcp" => parse_proc_net_tcp_estab(trimmed, false, all_connections),
            "proc-tcp6" => parse_proc_net_tcp_estab(trimmed, true, all_connections),
            _ => None,
        };
        if let Some(c) = parsed {
            let key = format!(
                "{}:{}:{}:{}:{}",
                c.app, c.pid, c.local_port, c.remote_addr, c.remote_port
            );
            if seen.insert(key) {
                conns.push(c);
            }
        }
    }

    conns
}

fn parse_ss_listen_line(line: &str) -> Option<ListeningPort> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 5 {
        return None;
    }
    let (addr, port) = parse_host_port(cols[3])?;
    let (app, pid) = parse_ss_process(cols.get(5).copied().unwrap_or(""));
    Some(ListeningPort {
        port,
        proto: "tcp".to_string(),
        pid,
        app,
        addr,
    })
}

fn parse_ss_estab_line(line: &str, all_connections: bool) -> Option<ConnInfo> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 5 || cols[0] != "ESTAB" {
        return None;
    }
    let (local_addr, local_port) = parse_host_port(cols[3])?;
    let (remote_addr, remote_port) = parse_host_port(cols[4])?;
    if !all_connections && (is_loopback_conn(&local_addr) || is_loopback_conn(&remote_addr)) {
        return None;
    }
    let (app, pid) = parse_ss_process(cols.get(5).copied().unwrap_or(""));
    Some(ConnInfo {
        proto: "tcp".to_string(),
        local_port,
        remote_addr,
        remote_port,
        pid,
        app,
        state: "ESTABLISHED".to_string(),
        connection_count: None,
        remote_host_count: None,
    })
}

fn parse_ss_process(input: &str) -> (String, u32) {
    let name = input
        .split('"')
        .nth(1)
        .map(str::to_string)
        .unwrap_or_else(|| "unknown".to_string());
    let pid = input
        .split("pid=")
        .nth(1)
        .and_then(|s| s.split(',').next())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    (name, pid)
}

fn parse_lsof_listen_line(line: &str) -> Option<ListeningPort> {
    if line.starts_with("COMMAND") {
        return None;
    }
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 9 {
        return None;
    }
    let endpoint = cols.iter().find(|x| x.contains(':'))?;
    let endpoint = endpoint.strip_suffix("(LISTEN)").unwrap_or(endpoint).trim();
    let (addr, port) = parse_host_port(endpoint)?;
    let pid = cols.get(1)?.parse::<u32>().ok()?;
    let app = cols.first()?.to_string();
    Some(ListeningPort {
        port,
        proto: "tcp".to_string(),
        pid,
        app,
        addr,
    })
}

fn parse_lsof_estab_line(line: &str, all_connections: bool) -> Option<ConnInfo> {
    if line.starts_with("COMMAND") {
        return None;
    }
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 9 {
        return None;
    }
    let endpoint = cols.iter().find(|x| x.contains("->"))?;
    let endpoint = endpoint
        .strip_suffix("(ESTABLISHED)")
        .unwrap_or(endpoint)
        .trim();
    let (local, remote) = endpoint.split_once("->")?;
    let (local_addr, local_port) = parse_host_port(local)?;
    let (remote_addr, remote_port) = parse_host_port(remote)?;
    if !all_connections && (is_loopback_conn(&local_addr) || is_loopback_conn(&remote_addr)) {
        return None;
    }
    let pid = cols.get(1)?.parse::<u32>().ok()?;
    let app = cols.first()?.to_string();
    Some(ConnInfo {
        proto: "tcp".to_string(),
        local_port,
        remote_addr,
        remote_port,
        pid,
        app,
        state: "ESTABLISHED".to_string(),
        connection_count: None,
        remote_host_count: None,
    })
}

fn parse_netstat_listen_line(line: &str) -> Option<ListeningPort> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 6 || !cols[0].starts_with("tcp") || cols[5] != "LISTEN" {
        return None;
    }
    let (addr, port) = parse_host_port(cols[3])?;
    let (pid, app) = parse_netstat_pid_app(cols.get(6).copied().unwrap_or(""));
    Some(ListeningPort {
        port,
        proto: "tcp".to_string(),
        pid,
        app,
        addr,
    })
}

fn parse_netstat_estab_line(line: &str, all_connections: bool) -> Option<ConnInfo> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 6 || !cols[0].starts_with("tcp") || cols[5] != "ESTABLISHED" {
        return None;
    }
    let (local_addr, local_port) = parse_host_port(cols[3])?;
    let (remote_addr, remote_port) = parse_host_port(cols[4])?;
    if !all_connections && (is_loopback_conn(&local_addr) || is_loopback_conn(&remote_addr)) {
        return None;
    }
    let (pid, app) = parse_netstat_pid_app(cols.get(6).copied().unwrap_or(""));
    Some(ConnInfo {
        proto: "tcp".to_string(),
        local_port,
        remote_addr,
        remote_port,
        pid,
        app,
        state: "ESTABLISHED".to_string(),
        connection_count: None,
        remote_host_count: None,
    })
}

fn parse_netstat_pid_app(col: &str) -> (u32, String) {
    if let Some((pid_str, app)) = col.split_once('/') {
        let pid = pid_str.parse::<u32>().unwrap_or(0);
        let app = app.trim_end_matches(':').to_string();
        return (
            pid,
            if app.is_empty() {
                "unknown".to_string()
            } else {
                app
            },
        );
    }
    (0, "unknown".to_string())
}

fn parse_proc_net_tcp_listen(line: &str, ipv6: bool) -> Option<ListeningPort> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 || cols[3] != "0A" {
        return None;
    }
    let (addr, port) = decode_proc_endpoint(cols[1], ipv6)?;
    Some(ListeningPort {
        port,
        proto: "tcp".to_string(),
        pid: 0,
        app: "unknown".to_string(),
        addr,
    })
}

fn parse_proc_net_tcp_estab(line: &str, ipv6: bool, all_connections: bool) -> Option<ConnInfo> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 || cols[3] != "01" {
        return None;
    }
    let (local_addr, local_port) = decode_proc_endpoint(cols[1], ipv6)?;
    let (remote_addr, remote_port) = decode_proc_endpoint(cols[2], ipv6)?;
    if !all_connections && (is_loopback_conn(&local_addr) || is_loopback_conn(&remote_addr)) {
        return None;
    }
    Some(ConnInfo {
        proto: "tcp".to_string(),
        local_port,
        remote_addr,
        remote_port,
        pid: 0,
        app: "unknown".to_string(),
        state: "ESTABLISHED".to_string(),
        connection_count: None,
        remote_host_count: None,
    })
}

fn decode_proc_endpoint(endpoint: &str, ipv6: bool) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = endpoint.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let addr = if ipv6 {
        decode_proc_ipv6_hex(ip_hex)?.to_string()
    } else {
        decode_proc_ipv4_hex(ip_hex)?.to_string()
    };
    Some((addr, port))
}

fn decode_proc_ipv4_hex(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 {
        return None;
    }
    let raw = u32::from_str_radix(hex, 16).ok()?;
    let [a, b, c, d] = raw.to_le_bytes();
    Some(Ipv4Addr::new(a, b, c, d))
}

fn decode_proc_ipv6_hex(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for chunk in 0..4 {
        let word = u32::from_str_radix(&hex[chunk * 8..(chunk + 1) * 8], 16).ok()?;
        let le = word.to_le_bytes();
        bytes[chunk * 4..chunk * 4 + 4].copy_from_slice(&le);
    }
    Some(Ipv6Addr::from(bytes))
}

fn parse_host_port(input: &str) -> Option<(String, u16)> {
    let trimmed = input.trim();
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        let host = host.trim_matches(['[', ']']).to_string();
        return Some((host, port.parse::<u16>().ok()?));
    }
    None
}

fn is_loopback_conn(addr: &str) -> bool {
    addr == "localhost"
        || addr == "::1"
        || addr == "::ffff:127.0.0.1"
        || addr.starts_with("127.")
        || addr.starts_with("fe80::1%")
        || addr == "*"
}

fn derive_cpu_model(meta: &HashMap<String, String>, cpuinfo: &str) -> String {
    if let Some(m) = non_empty(meta.get("cpu_model")) {
        return m;
    }
    for prefix in ["model name", "Model", "Hardware"] {
        for line in cpuinfo.lines() {
            if let Some((k, v)) = line.split_once(':')
                && k.trim() == prefix
            {
                let val = v.trim();
                if !val.is_empty() {
                    return val.to_string();
                }
            }
        }
    }
    if let Some(dt) = non_empty(meta.get("dt_model")) {
        return dt;
    }
    "unknown".to_string()
}

fn parse_memory(raw_os: &str, meta: &HashMap<String, String>, meminfo: &str) -> (f64, f64) {
    if raw_os == "Darwin" {
        let total_bytes = meta
            .get("mem_bytes")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let free_bytes = parse_darwin_vm_stat_free(meminfo).unwrap_or(0);
        return (bytes_to_gb(total_bytes), bytes_to_gb(free_bytes));
    }

    let mut total_kb = 0_u64;
    let mut avail_kb = 0_u64;
    let mut free_kb = 0_u64;
    let mut buffers_kb = 0_u64;
    let mut cached_kb = 0_u64;

    for line in meminfo.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        let val = cols[1].parse::<u64>().unwrap_or(0);
        match cols[0] {
            "MemTotal:" => total_kb = val,
            "MemAvailable:" => avail_kb = val,
            "MemFree:" => free_kb = val,
            "Buffers:" => buffers_kb = val,
            "Cached:" => cached_kb = val,
            _ => {}
        }
    }

    let effective_free_kb = if avail_kb > 0 {
        avail_kb
    } else {
        free_kb.saturating_add(buffers_kb).saturating_add(cached_kb)
    };
    (kb_to_gb(total_kb), kb_to_gb(effective_free_kb))
}

fn parse_darwin_vm_stat_free(raw: &str) -> Option<u64> {
    let mut page_size = 4096_u64;
    let mut free_pages = 0_u64;
    let mut inactive_pages = 0_u64;
    let mut speculative_pages = 0_u64;

    for line in raw.lines() {
        if let Some((_, rest)) = line.split_once("page size of ")
            && let Some(sz_str) = rest.split_whitespace().next()
            && let Ok(sz) = sz_str.parse::<u64>()
        {
            page_size = sz;
        } else if let Some((k, v)) = line.split_once(':') {
            let pages = v.trim().trim_end_matches('.').parse::<u64>().unwrap_or(0);
            match k.trim() {
                "Pages free" => free_pages = pages,
                "Pages inactive" => inactive_pages = pages,
                "Pages speculative" => speculative_pages = pages,
                _ => {}
            }
        }
    }

    let total_free = free_pages + inactive_pages + speculative_pages;
    if total_free > 0 {
        Some(total_free * page_size)
    } else {
        None
    }
}

fn parse_gpus(raw: &str, meta: &HashMap<String, String>) -> Vec<GpuInfo> {
    let mut gpus = Vec::new();
    let mut kind = "";
    let mut mac_json = String::new();
    let mut drm_drivers = Vec::new();

    for line in raw.lines() {
        if let Some(k) = line.trim().strip_prefix("KIND:") {
            kind = k;
            continue;
        }
        match kind {
            "nvidia-smi" => {
                let parts: Vec<&str> = line.split(',').map(str::trim).collect();
                if parts.len() >= 3 && !parts[0].is_empty() {
                    let vram_gb = parts[1]
                        .parse::<f64>()
                        .ok()
                        .map(|mb| ((mb / 1024.0) * 100.0).round() / 100.0);
                    gpus.push(GpuInfo {
                        name: parts[0].to_string(),
                        vram_gb,
                        driver: parts[2].to_string(),
                    });
                }
            }
            "mac-profiler" => {
                mac_json.push_str(line);
                mac_json.push('\n');
            }
            "lspci" => {
                if gpus.is_empty() && !line.trim().is_empty() {
                    let name = line
                        .split(':')
                        .next_back()
                        .unwrap_or("unknown")
                        .trim()
                        .to_string();
                    if !name.is_empty() {
                        gpus.push(GpuInfo {
                            name,
                            vram_gb: None,
                            driver: "unknown".to_string(),
                        });
                    }
                }
            }
            "drm" => {
                if let Some(drv) = line.trim().strip_prefix("DRIVER=")
                    && !drv.is_empty()
                    && !drm_drivers.contains(&drv.to_string())
                {
                    drm_drivers.push(drv.to_string());
                }
            }
            _ => {}
        }
    }

    if !mac_json.trim().is_empty()
        && let Ok(root) = serde_json::from_str::<Value>(&mac_json)
        && let Some(arr) = root.get("SPDisplaysDataType").and_then(Value::as_array)
    {
        for gpu in arr {
            let name = gpu
                .get("sppci_model")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            gpus.push(GpuInfo {
                name,
                vram_gb: None,
                driver: "metal".to_string(),
            });
        }
    }

    // Jetson / Tegra GPU detection
    if gpus.is_empty()
        && (meta
            .get("tegra_release")
            .map(|s| !s.is_empty())
            .unwrap_or(false)
            || meta
                .get("dt_compat")
                .map(|s| s.contains("tegra"))
                .unwrap_or(false))
    {
        let model =
            non_empty(meta.get("dt_model")).unwrap_or_else(|| "NVIDIA Tegra GPU".to_string());
        gpus.push(GpuInfo {
            name: model,
            vram_gb: None,
            driver: "nvgpu".to_string(),
        });
    }

    if gpus.is_empty() && !drm_drivers.is_empty() {
        for drv in drm_drivers {
            gpus.push(GpuInfo {
                name: format!("DRM ({drv})"),
                vram_gb: None,
                driver: drv,
            });
        }
    }

    gpus
}

fn parse_shell_history(raw: &str) -> Vec<String> {
    let lines: Vec<String> = raw
        .lines()
        .map(|line| {
            if let Some((_, cmd)) = line.split_once(';') {
                cmd.trim().to_string()
            } else {
                line.trim().to_string()
            }
        })
        .filter(|s| !s.is_empty())
        .collect();
    let start = lines.len().saturating_sub(20);
    lines[start..].to_vec()
}

fn parse_running_since_boot(raw: &str, uptime_seconds: u64) -> Vec<RunningProcessInfo> {
    if uptime_seconds == 0 {
        return Vec::new();
    }
    let threshold = uptime_seconds.saturating_sub(120);
    let mut procs = Vec::new();

    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let Ok(pid) = cols[0].parse::<u32>() else {
            continue;
        };
        let Some(elapsed) = parse_ps_elapsed(cols[1]) else {
            continue;
        };
        if elapsed >= threshold {
            procs.push(RunningProcessInfo {
                pid,
                app: cols[2..].join(" "),
                started_ago_s: elapsed,
            });
        }
    }

    procs.sort_by_key(|a| std::cmp::Reverse(a.started_ago_s));
    procs.truncate(20);
    procs
}

fn parse_ps_elapsed(raw: &str) -> Option<u64> {
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs);
    }
    // [[dd-]hh:]mm:ss
    let (days, rest) = if let Some((d, r)) = raw.split_once('-') {
        (d.parse::<u64>().ok()?, r)
    } else {
        (0, raw)
    };
    let parts: Vec<u64> = rest
        .split(':')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    match parts.as_slice() {
        [m, s] => Some(days * 86400 + m * 60 + s),
        [h, m, s] => Some(days * 86400 + h * 3600 + m * 60 + s),
        _ => None,
    }
}

fn parse_who(raw: &str) -> Vec<SessionInfo> {
    raw.lines().filter_map(parse_who_line).collect()
}

fn parse_who_line(line: &str) -> Option<SessionInfo> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 {
        return None;
    }
    let username = cols[0].to_string();
    let tty = cols[1].to_string();

    // Format 1: 2026-11-26 10:30 (100.64.0.1)
    let login_ts = if cols[2].contains('-') && cols.len() >= 4 {
        NaiveDateTime::parse_from_str(&format!("{} {}", cols[2], cols[3]), "%Y-%m-%d %H:%M")
            .ok()
            .and_then(|dt| Local.from_local_datetime(&dt).earliest())
            .map(|dt| dt.timestamp() as f64)
            .unwrap_or(0.0)
    } else if cols.len() >= 5 {
        // Format 2: Nov 26 10:30 (100.64.0.1)
        let mut year = Local::now().year();
        let parse_with_year = |y: i32| {
            NaiveDateTime::parse_from_str(
                &format!("{} {} {} {y}", cols[2], cols[3], cols[4]),
                "%b %e %H:%M %Y",
            )
            .ok()
        };
        let mut naive = parse_with_year(year)?;
        if naive > Local::now().naive_local() {
            year -= 1;
            naive = parse_with_year(year)?;
        }
        Local
            .from_local_datetime(&naive)
            .earliest()
            .map(|dt| dt.timestamp() as f64)
            .unwrap_or(0.0)
    } else {
        0.0
    };

    let from = line
        .split('(')
        .nth(1)
        .and_then(|s| s.split(')').next())
        .map(str::to_string)
        .unwrap_or_else(|| "local".to_string());

    Some(SessionInfo {
        username,
        tty,
        from,
        login_ts,
    })
}

fn parse_hypr_monitors(raw: &str) -> Vec<DisplayInfo> {
    let Ok(Value::Array(monitors)) = serde_json::from_str::<Value>(raw.trim()) else {
        return Vec::new();
    };
    monitors
        .iter()
        .map(|m| DisplayInfo {
            id: m.get("id").and_then(Value::as_i64).unwrap_or(0) as i32,
            bounds: Bounds {
                x: m.get("x").and_then(Value::as_i64).unwrap_or(0) as i32,
                y: m.get("y").and_then(Value::as_i64).unwrap_or(0) as i32,
                w: m.get("width").and_then(Value::as_i64).unwrap_or(0) as i32,
                h: m.get("height").and_then(Value::as_i64).unwrap_or(0) as i32,
            },
            is_primary: m.get("focused").and_then(Value::as_bool).unwrap_or(false),
            scale_factor: m.get("scale").and_then(Value::as_f64).unwrap_or(1.0),
        })
        .collect()
}

fn parse_hypr_clients(raw: &str) -> Vec<WindowInfo> {
    let Ok(Value::Array(clients)) = serde_json::from_str::<Value>(raw.trim()) else {
        return Vec::new();
    };
    clients
        .iter()
        .filter(|c| {
            let mapped = c.get("mapped").and_then(Value::as_bool).unwrap_or(true);
            let hidden = c.get("hidden").and_then(Value::as_bool).unwrap_or(false);
            mapped && !hidden
        })
        .map(parse_hypr_window)
        .collect()
}

fn parse_hypr_active(raw: &str) -> Option<WindowInfo> {
    let val: Value = serde_json::from_str(raw.trim()).ok()?;
    if val.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        return None;
    }
    Some(parse_hypr_window(&val))
}

fn parse_hypr_window(val: &Value) -> WindowInfo {
    let at = val.get("at").and_then(Value::as_array);
    let size = val.get("size").and_then(Value::as_array);
    let bounds = Bounds {
        x: at
            .and_then(|a| a.first())
            .and_then(Value::as_i64)
            .unwrap_or(0) as i32,
        y: at
            .and_then(|a| a.get(1))
            .and_then(Value::as_i64)
            .unwrap_or(0) as i32,
        w: size
            .and_then(|a| a.first())
            .and_then(Value::as_i64)
            .unwrap_or(0) as i32,
        h: size
            .and_then(|a| a.get(1))
            .and_then(Value::as_i64)
            .unwrap_or(0) as i32,
    };
    WindowInfo {
        id: val
            .get("address")
            .and_then(Value::as_str)
            .unwrap_or("0x0")
            .to_string(),
        title: val
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string(),
        app: val
            .get("class")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string(),
        pid: val.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32,
        bounds,
        workspace: val
            .get("workspace")
            .and_then(|w| w.get("id"))
            .and_then(Value::as_i64)
            .unwrap_or(0) as i32,
        is_minimized: false,
        is_fullscreen: val.get("fullscreen").and_then(Value::as_i64).unwrap_or(0) > 0,
    }
}

fn parse_hypr_cursor(raw: &str) -> Option<Point> {
    let val: Value = serde_json::from_str(raw.trim()).ok()?;
    Some(Point {
        x: val.get("x").and_then(Value::as_i64)? as i32,
        y: val.get("y").and_then(Value::as_i64)? as i32,
    })
}

fn parse_xrandr(raw: &str) -> Vec<DisplayInfo> {
    let mut displays = Vec::new();
    for line in raw.lines() {
        if !line.contains(" connected") {
            continue;
        }
        let is_primary = line.contains(" primary ");
        for tok in line.split_whitespace() {
            if let Some((wh, xy)) = tok.split_once('+')
                && let Some((w_s, h_s)) = wh.split_once('x')
                && let Some((x_s, y_s)) = xy.split_once('+')
                && let (Ok(w), Ok(h), Ok(x), Ok(y)) = (
                    w_s.parse::<i32>(),
                    h_s.parse::<i32>(),
                    x_s.parse::<i32>(),
                    y_s.parse::<i32>(),
                )
            {
                displays.push(DisplayInfo {
                    id: displays.len() as i32,
                    bounds: Bounds { x, y, w, h },
                    is_primary,
                    scale_factor: 1.0,
                });
                break;
            }
        }
    }
    displays
}

fn parse_wmctrl(raw: &str) -> Vec<WindowInfo> {
    // Format: 0x04000007  0 12345  100  200  800  600 host Window Title
    raw.lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 9 {
                return None;
            }
            let id = cols[0].to_string();
            let workspace = cols[1].parse::<i32>().unwrap_or(0);
            let pid = cols[2].parse::<u32>().unwrap_or(0);
            let x = cols[3].parse::<i32>().unwrap_or(0);
            let y = cols[4].parse::<i32>().unwrap_or(0);
            let w = cols[5].parse::<i32>().unwrap_or(0);
            let h = cols[6].parse::<i32>().unwrap_or(0);
            let title = cols[8..].join(" ");
            Some(WindowInfo {
                id,
                title: title.clone(),
                app: title,
                pid,
                bounds: Bounds { x, y, w, h },
                workspace,
                is_minimized: false,
                is_fullscreen: false,
            })
        })
        .collect()
}

fn parse_xdotool_mouse(raw: &str) -> Option<Point> {
    // x:512 y:384 screen:0 window:12345
    let mut x = None;
    let mut y = None;
    for tok in raw.split_whitespace() {
        if let Some(v) = tok.strip_prefix("x:") {
            x = v.parse::<i32>().ok();
        } else if let Some(v) = tok.strip_prefix("y:") {
            y = v.parse::<i32>().ok();
        }
    }
    Some(Point { x: x?, y: y? })
}

fn parse_mac_idle(raw: &str) -> Option<u64> {
    let marker = "\"HIDIdleTime\" = ";
    let after = raw.split_once(marker)?.1.trim();
    let nanos = after.split_whitespace().next()?.parse::<u64>().ok()?;
    Some(nanos / 1_000_000)
}

fn parse_mac_displays(raw: &str) -> Vec<DisplayInfo> {
    let Ok(root) = serde_json::from_str::<Value>(raw.trim()) else {
        return Vec::new();
    };
    let mut displays = Vec::new();
    if let Some(cards) = root.get("SPDisplaysDataType").and_then(Value::as_array) {
        for card in cards {
            if let Some(ndrv) = card.get("spdisplays_ndrvs").and_then(Value::as_array) {
                for disp in ndrv {
                    let res = disp
                        .get("_spdisplays_resolution")
                        .or_else(|| disp.get("spdisplays_resolution"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let (w, h) = parse_mac_resolution(res).unwrap_or((0, 0));
                    let is_primary = disp
                        .get("spdisplays_main")
                        .and_then(Value::as_str)
                        .map(|s| s == "spdisplays_yes")
                        .unwrap_or(displays.is_empty());
                    displays.push(DisplayInfo {
                        id: displays.len() as i32,
                        bounds: Bounds { x: 0, y: 0, w, h },
                        is_primary,
                        scale_factor: 1.0,
                    });
                }
            }
        }
    }
    displays
}

fn parse_mac_resolution(raw: &str) -> Option<(i32, i32)> {
    let nums: Vec<i32> = raw
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<i32>().ok())
        .collect();
    if nums.len() >= 2 {
        Some((nums[0], nums[1]))
    } else {
        None
    }
}

fn parse_mac_front_app(raw: &str) -> Option<WindowInfo> {
    let mut name = None;
    let mut pid = 0_u32;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((_, v)) = trimmed
            .split_once("\"CFBundleName\"=")
            .or_else(|| trimmed.split_once("\"LSDisplayName\"="))
        {
            name = Some(v.trim().trim_matches('"').to_string());
        } else if let Some((_, v)) = trimmed.split_once("\"pid\"=") {
            pid = v.trim().parse::<u32>().unwrap_or(0);
        }
    }
    let app = name?;
    Some(WindowInfo {
        id: format!("mac-front-{pid}"),
        title: app.clone(),
        app,
        pid,
        bounds: Bounds {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        },
        workspace: 0,
        is_minimized: false,
        is_fullscreen: false,
    })
}

fn parse_watch_files(raw: &str) -> WatchFileState {
    let mut state = BTreeMap::new();
    for line in raw.lines() {
        let mut parts = line.splitn(5, '|');
        let (Some(c), Some(a), Some(m), Some(s), Some(path)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            continue;
        };
        state.insert(
            path.to_string(),
            WatchFileEntry {
                created: parse_epoch_opt(c),
                accessed: parse_epoch_opt(a),
                modified: parse_epoch_opt(m),
                size: s.trim().parse::<u64>().unwrap_or(0),
            },
        );
    }
    state
}

fn diff_watch_files(prev: &WatchFileState, current: &WatchFileState, now_ts: f64) -> Vec<FSEvent> {
    let now_u64 = now_ts as u64;
    let mut events = Vec::new();

    for (path, entry) in current {
        let activity = build_file_activity(
            entry.created.and_then(|t| now_u64.checked_sub(t)),
            entry.accessed.and_then(|t| now_u64.checked_sub(t)),
            entry.modified.and_then(|t| now_u64.checked_sub(t)),
        );
        match prev.get(path) {
            None => events.push(FSEvent {
                path: path.clone(),
                kind: "Create".to_string(),
                ts: now_ts,
                file_activity: activity,
            }),
            Some(old) if old.modified != entry.modified || old.size != entry.size => {
                events.push(FSEvent {
                    path: path.clone(),
                    kind: "Modify".to_string(),
                    ts: now_ts,
                    file_activity: activity,
                });
            }
            _ => {}
        }
    }

    for path in prev.keys() {
        if !current.contains_key(path) {
            events.push(FSEvent {
                path: path.clone(),
                kind: "Delete".to_string(),
                ts: now_ts,
                file_activity: None,
            });
        }
    }

    events
}

fn kb_to_gb(kb: u64) -> f64 {
    let gb = kb as f64 / 1024.0 / 1024.0;
    (gb * 100.0).round() / 100.0
}

fn bytes_to_gb(bytes: u64) -> f64 {
    let gb = bytes as f64 / 1024.0 / 1024.0 / 1024.0;
    (gb * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_listen_and_established() {
        let listen_raw = "\
KIND:proc-tcp
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12346
";
        let ports = parse_listening_ports(listen_raw);
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].addr, "0.0.0.0");
        assert_eq!(ports[0].port, 22);
        assert_eq!(ports[1].addr, "127.0.0.1");
        assert_eq!(ports[1].port, 8080);

        let estab_raw = "\
KIND:proc-tcp
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0A0000C0:C000 01010101:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 99999
   1: 0100007F:C001 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 99998
";
        let conns = parse_active_connections(estab_raw, false);
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].remote_addr, "1.1.1.1");
        assert_eq!(conns[0].remote_port, 443);

        let all = parse_active_connections(estab_raw, true);
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn parses_proc_net_route_default_gateway() {
        let raw = "\
KIND:proc-route
Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask
eth0	00000000	0101A8C0	0003	0	0	100	00000000
eth0	0001A8C0	00000000	0001	0	0	100	00FFFFFF
";
        assert_eq!(parse_default_gateway(raw), Some("192.168.1.1".to_string()));
    }

    #[test]
    fn parses_jetson_and_cloud_wake_fixture() {
        let nonce = "test123";
        let raw = format!(
            "\
===VZ_SEC:{nonce}:META===
os=Linux
kernel=4.9.253-tegra
arch=aarch64
hostname=jetson-tx2
fqdn=jetson-tx2.tailnet.ts.net
username=nvidia
uid=1000
groups=nvidia video sudo
home_dir=/home/nvidia
shell=/bin/bash
ts=1732680000
tz_offset=-0500
tz_name=/usr/share/zoneinfo/America/New_York
cpu_cores=6
dt_model=NVIDIA Jetson TX2
dt_compat=nvidia,quill,nvidia,tegra186
tegra_release=# R32 (release), REVISION: 7.4
===VZ_SEC:{nonce}:OS_RELEASE===
PRETTY_NAME=\"Ubuntu 18.04.6 LTS\"
VERSION_ID=\"18.04\"
===VZ_SEC:{nonce}:UPTIME===
86400.50 12345.00
===VZ_SEC:{nonce}:MEMINFO===
MemTotal:        8042496 kB
MemAvailable:    6144000 kB
===VZ_SEC:{nonce}:NET_ADDRS===
KIND:ip
2: eth0    inet 192.168.1.50/24 brd 192.168.1.255 scope global eth0
3: tailscale0    inet 100.64.0.9/32 scope global tailscale0
===VZ_SEC:{nonce}:GPUS===
===VZ_DONE:{nonce}===
"
        );

        let wake = parse_wake_probe(&raw, nonce, true).unwrap();
        assert_eq!(wake.machine.hostname, "jetson-tx2");
        assert_eq!(wake.machine.arch, "aarch64");
        assert_eq!(wake.machine.chassis, "SBC");
        assert_eq!(wake.datetime.timezone, "America/New_York");
        assert_eq!(wake.datetime.utc_offset_seconds, -18000);
        assert_eq!(wake.datetime.uptime_seconds, 86400);
        assert!(wake.network_identity.vpn_active);
        assert_eq!(
            wake.network_identity.vpn_interface.as_deref(),
            Some("tailscale0")
        );
        assert_eq!(wake.resources.gpus.len(), 1);
        assert_eq!(wake.resources.gpus[0].driver, "nvgpu");
    }

    #[test]
    fn parses_hyprland_snapshot_and_watch_file_diffs() {
        let nonce = "snap1";
        let raw1 = format!(
            "\
===VZ_SEC:{nonce}:META===
os=Linux
ts=1732680000
cwd=/home/m
shell=/bin/zsh
===VZ_SEC:{nonce}:HYPR_MONITORS===
[{{\"id\":0,\"x\":0,\"y\":0,\"width\":2560,\"height\":1440,\"focused\":true,\"scale\":1.25}}]
===VZ_SEC:{nonce}:HYPR_CLIENTS===
[{{\"address\":\"0x1\",\"title\":\"vim\",\"class\":\"Alacritty\",\"pid\":42,\"at\":[0,0],\"size\":[1200,800],\"workspace\":{{\"id\":1}},\"mapped\":true,\"hidden\":false,\"fullscreen\":0}}]
===VZ_SEC:{nonce}:HYPR_ACTIVE===
{{\"address\":\"0x1\",\"title\":\"vim\",\"class\":\"Alacritty\",\"pid\":42,\"at\":[0,0],\"size\":[1200,800],\"workspace\":{{\"id\":1}},\"fullscreen\":0}}
===VZ_SEC:{nonce}:HYPR_CURSOR===
{{\"x\":640,\"y\":360}}
===VZ_SEC:{nonce}:WATCH_FILES===
0|1732679990|1732679990|12|/tmp/a.txt
===VZ_DONE:{nonce}===
"
        );
        let (obs1, state1) = parse_snapshot_probe(&raw1, nonce, 10, false, None).unwrap();
        assert_eq!(obs1.displays.len(), 1);
        assert_eq!(obs1.displays[0].bounds.w, 2560);
        assert_eq!(obs1.focus.as_ref().unwrap().app, "Alacritty");
        assert_eq!(obs1.cursor.x, 640);
        assert!(obs1.fs_events.is_empty());

        let raw2 = format!(
            "\
===VZ_SEC:{nonce}:META===
os=Linux
ts=1732680005
cwd=/home/m
shell=/bin/zsh
===VZ_SEC:{nonce}:WATCH_FILES===
0|1732680004|1732680004|24|/tmp/a.txt
0|1732680005|1732680005|5|/tmp/b.txt
===VZ_DONE:{nonce}===
"
        );
        let (obs2, _) = parse_snapshot_probe(&raw2, nonce, 5010, false, state1.as_ref()).unwrap();
        assert_eq!(obs2.fs_events.len(), 2);
        assert!(
            obs2.fs_events
                .iter()
                .any(|e| e.path == "/tmp/a.txt" && e.kind == "Modify")
        );
        assert!(
            obs2.fs_events
                .iter()
                .any(|e| e.path == "/tmp/b.txt" && e.kind == "Create")
        );
    }
}
