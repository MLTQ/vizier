use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, FixedOffset, Utc};
use serde_json::Value;

use crate::observation::{
    Bounds, ConnInfo, DateTimeInfo, DisplayInfo, FilesystemInfo, GpuInfo, InstalledApp,
    ListeningPort, MachineInfo, MountInfo, NetworkIdentity, Observation, Point, RecentActivity,
    ResourceInfo, TerminalCtx, UserInfo, WakeObservation, WindowInfo,
};
use crate::remote::probe_posix::{DONE_MARKER_PREFIX, NATIVE_MARKER_PREFIX};
use crate::remote::transport::CommandOutput;

const WIN_JSON_PREFIX: &str = "===VZ_WIN_JSON:";

pub fn looks_like_windows_shell_error(output: &CommandOutput) -> bool {
    if output.success {
        return false;
    }
    let combined = format!("{} {}", output.stderr, output.stdout).to_ascii_lowercase();
    output.status_code == Some(9009)
        || combined.contains("'sh' is not recognized")
        || combined.contains("term 'sh' is not recognized")
        || combined.contains("the system cannot find the file specified")
        || combined.contains("commandnotfoundexception")
}

pub fn build_windows_wake_script(nonce: &str, try_remote_vz: bool, no_public_ip: bool) -> String {
    let mut script = String::with_capacity(3072);
    script.push_str("$ErrorActionPreference = 'SilentlyContinue'\n");
    script.push_str(&format!("$tok = '{}'\n", ps_escape(nonce)));

    if try_remote_vz {
        let vz_args = if no_public_ip {
            "--verbose --no-public-ip wake"
        } else {
            "--verbose wake"
        };
        script.push_str(&format!(
            "if (Get-Command vz -ErrorAction SilentlyContinue) {{\n\
               $out = (& vz {vz_args} 2>$null) -join \"`n\"\n\
               if ($out) {{\n\
                 Write-Output \"===VZ_NATIVE:$tok===\"\n\
                 Write-Output $out\n\
                 Write-Output \"===VZ_DONE:$tok===\"\n\
                 exit 0\n\
               }}\n\
             }}\n"
        ));
    }

    let pub_ip_block = if no_public_ip {
        "$pubIp = $null"
    } else {
        "$pubIp = try { (Invoke-RestMethod -Uri 'https://api.ipify.org' -TimeoutSec 2).Trim() } catch { $null }"
    };

    script.push_str(&format!(
        r#"
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object {{
  @{{ name = $_.Name; vram_gb = if ($_.AdapterRAM) {{ [math]::Round($_.AdapterRAM / 1GB, 2) }} else {{ $null }}; driver = $_.DriverVersion }}
}})
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {{
  @{{ path = $_.DeviceID; fs_type = $_.FileSystem; total_gb = [math]::Round($_.Size / 1GB, 2); free_gb = [math]::Round($_.FreeSpace / 1GB, 2) }}
}})
$ips = @(Get-NetIPAddress | Where-Object {{ $_.IPAddress -notlike '127.*' -and $_.IPAddress -ne '::1' -and $_.IPAddress -notlike 'fe80*' }} | ForEach-Object {{ $_.IPAddress }} | Select-Object -Unique)
$gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop
$dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object {{ $_.ServerAddresses }} | Select-Object -Unique)
$ifaces = @(Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' }} | ForEach-Object {{ $_.Name + ' ' + $_.InterfaceDescription }})
$listen = @(Get-NetTCPConnection -State Listen | Select-Object -First 40 | ForEach-Object {{
  $p = Get-Process -Id $_.OwningProcess
  @{{ port = $_.LocalPort; proto = 'tcp'; pid = $_.OwningProcess; app = if ($p) {{ $p.ProcessName }} else {{ 'unknown' }}; addr = $_.LocalAddress }}
}})
$apps = @()
foreach ($item in @(
  @('Visual Studio Code','code','ide'),
  @('Docker','docker','infra'),
  @('Python','python','runtime'),
  @('Node','node','runtime'),
  @('Git','git','other'),
  @('Tailscale','tailscale','infra')
)) {{
  if (Get-Command $item[1] -ErrorAction SilentlyContinue) {{
    $apps += @{{ name = $item[0]; id = $item[1]; kind = $item[2] }}
  }}
}}
{pub_ip_block}
$now = [DateTimeOffset]::Now
$uptime = if ($os.LastBootUpTime) {{ [int64]((Get-Date) - $os.LastBootUpTime).TotalSeconds }} else {{ 0 }}
$payload = @{{
  ts = [double]$now.ToUnixTimeSeconds()
  tz_offset = [int]$now.Offset.TotalSeconds
  timezone = [System.TimeZoneInfo]::Local.Id
  hostname = $env:COMPUTERNAME
  os_version = if ($os) {{ $os.Caption + ' ' + $os.Version }} else {{ 'Windows' }}
  kernel = if ($os) {{ $os.Version }} else {{ 'unknown' }}
  arch = $env:PROCESSOR_ARCHITECTURE
  manufacturer = if ($cs) {{ $cs.Manufacturer }} else {{ '' }}
  model = if ($cs) {{ $cs.Model }} else {{ '' }}
  username = $env:USERNAME
  home_dir = $env:USERPROFILE
  shell = 'powershell'
  uptime_seconds = $uptime
  cpu_cores = [int]$env:NUMBER_OF_PROCESSORS
  cpu_model = if ($cpu) {{ $cpu.Name }} else {{ 'unknown' }}
  ram_total_gb = if ($os) {{ [math]::Round($os.TotalVisibleMemorySize / 1MB, 2) }} else {{ 0 }}
  ram_free_gb = if ($os) {{ [math]::Round($os.FreePhysicalMemory / 1MB, 2) }} else {{ 0 }}
  gpus = $gpus
  mounts = $disks
  installed_apps = $apps
  local_ips = $ips
  public_ip = $pubIp
  ifaces = $ifaces
  default_gateway = $gw
  dns_servers = $dns
  listening_ports = $listen
}}
Write-Output "===VZ_WIN_JSON:$tok==="
Write-Output ($payload | ConvertTo-Json -Depth 6 -Compress)
Write-Output "===VZ_DONE:$tok==="
"#
    ));

    script
}

pub fn build_windows_snapshot_script(
    nonce: &str,
    try_remote_vz: bool,
    all_connections: bool,
) -> String {
    let mut script = String::with_capacity(2048);
    script.push_str("$ErrorActionPreference = 'SilentlyContinue'\n");
    script.push_str(&format!("$tok = '{}'\n", ps_escape(nonce)));

    if try_remote_vz {
        let vz_args = if all_connections {
            "--all-connections snapshot"
        } else {
            "snapshot"
        };
        script.push_str(&format!(
            "if (Get-Command vz -ErrorAction SilentlyContinue) {{\n\
               $out = (& vz {vz_args} 2>$null) -join \"`n\"\n\
               if ($out) {{\n\
                 Write-Output \"===VZ_NATIVE:$tok===\"\n\
                 Write-Output $out\n\
                 Write-Output \"===VZ_DONE:$tok===\"\n\
                 exit 0\n\
               }}\n\
             }}\n"
        ));
    }

    script.push_str(
        r#"
$now = [DateTimeOffset]::Now
$wins = @(Get-Process | Where-Object { $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle } | Select-Object -First 30 | ForEach-Object {
  @{ id = [string]$_.MainWindowHandle; title = $_.MainWindowTitle; app = $_.ProcessName; pid = $_.Id }
})
$conns = @(Get-NetTCPConnection -State Established | Select-Object -First 100 | ForEach-Object {
  $p = Get-Process -Id $_.OwningProcess
  @{ local_addr = $_.LocalAddress; local_port = $_.LocalPort; remote_addr = $_.RemoteAddress; remote_port = $_.RemotePort; pid = $_.OwningProcess; app = if ($p) { $p.ProcessName } else { 'unknown' } }
})
$displays = @(Get-CimInstance Win32_VideoController | Where-Object { $_.CurrentHorizontalResolution } | ForEach-Object {
  @{ w = [int]$_.CurrentHorizontalResolution; h = [int]$_.CurrentVerticalResolution }
})
$payload = @{
  ts = [double]$now.ToUnixTimeSeconds()
  cwd = (Get-Location).Path
  shell = 'powershell'
  windows = $wins
  displays = $displays
  conns = $conns
}
Write-Output "===VZ_WIN_JSON:$tok==="
Write-Output ($payload | ConvertTo-Json -Depth 6 -Compress)
Write-Output "===VZ_DONE:$tok==="
"#,
    );

    script
}

pub fn extract_windows_json(raw: &str, nonce: &str) -> Option<String> {
    extract_block(raw, &format!("{WIN_JSON_PREFIX}{nonce}==="), nonce)
}

pub fn extract_windows_native_json(raw: &str, nonce: &str) -> Option<String> {
    extract_block(raw, &format!("{NATIVE_MARKER_PREFIX}{nonce}==="), nonce)
}

fn extract_block(raw: &str, start_marker: &str, nonce: &str) -> Option<String> {
    let done_marker = format!("{DONE_MARKER_PREFIX}{nonce}===");
    let mut collecting = false;
    let mut out = Vec::new();
    for line in raw.lines() {
        let clean = line.trim_end_matches('\r');
        if clean == start_marker {
            collecting = true;
            continue;
        }
        if collecting {
            if clean == done_marker {
                break;
            }
            out.push(clean);
        }
    }
    if collecting {
        let joined = out.join("\n").trim().to_string();
        if !joined.is_empty() {
            return Some(joined);
        }
    }
    None
}

pub fn parse_windows_wake(raw: &str, nonce: &str, no_public_ip: bool) -> Result<WakeObservation> {
    let json_text = extract_windows_json(raw, nonce)
        .ok_or_else(|| anyhow::anyhow!("windows wake probe returned no JSON payload"))?;
    let val: Value =
        serde_json::from_str(&json_text).context("failed to parse windows wake probe JSON")?;

    let ts = val
        .get("ts")
        .and_then(Value::as_f64)
        .unwrap_or_else(local_now_ts);
    let tz_offset = val.get("tz_offset").and_then(Value::as_i64).unwrap_or(0) as i32;
    let timezone = str_field(&val, "timezone", "UTC");
    let dt = DateTime::<Utc>::from_timestamp(ts as i64, 0).unwrap_or_else(Utc::now);
    let iso = FixedOffset::east_opt(tz_offset)
        .map(|off| dt.with_timezone(&off).to_rfc3339())
        .unwrap_or_else(|| dt.to_rfc3339());
    let uptime_seconds = val
        .get("uptime_seconds")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let hostname = str_field(&val, "hostname", "unknown");
    let manufacturer = str_field(&val, "manufacturer", "").to_ascii_lowercase();
    let model = str_field(&val, "model", "").to_ascii_lowercase();
    let combined = format!("{manufacturer} {model}");
    let (is_vm, hypervisor) = if combined.contains("vmware") {
        (true, Some("VMware".to_string()))
    } else if combined.contains("virtual") || combined.contains("hyper-v") {
        (true, Some("Hyper-V".to_string()))
    } else if combined.contains("qemu") || combined.contains("kvm") {
        (true, Some("KVM/QEMU".to_string()))
    } else if combined.contains("amazon") {
        (true, Some("Amazon EC2".to_string()))
    } else if combined.contains("google") {
        (true, Some("Google Compute Engine".to_string()))
    } else {
        (false, None)
    };

    let arch = match str_field(&val, "arch", "unknown").as_str() {
        "AMD64" | "amd64" => "x86_64".to_string(),
        "ARM64" | "arm64" => "aarch64".to_string(),
        other => other.to_string(),
    };

    let ifaces = string_vec(val.get("ifaces"));
    let vpn_interface = ifaces.iter().find_map(|name| {
        let low = name.to_ascii_lowercase();
        if low.contains("tailscale")
            || low.contains("wireguard")
            || low.contains("zerotier")
            || low.contains("vpn")
        {
            Some(name.split_whitespace().next().unwrap_or(name).to_string())
        } else {
            None
        }
    });

    let mounts = array_items(val.get("mounts"))
        .into_iter()
        .map(|m| MountInfo {
            path: str_field(m, "path", ""),
            fs_type: str_field(m, "fs_type", "NTFS"),
            total_gb: m.get("total_gb").and_then(Value::as_f64).unwrap_or(0.0),
            free_gb: m.get("free_gb").and_then(Value::as_f64).unwrap_or(0.0),
        })
        .collect();

    let installed_apps = array_items(val.get("installed_apps"))
        .into_iter()
        .map(|a| InstalledApp {
            name: str_field(a, "name", ""),
            id: str_field(a, "id", ""),
            kind: str_field(a, "kind", "other"),
            version: None,
        })
        .collect();

    let gpus = array_items(val.get("gpus"))
        .into_iter()
        .map(|g| GpuInfo {
            name: str_field(g, "name", "unknown"),
            vram_gb: g.get("vram_gb").and_then(Value::as_f64),
            driver: str_field(g, "driver", "unknown"),
        })
        .collect();

    let listening_ports = array_items(val.get("listening_ports"))
        .into_iter()
        .filter_map(|p| {
            Some(ListeningPort {
                port: p.get("port").and_then(Value::as_u64)? as u16,
                proto: "tcp".to_string(),
                pid: p.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32,
                app: str_field(p, "app", "unknown"),
                addr: str_field(p, "addr", "0.0.0.0"),
            })
        })
        .collect();

    let username = str_field(&val, "username", "unknown");

    Ok(WakeObservation {
        schema_version: 1,
        ts,
        remote: None,
        machine: MachineInfo {
            hostname: hostname.clone(),
            os: "Windows".to_string(),
            os_version: str_field(&val, "os_version", "Windows"),
            kernel: str_field(&val, "kernel", "unknown"),
            arch,
            is_vm,
            is_container: false,
            hypervisor,
            chassis: if is_vm {
                "VM".to_string()
            } else {
                "Desktop".to_string()
            },
        },
        user: UserInfo {
            username: username.clone(),
            full_name: username,
            home_dir: str_field(&val, "home_dir", ""),
            shell: str_field(&val, "shell", "powershell"),
            uid: 0,
            groups: Vec::new(),
        },
        datetime: DateTimeInfo {
            ts,
            iso,
            timezone,
            utc_offset_seconds: tz_offset,
            uptime_seconds,
            login_ts: ts - uptime_seconds as f64,
        },
        filesystem: FilesystemInfo {
            home_tree: Vec::new(),
            recent_files: Vec::new(),
            mounts,
        },
        installed_apps,
        network_identity: NetworkIdentity {
            local_ips: string_vec(val.get("local_ips")),
            public_ip: if no_public_ip {
                None
            } else {
                val.get("public_ip")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            },
            vpn_active: vpn_interface.is_some(),
            vpn_interface,
            default_gateway: val
                .get("default_gateway")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            dns_servers: string_vec(val.get("dns_servers")),
            hostname_fqdn: Some(hostname),
        },
        listening_ports,
        resources: ResourceInfo {
            cpu_cores: val.get("cpu_cores").and_then(Value::as_u64).unwrap_or(1) as u32,
            cpu_model: str_field(&val, "cpu_model", "unknown"),
            ram_total_gb: val
                .get("ram_total_gb")
                .and_then(Value::as_f64)
                .unwrap_or(0.0),
            ram_free_gb: val
                .get("ram_free_gb")
                .and_then(Value::as_f64)
                .unwrap_or(0.0),
            gpus,
        },
        recent_activity: RecentActivity {
            shell_history: Vec::new(),
            running_since_boot: Vec::new(),
        },
        other_sessions: Vec::new(),
    })
}

pub fn parse_windows_snapshot(
    raw: &str,
    nonce: &str,
    monotonic_ms: u64,
    all_connections: bool,
) -> Result<Observation> {
    let json_text = extract_windows_json(raw, nonce)
        .ok_or_else(|| anyhow::anyhow!("windows snapshot probe returned no JSON payload"))?;
    let val: Value =
        serde_json::from_str(&json_text).context("failed to parse windows snapshot probe JSON")?;

    let ts = val
        .get("ts")
        .and_then(Value::as_f64)
        .unwrap_or_else(local_now_ts);

    let windows: Vec<WindowInfo> = array_items(val.get("windows"))
        .into_iter()
        .map(|w| WindowInfo {
            id: str_field(w, "id", "0"),
            title: str_field(w, "title", "unknown"),
            app: str_field(w, "app", "unknown"),
            pid: w.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32,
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
        .collect();

    let displays: Vec<DisplayInfo> = array_items(val.get("displays"))
        .into_iter()
        .enumerate()
        .map(|(idx, d)| DisplayInfo {
            id: idx as i32,
            bounds: Bounds {
                x: 0,
                y: 0,
                w: d.get("w").and_then(Value::as_i64).unwrap_or(0) as i32,
                h: d.get("h").and_then(Value::as_i64).unwrap_or(0) as i32,
            },
            is_primary: idx == 0,
            scale_factor: 1.0,
        })
        .collect();

    let net_connections: Vec<ConnInfo> = array_items(val.get("conns"))
        .into_iter()
        .filter_map(|c| {
            let local_addr = str_field(c, "local_addr", "");
            let remote_addr = str_field(c, "remote_addr", "");
            if !all_connections && (is_loopback(&local_addr) || is_loopback(&remote_addr)) {
                return None;
            }
            Some(ConnInfo {
                proto: "tcp".to_string(),
                local_port: c.get("local_port").and_then(Value::as_u64).unwrap_or(0) as u16,
                remote_addr,
                remote_port: c.get("remote_port").and_then(Value::as_u64).unwrap_or(0) as u16,
                pid: c.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32,
                app: str_field(c, "app", "unknown"),
                state: "ESTABLISHED".to_string(),
                connection_count: None,
                remote_host_count: None,
            })
        })
        .collect();

    let focus = windows.first().cloned();
    let cwd = val.get("cwd").and_then(Value::as_str).map(str::to_string);
    let terminal_ctx = cwd.map(|cwd| TerminalCtx {
        cwd,
        shell: str_field(&val, "shell", "powershell"),
    });

    if windows.is_empty() && terminal_ctx.is_none() && net_connections.is_empty() {
        bail!("windows snapshot probe returned empty data");
    }

    Ok(Observation {
        schema_version: 1,
        ts,
        monotonic_ms,
        remote: None,
        idle_ms: 0,
        focus,
        windows,
        cursor: Point { x: 0, y: 0 },
        displays,
        terminal_ctx,
        net_connections,
        fs_events: Vec::new(),
    })
}

fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

fn str_field(val: &Value, key: &str, fallback: &str) -> String {
    val.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .to_string()
}

fn array_items(val: Option<&Value>) -> Vec<&Value> {
    match val {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(obj @ Value::Object(_)) => vec![obj],
        _ => Vec::new(),
    }
}

fn string_vec(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn is_loopback(addr: &str) -> bool {
    addr == "::1" || addr.starts_with("127.") || addr == "localhost"
}

fn local_now_ts() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_wake_payload() {
        let nonce = "w1";
        let raw = format!(
            "===VZ_WIN_JSON:{nonce}===\n\
            {{\"ts\":1732680000,\"tz_offset\":-18000,\"timezone\":\"Eastern Standard Time\",\"hostname\":\"GAMING-PC\",\"os_version\":\"Microsoft Windows 11 Pro 10.0.22631\",\"kernel\":\"10.0.22631\",\"arch\":\"AMD64\",\"manufacturer\":\"ASUS\",\"model\":\"ROG\",\"username\":\"m\",\"home_dir\":\"C:\\\\Users\\\\m\",\"shell\":\"powershell\",\"uptime_seconds\":3600,\"cpu_cores\":16,\"cpu_model\":\"AMD Ryzen 9\",\"ram_total_gb\":32.0,\"ram_free_gb\":18.5,\"gpus\":[{{\"name\":\"RTX 4090\",\"vram_gb\":24.0,\"driver\":\"560.94\"}}],\"mounts\":[{{\"path\":\"C:\",\"fs_type\":\"NTFS\",\"total_gb\":1000.0,\"free_gb\":400.0}}],\"installed_apps\":[],\"local_ips\":[\"192.168.1.99\",\"100.64.0.7\"],\"ifaces\":[\"Tailscale Tailscale Tunnel\"],\"default_gateway\":\"192.168.1.1\",\"dns_servers\":[\"1.1.1.1\"],\"listening_ports\":[{{\"port\":22,\"proto\":\"tcp\",\"pid\":100,\"app\":\"sshd\",\"addr\":\"0.0.0.0\"}}]}}\n\
            ===VZ_DONE:{nonce}===\n"
        );
        let wake = parse_windows_wake(&raw, nonce, true).unwrap();
        assert_eq!(wake.machine.os, "Windows");
        assert_eq!(wake.machine.arch, "x86_64");
        assert_eq!(wake.machine.hostname, "GAMING-PC");
        assert!(wake.network_identity.vpn_active);
        assert_eq!(wake.resources.gpus[0].name, "RTX 4090");
        assert_eq!(wake.listening_ports[0].port, 22);
    }

    #[test]
    fn parses_windows_snapshot_payload() {
        let nonce = "w2";
        let raw = format!(
            "===VZ_WIN_JSON:{nonce}===\n\
            {{\"ts\":1732680001,\"cwd\":\"C:\\\\Users\\\\m\",\"shell\":\"powershell\",\"windows\":[{{\"id\":\"123\",\"title\":\"PowerShell\",\"app\":\"WindowsTerminal\",\"pid\":555}}],\"displays\":[{{\"w\":3840,\"h\":2160}}],\"conns\":[{{\"local_addr\":\"192.168.1.99\",\"local_port\":55555,\"remote_addr\":\"1.1.1.1\",\"remote_port\":443,\"pid\":555,\"app\":\"chrome\"}},{{\"local_addr\":\"127.0.0.1\",\"local_port\":50000,\"remote_addr\":\"127.0.0.1\",\"remote_port\":8080,\"pid\":10,\"app\":\"local\"}}]}}\n\
            ===VZ_DONE:{nonce}===\n"
        );
        let obs = parse_windows_snapshot(&raw, nonce, 100, false).unwrap();
        assert_eq!(obs.windows.len(), 1);
        assert_eq!(obs.displays[0].bounds.w, 3840);
        assert_eq!(obs.net_connections.len(), 1);
        assert_eq!(obs.net_connections[0].remote_addr, "1.1.1.1");
    }
}
