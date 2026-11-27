use crate::remote::transport::shell_quote;

pub const NATIVE_MARKER_PREFIX: &str = "===VZ_NATIVE:";
pub const SECTION_MARKER_PREFIX: &str = "===VZ_SEC:";
pub const DONE_MARKER_PREFIX: &str = "===VZ_DONE:";

pub fn build_wake_script(nonce: &str, try_remote_vz: bool, no_public_ip: bool) -> String {
    let mut script = String::with_capacity(6144);
    script.push_str("LC_ALL=C; export LC_ALL\n");
    script.push_str(&format!("_VZ_T={}\n", shell_quote(nonce)));
    script.push_str("_vz_sec() { printf '===VZ_SEC:%s:%s===\\n' \"$_VZ_T\" \"$1\"; }\n");

    if try_remote_vz {
        let mut vz_cmd = String::from("vz --verbose");
        if no_public_ip {
            vz_cmd.push_str(" --no-public-ip");
        }
        vz_cmd.push_str(" wake");
        script.push_str(&format!(
            "if command -v vz >/dev/null 2>&1; then\n\
             _vz_out=$({vz_cmd} 2>/dev/null)\n\
             if [ -n \"$_vz_out\" ]; then\n\
               printf '===VZ_NATIVE:%s===\\n%s\\n===VZ_DONE:%s===\\n' \"$_VZ_T\" \"$_vz_out\" \"$_VZ_T\"\n\
               exit 0\n\
             fi\n\
             fi\n"
        ));
    }

    let pub_ip_flag = if no_public_ip { "1" } else { "0" };
    script.push_str(&format!("_VZ_NO_PUB={pub_ip_flag}\n"));

    script.push_str(WAKE_PROBE_BODY);
    script.push_str("printf '===VZ_DONE:%s===\\n' \"$_VZ_T\"\n");
    script
}

pub fn build_oneshot_snapshot_script(
    nonce: &str,
    try_remote_vz: bool,
    all_connections: bool,
    watch_path: Option<&str>,
) -> String {
    let mut script = String::with_capacity(4096);
    script.push_str("LC_ALL=C; export LC_ALL\n");
    script.push_str(&format!("_VZ_T={}\n", shell_quote(nonce)));

    if try_remote_vz {
        let mut vz_cmd = String::from("vz");
        if all_connections {
            vz_cmd.push_str(" --all-connections");
        }
        if let Some(path) = watch_path {
            vz_cmd.push_str(" --watch-path ");
            vz_cmd.push_str(&shell_quote(path));
        }
        vz_cmd.push_str(" snapshot");
        script.push_str(&format!(
            "if command -v vz >/dev/null 2>&1; then\n\
             _vz_out=$({vz_cmd} 2>/dev/null)\n\
             if [ -n \"$_vz_out\" ]; then\n\
               printf '===VZ_NATIVE:%s===\\n%s\\n===VZ_DONE:%s===\\n' \"$_VZ_T\" \"$_vz_out\" \"$_VZ_T\"\n\
               exit 0\n\
             fi\n\
             fi\n"
        ));
    }

    script.push_str(SNAPSHOT_FN_DEFS);
    let all_flag = if all_connections { "1" } else { "0" };
    let wp = watch_path.unwrap_or("");
    script.push_str(&format!(
        "_vz_snap \"$_VZ_T\" {all_flag} {}\n",
        shell_quote(wp)
    ));
    script
}

pub fn build_persistent_snapshot_init_script() -> String {
    let mut script = String::with_capacity(4096);
    script.push_str("LC_ALL=C; export LC_ALL\n");
    script.push_str(SNAPSHOT_FN_DEFS);
    script
}

pub fn build_persistent_snapshot_tick_cmd(
    nonce: &str,
    try_remote_vz: bool,
    all_connections: bool,
    watch_path: Option<&str>,
) -> String {
    let all_flag = if all_connections { "1" } else { "0" };
    let wp = watch_path.unwrap_or("");
    if try_remote_vz {
        format!(
            "_vz_snap_or_native {} {all_flag} {}",
            shell_quote(nonce),
            shell_quote(wp)
        )
    } else {
        format!(
            "_vz_snap {} {all_flag} {}",
            shell_quote(nonce),
            shell_quote(wp)
        )
    }
}

const WAKE_PROBE_BODY: &str = r#"
_vz_os=$(uname -s 2>/dev/null || echo unknown)
_vz_kernel=$(uname -r 2>/dev/null || echo unknown)
_vz_arch=$(uname -m 2>/dev/null || echo unknown)
_vz_host=$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown)
_vz_fqdn=$(hostname -f 2>/dev/null || echo "$_vz_host")
_vz_user=$(id -un 2>/dev/null || whoami 2>/dev/null || echo "${USER:-unknown}")
_vz_uid=$(id -u 2>/dev/null || echo 0)
_vz_groups=$(id -Gn 2>/dev/null || true)
_vz_home="${HOME:-}"
if [ -z "$_vz_home" ]; then
  _vz_home=$(eval echo "~" 2>/dev/null || echo "/")
fi
_vz_shell="${SHELL:-unknown}"
_vz_ts=$(date +%s 2>/dev/null || true)
_vz_tz_off=$(date +%z 2>/dev/null || true)
_vz_tz_name=$(cat /etc/timezone 2>/dev/null || readlink /etc/localtime 2>/dev/null || date +%Z 2>/dev/null || true)

_vz_sec META
printf 'os=%s\n' "$_vz_os"
printf 'kernel=%s\n' "$_vz_kernel"
printf 'arch=%s\n' "$_vz_arch"
printf 'hostname=%s\n' "$_vz_host"
printf 'fqdn=%s\n' "$_vz_fqdn"
printf 'username=%s\n' "$_vz_user"
printf 'uid=%s\n' "$_vz_uid"
printf 'groups=%s\n' "$_vz_groups"
printf 'home_dir=%s\n' "$_vz_home"
printf 'shell=%s\n' "$_vz_shell"
printf 'ts=%s\n' "$_vz_ts"
printf 'tz_offset=%s\n' "$_vz_tz_off"
printf 'tz_name=%s\n' "$_vz_tz_name"
if [ "$_vz_os" = "Darwin" ]; then
  printf 'full_name=%s\n' "$(id -F 2>/dev/null || true)"
  printf 'sw_vers=%s\n' "$(sw_vers -productVersion 2>/dev/null || true)"
  printf 'hw_model=%s\n' "$(sysctl -n hw.model 2>/dev/null || true)"
  printf 'cpu_cores=%s\n' "$(sysctl -n hw.ncpu 2>/dev/null || true)"
  printf 'cpu_model=%s\n' "$(sysctl -n machdep.cpu.brand_string 2>/dev/null || true)"
  printf 'mem_bytes=%s\n' "$(sysctl -n hw.memsize 2>/dev/null || true)"
  printf 'boottime=%s\n' "$(sysctl -n kern.boottime 2>/dev/null || true)"
  printf 'cpu_features=%s\n' "$(sysctl -n machdep.cpu.features 2>/dev/null || true)"
else
  _vz_gecos=""
  if command -v getent >/dev/null 2>&1; then
    _vz_gecos=$(getent passwd "$_vz_user" 2>/dev/null | cut -d: -f5 | cut -d, -f1)
  elif [ -r /etc/passwd ]; then
    _vz_gecos=$(grep "^${_vz_user}:" /etc/passwd 2>/dev/null | head -n 1 | cut -d: -f5 | cut -d, -f1)
  fi
  printf 'full_name=%s\n' "$_vz_gecos"
  printf 'cpu_cores=%s\n' "$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || true)"
  printf 'chassis_type=%s\n' "$(cat /sys/class/dmi/id/chassis_type 2>/dev/null || true)"
  printf 'sys_vendor=%s\n' "$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null || true)"
  printf 'product_name=%s\n' "$(cat /sys/class/dmi/id/product_name 2>/dev/null || true)"
  printf 'dt_model=%s\n' "$(tr -d '\000' </proc/device-tree/model 2>/dev/null || true)"
  printf 'dt_compat=%s\n' "$(tr '\000' ',' </proc/device-tree/compatible 2>/dev/null || true)"
  printf 'tegra_release=%s\n' "$(head -n 1 /etc/nv_tegra_release 2>/dev/null || true)"
  if command -v systemd-detect-virt >/dev/null 2>&1; then
    printf 'detect_virt=%s\n' "$(systemd-detect-virt 2>/dev/null || true)"
  fi
  if command -v getprop >/dev/null 2>&1; then
    printf 'android_release=%s\n' "$(getprop ro.build.version.release 2>/dev/null || true)"
    printf 'android_model=%s\n' "$(getprop ro.product.model 2>/dev/null || true)"
  fi
  [ -f /.dockerenv ] && printf 'dockerenv=1\n'
  [ -f /run/.containerenv ] && printf 'containerenv=1\n'
fi

_vz_sec OS_RELEASE
cat /etc/os-release 2>/dev/null || cat /etc/starfish-release 2>/dev/null || cat /etc/lsb-release 2>/dev/null || true

_vz_sec CGROUP
cat /proc/1/cgroup 2>/dev/null || true

_vz_sec UPTIME
if [ -r /proc/uptime ]; then
  cat /proc/uptime 2>/dev/null || true
fi

_vz_sec CPUINFO
if [ -r /proc/cpuinfo ]; then
  grep -E '^(model name|Hardware|Model|flags|Features)' /proc/cpuinfo 2>/dev/null | head -n 40 || true
fi

_vz_sec MEMINFO
if [ -r /proc/meminfo ]; then
  grep -E '^(MemTotal|MemAvailable|MemFree|Buffers|Cached):' /proc/meminfo 2>/dev/null || true
elif [ "$_vz_os" = "Darwin" ]; then
  vm_stat 2>/dev/null || true
fi

_vz_sec GPUS
if command -v nvidia-smi >/dev/null 2>&1; then
  printf 'KIND:nvidia-smi\n'
  nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader,nounits 2>/dev/null || true
fi
if [ "$_vz_os" = "Darwin" ]; then
  printf 'KIND:mac-profiler\n'
  system_profiler SPDisplaysDataType -json 2>/dev/null || true
else
  if command -v lspci >/dev/null 2>&1; then
    printf 'KIND:lspci\n'
    lspci 2>/dev/null | grep -E 'VGA|3D controller|Display controller' || true
  fi
  if [ -d /sys/class/drm ]; then
    printf 'KIND:drm\n'
    for _c in /sys/class/drm/card[0-9]/device/uevent; do
      [ -r "$_c" ] || continue
      printf 'CARD:%s\n' "$_c"
      cat "$_c" 2>/dev/null || true
    done
  fi
fi

_vz_sec MOUNTS_DF
df -kP 2>/dev/null || df -k 2>/dev/null || true

_vz_sec MOUNTS_TYPE
if [ -r /proc/mounts ]; then
  cat /proc/mounts 2>/dev/null || true
else
  mount 2>/dev/null || true
fi

_vz_sec HOME_TREE
if [ -d "$_vz_home" ]; then
  _cnt=0
  for _d in "$_vz_home"/*; do
    [ -d "$_d" ] || continue
    _cnt=$((_cnt + 1))
    [ "$_cnt" -gt 20 ] && break
    _name=$(basename "$_d")
    printf 'DIR\t%s\n' "$_name"
    _ccnt=0
    for _c in "$_d"/*; do
      [ -e "$_c" ] || continue
      _ccnt=$((_ccnt + 1))
      printf 'CHILD\t%s\t%s\n' "$_name" "$(basename "$_c")"
      [ "$_ccnt" -ge 21 ] && break
    done
  done
fi

_vz_sec RECENT_FILES
if [ -d "$_vz_home" ] && command -v find >/dev/null 2>&1; then
  _stat_mode=""
  if stat -c '%W|%X|%Y' "$_vz_home" >/dev/null 2>&1; then
    _stat_mode="gnu"
  elif stat -c '%X|%Y' "$_vz_home" >/dev/null 2>&1; then
    _stat_mode="busybox"
  elif stat -f '%B|%a|%m' "$_vz_home" >/dev/null 2>&1; then
    _stat_mode="bsd"
  fi
  if [ -n "$_stat_mode" ]; then
    find "$_vz_home" -maxdepth 4 \
      \( -name .git -o -name node_modules -o -name .cache -o -name target -o -name Library -o -name .local -o -name .cargo \) -prune \
      -o -type f -print 2>/dev/null | head -n 400 | while IFS= read -r _f; do
      if [ "$_stat_mode" = "gnu" ]; then
        _st=$(stat -c '%W|%X|%Y' "$_f" 2>/dev/null || true)
      elif [ "$_stat_mode" = "busybox" ]; then
        _st=$(stat -c '0|%X|%Y' "$_f" 2>/dev/null || true)
      else
        _st=$(stat -f '%B|%a|%m' "$_f" 2>/dev/null || true)
      fi
      [ -n "$_st" ] && printf '%s|%s\n' "$_st" "$_f"
    done
  fi
fi

_vz_sec INSTALLED_APPS
for _pair in \
  "Visual Studio Code|code|ide" \
  "Firefox|firefox|browser" \
  "Google Chrome|google-chrome|browser" \
  "Chromium|chromium|browser" \
  "Alacritty|alacritty|terminal" \
  "Kitty|kitty|terminal" \
  "WezTerm|wezterm|terminal" \
  "Ghostty|ghostty|terminal" \
  "Neovim|nvim|editor" \
  "Vim|vim|editor" \
  "tmux|tmux|terminal" \
  "Docker|docker|infra" \
  "Podman|podman|infra" \
  "kubectl|kubectl|infra" \
  "Tailscale|tailscale|infra" \
  "Ollama|ollama|ml" \
  "NVIDIA SMI|nvidia-smi|ml" \
  "Python|python3|runtime" \
  "Node|node|runtime" \
  "Rust|rustc|runtime" \
  "Go|go|runtime" \
  "Git|git|other" \
  "FFmpeg|ffmpeg|media"; do
  _aname=$(printf '%s' "$_pair" | cut -d'|' -f1)
  _aid=$(printf '%s' "$_pair" | cut -d'|' -f2)
  _akind=$(printf '%s' "$_pair" | cut -d'|' -f3)
  _found=0
  if command -v "$_aid" >/dev/null 2>&1; then
    _found=1
  elif [ -d "/Applications/${_aname}.app" ]; then
    _found=1
  fi
  if [ "$_found" = "1" ]; then
    _ver=""
    if [ "$_aid" = "python3" ]; then
      _ver=$(python3 --version 2>&1 | head -n 1 || true)
    elif [ "$_aid" = "node" ]; then
      _ver=$(node --version 2>&1 | head -n 1 || true)
    fi
    printf '%s|%s|%s|%s\n' "$_aname" "$_aid" "$_akind" "$_ver"
  fi
done

_vz_sec NET_ADDRS
if command -v ip >/dev/null 2>&1; then
  printf 'KIND:ip\n'
  ip -o addr show 2>/dev/null || true
elif command -v ifconfig >/dev/null 2>&1; then
  printf 'KIND:ifconfig\n'
  ifconfig -a 2>/dev/null || ifconfig 2>/dev/null || true
fi

_vz_sec NET_ROUTE
if [ "$_vz_os" = "Darwin" ]; then
  printf 'KIND:netstat-nr\n'
  netstat -nr 2>/dev/null || true
elif command -v ip >/dev/null 2>&1; then
  printf 'KIND:ip-route\n'
  ip route show default 2>/dev/null || true
elif [ -r /proc/net/route ]; then
  printf 'KIND:proc-route\n'
  cat /proc/net/route 2>/dev/null || true
elif command -v netstat >/dev/null 2>&1; then
  printf 'KIND:netstat-nr\n'
  netstat -nr 2>/dev/null || true
fi

_vz_sec NET_DNS
if [ "$_vz_os" = "Darwin" ] && command -v scutil >/dev/null 2>&1; then
  printf 'KIND:scutil\n'
  scutil --dns 2>/dev/null || true
else
  printf 'KIND:resolv\n'
  cat /etc/resolv.conf 2>/dev/null || true
fi

_vz_sec PUBLIC_IP
if [ "$_VZ_NO_PUB" != "1" ]; then
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --connect-timeout 1 --max-time 2 https://api.ipify.org 2>/dev/null || true
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- -T 2 https://api.ipify.org 2>/dev/null || true
  fi
  printf '\n'
fi

_vz_sec LISTEN_PORTS
if [ "$_vz_os" = "Darwin" ] && command -v lsof >/dev/null 2>&1; then
  printf 'KIND:lsof\n'
  lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null || true
elif command -v ss >/dev/null 2>&1; then
  printf 'KIND:ss\n'
  ss -lntpH 2>/dev/null || ss -lntH 2>/dev/null || true
elif command -v netstat >/dev/null 2>&1; then
  printf 'KIND:netstat\n'
  netstat -lntp 2>/dev/null || netstat -lnt 2>/dev/null || netstat -an 2>/dev/null || true
elif [ -r /proc/net/tcp ]; then
  printf 'KIND:proc-tcp\n'
  cat /proc/net/tcp 2>/dev/null || true
  if [ -r /proc/net/tcp6 ]; then
    printf 'KIND:proc-tcp6\n'
    cat /proc/net/tcp6 2>/dev/null || true
  fi
fi

_vz_sec SHELL_HISTORY
for _hf in "$_vz_home/.zsh_history" "$_vz_home/.bash_history" "$_vz_home/.ash_history" "$_vz_home/.history"; do
  if [ -r "$_hf" ]; then
    tail -n 25 "$_hf" 2>/dev/null || true
    break
  fi
done

_vz_sec PROCS
ps -eo pid=,etimes=,comm= 2>/dev/null || ps -eo pid=,etime=,comm= 2>/dev/null || true

_vz_sec WHO
who 2>/dev/null || true
"#;

const SNAPSHOT_FN_DEFS: &str = r#"
_vz_snap_or_native() {
  _tok="$1"
  _all="$2"
  _wp="$3"
  if command -v vz >/dev/null 2>&1; then
    _args="snapshot"
    if [ "$_all" = "1" ]; then
      _args="--all-connections $_args"
    fi
    if [ -n "$_wp" ]; then
      _vz_out=$(vz --watch-path "$_wp" $_args 2>/dev/null)
    else
      _vz_out=$(vz $_args 2>/dev/null)
    fi
    if [ -n "$_vz_out" ]; then
      printf '===VZ_NATIVE:%s===\n%s\n===VZ_DONE:%s===\n' "$_tok" "$_vz_out" "$_tok"
      return 0
    fi
  fi
  _vz_snap "$_tok" "$_all" "$_wp"
}

_vz_find_hypr_sig() {
  if [ -n "${HYPRLAND_INSTANCE_SIGNATURE:-}" ]; then
    printf '%s' "$HYPRLAND_INSTANCE_SIGNATURE"
    return 0
  fi
  _rt="${XDG_RUNTIME_DIR:-/run/user/$(id -u 2>/dev/null || echo 0)}"
  if [ -d "$_rt/hypr" ]; then
    for _sock in "$_rt"/hypr/*/.socket.sock; do
      [ -S "$_sock" ] || continue
      _dir=$(dirname "$_sock")
      basename "$_dir"
      return 0
    done
  fi
  return 1
}

_vz_snap() {
  _tok="$1"
  _all="$2"
  _wp="$3"
  _os=$(uname -s 2>/dev/null || echo unknown)
  _ts=$(date +%s 2>/dev/null || true)

  printf '===VZ_SEC:%s:META===\n' "$_tok"
  printf 'os=%s\n' "$_os"
  printf 'ts=%s\n' "$_ts"
  printf 'cwd=%s\n' "$(pwd 2>/dev/null || true)"
  printf 'shell=%s\n' "${SHELL:-unknown}"
  printf 'term=%s\n' "${TERM:-}"
  printf 'term_program=%s\n' "${TERM_PROGRAM:-}"
  printf 'pid=%s\n' "$$"

  if [ "$_os" = "Darwin" ]; then
    printf '===VZ_SEC:%s:MAC_IDLE===\n' "$_tok"
    ioreg -c IOHIDSystem 2>/dev/null | grep HIDIdleTime | head -n 1 || true

    printf '===VZ_SEC:%s:MAC_DISPLAYS===\n' "$_tok"
    system_profiler SPDisplaysDataType -json 2>/dev/null || true

    if command -v lsappinfo >/dev/null 2>&1; then
      printf '===VZ_SEC:%s:MAC_FRONT===\n' "$_tok"
      _asn=$(lsappinfo front 2>/dev/null || true)
      if [ -n "$_asn" ]; then
        lsappinfo info -only name,pid "$_asn" 2>/dev/null || true
      fi
    fi

    printf '===VZ_SEC:%s:NET_CONNS===\n' "$_tok"
    if command -v lsof >/dev/null 2>&1; then
      printf 'KIND:lsof\n'
      lsof -nP -iTCP -sTCP:ESTABLISHED 2>/dev/null || true
    fi
  else
    _hsig=$(_vz_find_hypr_sig 2>/dev/null || true)
    if [ -n "$_hsig" ] && command -v hyprctl >/dev/null 2>&1; then
      _rt="${XDG_RUNTIME_DIR:-/run/user/$(id -u 2>/dev/null || echo 0)}"
      printf '===VZ_SEC:%s:HYPR_MONITORS===\n' "$_tok"
      XDG_RUNTIME_DIR="$_rt" HYPRLAND_INSTANCE_SIGNATURE="$_hsig" hyprctl -j monitors 2>/dev/null || true
      printf '\n===VZ_SEC:%s:HYPR_CLIENTS===\n' "$_tok"
      XDG_RUNTIME_DIR="$_rt" HYPRLAND_INSTANCE_SIGNATURE="$_hsig" hyprctl -j clients 2>/dev/null || true
      printf '\n===VZ_SEC:%s:HYPR_ACTIVE===\n' "$_tok"
      XDG_RUNTIME_DIR="$_rt" HYPRLAND_INSTANCE_SIGNATURE="$_hsig" hyprctl -j activewindow 2>/dev/null || true
      printf '\n===VZ_SEC:%s:HYPR_CURSOR===\n' "$_tok"
      XDG_RUNTIME_DIR="$_rt" HYPRLAND_INSTANCE_SIGNATURE="$_hsig" hyprctl -j cursorpos 2>/dev/null || true
      printf '\n'
    elif [ -n "${DISPLAY:-}" ] || [ -S /tmp/.X11-unix/X0 ]; then
      _disp="${DISPLAY:-:0}"
      if command -v xrandr >/dev/null 2>&1; then
        printf '===VZ_SEC:%s:X11_XRANDR===\n' "$_tok"
        DISPLAY="$_disp" xrandr --current 2>/dev/null || true
      fi
      if command -v wmctrl >/dev/null 2>&1; then
        printf '===VZ_SEC:%s:X11_WMCTRL===\n' "$_tok"
        DISPLAY="$_disp" wmctrl -lGp 2>/dev/null || true
      fi
      if command -v xdotool >/dev/null 2>&1; then
        printf '===VZ_SEC:%s:X11_ACTIVE===\n' "$_tok"
        _aw=$(DISPLAY="$_disp" xdotool getactivewindow 2>/dev/null || true)
        if [ -n "$_aw" ]; then
          printf 'id=%s\n' "$_aw"
          printf 'pid=%s\n' "$(DISPLAY="$_disp" xdotool getwindowpid "$_aw" 2>/dev/null || true)"
          printf 'title=%s\n' "$(DISPLAY="$_disp" xdotool getwindowname "$_aw" 2>/dev/null || true)"
        fi
        printf 'mouse=%s\n' "$(DISPLAY="$_disp" xdotool getmouselocation 2>/dev/null || true)"
      fi
      if command -v xprintidle >/dev/null 2>&1; then
        printf '===VZ_SEC:%s:X11_IDLE===\n' "$_tok"
        DISPLAY="$_disp" xprintidle 2>/dev/null || true
      fi
    fi

    printf '===VZ_SEC:%s:NET_CONNS===\n' "$_tok"
    if command -v ss >/dev/null 2>&1; then
      printf 'KIND:ss\n'
      ss -ntpH 2>/dev/null || ss -ntH 2>/dev/null || true
    elif command -v netstat >/dev/null 2>&1; then
      printf 'KIND:netstat\n'
      netstat -ntp 2>/dev/null || netstat -nt 2>/dev/null || netstat -an 2>/dev/null || true
    elif [ -r /proc/net/tcp ]; then
      printf 'KIND:proc-tcp\n'
      cat /proc/net/tcp 2>/dev/null || true
      if [ -r /proc/net/tcp6 ]; then
        printf 'KIND:proc-tcp6\n'
        cat /proc/net/tcp6 2>/dev/null || true
      fi
    fi
  fi

  if [ -n "$_wp" ] && [ -e "$_wp" ] && command -v find >/dev/null 2>&1; then
    printf '===VZ_SEC:%s:WATCH_FILES===\n' "$_tok"
    _sm=""
    if stat -c '%W|%X|%Y|%s' "$_wp" >/dev/null 2>&1; then
      _sm="gnu"
    elif stat -c '%X|%Y|%s' "$_wp" >/dev/null 2>&1; then
      _sm="busybox"
    elif stat -f '%B|%a|%m|%z' "$_wp" >/dev/null 2>&1; then
      _sm="bsd"
    fi
    if [ -n "$_sm" ]; then
      find "$_wp" -maxdepth 3 -type f 2>/dev/null | head -n 500 | while IFS= read -r _f; do
        if [ "$_sm" = "gnu" ]; then
          _st=$(stat -c '%W|%X|%Y|%s' "$_f" 2>/dev/null || true)
        elif [ "$_sm" = "busybox" ]; then
          _st=$(stat -c '0|%X|%Y|%s' "$_f" 2>/dev/null || true)
        else
          _st=$(stat -f '%B|%a|%m|%z' "$_f" 2>/dev/null || true)
        fi
        [ -n "$_st" ] && printf '%s|%s\n' "$_st" "$_f"
      done
    fi
  fi

  printf '===VZ_DONE:%s===\n' "$_tok"
}
"#;
