# parse_posix.rs

## Purpose
Pure-Rust parser translating nonce-delimited POSIX probe output into versioned `WakeObservation` and `Observation` structs, keeping all complex parsing, hex decoding, and JSON serialization local to avoid remote tooling dependencies.

## Components

### `parse_wake_probe`, `parse_snapshot_probe`
- **Does**: Parses OS/cloud/VM/container metadata, Tegra/NVIDIA/DRM/macOS GPUs, `/proc/meminfo` & `vm_stat`, `ss`/`lsof`/`netstat`/`/proc/net/tcp`+`tcp6`, `ip route`/`/proc/net/route`, Hyprland & X11 windows/displays/cursor, and remote `--watch-path` polling diffs.
- **Interacts with**: `observation.rs` and `remote/mod.rs`.

## Contracts

| Dependent | Expects | Breaking changes |
|-----------|---------|------------------|
| `remote/mod.rs` | Returns valid `WakeObservation` / `Observation` even when individual sections are missing | Hard-failing on absent optional sections |
