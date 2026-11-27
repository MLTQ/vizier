# probe_posix.rs

## Purpose
Generates self-contained, strict POSIX `sh` probe scripts for agentless remote `wake` and `snapshot` collection across Linux servers, SBCs (Raspberry Pi, Jetson), smart TVs/BusyBox, macOS, Linux desktops (Hyprland/X11), and containers.

## Components

### `build_wake_script`, `build_oneshot_snapshot_script`
- **Does**: Builds single-round-trip scripts that check for remote `vz` first in `auto` mode and seamlessly fall through to nonce-delimited section probes when `vz` is absent.
- **Interacts with**: `parse_posix.rs` and `remote/mod.rs`.

### `build_persistent_snapshot_init_script`, `build_persistent_snapshot_tick_cmd`
- **Does**: Defines `_vz_snap` once per persistent remote shell so each `watch` tick transmits only a short invocation line.
- **Interacts with**: `PersistentShell` in `transport.rs`.

## Contracts

| Dependent | Expects | Breaking changes |
|-----------|---------|------------------|
| `parse_posix.rs` | Section delimiters match `===VZ_SEC:<nonce>:<NAME>===` and end with `===VZ_DONE:<nonce>===` | Changing delimiter format without updating parser |
| Minimal POSIX targets | No bashisms (`[[`, arrays, `local`) and all optional tool calls fail open | Introducing bash-only syntax |
