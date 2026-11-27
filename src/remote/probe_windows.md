# probe_windows.rs

## Purpose
Fallback remote perception collector for Windows OpenSSH targets where POSIX `sh` is unavailable, using built-in PowerShell CIM/Net/Process cmdlets and `ConvertTo-Json`.

## Components

### `looks_like_windows_shell_error`
- **Does**: Detects Windows `cmd.exe` / PowerShell missing-`sh` errors so POSIX-first remote execution automatically falls back to PowerShell.

### `build_windows_wake_script`, `build_windows_snapshot_script`, `parse_windows_wake`, `parse_windows_snapshot`
- **Does**: Generates PowerShell scripts (including remote `vz` fast-path in `auto` mode) and parses emitted JSON into `WakeObservation` and `Observation`.

## Contracts

| Dependent | Expects | Breaking changes |
|-----------|---------|------------------|
| `remote/mod.rs` | Automatic fallback produces schema-compatible Windows observations | Changing frame markers or breaking schema mapping |
