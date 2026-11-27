# mod.rs

## Purpose
Orchestrates remote system perception by implementing `Observer` and `Waker` over pluggable transports. Enables a single local `vz` installation to observe remote hosts without requiring `vz` to be installed on targets.

## Components

### `RemoteMode`, `RemoteConfig`
- **Does**: Configures target transport, execution strategy (`auto`, `probe`, `remote-vz`, `upload`), optional local binary path, and persistent watch session behavior.
- **Interacts with**: `main.rs`, `transport.rs`, `probe_posix.rs`, `probe_windows.rs`, `upload.rs`.

### `RemoteWaker`, `RemoteObserver`
- **Does**: Implements `Waker` and `Observer` for remote targets, stamping `RemoteMeta` onto returned `WakeObservation` / `Observation` payloads.
- **Interacts with**: `parse_posix.rs`, `probe_windows.rs`, `PersistentShell` for single-connection `watch` streaming.

## Contracts

| Dependent | Expects | Breaking changes |
|-----------|---------|------------------|
| `main.rs` | `create_remote_observer` / `create_remote_waker` return standard `Observer`/`Waker` trait objects | Trait signature divergence |
| Library embedders | Remote observations emit the exact same `Observation`/`WakeObservation` schema with optional `remote` metadata | Breaking schema compatibility |
