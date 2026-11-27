# transport.rs

## Purpose
Provides non-interactive remote command execution and persistent shell sessions across SSH, Tailscale SSH, Docker, Podman, Kubernetes, ADB, and custom tunnel command prefixes.

## Components

### `TransportKind`, `TransportSpec`
- **Does**: Parses target strings and URI schemes (`ssh://`, `tailscale://`, `docker://`, `podman://`, `kubectl://`, `adb://`, `cmd://`), builds non-interactive commands (`BatchMode=yes`, `ConnectTimeout`, `-T`), and enforces command timeouts.
- **Interacts with**: `remote/mod.rs` and `upload.rs`.

### `PersistentShell`
- **Does**: Maintains one long-lived remote shell over a single transport connection for low-overhead streaming ticks in `watch` mode, delimiting each tick with a unique nonce sentinel.
- **Interacts with**: `RemoteObserver` in `remote/mod.rs`.

## Contracts

| Dependent | Expects | Breaking changes |
|-----------|---------|------------------|
| `remote/mod.rs` | Non-interactive execution that never hangs on password prompts and cleans up child processes on drop | Removing `BatchMode=yes`, leaking child processes |
