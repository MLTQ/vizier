# upload.rs

## Purpose
Implements optional ephemeral binary staging (`--remote-mode upload`) that detects remote OS/architecture, locates a matching local or cached static `vz` binary, stages it atomically into a version/hash-keyed remote cache path, and executes it remotely.

## Components

### `detect_remote_platform`, `resolve_local_binary`, `ensure_remote_binary`
- **Does**: Maps `uname -sm` to Rust target triples (preferring static `musl` on Linux), checks `--remote-bin`, `~/.cache/vz/bins/<target>/vz`, and matching `current_exe()`, and streams the binary only on cache miss.
- **Interacts with**: `transport.rs` and `remote/mod.rs`.

## Contracts

| Dependent | Expects | Breaking changes |
|-----------|---------|------------------|
| `remote/mod.rs` | Returns an executable remote path or an actionable error naming expected target triples | Silent architecture mismatch |
