# vizier (`vz`)

`vizier` is a Rust CLI for structured desktop/system perception snapshots.
It is part of the OrbWeaver and Ponderer ecosystem, designed to give agents a sense of orientation into the system in which they live.
It emits JSON for two modes:
- `wake`: cold-start machine/user/environment orientation (`WakeObservation`)
- `snapshot` / `watch`: live state tracking (`Observation`)

## Status

Current implementation includes:
- Full CLI surface from the spec (`wake`, `snapshot`, `watch`, `--interval`, `--diff`, `--pretty`)
- Bare `vz` defaults to a one-shot compact, pretty-printed snapshot
- Default compact wake output with `--verbose` full wake override
- Wake recent files are ranked by freshest available file activity (create/access/modify)
- Versioned schema structs for `WakeObservation` and `Observation`
- Diff streaming via RFC 6902 JSON Patch envelopes
- Filesystem delta events via `notify`
- macOS backend with baseline fallback and macOS enrichments
- Linux backend with baseline fallback and Hyprland IPC enrichment (including automatic Hyprland socket discovery over SSH)
- Zero-install remote perception (`-t/--target`, `--transport`, `--exec`, `--remote-mode`) over SSH, Tailscale SSH, Docker/Podman, Kubernetes, ADB, or custom tunnels — works across Linux servers, Raspberry Pis, Jetson, Smart TVs/BusyBox, macOS, containers, and Windows OpenSSH hosts without installing `vz` on the target
- CLI/schema/stream/remote integration tests

## Usage

```bash
vz
vz wake
vz snapshot
vz watch
vz watch --interval 250
vz watch --diff
vz --pretty snapshot
vz --no-public-ip wake
vz --verbose wake
vz --all-connections snapshot
vz --watch-path /tmp watch --diff

# Remote zero-install perception (no vz needed on target host)
vz -t user@server wake
vz -t pi4                                  # compact pretty snapshot over SSH / Tailscale MagicDNS
vz -t ssh://nvidia@jetson:2222 wake
vz -t tailscale://mac-mini snapshot
vz -t docker://plex wake
vz -t kubectl://prod/api-0 snapshot
vz -t adb://192.168.1.50:5555 wake         # Android TV / Smart TV
vz --exec "ssh -J bastion internal-host" wake
vz --exec "pct exec 101 --" snapshot       # Proxmox LXC
vz -t myserver watch --diff --interval 500 # single persistent remote shell session
vz -t myserver --remote-mode probe wake    # force pure agentless probe (zero disk footprint)
vz -t myserver --remote-mode upload wake   # stage & cache a matching static vz binary remotely
```

### Remote Execution Modes

When `-t/--target` or `--exec` is set, `vz` runs remotely and attaches a `remote` metadata block (`target`, `transport`, `mode`) to the standard `WakeObservation` / `Observation` JSON:

- `--remote-mode auto` (default): in a single round-trip, uses remote `vz` if already on `PATH`, otherwise seamlessly falls back to a self-contained agentless probe (strict POSIX `sh` for Linux/macOS/BusyBox/Pi/Jetson/TVs/containers, with automatic PowerShell fallback for Windows OpenSSH).
- `--remote-mode probe`: always runs the zero-install agentless probe without touching disk on the remote host.
- `--remote-mode remote-vz`: requires `vz` to already be installed on the remote host.
- `--remote-mode upload`: detects remote OS/arch, locates a matching binary from `--remote-bin`, `~/.cache/vz/bins/<target>/vz`, or local `vz` (when OS+arch match), stages it once in remote cache, and executes native `vz`.

SSH runs non-interactively (`-T -o BatchMode=yes -o ConnectTimeout=<secs>`) so agents never hang on password or TTY prompts. Extra `-o` flags can be passed via repeatable `--ssh-opt KEY=VAL`.

`vz` without a subcommand behaves like a compact, pretty-printed `vz snapshot` (not a stream). Duplicate active connections from the same app/process are grouped with `connection_count`, aggregate rows use `remote_addr: "(multiple)"`, and `vz --verbose` restores the full raw connection list while keeping the readable formatting. Use explicit `vz snapshot` when you want the same one-shot data as compact single-line JSON for scripts.

All JSON goes to stdout. Errors go to stderr.

## Build From Source

```bash
cargo build
cargo build --release
```

Binary path:
- debug: `target/debug/vz`
- release: `target/release/vz`

## Install

Preferred install path (no Rust required):

```bash
curl -fsSL https://raw.githubusercontent.com/MLTQ/vizier/master/scripts/install.sh | sh
```

Install a specific tagged release:

```bash
curl -fsSL https://raw.githubusercontent.com/MLTQ/vizier/master/scripts/install.sh | VZ_VERSION=v0.1.0 sh
```

Install the latest rolling branch build:

```bash
curl -fsSL https://raw.githubusercontent.com/MLTQ/vizier/master/scripts/install.sh | VZ_VERSION=rolling sh
```

The release workflow publishes prebuilt archives for:
- `x86_64-unknown-linux-gnu`
- `x86_64-unknown-linux-musl` (static)
- `aarch64-unknown-linux-musl` (static)
- `aarch64-apple-darwin`

macOS release builds are Apple Silicon only.

If you built from source, install the compiled binary by copying it onto your `PATH`:

```bash
cargo build --release
mkdir -p ~/.local/bin
cp target/release/vz ~/.local/bin/vz
chmod +x ~/.local/bin/vz
```

If you already have a prebuilt `vz` binary, Cargo is not needed:

```bash
mkdir -p ~/.local/bin
cp ./vz ~/.local/bin/vz
chmod +x ~/.local/bin/vz
```

Make sure your shell can find it:

```bash
grep -q 'HOME/.local/bin' ~/.zshrc || echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
exec zsh
```

GitHub Actions builds release artifacts for macOS and Linux on every run. Pushes to `main`/`master` refresh a rolling prerelease tagged `rolling`, and version tags (`v*`) publish versioned GitHub Releases. Pull requests also produce downloadable CI artifacts.

On this machine, release binary size is currently `3,927,584` bytes (`3.9 MB`), above the `<2 MB` long-term target in the spec.

## Tests

```bash
cargo test
```

Current integration test coverage includes:
- schema shape checks
- wake `--no-public-ip` behavior
- snapshot `--all-connections` behavior
- watch `--diff` stream contract
- bare `vz` defaulting to snapshot
- CLI help command surface (`Usage: vz ...`)

## Design Notes

- Collectors are best-effort and fail open to preserve command reliability.
- Platform collectors layer on top of a shared baseline collector.
- `watch --diff` emits one full snapshot first, then patch envelopes.
- Live `fs_events` report create/modify/delete/rename and include best-effort file activity timestamps when the path still exists.
