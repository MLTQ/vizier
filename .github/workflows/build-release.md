# build-release.yml

## Purpose
Builds distributable `vz` binaries for supported macOS and Linux targets in GitHub Actions. It publishes both rolling and versioned GitHub Release assets so end users can install without Rust tooling.

## Components

### `build` job
- **Does**: Compiles release binaries for Linux x86_64 (glibc + static musl), Linux aarch64 (static musl), and macOS arm64.
- **Interacts with**: Cargo, `musl-tools`, GitHub-hosted runners, and the repo's `Cargo.toml` binary target.

### Artifact packaging
- **Does**: Produces `tar.gz` archives and SHA-256 checksum files for each target.
- **Interacts with**: `tar`, `shasum`, `actions/upload-artifact`.

### `release-tag` job
- **Does**: Creates or updates a versioned GitHub Release for `v*` tag pushes and attaches all packaged artifacts.
- **Interacts with**: `actions/download-artifact`, `softprops/action-gh-release`.

### `release-rolling` job
- **Does**: Creates or updates a rolling prerelease tagged `rolling` on `main`/`master` pushes and attaches all packaged artifacts.
- **Interacts with**: `actions/download-artifact`, `softprops/action-gh-release`.

## Contracts

| Dependent | Expects | Breaking changes |
|-----------|---------|------------------|
| End users | Release assets named `vz-<target>.tar.gz` exist for supported targets | Renaming assets, removing targets |
| `scripts/install.sh` | Release asset names match the target triples it selects | Changing archive names or checksum naming |
| Maintainers | Push/PR builds surface packaging failures before release | Removing build matrix coverage |

## Notes
The workflow uploads CI artifacts on every push and pull request. Pushes to `main`/`master` also refresh a rolling prerelease (`rolling`), while version tags matching `v*` publish a versioned GitHub Release.
