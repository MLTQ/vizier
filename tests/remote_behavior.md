# remote_behavior.rs

## Purpose
End-to-end integration tests for remote `vz` execution paths via the `--exec` transport, validating agentless POSIX probing, `auto` remote-`vz` fast-path & fallback, persistent shell `watch --diff` with live `--watch-path` file creation events, ephemeral binary `upload` caching, and CLI conflict handling.

## Contracts

| Dependent | Expects | Breaking changes |
|-----------|---------|------------------|
| CI / contributors | All remote modes (`auto`, `probe`, `upload`) and persistent streaming work end-to-end without requiring external network hosts | Breaking transport framing or CLI flags |
