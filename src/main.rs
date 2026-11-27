use std::io::Write;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use vizier::diff::create_diff_envelope;
use vizier::observer::{
    Observer, ObserverConfig, WakeConfig, Waker, create_observer, create_oneshot_observer,
    create_waker,
};
use vizier::remote::transport::{TransportKind, TransportSpec};
use vizier::remote::{RemoteConfig, RemoteMode, create_remote_observer, create_remote_waker};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTransport {
    Ssh,
    Tailscale,
    Docker,
    Podman,
    Kubectl,
    Adb,
    Cmd,
}

impl From<CliTransport> for TransportKind {
    fn from(value: CliTransport) -> Self {
        match value {
            CliTransport::Ssh => TransportKind::Ssh,
            CliTransport::Tailscale => TransportKind::Tailscale,
            CliTransport::Docker => TransportKind::Docker,
            CliTransport::Podman => TransportKind::Podman,
            CliTransport::Kubectl => TransportKind::Kubectl,
            CliTransport::Adb => TransportKind::Adb,
            CliTransport::Cmd => TransportKind::Cmd,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliRemoteMode {
    Auto,
    Probe,
    #[value(name = "remote-vz")]
    RemoteVz,
    Upload,
}

impl From<CliRemoteMode> for RemoteMode {
    fn from(value: CliRemoteMode) -> Self {
        match value {
            CliRemoteMode::Auto => RemoteMode::Auto,
            CliRemoteMode::Probe => RemoteMode::Probe,
            CliRemoteMode::RemoteVz => RemoteMode::RemoteVz,
            CliRemoteMode::Upload => RemoteMode::Upload,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "vz",
    bin_name = "vz",
    version,
    about = "System perception utility"
)]
struct Cli {
    #[arg(long, global = true)]
    pretty: bool,

    #[arg(long, global = true)]
    verbose: bool,

    #[arg(long, global = true)]
    all_connections: bool,

    #[arg(long, global = true)]
    no_public_ip: bool,

    #[arg(long, global = true)]
    watch_path: Option<PathBuf>,

    /// Remote target host or URI (e.g. user@host, ssh://host:2222, tailscale://host, docker://ctr, kubectl://ns/pod, adb://serial)
    #[arg(short = 't', long, global = true)]
    target: Option<String>,

    /// Explicit remote transport override
    #[arg(long, value_enum, global = true)]
    transport: Option<CliTransport>,

    /// Custom tunnel/transport command prefix (e.g. "ssh -J jump host", "pct exec 101 --")
    #[arg(long = "exec", global = true)]
    exec_cmd: Option<String>,

    /// Remote execution mode: auto (remote vz if present, else agentless probe), probe, remote-vz, or upload
    #[arg(long, value_enum, default_value_t = CliRemoteMode::Auto, global = true)]
    remote_mode: CliRemoteMode,

    /// Local vz binary path to stage when --remote-mode upload is used
    #[arg(long, global = true)]
    remote_bin: Option<PathBuf>,

    /// Extra OpenSSH -o option (repeatable, e.g. --ssh-opt ProxyJump=bastion)
    #[arg(long = "ssh-opt", global = true)]
    ssh_opts: Vec<String>,

    /// Remote connect/command timeout in seconds
    #[arg(long, default_value_t = 15, global = true)]
    remote_timeout: u64,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    Wake,
    Snapshot,
    Watch {
        #[arg(long, default_value_t = 1000)]
        interval: u64,

        #[arg(long)]
        diff: bool,
    },
}

fn main() {
    if let Err(err) = run() {
        eprintln!("{err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let remote_base = build_remote_config(&cli)?;
    let default_command = cli.command.is_none();
    let command = cli.command.unwrap_or(Command::Snapshot);

    match command {
        Command::Wake => {
            let wake_cfg = WakeConfig {
                no_public_ip: cli.no_public_ip,
            };
            let waker: Box<dyn Waker> = match remote_base {
                Some(remote_cfg) => create_remote_waker(wake_cfg, remote_cfg),
                None => create_waker(wake_cfg),
            };
            let wake = waker.wake()?;
            let wake = if cli.verbose { wake } else { wake.compact() };
            print_json(&wake, cli.pretty)?;
        }
        Command::Snapshot => {
            let obs_cfg = ObserverConfig {
                watch_path: cli.watch_path,
                all_connections: cli.all_connections,
            };
            let mut observer: Box<dyn Observer> = match remote_base {
                Some(mut remote_cfg) => {
                    remote_cfg.persistent = false;
                    create_remote_observer(obs_cfg, remote_cfg)
                }
                None => create_oneshot_observer(obs_cfg),
            };
            let snapshot = observer.snapshot()?;
            let snapshot = if default_command && !cli.verbose {
                snapshot.compact()
            } else {
                snapshot
            };
            print_json(&snapshot, cli.pretty || default_command)?;
        }
        Command::Watch { interval, diff } => {
            let obs_cfg = ObserverConfig {
                watch_path: cli.watch_path,
                all_connections: cli.all_connections,
            };
            let mut observer: Box<dyn Observer> = match remote_base {
                Some(mut remote_cfg) => {
                    remote_cfg.persistent = true;
                    create_remote_observer(obs_cfg, remote_cfg)
                }
                None => create_observer(obs_cfg),
            };

            if diff {
                let mut previous = observer.snapshot()?;
                print_json(&previous, cli.pretty)?;

                loop {
                    thread::sleep(Duration::from_millis(interval));
                    let current = observer.snapshot()?;
                    let envelope = create_diff_envelope(&previous, &current)?;
                    print_json(&envelope, cli.pretty)?;
                    previous = current;
                }
            } else {
                loop {
                    let snapshot = observer.snapshot()?;
                    print_json(&snapshot, cli.pretty)?;
                    thread::sleep(Duration::from_millis(interval));
                }
            }
        }
    }

    Ok(())
}

fn build_remote_config(cli: &Cli) -> Result<Option<RemoteConfig>> {
    if cli.target.is_some() && cli.exec_cmd.is_some() {
        bail!("--target and --exec cannot be used together");
    }

    let (target_str, explicit_kind) = if let Some(exec_cmd) = &cli.exec_cmd {
        (exec_cmd.as_str(), Some(TransportKind::Cmd))
    } else if let Some(target) = &cli.target {
        (target.as_str(), cli.transport.map(Into::into))
    } else {
        return Ok(None);
    };

    let transport = TransportSpec::parse(
        target_str,
        explicit_kind,
        cli.ssh_opts.clone(),
        cli.remote_timeout,
    )?;

    Ok(Some(RemoteConfig {
        transport,
        mode: cli.remote_mode.into(),
        remote_bin: cli.remote_bin.clone(),
        persistent: false,
    }))
}

fn print_json<T: Serialize>(value: &T, pretty: bool) -> Result<()> {
    let line = if pretty {
        serde_json::to_string_pretty(value)?
    } else {
        serde_json::to_string(value)?
    };

    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{line}")?;
    stdout.flush()?;
    Ok(())
}
