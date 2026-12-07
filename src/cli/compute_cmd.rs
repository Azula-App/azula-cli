//! `azula compute` — run commands in a VM on a remote Mac over iroh.
//!
//! Host verbs (`serve`, `grant`, `grants`, `revoke`) run on Apple silicon
//! macOS, and on Linux with `serve --local` (plus `local-setup`); client verbs (`exec`, `attach`, `logs`, `jobs`, `cancel`,
//! `push`, `pull`, `doctor`, `session`) run anywhere. The `vm` noun lives in `vm_cmd`.
//! Contract: `vm/BROKER.md` §5–§7.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::compute::client::{self, AttachRequest, Dialer, Event, ExecRequest, Failure, JobRef, Outcome, Policy, Start};
use crate::compute::grants::Token;
use crate::compute::session;
use crate::compute::transfer::{self, PullOptions, PushOptions, Transfer, TransferError, TransferStore};

#[derive(Debug, Args)]
pub(super) struct ComputeArgs {
    #[command(subcommand)]
    action: ComputeAction,
}

#[derive(Debug, Subcommand)]
enum ComputeAction {
    /// Host (Apple silicon macOS, or Linux with --local): run the compute
    /// broker in the foreground. It accepts authenticated requests from remote
    /// `azula compute` clients and runs their commands inside the VMs you
    /// created with `azula vm create`. While a VM runs it keeps the Mac from
    /// idle-sleeping. Ctrl-C stops the broker and every VM it started (running
    /// jobs end as `interrupted`). On Linux there is no VM to boot: with
    /// --local the jobs run on this machine itself, as an unprivileged job
    /// user (--run-as, default `azula`) behind a systemd-activated socket
    /// only the broker's user can open. That is only appropriate when this
    /// machine is already an isolated VM, e.g. Android's Linux Terminal. Set
    /// it up once with `sudo azula compute local-setup`, which also runs the
    /// broker as a service.
    Serve {
        /// macOS only: don't hold an idle-sleep assertion while VMs run.
        #[arg(long)]
        allow_sleep: bool,
        /// Linux only: run jobs on this machine itself (required there).
        #[cfg(target_os = "linux")]
        #[arg(long)]
        local: bool,
        /// Linux only: the name of the one local "VM" (what `--vm` selects).
        #[cfg(target_os = "linux")]
        #[arg(long, value_name = "NAME", default_value = "default")]
        vm_name: String,
        /// Linux only: the unprivileged user the worker runs jobs as. The
        /// broker refuses to start if it doesn't exist, is root, is the
        /// broker's own user, or is in `sudo`/`wheel`.
        #[cfg(target_os = "linux")]
        #[arg(long, value_name = "USER", default_value = "azula")]
        run_as: String,
        /// Linux only, attach mode: connect to an already-running `azula-guest`
        /// listening on this Unix socket (e.g. an AVF VM bridged by an Android
        /// app) instead of the systemd-activated /run/azula/worker.sock. The
        /// broker never starts or stops it; `start` waits up to 180 s for it
        /// to answer. --run-as is ignored and no user checks run.
        #[cfg(target_os = "linux")]
        #[arg(long, value_name = "PATH")]
        worker_socket: Option<std::path::PathBuf>,
        /// Linux attach mode: CPU count to report in `vm status` (default 0).
        #[cfg(target_os = "linux")]
        #[arg(long, value_name = "N")]
        vm_cpus: Option<u32>,
        /// Linux attach mode: memory in MiB to report in `vm status` (default 0).
        #[cfg(target_os = "linux")]
        #[arg(long, value_name = "M")]
        vm_memory_mb: Option<u64>,
    },
    /// Linux host, once, as root (`sudo azula compute local-setup`): create the
    /// unprivileged job user `azula`, install `azula-guest` to
    /// /usr/local/lib/azula, and install and enable the systemd units
    /// (azula-guest.socket, azula-guest.service, azula-compute.service) so
    /// `azula compute serve --local` runs as a service for the invoking user.
    /// Safe to run again: unchanged files are left alone.
    #[cfg(target_os = "linux")]
    LocalSetup,
    /// Host (Apple silicon macOS or Linux): mint an access token for a remote client.
    /// Prints the token once (the host keeps only a hash) and an `export
    /// AZULA_COMPUTE_TOKEN=…` line to paste into the client's environment.
    /// Mint one grant per cloud session or agent: a grant owns the jobs it
    /// starts.
    Grant(GrantArgs),
    /// Host (Apple silicon macOS or Linux): list the grants this host has minted.
    Grants {
        /// Machine-readable output: a JSON array of grants (no secrets).
        #[arg(long)]
        json: bool,
    },
    /// Host (Apple silicon macOS or Linux): revoke a grant. A running `serve` closes
    /// the grant's live connections within a few seconds; its jobs keep
    /// running unless `--cancel-jobs` is given.
    Revoke {
        /// The grant id shown by `azula compute grants` (e.g. `g_3f9a1c2b7d4e`).
        #[arg(value_name = "GRANT_ID")]
        id: String,
        /// Also cancel the grant's running jobs on every running VM.
        #[arg(long)]
        cancel_jobs: bool,
    },
    /// Client: run a command inside a VM on the host and stream its output.
    /// The command runs directly (no shell) as an unprivileged user in the
    /// VM and keeps running if you disconnect; this process exits with its
    /// exit code. If the connection drops it reconnects and resumes the
    /// output without gaps or repeats. Exit codes: 124 timeout, 125 broker
    /// error (unauthorized, forbidden, vm_not_running, busy, …), 126 cwd
    /// missing, 127 command could not be spawned, 128+N killed by signal N,
    /// 130 cancelled by Ctrl-C, 255 connection failure or a job that was
    /// interrupted.
    #[command(after_help = "Examples:\n  azula compute exec -- uname -a\n  azula compute exec --vm build --cwd /home/azula/src -- cargo test\n  azula compute exec --detach --label nightly -- ./run-tests.sh\n  tar -c . | azula compute exec --stdin -- tar -x -C /work")]
    Exec(ExecArgs),
    /// Client: replay a job's output from the start and follow it to the end.
    /// Exits with the job's exit code, like `exec`.
    Attach(AttachArgs),
    /// Client: print a job's retained output.
    Logs(LogsArgs),
    /// Client: list this grant's jobs on a VM, newest first.
    Jobs(JobsArgs),
    /// Client: cancel a running job (SIGTERM, then SIGKILL after 5 s).
    Cancel(CancelArgs),
    /// Client: copy a local file (or a directory with `-r`) into the VM. The
    /// transfer is verified with SHA-256, lands atomically, and resumes after
    /// a dropped connection or when you rerun the same command.
    #[command(after_help = "Examples:\n  azula compute push ./app.tgz /home/azula/app.tgz\n  azula compute push -r ./src /home/azula/src\n  tar -c . | azula compute push - /work/src.tar")]
    Push(PushArgs),
    /// Client: copy a file (or a directory with `-r`) out of the VM.
    #[command(after_help = "Examples:\n  azula compute pull /home/azula/out/app.tgz ./app.tgz\n  azula compute pull -r /home/azula/out ./out")]
    Pull(PullArgs),
    /// Client: forward local TCP ports to servers listening inside the VM, so
    /// you can `curl localhost:8080` a dev server a job started there. Each
    /// `[LOCAL:]PORT` listens on --bind (default 127.0.0.1) and connects every
    /// accepted socket to the VM's PORT (LOCAL defaults to PORT; `0:PORT`
    /// picks a free local port and prints it). Runs until interrupted; the
    /// listeners stay up if the connection to the host drops, and the next
    /// connection redials. Only servers started by the job user and listening
    /// on a wildcard or loopback address can be reached. Exit codes: 0 after an
    /// interrupt, 1 if a local port can't be bound, 2 usage, 125 broker error
    /// (the host or its worker is too old, no `exec` op, vm_not_running, …),
    /// 255 connection failure.
    #[command(after_help = "Examples:\n  azula compute forward 8080\n  azula compute forward 3000:8080 5432\n  azula compute forward --vm build 0:8000")]
    Forward(ForwardArgs),
    /// Client: list the servers listening inside the VM (what `forward` can
    /// reach), with the process and job that own each. Columns: PORT ADDRESS
    /// PID JOB COMMAND (`-` when unknown).
    Ports(PortsArgs),
    /// Client: check, stage by stage, that this machine can reach the host
    /// and that the token works (token, bind, relay, dial, auth, broker, and
    /// with `--vm` the VM's worker). Reports the first failing stage.
    Doctor(DoctorArgs),
    /// Client: keep a helper running in the background so that commands skip
    /// connection setup. Without it each command spends about a second
    /// binding an endpoint and reaching the relay. While a helper runs for the
    /// token's grant, every `azula compute` command given that token uses it
    /// (no flag or variable needed) and connects on its own again once it is
    /// gone. Each command still gets its own authenticated connection to the
    /// host. The helper exits after --idle without a request, when the grant
    /// expires or is revoked, or on `session stop`.
    #[command(after_help = "Examples:\n  azula compute session start\n  azula compute exec -- make test    # through the helper\n  azula compute session status\n  azula compute session stop")]
    Session(SessionArgs),
}

#[derive(Debug, Args)]
struct SessionArgs {
    #[command(subcommand)]
    action: SessionAction,
}

#[derive(Debug, Subcommand)]
enum SessionAction {
    /// Start the helper for the token's grant, and return once it is ready
    /// (it has reached the host and the grant works). Prints one line with
    /// its pid, socket and idle limit. If one is already running for the
    /// grant, says so and leaves it be.
    Start {
        #[command(flatten)]
        token: TokenArg,
        /// Exit after this long without a request (`10m`, `1h`, `90s`).
        #[arg(long, default_value = "10m", value_name = "DURATION", value_parser = parse_idle)]
        idle: Duration,
    },
    /// Show the helper for the token's grant: pid, socket, idle limit and
    /// requests served. Exits 1 if none is running.
    Status {
        #[command(flatten)]
        token: TokenArg,
        /// Every helper on this machine, whatever its grant (needs no token).
        #[arg(long)]
        all: bool,
        /// Machine-readable output: the helper as a JSON object (`null` if
        /// none is running), or with --all an array.
        #[arg(long)]
        json: bool,
    },
    /// Stop the helper for the token's grant. Commands still running through
    /// it reconnect on their own.
    Stop {
        #[command(flatten)]
        token: TokenArg,
        /// Stop every helper on this machine (needs no token).
        #[arg(long)]
        all: bool,
    },
    /// The helper process itself, which `session start` runs (token on stdin).
    #[command(hide = true)]
    Helper {
        #[arg(long, value_parser = parse_idle)]
        idle: Duration,
    },
}

#[derive(Debug, Args)]
struct GrantArgs {
    /// How long the grant stays valid: a number and a unit (`30m`, `12h`, `7d`).
    #[arg(long, default_value = "7d", value_name = "DURATION")]
    ttl: String,
    /// Restrict the grant to this VM name or `*` glob (`ci-*`). Repeat for
    /// several. Default: every VM.
    #[arg(long = "vm", value_name = "NAME|GLOB")]
    vms: Vec<String>,
    /// Operations the grant allows: `exec` (run jobs, move files), `vm`
    /// (start and stop VMs, auto-start) and/or `admin` (see and cancel every
    /// grant's jobs).
    #[arg(long, value_delimiter = ',', default_value = "exec,vm", value_name = "OPS")]
    ops: Vec<String>,
    /// A note shown by `azula compute grants`, e.g. `claude-code`.
    #[arg(long, default_value = "", value_name = "TEXT")]
    label: String,
    /// Machine-readable output: `{"grant":{…},"token":"azc1.…"}`.
    #[arg(long)]
    json: bool,
}

/// `--token` / `AZULA_COMPUTE_TOKEN`, shared by every client verb.
#[derive(Debug, Args)]
pub(super) struct TokenArg {
    /// The access token from `azula compute grant`.
    #[arg(long, env = "AZULA_COMPUTE_TOKEN", hide_env_values = true, value_name = "TOKEN")]
    pub(super) token: Option<String>,
}

/// `--vm` / `AZULA_COMPUTE_VM`.
#[derive(Debug, Args)]
struct VmArg {
    /// VM to use. Default: `AZULA_COMPUTE_VM`, else the grant's VM when its
    /// scope is exactly one plain name, else `default`.
    #[arg(long, env = "AZULA_COMPUTE_VM", value_name = "NAME")]
    vm: Option<String>,
}

#[derive(Debug, Args)]
struct ExecArgs {
    #[command(flatten)]
    token: TokenArg,
    #[command(flatten)]
    vm: VmArg,
    /// Fail with `vm_not_running` instead of starting a stopped VM.
    #[arg(long)]
    no_start: bool,
    /// Working directory inside the VM (default: the job user's home).
    #[arg(long, value_name = "DIR")]
    cwd: Option<String>,
    /// Environment variable for the command, `KEY=VALUE`. Repeatable.
    #[arg(long = "env", value_name = "KEY=VALUE", value_parser = client::parse_env)]
    env: Vec<(String, String)>,
    /// Forward this process's stdin to the command, then end-of-file.
    /// Otherwise the command's stdin is empty. A job still waiting for stdin
    /// is cancelled if the connection drops.
    #[arg(long)]
    stdin: bool,
    /// Stop the command after this long: `90s`, `15m`, up to `24h` (and never
    /// later than the grant's expiry).
    #[arg(long, default_value = "15m", value_name = "DURATION", value_parser = client::parse_timeout)]
    timeout: u64,
    /// Print the job ref (`vm/j_…`) on stdout and exit 0 as soon as the job
    /// has started; it keeps running. Follow it with `attach` or `logs`.
    #[arg(long, conflicts_with = "stdin")]
    detach: bool,
    /// Cancel the job if no client has been attached to it for 60 s.
    #[arg(long)]
    cancel_on_disconnect: bool,
    /// How long to keep trying to reconnect after the connection drops
    /// (`5m`, `30s`; `0` disables reconnecting).
    #[arg(long, default_value = "5m", value_name = "DURATION", value_parser = client::parse_reconnect)]
    reconnect: Duration,
    /// A note shown by `azula compute jobs`.
    #[arg(long, value_name = "TEXT")]
    label: Option<String>,
    /// Don't print the `job … started` notice on stderr.
    #[arg(long, short)]
    quiet: bool,
    /// Print JSON Lines events on stdout instead of streaming raw output:
    /// `started`, `stdout`/`stderr` (base64 `data_b64`, byte `off`), `gap`,
    /// `reconnecting`, `exit`, `error`.
    #[arg(long)]
    json: bool,
    /// The command and its arguments, after `--`.
    #[arg(last = true, required = true, value_name = "ARGV")]
    argv: Vec<String>,
}

#[derive(Debug, Args)]
struct AttachArgs {
    #[command(flatten)]
    token: TokenArg,
    #[command(flatten)]
    vm: VmArg,
    /// How long to keep trying to reconnect (`5m`, `0` disables).
    #[arg(long, default_value = "5m", value_name = "DURATION", value_parser = client::parse_reconnect)]
    reconnect: Duration,
    /// Print JSON Lines events instead of raw output (see `exec --json`).
    #[arg(long)]
    json: bool,
    /// The job: `<vm>/j_…`, or a bare `j_…` with `--vm`.
    #[arg(value_name = "JOB")]
    job: String,
}

#[derive(Debug, Args)]
struct LogsArgs {
    #[command(flatten)]
    token: TokenArg,
    #[command(flatten)]
    vm: VmArg,
    /// Keep streaming until the job ends, then exit with its exit code.
    /// Without it, print what is retained and exit 0.
    #[arg(long, short)]
    follow: bool,
    /// Only the last N lines of each stream (reads at most the last 256 KiB).
    #[arg(long, value_name = "N")]
    tail: Option<usize>,
    /// Only stdout.
    #[arg(long, conflicts_with = "stderr_only")]
    stdout_only: bool,
    /// Only stderr.
    #[arg(long)]
    stderr_only: bool,
    /// How long to keep trying to reconnect when following (`5m`, `0` disables).
    #[arg(long, default_value = "5m", value_name = "DURATION", value_parser = client::parse_reconnect)]
    reconnect: Duration,
    /// Print JSON Lines events instead of raw output (see `exec --json`).
    #[arg(long)]
    json: bool,
    /// The job: `<vm>/j_…`, or a bare `j_…` with `--vm`.
    #[arg(value_name = "JOB")]
    job: String,
}

#[derive(Debug, Args)]
struct JobsArgs {
    #[command(flatten)]
    token: TokenArg,
    #[command(flatten)]
    vm: VmArg,
    /// List every grant's jobs (needs a grant with op `admin`).
    #[arg(long)]
    all: bool,
    /// Machine-readable output: a JSON array of jobs, each with a `ref`.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CancelArgs {
    #[command(flatten)]
    token: TokenArg,
    #[command(flatten)]
    vm: VmArg,
    /// Cancel a job of any grant (needs a grant with op `admin`).
    #[arg(long)]
    all: bool,
    /// The job: `<vm>/j_…`, or a bare `j_…` with `--vm`.
    #[arg(value_name = "JOB")]
    job: String,
}

#[derive(Debug, Args)]
struct PushArgs {
    #[command(flatten)]
    token: TokenArg,
    #[command(flatten)]
    vm: VmArg,
    /// Copy a directory tree (streams tar through the VM; not resumable
    /// byte-for-byte, retried from the connection's offset).
    #[arg(long, short)]
    recursive: bool,
    /// Mode for the new file, octal (default: the local file's mode).
    #[arg(long, value_name = "OCTAL", value_parser = parse_mode)]
    mode: Option<u32>,
    /// Fail with `exists` instead of replacing an existing remote file.
    #[arg(long)]
    no_clobber: bool,
    /// How long to keep trying to reconnect (`5m`, `0` disables).
    #[arg(long, default_value = "5m", value_name = "DURATION", value_parser = client::parse_reconnect)]
    reconnect: Duration,
    /// Print `{"path","size","sha256","resumed_from"}` on stdout.
    #[arg(long)]
    json: bool,
    /// Local file, a directory with `-r`, or `-` for stdin.
    #[arg(value_name = "LOCAL")]
    local: String,
    /// Path in the VM: absolute, or relative to the job user's home. Ends in
    /// `/` (or names a directory) to keep the local file's name.
    #[arg(value_name = "REMOTE")]
    remote: String,
}

#[derive(Debug, Args)]
struct PullArgs {
    #[command(flatten)]
    token: TokenArg,
    #[command(flatten)]
    vm: VmArg,
    /// Copy a directory tree (the VM runs `tar -c`; extraction here rejects
    /// absolute paths, `..`, escaping links and device nodes).
    #[arg(long, short)]
    recursive: bool,
    /// How long to keep trying to reconnect (`5m`, `0` disables).
    #[arg(long, default_value = "5m", value_name = "DURATION", value_parser = client::parse_reconnect)]
    reconnect: Duration,
    /// Print `{"path","size","sha256","resumed_from"}` on stdout.
    #[arg(long)]
    json: bool,
    /// Path in the VM: absolute, or relative to the job user's home.
    #[arg(value_name = "REMOTE")]
    remote: String,
    /// Local destination file or directory, or `-` for stdout.
    #[arg(value_name = "LOCAL")]
    local: String,
}

#[derive(Debug, Args)]
struct ForwardArgs {
    #[command(flatten)]
    token: TokenArg,
    #[command(flatten)]
    vm: VmArg,
    /// Local address to listen on, for every port. Anything but a loopback
    /// address makes the forward reachable from the network.
    #[arg(long, default_value = "127.0.0.1", value_name = "ADDR", value_parser = crate::compute::forward::parse_bind)]
    bind: std::net::IpAddr,
    /// How long to keep trying to reconnect after the connection drops
    /// (`5m`, `30s`; `0` disables reconnecting).
    #[arg(long, default_value = "5m", value_name = "DURATION", value_parser = client::parse_reconnect)]
    reconnect: Duration,
    /// Log each forwarded connection on stderr.
    #[arg(long, short)]
    verbose: bool,
    /// What to forward: `PORT` (same port here and in the VM), `LOCAL:PORT`,
    /// or `0:PORT` for any free local port.
    #[arg(value_name = "[LOCAL:]PORT", required = true, value_parser = crate::compute::forward::parse_spec)]
    ports: Vec<crate::compute::forward::Spec>,
}

#[derive(Debug, Args)]
struct PortsArgs {
    #[command(flatten)]
    token: TokenArg,
    #[command(flatten)]
    vm: VmArg,
    /// Machine-readable output: the JSON array of listeners, each with
    /// `port`, `addr`, `inode`, `pid`, `cmd` and `job` (null when unknown).
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    #[command(flatten)]
    token: TokenArg,
    /// Also check that this VM's worker answers (the grant's VM when the
    /// flag is given without a name).
    #[arg(long, value_name = "NAME", num_args = 0..=1, default_missing_value = "")]
    vm: Option<String>,
    /// Machine-readable output: `{"ok":bool,"stages":[…]}`.
    #[arg(long)]
    json: bool,
}

fn parse_mode(s: &str) -> Result<u32, String> {
    u32::from_str_radix(s.trim_start_matches("0o"), 8).map(|m| m & 0o777).map_err(|_| format!("invalid mode `{s}`: expected octal like 0644"))
}

fn parse_idle(s: &str) -> Result<Duration, String> {
    crate::compute::grants::parse_duration(s).map_err(|e| e.to_string())
}

pub(super) async fn run(args: ComputeArgs) -> Result<()> {
    match args.action {
        #[cfg(target_os = "linux")]
        ComputeAction::Serve { allow_sleep, local, vm_name, run_as, worker_socket, vm_cpus, vm_memory_mb } => {
            if allow_sleep {
                die(2, "--allow-sleep applies to macOS only (on Linux azula holds no idle-sleep assertion; on Android's Terminal use Keep awake)");
            }
            host::serve_local(local, &vm_name, &run_as, worker_socket, vm_cpus, vm_memory_mb).await
        }
        #[cfg(target_os = "linux")]
        ComputeAction::LocalSetup => crate::compute::local_setup::run(),
        #[cfg(not(target_os = "linux"))]
        ComputeAction::Serve { allow_sleep } => host::serve(allow_sleep).await,
        ComputeAction::Grant(a) => host::grant(a).await,
        ComputeAction::Grants { json } => host::grants(json),
        ComputeAction::Revoke { id, cancel_jobs } => host::revoke(&id, cancel_jobs),
        ComputeAction::Exec(a) => exec(a).await,
        ComputeAction::Attach(a) => attach(a).await,
        ComputeAction::Logs(a) => logs(a).await,
        ComputeAction::Jobs(a) => jobs(a).await,
        ComputeAction::Cancel(a) => cancel(a).await,
        ComputeAction::Push(a) => push(a).await,
        ComputeAction::Pull(a) => pull(a).await,
        ComputeAction::Forward(a) => forward(a).await,
        ComputeAction::Ports(a) => ports(a).await,
        ComputeAction::Doctor(a) => doctor(a).await,
        ComputeAction::Session(a) => match a.action {
            SessionAction::Start { token, idle } => session_start(&token, idle).await,
            SessionAction::Status { token, all, json } => session_status(&token, all, json).await,
            SessionAction::Stop { token, all } => session_stop(&token, all).await,
            SessionAction::Helper { idle } => session_helper(idle).await,
        },
    }
}

/// Print `azula: msg` and exit.
pub(super) fn die(code: i32, msg: &str) -> ! {
    eprintln!("azula: {msg}");
    std::process::exit(code);
}

/// The token from the flag/env, or exit 125 with a hint.
pub(super) fn require_token(arg: &TokenArg) -> Token {
    let Some(text) = arg.token.as_deref().filter(|t| !t.trim().is_empty()) else {
        die(client::exit::BROKER_ERROR, "no token: pass --token or set AZULA_COMPUTE_TOKEN (mint one with `azula compute grant` on the host)");
    };
    match Token::decode(text) {
        Ok(t) => t,
        Err(e) => die(client::exit::BROKER_ERROR, &format!("{e:#}")),
    }
}

/// A dialer for `token`'s host: through the grant's session helper when one is
/// running (it then binds an endpoint only if the helper goes away), else with
/// an endpoint bound here and now.
async fn make_dialer(token: &Token) -> Result<Dialer, Failure> {
    let fault = client::Fault::from_env();
    if let Some(route) = session::Route::probe(&session::sessions_dir(), token).await {
        return Ok(Dialer::lazy(token)?.with_helper(route).with_fault(fault));
    }
    Ok(Dialer::bind(token).await?.with_fault(fault))
}

async fn dialer_or_die(arg: &TokenArg) -> Dialer {
    let token = require_token(arg);
    match make_dialer(&token).await {
        Ok(d) => d,
        Err(f) => die(f.exit_code(), &f.message()),
    }
}

/// Authenticate against the token's host (directly or through a session helper).
pub(super) async fn open_session(token: &Token) -> Result<(Dialer, client::Session), Failure> {
    let d = make_dialer(token).await?;
    match d.session().await {
        Ok(s) => Ok((d, s)),
        Err(e) => {
            close_quietly(&d).await;
            Err(e)
        }
    }
}

pub(super) async fn close_quietly(d: &Dialer) {
    let _ = tokio::time::timeout(Duration::from_secs(3), d.close()).await;
}

fn emit_json(v: &Value) {
    let mut line = v.to_string();
    line.push('\n');
    crate::compute::out::write_bytes(line.as_bytes());
}

use crate::compute::transfer::human_bytes;

/// Ctrl-C as a channel: each SIGINT is one message.
fn interrupts() -> mpsc::Receiver<()> {
    let (tx, rx) = mpsc::channel::<()>(4);
    tokio::spawn(async move {
        while tokio::signal::ctrl_c().await.is_ok() {
            if tx.send(()).await.is_err() {
                break;
            }
        }
    });
    rx
}

/// Printing of a job stream's events, shared by exec/attach/logs.
struct Printer {
    json: bool,
    quiet: bool,
    stdout: bool,
    stderr: bool,
}

impl Printer {
    fn event(&self, ev: &Event) {
        if self.json {
            emit_json(&ev.to_json());
            return;
        }
        match ev {
            Event::Stdout { data, .. } if self.stdout => crate::compute::out::write_bytes(data),
            Event::Stderr { data, .. } if self.stderr => {
                let mut e = std::io::stderr().lock();
                let _ = e.write_all(data);
                let _ = e.flush();
            }
            Event::Started { job, .. } if !self.quiet => eprintln!("azula: job {job} started"),
            Event::Gap { stream, from, to } => eprintln!("azula: {} bytes of {stream} were dropped by the host's retention limit", to.saturating_sub(*from)),
            Event::Reconnecting { attempt: 1, job } => match job {
                Some(j) => eprintln!("azula: connection lost, reattaching to {j}"),
                None => eprintln!("azula: connection lost, reconnecting"),
            },
            _ => {}
        }
    }
}

/// Run a job stream to its end and exit the process with its code.
#[allow(clippy::too_many_arguments)]
async fn stream_job(dialer: Dialer, start: Start, stdin: bool, policy: Policy, printer: Printer, timeout_s: Option<u64>, detach: bool, mirror_exit: bool) -> ! {
    let irx = interrupts();
    let stdin: Option<Box<dyn tokio::io::AsyncRead + Unpin + Send>> = if stdin { Some(Box::new(tokio::io::stdin())) } else { None };
    let mut on_event = |ev: &Event| printer.event(ev);
    let (outcome, _job) = client::run_job(&dialer, start, stdin, irx, policy, &mut on_event).await;
    close_quietly(&dialer).await;
    let json = printer.json;
    match &outcome {
        Outcome::Detached { job, by_interrupt: false } if detach && !json => crate::outln!("{job}"),
        Outcome::Error { .. } if json => {}
        Outcome::Transport(_) | Outcome::GaveUp { .. } if json => {
            if let Some(m) = outcome.message(timeout_s) {
                emit_json(&Event::Error { code: "transport".into(), msg: m }.to_json());
            }
        }
        _ => {}
    }
    if let Some(m) = outcome.message(timeout_s) {
        if !(json && matches!(outcome, Outcome::Error { .. })) {
            eprintln!("azula: {m}");
        }
    }
    let code = if mirror_exit { outcome.exit_code() } else if matches!(outcome, Outcome::End | Outcome::Exit { .. }) { 0 } else { outcome.exit_code() };
    std::process::exit(code);
}

async fn exec(args: ExecArgs) -> Result<()> {
    let dialer = dialer_or_die(&args.token).await;
    let req = ExecRequest {
        vm: args.vm.vm.clone(),
        no_start: args.no_start,
        argv: args.argv.clone(),
        cwd: args.cwd.clone(),
        env: args.env.clone(),
        stdin: args.stdin,
        timeout_s: Some(args.timeout),
        label: args.label.clone(),
        detach: args.detach,
        cancel_on_disconnect: args.cancel_on_disconnect,
        idem: None,
    };
    let printer = Printer { json: args.json, quiet: args.quiet, stdout: true, stderr: true };
    stream_job(dialer, Start::Exec(req), args.stdin, Policy::with_window(args.reconnect), printer, Some(args.timeout), args.detach, true).await
}

fn parse_job_or_die(text: &str, vm: &VmArg) -> JobRef {
    match JobRef::parse(text) {
        Ok(mut r) => {
            if r.vm.is_none() {
                r.vm = vm.vm.clone();
            }
            r
        }
        Err(e) => die(2, &e),
    }
}

async fn attach(args: AttachArgs) -> Result<()> {
    let r = parse_job_or_die(&args.job, &args.vm);
    let dialer = dialer_or_die(&args.token).await;
    let start = Start::Attach(AttachRequest { vm: r.vm, job: r.id, stdout_off: 0, stderr_off: 0, follow: true });
    let printer = Printer { json: args.json, quiet: true, stdout: true, stderr: true };
    stream_job(dialer, start, false, Policy::with_window(args.reconnect), printer, None, false, true).await
}

/// The last `n` lines of `buf` (a trailing partial line counts as a line).
pub(super) fn tail_lines(buf: &[u8], n: usize) -> &[u8] {
    if n == 0 {
        return &[];
    }
    let body = buf.strip_suffix(b"\n").unwrap_or(buf);
    let mut seen = 0;
    for (i, b) in body.iter().enumerate().rev() {
        if *b == b'\n' {
            seen += 1;
            if seen == n {
                return &buf[i + 1..];
            }
        }
    }
    buf
}

async fn logs(args: LogsArgs) -> Result<()> {
    let r = parse_job_or_die(&args.job, &args.vm);
    let dialer = dialer_or_die(&args.token).await;
    let printer = Printer { json: args.json, quiet: true, stdout: !args.stderr_only, stderr: !args.stdout_only };
    let policy = Policy::with_window(args.reconnect);
    let (mut out_off, mut err_off) = (0u64, 0u64);
    if let Some(n) = args.tail {
        // Find where the job's streams end, read the last 256 KiB of each, print the last N lines.
        const WINDOW: u64 = 256 * 1024;
        let session = match dialer.session().await {
            Ok(s) => s,
            Err(f) => die(f.exit_code(), &f.message()),
        };
        let (_, jobs) = match client::list_jobs(session, r.vm.as_deref(), false).await {
            Ok(x) => x,
            Err(f) => die(f.exit_code(), &f.message()),
        };
        let Some(j) = jobs.iter().find(|j| j["job"].as_str() == Some(r.id.as_str())) else {
            die(1, &format!("not_found: no job {}", args.job));
        };
        let field = |k: &str| j[k].as_u64().unwrap_or(0);
        let (olen, elen) = (field("stdout_len"), field("stderr_len"));
        let (o0, e0) = (olen.saturating_sub(WINDOW).max(field("stdout_earliest")), elen.saturating_sub(WINDOW).max(field("stderr_earliest")));
        let (mut ob, mut eb) = (Vec::new(), Vec::new());
        let start = Start::Attach(AttachRequest { vm: r.vm.clone(), job: r.id.clone(), stdout_off: o0, stderr_off: e0, follow: false });
        let (_tx, irx) = mpsc::channel(1);
        let mut collect = |ev: &Event| match ev {
            Event::Stdout { data, .. } => ob.extend_from_slice(data),
            Event::Stderr { data, .. } => eb.extend_from_slice(data),
            _ => {}
        };
        let (outcome, _) = client::run_job(&dialer, start, None, irx, policy, &mut collect).await;
        if let Outcome::Error { code, msg } = &outcome {
            die(if code == "not_found" { 1 } else { outcome.exit_code() }, &format!("{code}: {msg}"));
        }
        if printer.stdout {
            printer.event(&Event::Stdout { off: o0, data: tail_lines(&ob, n).to_vec() });
        }
        if printer.stderr {
            printer.event(&Event::Stderr { off: e0, data: tail_lines(&eb, n).to_vec() });
        }
        out_off = o0 + ob.len() as u64;
        err_off = e0 + eb.len() as u64;
        if !args.follow {
            close_quietly(&dialer).await;
            std::process::exit(0);
        }
    }
    let start = Start::Attach(AttachRequest { vm: r.vm, job: r.id, stdout_off: out_off, stderr_off: err_off, follow: args.follow });
    stream_job(dialer, start, false, policy, printer, None, false, args.follow).await
}

fn fmt_age(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs}s"),
        60..=3599 => format!("{}m", secs / 60),
        3600..=86_399 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86_400),
    }
}

async fn jobs(args: JobsArgs) -> Result<()> {
    let token = require_token(&args.token);
    let (dialer, session) = match open_session(&token).await {
        Ok(x) => x,
        Err(f) => die(f.exit_code(), &f.message()),
    };
    let res = client::list_jobs(session, args.vm.vm.as_deref(), args.all).await;
    close_quietly(&dialer).await;
    let (vm, jobs) = match res {
        Ok(x) => x,
        Err(f) => die(f.exit_code(), &f.message()),
    };
    if args.json {
        let items: Vec<Value> = jobs
            .iter()
            .map(|j| {
                let mut j = j.clone();
                j["ref"] = json!(JobRef::display(&vm, j["job"].as_str().unwrap_or("")));
                j["exit_code"] = match client::job_status(&j).1.parse::<i64>() {
                    Ok(c) => json!(c),
                    Err(_) => Value::Null,
                };
                j
            })
            .collect();
        emit_json(&Value::Array(items));
        return Ok(());
    }
    if jobs.is_empty() {
        crate::outln!("no jobs on {vm}");
        return Ok(());
    }
    let now = crate::compute::grants::unix_now();
    crate::outln!("{:<30} {:<18} {:>5} {:>5}  {:<14} COMMAND", "JOB", "STATE", "EXIT", "AGE", "LABEL");
    for j in &jobs {
        let (state, code) = client::job_status(j);
        let age = j["created"].as_f64().map(|c| fmt_age(now.saturating_sub(c as u64))).unwrap_or_else(|| "-".into());
        let argv = j["argv"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ")).unwrap_or_default();
        crate::outln!("{:<30} {:<18} {:>5} {:>5}  {:<14} {}", JobRef::display(&vm, j["job"].as_str().unwrap_or("?")), state, code, age, j["label"].as_str().unwrap_or(""), argv);
    }
    Ok(())
}

async fn ports(args: PortsArgs) -> Result<()> {
    let token = require_token(&args.token);
    let (dialer, session) = match open_session(&token).await {
        Ok(x) => x,
        Err(f) => die(f.exit_code(), &f.message()),
    };
    let res = client::list_ports(session, args.vm.vm.as_deref()).await;
    close_quietly(&dialer).await;
    let (vm, ports) = match res {
        Ok(x) => x,
        Err(f) => die(f.exit_code(), &f.message()),
    };
    if args.json {
        emit_json(&Value::Array(ports));
    } else if ports.is_empty() {
        crate::outln!("no listening ports in {vm}");
    } else {
        crate::outln!("{}", client::format_ports(&ports));
    }
    Ok(())
}

async fn forward(args: ForwardArgs) -> Result<()> {
    use crate::compute::forward as fwd;
    let token = require_token(&args.token);
    // Bind every port first: a busy one is a usage-level failure, before any dialing.
    let mut listeners = Vec::new();
    for spec in &args.ports {
        match fwd::bind_spec(args.bind, *spec).await {
            Ok(l) => listeners.push((l, spec.port)),
            Err(e) => die(1, &format!("cannot listen on {}:{}: {e}", args.bind, spec.local)),
        }
    }
    if !args.bind.is_loopback() {
        for (l, _) in &listeners {
            if let Ok(a) = l.local_addr() {
                eprintln!("azula: warning: listening on {a}, reachable from the network");
            }
        }
    }
    // Never through a session helper: it splices one stream per request.
    let dialer = match Dialer::bind(&token).await {
        Ok(d) => d.direct(),
        Err(f) => die(f.exit_code(), &f.message()),
    };
    let checked = match fwd::check(&dialer, args.vm.vm.as_deref()).await {
        Ok(c) => c,
        Err((code, msg)) => {
            close_quietly(&dialer).await;
            die(code, &msg)
        }
    };
    let forwarder = fwd::Forwarder::new(dialer, checked.vm, Policy::with_window(args.reconnect), args.verbose);
    for (l, port) in listeners {
        let local = l.local_addr().map(|a| a.to_string()).unwrap_or_default();
        crate::compute::out::write_bytes(format!("forwarding {local} -> {}:{port}\n", forwarder.vm()).as_bytes());
        tokio::spawn(fwd::accept_loop(forwarder.clone(), l, port));
    }
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    let _ = tokio::time::timeout(Duration::from_secs(3), forwarder.close()).await;
    std::process::exit(0);
}

async fn cancel(args: CancelArgs) -> Result<()> {
    let r = parse_job_or_die(&args.job, &args.vm);
    let token = require_token(&args.token);
    let (dialer, session) = match open_session(&token).await {
        Ok(x) => x,
        Err(f) => die(f.exit_code(), &f.message()),
    };
    let res = client::cancel_job(session, &r, args.all).await;
    close_quietly(&dialer).await;
    match res {
        Ok(state) => {
            crate::outln!("{}: {state}", args.job);
            Ok(())
        }
        Err(Failure::Broker { code, msg }) if code == "not_found" => die(1, &format!("{code}: {msg}")),
        Err(f) => die(f.exit_code(), &f.message()),
    }
}

fn report_transfer(verb: &str, arrow: &str, t: &Transfer, json: bool) {
    if json {
        emit_json(&serde_json::to_value(t).unwrap_or(Value::Null));
    }
    let resumed = if t.resumed_from > 0 { format!(" (resumed from {})", human_bytes(t.resumed_from)) } else { String::new() };
    eprintln!("azula: {verb} {} {arrow} {} sha256 {}{resumed}", human_bytes(t.size), t.path, t.sha256);
}

fn transfer_die(e: &TransferError) -> ! {
    die(e.exit_code(), &e.message())
}

/// A progress callback that prints a line to stderr at most every few seconds.
fn progress_printer(verb: &'static str) -> impl FnMut(u64, u64) {
    let mut last = std::time::Instant::now();
    move |done, total| {
        if last.elapsed() >= Duration::from_secs(3) && done < total {
            last = std::time::Instant::now();
            eprintln!("azula: {verb} {} of {}", human_bytes(done), human_bytes(total));
        }
    }
}

async fn push(args: PushArgs) -> Result<()> {
    let dialer = dialer_or_die(&args.token).await;
    let policy = Policy::with_window(args.reconnect);
    let result = if args.recursive {
        match transfer::push_tree(&dialer, Path::new(&args.local), &args.remote, args.vm.vm.as_deref(), policy).await {
            Ok(t) => {
                eprintln!("azula: pushed {} entries from {} → {}", t.entries, args.local, args.remote);
                if args.json {
                    emit_json(&json!({"path": args.remote, "entries": t.entries}));
                }
                Ok(())
            }
            Err(e) => Err(e),
        }
    } else {
        let opts = PushOptions { vm: args.vm.vm.clone(), mode: args.mode, no_clobber: args.no_clobber, policy };
        let store = TransferStore::default_location();
        let mut progress = progress_printer("pushed");
        match transfer::push(&dialer, &store, &args.local, &args.remote, &opts, &mut progress).await {
            Ok(t) => {
                report_transfer("pushed", "→", &t, args.json);
                Ok(())
            }
            Err(e) => Err(e),
        }
    };
    close_quietly(&dialer).await;
    match result {
        Ok(()) => Ok(()),
        Err(e) => transfer_die(&e),
    }
}

async fn pull(args: PullArgs) -> Result<()> {
    let dialer = dialer_or_die(&args.token).await;
    let policy = Policy::with_window(args.reconnect);
    let result = if args.recursive {
        match transfer::pull_tree(&dialer, &args.remote, Path::new(&args.local), args.vm.vm.as_deref(), policy).await {
            Ok(t) => {
                eprintln!("azula: pulled {} entries from {} → {}", t.entries, args.remote, args.local);
                if args.json {
                    emit_json(&json!({"path": args.local, "entries": t.entries}));
                }
                Ok(())
            }
            Err(e) => Err(e),
        }
    } else {
        let opts = PullOptions { vm: args.vm.vm.clone(), policy };
        let store = TransferStore::default_location();
        let mut progress = progress_printer("pulled");
        match transfer::pull(&dialer, &store, &args.remote, &args.local, &opts, &mut progress).await {
            Ok(t) => {
                report_transfer("pulled", "→", &t, args.json);
                Ok(())
            }
            Err(e) => Err(e),
        }
    };
    close_quietly(&dialer).await;
    match result {
        Ok(()) => Ok(()),
        Err(e) => transfer_die(&e),
    }
}

async fn doctor(args: DoctorArgs) -> Result<()> {
    let json = args.json;
    let stages = client::doctor(args.token.token.as_deref().filter(|t| !t.trim().is_empty()), args.vm.as_deref(), |s| {
        if !json {
            let mark = if s.ok { "\u{2713}" } else { "\u{2717}" };
            crate::outln!("{mark} {:<7} {:>6} ms  {}", s.stage, s.ms, s.detail);
            if let Some(h) = &s.hint {
                if !s.ok {
                    crate::outln!("    hint: {h}");
                }
            }
        }
    })
    .await;
    let ok = stages.last().is_some_and(|s| s.ok);
    if json {
        let items: Vec<_> = stages.iter().map(|s| json!({"stage": s.stage, "ok": s.ok, "ms": s.ms, "detail": s.detail, "hint": s.hint})).collect();
        emit_json(&json!({"ok": ok, "stages": items}));
    }
    std::process::exit(if ok { 0 } else { 1 });
}

// --- session helper --------------------------------------------------------

/// How long `session start` waits for its helper to report: longer than the
/// helper's own deadlines for reaching the host.
const HELPER_START_WAIT: Duration = Duration::from_secs(75);

/// `90s`, `10m`, `2h`: a whole number of the largest unit that fits.
fn fmt_span(secs: u64) -> String {
    match secs {
        s if s > 0 && s % 3600 == 0 => format!("{}h", s / 3600),
        s if s > 0 && s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

fn describe_helper(i: &session::Info) -> String {
    format!("pid {}, socket {}, exits after {} idle", i.pid, i.socket, fmt_span(i.idle_limit_s))
}

async fn session_start(arg: &TokenArg, idle: Duration) -> Result<()> {
    let token = require_token(arg);
    if !session::valid_grant(&token.grant) {
        die(client::exit::BROKER_ERROR, &format!("the token's grant id `{}` cannot name a session", token.grant));
    }
    let dir = session::sessions_dir();
    if let Some(info) = session::status(&dir, &token.grant).await {
        crate::outln!("session helper for grant {} already running: {}", info.grant, describe_helper(&info));
        return Ok(());
    }
    let text = arg.token.as_deref().unwrap_or_default().trim();
    let report = match spawn_helper(text, idle).await {
        Ok(r) => r,
        Err(e) => die(1, &format!("could not start the session helper: {e:#}")),
    };
    let info = || serde_json::from_value::<session::Info>(report["info"].clone()).ok();
    match (report["state"].as_str(), info()) {
        (Some("ready"), Some(i)) => crate::outln!("session helper for grant {} running: {}", i.grant, describe_helper(&i)),
        (Some("already"), Some(i)) => crate::outln!("session helper for grant {} already running: {}", i.grant, describe_helper(&i)),
        (Some("already"), None) => crate::outln!("a session helper for grant {} is already starting", token.grant),
        _ => {
            let code = report["exit"].as_i64().map(|c| c as i32).unwrap_or(1);
            die(code, report["msg"].as_str().unwrap_or("the session helper failed to start"));
        }
    }
    Ok(())
}

/// Run `azula compute session helper` in a session of its own (no terminal,
/// out of this shell's process group), hand it the token on stdin (never its
/// command line or environment), and wait for the one line it reports.
async fn spawn_helper(token_text: &str, idle: Duration) -> Result<Value> {
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let exe = std::env::current_exe().context("finding the azula binary")?;
    let mut cmd = tokio::process::Command::new(exe);
    cmd.args(["compute", "session", "helper", "--idle", &format!("{}s", idle.as_secs())])
        .env_remove("AZULA_COMPUTE_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: setsid(2) is async-signal-safe, and it is all that runs between fork and exec.
    unsafe {
        cmd.pre_exec(|| if libc::setsid() < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
    }
    let mut child = cmd.spawn().context("running the helper")?;
    let mut stdin = child.stdin.take().context("no stdin for the helper")?;
    stdin.write_all(format!("{token_text}\n").as_bytes()).await.context("handing the helper its token")?;
    drop(stdin);
    let mut out = tokio::io::BufReader::new(child.stdout.take().context("no stdout from the helper")?);
    let mut line = String::new();
    match tokio::time::timeout(HELPER_START_WAIT, out.read_line(&mut line)).await {
        Ok(Ok(n)) if n > 0 => serde_json::from_str(&line).context("reading the helper's report"),
        Ok(_) => anyhow::bail!("it exited without saying why"),
        Err(_) => {
            let _ = child.start_kill();
            anyhow::bail!("it was not ready within {}s", HELPER_START_WAIT.as_secs())
        }
    }
}

/// The helper process: read the token from stdin, get ready, report one JSON
/// line on stdout, let go of stdin and stdout, and serve until it is done.
async fn session_helper(idle: Duration) -> Result<()> {
    fn report(v: Value) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{v}");
        let _ = out.flush();
    }
    fn fail(code: i32, msg: &str) -> ! {
        report(json!({"state": "failed", "exit": code, "msg": msg}));
        std::process::exit(code)
    }
    harden_helper();
    let mut text = String::new();
    let _ = std::io::stdin().read_line(&mut text);
    let token = Token::decode(text.trim()).unwrap_or_else(|e| fail(client::exit::BROKER_ERROR, &format!("{e:#}")));
    drop(text);
    // Don't keep the caller's working directory busy.
    let dir = std::path::absolute(session::sessions_dir()).unwrap_or_else(|e| fail(1, &format!("the session directory: {e}")));
    let _ = std::env::set_current_dir("/");
    let dialer = Dialer::bind(&token).await.unwrap_or_else(|f| fail(f.exit_code(), &f.message()));
    let helper = match session::Helper::prepare(dialer.clone(), &dir, idle).await {
        Ok(h) => h,
        Err(e) => {
            close_quietly(&dialer).await;
            match e {
                session::StartError::AlreadyRunning(info) => {
                    report(json!({"state": "already", "info": info}));
                    std::process::exit(0)
                }
                session::StartError::Broker(f) => fail(f.exit_code(), &f.message()),
                session::StartError::Setup(m) => fail(1, &m),
            }
        }
    };
    report(json!({"state": "ready", "info": helper.info()}));
    detach_stdio();
    let stop = helper.stop_handle();
    tokio::spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let (Ok(mut term), Ok(mut int), Ok(mut hup)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt()), signal(SignalKind::hangup())) else {
            return;
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
            _ = hup.recv() => {}
        }
        stop.stop();
    });
    helper.run().await;
    close_quietly(&dialer).await;
    std::process::exit(0)
}

/// The helper keeps the token in memory only: no core dumps, no files anyone
/// else can read, and (on Linux) no reading its memory through /proc.
fn harden_helper() {
    // SAFETY: plain syscalls that change only this process's settings.
    unsafe {
        libc::umask(0o077);
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

/// Point stdin and stdout at /dev/null, so that `session start`'s caller (a
/// shell capturing its output) isn't kept waiting on them.
fn detach_stdio() {
    use std::os::fd::AsRawFd;
    if let Ok(null) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/null") {
        // SAFETY: dup2(2) onto this process's own stdin and stdout.
        unsafe {
            libc::dup2(null.as_raw_fd(), 0);
            libc::dup2(null.as_raw_fd(), 1);
        }
    }
}

async fn session_status(arg: &TokenArg, all: bool, json: bool) -> Result<()> {
    let dir = session::sessions_dir();
    if all {
        let found = session::status_all(&dir).await;
        if json {
            emit_json(&serde_json::to_value(&found)?);
        } else if found.is_empty() {
            crate::outln!("no session helpers running");
        } else {
            crate::outln!("{:<16} {:>7} {:>6} {:>6} {:>9} {:>7}  SOCKET", "GRANT", "PID", "LIMIT", "IDLE", "IN FLIGHT", "SERVED");
            for i in &found {
                crate::outln!("{:<16} {:>7} {:>6} {:>6} {:>9} {:>7}  {}", i.grant, i.pid, fmt_span(i.idle_limit_s), fmt_age(i.idle_s), i.active, i.served, i.socket);
            }
        }
        return Ok(());
    }
    let token = require_token(arg);
    let Some(i) = session::status(&dir, &token.grant).await else {
        session::clear_stale(&dir, &token.grant);
        if json {
            emit_json(&Value::Null);
        } else {
            crate::outln!("no session helper running for grant {}", token.grant);
        }
        std::process::exit(1);
    };
    if json {
        emit_json(&serde_json::to_value(&i)?);
    } else {
        crate::outln!(
            "session helper for grant {} running: {}; {} requests served, {} in flight, idle for {}",
            i.grant,
            describe_helper(&i),
            i.served,
            i.active,
            fmt_age(i.idle_s)
        );
    }
    Ok(())
}

async fn session_stop(arg: &TokenArg, all: bool) -> Result<()> {
    let dir = session::sessions_dir();
    let grants: Vec<String> = if all { session::status_all(&dir).await.into_iter().map(|i| i.grant).collect() } else { vec![require_token(arg).grant] };
    if grants.is_empty() {
        crate::outln!("no session helpers running");
    }
    for g in grants {
        match session::stop(&dir, &g).await {
            Some(i) => crate::outln!("stopped the session helper for grant {g} (pid {})", i.pid),
            None => {
                session::clear_stale(&dir, &g);
                crate::outln!("no session helper running for grant {g}");
            }
        }
    }
    Ok(())
}

// --- host verbs ------------------------------------------------------------

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod host {
    use super::*;
    use crate::compute::grants::{parse_duration, MintOptions, OP_ADMIN, OP_EXEC, OP_VM};

    #[cfg(target_os = "macos")]
    pub(super) async fn serve(allow_sleep: bool) -> Result<()> {
        crate::compute::host::serve(allow_sleep).await
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn serve_local(
        local: bool,
        vm_name: &str,
        run_as: &str,
        worker_socket: Option<std::path::PathBuf>,
        vm_cpus: Option<u32>,
        vm_memory_mb: Option<u64>,
    ) -> Result<()> {
        if let Err(e) = crate::compute::local::validate_serve_flags(local, vm_name, run_as, worker_socket.as_deref(), vm_cpus, vm_memory_mb) {
            die(2, &e);
        }
        let attach = worker_socket.map(|socket| crate::compute::local::AttachOpts { socket, cpus: vm_cpus.unwrap_or(0), memory_mb: vm_memory_mb.unwrap_or(0) });
        crate::compute::host::serve_local(vm_name, run_as, attach).await
    }

    pub(super) async fn grant(a: GrantArgs) -> Result<()> {
        let ttl = parse_duration(&a.ttl).map_err(|e| anyhow::anyhow!("--ttl: {e}"))?;
        for op in &a.ops {
            if op != OP_EXEC && op != OP_VM && op != OP_ADMIN {
                anyhow::bail!("--ops: unknown operation `{op}` (use exec, vm, admin)");
            }
        }
        let vms = if a.vms.is_empty() { vec!["*".to_owned()] } else { a.vms.clone() };
        for v in &vms {
            let pattern_ok = v.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'*');
            if v.is_empty() || !pattern_ok {
                anyhow::bail!("--vm: invalid VM name or pattern `{v}` (lowercase letters, digits, `-` and `*`)");
            }
        }
        let (grant, token) = crate::compute::host::grant(&MintOptions { label: a.label.clone(), ttl, ops: a.ops.clone(), vms }).await?;
        if a.json {
            emit_json(&json!({"grant": public_grant(&grant), "token": token}));
        } else {
            crate::outln!("{token}");
            crate::outln!("export AZULA_COMPUTE_TOKEN={token}");
            eprintln!("grant {} expires in {} (ops: {}, vms: {})", grant.id, a.ttl, grant.ops.join(","), grant.vms.join(","));
        }
        Ok(())
    }

    /// A grant without its secret hash, for display.
    fn public_grant(g: &crate::compute::grants::Grant) -> Value {
        g.public_json()
    }

    pub(super) fn grants(json: bool) -> Result<()> {
        let grants = crate::compute::host::list_grants()?;
        if json {
            emit_json(&Value::Array(grants.iter().map(public_grant).collect()));
            return Ok(());
        }
        if grants.is_empty() {
            crate::outln!("no grants (mint one with `azula compute grant`)");
            return Ok(());
        }
        let now = crate::compute::grants::unix_now();
        crate::outln!("{:<16} {:<8} {:<20} {:<14} {:<10} LABEL", "ID", "STATUS", "VMS", "OPS", "LAST USED");
        for g in grants {
            let status = if g.revoked.is_some() {
                "revoked"
            } else if now >= g.expires {
                "expired"
            } else {
                "active"
            };
            let last = g.last_used.map(|t| format!("{}s ago", now.saturating_sub(t))).unwrap_or_else(|| "never".into());
            crate::outln!("{:<16} {:<8} {:<20} {:<14} {:<10} {}", g.id, status, g.vms.join(","), g.ops.join(","), last, g.label);
        }
        Ok(())
    }

    pub(super) fn revoke(id: &str, cancel_jobs: bool) -> Result<()> {
        if crate::compute::host::revoke(id, cancel_jobs)? {
            crate::outln!("revoked {id}");
            if cancel_jobs {
                crate::outln!("a running `azula compute serve` will cancel its jobs");
            }
            Ok(())
        } else {
            die(2, &format!("no grant `{id}` (see `azula compute grants`)"));
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod host {
    use super::*;

    fn unsupported() -> ! {
        die(2, crate::compute::HOST_ONLY_MSG)
    }

    pub(super) async fn serve(_: bool) -> Result<()> {
        unsupported()
    }
    pub(super) async fn grant(_: GrantArgs) -> Result<()> {
        unsupported()
    }
    pub(super) fn grants(_: bool) -> Result<()> {
        unsupported()
    }
    pub(super) fn revoke(_: &str, _: bool) -> Result<()> {
        unsupported()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_keeps_the_last_n_lines() {
        let t = |s: &str, n| String::from_utf8(tail_lines(s.as_bytes(), n).to_vec()).unwrap();
        assert_eq!(t("a\nb\nc\n", 2), "b\nc\n");
        assert_eq!(t("a\nb\nc", 2), "b\nc");
        assert_eq!(t("a\nb\n", 5), "a\nb\n");
        assert_eq!(t("a\nb\n", 0), "");
        assert_eq!(t("", 3), "");
        assert_eq!(t("one", 1), "one");
    }

    #[test]
    fn modes_parse_as_octal() {
        assert_eq!(parse_mode("0644").unwrap(), 0o644);
        assert_eq!(parse_mode("755").unwrap(), 0o755);
        assert!(parse_mode("9").is_err());
    }

    #[test]
    fn age_formatting() {
        assert_eq!(fmt_age(5), "5s");
        assert_eq!(fmt_age(120), "2m");
        assert_eq!(fmt_age(7200), "2h");
        assert_eq!(fmt_age(200_000), "2d");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
    }
}
