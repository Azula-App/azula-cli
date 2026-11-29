//! `azula compute session`: an opt-in helper process that keeps one client
//! endpoint between commands, so a series of short commands (each from a fresh
//! shell, as an agent issues them) skips binding an endpoint and registering
//! with the relay every time (`vm/BROKER.md` §7.1).
//!
//! The helper listens on `<grant id>.sock` in a 0700 directory under the
//! compute directory. For each command that connects it checks that the peer is
//! this user and holds the same token, opens a fresh broker connection,
//! authenticates it with `hello` as any client would, passes on the broker's
//! `welcome` (or `error`), and then splices bytes both ways. The broker sees an
//! ordinary client, one authenticated connection per request, so expiry and
//! revocation work exactly as they do without a helper. The token stays in the
//! helper's memory.
//!
//! Local protocol (§1 frames, each with `"v":1`):
//! * `session_status` ← `session_info` (an [`Info`]).
//! * `session_stop` ← `session_stopping`, and the helper exits.
//! * `session_hello` with `grant` and `proof` ← the broker's `welcome`, then
//!   raw bytes both ways; or the broker's `error`; or `session_error` with
//!   `msg` when the host could not be reached; or `session_refused`.

use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iroh::endpoint::{ConnectionError, VarInt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Notify};
use tokio::task::JoinSet;

use super::broker::{CLOSE_EXPIRED, CLOSE_REVOKED};
use super::client::{error_failure, request_reply, transport, Conn, Dialer, Failure, RecvHalf, SendHalf, Session, AUTH_TIMEOUT, DIAL_TIMEOUT, RELAY_TIMEOUT};
use super::frame::{read_frame, write_frame, Frame};
use super::grants::{create_private_dir, unix_now, FileLock, Token};

/// Version of the local protocol.
const LOCAL_V: u64 = 1;
/// How long a command waits to connect to a helper and hear its status.
const STATUS_WAIT: Duration = Duration::from_secs(2);
/// How long a command waits for the helper to open its session: longer than
/// the helper's own deadlines, so that it hears why one failed.
const OPEN_WAIT: Duration = Duration::from_secs(RELAY_TIMEOUT.as_secs() + DIAL_TIMEOUT.as_secs() + AUTH_TIMEOUT.as_secs() + 5);
/// How long the helper waits for a connected command's first frame.
const FIRST_FRAME: Duration = Duration::from_secs(10);
/// How long what a command sent last gets to reach the broker after it hung up.
const FLUSH_GRACE: Duration = Duration::from_secs(2);
/// How long a new helper waits for the grant's lock while another holds it
/// without answering (starting up, or on its way out).
const LOCK_WAIT: Duration = Duration::from_secs(3);
/// How long `stop` waits for a helper to let go of its grant.
const STOP_WAIT: Duration = Duration::from_secs(5);
const SPLICE_BUF: usize = 64 * 1024;
/// The idle limit unless `--idle` says otherwise.
pub const DEFAULT_IDLE: Duration = Duration::from_secs(600);

/// `~/.azula/compute/sessions` (under `AZULA_COMPUTE_DIR` when that is set).
pub fn sessions_dir() -> PathBuf {
    super::compute_dir().join("sessions")
}

/// A grant id names files here, so it may only hold `A-Z a-z 0-9 _ -` (1 to 64 of them).
pub fn valid_grant(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The helper socket for `grant` in `dir`.
pub fn socket_path(dir: &Path, grant: &str) -> PathBuf {
    dir.join(format!("{grant}.sock"))
}

fn lock_path(dir: &Path, grant: &str) -> PathBuf {
    dir.join(format!("{grant}.lock"))
}

/// What a command shows the helper to prove it holds the same token, without the secret itself.
fn proof(token: &Token) -> String {
    let mut h = Sha256::new();
    h.update(b"azula compute session v1\0");
    h.update(token.grant.as_bytes());
    h.update(b"\0");
    h.update(token.secret.as_bytes());
    data_encoding::HEXLOWER.encode(h.finalize().as_slice())
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn my_uid() -> u32 {
    // SAFETY: geteuid(2) cannot fail.
    unsafe { libc::geteuid() }
}

/// `path` is this user's alone: owned by them, with no access for anyone else,
/// not a symlink, and a socket or a directory as asked.
fn private(path: &Path, socket: bool) -> bool {
    let Ok(m) = std::fs::symlink_metadata(path) else { return false };
    let kind = if socket { m.file_type().is_socket() } else { m.file_type().is_dir() };
    kind && m.uid() == my_uid() && m.mode() & 0o077 == 0
}

/// `grant`'s socket in `dir`, if it and `dir` are [`private`].
fn checked_socket(dir: &Path, grant: &str) -> Option<PathBuf> {
    if !valid_grant(grant) || !private(dir, false) {
        return None;
    }
    let path = socket_path(dir, grant);
    private(&path, true).then_some(path)
}

/// Connect to `path` if the process listening there is this user's.
async fn connect(path: &Path) -> Option<UnixStream> {
    let s = tokio::time::timeout(STATUS_WAIT, UnixStream::connect(path)).await.ok()?.ok()?;
    (s.peer_cred().ok()?.uid() == my_uid()).then_some(s)
}

/// Send `req` to the helper at `path` and read its answer.
async fn ask(path: &Path, req: &str) -> Option<Frame> {
    let mut s = connect(path).await?;
    write_frame(&mut s, &Frame::new(json!({"t": req, "v": LOCAL_V}))).await.ok()?;
    tokio::time::timeout(STATUS_WAIT, read_frame(&mut s)).await.ok()?.ok()?
}

// --- what commands use ------------------------------------------------------------

/// What a helper says about itself (`session status`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Info {
    pub grant: String,
    pub pid: u32,
    pub socket: String,
    /// The idle limit, in seconds.
    pub idle_limit_s: u64,
    /// Seconds since the last request ended (0 while one is in flight).
    pub idle_s: u64,
    /// Requests in flight.
    pub active: u64,
    /// Requests served since it started.
    pub served: u64,
    pub uptime_s: u64,
    /// When the grant expires (unix seconds), as the broker said.
    pub expires: Option<u64>,
    /// The helper's azula version.
    pub version: String,
}

/// The helper for `grant` in `dir`, if one is running and passes the checks
/// (the directory and socket are this user's alone, the process listening is
/// this user's, and it serves `grant`). Quick when there is none: a missing
/// socket, or one nobody listens on, fails at once.
pub async fn status(dir: &Path, grant: &str) -> Option<Info> {
    let path = checked_socket(dir, grant)?;
    let f = ask(&path, "session_status").await?;
    if f.t() != "session_info" || f.header.get("v").and_then(Value::as_u64) != Some(LOCAL_V) {
        return None;
    }
    let info: Info = serde_json::from_value(Value::Object(f.header)).ok()?;
    (info.grant == grant).then_some(info)
}

/// Every running helper in `dir`. Sockets left by helpers that died are removed.
pub async fn status_all(dir: &Path) -> Vec<Info> {
    let mut grants: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.strip_suffix(".sock").map(str::to_owned))
        .filter(|g| valid_grant(g))
        .collect();
    grants.sort();
    let mut found = Vec::new();
    for g in grants {
        match status(dir, &g).await {
            Some(info) => found.push(info),
            None => clear_stale(dir, &g),
        }
    }
    found
}

/// Remove `grant`'s socket if no helper holds the grant: one that died
/// without cleaning up.
pub fn clear_stale(dir: &Path, grant: &str) {
    if valid_grant(grant) && private(dir, false) {
        if let Ok(Some(_held)) = FileLock::try_exclusive(&lock_path(dir, grant)) {
            let _ = std::fs::remove_file(socket_path(dir, grant));
        }
    }
}

/// Ask `grant`'s helper to stop, and wait until it has let go of the grant.
/// What it said about itself before it stopped, or `None` if none was running.
pub async fn stop(dir: &Path, grant: &str) -> Option<Info> {
    let info = status(dir, grant).await?;
    let _ = ask(&socket_path(dir, grant), "session_stop").await;
    let deadline = Instant::now() + STOP_WAIT;
    while Instant::now() < deadline {
        if matches!(FileLock::try_exclusive(&lock_path(dir, grant)), Ok(Some(_))) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Some(info)
}

/// How a command reaches its grant's helper.
#[derive(Clone)]
pub struct Route {
    path: PathBuf,
    grant: String,
    proof: String,
}

impl std::fmt::Debug for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Route").field("path", &self.path).field("grant", &self.grant).finish()
    }
}

impl Route {
    /// A route to the running helper for `token`'s grant in `dir`, if there is
    /// one that passes the checks of [`status`].
    pub async fn probe(dir: &Path, token: &Token) -> Option<Route> {
        status(dir, &token.grant).await?;
        Some(Route { path: socket_path(dir, &token.grant), grant: token.grant.clone(), proof: proof(token) })
    }

    /// A session through the helper. `None` when the helper is not there to
    /// give one (gone, failing the checks, or refusing this token): the
    /// caller then dials as it would without a helper.
    pub(super) async fn open(&self) -> Option<Result<Session, Failure>> {
        checked_socket(self.path.parent()?, &self.grant)?;
        let stream = connect(&self.path).await?;
        let fd = stream.as_fd().try_clone_to_owned().ok()?;
        let (mut r, mut w) = stream.into_split();
        let hello = Frame::new(json!({"t": "session_hello", "v": LOCAL_V, "grant": self.grant, "proof": self.proof}));
        write_frame(&mut w, &hello).await.ok()?;
        let first = tokio::time::timeout(OPEN_WAIT, read_frame(&mut r)).await.ok()?.ok()??;
        match first.t() {
            "welcome" => Some(Ok(Session { conn: Conn::Local(Arc::new(fd)), send: SendHalf::Local(w), recv: RecvHalf::Local(r), welcome: first })),
            "error" => Some(Err(error_failure(&first))),
            "session_error" => Some(Err(transport(first.str_field("msg").unwrap_or("the session helper could not reach the host")))),
            _ => None,
        }
    }
}

// --- the helper -------------------------------------------------------------------

/// Why a helper stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Nothing asked anything of it for its idle limit.
    Idle,
    /// `session stop`, or a signal.
    Stopped,
    /// The broker refused the grant (`unauthorized`), or closed a connection
    /// because the grant was revoked or expired.
    GrantEnded,
    /// The grant's expiry time came.
    Expired,
}

/// Why a helper could not start.
#[derive(Debug)]
pub enum StartError {
    /// Another helper holds the grant (with what it says about itself, if it answered).
    AlreadyRunning(Option<Box<Info>>),
    /// The broker refused the token, or the host could not be reached.
    Broker(Failure),
    /// The session directory or socket could not be set up.
    Setup(String),
}

/// Stops a helper from outside it (a signal handler).
#[derive(Clone)]
pub struct StopHandle(watch::Sender<Option<Exit>>);

impl StopHandle {
    pub fn stop(&self) {
        finish(&self.0, Exit::Stopped);
    }
}

/// Record why the helper is to stop; the first reason wins.
fn finish(end: &watch::Sender<Option<Exit>>, why: Exit) {
    end.send_if_modified(|e| {
        if e.is_some() {
            return false;
        }
        *e = Some(why);
        true
    });
}

struct Shared {
    dialer: Dialer,
    grant: String,
    proof: String,
    socket: PathBuf,
    idle: Duration,
    started: Instant,
    expires: Option<u64>,
    active: AtomicU64,
    served: AtomicU64,
    /// When the last request ended (or the helper started).
    quiet_since: Mutex<Instant>,
    /// Wakes the main loop when `active` changes.
    changed: Notify,
    end: watch::Sender<Option<Exit>>,
}

impl Shared {
    fn info(&self) -> Info {
        let active = self.active.load(SeqCst);
        Info {
            grant: self.grant.clone(),
            pid: std::process::id(),
            socket: self.socket.display().to_string(),
            idle_limit_s: self.idle.as_secs(),
            idle_s: if active == 0 { self.quiet_since.lock().unwrap().elapsed().as_secs() } else { 0 },
            active,
            served: self.served.load(SeqCst),
            uptime_s: self.started.elapsed().as_secs(),
            expires: self.expires,
            version: super::agent(),
        }
    }

    fn busy(&self) -> Busy<'_> {
        self.active.fetch_add(1, SeqCst);
        self.changed.notify_one();
        Busy(self)
    }
}

/// A request in flight: the helper isn't idle while one exists.
struct Busy<'a>(&'a Shared);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        *self.0.quiet_since.lock().unwrap() = Instant::now();
        self.0.active.fetch_sub(1, SeqCst);
        self.0.changed.notify_one();
    }
}

/// A helper ready to serve: it holds the grant's lock, the broker has accepted
/// the grant, and its socket is listening.
pub struct Helper {
    listener: UnixListener,
    lock: FileLock,
    shared: Arc<Shared>,
}

impl Helper {
    /// Get ready to serve `dialer`'s grant from `dir`: take the grant's lock,
    /// check the grant with the broker (which also brings the endpoint online
    /// and finds its path to the host), and listen.
    pub async fn prepare(dialer: Dialer, dir: &Path, idle: Duration) -> Result<Helper, StartError> {
        let grant = dialer.token.grant.clone();
        if !valid_grant(&grant) {
            return Err(StartError::Setup(format!("the token's grant id `{grant}` cannot name a session")));
        }
        create_private_dir(dir).map_err(|e| StartError::Setup(format!("{e:#}")))?;
        if !private(dir, false) {
            return Err(StartError::Setup(format!("{} must be a directory of yours that only you can open (mode 0700)", dir.display())));
        }
        let lock = take_lock(dir, &grant).await?;
        let s = dialer.session().await.map_err(StartError::Broker)?;
        let expires = s.welcome.header.get("expires").and_then(Value::as_u64);
        request_reply(s, &Frame::of_type("ping"), AUTH_TIMEOUT).await.map_err(StartError::Broker)?;
        let path = socket_path(dir, &grant);
        // Anything there was left by a helper that died: this one holds the lock.
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).map_err(|e| StartError::Setup(format!("listening on {}: {e}", path.display())))?;
        if let Err(e) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
            let _ = std::fs::remove_file(&path);
            return Err(StartError::Setup(format!("{}: {e}", path.display())));
        }
        let (end, _) = watch::channel(None);
        let shared = Arc::new(Shared {
            proof: proof(&dialer.token),
            dialer,
            grant,
            socket: path,
            idle,
            started: Instant::now(),
            expires,
            active: AtomicU64::new(0),
            served: AtomicU64::new(0),
            quiet_since: Mutex::new(Instant::now()),
            changed: Notify::new(),
            end,
        });
        Ok(Helper { listener, lock, shared })
    }

    pub fn info(&self) -> Info {
        self.shared.info()
    }

    pub fn stop_handle(&self) -> StopHandle {
        StopHandle(self.shared.end.clone())
    }

    /// Serve until idle, stopped, or the grant ends; then remove the socket,
    /// end the requests still in flight (their commands reconnect without the
    /// helper), and let go of the grant. The dialer's endpoint is left open.
    pub async fn run(self) -> Exit {
        let Helper { listener, lock, shared } = self;
        let mut end = shared.end.subscribe();
        let mut conns = JoinSet::new();
        let exit = loop {
            if let Some(why) = *end.borrow_and_update() {
                break why;
            }
            let idle_at = (shared.active.load(SeqCst) == 0).then(|| *shared.quiet_since.lock().unwrap() + shared.idle);
            let expiry_at = shared.expires.map(|e| Instant::now() + Duration::from_secs(e.saturating_sub(unix_now())));
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        conns.spawn(serve(shared.clone(), stream));
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                },
                _ = sleep_until(idle_at) => {
                    if shared.active.load(SeqCst) == 0 && shared.quiet_since.lock().unwrap().elapsed() >= shared.idle {
                        break Exit::Idle;
                    }
                }
                _ = sleep_until(expiry_at) => break Exit::Expired,
                _ = shared.changed.notified() => {}
                _ = end.changed() => {}
                Some(_) = conns.join_next() => {}
            }
        };
        let _ = std::fs::remove_file(&shared.socket);
        drop(listener);
        conns.shutdown().await;
        drop(lock);
        exit
    }
}

async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(t) => tokio::time::sleep_until(t.into()).await,
        None => std::future::pending().await,
    }
}

/// The grant's lock, or [`StartError::AlreadyRunning`] if another helper
/// keeps it.
async fn take_lock(dir: &Path, grant: &str) -> Result<FileLock, StartError> {
    let path = lock_path(dir, grant);
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        match FileLock::try_exclusive(&path) {
            Ok(Some(lock)) => return Ok(lock),
            Ok(None) => {
                if let Some(info) = status(dir, grant).await {
                    return Err(StartError::AlreadyRunning(Some(Box::new(info))));
                }
                if Instant::now() >= deadline {
                    return Err(StartError::AlreadyRunning(None));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(StartError::Setup(format!("{e:#}"))),
        }
    }
}

/// One local connection: a status query, a stop, or a command's session.
async fn serve(sh: Arc<Shared>, stream: UnixStream) {
    // Only this user's processes; the directory's mode should already see to that.
    if !stream.peer_cred().is_ok_and(|c| c.uid() == my_uid()) {
        return;
    }
    let (mut r, mut w) = stream.into_split();
    let Ok(Ok(Some(first))) = tokio::time::timeout(FIRST_FRAME, read_frame(&mut r)).await else { return };
    if first.header.get("v").and_then(Value::as_u64) != Some(LOCAL_V) {
        let _ = write_frame(&mut w, &Frame::of_type("session_refused")).await;
        return;
    }
    match first.t() {
        "session_status" => {
            let mut info = serde_json::to_value(sh.info()).unwrap_or_else(|_| json!({}));
            info["t"] = json!("session_info");
            info["v"] = json!(LOCAL_V);
            let _ = write_frame(&mut w, &Frame::new(info)).await;
        }
        "session_stop" => {
            let _ = write_frame(&mut w, &Frame::new(json!({"t": "session_stopping", "pid": std::process::id()}))).await;
            finish(&sh.end, Exit::Stopped);
        }
        "session_hello" => {
            let grant_ok = first.str_field("grant") == Some(sh.grant.as_str());
            if !grant_ok || !same(first.str_field("proof").unwrap_or(""), &sh.proof) {
                let _ = write_frame(&mut w, &Frame::of_type("session_refused")).await;
                return;
            }
            let _busy = sh.busy();
            match sh.dialer.session().await {
                Ok(s) => splice(&sh, s, r, w).await,
                Err(Failure::Broker { code, msg }) => {
                    let _ = write_frame(&mut w, &Frame::new(json!({"t": "error", "code": code, "msg": msg}))).await;
                    if code == "unauthorized" {
                        finish(&sh.end, Exit::GrantEnded);
                    }
                }
                Err(Failure::Transport(msg)) => {
                    let _ = write_frame(&mut w, &Frame::new(json!({"t": "session_error", "msg": msg}))).await;
                }
            }
        }
        _ => {}
    }
}

/// Hand `s` to the command at the other end of `lr`/`lw`: the broker's
/// `welcome`, then bytes both ways until either side is done with them.
async fn splice(sh: &Shared, s: Session, mut lr: OwnedReadHalf, mut lw: OwnedWriteHalf) {
    let Some((conn, mut send, mut recv, welcome)) = s.into_iroh() else { return };
    if write_frame(&mut lw, &welcome).await.is_err() {
        conn.close(0u32.into(), b"done");
        return;
    }
    sh.served.fetch_add(1, SeqCst);
    // Command to broker. A command ends its side only when it is done with the
    // connection (it never half-closes while it waits for an answer), so that
    // ends the connection, once what it sent last (a `cancel`, say) is through.
    let up = async {
        let mut buf = vec![0u8; SPLICE_BUF];
        loop {
            match lr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
        if send.finish().is_ok() {
            let _ = tokio::time::timeout(FLUSH_GRACE, send.stopped()).await;
        }
    };
    // Broker to command, passing the end of the broker's stream on as the end of ours.
    let down = async {
        let mut buf = vec![0u8; SPLICE_BUF];
        loop {
            match recv.read(&mut buf).await {
                Ok(Some(n)) => {
                    if lw.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
                Ok(None) => {
                    let _ = lw.shutdown().await;
                    return;
                }
                Err(_) => return,
            }
        }
    };
    tokio::select! {
        _ = up => {}
        _ = down => {}
    }
    // The broker ends a revoked or expired grant's connections: the grant is over.
    if let Some(ConnectionError::ApplicationClosed(c)) = conn.close_reason() {
        if c.error_code == VarInt::from_u32(CLOSE_REVOKED) || c.error_code == VarInt::from_u32(CLOSE_EXPIRED) {
            finish(&sh.end, Exit::GrantEnded);
        }
    }
    conn.close(0u32.into(), b"done");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_grant_ids_name_sockets() {
        assert!(valid_grant("g_3f9a1c2b7d4e"));
        for bad in ["", "../x", "a/b", "g.sock", &"g".repeat(65), "g 1"] {
            assert!(!valid_grant(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_proof_depends_on_the_grant_and_the_secret_and_hides_the_secret() {
        let t = |grant: &str, secret: &str| Token { host: "h".into(), relay: String::new(), grant: grant.into(), secret: secret.into() };
        let p = proof(&t("g_1", "s3cret"));
        assert_eq!(p.len(), 64);
        assert!(!p.contains("s3cret"));
        assert_eq!(p, proof(&t("g_1", "s3cret")));
        assert_ne!(p, proof(&t("g_1", "other")));
        assert_ne!(p, proof(&t("g_2", "s3cret")));
        assert!(same(&p, &p.clone()) && !same(&p, &proof(&t("g_1", "other"))) && !same(&p, "short"));
    }
}
