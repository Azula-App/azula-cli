//! `azula compute forward`: local TCP ports forwarded to listeners inside a VM
//! (`vm/BROKER.md` §5 "tcp" and §7).
//!
//! One iroh connection carries every forwarded socket: the first request is a
//! `tcp` request after hello/welcome, and each further socket opens a bi-stream
//! on the same connection with a bare `tcp` frame. After the worker's
//! `connected` frame the stream is raw bytes both ways. Forwarding never goes
//! through a session helper (it splices one stream per request); it dials
//! itself. When the connection drops, the next accepted socket redials with the
//! same backoff `exec` uses.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

use super::client::{self, exit, Dialer, Failure, Policy, GUEST_TIMEOUT};
use super::frame::{read_frame, write_frame, Frame};
use super::grants::OP_EXEC;

/// How long a socket waits for the worker's `connected` (the broker may boot a
/// worker, the worker connects with a 5 s timeout).
const CONNECT_WAIT: Duration = Duration::from_secs(45);

/// One `[LOCAL:]PORT` argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spec {
    /// Local port to listen on (0 = pick one).
    pub local: u16,
    /// Port inside the VM.
    pub port: u16,
}

/// Parse `PORT`, `LOCAL:PORT` or `0:PORT`.
pub fn parse_spec(text: &str) -> Result<Spec, String> {
    let bad = || format!("`{text}` is not a port forward: expected PORT or LOCAL:PORT (ports 1-65535; LOCAL may be 0 for any free port)");
    let (local, port) = match text.split_once(':') {
        Some((l, p)) => (Some(l), p),
        None => (None, text),
    };
    let port: u16 = port.parse().map_err(|_| bad())?;
    if port == 0 {
        return Err(bad());
    }
    let local: u16 = match local {
        Some(l) => l.parse().map_err(|_| bad())?,
        None => port,
    };
    Ok(Spec { local, port })
}

/// Parse `--bind`.
pub fn parse_bind(text: &str) -> Result<IpAddr, String> {
    text.trim_matches(|c| c == '[' || c == ']').parse().map_err(|_| format!("`{text}` is not an IP address (try 127.0.0.1, ::1 or 0.0.0.0)"))
}

/// What the startup check learned.
#[derive(Debug)]
pub struct Checked {
    pub vm: String,
}

/// A startup failure: the message (without `azula: `) and the exit code.
pub type CheckError = (i32, String);

/// Hello, welcome, then a `guest_ping` for the VM, all on one connection:
/// refuses with 125 when the broker or the worker is too old, or the grant
/// can't forward.
pub async fn check(dialer: &Dialer, vm: Option<&str>) -> Result<Checked, CheckError> {
    let fail = |f: Failure| (f.exit_code(), f.message());
    let session = dialer.session().await.map_err(fail)?;
    let features = |f: &Frame| -> Vec<String> { f.header.get("features").and_then(Value::as_array).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect()).unwrap_or_default() };
    if !features(&session.welcome).iter().any(|f| f == "tcp") {
        session.conn.close(0u32.into(), b"done");
        return Err((exit::BROKER_ERROR, "the host's azula is too old for compute forward (its broker lacks the tcp feature); update azula on the host".into()));
    }
    let ops = session.welcome.header.get("ops").and_then(Value::as_array).cloned().unwrap_or_default();
    if !ops.iter().any(|o| o.as_str() == Some(OP_EXEC)) {
        session.conn.close(0u32.into(), b"done");
        return Err((exit::BROKER_ERROR, "forbidden: this grant does not allow compute forward (it needs op exec)".into()));
    }
    let name = session.resolve_vm(vm);
    let pong = client::request_reply(session, &Frame::new(json!({"t": "guest_ping", "vm": name})), GUEST_TIMEOUT).await.map_err(fail)?;
    if !features(&pong).iter().any(|f| f == "tcp") {
        return Err((
            exit::BROKER_ERROR,
            format!("the worker in VM {name} is too old for compute forward; restart the VM after updating azula on the host (on an Android host, update the azula app)"),
        ));
    }
    Ok(Checked { vm: name })
}

#[derive(Default)]
struct Slot {
    conn: Option<Connection>,
    /// When the current outage began (a failed dial), for the `--reconnect` window.
    down_since: Option<Instant>,
}

/// The live connection to the broker and the means to replace it.
pub struct Forwarder {
    dialer: Dialer,
    vm: String,
    policy: Policy,
    verbose: bool,
    slot: Mutex<Slot>,
}

impl Forwarder {
    /// `dialer` is used as given: build it without a session helper.
    pub fn new(dialer: Dialer, vm: String, policy: Policy, verbose: bool) -> Arc<Self> {
        Arc::new(Forwarder { dialer, vm, policy, verbose, slot: Mutex::new(Slot::default()) })
    }

    pub fn vm(&self) -> &str {
        &self.vm
    }

    fn request(&self, port: u16) -> Frame {
        Frame::new(json!({"t": "tcp", "vm": self.vm, "port": port, "start": false}))
    }

    /// A stream with this socket's `tcp` request already sent, on the live
    /// connection or, when there is none, on a freshly dialed one. Redials back
    /// off for up to the reconnect window.
    async fn open(&self, port: u16) -> Result<(u64, SendStream, RecvStream), Failure> {
        let mut slot = self.slot.lock().await;
        if let Some(c) = slot.conn.clone() {
            if c.close_reason().is_none() {
                if let Ok((mut send, recv)) = c.open_bi().await {
                    if write_frame(&mut send, &self.request(port)).await.is_ok() {
                        return Ok((c.stable_id() as u64, send, recv));
                    }
                }
            }
            slot.conn = None;
        }
        let began = *slot.down_since.get_or_insert_with(Instant::now);
        let mut attempt = 0u32;
        loop {
            let err = match self.dialer.session().await {
                Ok(session) => match session.into_iroh() {
                    Some((conn, mut send, recv, _)) => match write_frame(&mut send, &self.request(port)).await {
                        Ok(()) => {
                            let id = conn.stable_id() as u64;
                            slot.conn = Some(conn);
                            slot.down_since = None;
                            return Ok((id, send, recv));
                        }
                        Err(e) => client::transport(e),
                    },
                    None => Failure::Transport("no direct connection to the host".into()),
                },
                // The broker said no (revoked, forbidden, …): retrying won't help.
                Err(f @ Failure::Broker { .. }) => return Err(f),
                Err(f) => f,
            };
            let elapsed = began.elapsed();
            if self.policy.window.is_zero() || elapsed >= self.policy.window {
                return Err(match err {
                    Failure::Transport(m) => Failure::Transport(format!("could not reconnect to the host within {}s: {m}", self.policy.window.as_secs())),
                    e => e,
                });
            }
            attempt += 1;
            if self.verbose || attempt == 1 {
                eprintln!("azula: connection to the host lost, reconnecting");
            }
            tokio::time::sleep(self.policy.backoff(attempt).min(self.policy.window - elapsed)).await;
        }
    }

    /// Forget connection `id` (a stream on it failed), unless it was already replaced.
    async fn invalidate(&self, id: u64) {
        let mut slot = self.slot.lock().await;
        if slot.conn.as_ref().is_some_and(|c| c.stable_id() as u64 == id) {
            if let Some(c) = slot.conn.take() {
                c.close(0u32.into(), b"done");
            }
        }
    }

    /// Close the connection (the process is ending).
    pub async fn close(&self) {
        if let Some(c) = self.slot.lock().await.conn.take() {
            c.close(0u32.into(), b"done");
        }
        self.dialer.close().await;
    }

    /// Abruptly drop the live connection, as a network failure would.
    #[cfg(test)]
    pub(super) async fn kill_connection(&self) {
        if let Some(c) = self.slot.lock().await.conn.clone() {
            c.close(9u32.into(), b"killed");
        }
    }

    /// Serve one accepted local socket to the VM's `port`.
    async fn serve_socket(&self, sock: TcpStream, port: u16, peer: SocketAddr) {
        let vm = &self.vm;
        let (id, mut send, mut recv) = match self.open(port).await {
            Ok(x) => x,
            Err(f) => {
                eprintln!("azula: {vm}:{port}: {}", f.message());
                return;
            }
        };
        let reply = tokio::time::timeout(CONNECT_WAIT, read_frame(&mut recv)).await;
        match reply {
            Ok(Ok(Some(f))) if f.t() == "connected" => {}
            Ok(Ok(Some(f))) if f.t() == "error" => {
                eprintln!("azula: {vm}:{port}: {}: {}", f.str_field("code").unwrap_or("internal"), f.str_field("msg").unwrap_or(""));
                return;
            }
            Ok(Ok(Some(f))) => {
                eprintln!("azula: {vm}:{port}: unexpected `{}` frame", f.t());
                return;
            }
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => {
                eprintln!("azula: {vm}:{port}: the connection to the host failed");
                self.invalidate(id).await;
                return;
            }
        }
        if self.verbose {
            eprintln!("azula: {vm}:{port}: open (from {peer})");
        }
        let _ = sock.set_nodelay(true);
        let (mut lr, mut lw) = sock.into_split();
        let up = async {
            let n = tokio::io::copy(&mut lr, &mut send).await.unwrap_or(0);
            let _ = send.finish();
            n
        };
        let down = async {
            let n = tokio::io::copy(&mut recv, &mut lw).await.unwrap_or(0);
            let _ = lw.shutdown().await;
            n
        };
        let (up_n, down_n) = tokio::join!(up, down);
        if self.verbose {
            eprintln!("azula: {vm}:{port}: closed ({up_n} bytes out, {down_n} in)");
        }
    }
}

/// Accept on `listener` until the task is dropped; each socket is served on
/// its own task to the VM's `port`.
pub async fn accept_loop(fw: Arc<Forwarder>, listener: TcpListener, port: u16) {
    loop {
        match listener.accept().await {
            Ok((sock, peer)) => {
                let fw = fw.clone();
                tokio::spawn(async move { fw.serve_socket(sock, port, peer).await });
            }
            Err(e) => {
                // EMFILE and friends: back off, don't spin.
                eprintln!("azula: accept on port {port}: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

/// Bind one spec on `bind`.
pub async fn bind_spec(bind: IpAddr, spec: Spec) -> std::io::Result<TcpListener> {
    TcpListener::bind(SocketAddr::new(bind, spec.local)).await
}
