//! The `tcp` and `ports` requests (vm/README.md 2.9, 2.10): reach a job's
//! loopback listener, and say which listeners there are.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::frame::Frame;
use crate::identity::resolve;
use crate::ports::{self, Listener, Owner};
use crate::server::{send, send_error, Conn, Server};
use crate::util::lock;

/// Concurrent `tcp` connections per worker.
pub const MAX_TCP: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_secs(1);
const TICK: Duration = Duration::from_millis(100);

static ACTIVE: AtomicUsize = AtomicUsize::new(0);

struct Slot;

impl Slot {
    fn take() -> Option<Slot> {
        if ACTIVE.fetch_add(1, Ordering::SeqCst) >= MAX_TCP {
            ACTIVE.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

fn run_as_uid(srv: &Server) -> u32 {
    resolve(&srv.cfg.run_as).uid
}

/// `tcp`: connect to a listener of the run-as user, then splice raw bytes.
pub fn tcp<C: Conn>(srv: &Arc<Server>, f: &Frame, conn: &mut C, mut reader: C) {
    let port = match f.header.get("port").and_then(Value::as_u64) {
        Some(p) if (1..=65535).contains(&p) => p as u16,
        _ => {
            send_error(conn, "bad_request", "port must be an integer 1..65535");
            return;
        }
    };
    let Some(_slot) = Slot::take() else {
        send_error(
            conn,
            "busy",
            &format!("more than {MAX_TCP} concurrent tcp connections"),
        );
        return;
    };
    let listeners = match ports::read_listeners(run_as_uid(srv)) {
        Ok(l) => l,
        Err(e) => {
            send_error(
                conn,
                "not_listening",
                &format!("cannot read the listener table: {e}"),
            );
            return;
        }
    };
    let Some(addr) = ports::target(&listeners, port) else {
        send_error(
            conn,
            "not_listening",
            &format!("nothing of the job user's is listening on port {port}"),
        );
        return;
    };
    let sock = match TcpStream::connect_timeout(&SocketAddr::new(addr, port), CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => {
            send_error(
                conn,
                "not_listening",
                &format!("connect to {addr}:{port} failed: {e}"),
            );
            return;
        }
    };
    let _ = sock.set_nodelay(true);
    if send(
        conn,
        json!({"t":"connected","port":port,"addr":addr.to_string()}),
        &[],
    )
    .is_err()
    {
        return;
    }
    // Requester -> server on a helper thread, server -> requester here.
    // EOF in one direction half-closes the other side; an I/O error ends both.
    let (Ok(mut sock_w), Ok(sock_kill), Ok(conn_kill)) =
        (sock.try_clone(), sock.try_clone(), conn.dup())
    else {
        return;
    };
    let up_conn = conn.dup();
    let up = thread::spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    let _ = sock_w.shutdown(Shutdown::Write);
                    return;
                }
                Ok(n) => {
                    if sock_w.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = sock_w.shutdown(Shutdown::Both);
        if let Ok(c) = up_conn {
            c.shutdown();
        }
    });
    let mut sock_r = sock;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match sock_r.read(&mut buf) {
            Ok(0) => {
                conn.shutdown_write();
                break;
            }
            Ok(n) => {
                if conn.write_all(&buf[..n]).is_err() {
                    let _ = sock_kill.shutdown(Shutdown::Both);
                    conn_kill.shutdown();
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                let _ = sock_kill.shutdown(Shutdown::Both);
                conn_kill.shutdown();
                break;
            }
        }
    }
    let _ = up.join();
}

/// Running jobs' process-group ids (a job's pid is its pgid) to job ids.
fn running_pgids(srv: &Server) -> HashMap<u32, String> {
    let jobs: Vec<_> = lock(&srv.jobs).values().cloned().collect();
    let mut m = HashMap::new();
    for j in jobs {
        let g = lock(&j.inner);
        if g.state == "running" {
            if let Some(pid) = g.pid {
                m.insert(pid, j.id.clone());
            }
        }
    }
    m
}

/// The `ports` frame for a listener set, with attribution.
fn snapshot(srv: &Server, uid: u32, ls: &[Listener]) -> Value {
    let inodes: HashSet<u64> = ls.iter().map(|l| l.inode).collect();
    let owners: HashMap<u64, Owner> = ports::attribute(&inodes, uid);
    let pgids = running_pgids(srv);
    let list: Vec<Value> = ls
        .iter()
        .map(|l| {
            let o = owners.get(&l.inode);
            let job = o
                .and_then(|o| o.pgid)
                .and_then(|g| pgids.get(&g))
                .map(String::as_str);
            json!({
                "port": l.port,
                "addr": l.addr.to_string(),
                "inode": l.inode,
                "pid": o.map(|o| o.pid),
                "cmd": o.and_then(|o| o.cmd.as_deref()),
                "job": job,
            })
        })
        .collect();
    json!({"t":"ports","ports":list})
}

type Key = Vec<(u16, std::net::IpAddr, u64)>;

fn key(ls: &[Listener]) -> Key {
    ls.iter().map(|l| (l.port, l.addr, l.inode)).collect()
}

/// `ports`: the listener list once, or (`watch`) again on every change until
/// the requester goes away.
pub fn ports<C: Conn>(srv: &Arc<Server>, f: &Frame, conn: &mut C, mut reader: C) {
    let watch = f
        .header
        .get("watch")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let uid = run_as_uid(srv);
    // No procfs (a dev build off Linux): an empty list, not an error.
    let mut ls = ports::read_listeners(uid).unwrap_or_default();
    if send(conn, snapshot(srv, uid, &ls), &[]).is_err() || !watch {
        return;
    }
    // A watcher sends nothing; any read result (EOF or error) means it left.
    let gone = Arc::new(AtomicBool::new(false));
    let g2 = Arc::clone(&gone);
    thread::spawn(move || {
        let mut b = [0u8; 64];
        loop {
            match reader.read(&mut b) {
                Ok(n) if n > 0 => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                _ => break,
            }
        }
        g2.store(true, Ordering::SeqCst);
    });
    let mut last = key(&ls);
    let mut next = Instant::now() + POLL;
    while !gone.load(Ordering::SeqCst) {
        thread::sleep(TICK);
        if Instant::now() < next {
            continue;
        }
        next = Instant::now() + POLL;
        let Ok(now) = ports::read_listeners(uid) else {
            continue;
        };
        let k = key(&now);
        if k == last {
            continue;
        }
        last = k;
        ls = now;
        if send(conn, snapshot(srv, uid, &ls), &[]).is_err() {
            return;
        }
    }
}
