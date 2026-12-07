//! `tcp` and `ports` (vm/README.md 2.9, 2.10). They read /proc and connect to
//! listeners of the worker's own uid (the harness worker is not root), so the
//! uid filter is exercised for real. Needs python3 for the http.server tests.
#![cfg(target_os = "linux")]

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use common::*;
use serde_json::{json, Value};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_http(env: &Env, port: u16) -> String {
    let p = port.to_string();
    detach(env, exec_req("g_a", &["python3", "-m", "http.server", &p])).0
}

/// Open a `tcp` stream; panics unless `connected`. The stream is then raw.
fn open_tcp(env: &Env, port: u16) -> TcpStream {
    let mut c = env.client();
    c.send(json!({"t":"tcp","owner":"g_a","port":port}), &[]);
    let f = c.recv();
    assert_eq!(f.t, "connected", "{f:?}");
    assert_eq!(f.header["port"], port);
    c.0
}

fn tcp_error(env: &Env, req: Value) -> Value {
    let mut c = env.client();
    c.send(req, &[]);
    let f = c.recv();
    assert_eq!(f.t, "error", "{f:?}");
    c.expect_closed();
    f.header["code"].clone()
}

fn snapshot_has(f: &azula_guest::frame::Frame, port: u16) -> Option<Value> {
    assert_eq!(f.t, "ports", "{f:?}");
    f.header["ports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["port"] == port)
        .cloned()
}

#[test]
fn ping_lists_features() {
    let env = start();
    let mut c = env.client();
    c.send(json!({"t":"ping"}), &[]);
    let f = c.recv();
    assert_eq!(f.t, "pong");
    assert_eq!(f.header["features"], json!(["tcp", "ports"]));
}

#[test]
fn http_server_answers_through_tcp() {
    let env = start();
    let port = free_port();
    let job = start_http(&env, port);
    let mut s = None;
    wait_for("http.server to accept through tcp", 20, || {
        let mut c = env.client();
        c.send(json!({"t":"tcp","owner":"g_a","port":port}), &[]);
        match c.recv() {
            f if f.t == "connected" => {
                s = Some(c.0);
                true
            }
            _ => false,
        }
    });
    let mut s = s.unwrap();
    s.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    let mut body = Vec::new();
    s.read_to_end(&mut body).unwrap();
    let body = String::from_utf8_lossy(&body);
    assert!(body.starts_with("HTTP/1.0 200"), "{body}");
    assert!(body.contains("Directory listing"), "{body}");
    cancel_job(&env, "g_a", &job);
}

#[test]
fn nobody_listening_is_not_listening() {
    let env = start();
    let code = tcp_error(&env, json!({"t":"tcp","owner":"g_a","port":free_port()}));
    assert_eq!(code, "not_listening");
}

#[test]
fn bad_ports_are_bad_requests() {
    let env = start();
    for port in [
        json!(0),
        json!(65536),
        json!("80"),
        json!(-1),
        json!(1.5),
        Value::Null,
    ] {
        let code = tcp_error(&env, json!({"t":"tcp","owner":"g_a","port":port}));
        assert_eq!(code, "bad_request", "{port}");
    }
    assert_eq!(
        tcp_error(&env, json!({"t":"tcp","owner":"g_a"})),
        "bad_request"
    );
}

#[test]
fn a_server_that_closes_first_ends_the_stream() {
    let env = start();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.write_all(b"bye").unwrap();
    });
    let mut s = open_tcp(&env, port);
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut got = Vec::new();
    s.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"bye");
}

#[test]
fn half_close_reaches_the_server_and_the_reply_still_comes() {
    let env = start();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut all = Vec::new();
        s.read_to_end(&mut all).unwrap(); // needs the requester's EOF
        s.write_all(format!("got {}", all.len()).as_bytes())
            .unwrap();
    });
    let mut s = open_tcp(&env, port);
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(&vec![7u8; 300_000]).unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    let mut got = String::new();
    s.read_to_string(&mut got).unwrap();
    assert_eq!(got, "got 300000");
}

#[test]
fn ports_lists_a_listener_once() {
    let env = start();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let mut c = env.client();
    c.send(json!({"t":"ports"}), &[]);
    let f = c.recv();
    let p = snapshot_has(&f, port).expect("listener missing");
    assert_eq!(p["addr"], "127.0.0.1");
    assert!(p["inode"].as_u64().unwrap() > 0);
    // This process holds it, but it's no job: pid is known, job is null.
    assert_eq!(p["pid"], std::process::id());
    assert!(p["job"].is_null());
    c.expect_closed();
}

#[test]
fn a_watcher_sees_a_jobs_port_come_and_go_with_attribution() {
    let env = start();
    let port = free_port();
    let mut c = env.client();
    c.0.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    c.send(json!({"t":"ports","watch":true}), &[]);
    let first = c.recv();
    assert!(snapshot_has(&first, port).is_none());

    let job = start_http(&env, port);
    let end = Instant::now() + Duration::from_secs(20);
    let p = loop {
        assert!(Instant::now() < end, "port never appeared");
        let f = c.recv();
        if let Some(p) = snapshot_has(&f, port) {
            break p;
        }
    };
    assert_eq!(p["job"], job.as_str(), "{p}");
    assert!(p["pid"].as_u64().unwrap() > 0);
    assert!(
        p["cmd"].as_str().unwrap_or("").contains("http.server"),
        "{p}"
    );

    let t0 = Instant::now();
    cancel_job(&env, "g_a", &job);
    loop {
        assert!(t0.elapsed() < Duration::from_secs(4), "port never went");
        let f = c.recv();
        if snapshot_has(&f, port).is_none() {
            break;
        }
    }
    // Spec: gone within 2 s of the cancel (1 s poll + the job's teardown).
    assert!(
        t0.elapsed() < Duration::from_millis(2500),
        "{:?}",
        t0.elapsed()
    );
}

#[test]
fn a_watcher_that_leaves_stops_being_served() {
    let env = start();
    let mut c = env.client();
    c.send(json!({"t":"ports","watch":true}), &[]);
    let _ = c.recv();
    let c2 = c.0.try_clone().unwrap();
    drop(c);
    drop(c2);
    // The worker's thread ends; the next request still works.
    thread::sleep(Duration::from_millis(1500));
    let mut d = env.client();
    d.send(json!({"t":"ports"}), &[]);
    assert_eq!(d.recv().t, "ports");
}
