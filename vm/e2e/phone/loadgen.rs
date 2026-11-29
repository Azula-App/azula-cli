// loadgen <host:port> <path> <clients> <bytes-per-client> [proxy host:port] ; std only, plain HTTP/1.1 with Range.
// Discards bodies. Prints one line: wall seconds, bytes, MiB/s, first-byte ms (min/median/max), failures.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

fn one(target: &str, path: &str, idx: u64, each: u64, proxy: Option<&str>, start: Arc<Barrier>) -> Result<(f64, f64, u64), String> {
    let e = |w: &str, x: std::io::Error| format!("{w}: {x}");
    start.wait();
    let t0 = Instant::now();
    let mut s = TcpStream::connect(proxy.unwrap_or(target)).map_err(|x| e("connect", x))?;
    s.set_nodelay(true).ok();
    s.set_read_timeout(Some(Duration::from_secs(120))).ok();
    let a = idx * each;
    let uri = if proxy.is_some() { format!("http://{target}{path}") } else { path.to_string() };
    let req = format!("GET {uri} HTTP/1.1\r\nHost: {target}\r\nRange: bytes={a}-{}\r\nConnection: close\r\nUser-Agent: loadgen\r\n\r\n", a + each - 1);
    s.write_all(req.as_bytes()).map_err(|x| e("write", x))?;
    let mut buf = vec![0u8; 262144];
    let mut head: Vec<u8> = Vec::new();
    let body_start = loop {
        let n = s.read(&mut buf).map_err(|x| e("read head", x))?;
        if n == 0 { return Err(format!("closed in head after {} bytes", head.len())); }
        head.extend_from_slice(&buf[..n]);
        if let Some(p) = head.windows(4).position(|w| w == b"\r\n\r\n") { break p + 4; }
        if head.len() > 65536 { return Err("head too long".into()); }
    };
    let first = t0.elapsed().as_secs_f64();
    let h = String::from_utf8_lossy(&head[..body_start]).to_string();
    if !h.starts_with("HTTP/1.1 206") && !h.starts_with("HTTP/1.0 206") { return Err(format!("status {}", h.lines().next().unwrap_or(""))); }
    let mut got = (head.len() - body_start) as u64;
    while got < each {
        let n = s.read(&mut buf).map_err(|x| e("read body", x))?;
        if n == 0 { break; }
        got += n as u64;
    }
    if got != each { return Err(format!("{got} of {each} bytes")); }
    Ok((t0.elapsed().as_secs_f64(), first, got))
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (target, path) = (a[1].clone(), a[2].clone());
    let n: u64 = a[3].parse().unwrap();
    let each: u64 = a[4].parse().unwrap();
    let proxy = a.get(5).cloned();
    let bar = Arc::new(Barrier::new(n as usize + 1));
    let hs: Vec<_> = (0..n).map(|i| {
        let (t, p, pr, b) = (target.clone(), path.clone(), proxy.clone(), bar.clone());
        std::thread::spawn(move || one(&t, &p, i, each, pr.as_deref(), b))
    }).collect();
    bar.wait();
    let t = Instant::now();
    let res: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    let wall = t.elapsed().as_secs_f64();
    let bad: Vec<String> = res.iter().filter_map(|r| r.as_ref().err().cloned()).collect();
    let mut fb: Vec<f64> = res.iter().filter_map(|r| r.as_ref().ok().map(|x| x.1 * 1000.0)).collect();
    fb.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let bytes: u64 = res.iter().filter_map(|r| r.as_ref().ok().map(|x| x.2)).sum();
    let m = |p: f64| if fb.is_empty() { -1.0 } else { fb[((fb.len() - 1) as f64 * p) as usize] };
    println!("wall={wall:.3} bytes={bytes} mibps={:.2} fb_min={:.1} fb_med={:.1} fb_max={:.1} fail={}{}",
        bytes as f64 / 1048576.0 / wall, m(0.0), m(0.5), m(1.0), bad.len(), bad.first().map(|x| format!(" first_error={x}")).unwrap_or_default());
}
