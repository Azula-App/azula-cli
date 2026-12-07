//! `/proc/net/tcp{,6}` parsing and listener attribution (vm/README.md 2.9, 2.10).
//!
//! The parsing half is pure (file text in, listeners out) so it unit-tests on any
//! OS. Only `attribute` touches `/proc/<pid>`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;

/// One socket in state LISTEN.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Listener {
    pub port: u16,
    /// Normalised: a v4-mapped v6 address is reported as the plain v4 one.
    pub addr: IpAddr,
    pub inode: u64,
    pub uid: u32,
}

/// Best-effort process attribution of one listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub pid: u32,
    pub cmd: Option<String>,
    pub pgid: Option<u32>,
}

fn parse_addr(hex: &str) -> Option<IpAddr> {
    // Each 32-bit word is printed as %08X of a host-order u32, so its
    // in-memory bytes are the network-order address bytes.
    let words = |n: usize| -> Option<Vec<u8>> {
        if hex.len() != n * 8 || !hex.is_ascii() {
            return None;
        }
        let mut out = Vec::with_capacity(n * 4);
        for i in 0..n {
            let w = u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16).ok()?;
            out.extend_from_slice(&w.to_ne_bytes());
        }
        Some(out)
    };
    match hex.len() {
        8 => {
            let b = words(1)?;
            Some(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])))
        }
        32 => {
            let b: [u8; 16] = words(4)?.try_into().ok()?;
            let v6 = Ipv6Addr::from(b);
            Some(match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            })
        }
        _ => None,
    }
}

/// Every LISTEN (state `0A`) entry of one `/proc/net/tcp` or `tcp6` file.
/// Malformed lines are skipped.
pub fn parse_proc_net(text: &str) -> Vec<Listener> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 || f[3] != "0A" {
            continue;
        }
        let Some((a, p)) = f[1].rsplit_once(':') else {
            continue;
        };
        let (Some(addr), Ok(port), Ok(uid), Ok(inode)) = (
            parse_addr(a),
            u16::from_str_radix(p, 16),
            f[7].parse::<u32>(),
            f[9].parse::<u64>(),
        ) else {
            continue;
        };
        out.push(Listener {
            port,
            addr,
            inode,
            uid,
        });
    }
    out
}

/// A listener the worker will connect to: wildcard or loopback.
pub fn reachable(addr: &IpAddr) -> bool {
    addr.is_unspecified() || addr.is_loopback()
}

/// The listeners of the run-as `uid` that `tcp` may reach, from the text of
/// `/proc/net/tcp` and `/proc/net/tcp6`, sorted by port, then address, then inode.
pub fn select(tcp4: &str, tcp6: &str, uid: u32) -> Vec<Listener> {
    let mut v: Vec<Listener> = parse_proc_net(tcp4)
        .into_iter()
        .chain(parse_proc_net(tcp6))
        .filter(|l| l.uid == uid && reachable(&l.addr))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Where `tcp` connects for `port`: IPv4 entries before IPv6, a wildcard
/// becomes the loopback of its family, a loopback-bound entry is used as is.
pub fn target(listeners: &[Listener], port: u16) -> Option<IpAddr> {
    let mut best: Option<IpAddr> = None;
    for l in listeners.iter().filter(|l| l.port == port) {
        let t = if l.addr.is_unspecified() {
            if l.addr.is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            }
        } else {
            l.addr
        };
        match best {
            Some(b) if b.is_ipv4() || t.is_ipv6() => {}
            _ => best = Some(t),
        }
    }
    best
}

/// Read and filter the live listener table. Errors where there's no procfs.
pub fn read_listeners(uid: u32) -> std::io::Result<Vec<Listener>> {
    let t4 = fs::read_to_string("/proc/net/tcp")?;
    // No IPv6 in the kernel is fine.
    let t6 = fs::read_to_string("/proc/net/tcp6").unwrap_or_default();
    Ok(select(&t4, &t6, uid))
}

/// Field 5 (`pgrp`) of `/proc/<pid>/stat`. The command name may contain
/// spaces and parentheses, so count from the last `)`.
pub fn parse_stat_pgrp(stat: &str) -> Option<u32> {
    let rest = &stat[stat.rfind(')')? + 1..];
    // state ppid pgrp ...
    rest.split_whitespace().nth(2)?.parse().ok()
}

/// `/proc/<pid>/cmdline`: NULs to spaces, trimmed, at most 200 characters.
pub fn clean_cmdline(raw: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(raw).replace('\0', " ");
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    Some(s.chars().take(200).collect())
}

fn inode_of_link(target: &str) -> Option<u64> {
    target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// Map socket inodes to the lowest pid of `uid` holding them open, scanning
/// `/proc/<pid>/fd`. Best effort: anything unreadable is skipped.
pub fn attribute(inodes: &HashSet<u64>, uid: u32) -> HashMap<u64, Owner> {
    let mut found: HashMap<u64, u32> = HashMap::new();
    if inodes.is_empty() {
        return HashMap::new();
    }
    let Ok(dir) = fs::read_dir("/proc") else {
        return HashMap::new();
    };
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        match e.metadata() {
            Ok(m) if m.uid() == uid => {}
            _ => continue,
        }
        let Ok(fds) = fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(ino) = link.to_str().and_then(inode_of_link) else {
                continue;
            };
            if inodes.contains(&ino) {
                let cur = found.entry(ino).or_insert(pid);
                if pid < *cur {
                    *cur = pid;
                }
            }
        }
    }
    found
        .into_iter()
        .map(|(ino, pid)| {
            let cmd = fs::read(format!("/proc/{pid}/cmdline"))
                .ok()
                .and_then(|b| clean_cmdline(&b));
            let pgid = fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| parse_stat_pgrp(&s));
            (ino, Owner { pid, cmd, pgid })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HDR: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    fn table(lines: &[&str]) -> String {
        format!("{HDR}{}\n", lines.join("\n"))
    }

    // uid 1000 = azula, 3128 = 0C38, 8080 = 1F90, 53 = 0035.
    fn tcp4() -> String {
        table(&[
            // python http.server on 0.0.0.0:8080, uid 1000
            "   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1 0000000000000000 100 0 0 10 0",
            // root proxy shim 127.0.0.1:3128
            "   1: 0100007F:0C38 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 222 1 0000000000000000 100 0 0 10 0",
            // resolved 127.0.0.53:53, uid 991
            "   2: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   991        0 333 1 0000000000000000 100 0 0 10 0",
            // job bound to a non-loopback address 10.0.2.15:9000, uid 1000
            "   3: 0F02000A:2328 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 444 1 0000000000000000 100 0 0 10 0",
            // loopback-only 127.0.0.2:5000, uid 1000
            "   4: 0200007F:1388 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 555 1 0000000000000000 100 0 0 10 0",
            // established connection to 8080: not a listener
            "   5: 0100007F:1F90 0100007F:D2A4 01 00000000:00000000 00:00000000 00000000  1000        0 666 1 0000000000000000 100 0 0 10 0",
        ])
    }

    fn tcp6() -> String {
        table(&[
            // :: :3000, uid 1000
            "   0: 00000000000000000000000000000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 777 1 0000000000000000 100 0 0 10 0",
            // ::1:8080, uid 1000
            "   1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 888 1 0000000000000000 100 0 0 10 0",
            // v4-mapped 127.0.0.1:4000 (::ffff:127.0.0.1), uid 1000
            "   2: 0000000000000000FFFF00000100007F:0FA0 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 999 1 0000000000000000 100 0 0 10 0",
            // v4-mapped wildcard ::ffff:0.0.0.0:4001, uid 1000
            "   3: 0000000000000000FFFF000000000000:0FA1 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1000 1 0000000000000000 100 0 0 10 0",
            // global v6 2001:db8::1:6000, uid 1000: dropped
            "   4: B80D0120000000000000000001000000:1770 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1001 1 0000000000000000 100 0 0 10 0",
            // v4-mapped non-loopback 10.0.2.15:6001, uid 1000: dropped
            "   5: 0000000000000000FFFF00000F02000A:1771 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1002 1 0000000000000000 100 0 0 10 0",
        ])
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parse_keeps_only_listen() {
        let l = parse_proc_net(&tcp4());
        assert_eq!(l.len(), 5);
        assert!(l.iter().all(|x| x.inode != 666));
        let first = &l[0];
        assert_eq!(first.port, 8080);
        assert_eq!(first.addr, ip("0.0.0.0"));
        assert_eq!((first.uid, first.inode), (1000, 111));
        assert_eq!(l[2].addr, ip("127.0.0.53"));
        assert_eq!(l[3].addr, ip("10.0.2.15"));
    }

    #[test]
    fn parse_v6_and_mapped() {
        let l = parse_proc_net(&tcp6());
        assert_eq!(l[0].addr, ip("::"));
        assert_eq!(l[1].addr, ip("::1"));
        assert_eq!(l[2].addr, ip("127.0.0.1"));
        assert_eq!(l[2].port, 4000);
        assert_eq!(l[3].addr, ip("0.0.0.0"));
        assert_eq!(l[4].addr, ip("2001:db8::1"));
    }

    #[test]
    fn select_filters_uid_and_address() {
        let s = select(&tcp4(), &tcp6(), 1000);
        let keep: Vec<(u16, String, u64)> = s
            .iter()
            .map(|l| (l.port, l.addr.to_string(), l.inode))
            .collect();
        assert_eq!(
            keep,
            vec![
                (3000, "::".into(), 777),
                (4000, "127.0.0.1".into(), 999),
                (4001, "0.0.0.0".into(), 1000),
                (5000, "127.0.0.2".into(), 555),
                (8080, "0.0.0.0".into(), 111),
                (8080, "::1".into(), 888),
            ]
        );
        // The root proxy shim, resolved and the non-loopback binds are gone.
        for p in [3128u16, 53, 9000, 6000, 6001] {
            assert!(!s.iter().any(|l| l.port == p), "{p}");
        }
        // As root (uid 0) only the shim is left.
        let r = select(&tcp4(), &tcp6(), 0);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].port, 3128);
    }

    #[test]
    fn target_prefers_v4_and_maps_wildcards() {
        let s = select(&tcp4(), &tcp6(), 1000);
        assert_eq!(target(&s, 8080), Some(ip("127.0.0.1"))); // v4 wildcard beats ::1
        assert_eq!(target(&s, 3000), Some(ip("::1"))); // v6 wildcard
        assert_eq!(target(&s, 5000), Some(ip("127.0.0.2"))); // own loopback
        assert_eq!(target(&s, 4000), Some(ip("127.0.0.1"))); // v4-mapped
        assert_eq!(target(&s, 3128), None);
        assert_eq!(target(&s, 9000), None);
    }

    #[test]
    fn target_v4_wins_regardless_of_order() {
        let l = |a: &str| Listener {
            port: 1,
            addr: ip(a),
            inode: 1,
            uid: 1,
        };
        assert_eq!(target(&[l("::1"), l("0.0.0.0")], 1), Some(ip("127.0.0.1")));
        assert_eq!(target(&[l("0.0.0.0"), l("::1")], 1), Some(ip("127.0.0.1")));
    }

    #[test]
    fn malformed_lines_skipped() {
        let t = format!("{HDR}garbage\n   0: ZZ:1F90 00000000:0000 0A 0:0 0:0 0 1000 0 1\n");
        assert!(parse_proc_net(&t).is_empty());
    }

    #[test]
    fn stat_and_cmdline() {
        assert_eq!(
            parse_stat_pgrp("1234 (python3 (x) y) S 1 1234 1200 0 -1 4194560"),
            Some(1234)
        );
        assert_eq!(parse_stat_pgrp("garbage"), None);
        assert_eq!(
            clean_cmdline(b"python3\0-m\0http.server\08080\0").as_deref(),
            Some("python3 -m http.server 8080")
        );
        assert_eq!(clean_cmdline(b""), None);
        assert_eq!(clean_cmdline(&vec![b'a'; 500]).unwrap().len(), 200);
        assert_eq!(inode_of_link("socket:[42]"), Some(42));
        assert_eq!(inode_of_link("pipe:[42]"), None);
    }
}
