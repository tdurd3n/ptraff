// Socket sampling via NETLINK_SOCK_DIAG and process attribution via /proc.
//
// The netlink structures used here (inet_diag_req_v2, inet_diag_msg) and
// struct tcp_info are stable, append-only kernel ABI. They are built and
// parsed by hand at fixed offsets, guarded by length checks, so the tool
// does not depend on whatever layout a third-party crate happens to ship.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_DUMP: u16 = 0x300; // NLM_F_ROOT | NLM_F_MATCH

const INET_DIAG_INFO: u16 = 2;
const NLA_TYPE_MASK: u16 = 0x3fff;

const TCPF_ESTABLISHED: u32 = 1 << 1;
const TCPF_LISTEN: u32 = 1 << 10;

const NL_HDR_LEN: usize = 16; // struct nlmsghdr
const REQ_LEN: usize = 72; // nlmsghdr + inet_diag_req_v2
const DIAG_MSG_LEN: usize = 72; // struct inet_diag_msg

// Offsets of the 64-bit byte counters inside struct tcp_info (linux/tcp.h).
// The struct only grows at the end, so offsets are stable; availability is
// checked against the attribute length at runtime.
const TI_BYTES_ACKED: usize = 120; // kernel 4.1+
const TI_BYTES_RECEIVED: usize = 128; // kernel 4.1+
const TI_BYTES_SENT: usize = 200; // kernel 4.19+

// Refresh the LISTEN socket set every N samples; listeners change rarely.
const LISTEN_REFRESH_TICKS: u32 = 5;

#[derive(Debug, Clone)]
pub struct SockSample {
    pub cookie: u64,
    pub inode: u64,
    pub uid: u32,
    pub proto: u8,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    /// false for UDP: the kernel keeps no per-socket UDP byte counters.
    pub has_counters: bool,
}

#[derive(Debug, Clone)]
pub struct ProcEntry {
    pub pid: u32,
    pub comm: String,
}

#[derive(Debug)]
pub struct AttributedSample {
    pub sock: SockSample,
    pub proc_entry: Option<ProcEntry>,
    pub inbound: bool,
}

/// Long-format snapshot of one process, for the detail popup.
#[derive(Debug, Clone)]
pub struct ProcDetail {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub uid: Option<u32>,
    pub state: Option<String>,
    pub threads: Option<u32>,
    pub rss_kb: Option<u64>,
    pub elapsed_secs: Option<u64>,
    pub exe: Option<String>,
    pub cwd: Option<String>,
    pub cmdline: Option<String>,
}

/// Read one process's details from /proc. Returns None when the process no
/// longer exists. Fields the caller lacks permission for (exe/cwd of a
/// foreign process without root) come back as None individually.
pub fn proc_detail(pid: u32) -> Option<ProcDetail> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut d = ProcDetail {
        pid,
        ppid: None,
        uid: None,
        state: None,
        threads: None,
        rss_kb: None,
        elapsed_secs: None,
        exe: None,
        cwd: None,
        cmdline: None,
    };
    for line in status.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim();
        match k {
            "PPid" => d.ppid = v.parse().ok(),
            "Uid" => d.uid = v.split_whitespace().next().and_then(|s| s.parse().ok()),
            "State" => d.state = Some(v.to_string()),
            "Threads" => d.threads = v.parse().ok(),
            "VmRSS" => d.rss_kb = v.split_whitespace().next().and_then(|s| s.parse().ok()),
            _ => {}
        }
    }
    if let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) {
        let parts: Vec<String> = raw
            .split(|&b| b == 0)
            .filter(|p| !p.is_empty())
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect();
        if !parts.is_empty() {
            d.cmdline = Some(parts.join(" "));
        }
    }
    d.exe = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    d.cwd = fs::read_link(format!("/proc/{pid}/cwd"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    d.elapsed_secs = proc_elapsed_secs(pid);
    Some(d)
}

/// Seconds since the process started: /proc/<pid>/stat field 22 (starttime,
/// in clock ticks since boot) against /proc/uptime.
fn proc_elapsed_secs(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // comm (field 2) may contain spaces and parens; fields resume after the
    // last ')'. starttime is field 22, i.e. the 20th token after the comm.
    let rest = &stat[stat.rfind(')')? + 1..];
    let starttime: u64 = rest.split_whitespace().nth(19)?.parse().ok()?;
    let uptime: f64 = fs::read_to_string("/proc/uptime")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if hz <= 0 {
        return None;
    }
    Some((uptime - starttime as f64 / hz as f64).max(0.0) as u64)
}

fn read_u64(buf: &[u8], off: usize) -> Option<u64> {
    buf.get(off..off + 8)
        .map(|b| u64::from_ne_bytes(b.try_into().unwrap()))
}

#[derive(Clone, Copy)]
struct DumpSpec {
    family: u8,
    proto: u8,
    states: u32,
    want_info: bool,
}

fn build_dump_request(seq: u32, spec: DumpSpec) -> [u8; REQ_LEN] {
    let mut b = [0u8; REQ_LEN];
    b[0..4].copy_from_slice(&(REQ_LEN as u32).to_ne_bytes());
    b[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    b[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    b[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nlmsg_pid stays 0 (kernel destination)
    b[16] = spec.family; // sdiag_family
    b[17] = spec.proto; // sdiag_protocol
    if spec.want_info {
        b[18] = 1 << (INET_DIAG_INFO - 1); // idiag_ext bitmask
    }
    b[20..24].copy_from_slice(&spec.states.to_ne_bytes()); // idiag_states
    // inet_diag_sockid stays zeroed: wildcard dump
    b
}

fn normalize_v6(a: Ipv6Addr) -> IpAddr {
    match a.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(a),
    }
}

/// Parse one inet_diag_msg payload (header already stripped).
fn parse_diag_msg(p: &[u8], proto: u8) -> Option<SockSample> {
    if p.len() < DIAG_MSG_LEN {
        return None;
    }
    let family = p[0];
    let local_port = u16::from_be_bytes([p[4], p[5]]);
    let remote_port = u16::from_be_bytes([p[6], p[7]]);
    let remote = match family {
        AF_INET => IpAddr::V4(Ipv4Addr::new(p[24], p[25], p[26], p[27])),
        AF_INET6 => {
            let mut d = [0u8; 16];
            d.copy_from_slice(&p[24..40]);
            normalize_v6(Ipv6Addr::from(d))
        }
        _ => return None,
    };
    let cookie = u64::from(u32::from_ne_bytes(p[44..48].try_into().unwrap()))
        | u64::from(u32::from_ne_bytes(p[48..52].try_into().unwrap())) << 32;
    let uid = u32::from_ne_bytes(p[64..68].try_into().unwrap());
    let inode = u64::from(u32::from_ne_bytes(p[68..72].try_into().unwrap()));

    let mut bytes_sent = 0u64;
    let mut bytes_received = 0u64;
    let mut has_counters = false;
    let mut off = DIAG_MSG_LEN;
    while off + 4 <= p.len() {
        let rta_len = u16::from_ne_bytes(p[off..off + 2].try_into().unwrap()) as usize;
        let rta_type = u16::from_ne_bytes(p[off + 2..off + 4].try_into().unwrap()) & NLA_TYPE_MASK;
        if rta_len < 4 || off + rta_len > p.len() {
            break;
        }
        if rta_type == INET_DIAG_INFO {
            let ti = &p[off + 4..off + rta_len];
            bytes_received = read_u64(ti, TI_BYTES_RECEIVED).unwrap_or(0);
            // Prefer the exact wire counter; older kernels fall back to
            // bytes_acked, which runs one byte ahead (it counts the SYN).
            bytes_sent = match read_u64(ti, TI_BYTES_SENT) {
                Some(v) => v,
                None => read_u64(ti, TI_BYTES_ACKED)
                    .map(|v| v.saturating_sub(1))
                    .unwrap_or(0),
            };
            has_counters = true;
        }
        off += (rta_len + 3) & !3;
    }

    Some(SockSample {
        cookie,
        inode,
        uid,
        proto,
        local_port,
        remote,
        remote_port,
        bytes_sent,
        bytes_received,
        has_counters,
    })
}

struct NlSocket {
    fd: i32,
}

impl NlSocket {
    fn open() -> io::Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_SOCK_DIAG,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    fn send(&self, buf: &[u8]) -> io::Result<()> {
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let rc = unsafe {
            libc::sendto(
                self.fd,
                buf.as_ptr().cast(),
                buf.len(),
                0,
                std::ptr::addr_of!(addr).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let rc = unsafe { libc::recv(self.fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            return Ok(rc as usize);
        }
    }
}

impl Drop for NlSocket {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

/// Run one dump request and append parsed samples to `out`.
fn dump(
    nl: &NlSocket,
    buf: &mut [u8],
    seq: &mut u32,
    spec: DumpSpec,
    out: &mut Vec<SockSample>,
) -> io::Result<()> {
    *seq = seq.wrapping_add(1);
    nl.send(&build_dump_request(*seq, spec))?;
    loop {
        let n = nl.recv(buf)?;
        if n == 0 {
            return Ok(());
        }
        let mut off = 0usize;
        while off + NL_HDR_LEN <= n {
            let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
            if len < NL_HDR_LEN || off + len > n {
                break;
            }
            match ty {
                NLMSG_DONE => return Ok(()),
                NLMSG_ERROR => {
                    if len >= NL_HDR_LEN + 4 {
                        let e = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap());
                        if e != 0 {
                            return Err(io::Error::from_raw_os_error(-e));
                        }
                    }
                }
                SOCK_DIAG_BY_FAMILY => {
                    if let Some(s) = parse_diag_msg(&buf[off + NL_HDR_LEN..off + len], spec.proto) {
                        out.push(s);
                    }
                }
                _ => {}
            }
            off += (len + 3) & !3;
        }
    }
}

/// Maps socket inodes to owning processes by scanning /proc/<pid>/fd.
/// Scans are triggered lazily: only when a sampled inode is neither cached
/// nor already known to be unreadable (a foreign user's process without root).
struct ProcCache {
    by_inode: HashMap<u64, ProcEntry>,
    foreign: HashSet<u64>,
}

impl ProcCache {
    fn new() -> Self {
        Self {
            by_inode: HashMap::new(),
            foreign: HashSet::new(),
        }
    }

    fn get(&self, inode: u64) -> Option<&ProcEntry> {
        self.by_inode.get(&inode)
    }

    fn attribute(&mut self, needed: &HashSet<u64>) {
        let must_scan = needed
            .iter()
            .any(|i| !self.by_inode.contains_key(i) && !self.foreign.contains(i));
        if must_scan {
            self.full_scan();
            for i in needed {
                if !self.by_inode.contains_key(i) {
                    self.foreign.insert(*i);
                }
            }
        }
        // Forget foreign inodes that disappeared so a reused number rescans.
        self.foreign.retain(|i| needed.contains(i));
    }

    fn full_scan(&mut self) {
        self.by_inode.clear();
        let Ok(proc_dir) = fs::read_dir("/proc") else {
            return;
        };
        for entry in proc_dir.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue; // permission denied or process exited
            };
            let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| format!("pid{pid}"));
            for fd in fds.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else {
                    continue;
                };
                let Some(t) = target.to_str() else { continue };
                if let Some(inode) = t
                    .strip_prefix("socket:[")
                    .and_then(|r| r.strip_suffix(']'))
                    .and_then(|r| r.parse::<u64>().ok())
                    && inode != 0
                {
                    self.by_inode.insert(
                        inode,
                        ProcEntry {
                            pid,
                            comm: comm.clone(),
                        },
                    );
                }
            }
        }
    }
}

fn load_users() -> HashMap<u32, String> {
    let mut m = HashMap::new();
    if let Ok(s) = fs::read_to_string("/etc/passwd") {
        for line in s.lines() {
            let mut it = line.split(':');
            if let (Some(name), Some(_), Some(uid)) = (it.next(), it.next(), it.next())
                && let Ok(uid) = uid.parse::<u32>()
            {
                m.insert(uid, name.to_string());
            }
        }
    }
    m
}

fn ephemeral_port_low() -> u16 {
    fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse().ok()))
        .unwrap_or(32768)
}

pub struct Collector {
    nl: NlSocket,
    buf: Vec<u8>,
    seq: u32,
    procs: ProcCache,
    users: HashMap<u32, String>,
    listen_by_pid: HashMap<u32, HashSet<u16>>,
    listen_global: HashSet<u16>,
    ephemeral_low: u16,
    ticks_until_listen_refresh: u32,
}

impl Collector {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            nl: NlSocket::open()?,
            buf: vec![0u8; 1 << 18],
            seq: 0,
            procs: ProcCache::new(),
            users: load_users(),
            listen_by_pid: HashMap::new(),
            listen_global: HashSet::new(),
            ephemeral_low: ephemeral_port_low(),
            ticks_until_listen_refresh: 0,
        })
    }

    pub fn users(&self) -> HashMap<u32, String> {
        self.users.clone()
    }

    pub fn sample(&mut self) -> io::Result<Vec<AttributedSample>> {
        let mut socks = Vec::with_capacity(256);
        for family in [AF_INET, AF_INET6] {
            for (proto, want_info) in [(PROTO_TCP, true), (PROTO_UDP, false)] {
                let spec = DumpSpec {
                    family,
                    proto,
                    states: TCPF_ESTABLISHED,
                    want_info,
                };
                dump(&self.nl, &mut self.buf, &mut self.seq, spec, &mut socks)?;
            }
        }

        let mut listen = Vec::new();
        let refresh_listen = self.ticks_until_listen_refresh == 0;
        if refresh_listen {
            for family in [AF_INET, AF_INET6] {
                let spec = DumpSpec {
                    family,
                    proto: PROTO_TCP,
                    states: TCPF_LISTEN,
                    want_info: false,
                };
                dump(&self.nl, &mut self.buf, &mut self.seq, spec, &mut listen)?;
            }
            self.ticks_until_listen_refresh = LISTEN_REFRESH_TICKS;
        }
        self.ticks_until_listen_refresh -= 1;

        let needed: HashSet<u64> = socks
            .iter()
            .chain(listen.iter())
            .map(|s| s.inode)
            .filter(|&i| i != 0)
            .collect();
        self.procs.attribute(&needed);

        if refresh_listen {
            self.listen_by_pid.clear();
            self.listen_global.clear();
            for l in &listen {
                self.listen_global.insert(l.local_port);
                if let Some(p) = self.procs.get(l.inode) {
                    self.listen_by_pid.entry(p.pid).or_default().insert(l.local_port);
                }
            }
        }

        Ok(socks
            .into_iter()
            .map(|s| {
                let proc_entry = if s.inode != 0 {
                    self.procs.get(s.inode).cloned()
                } else {
                    None
                };
                // A connection counts as inbound when its owning process
                // listens on the local port, or (unattributed) when the port
                // is a non-ephemeral listening port on this host.
                let inbound = match &proc_entry {
                    Some(p) => self
                        .listen_by_pid
                        .get(&p.pid)
                        .is_some_and(|ports| ports.contains(&s.local_port)),
                    None => false,
                } || (s.local_port < self.ephemeral_low
                    && self.listen_global.contains(&s.local_port));
                AttributedSample {
                    sock: s,
                    proc_entry,
                    inbound,
                }
            })
            .collect())
    }
}
