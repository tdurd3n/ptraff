// Accounting and view assembly.
//
// Accounting happens at the finest grain available: one Node per
// (uid, comm, pid) holding per-destination stats. Display-level grouping
// (collapsing PIDs of the same process name, merging destinations) is done
// at view-build time by summing, so toggling the grouping mode never loses
// or misattributes accumulated totals.

use crate::collect::{AttributedSample, PROTO_UDP};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

/// Samples of rate history kept per destination (at 1s default: 10 minutes).
pub const HISTORY: usize = 600;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NodeKey {
    pub uid: u32,
    /// None when the socket could not be attributed to a process.
    pub comm: Option<String>,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DestKey {
    pub ip: IpAddr,
    pub port: u16,
    pub proto: u8,
}

#[derive(Debug, Default)]
pub struct Ring {
    buf: VecDeque<f32>,
}

impl Ring {
    pub fn push(&mut self, v: f32) {
        if self.buf.len() == HISTORY {
            self.buf.pop_front();
        }
        self.buf.push_back(v);
    }

    /// Last `n` values, front-padded with zeros to exactly `n` entries.
    pub fn window(&self, n: usize) -> Vec<f32> {
        let mut out = vec![0.0; n];
        for (i, v) in self.buf.iter().rev().take(n).enumerate() {
            out[n - 1 - i] = *v;
        }
        out
    }
}

#[derive(Debug)]
pub struct DestStat {
    pub conns: u32,
    pub tx_total: u64,
    pub rx_total: u64,
    pub tx_rate: f64,
    pub rx_rate: f64,
    pub tx_hist: Ring,
    pub rx_hist: Ring,
    pub inbound: bool,
    pub has_counters: bool,
    // per-update scratch
    dtx: u64,
    drx: u64,
}

impl DestStat {
    fn new(inbound: bool, has_counters: bool) -> Self {
        Self {
            conns: 0,
            tx_total: 0,
            rx_total: 0,
            tx_rate: 0.0,
            rx_rate: 0.0,
            tx_hist: Ring::default(),
            rx_hist: Ring::default(),
            inbound,
            has_counters,
            dtx: 0,
            drx: 0,
        }
    }
}

#[derive(Debug, Default)]
pub struct Node {
    pub dests: HashMap<DestKey, DestStat>,
}

struct Track {
    node: NodeKey,
    dest: DestKey,
    last_tx: u64,
    last_rx: u64,
    seen: u64,
}

pub struct Model {
    pub nodes: HashMap<NodeKey, Node>,
    tracks: HashMap<u64, Track>,
    tick: u64,
    include_preexisting: bool,
}

impl Model {
    pub fn new(include_preexisting: bool) -> Self {
        Self {
            nodes: HashMap::new(),
            tracks: HashMap::new(),
            tick: 0,
            include_preexisting,
        }
    }

    pub fn update(&mut self, samples: Vec<AttributedSample>, elapsed_secs: f64) {
        self.tick += 1;
        let tick = self.tick;
        let pre = self.include_preexisting;

        for node in self.nodes.values_mut() {
            for d in node.dests.values_mut() {
                d.dtx = 0;
                d.drx = 0;
                d.conns = 0;
            }
        }

        for a in samples {
            let track = self.tracks.entry(a.sock.cookie).or_insert_with(|| Track {
                node: NodeKey {
                    uid: a.sock.uid,
                    comm: a.proc_entry.as_ref().map(|p| p.comm.clone()),
                    pid: a.proc_entry.as_ref().map(|p| p.pid),
                },
                dest: DestKey {
                    ip: a.sock.remote,
                    port: a.sock.remote_port,
                    proto: a.sock.proto,
                },
                // Baseline at first sighting so pre-start traffic is not
                // credited, unless the user asked for it.
                last_tx: if pre { 0 } else { a.sock.bytes_sent },
                last_rx: if pre { 0 } else { a.sock.bytes_received },
                seen: 0,
            });
            track.seen = tick;
            let dtx = a.sock.bytes_sent.saturating_sub(track.last_tx);
            let drx = a.sock.bytes_received.saturating_sub(track.last_rx);
            track.last_tx = a.sock.bytes_sent;
            track.last_rx = a.sock.bytes_received;

            let dest = self
                .nodes
                .entry(track.node.clone())
                .or_default()
                .dests
                .entry(track.dest)
                .or_insert_with(|| DestStat::new(a.inbound, a.sock.has_counters));
            dest.conns += 1;
            dest.dtx += dtx;
            dest.drx += drx;
            dest.has_counters |= a.sock.has_counters;
        }

        // Sockets that vanished since the last sample: their final partial
        // traffic is unknowable; the row simply stops accumulating.
        self.tracks.retain(|_, t| t.seen == tick);

        for node in self.nodes.values_mut() {
            for d in node.dests.values_mut() {
                d.tx_rate = d.dtx as f64 / elapsed_secs;
                d.rx_rate = d.drx as f64 / elapsed_secs;
                d.tx_total += d.dtx;
                d.rx_total += d.drx;
                d.tx_hist.push(d.tx_rate as f32);
                d.rx_hist.push(d.rx_rate as f32);
            }
        }
    }

    /// Drop destinations with no live connection, and nodes left empty.
    pub fn clear_dead(&mut self) {
        for node in self.nodes.values_mut() {
            node.dests.retain(|_, d| d.conns > 0);
        }
        self.nodes.retain(|_, n| !n.dests.is_empty());
    }

    /// Whole-model totals: (tx_rate, rx_rate, tx_total, rx_total).
    pub fn totals(&self) -> (f64, f64, u64, u64) {
        let mut t = (0.0, 0.0, 0u64, 0u64);
        for node in self.nodes.values() {
            for d in node.dests.values() {
                t.0 += d.tx_rate;
                t.1 += d.rx_rate;
                t.2 += d.tx_total;
                t.3 += d.rx_total;
            }
        }
        t
    }

    pub fn has_unattributed(&self) -> bool {
        self.nodes.keys().any(|k| k.comm.is_none())
    }

    /// PIDs accounted under a display group, optionally narrowed to those
    /// owning a specific destination. Sorted and deduplicated.
    pub fn pids_for(&self, id: &GroupId, dest: Option<&DestKey>) -> Vec<u32> {
        let mut pids: Vec<u32> = self
            .nodes
            .iter()
            .filter(|(k, _)| k.uid == id.0 && k.comm == id.1 && (id.2.is_none() || k.pid == id.2))
            .filter(|(_, n)| dest.is_none_or(|d| n.dests.contains_key(d)))
            .filter_map(|(k, _)| k.pid)
            .collect();
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    pub fn build_view(&self, opts: &ViewOpts, resolve: impl Fn(IpAddr) -> Option<String>) -> Vec<GroupRow> {
        let filter = opts.filter.to_lowercase();
        let mut groups: HashMap<GroupId, GroupAccum> = HashMap::new();

        for (key, node) in &self.nodes {
            let gid = (
                key.uid,
                key.comm.clone(),
                if opts.split_pids { key.pid } else { None },
            );
            let acc = groups.entry(gid).or_default();
            if let Some(pid) = key.pid {
                acc.pids.insert(pid);
            }
            for (dkey, d) in &node.dests {
                if !opts.include_inbound && d.inbound {
                    continue;
                }
                if opts.hide_loopback && dkey.ip.is_loopback() {
                    continue;
                }
                let da = acc.dests.entry(*dkey).or_default();
                da.conns += d.conns;
                da.tx_total += d.tx_total;
                da.rx_total += d.rx_total;
                da.tx_rate += d.tx_rate;
                da.rx_rate += d.rx_rate;
                da.inbound |= d.inbound;
                da.has_counters |= d.has_counters;
                add_assign(&mut da.tx_spark, &d.tx_hist.window(opts.spark_w));
                add_assign(&mut da.rx_spark, &d.rx_hist.window(opts.spark_w));
            }
        }

        let mut rows: Vec<GroupRow> = Vec::with_capacity(groups.len());
        for (gid, acc) in groups {
            let comm_label = gid.1.clone().unwrap_or_else(|| "?".to_string());
            let group_match = filter.is_empty() || comm_label.to_lowercase().contains(&filter);

            let mut dests: Vec<DestRow> = Vec::with_capacity(acc.dests.len());
            for (dkey, da) in acc.dests {
                let host = resolve(dkey.ip).unwrap_or_else(|| dkey.ip.to_string());
                let label = format!(
                    "{host}:{}{}",
                    dkey.port,
                    if dkey.proto == PROTO_UDP { "/udp" } else { "" }
                );
                if !group_match && !label.to_lowercase().contains(&filter) {
                    continue;
                }
                dests.push(DestRow {
                    label,
                    conns: da.conns,
                    tx_rate: da.tx_rate,
                    rx_rate: da.rx_rate,
                    tx_total: da.tx_total,
                    rx_total: da.rx_total,
                    dead: da.conns == 0,
                    inbound: da.inbound,
                    has_counters: da.has_counters,
                    spark: pick_spark(opts.spark, da.tx_spark, da.rx_spark),
                    key: dkey,
                });
            }
            if dests.is_empty() {
                continue; // nothing visible under the current filter/toggles
            }

            let mut g = GroupRow {
                label: comm_label,
                uid: gid.0,
                pid: gid.2,
                unattributed: gid.1.is_none(),
                pids: acc.pids.len(),
                conns: 0,
                tx_rate: 0.0,
                rx_rate: 0.0,
                tx_total: 0,
                rx_total: 0,
                dead: true,
                spark: vec![0.0; opts.spark_w],
                dests,
                id: gid,
            };
            for d in &g.dests {
                g.conns += d.conns;
                g.tx_rate += d.tx_rate;
                g.rx_rate += d.rx_rate;
                g.tx_total += d.tx_total;
                g.rx_total += d.rx_total;
                add_assign(&mut g.spark, &d.spark);
            }
            g.dead = g.conns == 0;
            sort_dests(&mut g.dests, opts.sort);
            rows.push(g);
        }
        sort_groups(&mut rows, opts.sort);
        rows
    }
}

fn add_assign(acc: &mut Vec<f32>, other: &[f32]) {
    if acc.is_empty() {
        *acc = other.to_vec();
        return;
    }
    for (a, b) in acc.iter_mut().zip(other) {
        *a += b;
    }
}

fn pick_spark(src: SparkSrc, tx: Vec<f32>, rx: Vec<f32>) -> Vec<f32> {
    match src {
        SparkSrc::Tx => tx,
        SparkSrc::Rx => rx,
        SparkSrc::Sum => {
            let mut s = tx;
            add_assign(&mut s, &rx);
            s
        }
    }
}

// All sorts end with deterministic tiebreakers: group/dest identity. The
// rows come out of a HashMap, so equal-valued rows would otherwise shuffle
// randomly on every refresh.
fn sort_groups(rows: &mut [GroupRow], sort: Sort) {
    let identity =
        |a: &GroupRow, b: &GroupRow| a.label.cmp(&b.label).then(a.uid.cmp(&b.uid)).then(a.pid.cmp(&b.pid));
    match sort {
        Sort::Total => rows.sort_by(|a, b| {
            (b.tx_total + b.rx_total)
                .cmp(&(a.tx_total + a.rx_total))
                .then_with(|| identity(a, b))
        }),
        Sort::Rate => rows.sort_by(|a, b| {
            (b.tx_rate + b.rx_rate)
                .partial_cmp(&(a.tx_rate + a.rx_rate))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| identity(a, b))
        }),
        Sort::Name => rows.sort_by(|a, b| identity(a, b)),
    }
}

fn sort_dests(rows: &mut [DestRow], sort: Sort) {
    match sort {
        Sort::Total => rows.sort_by(|a, b| {
            (b.tx_total + b.rx_total)
                .cmp(&(a.tx_total + a.rx_total))
                .then_with(|| a.key.cmp(&b.key))
        }),
        Sort::Rate => rows.sort_by(|a, b| {
            (b.tx_rate + b.rx_rate)
                .partial_cmp(&(a.tx_rate + a.rx_rate))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.key.cmp(&b.key))
        }),
        Sort::Name => rows.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.key.cmp(&b.key))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    Total,
    Rate,
    Name,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SparkSrc {
    Sum,
    Tx,
    Rx,
}

pub struct ViewOpts {
    pub split_pids: bool,
    pub include_inbound: bool,
    pub hide_loopback: bool,
    pub filter: String,
    pub sort: Sort,
    pub spark: SparkSrc,
    pub spark_w: usize,
}

pub type GroupId = (u32, Option<String>, Option<u32>);

#[derive(Default)]
struct DestAccum {
    conns: u32,
    tx_total: u64,
    rx_total: u64,
    tx_rate: f64,
    rx_rate: f64,
    inbound: bool,
    has_counters: bool,
    tx_spark: Vec<f32>,
    rx_spark: Vec<f32>,
}

#[derive(Default)]
struct GroupAccum {
    pids: HashSet<u32>,
    dests: HashMap<DestKey, DestAccum>,
}

pub struct DestRow {
    pub key: DestKey,
    pub label: String,
    pub conns: u32,
    pub tx_rate: f64,
    pub rx_rate: f64,
    pub tx_total: u64,
    pub rx_total: u64,
    pub dead: bool,
    pub inbound: bool,
    pub has_counters: bool,
    pub spark: Vec<f32>,
}

pub struct GroupRow {
    pub id: GroupId,
    pub label: String,
    pub uid: u32,
    pub pid: Option<u32>,
    pub unattributed: bool,
    pub pids: usize,
    pub conns: u32,
    pub tx_rate: f64,
    pub rx_rate: f64,
    pub tx_total: u64,
    pub rx_total: u64,
    pub dead: bool,
    pub spark: Vec<f32>,
    pub dests: Vec<DestRow>,
}

/// Humanize a byte count: 0, 999B, 12.3K, 456K, 1.2M, 3.4G (binary units).
pub fn humanize(bytes: u64) -> String {
    if bytes == 0 {
        return "0".to_string();
    }
    if bytes < 1024 {
        return format!("{bytes}B");
    }
    let mut v = bytes as f64;
    for unit in ["K", "M", "G", "T", "P"] {
        v /= 1024.0;
        if v < 1024.0 {
            return if v < 10.0 {
                format!("{v:.1}{unit}")
            } else {
                format!("{v:.0}{unit}")
            };
        }
    }
    format!("{v:.0}E")
}

pub fn humanize_rate(bps: f64) -> String {
    if bps < 0.5 {
        return "0".to_string();
    }
    humanize(bps.round() as u64)
}
