//! Per-tunnel runtime state and log ring, shared with the control API.
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::{BTreeSet, VecDeque};
use std::ops::Deref;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Stopped,
    Starting,
    /// Set up, but the peer has never been verified since start.
    Waiting,
    /// Peer connectivity verified and currently fresh.
    Connected,
    /// Was connected; the peer no longer answers.
    Disconnected,
    Error,
}

/// How much of a tunnel is written to its log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Panic,
    Fatal,
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}
impl Level {
    pub const ALL: [(Self, &'static str); 7] = [
        (Self::Panic, "panic"),
        (Self::Fatal, "fatal"),
        (Self::Error, "error"),
        (Self::Warn, "warn"),
        (Self::Info, "info"),
        (Self::Debug, "debug"),
        (Self::Trace, "trace"),
    ];
    pub fn name(self) -> &'static str {
        Self::ALL[self as usize].1
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Info {
    pub state: State,
    pub since: u64,
    pub message: String,
    pub peer: String,
    pub rtt_ms: Option<f64>,
    /// Smoothed change between successive round trips (RFC 3550).
    pub jitter_ms: Option<f64>,
    pub loss_percent: Option<f64>,
    /// Tunnels over TCP: what the connections of this end and of the other one send again.
    pub loss_out: Option<f64>,
    pub loss_in: Option<f64>,
    pub mtu: Option<u32>,
    /// HEKATON: congestion control of the links, and state of the express lane.
    pub controller: Option<String>,
    pub express: Option<&'static str>,
    /// When the last answer of the peer was measured, and data was last proven both ways.
    pub sampled: Option<u64>,
    pub proven: Option<u64>,
    /// The path is being checked with real data.
    pub verifying: bool,
    /// Checks in a row that proved nothing; balancers use others meanwhile.
    pub missed: u32,
    /// Connected, but not as it should be.
    pub degraded: Option<String>,
    /// New keys were agreed at this time.
    pub rekeyed: Option<u64>,
    /// Workers, queues and buffers that are in use (methods whose packets TITAN carries).
    pub active: serde_json::Value,
    /// Source address of the outer packets.
    pub source: Option<std::net::IpAddr>,
    pub last_error: Option<(u64, String)>,
    /// Length of the last interruption of a connected peer.
    pub last_outage_ms: Option<u64>,
}

#[derive(Default, Debug)]
pub struct Counters {
    /// Bytes received from / sent to the tunnel peer (payload).
    pub rx: AtomicU64,
    pub tx: AtomicU64,
    /// IP packets carried by TITAN itself, and those it could not deliver.
    pub rx_packets: AtomicU64,
    pub tx_packets: AtomicU64,
    pub dropped: AtomicU64,
    pub tcp_active: AtomicU64,
    pub udp_active: AtomicU64,
    /// Datagrams lost in TITAN's own queues because the engine could not keep up.
    pub udp_dropped: AtomicU64,
    /// Datagrams discarded because the path's congestion window was exhausted.
    pub udp_congested: AtomicU64,
    /// Bytes of datagrams waiting for the congestion window right now.
    pub udp_queued: AtomicU64,
    /// QUIC packets sent, and those of them the network lost (QUIC, RAPTOR).
    pub link_sent: AtomicU64,
    pub link_lost: AtomicU64,
    pub auth_failures: AtomicU64,
    pub fec_recovered: AtomicU64,
    /// Parity packets sent (TITAN UDP, VIP).
    pub fec_sent: AtomicU64,
    pub reconnects: AtomicU64,
    pub disconnects: AtomicU64,
}
impl Counters {
    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "rx_bytes": self.rx.load(Relaxed), "tx_bytes": self.tx.load(Relaxed),
            "rx_packets": self.rx_packets.load(Relaxed), "tx_packets": self.tx_packets.load(Relaxed),
            "dropped": self.dropped.load(Relaxed),
            "tcp_active": self.tcp_active.load(Relaxed), "udp_active": self.udp_active.load(Relaxed),
            "udp_dropped": self.udp_dropped.load(Relaxed),
            "udp_congested": self.udp_congested.load(Relaxed),
            "udp_queued_bytes": self.udp_queued.load(Relaxed),
            "link_packets_sent": self.link_sent.load(Relaxed),
            "link_packets_lost": self.link_lost.load(Relaxed),
            "auth_failures": self.auth_failures.load(Relaxed),
            "fec_recovered": self.fec_recovered.load(Relaxed),
            "fec_sent": self.fec_sent.load(Relaxed),
            "reconnects": self.reconnects.load(Relaxed),
            "disconnects": self.disconnects.load(Relaxed),
        })
    }
}

/// Increments a gauge for its lifetime.
pub struct Gauge<'a>(&'a AtomicU64);
impl<'a> Gauge<'a> {
    pub fn new(a: &'a AtomicU64) -> Self {
        a.fetch_add(1, Relaxed);
        Self(a)
    }
}
impl Drop for Gauge<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

/// Use of one public port.
#[derive(Default, Debug)]
pub struct PortUse {
    pub rx: AtomicU64,
    pub tx: AtomicU64,
    pub active: AtomicU64,
    pub total: AtomicU64,
    /// Connections the target did not take, since the last one it took.
    pub failed: AtomicU64,
}
type Uses = BTreeMap<(bool, u16), Arc<PortUse>>;

/// Counts the traffic of a user: for the tunnel, and for the public port it came through.
pub struct Meter {
    st: Arc<Status>,
    port: Option<Arc<PortUse>>,
}
impl Meter {
    pub fn new(st: &Arc<Status>) -> Self {
        Self { st: st.clone(), port: None }
    }
    pub fn port(st: &Arc<Status>, udp: bool, port: u16) -> Self {
        let u = lock(&st.uses).entry((udp, port)).or_default().clone();
        u.active.fetch_add(1, Relaxed);
        u.total.fetch_add(1, Relaxed);
        Self { st: st.clone(), port: Some(u) }
    }
    pub fn rx(&self, n: u64) {
        self.st.counters.rx.fetch_add(n, Relaxed);
        if let Some(p) = &self.port {
            p.rx.fetch_add(n, Relaxed);
        }
    }
    pub fn tx(&self, n: u64) {
        self.st.counters.tx.fetch_add(n, Relaxed);
        if let Some(p) = &self.port {
            p.tx.fetch_add(n, Relaxed);
        }
    }
}
impl Drop for Meter {
    fn drop(&mut self) {
        if let Some(p) = &self.port {
            p.active.fetch_sub(1, Relaxed);
        }
    }
}
impl Deref for Meter {
    type Target = Status;
    fn deref(&self) -> &Status {
        &self.st
    }
}

const LOG_LINES: usize = 300;

pub struct Status {
    name: String,
    info: Mutex<Info>,
    log: Mutex<VecDeque<String>>,
    /// Reverse tunnels: target ports used, and refused by the foreign server.
    ports: Mutex<(BTreeSet<u16>, BTreeSet<u16>)>,
    uses: Mutex<Uses>,
    lost_at: Mutex<Option<Instant>>,
    level: AtomicU8,
    pub counters: Counters,
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// UTC timestamp (civil-from-days algorithm).
pub fn timestamp(t: u64) -> String {
    let (days, s) = ((t / 86400) as i64 + 719_468, t % 86400);
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// More ports than this are not worth listing.
const PORTS: usize = 64;

impl Info {
    /// The state as people know it; `state` keeps the words older panels understand.
    pub fn phase(&self) -> &'static str {
        match self.state {
            State::Stopped => "stopped",
            State::Starting => "preparing",
            State::Waiting | State::Disconnected if self.verifying => "verifying",
            State::Waiting => "waiting",
            State::Connected if self.degraded.is_some() => "degraded",
            State::Connected => "connected",
            State::Disconnected => "reconnecting",
            State::Error => "failed",
        }
    }
}

impl Status {
    /// Connections and UDP flows of users right now.
    pub fn users(&self) -> u64 {
        self.counters.tcp_active.load(Relaxed) + self.counters.udp_active.load(Relaxed)
    }
    /// Remember for the administrator which target ports the peer asked for.
    pub fn port_used(&self, port: u16, allowed: bool) {
        let mut p = lock(&self.ports);
        let list = if allowed { &mut p.0 } else { &mut p.1 };
        if list.len() < PORTS {
            list.insert(port);
        }
        if allowed {
            p.1.remove(&port);
        }
    }
    /// What another forwarding engine counted for the public port that starts an entry.
    pub fn set_use(&self, udp: bool, port: u16, rx: u64, tx: u64, total: u64, active: Option<u64>) {
        let u = lock(&self.uses).entry((udp, port)).or_default().clone();
        for (to, v) in [(&u.rx, rx), (&u.tx, tx), (&u.total, total), (&u.active, active.unwrap_or(0))] {
            to.store(v, Relaxed);
        }
    }
    /// The port is not in service any more and its counters are of no use.
    pub fn forget_port(&self, port: u16) {
        lock(&self.uses).retain(|(_, p), _| *p != port);
    }
    /// The rules have changed.
    pub fn forget_denied(&self) {
        lock(&self.ports).1.clear();
    }
    pub fn ports(&self) -> serde_json::Value {
        let p = lock(&self.ports);
        serde_json::json!({ "used": p.0, "denied": p.1 })
    }
    pub fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            info: Mutex::new(Info {
                state: State::Stopped,
                since: now(),
                message: String::new(),
                peer: String::new(),
                rtt_ms: None,
                jitter_ms: None,
                last_outage_ms: None,
                loss_percent: None,
                loss_out: None,
                loss_in: None,
                mtu: None,
                controller: None,
                express: None,
                sampled: None,
                proven: None,
                verifying: false,
                missed: 0,
                degraded: None,
                rekeyed: None,
                active: serde_json::Value::Null,
                source: None,
                last_error: None,
            }),
            log: Mutex::default(),
            ports: Mutex::default(),
            uses: Mutex::default(),
            lost_at: Mutex::default(),
            level: AtomicU8::new(Level::Info as u8),
            counters: Counters::default(),
        }
    }
    pub fn set_level(&self, l: Level) {
        self.level.store(l as u8, Relaxed);
    }
    pub fn logs(&self, l: Level) -> bool {
        l as u8 <= self.level.load(Relaxed)
    }
    pub fn log(&self, msg: impl AsRef<str>) {
        self.log_at(Level::Info, msg);
    }
    pub fn log_at(&self, level: Level, msg: impl AsRef<str>) {
        if !self.logs(level) {
            return;
        }
        // Control characters could forge log lines or terminal escapes.
        let msg: String = msg.as_ref().chars().map(|c| if c.is_control() { ' ' } else { c }).take(500).collect();
        eprintln!("[{}] {msg}", self.name);
        let mut l = lock(&self.log);
        if l.len() >= LOG_LINES {
            l.pop_front();
        }
        l.push_back(format!("{} {msg}", timestamp(now())));
    }
    pub fn lines(&self) -> Vec<String> {
        lock(&self.log).iter().cloned().collect()
    }
    pub fn info(&self) -> Info {
        lock(&self.info).clone()
    }
    pub fn state(&self) -> State {
        lock(&self.info).state
    }
    pub fn rtt(&self, ms: f64) {
        self.update(|i| {
            if let Some(old) = i.rtt_ms {
                let j = i.jitter_ms.unwrap_or(0.0);
                i.jitter_ms = Some(j + ((ms - old).abs() - j) / 16.0);
            }
            i.rtt_ms = Some(ms);
        });
    }
    /// What one end knows about the losses of a tunnel over TCP. The worse direction counts.
    pub fn resent(&self, own: bool, percent: Option<f64>) {
        self.update(|i| {
            *(if own { &mut i.loss_out } else { &mut i.loss_in }) = percent;
            i.loss_percent = i.loss_out.into_iter().chain(i.loss_in).reduce(f64::max);
        });
    }
    /// Traffic, connections and failures of these public ports together.
    pub fn used(&self, ports: impl Iterator<Item = (bool, u16)>) -> serde_json::Value {
        let u = lock(&self.uses);
        let mut s = [0u64; 5];
        for p in ports.filter_map(|p| u.get(&p)) {
            for (s, c) in s.iter_mut().zip([&p.rx, &p.tx, &p.active, &p.total, &p.failed]) {
                *s += c.load(Relaxed);
            }
        }
        serde_json::json!({ "rx": s[0], "tx": s[1], "active": s[2], "total": s[3], "failed": s[4] })
    }
    /// What the peer said about the target of this public port.
    pub fn target(&self, udp: bool, port: u16, reached: bool) {
        if let Some(p) = lock(&self.uses).get(&(udp, port)) {
            if reached {
                p.failed.store(0, Relaxed);
            } else {
                p.failed.fetch_add(1, Relaxed);
            }
        }
    }
    pub fn update(&self, f: impl FnOnce(&mut Info)) {
        f(&mut lock(&self.info));
    }
    /// Change state; transitions are logged once.
    pub fn set(&self, state: State, message: &str) {
        let changed = {
            let mut i = lock(&self.info);
            let changed = i.state != state || i.message != message;
            if i.state != state {
                i.since = now();
                let mut lost = lock(&self.lost_at);
                match state {
                    State::Disconnected => {
                        self.counters.disconnects.fetch_add(1, Relaxed);
                        *lost = Some(Instant::now());
                    }
                    State::Connected => {
                        if let Some(t) = lost.take() {
                            i.last_outage_ms = Some(t.elapsed().as_millis() as u64);
                        }
                    }
                    State::Stopped => *lost = None,
                    _ => {}
                }
            }
            i.state = state;
            i.message = message.into();
            if state == State::Error || state == State::Disconnected {
                i.last_error = Some((now(), message.into()));
            }
            if state != State::Connected {
                (i.controller, i.express, i.loss_out, i.loss_in) = (None, None, None, None);
                (i.rtt_ms, i.jitter_ms, i.degraded, i.verifying) = (None, None, None, false);
            }
            changed
        };
        if changed {
            let sep = if message.is_empty() { "" } else { ": " };
            let level = match state {
                State::Error => Level::Error,
                State::Disconnected => Level::Warn,
                _ => Level::Info,
            };
            self.log_at(level, format!("{state:?}{sep}{message}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timestamps() {
        assert_eq!(timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(timestamp(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(timestamp(1_798_143_845), "2026-12-24T20:24:05Z");
    }
    #[test]
    fn log_is_bounded_and_sanitised() {
        let s = Status::new("t");
        for _ in 0..LOG_LINES + 10 {
            s.log("a\n\x1b[31mb");
        }
        assert_eq!(s.lines().len(), LOG_LINES);
        assert!(!s.lines()[0].contains('\x1b') && !s.lines()[0].contains('\n'));
    }
}
