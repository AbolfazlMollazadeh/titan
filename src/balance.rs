//! Balancers: public ports on Iran that several tunnels serve together.
//!
//! A balancer owns its ports. Every new user, a TCP connection or a UDP flow, is handed to
//! one member tunnel and stays there; what happens then is the same as for a port of that
//! tunnel itself, including the port list of its foreign server. Only members whose peer is
//! verified as connected get users. When a member goes down its users have to connect
//! again, UDP flows move by themselves.
use crate::config::{self, valid_name};
use crate::engine::{Fronts, Shared};
use crate::loss::Probe;
use crate::ports::{self, Mapping};
use crate::reverse::server::{Board, Forward, Public, bind_public};
use crate::reverse::tune_user;
use crate::reverse::udp;
use crate::status::State;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

const MAX_MEMBERS: usize = 32;
const MAX_WEIGHT: u32 = 100;
const MAX_TCP: usize = 40_000;
const MAX_UDP: usize = 16_384;
/// How long a new user waits for a member to come back.
const PATIENCE: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Strategy {
    /// The member with the fewest users for its weight.
    #[default]
    Least,
    /// In turn, by weight.
    Round,
    /// The member with the lowest round-trip time, measured all the time.
    Latency,
    /// The member that loses the fewest probes.
    Loss,
    /// The best of round trip, jitter and loss together.
    Quality,
    /// The member that gives each of its users the most, by the traffic it really carries.
    Speed,
    /// The first member that is up; the others are spare.
    Failover,
    /// The same user address always gets the same member while that is up.
    Source,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub tunnel: String,
    #[serde(default = "one")]
    pub weight: u32,
}
fn one() -> u32 {
    1
}
fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Like `forward` of a tunnel; TCP and UDP unless an entry says otherwise.
    pub listen: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<IpAddr>,
    #[serde(default)]
    pub strategy: Strategy,
    /// Order *failover*: a member that loses more than this many per cent of its packets is
    /// treated like one that is down, and has to be quiet for a while before it is used again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_loss: Option<u8>,
    pub members: Vec<Member>,
}
impl Config {
    pub fn ports(&self) -> Vec<Mapping> {
        ports::parse(&self.listen, true).unwrap_or_default()
    }
    pub fn validate(&self) -> Result<(), String> {
        if !valid_name(&self.name) {
            return Err("invalid balancer name (1-12 characters: a-z, 0-9, -)".into());
        }
        ports::parse(&self.listen, true)?;
        if self.members.is_empty() || self.members.len() > MAX_MEMBERS {
            return Err(format!("a balancer has 1-{MAX_MEMBERS} tunnels"));
        }
        match self.max_loss {
            Some(_) if self.strategy != Strategy::Failover => {
                return Err("a loss limit needs the strategy failover".into());
            }
            Some(l) if !(1..=50).contains(&l) => return Err("the loss limit must be 1-50 per cent".into()),
            _ => {}
        }
        for (i, m) in self.members.iter().enumerate() {
            if self.members[..i].iter().any(|o| o.tunnel == m.tunnel) {
                return Err(format!("tunnel {} is listed twice", m.tunnel));
            }
            if !(1..=MAX_WEIGHT).contains(&m.weight) {
                return Err(format!("the weight must be 1-{MAX_WEIGHT}"));
            }
        }
        Ok(())
    }
}

/// `balance/NAME.toml` beside `tunnels/`.
pub struct Files(pub PathBuf);
impl Files {
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(format!("{name}.toml"))
    }
    pub fn save(&self, c: &Config) -> Result<(), String> {
        config::write(&self.path(&c.name), &toml::to_string(c).map_err(|e| e.to_string())?)
    }
    pub fn remove(&self, name: &str) -> Result<(), String> {
        config::gone(&self.path(name))
    }
    /// File name and content, or what is wrong with it.
    pub fn load(&self) -> Vec<Result<Config, config::Broken>> {
        let Ok(dir) = std::fs::read_dir(&self.0) else { return vec![] };
        let files = dir.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "toml"));
        files
            .map(|p| {
                let read = || {
                    let c: Config = toml::from_str(&std::fs::read_to_string(&p).map_err(|e| e.to_string())?)
                        .map_err(|e| e.message().to_string())?;
                    c.validate()?;
                    let same = p.file_stem().is_some_and(|s| s == c.name.as_str());
                    if same { Ok(c) } else { Err("file name does not match the balancer name".to_string()) }
                };
                read().map_err(|e| (p.display().to_string(), e))
            })
            .collect()
    }
}

/// A member as the engine knows it.
pub struct Seat {
    name: String,
    weight: u32,
    sh: Arc<Shared>,
    users: AtomicU64,
    total: AtomicU64,
    best: Mutex<Best>,
    watch: Mutex<Watch>,
}
/// Whether a member of a fallback order may be used.
#[derive(Default)]
struct Watch {
    probe: Probe,
    /// Loss inside an IP tunnel; reverse tunnels know theirs themselves.
    loss: Option<f64>,
    /// Avoided until it has been quiet for `hold` after this moment.
    trouble: Option<Instant>,
    hold: Duration,
    /// It was up once. Before that there is nothing to come back from.
    begun: bool,
    /// When it was trusted again.
    back: Option<Instant>,
}
/// A member is used again after so much quiet; twice as much every time it fails again soon.
const HOLD: Duration = Duration::from_secs(60);
const LONGEST: Duration = Duration::from_secs(3600);
impl Watch {
    /// Look at it once more. `Some` if it changed sides: `true` = avoid it now.
    fn judge(&mut self, up: bool, loss: Option<f64>, limit: f64, now: Instant) -> Option<bool> {
        let over = |l: f64| loss.is_some_and(|x| x >= l);
        self.begun |= up;
        if !self.begun {
            return None;
        }
        match self.trouble {
            None if !up || over(limit) => {
                let soon = self.back.is_some_and(|b| now.duration_since(b) < self.hold.max(HOLD) * 4);
                self.hold = if soon { (self.hold * 2).min(LONGEST) } else { HOLD };
                self.trouble = Some(now);
                Some(true)
            }
            // Half the limit, so that a line at the limit does not go to and fro.
            Some(_) if !up || over(limit / 2.0) => {
                self.trouble = Some(now);
                None
            }
            Some(t) if now.duration_since(t) >= self.hold => {
                (self.trouble, self.back) = (None, Some(now));
                Some(false)
            }
            _ => None,
        }
    }
    fn wait(&self) -> Option<u64> {
        Some(self.hold.saturating_sub(self.trouble?.elapsed()).as_secs())
    }
}
/// The fastest a member was seen lately: bytes per second and when.
#[derive(Clone, Copy, Default)]
struct Best {
    bytes: u64,
    rate: Option<(f64, Instant)>,
}
/// Traffic is measured over this time.
const SAMPLE: Duration = Duration::from_secs(2);
/// A speed counts for this long. Then the member gets the chance to show another one.
const REMEMBER: Duration = Duration::from_secs(600);
/// Less than this says nothing about a line, bytes per second.
const TRIFLE: f64 = 125_000.0;
impl Best {
    fn see(&mut self, bytes: u64) {
        let rate = bytes.saturating_sub(self.bytes) as f64 / SAMPLE.as_secs_f64();
        // A tunnel that begins again counts from zero.
        let whole = self.bytes > 0 && bytes >= self.bytes;
        self.bytes = bytes;
        if self.rate.is_some_and(|r| r.1.elapsed() > REMEMBER) {
            self.rate = None;
        }
        if whole && rate > TRIFLE && self.rate.is_none_or(|r| rate >= r.0) {
            self.rate = Some((rate, Instant::now()));
        }
    }
}
impl Seat {
    fn sure(&self) -> bool {
        self.sh.st.info().missed < DOUBT
    }
    fn avoided(&self) -> bool {
        lock(&self.watch).trouble.is_some()
    }
    fn loss(&self) -> Option<f64> {
        lock(&self.watch).loss.or_else(|| self.sh.st.info().loss_percent)
    }
    /// One round for a member of a fallback order, about ten times a second.
    fn tend(&self, limit: u8) -> Option<bool> {
        let (i, now) = (self.sh.st.info(), Instant::now());
        let up = i.state == State::Connected;
        let inside = {
            let c = self.sh.config();
            c.direct.as_ref().map(|d| (d.peer_address, d.address.ip, c.iface()))
        };
        let mut w = lock(&self.watch);
        let loss = match inside {
            Some((peer, own, device)) if up => {
                w.probe.tick(peer, own, &device, now);
                w.loss = w.probe.percent(now);
                w.loss
            }
            Some(_) => {
                (w.probe, w.loss) = (Probe::new(), None);
                None
            }
            None => i.loss_percent,
        };
        w.judge(up && i.missed < DOUBT, loss, limit.into(), now)
    }
}
/// So many checks without an answer make a member doubtful.
pub const DOUBT: u32 = 2;
/// Counts a user for as long as it exists.
struct Taken(Arc<Seat>);
impl Drop for Taken {
    fn drop(&mut self) {
        self.0.users.fetch_sub(1, Relaxed);
    }
}

/// What the choice between members needs to know.
#[derive(Clone, Copy)]
struct Look {
    up: bool,
    weight: u32,
    users: u64,
    rtt: Option<f64>,
    jitter: f64,
    loss: f64,
    /// Bytes per second it was seen to carry.
    speed: Option<f64>,
    /// Its line is bad: only if there is nothing better.
    avoid: bool,
}
impl Look {
    /// Lower is better. One per cent of loss hurts like 20 ms.
    fn score(&self) -> Option<f64> {
        self.rtt.map(|r| r + 2.0 * self.jitter + 20.0 * self.loss)
    }
}

/// Weight a member lacked so far when members take turns.
type Turns = Vec<i64>;

/// Index of the member for a new user.
fn choose(s: Strategy, l: &[Look], turns: &mut Turns, key: u64) -> Option<usize> {
    let up = || l.iter().enumerate().filter(|(_, m)| m.up);
    let least = |a: &(usize, &Look), b: &(usize, &Look)| {
        // users / weight without division
        ((a.1.users + 1) * u64::from(b.1.weight)).cmp(&((b.1.users + 1) * u64::from(a.1.weight)))
    };
    match s {
        Strategy::Least => up().min_by(least).map(|m| m.0),
        Strategy::Failover => {
            let worst = || up().min_by(|a, b| a.1.loss.total_cmp(&b.1.loss));
            up().find(|m| !m.1.avoid).or_else(worst).map(|m| m.0)
        }
        // Nearly equal ones share the work instead of changing places all the time.
        Strategy::Latency | Strategy::Quality => {
            let of = |l: &Look| if s == Strategy::Latency { l.rtt } else { l.score() };
            let best = up().filter_map(|m| of(m.1)).fold(f64::INFINITY, f64::min);
            let near = |m: &(usize, &Look)| of(m.1).map_or(best.is_infinite(), |r| r <= best * 1.1 + 2.0);
            up().filter(near).min_by(least).map(|m| m.0)
        }
        Strategy::Loss => {
            let best = up().map(|m| m.1.loss).fold(f64::INFINITY, f64::min);
            up().filter(|m| m.1.loss <= best + 0.5).min_by(least).map(|m| m.0)
        }
        Strategy::Speed => {
            // One that has not shown its speed is taken for as fast as the fastest.
            let most = up().filter_map(|m| m.1.speed).fold(TRIFLE, f64::max);
            let each = |l: &Look| l.speed.unwrap_or(most) * f64::from(l.weight) / (l.users + 1) as f64;
            up().max_by(|a, b| each(a.1).total_cmp(&each(b.1)).then(b.0.cmp(&a.0))).map(|m| m.0)
        }
        Strategy::Round => {
            // Smooth weighted round robin: evenly spread, not in bursts.
            turns.resize(l.len(), 0);
            let sum: i64 = up().map(|m| i64::from(m.1.weight)).sum();
            up().for_each(|(i, m)| turns[i] += i64::from(m.weight));
            let i = up().map(|m| m.0).max_by_key(|i| (turns[*i], std::cmp::Reverse(*i)))?;
            turns[i] -= sum;
            Some(i)
        }
        Strategy::Source => {
            // Rendezvous hashing: only the users of a member that goes down move.
            let score = |i: usize, w: u32| {
                let mut h = std::hash::DefaultHasher::new();
                (key, i as u64).hash(&mut h);
                let x = (h.finish() >> 11) as f64 / (1u64 << 53) as f64;
                -f64::from(w) / x.max(f64::MIN_POSITIVE).ln()
            };
            up().max_by(|a, b| score(a.0, a.1.weight).total_cmp(&score(b.0, b.1.weight))).map(|m| m.0)
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Active {
    board: Arc<Board>,
    stop: CancellationToken,
}
struct Inner {
    cfg: Config,
    seats: Vec<Arc<Seat>>,
    turns: Turns,
    active: Option<Active>,
    error: String,
}
pub struct Group {
    inner: Mutex<Inner>,
    conns: Arc<Semaphore>,
    flows: Arc<Semaphore>,
    dropped: AtomicU64,
    /// Users that came while no member was up.
    turned_away: AtomicU64,
}
impl Group {
    pub fn new(cfg: Config, members: Vec<Arc<Shared>>) -> Arc<Self> {
        let g = Arc::new(Self {
            inner: Mutex::new(Inner {
                cfg: cfg.clone(),
                seats: vec![],
                turns: vec![],
                active: None,
                error: String::new(),
            }),
            conns: Arc::new(Semaphore::new(MAX_TCP)),
            flows: Arc::new(Semaphore::new(MAX_UDP)),
            dropped: AtomicU64::new(0),
            turned_away: AtomicU64::new(0),
        });
        g.seat(cfg, members);
        g
    }
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub fn config(&self) -> Config {
        self.inner().cfg.clone()
    }
    /// Take over a configuration; users of members that stay keep being counted.
    fn seat(&self, cfg: Config, members: Vec<Arc<Shared>>) {
        let mut g = self.inner();
        let old = std::mem::take(&mut g.seats);
        for (m, sh) in cfg.members.iter().zip(members) {
            let was = old.iter().find(|s| s.name == m.tunnel && Arc::ptr_eq(&s.sh, &sh));
            g.seats.push(match was {
                Some(s) if s.weight == m.weight => s.clone(),
                _ => Arc::new(Seat {
                    name: m.tunnel.clone(),
                    weight: m.weight,
                    sh,
                    users: AtomicU64::new(0),
                    total: AtomicU64::new(was.map_or(0, |s| s.total.load(Relaxed))),
                    best: Mutex::new(was.map_or_else(Best::default, |s| *lock(&s.best))),
                    watch: Mutex::default(),
                }),
            });
        }
        let (name, maps) = (cfg.name.clone(), if cfg.enabled { cfg.ports() } else { vec![] });
        for s in &old {
            s.sh.serve_balancer(&name, vec![]);
        }
        for s in &g.seats {
            s.sh.serve_balancer(&name, maps.clone());
        }
        g.turns.clear();
        g.cfg = cfg;
    }

    /// Open the ports unless they are open or the balancer is switched off.
    pub fn open(self: &Arc<Self>) -> Result<(), String> {
        let mut g = self.inner();
        if g.active.is_some() || !g.cfg.enabled {
            return Ok(());
        }
        let bound: Result<Vec<_>, String> =
            g.cfg.ports().into_iter().map(|m| Ok((bind_public(g.cfg.bind, m)?, m))).collect();
        let bound = bound.inspect_err(|e| g.error.clone_from(e))?;
        g.error.clear();
        let stop = CancellationToken::new();
        let board = Arc::new(Board::new(g.cfg.bind, stop.clone()));
        for (l, m) in bound {
            self.clone().serve(l, board.add(m));
        }
        let (me, end, mut last) = (Arc::downgrade(self), stop.clone(), Instant::now());
        tokio::spawn(async move {
            loop {
                let Some(g) = me.upgrade() else { return };
                let pause = if g.tend() { Duration::from_millis(100) } else { SAMPLE };
                if last.elapsed() >= SAMPLE {
                    last = Instant::now();
                    g.measure();
                }
                drop(g);
                tokio::select! { () = end.cancelled() => return, () = tokio::time::sleep(pause) => {} }
            }
        });
        g.active = Some(Active { board, stop });
        Ok(())
    }
    /// Watches the members of a fallback order. `false`: this is none.
    fn tend(&self) -> bool {
        let g = self.inner();
        let Some(limit) = g.cfg.max_loss else { return false };
        let mut changed = Vec::new();
        for s in &g.seats {
            if s.sh.st.state() != State::Stopped
                && let Some(bad) = s.tend(limit)
            {
                changed.push((s, bad));
            }
        }
        for (s, bad) in changed {
            let next = Self::looks(&g.seats);
            let next = choose(Strategy::Failover, &next, &mut vec![], 0).map(|i| g.seats[i].name.clone());
            let on = next.filter(|n| *n != s.name).map_or(String::new(), |n| format!("; new users go over {n}"));
            s.sh.st.log(match (bad, s.loss()) {
                (true, Some(l)) if s.sh.st.state() == State::Connected && l >= f64::from(limit) / 2.0 => {
                    format!("Balancer {}: {l:.0}% of the packets are lost{on}", g.cfg.name)
                }
                (true, _) => format!("Balancer {}: this tunnel is cut off{on}", g.cfg.name),
                (false, _) => format!("Balancer {}: this tunnel is trusted again{on}", g.cfg.name),
            });
        }
        true
    }
    /// The members as they are now. One that stopped to answer keeps its users until it is
    /// given up, but gets no new ones.
    fn looks(seats: &[Arc<Seat>]) -> Vec<Look> {
        let mut looks: Vec<_> = seats
            .iter()
            .map(|s| {
                let i = s.sh.st.info();
                Look {
                    up: i.state == State::Connected,
                    weight: s.weight,
                    users: s.users.load(Relaxed),
                    rtt: i.rtt_ms,
                    jitter: i.jitter_ms.unwrap_or(0.0),
                    loss: s.loss().unwrap_or(0.0),
                    speed: lock(&s.best).rate.map(|r| r.0),
                    avoid: s.avoided(),
                }
            })
            .collect();
        let sure: Vec<_> = seats.iter().map(|s| s.sure()).collect();
        if looks.iter().zip(&sure).any(|(l, s)| l.up && *s) {
            looks.iter_mut().zip(&sure).for_each(|(l, s)| l.up &= *s);
        }
        looks
    }
    /// Only looks at what users transfer anyway.
    fn measure(&self) {
        let g = self.inner();
        if g.cfg.strategy == Strategy::Speed {
            let maps = g.cfg.ports();
            for s in &g.seats {
                let u = s.sh.st.used(maps.iter().map(|m| (m.udp, m.listen)));
                lock(&s.best).see(u["rx"].as_u64().unwrap_or(0) + u["tx"].as_u64().unwrap_or(0));
            }
        }
    }
    pub fn close(&self) {
        if let Some(a) = self.inner().active.take() {
            a.stop.cancel();
        }
    }
    /// The balancer is deleted.
    pub fn end(&self) {
        self.close();
        let g = self.inner();
        for s in &g.seats {
            s.sh.serve_balancer(&g.cfg.name, vec![]);
        }
    }
    /// Change a balancer while it runs. Nobody is disconnected unless their port goes away.
    pub async fn change(self: &Arc<Self>, cfg: Config, members: Vec<Arc<Shared>>) -> Result<(), String> {
        let (old, board) = {
            let g = self.inner();
            (g.cfg.clone(), g.active.as_ref().map(|a| a.board.clone()))
        };
        if !cfg.enabled {
            self.seat(cfg, members);
            self.close();
            return Ok(());
        }
        if let Some(b) = board.filter(|_| cfg.bind == old.bind) {
            for (l, f) in b.change(&cfg.ports()).await? {
                self.clone().serve(l, f);
            }
            self.seat(cfg, members);
            return Ok(());
        }
        let before: Vec<_> = self.inner().seats.iter().map(|s| s.sh.clone()).collect();
        self.close();
        self.seat(cfg, members);
        let mut r = self.open();
        for _ in 0..5 {
            // The ports of the run before this one may still be closing.
            if !matches!(&r, Err(e) if e.ends_with("already in use")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            r = self.open();
        }
        if r.is_err() {
            self.seat(old, before);
            let _ = self.open();
        }
        r
    }

    fn serve(self: Arc<Self>, l: Public, f: Arc<Forward>) {
        tokio::spawn(async move {
            let stop = f.stop.clone();
            tokio::select! {
                () = stop.cancelled() => {}
                () = async {
                    match l {
                        Public::Tcp(l) => self.tcp(l, f).await,
                        Public::Udp(l) => self.udp(Arc::new(l), f).await,
                    }
                } => {}
            }
        });
    }

    fn pick(&self, from: IpAddr) -> Option<(Taken, Fronts)> {
        let mut g = self.inner();
        let looks = Self::looks(&g.seats);
        let mut h = std::hash::DefaultHasher::new();
        from.to_canonical().hash(&mut h);
        let s = g.cfg.strategy;
        let i = choose(s, &looks, &mut g.turns, h.finish())?;
        let seat = g.seats[i].clone();
        let live = seat.sh.live()?;
        seat.users.fetch_add(1, Relaxed);
        seat.total.fetch_add(1, Relaxed);
        Some((Taken(seat), live))
    }
    async fn find(&self, from: IpAddr) -> Option<(Taken, Fronts)> {
        let start = Instant::now();
        loop {
            if let Some(x) = self.pick(from) {
                return Some(x);
            }
            if start.elapsed() > PATIENCE {
                self.turned_away.fetch_add(1, Relaxed);
                return None;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn tcp(self: Arc<Self>, l: TcpListener, f: Arc<Forward>) {
        loop {
            // Permit first: at the limit, new users queue in the kernel backlog.
            let Ok(permit) = self.conns.clone().acquire_owned().await else { return };
            let Ok((sock, from)) = l.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            tune_user(&sock);
            let (me, f) = (self.clone(), f.clone());
            tokio::spawn(async move {
                let _permit = permit;
                tokio::select! { () = f.stop.cancelled() => {}, () = me.tcp_user(sock, from, &f) => {} }
            });
        }
    }
    async fn tcp_user(&self, sock: TcpStream, from: SocketAddr, f: &Forward) {
        let Some((_seat, live)) = self.find(from.ip()).await else { return };
        match live {
            Fronts::Reverse(s) => s.guest_tcp(sock, f).await,
            Fronts::Direct(s) => s.guest_tcp(sock, f).await,
        }
    }

    async fn udp(self: Arc<Self>, l: Arc<udp::Batch>, f: Arc<Forward>) {
        type Key = (SocketAddr, Option<IpAddr>);
        let mut flows: HashMap<Key, mpsc::Sender<Bytes>> = HashMap::new();
        let mut sweep = Instant::now();
        loop {
            let me = &self;
            let r = l.recv(|src, dst, data| {
                let Some(rx) = udp::route(&mut flows, (src, dst), data, &me.dropped) else { return };
                let Ok(permit) = me.flows.clone().try_acquire_owned() else {
                    me.dropped.fetch_add(1, Relaxed);
                    return;
                };
                let (me, l, f) = (me.clone(), l.clone(), f.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    tokio::select! { () = f.stop.cancelled() => {}, () = me.udp_user(rx, &l, src, dst, &f) => {} }
                });
            });
            if r.await.is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if sweep.elapsed().as_secs() >= 10 {
                flows.retain(|_, tx| !tx.is_closed());
                sweep = Instant::now();
            }
        }
    }
    async fn udp_user(
        &self,
        rx: mpsc::Receiver<Bytes>,
        l: &udp::Batch,
        src: SocketAddr,
        dst: Option<IpAddr>,
        f: &Forward,
    ) {
        let Some((seat, live)) = self.find(src.ip()).await else { return };
        let user = async {
            match live {
                Fronts::Reverse(s) => s.guest_udp(rx, l, src, dst, f).await,
                Fronts::Direct(s) => s.guest_udp(rx, l, src, dst, f).await,
            }
        };
        // The next datagram of the user then chooses another member.
        let down = async {
            let up = |s: &Seat| s.sh.st.state() == State::Connected;
            let good = |s: &Seat| up(s) && s.sure() && !s.avoided();
            let better = || self.inner().seats.iter().any(|s| good(s));
            while up(&seat.0) && (good(&seat.0) || !better()) {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        tokio::select! { () = user => {}, () = down => {} }
    }

    pub fn describe(&self) -> Value {
        let g = self.inner();
        let maps = g.cfg.ports();
        let mut up = 0;
        let members: Vec<_> = g
            .seats
            .iter()
            .map(|s| {
                let i = s.sh.st.info();
                up += usize::from(i.state == State::Connected);
                json!({
                    "tunnel": s.name, "weight": s.weight, "state": i.state, "rtt_ms": i.rtt_ms,
                    "jitter_ms": i.jitter_ms, "loss_percent": s.loss(),
                    "avoided": s.avoided(), "back_in": lock(&s.watch).wait(),
                    "best_mbps": lock(&s.best).rate.map(|r| r.0 * 8.0 / 1e6),
                    "transport": s.sh.config().transport, "users": s.users.load(Relaxed), "total": s.total.load(Relaxed),
                    "use": s.sh.st.used(maps.iter().map(|m| (m.udp, m.listen))),
                })
            })
            .collect();
        let state = match (g.cfg.enabled, g.active.is_some(), up) {
            (false, ..) => "stopped",
            (_, false, _) => "error",
            (_, _, 0) => "down",
            (_, _, n) if n < members.len() => "degraded",
            _ => "ready",
        };
        let serving = (g.cfg.strategy == Strategy::Failover)
            .then(|| choose(Strategy::Failover, &Self::looks(&g.seats), &mut vec![], 0).map(|i| &g.seats[i].name));
        json!({
            "max_loss": g.cfg.max_loss, "serving": serving.flatten(),
            "name": g.cfg.name, "enabled": g.cfg.enabled, "listen": g.cfg.listen, "bind": g.cfg.bind,
            "strategy": g.cfg.strategy, "state": state, "error": g.error, "members": members,
            "targets": ports::targets(&maps), "dropped": self.dropped.load(Relaxed),
            "turned_away": self.turned_away.load(Relaxed),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn look(up: bool, weight: u32, users: u64, rtt: f64) -> Look {
        Look { up, weight, users, rtt: Some(rtt), jitter: 0.0, loss: 0.0, speed: None, avoid: false }
    }
    fn run(s: Strategy, l: &mut [Look], n: usize) -> Vec<u64> {
        let (mut t, mut out) = (vec![], vec![0; l.len()]);
        for k in 0..n {
            let i = choose(s, l, &mut t, k as u64).unwrap();
            (l[i].users, out[i]) = (l[i].users + 1, out[i] + 1);
        }
        out
    }
    #[test]
    fn users_are_shared_by_weight() {
        let l = || [look(true, 1, 0, 90.0), look(true, 3, 0, 90.0), look(false, 50, 0, 1.0)];
        assert_eq!(run(Strategy::Least, &mut l(), 400), [100, 300, 0]);
        assert_eq!(run(Strategy::Round, &mut l(), 400), [100, 300, 0]);
        let s = run(Strategy::Source, &mut l(), 8000);
        assert!(s[2] == 0 && (1700..2300).contains(&s[0]), "{s:?}");
        assert_eq!(run(Strategy::Failover, &mut l(), 9), [9, 0, 0]);
    }
    #[test]
    fn latency_ignores_small_differences_and_the_dead() {
        let mut l = [look(true, 1, 0, 95.0), look(true, 1, 0, 90.0), look(true, 1, 0, 200.0), look(false, 1, 0, 1.0)];
        assert_eq!(run(Strategy::Latency, &mut l, 10), [5, 5, 0, 0]);
        l.iter_mut().for_each(|m| m.up = false);
        use Strategy::{Failover, Latency, Least, Loss, Quality, Round, Source, Speed};
        for s in [Least, Round, Latency, Failover, Source, Loss, Quality, Speed] {
            assert_eq!(choose(s, &l, &mut vec![], 1), None);
        }
    }
    #[test]
    fn quality_loss_and_speed() {
        let mut l = [look(true, 1, 0, 90.0), look(true, 1, 0, 110.0), look(true, 1, 0, 112.0), look(false, 1, 0, 1.0)];
        // The nearest one loses packets.
        l[0].loss = 3.0;
        assert_eq!(run(Strategy::Quality, &mut l.clone(), 10), [0, 5, 5, 0]);
        assert_eq!(run(Strategy::Loss, &mut l.clone(), 10), [0, 5, 5, 0]);
        (l[1].jitter, l[2].loss) = (40.0, 0.3);
        assert_eq!(run(Strategy::Quality, &mut l.clone(), 10), [0, 0, 10, 0]);
        // Users go where each of them gets the most.
        (l[0].speed, l[1].speed, l[2].speed) = (Some(1e6), Some(3e6), Some(6e6));
        assert_eq!(run(Strategy::Speed, &mut l.clone(), 100), [10, 30, 60, 0]);
        l[0].speed = None;
        assert_eq!(run(Strategy::Speed, &mut l.clone(), 100), [40, 20, 40, 0]);
    }
    #[test]
    fn a_bad_line_is_avoided_and_comes_back_later_each_time() {
        let mut l = [look(true, 1, 0, 9.0), look(true, 1, 0, 9.0), look(true, 1, 0, 9.0)];
        let to = |l: &[Look]| choose(Strategy::Failover, l, &mut vec![], 0);
        l[0].avoid = true;
        assert_eq!(to(&l), Some(1));
        (l[1].up, l[2].avoid) = (false, true);
        (l[0].loss, l[2].loss) = (12.0, 7.0);
        assert_eq!(to(&l), Some(2), "nothing good is left: the least bad one");

        let (mut w, t) = (Watch::default(), Instant::now());
        let at = |s| t + Duration::from_secs(s);
        assert_eq!(w.judge(false, None, 5.0, at(0)), None, "not up yet since the start");
        assert_eq!(w.judge(true, Some(4.9), 5.0, at(0)), None);
        assert_eq!(w.judge(true, Some(5.0), 5.0, at(1)), Some(true));
        assert_eq!(w.judge(true, Some(2.6), 5.0, at(50)), None, "still above half of the limit");
        assert_eq!(w.judge(true, Some(1.0), 5.0, at(109)), None);
        assert_eq!(w.judge(true, None, 5.0, at(110)), Some(false), "a minute of quiet, or nothing to measure");
        assert_eq!(w.judge(false, None, 5.0, at(120)), Some(true));
        assert_eq!(w.judge(true, None, 5.0, at(200)), None, "twice as long the second time");
        assert_eq!(w.judge(true, None, 5.0, at(240)), Some(false));
        assert_eq!(w.judge(false, None, 5.0, at(5000)), Some(true));
        assert_eq!(w.hold, HOLD, "after a long good time it begins anew");
    }
    #[test]
    fn the_best_speed_lately() {
        let mut b = Best::default();
        for (bytes, mb) in [(5_000_000, None), (25_000_000, Some(10.0)), (27_000_000, Some(10.0)), (0, Some(10.0))] {
            b.see(bytes);
            assert_eq!(b.rate.map(|r| r.0 / 1e6), mb);
        }
        b.see(4000);
        assert_eq!(b.rate.map(|r| r.0 / 1e6), Some(10.0));
    }
    #[test]
    fn only_users_of_a_dead_member_move() {
        let mut l = [look(true, 1, 0, 1.0); 4];
        let who =
            |l: &[Look]| (0..500).map(|k| choose(Strategy::Source, l, &mut vec![], k).unwrap()).collect::<Vec<_>>();
        let a = who(&l);
        l[2].up = false;
        for (x, y) in a.iter().zip(who(&l)) {
            assert!(*x == y || *x == 2);
        }
    }
    #[test]
    fn configurations_are_checked() {
        let c = |listen: &str, m: &[&str]| Config {
            name: "b".into(),
            enabled: true,
            listen: listen.into(),
            bind: None,
            strategy: Strategy::Least,
            max_loss: None,
            members: m.iter().map(|t| Member { tunnel: (*t).into(), weight: 1 }).collect(),
        };
        assert!(c("443=8443", &["a", "b"]).validate().is_ok());
        assert!(c("443", &[]).validate().is_err() && c("443", &["a", "a"]).validate().is_err());
        assert!(c("", &["a"]).validate().is_err());
        let mut f = c("443", &["a", "b"]);
        f.max_loss = Some(5);
        assert!(f.validate().is_err());
        f.strategy = Strategy::Failover;
        assert!(f.validate().is_ok());
        assert_eq!(toml::from_str::<Config>(&toml::to_string(&f).unwrap()).unwrap(), f);
        f.max_loss = Some(0);
        assert!(f.validate().is_err());
        let t = toml::to_string(&c("443", &["a"])).unwrap();
        assert!(!t.contains("max_loss"), "older versions can read it");
        assert_eq!(toml::from_str::<Config>(&t).unwrap(), c("443", &["a"]));
    }
}
