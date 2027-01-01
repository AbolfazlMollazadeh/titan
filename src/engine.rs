//! Tunnel supervision and the local control API.
//!
//! Each tunnel runs under its own supervisor task: errors and panics are
//! contained, reported and retried with backoff without affecting others.
//! The control API is newline-delimited JSON on a root-only Unix socket and is
//! the single management interface (CLI today, web panel/agent later).
use crate::catalog::{self, Method};
use crate::config::{
    Cidr, Direct, Enrollment, Keys, NAME_RULE, Power, Relay, Reverse, Role, SCHEMA, Secret, Store, Transport, Tunnel,
    valid_name,
};
use crate::forward::{self, Front};
use crate::options::{Forwarder, Side};
use crate::plane::Tuning;
use crate::reverse::{backoff, client, proto, server};
use crate::rules::{Change, Rules, Shelf};
use crate::status::{Level, State, Status, now};
use crate::{balance, bench, direct, discover, host, lab, netlink, pki, ports, probe, sockdiag, sys, system};
use futures_util::FutureExt;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;

/// 2: ports on direct tunnels, probes, temporary tunnels, measurements between servers.
/// 3: the catalog of methods, IP tunnels with keys, settings in `create`, reservations.
pub const API: u32 = 3;
pub const TOKEN_TTL: u64 = 24 * 3600;
/// Longest port list carried by a pairing token.
const MAX_TOKEN_PORTS: usize = 1024;

/// The part of a running tunnel on Iran that takes changes without a restart.
pub enum Live {
    Reverse(Weak<server::Server>),
    Direct(Weak<Front>),
}
/// A running tunnel, held only while something is handed to it.
pub enum Fronts {
    Reverse(Arc<server::Server>),
    Direct(Arc<Front>),
}
impl Fronts {
    async fn reforward(&self, t: &Tunnel) -> Result<(), String> {
        match self {
            Self::Reverse(s) => s.clone().reforward(&t.mappings()?).await,
            Self::Direct(s) => s.clone().reforward(t).await,
        }
    }
    async fn private(&self, target: u16) -> Result<server::Private, String> {
        match self {
            Self::Reverse(s) => s.clone().private(target),
            Self::Direct(s) => s.clone().private(target).await,
        }
    }
}

/// State shared between a tunnel's tasks and the control API.
pub struct Shared {
    /// Foreign side: the test service that may be reached through this tunnel now.
    pub lab: watch::Sender<Option<u16>>,
    service: Mutex<Option<lab::Service>>,
    progress: Mutex<Arc<lab::Progress>>,
    /// Iran side: ends the measurement that is running.
    measuring: Mutex<Option<CancellationToken>>,
    /// For a comparison only: in no file, and gone at this time.
    temporary: Option<std::time::Instant>,
    cfg: Mutex<Tunnel>,
    store: Store,
    pub st: Arc<Status>,
    pub session: server::SessionCell,
    last_limited: AtomicU64,
    /// Foreign side: target ports the peer may use now. Empty = none.
    pub allow: watch::Sender<Vec<(u16, u16)>>,
    /// Iran side: the running server, for changes that need no restart.
    live: Mutex<Option<Live>>,
    /// Iran side: balancers that send users here, and their ports.
    balancers: Mutex<BTreeMap<String, Vec<ports::Mapping>>>,
    rules: Mutex<Rules>,
    /// The thorough check: when, and what the last one found.
    schedule: Mutex<host::monitor::Schedule>,
    /// Reverse tunnels over TCP: what this end had to send again.
    resent: Mutex<crate::loss::Resent>,
    check: Mutex<Option<host::monitor::Report>>,
}
fn allow_list(t: &Tunnel) -> Vec<(u16, u16)> {
    ports::parse_allow(t.allow()).unwrap_or_default()
}
fn covers(allow: &[(u16, u16)], port: u16) -> bool {
    allow.iter().any(|(lo, hi)| (*lo..=*hi).contains(&port))
}
impl Shared {
    fn new(cfg: Tunnel, store: Store, rules: Rules, temporary: Option<std::time::Instant>) -> Arc<Self> {
        Arc::new(Self {
            lab: watch::Sender::new(None),
            progress: Mutex::default(),
            service: Mutex::default(),
            measuring: Mutex::default(),
            temporary,
            allow: watch::Sender::new(allow_list(&cfg)),
            live: Mutex::default(),
            balancers: Mutex::default(),
            rules: Mutex::new(rules),
            schedule: Mutex::default(),
            resent: Mutex::default(),
            check: Mutex::default(),
            st: Arc::new(Status::new(&cfg.name)),
            cfg: Mutex::new(cfg),
            store,
            session: watch::Sender::new(None),
            last_limited: AtomicU64::new(0),
        })
    }
    pub fn config(&self) -> MutexGuard<'_, Tunnel> {
        self.cfg.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub fn set_live(&self, s: Option<Live>) {
        *self.live.lock().unwrap_or_else(PoisonError::into_inner) = s;
    }
    pub fn live(&self) -> Option<Fronts> {
        Some(match self.live.lock().unwrap_or_else(PoisonError::into_inner).as_ref()? {
            Live::Reverse(s) => Fronts::Reverse(s.upgrade()?),
            Live::Direct(s) => Fronts::Direct(s.upgrade()?),
        })
    }
    /// The same, for a request that comes right after the connection: HAProxy needs a moment to start.
    async fn ready(&self) -> Result<Fronts, String> {
        for _ in 0..50 {
            match self.live() {
                Some(f) => return Ok(f),
                None if self.st.state() == State::Connected => tokio::time::sleep(Duration::from_millis(100)).await,
                None => break,
            }
        }
        Err("the tunnel is not running".into())
    }
    /// Is this the port of the test service that runs for this tunnel?
    pub fn is_lab(&self, port: u16) -> bool {
        *self.lab.borrow() == Some(port)
    }
    /// Where a target port is: the test service listens on the loopback address.
    pub fn place(&self, port: u16, target: IpAddr) -> IpAddr {
        if self.is_lab(port) { std::net::Ipv4Addr::LOCALHOST.into() } else { target }
    }
    /// Bytes received from and sent to the peer.
    fn traffic(&self) -> (u64, u64) {
        let (direct, iface) = {
            let c = self.config();
            (c.direct.is_some(), c.iface())
        };
        let c = &self.st.counters;
        if direct {
            direct::link_stats(&iface).map_or((0, 0), |l| (l.rx_bytes, l.tx_bytes))
        } else {
            (c.rx.load(Relaxed), c.tx.load(Relaxed))
        }
    }
    fn end_lab(&self) {
        self.lab.send_replace(None);
        *self.service.lock().unwrap_or_else(PoisonError::into_inner) = None;
        if let Some(c) = self.measuring.lock().unwrap_or_else(PoisonError::into_inner).take() {
            c.cancel();
        }
    }
    fn balancers(&self) -> MutexGuard<'_, BTreeMap<String, Vec<ports::Mapping>>> {
        self.balancers.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// A balancer sends users of these ports here; none any more if there are no ports.
    pub fn serve_balancer(&self, name: &str, maps: Vec<ports::Mapping>) {
        if maps.is_empty() {
            self.balancers().remove(name);
        } else {
            self.balancers().insert(name.into(), maps);
        }
    }
    /// What the foreign server has to allow: targets of own ports and those of balancers.
    fn targets(&self, own: &Tunnel) -> Vec<ports::Mapping> {
        let mut maps = own.mappings().unwrap_or_default();
        maps.extend(self.balancers().values().flatten().copied());
        maps
    }
    fn rules(&self) -> MutexGuard<'_, Rules> {
        self.rules.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// May the peer use this target port?
    pub fn allowed(&self, port: u16) -> bool {
        covers(&self.allow.borrow(), port)
    }
    /// Waits until a target port that is in use is no longer allowed.
    pub async fn withdrawn(&self, port: u16) {
        if self.is_lab(port) {
            let _ = self.lab.subscribe().wait_for(|p| *p != Some(port)).await;
            return;
        }
        let mut rx = self.allow.subscribe();
        while covers(&rx.borrow_and_update(), port) {
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
    /// At most one such line per second: per-connection errors are remotely
    /// triggerable and must not flood the journal.
    pub fn log_limited(&self, msg: String) {
        if self.last_limited.swap(now(), Relaxed) != now() {
            self.st.log(msg);
        }
    }
    /// Iran side: what the end of a user connection says about its target port.
    /// Resets by either end are normal; only answers of the peer matter.
    pub fn judge(&self, public: (bool, u16), port: u16, r: std::io::Result<()>) {
        match r {
            Ok(()) => {
                self.st.port_used(port, true);
                self.st.target(public.0, public.1, true);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Other => {
                let e = e.to_string();
                self.st.target(public.0, public.1, false);
                if e == proto::open_error(proto::OPEN_DENIED) {
                    self.st.port_used(port, false);
                }
                self.log_limited(format!("target port {port}: {e}"));
            }
            Err(_) => {}
        }
    }
    /// Modify and persist the configuration; memory and disk stay consistent.
    fn commit(&self, f: impl FnOnce(&mut Tunnel) -> Result<(), String>) -> Result<(), String> {
        let mut c = self.config();
        let mut new = c.clone();
        f(&mut new)?;
        if self.temporary.is_none() {
            self.store.save(&new)?;
        }
        *c = new;
        Ok(())
    }
    /// Pin a peer and consume the one-time token it used.
    pub fn enroll(&self, used: &Secret, fp: &str) -> Result<(), String> {
        self.commit(|t| {
            let r = t.reverse.as_mut().ok_or("not a reverse tunnel")?;
            if r.enrollment.as_ref().map(|e| &e.secret) != Some(used) {
                return Err("token already used".into());
            }
            r.peer_fingerprint = Some(fp.into());
            r.enrollment = None;
            Ok(())
        })
    }
    /// Client side: the server accepted us, forget the token secret.
    pub fn enrolled(&self) -> Result<(), String> {
        if self.config().reverse.as_ref().is_none_or(|r| r.enrollment.is_none()) {
            return Ok(());
        }
        self.commit(|t| {
            if let Some(r) = &mut t.reverse {
                r.enrollment = None;
            }
            Ok(())
        })
    }
}

struct Running {
    cancel: CancellationToken,
    /// Leave kernel interfaces in place (engine shutdown, not tunnel stop).
    keep: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}
struct Entry {
    sh: Arc<Shared>,
    run: Option<Running>,
}

type First = Option<oneshot::Sender<Result<(), String>>>;

async fn run_once(sh: &Arc<Shared>, cancel: &CancellationToken, first: &mut First) -> Result<(), String> {
    let t = sh.config().clone();
    let mut ready = |r: Result<(), String>| {
        if let Some(f) = first.take() {
            let _ = f.send(r);
        }
    };
    macro_rules! step {
        ($e:expr) => {
            match $e {
                Ok(v) => {
                    ready(Ok(()));
                    v
                }
                Err(e) => {
                    ready(Err(e.clone()));
                    return Err(e);
                }
            }
        };
    }
    if let Some(d) = &t.direct {
        let work = async {
            let mut public = forward::prepare(&t, d, &sh.st);
            // Ports of the run before this one may still be closing.
            for _ in 0..5 {
                if !matches!(&public, Err(e) if e.ends_with("already in use")) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                public = forward::prepare(&t, d, &sh.st);
            }
            let public = public?;
            let p = direct::prepare(&t, d, &sh.st).await?;
            public.check(&t).await?;
            Ok::<_, String>((public, p))
        };
        let (public, p) = step!(work.await);
        tokio::select! {
            r = direct::run(&t, d, p, &sh.st, cancel) => r,
            r = async {
                forward::run(&t, d, public, sh, cancel).await?;
                std::future::pending().await
            } => r,
        }
    } else if t.role == Role::Iran {
        // quinn closes a stopped endpoint's socket slightly later; retry briefly
        // so that restarting a QUIC tunnel cannot collide with itself.
        let mut p = server::prepare(&t);
        for _ in 0..5 {
            if !matches!(&p, Err(e) if e.ends_with("already in use")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            p = server::prepare(&t);
        }
        let p = step!(p);
        server::run(&t, p, sh.clone(), cancel).await
    } else {
        ready(Ok(()));
        client::run(&t, sh.clone(), cancel).await
    }
}

async fn supervise(sh: Arc<Shared>, cancel: CancellationToken, keep: Arc<AtomicBool>, mut first: First) {
    let mut attempt = 0;
    loop {
        {
            let c = sh.config();
            sh.st.set_level(if c.transport.is_vip() { c.options.vip.log_level } else { Level::Info });
        }
        sh.st.set(State::Starting, "");
        let t0 = std::time::Instant::now();
        let r = AssertUnwindSafe(run_once(&sh, &cancel, &mut first)).catch_unwind().await;
        sh.session.send_replace(None);
        let e = match r {
            Ok(Ok(())) => break,
            Ok(Err(e)) => e,
            Err(_) => "internal error (see engine log)".into(),
        };
        sh.st.set(State::Error, &e);
        if e == direct::GIVE_UP {
            cancel.cancelled().await;
            break;
        }
        if t0.elapsed() > Duration::from_secs(60) {
            attempt = 0;
        }
        tokio::select! {
            () = cancel.cancelled() => break,
            () = tokio::time::sleep(backoff(attempt)) => attempt += 1,
        }
    }
    let (name, is_direct) = {
        let c = sh.config();
        (c.name.clone(), c.direct.is_some())
    };
    if !keep.load(Relaxed) {
        if is_direct && let Err(e) = direct::teardown(&name) {
            sh.st.set(State::Error, &e);
            return;
        }
        sh.st.set(State::Stopped, "");
    }
}

impl Entry {
    fn launch(&mut self, first: First) {
        let (cancel, keep) = (CancellationToken::new(), Arc::new(AtomicBool::new(false)));
        let task = tokio::spawn(supervise(self.sh.clone(), cancel.clone(), keep.clone(), first));
        self.run = Some(Running { cancel, keep, task });
    }
    /// Start and wait for the first setup attempt.
    async fn start(&mut self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.launch(Some(tx));
        rx.await.unwrap_or_else(|_| Err("tunnel task stopped unexpectedly".into()))
    }
    async fn stop(&mut self, keep: bool) {
        if let Some(mut r) = self.run.take() {
            r.keep.store(keep, Relaxed);
            r.cancel.cancel();
            if tokio::time::timeout(Duration::from_secs(8), &mut r.task).await.is_err() {
                r.task.abort();
            }
        }
    }
}

/// When, (operation, tunnel), and what was answered.
type Done = (std::time::Instant, (String, String), Value);
/// A tunnel that was announced must be made within this time.
const RESERVE: Duration = Duration::from_secs(120);

fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().into()
}

pub struct Engine {
    store: Store,
    shelf: Shelf,
    st: Status,
    entries: tokio::sync::Mutex<BTreeMap<String, Entry>>,
    files: balance::Files,
    /// Which tunnels ran last, see `remember`; system settings that were asked for.
    state: std::path::PathBuf,
    running: std::path::PathBuf,
    audit: host::audit::Audit,
    /// Kept free for tunnels that are about to be made: until when, for which operation.
    reserved: Mutex<Vec<(std::time::Instant, String, Tunnel)>>,
    done: Mutex<Vec<Done>>,
    /// Changed only while `entries` is locked.
    groups: Mutex<BTreeMap<String, Arc<balance::Group>>>,
    /// Connections that end, while there are tunnels over TCP.
    ended: Mutex<Option<sockdiag::Ended>>,
    broken: Vec<(String, String)>,
    started: u64,
}

/// Parameters of the `create` operation.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    role: Role,
    transport: Transport,
    name: Option<String>,
    // direct
    remote: Option<IpAddr>,
    local: Option<IpAddr>,
    address: Option<Cidr>,
    peer_address: Option<IpAddr>,
    key: Option<u32>,
    mtu: Option<u32>,
    /// Reverse, Iran half: `normal`, `strong` or `max`. IP tunnels: see `options::Profile`.
    mode: Option<String>,
    /// Everything else, as in `set`.
    #[serde(default)]
    settings: Vec<(String, String)>,
    /// Only check, and show what would be used. With an `operation`, name, ports and
    /// interface are kept free for it for a while.
    #[serde(default)]
    dry: bool,
    /// Identifies one attempt to make a tunnel: repeating the request with the same number
    /// does not make a second one.
    operation: Option<String>,
    // reverse
    port: Option<u16>,
    forward: Option<String>,
    server: Option<IpAddr>,
    token: Option<Secret>,
    /// Foreign: overrides the port list of the token.
    allow_ports: Option<String>,
    /// Seconds after which the tunnel disappears; it is in no file.
    temporary: Option<u64>,
    /// Only make it; `start` begins it later.
    #[serde(default)]
    stopped: bool,
    /// Do not start it with the server.
    #[serde(default)]
    no_boot: bool,
}

fn default_seconds() -> u32 {
    bench::MEASURE_SECS
}

fn iperf_seconds() -> u32 {
    5
}
fn one() -> u8 {
    1
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Request {
    Version,
    List,
    Status {
        name: String,
    },
    Create {
        spec: Box<Create>,
    },
    Set {
        name: String,
        changes: Vec<(String, String)>,
    },
    /// Change port forwarding rules of a tunnel; all of the changes or none.
    Rules {
        name: String,
        changes: Vec<Change>,
        /// Only check, and say which target ports the peer would have to allow.
        #[serde(default)]
        dry: bool,
    },
    /// Are ports, addresses and ranges free here? Changes nothing.
    Probe {
        ask: probe::Probe,
    },
    /// Every transport and whether this server can use it.
    Capabilities,
    /// Offer the test service through a tunnel for a while (foreign side).
    LabServe {
        name: String,
        key: Secret,
        id: String,
        ttl: u64,
    },
    /// Measure a tunnel against the test service of its peer (Iran side).
    LabMeasure {
        name: String,
        port: u16,
        key: Secret,
        id: String,
        plan: lab::Plan,
    },
    /// What holds the users of a tunnel back; watches them for two seconds.
    Users {
        name: String,
    },
    /// How far the measurement is.
    LabLook {
        name: String,
    },
    /// Does the tunnel lead to the server that holds this key? (Iran side)
    LabProve {
        name: String,
        port: u16,
        key: Secret,
        id: String,
    },
    /// Own addresses an IP tunnel may use as its source: change the list in one step.
    Pool {
        name: String,
        #[serde(default)]
        add: String,
        #[serde(default)]
        remove: Vec<IpAddr>,
        /// (old, new) at the same place of the list.
        #[serde(default)]
        replace: Vec<(IpAddr, IpAddr)>,
    },
    /// Echo requests to the inner address of the peer; 100 are the thorough check.
    Ping {
        name: String,
        count: u32,
    },
    /// One measurement by an installed iperf3; `serve`: be the other end of one.
    Iperf {
        name: String,
        #[serde(default)]
        serve: bool,
        #[serde(default = "iperf_seconds")]
        seconds: u32,
        #[serde(default = "one")]
        streams: u8,
        #[serde(default)]
        udp: bool,
        #[serde(default)]
        down: bool,
    },
    /// Settings and services of the server itself, see `host`.
    System {
        ask: host::Ask,
    },
    /// What was changed, by whom and when; the latest first.
    Audit,
    /// End both of these.
    LabStop {
        name: String,
    },
    /// Path MTU to a server and, with a direct tunnel, what fits through it.
    Path {
        name: Option<String>,
        remote: Option<IpAddr>,
    },
    /// Everything the panel shows about this engine.
    Overview,
    /// Public ports that several tunnels serve together.
    Balancers,
    Balance {
        spec: balance::Config,
        #[serde(default)]
        dry: bool,
    },
    Unbalance {
        name: String,
    },
    /// `once`: now only; whether it starts with the server stays as it is.
    Start {
        name: String,
        #[serde(default)]
        once: bool,
    },
    Stop {
        name: String,
        #[serde(default)]
        once: bool,
    },
    /// Start with the server? Changes nothing now.
    Boot {
        name: String,
        on: bool,
    },
    /// Give back what a `dry` request with this number has reserved.
    Release {
        operation: String,
    },
    Restart {
        name: String,
    },
    Delete {
        name: String,
    },
    Token {
        name: String,
    },
    Bench {
        name: String,
        /// Sent by command lines before 0.1.0-alpha.4. Time ends a benchmark, not traffic.
        #[serde(default, rename = "budget")]
        _budget: u64,
        /// Length of the measurement in each direction, warm-up excluded.
        #[serde(default = "default_seconds")]
        seconds: u32,
    },
    Logs {
        name: Option<String>,
    },
}

/// What existing tunnels already hold, so a new one takes the next free
/// inner subnet, tunnel port and key instead of colliding with them.
#[derive(Default)]
struct Taken {
    subnets: Vec<Cidr>,
    ports: Vec<(bool, u16)>,
    keys: Vec<(Transport, IpAddr, u32)>,
    /// Of protocols without ports.
    numbers: Vec<(Transport, u16)>,
}
impl Taken {
    fn subnet_free(&self, a: &Cidr) -> bool {
        !self.subnets.iter().any(|x| x.overlaps(a)) && discover::check_conflicts("", *a, &[]).is_ok()
    }
    fn port_free(&self, udp: bool, port: u16) -> bool {
        !self.ports.contains(&(udp, port))
    }
}

fn build_direct(c: &Create, taken: &Taken) -> Result<(Direct, Value), String> {
    let waits = c.settings.iter().any(|(k, v)| k == "learn_peer" && v.trim() == "true");
    let any = std::net::Ipv4Addr::UNSPECIFIED.into();
    let remote = c.remote.or(waits.then_some(any)).ok_or("the peer IP address is required")?;
    if remote.is_ipv6() != c.transport.outer_v6() {
        let want = if c.transport.outer_v6() { "IPv6" } else { "IPv4" };
        return Err(format!("{} requires an {want} peer address", c.transport.name()));
    }
    let nic = c
        .settings
        .iter()
        .find(|(k, v)| matches!(k.as_str(), "nic" | "interface") && !matches!(v.trim(), "" | "auto"))
        .map(|(_, v)| v.trim());
    let ep = match nic {
        Some(n) => discover::through(n, remote)?,
        None if remote.is_unspecified() => discover::default_endpoint(false)?,
        None => discover::toward(remote)?,
    };
    let local = c.local.unwrap_or(ep.local);
    let needs_id = c.transport.keyed() && !matches!(c.transport, Transport::Gre | Transport::Gre6);
    let mut key = c.key.or(needs_id.then_some(1));
    if c.key.is_none()
        && let Some(k) = key
    {
        // A second tunnel to the same server needs its own number.
        let mut n = k;
        while taken.keys.contains(&(c.transport, remote, n)) {
            n = n.wrapping_add(1).max(1);
            if n == k {
                break;
            }
        }
        key = Some(n);
    }
    let given = c.token.as_ref().filter(|_| c.transport.paired() && c.transport != Transport::Wireguard);
    let given = given.and_then(|t| pki::WgToken::decode(&t.0, false).ok()).and_then(|t| t.inner);
    let (address, peer_address) = match (c.address, c.peer_address) {
        (None, None) if given.is_some() => {
            let (own, prefix, peer) = given.unwrap_or_default();
            (Cidr { ip: own.into(), prefix }, peer.into())
        }
        (Some(a), Some(p)) => (a, p),
        (None, None) if c.transport.is_vip() => {
            // The first of these networks that this server does not use.
            let all = (0..64).map(|i| discover::allocate_vip(c.role, i));
            let free = |n: &(Cidr, IpAddr)| taken.subnet_free(&n.0);
            all.into_iter().find(free).ok_or("no free address range for the inside of the tunnel")?
        }
        (None, None) => {
            // The deterministic subnet of this pair may already belong to an
            // earlier tunnel between the same servers; walk to the next free
            // one. The chosen addresses travel in the pairing code/token, so
            // the other end uses exactly these.
            discover::allocate_free(c.transport, c.role, local, remote, key, |a| taken.subnet_free(a))
                .ok_or("no free address range for the inside of the tunnel")?
        }
        _ => return Err("address and peer address must be given together".into()),
    };
    let mut token = None;
    let wireguard = match (c.transport, c.role) {
        (t, Role::Iran) if t.paired() => {
            let mut port = c.port.or(c.transport.usual_port()).ok_or("the tunnel port is required")?;
            if c.port.is_none() {
                let udp = t.holds(true);
                let used = |p| if t.numbered() { taken.numbers.contains(&(t, p)) } else { !taken.port_free(udp, p) };
                while used(port) {
                    port = port.checked_add(1).ok_or("no free tunnel port")?;
                }
            }
            let ((own, own_public), (theirs, their_public)) = (pki::wg_keys()?, pki::wg_keys()?);
            let mut psk = [0; 32];
            pki::random(&mut psk);
            // Settings can name other addresses than those that were worked out here.
            let set = |k: &[&str]| c.settings.iter().find(|(n, _)| k.contains(&n.as_str())).map(|(_, v)| v.trim());
            let mine =
                set(&["tun_ip", "address"]).and_then(|v| v.split('/').next()?.parse().ok()).unwrap_or(address.ip);
            let peer = set(&["tun_peer_ip", "peer_address"]).and_then(|v| v.parse().ok()).unwrap_or(peer_address);
            let inner = match (peer, mine) {
                (IpAddr::V4(p), IpAddr::V4(o)) => Some((p.octets(), address.prefix, o.octets())),
                _ => None,
            };
            token = Some(
                pki::WgToken { private: theirs, peer: own_public, psk, port, inner }.encode(t == Transport::Wireguard),
            );
            let secret = |k: &[u8]| Secret(pki::encode(k));
            Some(Keys { port, private: secret(&own), peer: pki::encode(&their_public), psk: secret(&psk) })
        }
        (kind, Role::Foreign) if kind.paired() => {
            let t = c.token.as_ref().ok_or("the pairing token of the Iran server is required")?;
            let t = pki::WgToken::decode(&t.0, kind == Transport::Wireguard)?;
            let secret = |k: &[u8]| Secret(pki::encode(k));
            Some(Keys { port: t.port, private: secret(&t.private), peer: pki::encode(&t.peer), psk: secret(&t.psk) })
        }
        _ => None,
    };
    let d = Direct {
        local: c.local,
        remote,
        address,
        peer_address,
        mtu: c.mtu,
        ttl: 64,
        key,
        mss_clamp: false,
        routes: vec![],
        rate_limit: None,
        wireguard,
    };
    let mut info = json!({
        "interface": ep.interface, "local": local, "private": discover::is_private(local),
        "address": address, "peer_address": peer_address,
        "peer_cidr": Cidr { ip: peer_address, prefix: address.prefix }, "key": key,
    });
    if let Some(t) = token {
        info["token"] = t.into();
    }
    Ok((d, info))
}

fn new_token(r: &mut Reverse, maps: &[ports::Mapping]) -> Result<Value, String> {
    let mut allow = ports::targets(maps);
    if allow.len() > MAX_TOKEN_PORTS {
        allow.clear(); // must then be set on the foreign server
    }
    let mut secret = [0u8; 32];
    pki::random(&mut secret);
    let expires = now() + TOKEN_TTL;
    r.enrollment = Some(Enrollment { secret: Secret(pki::encode(&secret)), expires });
    let fingerprint = pki::fingerprint(&pki::decode(&r.identity.cert)?);
    Ok(json!({
        "token": pki::Token { fingerprint, secret, ports: allow.clone() }.encode(),
        "expires": expires, "allow_ports": allow,
    }))
}

fn build_reverse(c: &Create) -> Result<(Reverse, Value), String> {
    let port = c.port.ok_or("the tunnel port is required")?;
    let base = json!({
        "port": port, "identity": pki::generate_identity()?,
    });
    // Remaining fields take the schema defaults.
    let mut r: Reverse = serde_json::from_value(base).map_err(|e| e.to_string())?;
    let mut info = json!({});
    if c.role == Role::Iran {
        let f = c.forward.as_deref().map(str::trim).filter(|f| !f.is_empty());
        let f = f.ok_or("at least one forward port is required")?;
        r.forward = Some(if f == "none" { String::new() } else { f.into() });
        let spec = r.forward.as_deref().unwrap_or_default();
        let maps = if spec.is_empty() { vec![] } else { ports::parse(spec, c.transport.both())? };
        info = new_token(&mut r, &maps)?;
    } else {
        let t = pki::Token::decode(&c.token.as_ref().ok_or("the pairing token is required")?.0)?;
        // The administrator hands over this list with the token. It is fixed here:
        // the peer cannot extend it later.
        let allow = c.allow_ports.as_ref().map_or(Ok(t.ports.clone()), |a| ports::allow_value(a))?;
        info["allow_ports"] = if allow == ports::ANY { "any".into() } else { allow.clone().into() };
        r.allow_ports = Some(allow);
        r.server = Some(c.server.ok_or("the Iran server address is required")?);
        r.peer_fingerprint = Some(pki::encode(&t.fingerprint));
        // Expiry is enforced by the server; the client value is informational.
        r.enrollment = Some(Enrollment { secret: Secret(pki::encode(&t.secret)), expires: now() + TOKEN_TTL });
    }
    let ep = match r.server {
        Some(s) => discover::toward(s),
        None => discover::default_endpoint(false).or_else(|_| discover::default_endpoint(true)),
    };
    if let Ok(ep) = ep {
        info["interface"] = ep.interface.into();
        info["local"] = json!(ep.local);
        info["private"] = ep.private.into();
    }
    Ok((r, info))
}

impl Engine {
    pub fn new(root: &Path) -> Result<Self, String> {
        let store = Store::open(root)?;
        let shelf = Shelf(root.join("rules"));
        let st = Status::new("engine");
        let (mut entries, mut broken) = (BTreeMap::new(), Vec::new());
        for r in store.load()? {
            match r {
                Ok(t) => {
                    let mut rules = shelf.load(&t.name);
                    if t.role == Role::Iran
                        && rules.reconcile(t.forward(), t.transport.both())
                        && let Err(e) = shelf.save(&t.name, &rules)
                    {
                        st.log(e);
                    }
                    let sh = Shared::new(t.clone(), store.clone(), rules, None);
                    entries.insert(t.name, Entry { sh, run: None });
                }
                Err((f, e)) => {
                    st.log(format!("Ignoring {f}: {e}"));
                    broken.push((f, e));
                }
            }
        }
        let files = balance::Files(root.join("balance"));
        let mut groups = BTreeMap::new();
        for r in files.load() {
            let r = r.and_then(|c| {
                let all = Self::members(&entries, &c).map_err(|e| (format!("balancer {}", c.name), e))?;
                Ok((c.name.clone(), balance::Group::new(c, all)))
            });
            match r {
                Ok((n, g)) => drop(groups.insert(n, g)),
                Err((f, e)) => {
                    st.log(format!("Ignoring {f}: {e}"));
                    broken.push((f, e));
                }
            }
        }
        let (entries, groups) = (tokio::sync::Mutex::new(entries), Mutex::new(groups));
        Ok(Self {
            store,
            shelf,
            st,
            entries,
            files,
            running: root.join("state").join("running.json"),
            audit: host::audit::Audit::new(root.join("state").join("audit.log")),
            state: root.join("state"),
            reserved: Mutex::default(),
            done: Mutex::default(),
            groups,
            ended: Mutex::default(),
            broken,
            started: now(),
        })
    }

    fn groups(&self) -> MutexGuard<'_, BTreeMap<String, Arc<balance::Group>>> {
        self.groups.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// The tunnels of a balancer, in its order.
    fn members(m: &BTreeMap<String, Entry>, c: &balance::Config) -> Result<Vec<Arc<Shared>>, String> {
        c.validate()?;
        let one = |x: &balance::Member| {
            let e = m.get(&x.tunnel).ok_or_else(|| format!("no tunnel named {}", x.tunnel))?;
            if e.sh.temporary.is_some() || e.sh.config().role != Role::Iran {
                return Err(format!("{} is not a tunnel of this Iran server", x.tunnel));
            }
            Ok(e.sh.clone())
        };
        c.members.iter().map(one).collect()
    }
    /// Create a balancer or change the one with this name.
    async fn balance(&self, c: balance::Config, dry: bool) -> Result<Value, String> {
        let m = self.entries.lock().await;
        let members = Self::members(&m, &c)?;
        let mine: Vec<_> = c.ports().iter().map(|p| (p.udp, p.listen)).collect();
        self.unused(&m, &mine, None, Some(&c.name))?;
        if dry {
            return Ok(json!({ "targets": ports::targets(&c.ports()) }));
        }
        let old = self.groups().get(&c.name).cloned();
        let g = match old {
            Some(g) => {
                let before = g.config();
                g.change(c.clone(), members).await?;
                if let Err(e) = self.files.save(&c) {
                    let back = Self::members(&m, &before)?;
                    g.change(before, back).await?;
                    return Err(e);
                }
                g
            }
            None => {
                let g = balance::Group::new(c.clone(), members);
                if let Err(e) = g.open().and_then(|()| self.files.save(&c)) {
                    g.end();
                    return Err(e);
                }
                self.groups().insert(c.name.clone(), g.clone());
                g
            }
        };
        self.st.log(format!("Balancer {} saved: {} over {} tunnel(s)", c.name, c.listen, c.members.len()));
        Ok(g.describe())
    }
    async fn unbalance(&self, name: &str) -> Result<Value, String> {
        let _m = self.entries.lock().await;
        let g = self.groups().get(name).cloned().ok_or_else(|| format!("no balancer named {name}"))?;
        self.files.remove(name)?;
        g.end();
        self.groups().remove(name);
        self.st.log(format!("Balancer {name} deleted"));
        Ok(json!({}))
    }

    async fn boot(&self) {
        let t = host::tuning::Tuner { file: self.state.join("system.json"), proc: "/proc/sys".into() };
        match t.resume() {
            Ok(said) => said.into_iter().for_each(|s| self.st.log(s)),
            Err(e) => self.st.log(e),
        }
        let mut m = self.entries.lock().await;
        let last = self.remembered();
        for (n, e) in m.iter_mut() {
            let on = match &last {
                Some((running, known)) if known.contains(n) => running.contains(n),
                _ => e.sh.config().enabled,
            };
            if on {
                e.launch(None);
            }
        }
        self.open_groups();
        // Interfaces of tunnels deleted while the engine was down.
        for n in direct::owned().unwrap_or_default() {
            let known = m.contains_key(&n) || self.broken.iter().any(|(f, _)| f.ends_with(&format!("/{n}.toml")));
            if !known {
                self.st.log(format!("Removing orphaned interface of deleted tunnel {n}"));
                if let Err(e) = direct::teardown(&n) {
                    self.st.log(e);
                }
            }
        }
        // Tables of interfaces that went with the process, when it could not clean up.
        if self.broken.is_empty() {
            direct::sweep_tables(&m.keys().cloned().collect::<Vec<_>>());
        }
        self.remember(&m);
        self.st.log(format!("Engine {} started, {} tunnel(s)", env!("CARGO_PKG_VERSION"), m.len()));
    }

    /// Open the ports of balancers that could not have them before.
    fn open_groups(&self) {
        self.groups().values().for_each(|g| drop(g.open()));
    }

    /// The description of a tunnel with its TCP connections between the servers.
    fn with_links(sh: &Shared, links: &[sockdiag::Link]) -> Value {
        let mut v = Self::describe(sh);
        let c = sh.config();
        if let (false, Some(p)) = (c.transport.is_quic() || c.transport.is_direct(), v["port"].as_u64()) {
            v["links"] = sockdiag::summary(links, p as u16, c.role == Role::Iran);
        }
        v
    }

    fn describe(sh: &Shared) -> Value {
        let c = sh.config().clone();
        let mut counters = sh.st.counters.snapshot();
        if c.direct.is_some()
            && let Some(l) = direct::link_stats(&c.iface())
        {
            for (k, n) in [
                ("rx_bytes", l.rx_bytes),
                ("tx_bytes", l.tx_bytes),
                ("rx_packets", l.rx_packets),
                ("tx_packets", l.tx_packets),
                // Of the interface, which is not what the network lost.
                ("rx_dropped", l.rx_dropped),
                ("tx_dropped", l.tx_dropped),
                ("rx_errors", l.rx_errors),
                ("tx_errors", l.tx_errors),
            ] {
                counters[k] = n.into();
            }
        }
        let info = sh.st.info();
        let method = Method::of(c.transport);
        let mut v = json!({
            "name": c.name, "role": c.role, "transport": c.transport, "enabled": c.enabled,
            "status": info, "phase": info.phase(), "counters": counters, "at": now(),
            "mode": if c.transport.is_vip() { json!(c.options.vip.tuning_profile) } else if c.direct.is_some() { json!(c.options.mode) } else { json!(c.power) },
            "display": catalog::display(c.transport), "method": method.map(|m| m.id), "legacy": method.is_none(),
            "identity": method.map(Method::identity), "security": method.map(|m| m.security),
            "encrypted": method.map(Method::encrypted), "effective": Self::effective(&c),
            "settings": c.settings().into_iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
        });
        if c.direct.is_some() {
            v["interface"] = c.iface().into();
            v["side"] = json!(c.side());
            v["engine"] = json!(c.options.forwarder);
            v["pool"] = json!(c.options.pool);
        }
        if let Some(d) = &c.direct {
            v["remote"] = json!(d.remote);
            v["address"] = json!(d.address);
            v["peer_address"] = json!(d.peer_address);
            if let Some(k) = &d.wireguard {
                v["port"] = k.port.into();
            }
        }
        if sh.temporary.is_some() {
            v["temporary"] = true.into();
        }
        v["check"] = json!(*sh.check.lock().unwrap_or_else(PoisonError::into_inner));
        v["target_host"] = json!(c.target_host());
        v["ports"] = sh.st.ports();
        if c.role == Role::Iran {
            let both = c.transport.both();
            let rules = sh.rules();
            v["rules"] = rules
                .list
                .iter()
                .map(|r| {
                    let maps = ports::parse(&r.ports, both).unwrap_or_default();
                    let mut j = json!(r);
                    j["use"] = sh.st.used(maps.iter().map(|m| (m.udp, m.listen)));
                    j
                })
                .collect();
            v["targets"] = ports::targets(&sh.targets(&c)).into();
            v["balancers"] = json!(sh.balancers().keys().collect::<Vec<_>>());
        } else {
            v["allow_ports"] = c.allowed_ports().into();
        }
        if let Some(r) = &c.reverse {
            v["port"] = r.port.into();
            v["server"] = json!(r.server);
            // Public information that lets the panel tell which two halves belong together.
            v["fingerprint"] =
                pki::decode(&r.identity.cert).map(|c| pki::encode(&pki::fingerprint(&c))).unwrap_or_default().into();
            v["peer_fingerprint"] = json!(r.peer_fingerprint);
            v["paired"] = (r.peer_fingerprint.is_some() && r.enrollment.is_none()).into();
            v["pairing_expires"] = json!(r.enrollment.as_ref().map(|e| e.expires));
        }
        v
    }

    async fn create(&self, c: Create) -> Result<Value, String> {
        catalog::creatable(c.transport)?;
        if c.operation.as_ref().is_some_and(|o| o.is_empty() || o.len() > 64) {
            return Err("invalid operation number".into());
        }
        let mut m = self.entries.lock().await;
        if let Some(o) = &c.operation
            && let Some((_, name, v)) =
                self.done().iter().find(|d| d.1.0 == *o).map(|d| (d.0, d.1.1.clone(), d.2.clone()))
            && m.contains_key(&name)
            && !c.dry
        {
            return Ok(v);
        }
        let name = match &c.name {
            Some(n) if !valid_name(n) => return Err(NAME_RULE.into()),
            Some(n) if m.contains_key(n) => return Err(format!("tunnel {n} already exists")),
            Some(n) => n.clone(),
            None => (1..1000)
                .map(|i| format!("{}-{i}", c.transport.name()))
                .find(|n| !m.contains_key(n))
                .ok_or("too many tunnels")?,
        };
        if self.broken.iter().any(|(f, _)| f.ends_with(&format!("/{name}.toml"))) {
            return Err(format!("a damaged configuration file for {name} exists; fix or remove it first"));
        }
        let mut t = Tunnel {
            schema: SCHEMA,
            name: name.clone(),
            role: c.role,
            transport: c.transport,
            enabled: !c.no_boot,
            direct: None,
            reverse: None,
            relay: Relay::default(),
            power: Power::default(),
            options: Default::default(),
        };
        if c.temporary.is_some_and(|s| !(10..=lab::MAX_TTL).contains(&s)) {
            return Err("invalid life of a temporary tunnel".into());
        }
        let temporary = c.temporary.map(|s| std::time::Instant::now() + Duration::from_secs(s));
        let mut info = if c.transport.is_direct() {
            let mut taken = Taken::default();
            let number = |o: &Tunnel| Some((o.transport, o.direct.as_ref()?.wireguard.as_ref()?.port));
            for e in m.values() {
                let o = e.sh.config();
                if let Some(d) = &o.direct {
                    taken.subnets.push(d.address);
                    if let Some(k) = d.key {
                        taken.keys.push((o.transport, d.remote, k));
                    }
                }
                taken.ports.extend(Self::used(&o));
                taken.numbers.extend(number(&o));
            }
            for (_, _, o) in self.reserved().iter() {
                if let Some(d) = &o.direct {
                    taken.subnets.push(d.address);
                }
                taken.ports.extend(Self::used(o));
                taken.numbers.extend(number(o));
            }
            let (d, i) = build_direct(&c, &taken)?;
            t.direct = Some(d);
            if let Some(p) = &c.mode {
                t.apply("mode", p)?;
            }
            // The login of a proxy belongs to the proxy, whatever comes first.
            let (late, first): (Vec<_>, Vec<_>) = c.settings.iter().partition(|(k, _)| k == "socks_auth");
            for (k, v) in first.into_iter().chain(late) {
                t.apply(k, v)?;
            }
            if let Some(f) = c.forward.as_deref().map(str::trim).filter(|f| !f.is_empty()) {
                t.apply("forward", f)?;
            }
            if let Some(a) = &c.allow_ports {
                t.apply("allow_ports", a)?;
            }
            i
        } else {
            let (r, i) = build_reverse(&c)?;
            t.reverse = Some(r);
            if let Some(p) = &c.mode {
                t.power = p.parse()?;
            }
            for (k, v) in &c.settings {
                t.apply(k, v)?;
            }
            i
        };
        t.validate()?;
        self.free(&m, &t)?;
        Self::own_sources(&t, &[])?;
        self.reserved_for_others(&t, c.operation.as_deref())?;
        if c.dry {
            info["name"] = name.into();
            info["effective"] = Self::effective(&t);
            if let Some(d) = &t.direct {
                let ep = direct::outer_endpoint(&t, d)?;
                discover::check_conflicts(&t.iface(), d.address, &d.routes)?;
                let head = t.overhead(d.key.is_some());
                info["source"] = json!(ep.local);
                info["interface"] = json!(ep.interface);
                info["tunnel_interface"] = json!(t.iface());
                let fits = ep.link_mtu.saturating_sub(head);
                let auto = if t.transport.is_vip() { fits.min(direct::VIP_MTU) } else { fits };
                info["mtu"] = json!(d.mtu.unwrap_or(auto));
                info["mtu_measured"] = false.into();
                let maps = t.mappings().unwrap_or_default();
                match t.options.forwarder {
                    _ if t.role == Role::Foreign => {}
                    Forwarder::Titan => forward::kernel::unused(t.relay.bind, &maps)?,
                    _ => drop(forward::prepare(&t, d, &Arc::new(Status::new("check")))?),
                }
            }
            // The key of a test run is not the one that will be used.
            info.as_object_mut().map(|i| i.remove("token"));
            if let Some(o) = c.operation {
                let mut r = self.reserved();
                r.retain(|x| x.1 != o);
                r.push((std::time::Instant::now() + RESERVE, o, t));
            }
            return Ok(info);
        }
        // Saved first: a crash after interface creation must not orphan it. What a crash
        // leaves of a temporary tunnel is removed at the next start.
        let mut rules = Rules::default();
        if temporary.is_none() {
            self.store.save(&t)?;
            if t.role == Role::Iran && rules.reconcile(t.forward(), t.transport.both()) {
                self.shelf.save(&name, &rules)?;
            }
        }
        let mut e = Entry { sh: Shared::new(t.clone(), self.store.clone(), rules, temporary), run: None };
        if !c.stopped
            && let Err(x) = e.start().await
        {
            e.stop(false).await;
            self.store.remove(&name)?;
            self.shelf.remove(&name);
            return Err(x);
        }
        info["name"] = name.clone().into();
        info["mtu"] = json!(e.sh.st.info().mtu);
        m.insert(name.clone(), e);
        if temporary.is_none() {
            self.remember(&m);
        }
        if let Some(o) = c.operation {
            self.reserved().retain(|x| x.1 != o);
            let mut d = self.done();
            if d.len() >= 32 {
                d.remove(0);
            }
            d.push((std::time::Instant::now(), (o, name), info.clone()));
        }
        Ok(info)
    }

    fn reserved(&self) -> MutexGuard<'_, Vec<(std::time::Instant, String, Tunnel)>> {
        let mut r = self.reserved.lock().unwrap_or_else(PoisonError::into_inner);
        r.retain(|x| x.0 > std::time::Instant::now());
        r
    }
    fn done(&self) -> MutexGuard<'_, Vec<Done>> {
        self.done.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn reserved_for_others(&self, t: &Tunnel, mine: Option<&str>) -> Result<(), String> {
        let ports = Self::used(t);
        for (_, _, o) in self.reserved().iter().filter(|x| Some(x.1.as_str()) != mine) {
            if o.name == t.name || o.iface() == t.iface() {
                return Err(format!("the name {} is being used for another new tunnel", o.name));
            }
            if let Some((_, p)) = Self::used(o).iter().find(|p| ports.contains(p)) {
                return Err(format!("port {p} is reserved for the new tunnel {}", o.name));
            }
        }
        Ok(())
    }

    /// Settings as they are applied, not as they were asked for.
    fn effective(t: &Tunnel) -> Value {
        let o = &t.options;
        let Some(d) = &t.direct else { return json!({ "mode": t.power }) };
        let mut v = json!({
            "mode": o.mode, "role": t.side(), "interface": t.iface(), "nic": o.nic, "engine": o.forwarder,
            "protocol": crate::options::protocol(t.transport), "rate_limit": d.rate_limit,
            "source": o.choose(&discover::addresses().unwrap_or_default().into_iter().map(|a| a.1).collect::<Vec<_>>(), 0)
                .unwrap_or(None).or(d.local),
        });
        if t.transport.is_plane() {
            let n = Tuning::of(t.transport, o);
            v["workers"] = n.workers.into();
            v["busy_poll_us"] = n.busy_poll_us.into();
            v["buffer"] = n.buffer.into();
            v["batch"] = n.batch.into();
            v["queue"] = n.queue.into();
        }
        if t.transport.is_vip() {
            let mut l = Vec::new();
            o.vip.settings(t.transport, &mut l);
            for (k, x) in l {
                v[k] = x.into();
            }
            v["mode"] = json!(o.vip.tuning_profile);
            v["send_buffer"] = Tuning::of(t.transport, o).send_buffer.into();
        }
        v
    }

    /// Which tunnels run now, for an engine that is restarted. After the server itself was
    /// restarted, "start with the server" decides instead.
    fn remember(&self, m: &BTreeMap<String, Entry>) {
        let running: Vec<_> =
            m.iter().filter(|(_, e)| e.run.is_some() && e.sh.temporary.is_none()).map(|(n, _)| n).collect();
        let known: Vec<_> = m.keys().collect();
        let v = json!({ "boot": boot_id(), "running": running, "known": known });
        if let Err(e) = crate::config::write(&self.running, &v.to_string()) {
            self.st.log(format!("Cannot note which tunnels run: {e}"));
        }
    }
    fn remembered(&self) -> Option<(Vec<String>, Vec<String>)> {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&self.running).ok()?).ok()?;
        let list = |k: &str| serde_json::from_value(v[k].clone()).ok();
        if v["boot"] == boot_id() { Some((list("running")?, list("known")?)) } else { None }
    }

    fn used(t: &Tunnel) -> Vec<(bool, u16)> {
        let mut v: Vec<_> = t.mappings().unwrap_or_default().iter().map(|m| (m.udp, m.listen)).collect();
        // The client of TITAN UDP and ESP takes any free port. Spoof holds its port at
        // both ends, where the forged packets arrive.
        let has = matches!(t.transport, Transport::Wireguard | Transport::VipTcp | Transport::Spoof)
            || t.side() == Side::Server;
        v.extend(
            t.direct
                .as_ref()
                .and_then(|d| d.wireguard.as_ref())
                .filter(|_| has)
                .filter(|_| t.transport.holds(true) || t.transport.holds(false))
                .map(|k| (t.transport.holds(true), k.port)),
        );
        if let Some(r) = t.reverse.as_ref().filter(|_| t.role == Role::Iran) {
            v.extend([false, true].into_iter().filter(|u| t.transport.occupies(*u)).map(|u| (u, r.port)));
        }
        v
    }
    /// Addresses that join a pool must be addresses of this server.
    fn own_sources(new: &Tunnel, old: &[IpAddr]) -> Result<(), String> {
        let fresh: Vec<_> = new.options.pool.iter().filter(|a| !old.contains(a)).collect();
        if fresh.is_empty() {
            return Ok(());
        }
        let own: Vec<IpAddr> = discover::addresses()?.into_iter().map(|a| a.1).collect();
        match fresh.into_iter().find(|a| !own.contains(a)) {
            Some(a) => Err(format!("{a} is not an address of this server; a pool holds only its own addresses")),
            None => Ok(()),
        }
    }
    /// Are the ports of `t` free of those of all tunnels that run or start with the server?
    fn free(&self, m: &BTreeMap<String, Entry>, t: &Tunnel) -> Result<(), String> {
        if t.direct.is_some() {
            let i = t.iface();
            let same = |c: &Tunnel| c.direct.is_some() && c.name != t.name && c.iface() == i;
            if let Some(e) = m.values().find(|e| same(&e.sh.config())) {
                return Err(format!("tunnel {} already has an interface named {i}", e.sh.config().name));
            }
            // Profiles without ports tell their tunnels apart by this number.
            let mark = |c: &Tunnel| c.direct.as_ref().and_then(|d| d.wireguard.as_ref()).map(|k| k.port);
            let twin = |c: &Tunnel| c.transport == t.transport && c.name != t.name && mark(c) == mark(t);
            if t.transport.numbered()
                && let Some(e) = m.values().find(|e| twin(&e.sh.config()))
            {
                return Err(format!("tunnel {} already uses number {}", e.sh.config().name, mark(t).unwrap_or(0)));
            }
        }
        self.unused(m, &Self::used(t), Some(&t.name), None)
    }
    fn unused(
        &self,
        m: &BTreeMap<String, Entry>,
        mine: &[(bool, u16)],
        tunnel: Option<&str>,
        group: Option<&str>,
    ) -> Result<(), String> {
        for (n, g) in self.groups().iter().filter(|(n, _)| Some(n.as_str()) != group) {
            if let Some(p) = g.config().ports().iter().find(|p| mine.contains(&(p.udp, p.listen))) {
                let proto = if p.udp { "UDP" } else { "TCP" };
                return Err(format!("{proto} port {} is already used by balancer {n}", p.listen));
            }
        }
        // One that is switched off holds no ports; starting it asks again.
        let holds = |e: &Entry| e.run.is_some() || e.sh.config().enabled;
        for (n, e) in m.iter().filter(|(n, e)| Some(n.as_str()) != tunnel && holds(e)) {
            let other = Self::used(&e.sh.config());
            if let Some((udp, p)) = other.iter().find(|p| mine.contains(p)) {
                return Err(format!("{} port {p} is already used by tunnel {n}", if *udp { "UDP" } else { "TCP" }));
            }
        }
        Ok(())
    }

    /// Change port forwarding rules: all of the changes or none.
    async fn change_rules(&self, name: &str, changes: &[Change], dry: bool) -> Result<Value, String> {
        let mut m = self.entries.lock().await;
        let e = m.get(name).ok_or_else(|| format!("no tunnel named {name}"))?;
        {
            let c = e.sh.config();
            if c.role != Role::Iran {
                return Err("port forwarding rules belong to the Iran half of a tunnel".into());
            }
        }
        let mut rules = e.sh.rules().clone();
        let both = e.sh.config().transport.both();
        for c in changes {
            rules.apply(c, both)?;
        }
        let forward = rules.forward();
        if dry {
            let mut t = e.sh.config().clone();
            t.apply("forward", &forward)?;
            t.validate()?;
            self.free(&m, &t)?;
            t.mappings()?;
            return Ok(json!({ "targets": ports::targets(&e.sh.targets(&t)) }));
        }
        let old = std::mem::replace(&mut *e.sh.rules(), rules.clone());
        let r = self.shelf.save(name, &rules);
        let r = match r {
            Ok(()) => self.set_in(&mut m, name, &[("forward".into(), forward)]).await,
            Err(e) => Err(e),
        };
        let e = m.get(name).ok_or("the tunnel is gone")?;
        if let Err(x) = r {
            *e.sh.rules() = old.clone();
            let _ = self.shelf.save(name, &old);
            return Err(x);
        }
        Ok(Self::describe(&e.sh))
    }

    async fn set(&self, name: &str, changes: &[(String, String)]) -> Result<Value, String> {
        let mut m = self.entries.lock().await;
        let r = self.set_in(&mut m, name, changes).await?;
        // Rules follow what was typed as a list.
        if let Some(e) = m.get(name) {
            let (f, both) = {
                let c = e.sh.config();
                ((c.role == Role::Iran).then(|| c.forward().to_string()), c.transport.both())
            };
            let changed = f.is_some_and(|f| e.sh.rules().reconcile(&f, both));
            if changed {
                let rules = e.sh.rules().clone();
                self.shelf.save(name, &rules)?;
            }
        }
        Ok(r)
    }

    async fn set_in(
        &self,
        m: &mut BTreeMap<String, Entry>,
        name: &str,
        changes: &[(String, String)],
    ) -> Result<Value, String> {
        let sh = m.get(name).ok_or_else(|| format!("no tunnel named {name}"))?.sh.clone();
        if sh.temporary.is_some() {
            return Err("a temporary tunnel cannot be changed".into());
        }
        let old = sh.config().clone();
        let mut new = old.clone();
        for (k, v) in changes {
            new.apply(k, v)?;
        }
        new.validate()?;
        if new == old {
            return Ok(json!({ "changed": false }));
        }
        self.free(m, &new)?;
        Self::own_sources(&new, &old.options.pool)?;
        let e = m.get_mut(name).ok_or("the tunnel is gone")?;
        let was_running = e.run.is_some();
        // A new rate limit alone is applied to the live interface.
        let live = old.options == new.options
            && matches!((&old.direct, &new.direct), (Some(a), Some(b)) if direct::same_but_rate(a, b));
        // So is another MTU: connections through the tunnel go on.
        let mtu = matches!((&old.direct, &new.direct), (Some(a), Some(b)) if a.mtu != b.mtu && b.mtu.is_some() && !b.mss_clamp
            && &Direct { mtu: b.mtu, ..a.clone() } == b);
        if mtu
            && old.options == new.options
            && old.relay == new.relay
            && was_running
            && let Some(d) = &new.direct
        {
            direct::remtu(&new, d, &e.sh.st)?;
            if let Err(x) = self.store.save(&new) {
                return Err(match &old.direct {
                    Some(o) if o.mtu.is_some() => direct::remtu(&old, o, &e.sh.st).err().unwrap_or(x),
                    _ => x,
                });
            }
            *e.sh.config() = new;
            return Ok(json!({ "changed": true }));
        }
        if live && old.relay == new.relay {
            if was_running && let Some(d) = &new.direct {
                direct::shape(&new, d)?;
            }
            self.store.save(&new)?;
            *e.sh.config() = new;
            e.sh.st.log("Rate limit changed");
            return Ok(json!({ "changed": true }));
        }
        // Neither do port lists: only users of a port that goes away notice.
        let ports_only = old.same_but_ports(&new);
        let server = e.sh.live();
        if ports_only && (old.role == Role::Foreign || server.is_some() || !was_running) {
            if let Some(s) = &server {
                s.reforward(&new).await?;
            }
            if let Err(x) = self.store.save(&new) {
                if let Some(s) = server {
                    s.reforward(&old).await?;
                }
                return Err(x);
            }
            e.sh.st.forget_denied();
            e.sh.allow.send_replace(allow_list(&new));
            *e.sh.config() = new;
            e.sh.st.log("Ports changed");
            return Ok(json!({ "changed": true }));
        }
        // It owns sockets of the tunnel port, which the restart below needs.
        drop(server);
        e.stop(false).await;
        e.sh.st.forget_denied();
        e.sh.allow.send_replace(allow_list(&new));
        *e.sh.config() = new.clone();
        let r = if was_running { e.start().await } else { Ok(()) };
        match r.and_then(|()| self.store.save(&e.sh.config().clone())) {
            Ok(()) => {
                e.sh.st.log("Configuration changed");
                Ok(json!({ "changed": true }))
            }
            Err(x) => {
                e.stop(false).await;
                e.sh.allow.send_replace(allow_list(&old));
                *e.sh.config() = old;
                let back = if was_running { e.start().await } else { Ok(()) };
                Err(match back {
                    Ok(()) => format!("{x}; previous configuration restored"),
                    Err(b) => format!("{x}; previous configuration restored but not running: {b}"),
                })
            }
        }
    }

    fn balancers(&self) -> Vec<Value> {
        self.groups().values().map(|g| g.describe()).collect()
    }

    async fn overview(&self) -> Result<Value, String> {
        let links = sockdiag::established().unwrap_or_default();
        let m = self.entries.lock().await;
        let tunnels: Vec<_> = m.values().map(|e| Self::with_links(&e.sh, &links)).collect();
        let (rss, ticks) = system::process(std::process::id()).unwrap_or_default();
        Ok(json!({
            "version": env!("CARGO_PKG_VERSION"), "api": API, "hekaton": crate::reverse::hekaton::VERSION, "started": self.started,
            "rss": rss, "cpu_ticks": ticks, "tunnels": tunnels, "broken": self.broken,
            "balancers": self.balancers(),
        }))
    }

    async fn shared(&self, name: &str) -> Result<Arc<Shared>, String> {
        let m = self.entries.lock().await;
        m.get(name).map(|e| e.sh.clone()).ok_or_else(|| format!("no tunnel named {name}"))
    }
    /// End what had only a limited time: temporary tunnels and test services.
    async fn expire(&self) {
        let now = std::time::Instant::now();
        let mut m = self.entries.lock().await;
        for e in m.values() {
            let over =
                e.sh.service.lock().unwrap_or_else(PoisonError::into_inner).as_ref().is_some_and(|s| s.until < now);
            if over {
                e.sh.end_lab();
            }
        }
        let old: Vec<_> =
            m.iter().filter(|(_, e)| e.sh.temporary.is_some_and(|t| t < now)).map(|(n, _)| n.clone()).collect();
        for n in old {
            if let Some(mut e) = m.remove(&n) {
                e.sh.end_lab();
                e.stop(false).await;
                self.st.log(format!("Temporary tunnel {n} expired"));
            }
        }
    }

    /// How much the TCP connections of each reverse tunnel have to send again.
    async fn watch_links(self: Arc<Self>) {
        let all: Vec<_> = {
            let m = self.entries.lock().await;
            let fit = |sh: &Shared| {
                let c = sh.config();
                sh.st.state() == State::Connected && !c.transport.is_quic() && !c.transport.is_direct()
            };
            m.values().map(|e| e.sh.clone()).filter(|sh| fit(sh)).collect()
        };
        if all.is_empty() {
            *self.ended.lock().unwrap_or_else(PoisonError::into_inner) = None;
            return;
        }
        let me = self.clone();
        let read = move || {
            let mut links = sockdiag::established()?;
            let mut ended = me.ended.lock().unwrap_or_else(PoisonError::into_inner);
            match ended.as_ref() {
                Some(e) => links.extend(e.take()),
                None => *ended = sockdiag::Ended::listen().ok(),
            }
            Ok::<_, std::io::Error>(links)
        };
        let Ok(Ok(links)) = tokio::task::spawn_blocking(read).await else { return };
        for sh in all {
            let v = Self::describe(&sh);
            let Some(port) = v["port"].as_u64() else { continue };
            let (listens, to) = (sh.config().role == Role::Iran, sh.st.info().peer.parse::<std::net::IpAddr>().ok());
            // Other programs may use the same port of another server.
            let mine = |l: &&sockdiag::Link| {
                if listens {
                    u64::from(l.local) == port
                } else {
                    u64::from(l.remote) == port && (to.is_none() || l.to == to)
                }
            };
            let percent = {
                let mut r = sh.resent.lock().unwrap_or_else(PoisonError::into_inner);
                r.look(links.iter().filter(mine), std::time::Instant::now());
                r.percent()
            };
            sh.st.resent(true, percent);
        }
    }
    /// The thorough checks that are due. Each tunnel has its own; none waits for another.
    async fn check(&self) {
        if !host::monitor::enabled(&self.state) {
            return;
        }
        let up = system::uptime();
        for e in self.entries.lock().await.values() {
            let sh = e.sh.clone();
            let fit = sh.temporary.is_none() && e.run.is_some() && sh.config().direct.is_some();
            let mut s = sh.schedule.lock().unwrap_or_else(PoisonError::into_inner);
            if fit && s.due(up) {
                drop(s);
                tokio::spawn(async move {
                    let r = Self::ping(&sh, host::monitor::COUNT).await;
                    if let Ok(r) = r {
                        *sh.check.lock().unwrap_or_else(PoisonError::into_inner) = Some(r);
                    }
                    sh.schedule.lock().unwrap_or_else(PoisonError::into_inner).done();
                });
            }
        }
    }
    async fn ping(sh: &Shared, count: u32) -> Result<host::monitor::Report, String> {
        let (d, i) = Self::inner(sh)?;
        Ok(host::monitor::ping(d.peer_address, d.address.ip, &i, count).await)
    }
    fn inner(sh: &Shared) -> Result<(Direct, String), String> {
        let c = sh.config();
        let d = c.direct.clone().ok_or("this is a reverse tunnel: there is no address of the peer inside it")?;
        Ok((d, c.iface()))
    }

    async fn pool(
        &self,
        name: &str,
        add: &str,
        remove: &[IpAddr],
        replace: &[(IpAddr, IpAddr)],
    ) -> Result<Value, String> {
        let old = self.shared(name).await?.config().options.clone();
        let chosen = old.source.checked_sub(1).and_then(|i| old.pool.get(usize::from(i))).copied();
        let mut pool = old.pool;
        for a in remove.iter().chain(replace.iter().map(|r| &r.0)) {
            if !pool.contains(a) {
                return Err(format!("{a} is not in the pool"));
            }
        }
        let new = |a: &IpAddr| replace.iter().find(|r| r.0 == *a).map_or(*a, |r| r.1);
        pool.retain(|a| !remove.contains(a));
        pool = pool.iter().map(new).collect();
        pool.extend(crate::options::parse_pool(add)?);
        // Checks the whole list, and says which address is there twice.
        let pool = crate::options::parse_pool(&crate::options::pool_text(&pool))?;
        // The choice follows its address, not its place; without the address it is open again.
        let at = chosen.map(|c| new(&c)).and_then(|c| pool.iter().position(|a| *a == c));
        let list = if pool.is_empty() { "none".into() } else { crate::options::pool_text(&pool).replace('\n', ",") };
        let source = at.map_or("none".to_string(), |i| (i + 1).to_string());
        self.set(
            name,
            &[
                ("gaming_src_idx".into(), "none".into()),
                ("ip_pool".into(), list.trim_end_matches(',').into()),
                ("gaming_src_idx".into(), source),
            ],
        )
        .await?;
        Ok(json!({ "pool": pool, "source": at.map(|i| i + 1), "choice_removed": chosen.is_some() && at.is_none() }))
    }

    async fn restart(&self, name: &str, once: bool) -> Result<Value, String> {
        let mut m = self.entries.lock().await;
        let t = m.get(name).ok_or_else(|| format!("no tunnel named {name}"))?.sh.config().clone();
        self.free(&m, &t)?;
        let e = m.get_mut(name).ok_or_else(|| format!("no tunnel named {name}"))?;
        e.stop(false).await;
        let r = e.start().await;
        if !once {
            e.sh.commit(|t| {
                t.enabled = true;
                Ok(())
            })?;
        }
        self.remember(&m);
        r.map(|()| json!({}))
    }

    async fn handle(&self, r: Request) -> Result<Value, String> {
        let find = |n: &str| format!("no tunnel named {n}");
        match r {
            Request::Version => Ok(json!({ "version": env!("CARGO_PKG_VERSION"), "api": API })),
            Request::List => {
                let m = self.entries.lock().await;
                let v: Vec<_> = m.values().map(|e| Self::describe(&e.sh)).collect();
                Ok(json!({ "tunnels": v, "broken": self.broken }))
            }
            Request::Status { name } => {
                let m = self.entries.lock().await;
                let links = sockdiag::established().unwrap_or_default();
                m.get(&name).map(|e| Self::with_links(&e.sh, &links)).ok_or_else(|| find(&name))
            }
            Request::Create { spec } => self.create(*spec).await,
            Request::Set { name, changes } => self.set(&name, &changes).await,
            Request::Rules { name, changes, dry } => self.change_rules(&name, &changes, dry).await,
            Request::Overview => self.overview().await,
            Request::Balancers => Ok(json!(self.balancers())),
            Request::Balance { spec, dry } => self.balance(spec, dry).await,
            Request::Unbalance { name } => self.unbalance(&name).await,
            Request::Probe { ask } => {
                let m = self.entries.lock().await;
                let taken: Vec<_> = m
                    .iter()
                    .flat_map(|(n, e)| Self::used(&e.sh.config()).into_iter().map(|(u, p)| (u, p, n.clone())))
                    .chain(self.groups().iter().flat_map(|(n, g)| {
                        let ports = g.config().ports();
                        ports.into_iter().map(|p| (p.udp, p.listen, n.clone())).collect::<Vec<_>>()
                    }))
                    .collect();
                let mut v = probe::answer(&ask, &taken)?;
                v["names"] = json!(m.keys().collect::<Vec<_>>());
                Ok(v)
            }
            Request::Capabilities => tokio::task::spawn_blocking(probe::capabilities).await.map_err(|e| e.to_string()),
            Request::LabServe { name, key, id, ttl } => {
                let sh = self.shared(&name).await?;
                if sh.config().role != Role::Foreign {
                    return Err("the test service runs on the foreign server".into());
                }
                if !(5..=lab::MAX_TTL).contains(&ttl) || id.len() > 100 {
                    return Err("invalid request".into());
                }
                let s = lab::Service::start(key_of(&key)?, id, Duration::from_secs(ttl)).await?;
                let port = s.port;
                *sh.service.lock().unwrap_or_else(PoisonError::into_inner) = Some(s);
                sh.lab.send_replace(Some(port));
                Ok(json!({ "port": port }))
            }
            Request::LabMeasure { name, port, key, id, plan } => {
                plan.check()?;
                let sh = self.shared(&name).await?;
                if sh.config().role != Role::Iran {
                    return Err("measurements start on the Iran server".into());
                }
                let live = sh.ready().await?;
                let key = key_of(&key)?;
                let way = live.private(port).await?;
                drop(live);
                let stop = CancellationToken::new();
                {
                    let mut m = sh.measuring.lock().unwrap_or_else(PoisonError::into_inner);
                    if m.as_ref().is_some_and(|c| !c.is_cancelled()) {
                        return Err("another measurement of this tunnel is running".into());
                    }
                    *m = Some(stop.clone());
                }
                let progress = Arc::new(lab::Progress::default());
                sh.progress.lock().unwrap_or_else(PoisonError::into_inner).clone_from(&progress);
                let r = tokio::select! {
                    r = lab::measure(way.port, &key, &id, &plan, || sh.traffic(), &progress) => r,
                    () = stop.cancelled() => Err("cancelled".into()),
                };
                stop.cancel();
                let mut v = r?;
                v["info"] = json!(sh.st.info());
                Ok(v)
            }
            Request::Users { name } => {
                let sh = self.shared(&name).await?;
                let look = || sockdiag::established().map_err(|e| format!("cannot read the connections: {e}"));
                let (t, mut looks) = (std::time::Instant::now(), vec![look()?]);
                for _ in 0..10 {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    looks.push(look()?);
                }
                let secs = t.elapsed().as_secs_f64();
                let c = sh.config().clone();
                let mut v = json!({ "role": c.role, "seconds": secs });
                if c.role == Role::Iran {
                    let open: std::collections::HashSet<u16> = sh.targets(&c).iter().map(|m| m.listen).collect();
                    v["users"] = sockdiag::held_back(&looks, secs, |l| open.contains(&l.local));
                }
                if let Some(p) = c.reverse.as_ref().filter(|_| !c.transport.is_quic()).map(|r| r.port) {
                    let listens = c.role == Role::Iran;
                    v["links"] = sockdiag::held_back(&looks, secs, |l| p == if listens { l.local } else { l.remote });
                }
                Ok(v)
            }
            Request::LabLook { name } => {
                let sh = self.shared(&name).await?;
                let p = sh.progress.lock().unwrap_or_else(PoisonError::into_inner).clone();
                Ok(p.look())
            }
            Request::LabProve { name, port, key, id } => {
                let sh = self.shared(&name).await?;
                if sh.config().role != Role::Iran {
                    return Err("this starts on the Iran server".into());
                }
                let live = sh.ready().await?;
                let way = live.private(port).await?;
                drop(live);
                lab::prove(way.port, &key_of(&key)?, &id).await?;
                Ok(json!({ "proven": true }))
            }
            Request::Pool { name, add, remove, replace } => self.pool(&name, &add, &remove, &replace).await,
            Request::Ping { name, count } => {
                if !(1..=host::monitor::COUNT).contains(&count) {
                    return Err(format!("choose 1 to {} requests", host::monitor::COUNT));
                }
                let sh = self.shared(&name).await?;
                let r = Self::ping(&sh, count).await?;
                if count == host::monitor::COUNT {
                    *sh.check.lock().unwrap_or_else(PoisonError::into_inner) = Some(r.clone());
                }
                Ok(json!(r))
            }
            Request::Iperf { name, serve, seconds, streams, udp, down } => {
                if !(1..=host::iperf::MAX_SECS).contains(&seconds) || !(1..=16).contains(&streams) {
                    return Err(format!("choose 1 to {} seconds and 1 to 16 streams", host::iperf::MAX_SECS));
                }
                let sh = self.shared(&name).await?;
                let (d, _) = Self::inner(&sh)?;
                if !serve {
                    return host::iperf::run(d.address.ip, d.peer_address, seconds, streams, udp, down).await;
                }
                let work = host::iperf::serve(d.address.ip).await?;
                let free = sh.lab.borrow().is_none();
                if free {
                    // Lets the test through where only allowed ports are open.
                    sh.lab.send_replace(Some(host::iperf::PORT));
                }
                tokio::spawn(async move {
                    work.await;
                    if sh.is_lab(host::iperf::PORT) {
                        sh.lab.send_replace(None);
                    }
                });
                Ok(json!({ "port": host::iperf::PORT, "address": d.address.ip }))
            }
            Request::System { ask } => {
                let (state, st) = (self.state.clone(), std::sync::Arc::new(Mutex::new(Vec::new())));
                let lines = st.clone();
                let r = tokio::task::spawn_blocking(move || {
                    host::answer(&ask, &state, &|l| lines.lock().unwrap_or_else(PoisonError::into_inner).push(l))
                });
                let r = r.await.map_err(|e| e.to_string())?;
                st.lock().unwrap_or_else(PoisonError::into_inner).drain(..).for_each(|l| self.st.log(l));
                r
            }
            Request::Audit => Ok(json!(self.audit.read(500))),
            Request::LabStop { name } => {
                self.shared(&name).await?.end_lab();
                Ok(json!({}))
            }
            Request::Path { name, remote } => match name {
                Some(n) => {
                    let sh = self.shared(&n).await?;
                    let c = sh.config().clone();
                    match (&c.direct, &c.reverse) {
                        (Some(d), _) => direct::path(d.remote, Some((&c, d)), &sh.st).await,
                        (None, _) => {
                            let peer = sh.st.info().peer.parse().map_err(|_| "the peer has not connected yet")?;
                            direct::path(peer, None, &sh.st).await
                        }
                    }
                }
                None => direct::path(remote.ok_or("which server?")?, None, &self.st).await,
            },
            Request::Start { name, once } => self.restart(&name, once).await,
            Request::Restart { name } => self.restart(&name, true).await,
            Request::Stop { name, once } => {
                let mut m = self.entries.lock().await;
                let e = m.get_mut(&name).ok_or_else(|| find(&name))?;
                e.stop(false).await;
                if !once {
                    e.sh.commit(|t| {
                        t.enabled = false;
                        Ok(())
                    })?;
                }
                self.remember(&m);
                Ok(json!({}))
            }
            Request::Boot { name, on } => {
                let sh = self.shared(&name).await?;
                if on {
                    let t = sh.config().clone();
                    self.free(&*self.entries.lock().await, &t)?;
                }
                sh.commit(|t| {
                    t.enabled = on;
                    Ok(())
                })?;
                Ok(json!({}))
            }
            Request::Release { operation } => {
                self.reserved().retain(|x| x.1 != operation);
                Ok(json!({}))
            }
            Request::Delete { name } => {
                let mut m = self.entries.lock().await;
                if let Some(b) =
                    self.groups().values().map(|g| g.config()).find(|c| c.members.iter().any(|x| x.tunnel == name))
                {
                    return Err(format!("balancer {} uses {name}; take it out there first", b.name));
                }
                let e = m.get_mut(&name).ok_or_else(|| find(&name))?;
                e.sh.end_lab();
                e.stop(false).await;
                if e.sh.st.state() == State::Error {
                    return Err(e.sh.st.info().message);
                }
                self.store.remove(&name)?;
                self.shelf.remove(&name);
                m.remove(&name);
                self.remember(&m);
                self.st.log(format!("Tunnel {name} deleted"));
                Ok(json!({}))
            }
            Request::Token { name } => {
                let m = self.entries.lock().await;
                let e = m.get(&name).ok_or_else(|| find(&name))?;
                let mut out = json!({});
                e.sh.commit(|t| {
                    if t.role != Role::Iran {
                        return Err("pairing tokens are created on the Iran server".into());
                    }
                    let maps = e.sh.targets(t);
                    out = new_token(t.reverse.as_mut().ok_or("direct tunnels are not paired")?, &maps)?;
                    Ok(())
                })?;
                e.sh.st.log("New pairing token created");
                Ok(out)
            }
            Request::Bench { name, seconds, .. } => {
                if !(1..=bench::MAX_SECS).contains(&seconds) {
                    return Err(format!("the measurement takes 1-{} seconds", bench::MAX_SECS));
                }
                // Do not hold the lock while measuring.
                let sh = self.entries.lock().await.get(&name).map(|e| e.sh.clone()).ok_or_else(|| find(&name))?;
                let c = sh.config().clone();
                match &c.direct {
                    Some(d) => direct::bench(d, c.transport, &c.iface()).await.map(|mut v| {
                        v["role"] = json!(c.role);
                        v
                    }),
                    None if c.role == Role::Iran => server::bench(&sh.session, c.transport, seconds).await,
                    None => Err("reverse tunnels are benchmarked from the Iran server".into()),
                }
            }
            Request::Logs { name: None } => Ok(json!(self.st.lines())),
            Request::Logs { name: Some(n) } => {
                let m = self.entries.lock().await;
                m.get(&n).map(|e| json!(e.sh.st.lines())).ok_or_else(|| find(&n))
            }
        }
    }

    async fn serve(self: Arc<Self>, s: UnixStream) {
        // Second barrier besides the socket's file mode.
        if !s.peer_cred().is_ok_and(|c| c.uid() == 0) {
            return;
        }
        let pid = s.peer_cred().ok().and_then(|c| c.pid());
        let by = pid.map(|p| system::file(format!("/proc/{p}/comm"))).unwrap_or_default();
        let (r, mut w) = s.into_split();
        let mut line = String::new();
        let read = BufReader::new(r.take(512 * 1024)).read_line(&mut line).await;
        if read.is_err() || line.is_empty() {
            return;
        }
        let res = match serde_json::from_str::<Request>(&line) {
            Ok(q) => {
                let res = self.handle(q).await;
                self.audit.note(&by, &serde_json::from_str(&line).unwrap_or_default(), &res);
                res
            }
            Err(_) => Err("invalid request".into()),
        };
        let v = match res {
            Ok(d) => json!({ "ok": true, "data": d }),
            Err(e) => json!({ "ok": false, "error": e }),
        };
        let _ = w.write_all(format!("{v}\n").as_bytes()).await;
    }
}

fn key_of(k: &Secret) -> Result<Vec<u8>, String> {
    pki::decode(&k.0).ok().filter(|k| k.len() == 32).ok_or_else(|| "invalid key".into())
}

fn notify_systemd(state: &str) {
    if let Some(p) = std::env::var_os("NOTIFY_SOCKET")
        && let Ok(s) = std::os::unix::net::UnixDatagram::unbound()
    {
        let _ = s.send_to(state.as_bytes(), p);
    }
}

pub async fn main(config: &Path, run: &Path) -> Result<(), String> {
    if !sys::is_root() {
        return Err("the engine must run as root".into());
    }
    netlink::Netlink::new().map_err(|e| format!("netlink unavailable: {e}"))?;
    let e = |p: &Path, x: std::io::Error| format!("{}: {x}", p.display());
    std::fs::create_dir_all(run).map_err(|x| e(run, x))?;
    std::fs::set_permissions(run, std::fs::Permissions::from_mode(0o700)).map_err(|x| e(run, x))?;
    let _ = forward::haproxy::RUN.set(run.to_path_buf());
    let path = run.join("control.sock");
    if UnixStream::connect(&path).await.is_ok() {
        return Err("another TITAN engine is already running".into());
    }
    let _ = std::fs::remove_file(&path);
    let engine = Arc::new(Engine::new(config)?);
    let l = UnixListener::bind(&path).map_err(|x| e(&path, x))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(|x| e(&path, x))?;
    engine.boot().await;
    notify_systemd("READY=1");

    let sig = |k| tokio::signal::unix::signal(k).map_err(|x| x.to_string());
    let mut term = sig(tokio::signal::unix::SignalKind::terminate())?;
    let mut int = sig(tokio::signal::unix::SignalKind::interrupt())?;
    let mut sweep = tokio::time::interval(Duration::from_secs(3));
    let (mut most, mut calm) = (0, 0);
    loop {
        tokio::select! {
            _ = sweep.tick() => {
                // Not here: a tunnel that stops slowly must not hold up the others.
                let e = engine.clone();
                tokio::spawn(async move {
                    e.expire().await;
                    e.check().await;
                    e.clone().watch_links().await;
                    e.open_groups();
                });
                // After many users the allocator keeps their memory. Give it back once at
                // least half of them have been gone for two rounds.
                if let Ok(m) = engine.entries.try_lock() {
                    let users = m.values().map(|e| e.sh.st.users()).sum::<u64>();
                    most = most.max(users);
                    calm = if most >= 8 && users <= most / 2 { calm + 1 } else { 0 };
                    if calm == 2 {
                        (most, calm) = (users, 0);
                        tokio::task::spawn_blocking(crate::sys::release_memory);
                    }
                }
            }
            c = l.accept() => match c {
                Ok((s, _)) => drop(tokio::spawn(engine.clone().serve(s))),
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            },
            _ = term.recv() => break,
            _ = int.recv() => break,
        }
    }
    notify_systemd("STOPPING=1");
    engine.st.log("Engine stopping; kernel tunnels stay up");
    let mut m = engine.entries.lock().await;
    engine.groups().values().for_each(|g| g.close());
    futures_util::future::join_all(m.values_mut().map(|e| e.stop(e.sh.temporary.is_none()))).await;
    let _ = std::fs::remove_file(&path);
    Ok(())
}
