//! Iran side: accepts the authenticated peer and the public user traffic.
use super::hekaton::{self, Material, lane::Lane, link::Link, wide};
use super::link::{self, BoxIo, Carrier, Datagrams, Flow, Wire, WsIo};
use super::proto::{self, Ctl, Hello, LinkRole, Open, Welcome, read_msg, write_msg};
use super::{control_loop, h2io, relay, spread, tune_user, udp};
use crate::bench::{self, Health};
use crate::config::{Power, Transport, Tunnel};
use crate::engine::{Live, Shared};
use crate::pki;
use crate::ports::Mapping;
use crate::status::{Gauge, Meter, State, now};
use bytes::Bytes;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// The same for the connected peer and for users who wait for its next link. If a slow
/// server gave up earlier, it would start the same work again and never get it done.
const PATIENT: Duration = Duration::from_secs(30);
const TIMED_OUT: &str = "handshake timed out";
const INTERRUPTED: &str = "handshake interrupted";
/// How long a new user connection waits for the peer to (re)connect.
const SESSION_GRACE: Duration = Duration::from_secs(5);
/// Handshakes at once: with the connected peer, with everyone else together, and with one
/// address among those. So nobody can keep the peer out by starting handshakes.
const MAX_HANDSHAKES: usize = 256;
const MAX_STRANGERS: usize = 128;
const MAX_ONE: u32 = 16;
const MAX_POOL: usize = 1024;
const BENCH_TIMEOUT: Duration = Duration::from_secs(60);
/// Worst-case wire bytes per benchmark payload byte: one ACK per segment, IPv6,
/// Ethernet, TLS or QUIC and framing.
const OVERHEAD: f64 = 1.15;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct Session {
    id: String,
    peer: IpAddr,
    /// Abilities of the peer, see `proto`.
    features: u32,
    ctl: mpsc::Sender<Ctl>,
    cancel: CancellationToken,
    carriers: Mutex<Vec<Arc<Carrier>>>,
    next: AtomicUsize,
    pool: Mutex<VecDeque<BoxIo>>,
    pooled: Semaphore,
    /// HEKATON: its express lane, and idle links instead of `pool`.
    lane: Option<Arc<Lane>>,
    links: Mutex<VecDeque<Link>>,
    /// Signals a new carrier.
    arrived: Notify,
}
impl Session {
    fn new(h: Hello, peer: IpAddr, lane: Option<Arc<Lane>>) -> (Arc<Self>, mpsc::Receiver<Ctl>) {
        let (ctl, rx) = mpsc::channel(64);
        let s = Self {
            id: h.session,
            peer,
            features: h.features,
            ctl,
            cancel: CancellationToken::new(),
            carriers: Mutex::default(),
            next: AtomicUsize::new(0),
            pool: Mutex::default(),
            pooled: Semaphore::new(0),
            lane,
            links: Mutex::default(),
            arrived: Notify::new(),
        };
        (Arc::new(s), rx)
    }
    /// Reserve one idle connection, asking the peer for another if there is none.
    async fn take(&self) -> io::Result<()> {
        let permit = match self.pooled.try_acquire() {
            Ok(p) => p,
            Err(_) => {
                // Every request must arrive: with many users at once the queue is full.
                let work = async { tokio::join!(self.ctl.send(Ctl::Need { n: 1 }), self.pooled.acquire()).1 };
                tokio::time::timeout(PATIENT, work)
                    .await
                    .map_err(|_| io::Error::other("no tunnel connection available"))?
                    .map_err(io::Error::other)?
            }
        };
        permit.forget();
        Ok(())
    }
    async fn pooled(&self) -> io::Result<BoxIo> {
        self.take().await?;
        lock(&self.pool).pop_front().ok_or_else(|| io::ErrorKind::NotConnected.into())
    }
    /// An idle HEKATON link: preferably the one used last that is known to be ready.
    async fn link(&self) -> io::Result<Link> {
        loop {
            self.take().await?;
            let l = {
                let mut l = lock(&self.links);
                let i = l.iter().rposition(Link::settled);
                match i {
                    Some(i) => l.remove(i),
                    None => l.pop_front(),
                }
            };
            let mut l = l.ok_or(io::ErrorKind::NotConnected)?;
            l.picked();
            if l.alive() {
                return Ok(l);
            }
        }
    }
    fn park(&self, l: Link) {
        let mut q = lock(&self.links);
        if q.len() < MAX_POOL {
            q.push_back(l);
            self.pooled.add_permits(1);
        }
    }
    /// Close links a past peak has left behind. Only this side does so: it knows that
    /// no user is on its way to them.
    async fn retire(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let mut old = Vec::new();
            {
                let mut q = lock(&self.links);
                while q.len() > hekaton::KEEP && q.front().is_some_and(|l| l.parked.elapsed() > hekaton::KEEP_MORE) {
                    let Ok(p) = self.pooled.try_acquire() else { break };
                    p.forget();
                    old.extend(q.pop_front());
                }
            }
        }
    }
    /// Open a stream to the peer. The boolean tells whether the peer's status
    /// byte is still outstanding (see `relay`).
    pub async fn open(&self, req: Open) -> io::Result<(BoxIo, Option<Flow>, bool)> {
        if let Some(lane) = &self.lane {
            let (mut req, mut flow) = (req, None);
            if let Open::Udp { flow: id, .. } = &mut req {
                let (n, f) = lane.flow(None);
                *id = n;
                flow = Some(f);
            }
            return Ok((self.link().await?.raw(req.encode()).await?, flow, true));
        }
        // Right after connecting, a multiplexed session has no link yet.
        let arrived = self.arrived.notified();
        tokio::pin!(arrived);
        arrived.as_mut().enable();
        let mut first = None;
        if lock(&self.carriers).is_empty() {
            tokio::select! {
                io = self.pooled() => first = Some(io?),
                () = arrived => {}
            }
        }
        let n = if first.is_some() {
            None
        } else {
            let c = lock(&self.carriers);
            // Datagrams need a lane whose path MTU is already discovered; those
            // too large for a lane would use its ordered stream instead.
            let best = c.iter().map(|c| c.max_datagram()).max().unwrap_or(0);
            let udp = matches!(req, Open::Udp { .. });
            let fit: Vec<_> = c.iter().filter(|c| !udp || c.max_datagram() == best).collect();
            (!fit.is_empty()).then(|| fit[self.next.fetch_add(1, Relaxed) % fit.len()].clone())
        };
        if let Some(c) = n {
            let (io, flow) = tokio::time::timeout(OPEN_TIMEOUT, c.open(req))
                .await
                .map_err(|_| io::Error::other("tunnel stream timed out"))??;
            return Ok((io, flow, true));
        }
        // A pooled connection may have died while idle; nothing has been sent
        // yet, so trying the next one is safe.
        let mut last = io::Error::from(io::ErrorKind::NotConnected);
        for _ in 0..3 {
            let mut io = match first.take() {
                Some(io) => io,
                None => self.pooled().await?,
            };
            let r = tokio::time::timeout(OPEN_TIMEOUT, async {
                io.write_all(&req.encode()).await?;
                io.flush().await?;
                io.read_u8().await
            })
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
            match r {
                Ok(proto::OPEN_OK) => return Ok((io, None, false)),
                Ok(code) => return Err(io::Error::other(proto::open_error(code))),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

pub type SessionCell = watch::Sender<Option<Arc<Session>>>;

/// Counts authentication failures per source; blocks after ten per minute.
#[derive(Default)]
struct Limiter(Mutex<HashMap<IpAddr, (u32, Instant)>>);
impl Limiter {
    fn blocked(&self, ip: IpAddr) -> bool {
        lock(&self.0).get(&ip).is_some_and(|(n, t)| *n >= 10 && t.elapsed().as_secs() < 60)
    }
    /// Returns true for the first failure in a window (worth a log line).
    fn fail(&self, ip: IpAddr) -> bool {
        let mut m = lock(&self.0);
        if m.len() >= 4096 {
            m.retain(|_, (_, t)| t.elapsed().as_secs() < 60);
            if m.len() >= 4096 {
                m.clear();
            }
        }
        let e = m.entry(ip).or_insert((0, Instant::now()));
        if e.1.elapsed().as_secs() >= 60 {
            *e = (0, Instant::now());
        }
        e.0 += 1;
        e.0 == 1
    }
}

/// Handshakes with addresses other than the peer's.
#[derive(Default)]
struct Strangers(Mutex<HashMap<IpAddr, u32>>);
struct Stranger(Arc<Strangers>, IpAddr);
impl Strangers {
    fn enter(self: &Arc<Self>, ip: IpAddr) -> Option<Stranger> {
        let mut m = lock(&self.0);
        if m.values().map(|n| *n as usize).sum::<usize>() >= MAX_STRANGERS {
            return None;
        }
        let n = m.entry(ip).or_default();
        if *n >= MAX_ONE {
            return None;
        }
        *n += 1;
        Some(Stranger(self.clone(), ip))
    }
}
impl Drop for Stranger {
    fn drop(&mut self) {
        let mut m = lock(&self.0.0);
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

/// Knows, once the tunnel runs, which certificates may finish a handshake.
#[derive(Default, Clone)]
struct Guard(Arc<OnceLock<Weak<Shared>>>);
impl Guard {
    fn known(&self) -> pki::Known {
        let me = self.clone();
        Arc::new(move |fp| {
            let Some(sh) = me.0.get().and_then(Weak::upgrade) else { return false };
            let cfg = sh.config();
            let Some(r) = cfg.reverse.as_ref() else { return false };
            r.enrollment.is_some() || r.peer_fingerprint.as_deref() == Some(pki::encode(fp).as_str())
        })
    }
}

enum Listen {
    Tcp(TcpListener),
    Quic(Vec<(quinn::Endpoint, link::PortHandle)>),
    Hekaton(TcpListener, udp::Batch),
}
pub struct Prepared {
    guard: Guard,
    listen: Listen,
    public: Vec<(Public, Mapping)>,
}
/// A public port that is bound but not served yet.
pub enum Public {
    Tcp(TcpListener),
    Udp(udp::Batch),
}
pub fn bind_public(bind: Option<IpAddr>, m: Mapping) -> Result<Public, String> {
    if m.udp {
        bind_any(bind, m.listen, udp::Batch::bind).map(Public::Udp).map_err(|e| bind_err("UDP port", m.listen, &e))
    } else {
        bind_any(bind, m.listen, tcp_listen).map(Public::Tcp).map_err(|e| bind_err("TCP port", m.listen, &e))
    }
}
/// A public port in service.
pub struct Forward {
    /// Changes without disturbing the users that are connected.
    pub target: AtomicU16,
    pub listen: u16,
    /// Ends the listener and its users.
    pub stop: CancellationToken,
}

/// The public ports of one tunnel, reverse or direct.
pub struct Board {
    bind: Option<IpAddr>,
    map: Mutex<HashMap<(bool, u16), Arc<Forward>>>,
    stop: CancellationToken,
}
impl Board {
    pub fn new(bind: Option<IpAddr>, stop: CancellationToken) -> Self {
        Self { bind, map: Mutex::default(), stop }
    }
    pub fn add(&self, m: Mapping) -> Arc<Forward> {
        let f = Arc::new(Forward { target: AtomicU16::new(m.target), listen: m.listen, stop: self.stop.child_token() });
        lock(&self.map).insert((m.udp, m.listen), f.clone());
        f
    }
    /// Change the ports while the tunnel runs. All new ports are bound before anything
    /// else happens, so a port that is taken leaves everything as it was. Users of ports
    /// that stay are not disturbed; users of removed ports are disconnected.
    pub async fn change(&self, maps: &[Mapping]) -> Result<Vec<Bound>, String> {
        let have: Vec<(bool, u16)> = lock(&self.map).keys().copied().collect();
        let mut new = Vec::new();
        for m in maps.iter().filter(|m| !have.contains(&(m.udp, m.listen))) {
            let mut l = bind_public(self.bind, *m);
            // A port released a moment ago may still be closing.
            for _ in 0..3 {
                if !matches!(&l, Err(e) if e.ends_with("already in use")) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                l = bind_public(self.bind, *m);
            }
            new.push((l?, *m));
        }
        lock(&self.map).retain(|k, f| {
            let m = maps.iter().find(|m| (m.udp, m.listen) == *k);
            match m {
                Some(m) => f.target.store(m.target, Relaxed),
                None => f.stop.cancel(),
            }
            m.is_some()
        });
        Ok(new.into_iter().map(|(l, m)| (l, self.add(m))).collect())
    }
}

/// A listener and what it serves.
pub type Bound = (Public, Arc<Forward>);

/// A port on the loopback address that leads through the tunnel to the measuring
/// service of the peer. It uses the same path as the public ports and is in no list.
pub struct Private {
    pub port: u16,
    st: Arc<crate::status::Status>,
    _stop: tokio_util::sync::DropGuard,
    /// Removes the port from another forwarding engine.
    pub undo: Option<Box<dyn FnOnce() + Send>>,
}
impl Drop for Private {
    fn drop(&mut self) {
        if let Some(f) = self.undo.take() {
            f();
        }
        self.st.forget_port(self.port);
    }
}
pub fn private(
    st: &Arc<crate::status::Status>,
    target: u16,
    stop: &CancellationToken,
) -> Result<(Private, [Bound; 2]), String> {
    let any = Some(IpAddr::from(Ipv4Addr::LOCALHOST));
    for _ in 0..20 {
        let tcp = bind_any(any, 0, tcp_listen).map_err(|e| e.to_string())?;
        let listen = tcp.local_addr().map_err(|e| e.to_string())?.port();
        let Ok(udp) = bind_any(any, listen, udp::Batch::bind) else { continue };
        let stop = stop.child_token();
        let f = || Arc::new(Forward { target: AtomicU16::new(target), listen, stop: stop.clone() });
        let both = [(Public::Tcp(tcp), f()), (Public::Udp(udp), f())];
        return Ok((Private { port: listen, st: st.clone(), _stop: stop.clone().drop_guard(), undo: None }, both));
    }
    Err("no free local port".into())
}

/// Bind, preferring a dual-stack wildcard socket.
fn bind_any<T>(addr: Option<IpAddr>, port: u16, f: impl Fn(SocketAddr) -> io::Result<T>) -> io::Result<T> {
    if let Some(a) = addr {
        return f(SocketAddr::new(a, port));
    }
    match f(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port)) {
        // IPv6 disabled on this host.
        Err(e) if matches!(e.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)) => {
            f(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port))
        }
        r => r,
    }
}
fn tcp_listen(addr: SocketAddr) -> io::Result<TcpListener> {
    let s = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM.nonblocking().cloexec(),
        Some(socket2::Protocol::TCP),
    )?;
    if addr.is_ipv6() {
        s.set_only_v6(false)?;
    }
    s.set_reuse_address(true)?;
    s.bind(&addr.into())?;
    s.listen(1024)?;
    TcpListener::from_std(s.into())
}
fn bind_err(what: &str, port: u16, e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::AddrInUse => format!("{what} {port} is already in use"),
        io::ErrorKind::PermissionDenied => format!("{what} {port}: permission denied"),
        _ => format!("{what} {port}: {e}"),
    }
}

pub fn prepare(t: &Tunnel) -> Result<Prepared, String> {
    let r = t.reverse.as_ref().ok_or("missing reverse section")?;
    let guard = Guard::default();
    let listen = if t.transport.is_quic() {
        let mut tls = pki::server_tls(&r.identity, link::alpn(t.transport), guard.known())?;
        tls.max_early_data_size = 0; // no 0-RTT, hence no replayable data
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| e.to_string())?;
        let mut sc = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        sc.transport_config(link::quic_transport(8));
        sc.max_incoming(MAX_HANDSHAKES);
        let raptor = t.transport == Transport::Raptor;
        let lanes = if raptor { std::thread::available_parallelism().map_or(1, usize::from).min(8) } else { 1 };
        // SO_REUSEPORT would let a second process of this user share the port
        // silently, so probe for conflicts with an exclusive bind first.
        bind_any(None, r.port, |a| link::quic_socket(a, false)).map_err(|e| bind_err("tunnel port", r.port, &e))?;
        let mut eps = Vec::new();
        for _ in 0..lanes {
            let s = bind_any(None, r.port, |a| link::quic_socket(a, raptor))
                .map_err(|e| bind_err("tunnel port", r.port, &e))?;
            let ep = link::server_endpoint(s, sc.clone()).map_err(|e| bind_err("tunnel port", r.port, &e))?;
            eps.push(ep);
        }
        Listen::Quic(eps)
    } else if t.transport == Transport::Hekaton {
        let e = |e| bind_err("tunnel port", r.port, &e);
        let tcp = bind_any(None, r.port, tcp_listen).map_err(e)?;
        wide::before(&tcp); // inherited by every connection
        Listen::Hekaton(tcp, bind_any(None, r.port, udp::Batch::bind).map_err(e)?)
    } else {
        let tcp = bind_any(None, r.port, tcp_listen).map_err(|e| bind_err("tunnel port", r.port, &e))?;
        wide::before(&tcp);
        Listen::Tcp(tcp)
    };
    let public = t.mappings()?.into_iter().map(|m| Ok((bind_public(r.bind, m)?, m))).collect::<Result<_, String>>()?;
    Ok(Prepared { guard, listen, public })
}

pub struct Server {
    sh: Arc<Shared>,
    transport: Transport,
    /// What the TCP links share.
    path: Arc<wide::Path>,
    /// HEKATON: the socket of the express lane.
    express: Option<Arc<udp::Batch>>,
    fec: u8,
    power: Power,
    /// Number of the next user connection with several links.
    group: AtomicU32,
    max_streams: usize,
    limiter: Limiter,
    /// Address of the last peer and when its session ended.
    left: Mutex<Option<(IpAddr, Instant)>>,
    /// Cancelled when the tunnel stops; ends every spawned task.
    stop: CancellationToken,
    tasks: TaskTracker,
    conns: Arc<Semaphore>,
    flows: Arc<Semaphore>,
    udp_idle: Duration,
    board: Board,
}

pub async fn run(t: &Tunnel, p: Prepared, sh: Arc<Shared>, cancel: &CancellationToken) -> Result<(), String> {
    let r = t.reverse.as_ref().ok_or("missing reverse section")?;
    let _ = p.guard.0.set(Arc::downgrade(&sh));
    let (links, express, eps) = match p.listen {
        Listen::Tcp(l) => (Some(l), None, vec![]),
        Listen::Hekaton(l, u) => (Some(l), Some(Arc::new(u)), vec![]),
        Listen::Quic(eps) => (None, None, eps),
    };
    let mut b = [0; 4];
    pki::random(&mut b);
    let first = u32::from_be_bytes(b);
    let stop = CancellationToken::new();
    let s = Arc::new(Server {
        board: Board::new(r.bind, stop.clone()),
        sh: sh.clone(),
        transport: t.transport,
        path: Arc::new(wide::Path::new(t.transport != Transport::Hekaton)),
        express,
        // One datagram in ten more, if a tunnel may spend much.
        fec: if t.power == Power::Max && t.transport == Transport::Raptor && r.fec == 0 { 10 } else { r.fec },
        power: t.power,
        group: AtomicU32::new(first),
        max_streams: (r.max_connections + r.max_udp_flows) as usize,
        limiter: Limiter::default(),
        left: Mutex::default(),
        stop,
        tasks: TaskTracker::new(),
        conns: Arc::new(Semaphore::new(r.max_connections as usize)),
        flows: Arc::new(Semaphore::new(r.max_udp_flows as usize)),
        udp_idle: Duration::from_secs(r.udp_idle_secs.into()),
    });
    let _guard = s.stop.clone().drop_guard();
    sh.st.set(State::Waiting, WAITING);
    let udp = p.public.iter().filter(|(_, m)| m.udp).count();
    let tcp = p.public.len() - udp;
    sh.st.log(format!("Listening on tunnel port {} ({tcp} TCP, {udp} UDP forwards)", r.port));

    let mut endpoints = Vec::new();
    if let Some(l) = links {
        let tls = pki::server_tls(&r.identity, link::alpn(t.transport), p.guard.known())?;
        s.spawn(s.clone().accept_links(l, TlsAcceptor::from(Arc::new(tls))));
    }
    for ep in eps {
        s.spawn(s.clone().accept_quic(ep.0.clone()));
        endpoints.push(ep);
    }
    if let Some(u) = s.express.clone() {
        s.spawn(s.clone().receive_lane(u));
    }
    for (l, m) in p.public {
        let f = s.board.add(m);
        s.clone().serve(l, f);
    }
    sh.set_live(Some(Live::Reverse(Arc::downgrade(&s))));
    cancel.cancelled().await;
    sh.set_live(None);
    // Graceful: tell the peer, then let active connections finish briefly.
    let session = sh.session.send_replace(None);
    if let Some(x) = session {
        let end = Instant::now() + Duration::from_secs(3);
        while sh.st.counters.tcp_active.load(Relaxed) > 0 && Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = x.ctl.try_send(Ctl::Bye);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    // Return only once every listener is closed, so a restart can bind again.
    s.stop.cancel();
    s.tasks.close();
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        s.tasks.wait().await;
        // An endpoint keeps its socket until its last connection has drained,
        // including one whose handshake was interrupted.
        endpoints.iter().for_each(|(e, _)| e.close(0u32.into(), b""));
        for (e, _) in &endpoints {
            let _ = tokio::time::timeout(Duration::from_millis(200), e.wait_idle()).await;
        }
    })
    .await;
    // A peer that vanished mid-handshake would hold the port for the QUIC idle
    // timeout, and with SO_REUSEPORT attract packets meant for the next run.
    for (_, sock) in endpoints {
        sock.release();
    }
    Ok(())
}

struct Auth {
    exporter: [u8; 32],
    peer: Option<[u8; 32]>,
    addr: SocketAddr,
}

impl Server {
    /// Spawn a task that cannot outlive the tunnel.
    fn spawn(&self, f: impl Future<Output = ()> + Send + 'static) {
        let stop = self.stop.clone();
        self.tasks.spawn(async move {
            tokio::select! { () = stop.cancelled() => {}, () = f => {} }
        });
    }

    fn serve(self: Arc<Self>, l: Public, f: Arc<Forward>) {
        let (me, stop) = (self.clone(), f.stop.clone());
        self.spawn(async move {
            tokio::select! {
                () = stop.cancelled() => {}
                () = async {
                    match l {
                        Public::Tcp(l) => me.forward_tcp(l, f).await,
                        Public::Udp(l) => me.forward_udp(Arc::new(l), f).await,
                    }
                } => {}
            }
        });
    }
    /// See `Board::change`.
    pub async fn reforward(self: Arc<Self>, maps: &[Mapping]) -> Result<(), String> {
        for (l, f) in self.board.change(maps).await? {
            self.clone().serve(l, f);
        }
        Ok(())
    }
    pub fn private(self: Arc<Self>, target: u16) -> Result<Private, String> {
        let (p, ports) = private(&self.sh.st, target, &self.stop)?;
        ports.into_iter().for_each(|(l, f)| self.clone().serve(l, f));
        Ok(p)
    }

    /// Is this the address of the peer whose session is up?
    fn connected(&self, addr: SocketAddr) -> bool {
        self.sh.session.borrow().as_ref().is_some_and(|s| s.peer == addr.ip())
    }

    /// `peer`: the handshake began while the peer at this address was connected.
    fn failed(&self, addr: SocketAddr, peer: bool, why: &str) {
        // The authenticated peer needs many handshakes at once when many users come. Some
        // of them fail if its CPU or the path is slow, and all that are under way or still
        // in the queue of the socket if it dies. That must not lock it out when it comes back.
        if peer || self.connected(addr) {
            if why != TIMED_OUT && why != INTERRUPTED {
                self.sh.st.counters.auth_failures.fetch_add(1, Relaxed);
            }
            return self.sh.log_limited(format!("Link from the peer: {why}"));
        }
        let left = lock(&self.left).is_some_and(|(ip, t)| ip == addr.ip() && t.elapsed().as_secs() < 60);
        if left && (why == TIMED_OUT || why == INTERRUPTED) {
            return;
        }
        self.sh.st.counters.auth_failures.fetch_add(1, Relaxed);
        if self.limiter.fail(addr.ip()) {
            self.sh.st.log(format!("Rejected connection from {}: {why}", addr.ip()));
        }
    }

    /// Decide whether a certificate-authenticated peer may use this tunnel.
    fn authorize(&self, a: &Auth, h: &Hello) -> Result<(), &'static str> {
        if h.version != proto::VERSION {
            return Err("incompatible TITAN version");
        }
        if h.transport != self.transport.name() {
            return Err("transport mismatch");
        }
        if h.session.is_empty() || h.session.len() > 64 {
            return Err("invalid session");
        }
        let peer = a.peer.ok_or("missing certificate")?;
        let fp = pki::encode(&peer);
        let (pinned, enroll) = {
            let cfg = self.sh.config();
            let r = cfg.reverse.as_ref().ok_or("not configured")?;
            (r.peer_fingerprint.as_deref() == Some(fp.as_str()), r.enrollment.clone())
        };
        if h.role == LinkRole::Data {
            let live = self.sh.session.borrow().as_ref().is_some_and(|s| s.id == h.session);
            return if !pinned {
                Err("not authorized")
            } else if !live {
                Err("unknown session")
            } else {
                Ok(())
            };
        }
        if pinned {
            return Ok(());
        }
        let (Some(e), Some(proof)) = (enroll, &h.proof) else { return Err("not authorized") };
        if e.expires < now() {
            return Err("pairing token expired");
        }
        let secret = pki::decode(&e.secret.0).map_err(|_| "not authorized")?;
        if !pki::check_proof(&secret, &a.exporter, &peer, proof) {
            return Err("not authorized");
        }
        // One-time: `enroll` re-checks under the lock that the token is unused.
        self.sh.enroll(&e.secret, &fp).map_err(|_| "enrollment failed")?;
        self.sh.st.log(format!("Peer enrolled from {}", a.addr.ip()));
        Ok(())
    }

    async fn greet(&self, io: &mut BoxIo, a: &Auth) -> Result<Hello, String> {
        let h: Hello = read_msg(io).await.map_err(|e| format!("handshake: {}", e.kind()))?;
        let r = self.authorize(a, &h);
        let error = r.err().unwrap_or_default().into();
        let w = Welcome { ok: r.is_ok(), error, fec: self.fec, features: proto::FEATURES, power: self.power as u8 };
        write_msg(io, &w).await.map_err(|e| format!("handshake: {}", e.kind()))?;
        match r {
            Ok(()) => Ok(h),
            // Losing the race against a session change is not an attack.
            Err("unknown session") => Err(String::new()),
            Err(e) => Err(e.into()),
        }
    }

    /// Something arrived at the tunnel port: worth knowing if no connection comes of it.
    fn knocked(&self) {
        self.sh.st.update(|i| {
            if i.state == State::Waiting && i.message == WAITING {
                i.message = format!("{WAITING}; {KNOCKED}");
            }
        });
    }

    async fn accept_links(self: Arc<Self>, l: TcpListener, tls: TlsAcceptor) {
        let (slots, others) = (Arc::new(Semaphore::new(MAX_HANDSHAKES)), Arc::new(Strangers::default()));
        loop {
            let Ok((s, addr)) = l.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            if self.limiter.blocked(addr.ip()) {
                continue;
            }
            let peer = self.connected(addr);
            let slot = if peer {
                slots.clone().try_acquire_owned().ok().map(|p| (Some(p), None))
            } else {
                others.enter(addr.ip()).map(|s| (None, Some(s)))
            };
            let Some(slot) = slot else { continue };
            self.knocked();
            let s: BoxIo = Box::new(wide::link(s, &self.path, &self.sh.st));
            let (me, tls) = (self.clone(), tls.clone());
            let limit = if peer { PATIENT } else { HANDSHAKE_TIMEOUT };
            self.spawn(async move {
                match tokio::time::timeout(limit, me.handshake(s, addr, tls)).await {
                    Err(_) => me.failed(addr, peer, TIMED_OUT),
                    Ok(Err(e)) if e.is_empty() => {}
                    Ok(Err(e)) => me.failed(addr, peer, &e),
                    Ok(Ok((io, h, m))) => {
                        drop(slot);
                        me.attach(io, h, addr, m).await;
                    }
                }
            });
        }
    }

    async fn receive_lane(self: Arc<Self>, sock: Arc<udp::Batch>) {
        loop {
            let r = sock.recv(|from, to, d| {
                let lane = self.sh.session.borrow().as_ref().and_then(|s| s.lane.clone());
                if let Some(l) = lane {
                    l.input(from, to, d);
                }
            });
            if r.await.is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }

    async fn handshake(
        &self,
        s: BoxIo,
        addr: SocketAddr,
        tls: TlsAcceptor,
    ) -> Result<(BoxIo, Hello, Option<(Material, Material)>), String> {
        let s = match tls.accept(s).into_fallible().await {
            Ok(s) => s,
            Err((e, mut s)) if e.kind() == io::ErrorKind::InvalidData => {
                // Closing with unread input would destroy the alert that tells the other end why.
                let _ = s.shutdown().await;
                let mut left = [0u8; 4096];
                let drain = async { while s.read(&mut left).await.is_ok_and(|n| n > 0) {} };
                let _ = tokio::time::timeout(Duration::from_secs(1), drain).await;
                return Err("TLS handshake failed".into());
            }
            Err(_) => return Err(INTERRUPTED.into()),
        };
        let c = s.get_ref().1;
        let auth = Auth {
            exporter: c
                .export_keying_material([0; 32], pki::EXPORTER_LABEL, None)
                .map_err(|_| "TLS exporter failed")?,
            peer: c.peer_certificates().and_then(|c| c.first()).map(|c| pki::fingerprint(c)),
            addr,
        };
        // Which of the two applies is known after the greeting.
        let material = |control| {
            Material::new(control, |l, x| {
                c.export_keying_material([0; 32], l, Some(x)).map_err(|_| "TLS exporter failed".to_string())
            })
        };
        let hek = self.transport == Transport::Hekaton;
        let material = hek.then(|| Ok::<_, String>((material(true)?, material(false)?))).transpose()?;
        let mut s = s;
        if self.transport == Transport::Httpup {
            h2io::upgrade(&mut s, false, "").await.map_err(|_| "HTTP upgrade failed")?;
        }
        let mut io: BoxIo = if matches!(self.transport, Transport::Wss | Transport::Wsspool) {
            let ws = tokio_tungstenite::accept_async_with_config(s, Some(link::ws_config()))
                .await
                .map_err(|_| "WebSocket upgrade failed")?;
            Box::new(WsIo::new(ws, self.transport.pooled()))
        } else {
            Box::new(s)
        };
        let h = self.greet(&mut io, &auth).await?;
        Ok((io, h, material))
    }

    fn current(&self, id: &str) -> Option<Arc<Session>> {
        self.sh.session.borrow().clone().filter(|s| s.id == id)
    }

    async fn attach(self: Arc<Self>, io: BoxIo, h: Hello, addr: SocketAddr, m: Option<(Material, Material)>) {
        if h.role == LinkRole::Control {
            let (Some((Material::Control(x), _)), Some(sock)) = (m, self.express.clone()) else {
                return self.session(io, h, addr, None, None).await;
            };
            let (lane, out) = Lane::new(&x, None, addr.ip(), self.path.clone(), self.sh.st.clone());
            let run = lane.clone().run(out, sock);
            tokio::select! {
                () = self.session(io, h, addr, None, Some(lane)) => {}
                () = run => {}
            }
            return;
        }
        let Some(s) = self.current(&h.session) else { return };
        if let (Some(lane), Some((_, Material::Data(id)))) = (&s.lane, m) {
            return s.park(Link::new(io, id, lane.clone()));
        }
        if self.transport.pooled() {
            let mut p = lock(&s.pool);
            if p.len() < MAX_POOL {
                p.push_back(io);
                s.pooled.add_permits(1);
            }
            return;
        }
        let (in_tx, _in_rx) = mpsc::channel(1); // the peer never opens streams
        let cancel = s.cancel.clone();
        if let grpc @ (Transport::H2 | Transport::Grpc) = self.transport {
            let (tx, driver) = h2io::opener(io, grpc == Transport::Grpc);
            let alive = async {
                tokio::select! { _ = driver => {}, () = cancel.cancelled() => {} }
            };
            return self.carry(&s, Carrier::Mux(tx), alive).await;
        }
        let (tx, driver) = link::mux(io, true, self.max_streams, in_tx);
        let alive = async {
            tokio::select! { _ = driver => {}, () = cancel.cancelled() => {} }
        };
        self.carry(&s, Carrier::Mux(tx), alive).await;
    }

    /// Offer a carrier to the session for as long as `alive` runs.
    async fn carry(&self, s: &Arc<Session>, c: Carrier, alive: impl Future<Output = ()>) {
        let c = Arc::new(c);
        lock(&s.carriers).push(c.clone());
        s.arrived.notify_waiters();
        alive.await;
        lock(&s.carriers).retain(|x| !Arc::ptr_eq(x, &c));
    }

    /// Own the control channel; the session exists exactly as long as this runs.
    async fn session(
        &self,
        io: BoxIo,
        h: Hello,
        addr: SocketAddr,
        first: Option<Arc<Carrier>>,
        lane: Option<Arc<Lane>>,
    ) {
        let (s, rx) = Session::new(h, addr.ip(), lane);
        let quic = first.clone();
        let activity = move || quic.as_ref().and_then(|c| c.wire()).map_or(0, |w| w.received);
        lock(&s.carriers).extend(first);
        let st = &self.sh.st;
        if let Some(old) = self.sh.session.send_replace(Some(s.clone())) {
            old.cancel.cancel();
            st.log("Peer reconnected; previous session replaced");
        }
        st.update(|i| i.peer = addr.ip().to_canonical().to_string());
        if st.info().message == "peer lost" {
            st.counters.reconnects.fetch_add(1, Relaxed);
        }
        st.set(State::Connected, "");
        if s.lane.is_some() {
            st.update(|i| i.controller = Some(self.path.controller()));
        }
        let why = tokio::select! {
            w = control_loop(io, rx, st, |_| {}, activity) => w,
            () = s.cancel.cancelled() => "replaced".into(),
            () = s.retire(), if s.lane.is_some() => String::new(),
        };
        s.cancel.cancel();
        *lock(&self.left) = Some((s.peer, Instant::now()));
        let mine = self.sh.session.send_if_modified(|c| {
            let mine = c.as_ref().is_some_and(|c| Arc::ptr_eq(c, &s));
            if mine {
                *c = None;
            }
            mine
        });
        if mine {
            st.log(format!("Session ended: {why}"));
            st.set(State::Disconnected, "peer lost");
        }
    }

    async fn accept_quic(self: Arc<Self>, ep: quinn::Endpoint) {
        while let Some(inc) = ep.accept().await {
            let addr = inc.remote_address();
            if self.limiter.blocked(addr.ip()) {
                inc.ignore();
                continue;
            }
            // Under load, make clients prove their address before spending CPU.
            if !inc.remote_address_validated() && ep.open_connections() > 64 {
                let _ = inc.retry();
                continue;
            }
            self.knocked();
            let (me, peer) = (self.clone(), self.connected(addr));
            self.spawn(async move {
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, me.quic_handshake(inc, addr)).await {
                    Err(_) => me.failed(addr, peer, TIMED_OUT),
                    Ok(Err(e)) if e.is_empty() => {}
                    Ok(Err(e)) => me.failed(addr, peer, &e),
                    Ok(Ok((conn, io, h))) => me.quic_link(conn, io, h, addr).await,
                }
            });
        }
    }

    async fn quic_handshake(
        &self,
        inc: quinn::Incoming,
        addr: SocketAddr,
    ) -> Result<(quinn::Connection, BoxIo, Hello), String> {
        let conn = inc.await.map_err(|_| "QUIC handshake failed")?;
        let mut exporter = [0; 32];
        conn.export_keying_material(&mut exporter, pki::EXPORTER_LABEL, b"").map_err(|_| "TLS exporter failed")?;
        let peer = conn
            .peer_identity()
            .and_then(|i| i.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>().ok())
            .and_then(|c| c.first().map(|c| pki::fingerprint(c)));
        let (tx, rx) = conn.accept_bi().await.map_err(|_| "handshake aborted")?;
        let _ = tx.set_priority(link::CONTROL_PRIORITY);
        let mut io: BoxIo = Box::new(tokio::io::join(rx, tx));
        match self.greet(&mut io, &Auth { exporter, peer, addr }).await {
            Ok(h) => Ok((conn, io, h)),
            Err(e) => {
                // Give the reason a chance to arrive before closing.
                let _ = io.shutdown().await;
                let _ = tokio::time::timeout(Duration::from_secs(1), conn.closed()).await;
                conn.close(1u32.into(), b"");
                Err(e)
            }
        }
    }

    async fn quic_link(&self, conn: quinn::Connection, io: BoxIo, h: Hello, addr: SocketAddr) {
        let dg = Datagrams::new(conn.clone(), self.fec, h.features, self.sh.st.clone());
        let datagrams = dg.clone().run();
        let carrier = Carrier::Quic { conn: conn.clone(), dg };
        if h.role == LinkRole::Control {
            tokio::select! {
                () = self.session(io, h, addr, Some(Arc::new(carrier)), None) => {}
                () = datagrams => {}
            }
        } else if let Some(s) = self.current(&h.session) {
            let cancel = s.cancel.clone();
            self.carry(&s, carrier, async {
                tokio::select! { () = datagrams => {}, () = cancel.cancelled() => {} }
            })
            .await;
        }
        conn.close(0u32.into(), b"");
    }

    async fn wait_session(&self) -> Option<Arc<Session>> {
        let mut rx = self.sh.session.subscribe();
        let r = tokio::time::timeout(SESSION_GRACE, rx.wait_for(Option::is_some)).await;
        r.ok()?.ok()?.clone()
    }

    async fn forward_tcp(self: Arc<Self>, l: TcpListener, f: Arc<Forward>) {
        loop {
            // Permit first: at the limit, new users queue in the kernel backlog.
            let Ok(permit) = self.conns.clone().acquire_owned().await else { return };
            let Ok((sock, _)) = l.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            tune_user(&sock);
            let (me, f) = (self.clone(), f.clone());
            self.spawn(async move {
                let _permit = permit;
                let user = me.tcp_user(sock, &f);
                tokio::select! { () = f.stop.cancelled() => {}, () = user => {} }
            });
        }
    }

    async fn tcp_user(self: &Arc<Self>, sock: tokio::net::TcpStream, f: &Forward) {
        let (me, port) = (self, f.target.load(Relaxed));
        let st = &Meter::port(&me.sh.st, false, f.listen);
        let _g = Gauge::new(&st.counters.tcp_active);
        let Some(s) = me.wait_session().await else { return };
        if me.power.links() > 1 && s.features & proto::SPREAD != 0 {
            let r = me.spread(sock, port, s, st).await;
            return me.sh.judge((false, f.listen), port, r);
        }
        if s.lane.is_some() {
            let link = s.link().await;
            let home: Weak<Session> = Arc::downgrade(&s);
            drop(s); // as below
            let r = match link {
                Ok(l) => l.carry(sock, &Open::Tcp { port }.encode(), None, st).await,
                Err(e) => Err(e),
            };
            let r = r.map(|l| {
                if let Some(s) = home.upgrade() {
                    s.park(l);
                }
            });
            return me.sh.judge((false, f.listen), port, r);
        }
        let opened = s.open(Open::Tcp { port }).await;
        drop(s); // do not keep a dead session alive
        match opened {
            Ok((io, _, status_first)) => {
                let r = relay(sock, io, st, status_first).await;
                me.sh.judge((false, f.listen), port, r);
            }
            Err(e) => me.sh.judge((false, f.listen), port, Err(e)),
        }
    }

    /// A user a balancer hands over. It counts like a user of the tunnel's own ports, and
    /// the tunnel does not end before it.
    pub async fn guest_tcp(self: Arc<Self>, sock: tokio::net::TcpStream, f: &Forward) {
        let _known = self.tasks.token();
        let Ok(_permit) = self.conns.acquire().await else { return };
        tokio::select! { () = self.stop.cancelled() => {}, () = self.tcp_user(sock, f) => {} }
    }
    pub async fn guest_udp(
        self: Arc<Self>,
        rx: mpsc::Receiver<Bytes>,
        l: &udp::Batch,
        src: SocketAddr,
        dst: Option<IpAddr>,
        f: &Forward,
    ) {
        let _known = self.tasks.token();
        let Ok(_permit) = self.flows.try_acquire() else {
            self.sh.st.counters.udp_dropped.fetch_add(1, Relaxed);
            return;
        };
        tokio::select! { () = self.stop.cancelled() => {}, () = self.udp_user(rx, l, src, dst, f) => {} }
    }
    async fn udp_user(
        &self,
        rx: mpsc::Receiver<Bytes>,
        l: &udp::Batch,
        src: SocketAddr,
        dst: Option<IpAddr>,
        f: &Forward,
    ) {
        let port = f.target.load(Relaxed);
        let st = &Meter::port(&self.sh.st, true, f.listen);
        let _g = Gauge::new(&st.counters.udp_active);
        let Some(x) = self.wait_session().await else { return };
        let opened = x.open(Open::Udp { port, flow: 0 }).await;
        drop(x);
        match opened {
            Ok((io, flow, unconfirmed)) => {
                let r = udp::relay(io, flow, !unconfirmed, rx, l, src, dst, st, self.udp_idle).await;
                self.sh.judge((true, f.listen), port, r);
            }
            Err(e) => self.sh.log_limited(format!("UDP port {port}: {e}")),
        }
    }

    /// A user connection that gets more links once it carries much.
    async fn spread(&self, sock: tokio::net::TcpStream, port: u16, s: Arc<Session>, st: &Meter) -> io::Result<()> {
        let group = self.group.fetch_add(1, Relaxed);
        let (first, _, status) = s.open(Open::Spread { port, group }).await?;
        let home = Arc::downgrade(&s);
        drop(s); // do not keep a dead session alive
        let (tx, rx) = mpsc::channel(proto::MOST_LINKS);
        let bulk = Notify::new();
        let helpers = async {
            bulk.notified().await;
            let (home, to) = (&home, &tx);
            let join = || async move {
                let s = home.upgrade()?;
                let (mut io, _, status) = s.open(Open::Join { group }).await.ok()?;
                drop(s);
                if status && io.read_u8().await.ok()? != proto::OPEN_OK {
                    return None;
                }
                to.send(io).await.ok()
            };
            futures_util::future::join_all((1..self.power.links()).map(|_| join())).await;
            drop(tx); // no further link will come
            std::future::pending::<()>().await;
        };
        tokio::select! {
            r = spread::run(sock, first, spread::End::Entry { status }, rx, &bulk, st) => r,
            () = helpers => Ok(()),
        }
    }

    async fn forward_udp(self: Arc<Self>, l: Arc<udp::Batch>, f: Arc<Forward>) {
        type Key = (SocketAddr, Option<IpAddr>);
        let mut flows: HashMap<Key, mpsc::Sender<Bytes>> = HashMap::new();
        let mut sweep = Instant::now();
        loop {
            let me = &self;
            let res = l.recv(|src, dst, data| {
                let Some(rx) = udp::route(&mut flows, (src, dst), data, &me.sh.st.counters.udp_dropped) else { return };
                let Ok(permit) = me.flows.clone().try_acquire_owned() else {
                    me.sh.st.counters.udp_dropped.fetch_add(1, Relaxed);
                    return;
                };
                let (s, l, f) = (me.clone(), l.clone(), f.clone());
                me.spawn(async move {
                    let _permit = permit;
                    let user = s.udp_user(rx, &l, src, dst, &f);
                    tokio::select! { () = f.stop.cancelled() => {}, () = user => {} }
                });
            });
            if res.await.is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if sweep.elapsed().as_secs() >= 10 {
                flows.retain(|_, tx| !tx.is_closed());
                sweep = Instant::now();
            }
        }
    }
}

const WAITING: &str = "waiting for peer";
/// Part of the message of a tunnel whose peer has begun a handshake.
pub const KNOCKED: &str = "a peer has begun to connect";

/// Bytes used by a benchmark, as far as this server knows.
struct Usage<'a> {
    s: &'a Session,
    quic: bool,
    own: Wire,
    peer: (u64, u64),
    retransmitted: u64,
}
impl<'a> Usage<'a> {
    fn wire(s: &Session) -> Wire {
        let mut sum = Wire::default();
        lock(&s.carriers).iter().filter_map(|c| c.wire()).for_each(|w| sum.add(w));
        sum
    }
    /// The peer's counters: packets it sent and the network lost are not visible here.
    async fn ask(s: &Session) -> io::Result<(u64, u64)> {
        let (mut io, _, unconfirmed) = s.open(Open::BenchStats).await?;
        if unconfirmed {
            io.read_u8().await?;
        }
        Ok((io.read_u64().await?, io.read_u64().await?))
    }
    async fn start(s: &'a Session, quic: bool) -> io::Result<Self> {
        let peer = Self::ask(s).await?;
        Ok(Self { s, quic, own: Self::wire(s), peer, retransmitted: bench::tcp_retransmitted() })
    }
    /// Bytes this server had to send again since the start.
    fn lost(&self) -> u64 {
        if self.quic {
            Self::wire(self.s).lost.saturating_sub(self.own.lost)
        } else {
            bench::tcp_retransmitted().saturating_sub(self.retransmitted)
        }
    }
    /// Bytes on the wire and retransmitted bytes, both servers together. TLS over
    /// TCP is not counted but calculated, with a worst-case overhead.
    async fn total(&self, payload: u64) -> io::Result<(u64, u64)> {
        let peer = Self::ask(self.s).await?;
        let lost = self.lost() + peer.1.saturating_sub(self.peer.1);
        let wire = if self.quic {
            Self::wire(self.s).sent.saturating_sub(self.own.sent) + peer.0.saturating_sub(self.peer.0)
        } else {
            ((payload + lost) as f64 * OVERHEAD) as u64
        };
        Ok((wire, lost))
    }
}

/// Throughput and latency through the live tunnel, measured against the peer's
/// built-in sink/source (no target service involved). `seconds` is the measured time of each
/// direction, after its warm-up.
pub async fn bench(cell: &SessionCell, t: Transport, seconds: u32) -> Result<serde_json::Value, String> {
    // Two tests at once would disturb each other.
    static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = ONE.try_lock().map_err(|_| "another benchmark is running")?;
    let s = cell.borrow().clone().ok_or("peer is not connected")?;
    let e = |e: io::Error| format!("benchmark failed: {e}");
    if s.features & proto::BENCH_LIVE == 0 {
        return Err("the foreign server runs an older version whose benchmark mixes warm-up and measurement; \
                    update TITAN there first (nothing was transferred)"
            .into());
    }
    let before = Health::read(&[]);
    let usage = Usage::start(&s, t.is_quic()).await.map_err(e)?;
    let mut lat = Vec::new();
    const PROBES: usize = 20;
    for _ in 0..PROBES {
        lat.push(probe(&s).await.map_err(e)?);
    }
    let mut v = crate::direct::latency_summary(&lat, PROBES);
    let rtt = v["rtt_p50_ms"].as_f64().unwrap_or(0.0) / 1e3;
    let late = "benchmark timed out";
    let patience = BENCH_TIMEOUT + Duration::from_secs(u64::from(seconds));
    for (k, upload) in [("to_foreign", true), ("from_foreign", false)] {
        let run = Phase { s: &s, usage: &usage, upload, rtt, seconds: f64::from(seconds) };
        let r = tokio::time::timeout(patience, run.run()).await.map_err(|_| late)?.map_err(e)?;
        v["payload_bytes"] = (r["bytes"].as_u64().unwrap_or(0) + v["payload_bytes"].as_u64().unwrap_or(0)).into();
        v[format!("{k}_mbps")] = r["mbps"].clone();
        v[format!("{k}_steady")] = r["steady"].clone();
        v[k] = r;
    }
    let (wire, lost) = usage.total(v["payload_bytes"].as_u64().unwrap_or(0)).await.map_err(e)?;
    v["streams"] = STREAMS.into();
    // QUIC counts its packets on both servers; TLS over TCP is a worst-case calculation.
    v["wire_measured"] = t.is_quic().into();
    v["wire_bytes"] = wire.into();
    v["retransmitted_bytes"] = lost.into();
    v["engine_rss"] = crate::system::process(std::process::id()).map(|p| p.0).into();
    v["health"] = before.delta(&Health::read(&[]));
    Ok(v)
}

/// Parallel streams of a benchmark.
const STREAMS: u64 = 4;

/// One round trip through the tunnel, up to the peer's answer, in milliseconds.
async fn probe(s: &Session) -> io::Result<f64> {
    let t = Instant::now();
    let (mut io, _, unconfirmed) = s.open(Open::BenchSink { kib: 1 }).await?;
    if unconfirmed {
        io.read_u8().await?;
    }
    Ok(t.elapsed().as_secs_f64() * 1e3)
}

/// One direction of a benchmark: a warm-up until the rate levels off, then the
/// measurement. Only bytes the receiver has confirmed count.
struct Phase<'a> {
    s: &'a Arc<Session>,
    usage: &'a Usage<'a>,
    upload: bool,
    rtt: f64,
    seconds: f64,
}
impl Phase<'_> {
    async fn stream(&self, got: &AtomicU64, stop: &CancellationToken) -> io::Result<()> {
        let kib = proto::ENDLESS;
        let req = if self.upload { Open::BenchTake { kib } } else { Open::BenchGive { kib } };
        let (mut io, _, unconfirmed) = self.s.open(req).await?;
        if unconfirmed {
            io.read_u8().await?;
        }
        let (mut r, mut w) = tokio::io::split(io);
        let mut buf = vec![0u8; 64 * 1024];
        if self.upload {
            let send = async {
                let mut turn = 0u32;
                while !stop.is_cancelled() {
                    // Otherwise the confirmations wait for a pause of the sender.
                    turn += 1;
                    if turn.is_multiple_of(crate::lab::TURN) {
                        tokio::task::yield_now().await;
                    }
                    w.write_all(&buf).await?;
                }
                w.shutdown().await
            };
            let watch = async {
                let mut last = 0;
                loop {
                    match r.read_u64().await {
                        Ok(n) => {
                            got.fetch_add(n.saturating_sub(last), Relaxed);
                            last = n;
                        }
                        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                        Err(e) => return Err(e),
                    }
                }
            };
            tokio::try_join!(send, watch).map(drop)
        } else {
            let mut told = false;
            loop {
                tokio::select! {
                    n = r.read(&mut buf) => match n? {
                        0 => return Ok(()),
                        n => { got.fetch_add(n as u64, Relaxed); }
                    },
                    () = stop.cancelled(), if !told => {
                        told = true;
                        w.write_all(&[1]).await?;
                        w.flush().await?;
                    }
                }
            }
        }
    }

    async fn run(&self) -> io::Result<serde_json::Value> {
        const STEP: f64 = 0.1;
        let (got, stop) = (AtomicU64::new(0), CancellationToken::new());
        let base = self.usage.total(0).await?.1;
        let one = || self.stream(&got, &stop);
        let start = Instant::now();
        let mut seen: Vec<(f64, u64)> = vec![(0.0, 0)];
        let (mut lat, mut warm, mut end) = (Vec::new(), None, "the foreign server ended the transfer");
        let watch = async {
            loop {
                tokio::time::sleep(Duration::from_secs_f64(STEP)).await;
                let t = start.elapsed().as_secs_f64();
                seen.push((t, got.load(Relaxed)));
                if warm.is_none() {
                    warm = level(&seen, self.rtt).then_some(seen.len() - 1);
                    if t > WARM_UP {
                        warm = Some(seen.len() - 1);
                    }
                }
                if !stop.is_cancelled() && warm.is_some_and(|w| t - seen[w].0 >= self.seconds) {
                    end = "measurement time reached";
                    stop.cancel();
                }
            }
        };
        let probes = async {
            loop {
                tokio::time::sleep(Duration::from_millis(200)).await;
                if let Ok(ms) = probe(self.s).await {
                    lat.push(ms);
                }
            }
        };
        tokio::select! {
            r = async { tokio::try_join!(one(), one(), one(), one()) } => { r?; }
            () = watch => {}
            () = probes => {}
        }
        let total = got.load(Relaxed);
        let lost = self.usage.total(0).await?.1.saturating_sub(base);
        // The last samples belong to the time in which the streams end.
        let done = total as f64 * 0.995;
        let last = seen.iter().position(|(_, n)| *n as f64 >= done).unwrap_or(seen.len() - 1);
        let rate = |a: usize, b: usize| {
            let ((t0, n0), (t1, n1)) = (seen[a], seen[b]);
            if t1 > t0 { (n1 - n0) as f64 * 8.0 / (t1 - t0) / 1e6 } else { 0.0 }
        };
        // Confirmed data of a very short test may all arrive after the last sample.
        let whole = total as f64 * 8.0 / start.elapsed().as_secs_f64().max(1e-3) / 1e6;
        let from = warm.filter(|w| *w < last && seen[last].0 - seen[*w].0 >= 1.0);
        let window = |secs: f64| {
            let n = (secs / STEP).round() as usize;
            (n..=last).map(|i| rate(i - n, i)).fold(0.0, f64::max)
        };
        let measured = from.map_or(0.0, |w| seen[last].0 - seen[w].0);
        let mbps = from.map_or(whole, |w| rate(w, last));
        let mut v = serde_json::json!({
            "bytes": total, "mbps": mbps, "steady": from.is_some(),
            "warm_up_seconds": from.map_or(seen[last].0, |w| seen[w].0), "measured_seconds": measured,
            "peak_mbps": window(1.0).max(mbps),
            // Only a longer steady phase says anything about sustained speed.
            "sustained_mbps": (measured >= 5.0).then_some(mbps),
            "retransmitted_bytes": lost, "retransmit_percent": 100.0 * lost as f64 / (total + lost).max(1) as f64,
            "ended": if from.is_none() { "the transfer ended before the speed levelled off" } else { end },
        });
        v["loaded"] =
            if lat.is_empty() { serde_json::Value::Null } else { crate::direct::latency_summary(&lat, lat.len()) };
        Ok(v)
    }
}
/// Longest warm-up in seconds.
const WARM_UP: f64 = 12.0;

/// Has the rate stopped growing? The last half second (or four round trips) must not be
/// more than a twentieth faster than the one before, nor half as fast as the best.
fn level(seen: &[(f64, u64)], rtt: f64) -> bool {
    let n = ((4.0 * rtt / 0.1).ceil() as usize).max(5);
    let Some(i) = (seen.len() - 1).checked_sub(3 * n) else { return false };
    let rate = |a: usize| (seen[a + n].1 - seen[a].1) as f64 / (seen[a + n].0 - seen[a].0);
    let (a, b, c) = (rate(i), rate(i + n), rate(i + 2 * n));
    a > 0.0 && b <= a * 1.05 && c <= b * 1.05 || (b > 0.0 && c > 0.0 && (c / b - 1.0).abs() < 0.03 && a > b * 0.9)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_address_cannot_take_all_handshakes() {
        let s = Arc::new(Strangers::default());
        let ip = |n: u8| IpAddr::from([10, 0, 0, n]);
        let mine: Vec<_> = std::iter::from_fn(|| s.enter(ip(1))).collect();
        assert_eq!(mine.len(), MAX_ONE as usize);
        let rest: Vec<_> = (2..100).flat_map(|n| std::iter::from_fn(|| s.enter(ip(n))).collect::<Vec<_>>()).collect();
        assert_eq!(mine.len() + rest.len(), MAX_STRANGERS);
        drop((mine, rest));
        assert!(lock(&s.0).is_empty() && s.enter(ip(1)).is_some());
    }
}
