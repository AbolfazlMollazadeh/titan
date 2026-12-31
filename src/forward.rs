//! Port forwarding through direct tunnels.
//!
//! GRE and its relatives connect two networks; they know nothing about ports. The Iran
//! server therefore listens on the public ports itself and hands every user over to a
//! gateway on the foreign server: one port on the tunnel's inner address, bound to the
//! tunnel's interface on both ends, so this traffic cannot take any other way. The
//! gateway answers only the peer, connects only to ports its administrator allows, and
//! says why it does not. Services that listen on the loopback address work as well.
//!
//! TCP: 4 bytes (`T1`, target port), then data. The first byte back is the result.
//! UDP: every datagram to the gateway starts with the target port (2 bytes), every
//! datagram from it with a result (1 byte).
//!
//! `T2` instead of `T1` asks for a proof that data passes in both directions, see `prove`.
//!
//! The Iran side can leave the users to the kernel (`kernel`) or to HAProxy (`haproxy`)
//! instead. The gateway still runs then: for the proof, for balancers and for tests.
pub mod haproxy;
pub mod kernel;

use crate::config::{Direct, Role, Tunnel};
use crate::engine::{Live, Shared};
use crate::options::{Forwarder, Profile, TuningProfile};
use crate::ports::Mapping;
use crate::reverse::hekaton::wide;
use crate::reverse::proto;
use crate::reverse::server::{Board, Forward, Private, Public, bind_public, private};
use crate::reverse::{relay, tune, tune_user, udp};
use crate::status::{Gauge, Meter, State};
use bytes::{BufMut, Bytes, BytesMut};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Port of the gateway on the inner address of the foreign server, TCP and UDP.
const GATE: u16 = 5298;
/// The port of it inside a tunnel: that of the health checks, where it can be chosen.
pub fn gate(t: &Tunnel) -> u16 {
    if t.transport.is_vip() { t.options.vip.health_port } else { GATE }
}
const MAGIC: [u8; 2] = *b"T1";
const PROOF: [u8; 2] = *b"T2";
/// More than any packet, so that full-size ones are needed.
const LONG: usize = 16 * 1024;
const MAX_TCP: usize = 20_000;
const MAX_UDP: usize = 4096;
const UDP_IDLE: Duration = Duration::from_secs(60);
const CONNECT: Duration = Duration::from_secs(10);

/// What both ends know about the way through the tunnel.
struct Way {
    device: String,
    own: IpAddr,
    peer: IpAddr,
    /// Buffer of a datagram socket, and the place in this server's output queues.
    gate: u16,
    buffer: i32,
    priority: i32,
}
impl Way {
    fn new(t: &Tunnel, d: &Direct) -> Self {
        let gaming = t.options.mode == Profile::Gaming || t.options.vip.tuning_profile == TuningProfile::Latency;
        let (buffer, priority) = if gaming { (512 << 10, 6) } else { (2 << 20, 0) };
        Self { device: t.iface(), own: d.address.ip, peer: d.peer_address, gate: gate(t), buffer, priority }
    }
    /// A datagram socket that can only use the tunnel.
    fn udp(&self, port: u16) -> io::Result<udp::Batch> {
        let a = SocketAddr::new(self.own, port);
        let s = socket2::Socket::new(socket2::Domain::for_address(a), socket2::Type::DGRAM.cloexec(), None)?;
        s.bind_device(Some(self.device.as_bytes()))?;
        crate::sys::grow_buffers(&s, self.buffer);
        crate::sys::priority(&s, self.priority);
        s.bind(&a.into())?;
        udp::Batch::new(s.into())
    }
    fn tcp(&self, port: u16) -> io::Result<TcpSocket> {
        let s = if self.own.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        s.bind_device(Some(self.device.as_bytes()))?;
        crate::sys::priority(&s, self.priority);
        s.set_reuseaddr(true)?;
        s.bind(SocketAddr::new(self.own, port))?;
        Ok(s)
    }
}

/// Tasks of one end; none of them outlives it.
struct Pool {
    stop: CancellationToken,
    tasks: TaskTracker,
    conns: Arc<Semaphore>,
    flows: Arc<Semaphore>,
}
impl Pool {
    fn new() -> Self {
        Self {
            stop: CancellationToken::new(),
            tasks: TaskTracker::new(),
            conns: Arc::new(Semaphore::new(MAX_TCP)),
            flows: Arc::new(Semaphore::new(MAX_UDP)),
        }
    }
    fn spawn(&self, f: impl Future<Output = ()> + Send + 'static) {
        let stop = self.stop.clone();
        self.tasks.spawn(async move {
            tokio::select! { () = stop.cancelled() => {}, () = f => {} }
        });
    }
    async fn end(&self) {
        self.stop.cancel();
        self.tasks.close();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.tasks.wait()).await;
    }
}

/// Why there is no proof.
#[derive(Debug, PartialEq, Eq)]
pub enum Unproven {
    /// The other end runs a version that cannot answer this question.
    Older,
    Silent,
}
/// Send data that nobody could know before through the inner interface and get it back
/// from the peer, which gets some of its own back from us. `false`: only small packets
/// made it. Says that the path works, not who is there: that is up to the method.
pub async fn prove(t: &Tunnel, d: &Direct) -> Result<bool, Unproven> {
    let way = Way::new(t, d);
    let silent = |_: io::Error| Unproven::Silent;
    let limit = Duration::from_millis(2500);
    let first = async {
        let s = way.tcp(0).map_err(silent)?;
        let mut s = match s.connect(SocketAddr::new(way.peer, way.gate)).await {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => return Err(Unproven::Older),
            Err(_) => return Err(Unproven::Silent),
        };
        let mut nonce = [0u8; 16];
        crate::pki::random(&mut nonce);
        s.write_all(&[&PROOF[..], &[1, 0], &nonce].concat()).await.map_err(silent)?;
        let mut a = [0u8; 33];
        s.read_exact(&mut a).await.map_err(|_| Unproven::Older)?;
        if a[0] != proto::OPEN_OK || a[1..17] != nonce {
            return Err(Unproven::Older);
        }
        s.write_all(&a[17..]).await.map_err(silent)?;
        Ok(s)
    };
    let mut s = tokio::time::timeout(limit, first).await.map_err(|_| Unproven::Silent)??;
    let whole = async {
        let mut out = vec![0u8; LONG];
        crate::pki::random(&mut out);
        let mut back = vec![0u8; LONG];
        let (mut r, mut w) = s.split();
        let (w, r) = tokio::join!(w.write_all(&out), r.read_exact(&mut back));
        w.is_ok() && r.is_ok() && out == back
    };
    Ok(tokio::time::timeout(limit, whole).await.unwrap_or(false))
}

/// What serves the public ports, taken before the tunnel starts so that a problem is
/// reported at once.
pub enum Entry {
    Titan(Vec<(Public, Mapping)>),
    Kernel(Box<kernel::Nat>),
    Haproxy(Box<haproxy::Proxy>),
    /// Foreign side.
    Nothing,
}
pub fn prepare(t: &Tunnel, d: &Direct, st: &Arc<crate::status::Status>) -> Result<Entry, String> {
    if t.role != Role::Iran {
        return Ok(Entry::Nothing);
    }
    let maps = t.mappings()?;
    match t.options.forwarder {
        Forwarder::Titan => {
            let all = maps.into_iter().map(|m| Ok((bind_public(t.relay.bind, m)?, m)));
            all.collect::<Result<_, String>>().map(Entry::Titan)
        }
        Forwarder::Nftables => {
            kernel::unused(t.relay.bind, &maps)?;
            kernel::Nat::new(t, d, st).map(|n| Entry::Kernel(Box::new(n)))
        }
        Forwarder::Haproxy => {
            kernel::unused(t.relay.bind, &maps)?;
            haproxy::Proxy::new(t, d, st).map(|p| Entry::Haproxy(Box::new(p)))
        }
    }
}
impl Entry {
    /// Once the interface is there: would the rules be accepted? Changes nothing.
    pub async fn check(&self, t: &Tunnel) -> Result<(), String> {
        match self {
            Self::Kernel(k) => k.check(t.forward()),
            Self::Haproxy(h) => h.check(t.forward()).await,
            _ => Ok(()),
        }
    }
}

/// Forward until cancelled. `Err`: the engine that was chosen has failed.
pub async fn run(
    t: &Tunnel,
    d: &Direct,
    public: Entry,
    sh: &Arc<Shared>,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let way = Way::new(t, d);
    if t.role == Role::Iran {
        let pool = Pool::new();
        let mut listeners = vec![];
        let engine = match public {
            Entry::Kernel(k) => Engine::Kernel(k),
            Entry::Haproxy(h) => Engine::Haproxy(h),
            Entry::Titan(v) => {
                listeners = v;
                Engine::Titan
            }
            Entry::Nothing => Engine::Titan,
        };
        let f = Arc::new(Front {
            board: Board::new(t.relay.bind, pool.stop.clone()),
            engine,
            sh: sh.clone(),
            way,
            path: Arc::new(wide::Path::new(true)),
            pool,
        });
        let _guard = f.pool.stop.clone().drop_guard();
        let n = t.mappings().map_or(0, |m| m.len());
        if n > 0 {
            sh.st.log(format!("Forwarding {n} public port(s) through the tunnel ({})", t.options.forwarder.name()));
        }
        let engine = async {
            // Users who come before the path is proven wait in the queue of the socket.
            while sh.st.state() != State::Connected {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            for (l, m) in listeners {
                let x = f.board.add(m);
                f.clone().serve(l, x);
            }
            let started = match &f.engine {
                Engine::Titan => Ok(()),
                Engine::Kernel(k) => k.start(t.forward()),
                Engine::Haproxy(h) => h.start(t.forward()).await,
            };
            if let Err(e) = started {
                return e;
            }
            sh.set_live(Some(Live::Direct(Arc::downgrade(&f))));
            match &f.engine {
                Engine::Titan => std::future::pending().await,
                Engine::Haproxy(h) => h.over().await,
                Engine::Kernel(k) => loop {
                    k.report();
                    tokio::time::sleep(Duration::from_secs(3)).await;
                },
            }
        };
        let r = tokio::select! { () = cancel.cancelled() => Ok(()), e = engine => Err(e) };
        sh.set_live(None);
        // The kernel's rules stay while the engine restarts; `direct::teardown` removes them
        // when the tunnel is stopped.
        if let Engine::Haproxy(h) = &f.engine {
            h.stop().await;
        }
        f.pool.end().await;
        r
    } else {
        let g = Arc::new(Gate { sh: sh.clone(), way, path: Arc::new(wide::Path::new(true)), pool: Pool::new() });
        let _guard = g.pool.stop.clone().drop_guard();
        let mut told = false;
        let work = async {
            // The address may need a moment (IPv6), or another program has the port.
            let (tcp, udp) = loop {
                let l = g.way.tcp(g.way.gate).and_then(|s| {
                    wide::before(&s); // inherited by every connection
                    s.listen(1024)
                });
                match l.and_then(|l| Ok((l, g.way.udp(g.way.gate)?))) {
                    Ok(x) => break x,
                    Err(e) => {
                        if !std::mem::replace(&mut told, true) && e.kind() == io::ErrorKind::AddrInUse {
                            g.sh.st.log(format!(
                                "Port forwarding is unavailable: port {} is used by another program",
                                g.way.gate
                            ));
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            };
            tokio::join!(g.clone().accept(tcp), g.clone().receive(Arc::new(udp)));
        };
        // Users who do not come through the gateway are held to the same list by the kernel.
        let guard = async {
            let Some(k) = kernel::Guard::new(t, d) else { return std::future::pending().await };
            let (mut allow, mut lab) = (sh.allow.subscribe(), sh.lab.subscribe());
            loop {
                let (a, l) = (allow.borrow_and_update().clone(), *lab.borrow_and_update());
                k.apply(&a, l)?;
                tokio::select! { _ = allow.changed() => {}, _ = lab.changed() => {} }
            }
        };
        let r = tokio::select! { () = cancel.cancelled() => Ok(()), () = work => Ok(()), r = guard => r };
        g.pool.end().await;
        r
    }
}

enum Engine {
    Titan,
    Kernel(Box<kernel::Nat>),
    Haproxy(Box<haproxy::Proxy>),
}

/// Iran side.
pub struct Front {
    sh: Arc<Shared>,
    way: Way,
    path: Arc<wide::Path>,
    board: Board,
    engine: Engine,
    pool: Pool,
}
impl Front {
    fn serve(self: Arc<Self>, l: Public, f: Arc<Forward>) {
        let (me, stop) = (self.clone(), f.stop.clone());
        self.pool.spawn(async move {
            tokio::select! {
                () = stop.cancelled() => {}
                () = async {
                    match l {
                        Public::Tcp(l) => me.tcp(l, f).await,
                        Public::Udp(l) => me.udp(Arc::new(l), f).await,
                    }
                } => {}
            }
        });
    }
    /// Serve other ports; users of ports that stay do not notice.
    pub async fn reforward(self: Arc<Self>, t: &Tunnel) -> Result<(), String> {
        let maps = t.mappings()?;
        let old = self.sh.config().mappings().unwrap_or_default();
        let new = maps.iter().filter(|m| !old.iter().any(|o| (o.udp, o.listen) == (m.udp, m.listen)));
        let new: Vec<Mapping> = new.copied().collect();
        match &self.engine {
            Engine::Titan => {
                for (l, f) in self.board.change(&maps).await? {
                    self.clone().serve(l, f);
                }
            }
            Engine::Kernel(k) => {
                kernel::unused(t.relay.bind, &new)?;
                k.change(t.forward())?;
            }
            Engine::Haproxy(h) => {
                kernel::unused(t.relay.bind, &new)?;
                h.change(t.forward(), t.transport.both()).await?;
            }
        }
        Ok(())
    }
    /// A port that only this server itself can use, served by the same engine as the
    /// public ones.
    pub async fn private(self: Arc<Self>, target: u16) -> Result<Private, String> {
        let (mut p, ports) = private(&self.sh.st, target, &self.pool.stop)?;
        let port = p.port;
        match &self.engine {
            Engine::Titan => ports.into_iter().for_each(|(l, f)| self.clone().serve(l, f)),
            Engine::Kernel(k) => {
                drop(ports);
                k.private(port, Some(target))?;
                let me = Arc::downgrade(&self);
                p.undo = Some(Box::new(move || {
                    if let Some(f) = me.upgrade()
                        && let Engine::Kernel(k) = &f.engine
                    {
                        let _ = k.private(port, None);
                    }
                }));
            }
            Engine::Haproxy(h) => {
                // HAProxy knows no datagrams: the probes for the delay take TITAN's gateway.
                for (l, f) in ports {
                    if matches!(l, Public::Udp(_)) {
                        self.clone().serve(l, f);
                    }
                }
                h.private(port, Some(target)).await?;
                let me = Arc::downgrade(&self);
                p.undo = Some(Box::new(move || {
                    tokio::spawn(async move {
                        if let Some(f) = me.upgrade()
                            && let Engine::Haproxy(h) = &f.engine
                        {
                            let _ = h.private(port, None).await;
                        }
                    });
                }));
            }
        }
        Ok(p)
    }

    async fn tcp(self: Arc<Self>, l: TcpListener, f: Arc<Forward>) {
        loop {
            let Ok(permit) = self.pool.conns.clone().acquire_owned().await else { return };
            let Ok((sock, _)) = l.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            tune_user(&sock);
            let (me, f) = (self.clone(), f.clone());
            self.pool.spawn(async move {
                let _permit = permit;
                let user = me.tcp_user(sock, &f);
                tokio::select! { () = f.stop.cancelled() => {}, () = user => {} }
            });
        }
    }
    async fn dial(&self, port: u16) -> io::Result<wide::Wide> {
        let say = |s: &str| io::Error::other(s.to_string());
        let gate = SocketAddr::new(self.way.peer, self.way.gate);
        let s = self.way.tcp(0)?;
        wide::before(&s);
        let s = match tokio::time::timeout(CONNECT, s.connect(gate)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
                return Err(say("the foreign server has no gateway for direct tunnels; update TITAN there"));
            }
            _ => return Err(say("the foreign server does not answer through the tunnel")),
        };
        let mut s = wide::link(s, &self.path, &self.sh.st);
        s.write_all(&[MAGIC, port.to_be_bytes()].concat()).await?;
        Ok(s)
    }

    async fn udp(self: Arc<Self>, l: Arc<udp::Batch>, f: Arc<Forward>) {
        type Key = (SocketAddr, Option<IpAddr>);
        let mut flows: HashMap<Key, mpsc::Sender<Bytes>> = HashMap::new();
        let mut sweep = Instant::now();
        loop {
            let me = &self;
            let r = l.recv(|src, dst, data| {
                let Some(rx) = udp::route(&mut flows, (src, dst), data, &me.sh.st.counters.udp_dropped) else { return };
                let Ok(permit) = me.pool.flows.clone().try_acquire_owned() else {
                    me.sh.st.counters.udp_dropped.fetch_add(1, Relaxed);
                    return;
                };
                let (s, l, f) = (me.clone(), l.clone(), f.clone());
                me.pool.spawn(async move {
                    let _permit = permit;
                    let port = f.target.load(Relaxed);
                    let r = tokio::select! {
                        () = f.stop.cancelled() => return,
                        r = s.udp_user(rx, &l, src, dst, port, f.listen) => r,
                    };
                    s.sh.judge((true, f.listen), port, r);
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
    /// A user of a balancer; see `server::Server::guest_tcp`.
    pub async fn guest_tcp(self: Arc<Self>, sock: TcpStream, f: &Forward) {
        let _known = self.pool.tasks.token();
        let Ok(_permit) = self.pool.conns.acquire().await else { return };
        tokio::select! { () = self.pool.stop.cancelled() => {}, () = self.tcp_user(sock, f) => {} }
    }
    pub async fn guest_udp(
        self: Arc<Self>,
        rx: mpsc::Receiver<Bytes>,
        l: &udp::Batch,
        src: SocketAddr,
        dst: Option<IpAddr>,
        f: &Forward,
    ) {
        let _known = self.pool.tasks.token();
        let Ok(_permit) = self.pool.flows.try_acquire() else {
            self.sh.st.counters.udp_dropped.fetch_add(1, Relaxed);
            return;
        };
        let port = f.target.load(Relaxed);
        tokio::select! {
            () = self.pool.stop.cancelled() => {}
            r = self.udp_user(rx, l, src, dst, port, f.listen) => self.sh.judge((true, f.listen), port, r),
        }
    }
    async fn tcp_user(&self, sock: TcpStream, f: &Forward) {
        let port = f.target.load(Relaxed);
        let st = &Meter::port(&self.sh.st, false, f.listen);
        let _g = Gauge::new(&st.counters.tcp_active);
        let r = match self.dial(port).await {
            Ok(link) => relay(sock, Box::new(link), st, true).await,
            Err(e) => Err(e),
        };
        self.sh.judge((false, f.listen), port, r);
    }
    async fn udp_user(
        &self,
        rx: mpsc::Receiver<Bytes>,
        l: &udp::Batch,
        src: SocketAddr,
        dst: Option<IpAddr>,
        port: u16,
        listen: u16,
    ) -> io::Result<()> {
        let st = &Meter::port(&self.sh.st, true, listen);
        let _g = Gauge::new(&st.counters.udp_active);
        let sock = self.way.udp(0)?;
        let gate = SocketAddr::new(self.way.peer, self.way.gate);
        flow(rx, &sock, gate, &port.to_be_bytes(), 1, Back::User { l, src, dst, st }, |n| st.tx(n)).await
    }
}

/// Where the answers of a flow go.
enum Back<'a> {
    User { l: &'a udp::Batch, src: SocketAddr, dst: Option<IpAddr>, st: &'a Meter },
    Peer { gate: &'a udp::Batch, from: SocketAddr },
}
impl Back<'_> {
    async fn send(&self, b: &[Bytes]) {
        match self {
            Self::User { l, src, dst, st } => {
                st.rx(b.iter().map(|b| b.len() as u64).sum());
                l.send(*src, *dst, b).await;
            }
            Self::Peer { gate, from } => {
                let mut all = BytesMut::with_capacity(b.iter().map(|b| b.len() + 1).sum());
                let mut out = Vec::with_capacity(b.len());
                for b in b {
                    all.put_u8(proto::OPEN_OK);
                    all.put_slice(b);
                    out.push(all.split().freeze());
                }
                gate.send(*from, None, &out).await;
            }
        }
    }
}

/// One flow between a queue and a socket until it is idle. `head` is put in front of
/// everything sent; `strip` bytes in front of what arrives are a result and are removed.
async fn flow(
    mut rx: mpsc::Receiver<Bytes>,
    sock: &udp::Batch,
    dest: SocketAddr,
    head: &[u8],
    strip: usize,
    to: Back<'_>,
    sent: impl Fn(u64),
) -> io::Result<()> {
    let epoch = Instant::now();
    let last = &std::sync::atomic::AtomicU64::new(0);
    let touch = || last.store(epoch.elapsed().as_millis() as u64, Relaxed);
    let up = async {
        let mut batch = Vec::with_capacity(64);
        while udp::drain(&mut rx, &mut batch).await {
            sent(batch.iter().map(|b| b.len() as u64).sum());
            if !head.is_empty() {
                // One allocation for the batch.
                let mut all = BytesMut::with_capacity(batch.iter().map(|b| b.len() + head.len()).sum());
                for b in &mut batch {
                    all.put_slice(head);
                    all.put_slice(b);
                    *b = all.split().freeze();
                }
            }
            sock.send(dest, None, &batch).await;
            touch();
        }
    };
    let down = async {
        loop {
            let (mut batch, mut refused) = (Vec::with_capacity(64), None);
            let r = sock.recv(|from, _, d| match d.get(..strip) {
                _ if from != dest => {}
                None => {}
                Some([code, ..]) if *code != proto::OPEN_OK => refused = Some(*code),
                Some(_) => batch.push(Bytes::copy_from_slice(&d[strip..])),
            });
            if r.await.is_err() {
                // e.g. port unreachable; the service may come back
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            if let Some(c) = refused {
                return Err::<(), _>(io::Error::other(proto::open_error(c)));
            }
            if !batch.is_empty() {
                to.send(&batch).await;
                touch();
            }
        }
    };
    let idle = async {
        loop {
            let quiet = epoch.elapsed().saturating_sub(Duration::from_millis(last.load(Relaxed)));
            if quiet >= UDP_IDLE {
                return;
            }
            tokio::time::sleep(UDP_IDLE - quiet).await;
        }
    };
    tokio::select! { r = down => r, () = up => Ok(()), () = idle => Ok(()) }
}

/// Foreign side.
struct Gate {
    sh: Arc<Shared>,
    way: Way,
    path: Arc<wide::Path>,
    pool: Pool,
}
impl Gate {
    fn allowed(&self, port: u16) -> bool {
        if self.sh.is_lab(port) {
            return true;
        }
        let ok = self.sh.allowed(port);
        self.sh.st.port_used(port, ok);
        ok
    }
    fn target(&self, port: u16) -> SocketAddr {
        let host = self.sh.config().target_host();
        SocketAddr::new(self.sh.place(port, host), port)
    }

    async fn accept(self: Arc<Self>, l: TcpListener) {
        loop {
            let Ok((sock, from)) = l.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            if from.ip() != self.way.peer {
                continue;
            }
            let me = self.clone();
            let permit = self.pool.conns.clone().try_acquire_owned().ok();
            self.pool.spawn(async move {
                let sock = wide::link(sock, &me.path, &me.sh.st);
                if let Err((e, port)) = me.user(sock, permit.is_some()).await
                    && e.kind() == io::ErrorKind::Other
                {
                    me.sh.log_limited(format!("target {}: {e}", me.target(port)));
                }
            });
        }
    }
    async fn user(&self, mut link: wide::Wide, room: bool) -> Result<(), (io::Error, u16)> {
        let mut h = [0u8; 4];
        match tokio::time::timeout(CONNECT, link.read_exact(&mut h)).await {
            Ok(Ok(_)) if h[..2] == MAGIC => {}
            Ok(Ok(_)) if h[..2] == PROOF => {
                let _ = tokio::time::timeout(CONNECT, self.answer(&mut link)).await;
                return Ok(());
            }
            _ => return Ok(()),
        }
        let port = u16::from_be_bytes([h[2], h[3]]);
        let e = |e| (e, port);
        let code = if !room {
            proto::OPEN_LIMIT
        } else if !self.allowed(port) {
            proto::OPEN_DENIED
        } else {
            match tokio::time::timeout(CONNECT, TcpStream::connect(self.target(port))).await {
                Ok(Ok(sock)) => {
                    tune(&sock);
                    link.write_all(&[proto::OPEN_OK]).await.map_err(e)?;
                    let st = Meter::new(&self.sh.st);
                    let _g = Gauge::new(&st.counters.tcp_active);
                    return tokio::select! {
                        r = relay(sock, Box::new(link), &st, false) => r.map_err(e),
                        () = self.sh.withdrawn(port) => Ok(()),
                    };
                }
                Ok(Err(x)) if x.kind() == io::ErrorKind::ConnectionRefused => proto::OPEN_REFUSED,
                _ => proto::OPEN_UNREACHABLE,
            }
        };
        link.write_all(&[code]).await.map_err(e)?;
        let _ = link.shutdown().await;
        // Data the user has sent already would turn the close into a reset that
        // destroys the answer on its way.
        let mut rest = [0u8; 4096];
        let drain = async { while link.read(&mut rest).await.is_ok_and(|n| n > 0) {} };
        let _ = tokio::time::timeout(Duration::from_secs(2), drain).await;
        Err(e(io::Error::other(proto::open_error(code))))
    }

    /// The other end of `prove`.
    async fn answer(&self, s: &mut wide::Wide) -> io::Result<()> {
        let (mut nonce, mut own, mut back) = ([0u8; 16], [0u8; 16], [0u8; 16]);
        s.read_exact(&mut nonce).await?;
        crate::pki::random(&mut own);
        s.write_all(&[&[proto::OPEN_OK][..], &nonce, &own].concat()).await?;
        s.read_exact(&mut back).await?;
        if back != own {
            return Ok(());
        }
        // Both directions have carried something the other end could not know.
        self.sh.st.update(|i| i.proven = Some(crate::status::now()));
        let mut long = vec![0u8; LONG];
        s.read_exact(&mut long).await?;
        s.write_all(&long).await?;
        // The asking end closes first.
        let _ = s.read(&mut back).await;
        Ok(())
    }

    async fn receive(self: Arc<Self>, gate: Arc<udp::Batch>) {
        let mut flows: HashMap<(SocketAddr, u16), mpsc::Sender<Bytes>> = HashMap::new();
        let mut sweep = Instant::now();
        loop {
            let (me, mut denied) = (&self, Vec::new());
            let r = gate.recv(|from, _, d| {
                let Some((head, data)) = d.split_at_checked(2).filter(|_| from.ip() == me.way.peer) else { return };
                let port = u16::from_be_bytes([head[0], head[1]]);
                if !me.allowed(port) {
                    denied.push((from, proto::OPEN_DENIED, port));
                    return;
                }
                let Some(rx) = udp::route(&mut flows, (from, port), data, &me.sh.st.counters.udp_dropped) else {
                    return;
                };
                let Ok(permit) = me.pool.flows.clone().try_acquire_owned() else {
                    denied.push((from, proto::OPEN_LIMIT, port));
                    return;
                };
                let (s, gate) = (me.clone(), gate.clone());
                me.pool.spawn(async move {
                    let _permit = permit;
                    if let Err(e) = s.udp_user(rx, &gate, from, port).await {
                        s.sh.log_limited(format!("UDP target port {port}: {e}"));
                    }
                });
            });
            if r.await.is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            for (from, code, port) in denied {
                self.sh.log_limited(format!("UDP target port {port}: {}", proto::open_error(code)));
                gate.send(from, None, &[Bytes::copy_from_slice(&[code])]).await;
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
        gate: &udp::Batch,
        from: SocketAddr,
        port: u16,
    ) -> io::Result<()> {
        let dest = self.target(port);
        let any: IpAddr = if dest.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        let sock = std::net::UdpSocket::bind((any, 0))?;
        sock.connect(dest)?; // the kernel drops datagrams from anyone else
        crate::sys::grow_buffers(&sock, 2 << 20);
        let sock = udp::Batch::new(sock)?;
        let st = &Meter::new(&self.sh.st);
        let _g = Gauge::new(&st.counters.udp_active);
        tokio::select! {
            r = flow(rx, &sock, dest, &[], 0, Back::Peer { gate, from }, |_| ()) => r,
            () = self.sh.withdrawn(port) => Ok(()),
        }
    }
}
