//! Foreign side: dials the Iran server and delivers traffic to local targets.
use super::hekaton::{self, Material, lane::Lane, link::Asked, link::Link, wide};
use super::link::{self, Beside, BoxIo, Datagrams, Wire, WsIo};
use super::proto::{self, Ctl, Hello, LinkRole, Open, Welcome, read_msg, write_msg};
use super::{backoff, control_loop, h2io, relay, spread, tune, udp};
use crate::bench;
use crate::config::{Power, Reverse, Transport, Tunnel};
use crate::engine::Shared;
use crate::pki;
use crate::status::{Gauge, Meter, State};
use bytes::Bytes;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{Notify, Semaphore, SemaphorePermit, mpsc};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// For the links of a session that is up; see the server's constant of this name.
const PATIENT: Duration = Duration::from_secs(30);
/// Some networks swallow single UDP flows without a trace. Every attempt has a port of its
/// own, so the first ones are short: waiting longer on the same port does not help.
fn quic_patience(attempt: u32) -> Duration {
    Duration::from_secs(match attempt {
        0 => 4,
        1 => 6,
        _ => 10,
    })
}
const NOT_AUTHORIZED: &str = "server refused: not authorized";
const TARGET_TIMEOUT: Duration = Duration::from_secs(5);

/// What the server that asks for a benchmark names; `ENDLESS` and nothing mean no limit.
fn bytes(kib: u32) -> u64 {
    if matches!(kib, 0 | proto::ENDLESS) { u64::MAX } else { u64::from(kib) * 1024 }
}

/// Milliseconds after which a benchmark stream of an older server ends at the latest.
const OLD_PHASE: u32 = 15_000;

/// Keeps a connection in the traffic count of its client.
struct Counted(Arc<Client>, quinn::Connection);
impl Counted {
    fn new(c: Arc<Client>, conn: quinn::Connection) -> Self {
        c.traffic().live.push(conn.clone());
        Self(c, conn)
    }
}
impl Drop for Counted {
    fn drop(&mut self) {
        let mut t = self.0.traffic();
        t.live.retain(|c| c.stable_id() != self.1.stable_id());
        t.closed.add(Wire::of(&self.1));
    }
}

/// QUIC connections of the tunnel, for the peer's benchmark.
#[derive(Default)]
struct Traffic {
    live: Vec<quinn::Connection>,
    closed: Wire,
}

struct Client {
    sh: Arc<Shared>,
    transport: Transport,
    server: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    quic: Option<quinn::ClientConfig>,
    /// HEKATON only: what its links share.
    path: Arc<wide::Path>,
    own_fp: [u8; 32],
    target: IpAddr,
    /// Links of the present session: `base`, or more if the Iran server asks for power.
    links: AtomicUsize,
    base: usize,
    /// The administrator chose the number.
    fixed: bool,
    groups: Arc<spread::Groups>,
    max_streams: usize,
    udp_idle: Duration,
    conns: Arc<Semaphore>,
    flows: Arc<Semaphore>,
    /// Streams of the peer's benchmark.
    bench: Semaphore,
    traffic: Mutex<Traffic>,
    stop: CancellationToken,
    tasks: TaskTracker,
}

pub async fn run(t: &Tunnel, sh: Arc<Shared>, cancel: &CancellationToken) -> Result<(), String> {
    let r: &Reverse = t.reverse.as_ref().ok_or("missing reverse section")?;
    let server = SocketAddr::new(r.server.ok_or("missing server address")?, r.port);
    let fp = pki::decode(r.peer_fingerprint.as_deref().unwrap_or(""))?;
    let fp: [u8; 32] = fp.try_into().map_err(|_| "invalid server fingerprint")?;
    let tls = Arc::new(pki::client_tls(&r.identity, fp, link::alpn(t.transport))?);
    let max_streams = (r.max_connections + r.max_udp_flows) as usize;
    let quic = if t.transport.is_quic() {
        let c = quinn::crypto::rustls::QuicClientConfig::try_from(tls.clone()).map_err(|e| e.to_string())?;
        let mut c = quinn::ClientConfig::new(Arc::new(c));
        c.transport_config(link::quic_transport(link::MIN_STREAMS as u32));
        Some(c)
    } else {
        None
    };
    let links = r.connections.map(usize::from).unwrap_or(match t.transport {
        t if t.pooled() => 8,
        Transport::Hekaton => 16,
        Transport::Quic => 1,
        Transport::Raptor => std::thread::available_parallelism().map_or(1, usize::from).clamp(2, 4),
        // A loss slows one of them only.
        _ => 4,
    });
    let c = Arc::new(Client {
        sh: sh.clone(),
        transport: t.transport,
        server,
        tls,
        quic,
        path: Arc::new(wide::Path::new(t.transport != Transport::Hekaton)),
        own_fp: pki::fingerprint(&pki::decode(&r.identity.cert)?),
        target: r.target_host,
        links: AtomicUsize::new(links),
        fixed: r.connections.is_some(),
        base: links,
        groups: Arc::default(),
        max_streams,
        udp_idle: Duration::from_secs(r.udp_idle_secs.into()),
        conns: Arc::new(Semaphore::new(r.max_connections as usize)),
        flows: Arc::new(Semaphore::new(r.max_udp_flows as usize)),
        bench: Semaphore::new(8),
        traffic: Mutex::default(),
        stop: CancellationToken::new(),
        tasks: TaskTracker::new(),
    });
    if sh.allow.borrow().is_empty() {
        sh.st.log(format!("No target ports are allowed yet: titan set {} allow_ports=443,8443", t.name));
    }
    let _guard = c.stop.clone().drop_guard();
    sh.st.update(|i| i.peer = server.ip().to_string());
    sh.st.set(State::Waiting, "connecting");
    let mut attempt = 0;
    loop {
        let started = Instant::now();
        let why = match c.clone().session(cancel, attempt).await {
            Ok(why) => {
                if cancel.is_cancelled() {
                    break;
                }
                sh.st.log(format!("Session ended: {why}"));
                sh.st.counters.reconnects.fetch_add(1, Relaxed);
                why
            }
            Err(e) => e,
        };
        if started.elapsed() > Duration::from_secs(60) {
            attempt = 0;
        }
        let was = sh.st.state();
        let state =
            if matches!(was, State::Connected | State::Disconnected) { State::Disconnected } else { State::Waiting };
        sh.st.set(state, &why);
        tokio::select! {
            () = cancel.cancelled() => break,
            () = tokio::time::sleep(backoff(attempt)) => attempt += 1,
        }
    }
    c.stop.cancel();
    c.tasks.close();
    let _ = tokio::time::timeout(Duration::from_secs(3), c.tasks.wait()).await;
    Ok(())
}

/// First request on a pooled connection.
#[allow(clippy::large_enum_variant, reason = "one short-lived value per connection")]
enum Taken {
    Plain(BoxIo, Open),
    Link(Asked),
}

struct Pool {
    base: AtomicUsize,
    /// Connections that are dialling or idle.
    ready: AtomicUsize,
    extra: AtomicUsize,
    changed: Notify,
}

impl Client {
    fn spawn(&self, f: impl Future<Output = ()> + Send + 'static) {
        let stop = self.stop.clone();
        self.tasks.spawn(async move {
            tokio::select! { () = stop.cancelled() => {}, () = f => {} }
        });
    }

    async fn greet(
        &self,
        io: &mut BoxIo,
        role: LinkRole,
        session: &str,
        exporter: &[u8; 32],
    ) -> Result<Welcome, String> {
        let proof = if role == LinkRole::Control {
            let cfg = self.sh.config();
            let e = cfg.reverse.as_ref().and_then(|r| r.enrollment.as_ref());
            e.map(|e| pki::decode(&e.secret.0).map(|s| pki::prove(&s, exporter, &self.own_fp))).transpose()?
        } else {
            None
        };
        let hello = Hello {
            version: proto::VERSION,
            role,
            transport: self.transport.name().into(),
            session: session.into(),
            proof,
            features: proto::FEATURES,
        };
        let e = |e: io::Error| match e.to_string() {
            s if s.contains(pki::REFUSED) => NOT_AUTHORIZED.to_string(),
            _ => format!("handshake interrupted ({})", e.kind()),
        };
        write_msg(io, &hello).await.map_err(e)?;
        let w: Welcome = read_msg(io).await.map_err(e)?;
        if role == LinkRole::Control && !self.fixed {
            self.links.store(Power::of(w.power).ready(self.base), Relaxed);
        }
        if w.ok { Ok(w) } else { Err(format!("server refused: {}", w.error)) }
    }

    async fn connect(&self) -> io::Result<TcpStream> {
        let s = if self.server.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }?;
        wide::before(&s);
        s.connect(self.server).await
    }

    /// Dial one TCP based link and authenticate it.
    async fn dial(&self, role: LinkRole, session: &str) -> Result<(BoxIo, Option<Material>), String> {
        let work = async {
            let hek = self.transport == Transport::Hekaton;
            let s = self.connect().await.map_err(|e| format!("cannot reach server: {e}"))?;
            let s: BoxIo = Box::new(wide::link(s, &self.path, &self.sh.st));
            let name = rustls::pki_types::ServerName::IpAddress(self.server.ip().into());
            let s = TlsConnector::from(self.tls.clone())
                .connect(name, s)
                .await
                .map_err(|e| format!("TLS: {}", tls_reason(&e)))?;
            let exporter =
                s.get_ref().1.export_keying_material([0; 32], pki::EXPORTER_LABEL, None).map_err(|e| e.to_string())?;
            let material = hek
                .then(|| {
                    Material::new(role == LinkRole::Control, |l, c| {
                        s.get_ref().1.export_keying_material([0; 32], l, Some(c)).map_err(|e| e.to_string())
                    })
                })
                .transpose()?;
            let mut s = s;
            if self.transport == Transport::Httpup {
                h2io::upgrade(&mut s, true, &self.server.to_string()).await.map_err(|e| match e.to_string() {
                    s if s.contains(pki::REFUSED) => NOT_AUTHORIZED.to_string(),
                    s => format!("HTTP upgrade: {s}"),
                })?;
            }
            let mut io: BoxIo = if matches!(self.transport, Transport::Wss | Transport::Wsspool) {
                let url = format!("wss://{}/", self.server);
                let (ws, _) = tokio_tungstenite::client_async_with_config(url, s, Some(link::ws_config()))
                    .await
                    .map_err(|e| match e.to_string() {
                        s if s.contains(pki::REFUSED) => NOT_AUTHORIZED.to_string(),
                        s => format!("WebSocket: {s}"),
                    })?;
                Box::new(WsIo::new(ws, self.transport.pooled()))
            } else {
                Box::new(s)
            };
            self.greet(&mut io, role, session, &exporter).await?;
            Ok((io, material))
        };
        let limit = if role == LinkRole::Data { PATIENT } else { DIAL_TIMEOUT };
        tokio::time::timeout(limit, work).await.map_err(|_| "connection timed out")?
    }

    async fn dial_quic(
        &self,
        role: LinkRole,
        session: &str,
        limit: Duration,
    ) -> Result<(quinn::Connection, BoxIo, Welcome), String> {
        let cfg = self.quic.clone().ok_or("not a QUIC transport")?;
        let work = async {
            let any: IpAddr =
                if self.server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
            let sock = link::quic_socket(SocketAddr::new(any, 0), false).map_err(|e| e.to_string())?;
            // One endpoint per lane: each has its own receive loop and 4-tuple.
            let ep = quinn::Endpoint::new(quinn::EndpointConfig::default(), None, sock, Arc::new(quinn::TokioRuntime))
                .map_err(|e| e.to_string())?;
            let conn = ep
                .connect_with(cfg, self.server, &self.server.ip().to_string())
                .map_err(|e| e.to_string())?
                .await
                .map_err(|e| format!("cannot reach server: {e}"))?;
            let mut exporter = [0; 32];
            conn.export_keying_material(&mut exporter, pki::EXPORTER_LABEL, b"").map_err(|_| "TLS exporter failed")?;
            let (tx, rx) = conn.open_bi().await.map_err(|e| e.to_string())?;
            let _ = tx.set_priority(link::CONTROL_PRIORITY);
            let mut io: BoxIo = Box::new(tokio::io::join(rx, tx));
            let w = self.greet(&mut io, role, session, &exporter).await.map_err(|e| {
                // TLS alert 49, access denied
                let refused = conn.close_reason().is_some_and(|r| r.to_string().contains("error 49"));
                if refused { NOT_AUTHORIZED.into() } else { e }
            })?;
            Ok((conn, io, w))
        };
        tokio::time::timeout(limit, work).await.map_err(|_| format!("no answer within {} s", limit.as_secs()))?
    }

    /// One control-channel lifetime. `Err` = never connected.
    async fn session(self: Arc<Self>, cancel: &CancellationToken, attempt: u32) -> Result<String, String> {
        let mut id = [0u8; 16];
        pki::random(&mut id);
        let id = pki::encode(&id);
        let live = CancellationToken::new();
        let _end = live.clone().drop_guard();
        let pool = Arc::new(Pool {
            base: AtomicUsize::new(self.links.load(Relaxed)),
            ready: AtomicUsize::new(0),
            extra: AtomicUsize::new(0),
            changed: Notify::new(),
        });
        let (mut quic, mut secrets) = (None, None);
        let dial = async {
            if self.transport.is_quic() {
                let (conn, io, w) = self.dial_quic(LinkRole::Control, &id, quic_patience(attempt)).await?;
                quic = Some((conn, w));
                Ok(io)
            } else {
                let (io, m) = self.dial(LinkRole::Control, &id).await?;
                secrets = m;
                Ok::<_, String>(io)
            }
        };
        let io = tokio::select! {
            () = cancel.cancelled() => return Ok(String::new()),
            r = dial => r?,
        };
        pool.base.store(self.links.load(Relaxed), Relaxed); // the server has said what it wants
        self.sh.enrolled()?;
        self.sh.st.set(State::Connected, "");

        let start = |f: std::pin::Pin<Box<dyn Future<Output = ()> + Send>>| {
            let live = live.clone();
            self.spawn(async move {
                tokio::select! { () = live.cancelled() => {}, () = f => {} }
            });
        };
        match &quic {
            Some((conn, w)) => {
                start(Box::pin(self.clone().serve_quic(conn.clone(), w.clone())));
                for _ in 1..self.links.load(Relaxed) {
                    start(Box::pin(self.clone().keep_link(id.clone())));
                }
            }
            None if self.transport.pooled() => {
                start(Box::pin(self.clone().keep_pool(id.clone(), pool.clone(), live.clone(), None)));
            }
            None if self.transport == Transport::Hekaton => {
                let Some(Material::Control(s)) = secrets else { return Err("no lane secrets".into()) };
                let me = self.clone();
                let (lane, out) =
                    Lane::new(&s, Some(self.server), self.server.ip(), self.path.clone(), me.sh.st.clone());
                self.sh.st.update(|i| i.controller = Some(self.path.controller()));
                let any: IpAddr =
                    if self.server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
                // Without a socket everything goes over TCP.
                match udp::Batch::bind(SocketAddr::new(any, 0)) {
                    Ok(sock) => {
                        let sock = Arc::new(sock);
                        start(Box::pin(lane.clone().run(out, sock.clone())));
                        let l = lane.clone();
                        start(Box::pin(async move {
                            loop {
                                if sock.recv(|from, to, d| l.input(from, to, d)).await.is_err() {
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                            }
                        }));
                    }
                    Err(e) => self.sh.st.log(format!("Express lane not available: {e}")),
                }
                start(Box::pin(self.clone().keep_pool(id.clone(), pool.clone(), live.clone(), Some(lane))));
            }
            None => {
                for _ in 0..self.links.load(Relaxed) {
                    start(Box::pin(self.clone().keep_link(id.clone())));
                }
            }
        }
        let (tx, rx) = mpsc::channel(4);
        let conn = quic.as_ref().map(|(c, _)| c.clone());
        let activity = || conn.as_ref().map_or(0, |c| c.stats().udp_rx.datagrams);
        let ctl = control_loop(
            io,
            rx,
            &self.sh.st,
            |n| {
                // Demand exceeded the warm pool: dial now and stay warmer for a while.
                pool.extra.fetch_add(usize::from(n), Relaxed);
                let b = pool.base.load(Relaxed);
                let more =
                    if self.transport == Transport::Hekaton { (b + 4).min(hekaton::KEEP) } else { (b * 2).min(256) };
                pool.base.store(more.max(self.links.load(Relaxed)), Relaxed);
                pool.changed.notify_one();
            },
            activity,
        );
        tokio::pin!(ctl);
        let why = tokio::select! {
            w = &mut ctl => w,
            () = cancel.cancelled() => {
                let _ = tx.try_send(Ctl::Bye);
                let _ = tokio::time::timeout(Duration::from_secs(1), ctl).await;
                String::new()
            }
        };
        if let Some((c, _)) = quic {
            c.close(0u32.into(), b"");
        }
        Ok(why)
    }

    /// Keep one mux link or QUIC lane alive while the session lives.
    async fn keep_link(self: Arc<Self>, id: String) {
        let mut attempt = 0;
        loop {
            let t = Instant::now();
            let r = if self.transport.is_quic() {
                match self.dial_quic(LinkRole::Data, &id, DIAL_TIMEOUT).await {
                    Ok((conn, _io, w)) => {
                        self.clone().serve_quic(conn, w).await;
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            } else {
                match self.dial(LinkRole::Data, &id).await {
                    Ok((io, _)) => {
                        self.serve_mux(io).await;
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            };
            if let Err(e) = r {
                self.sh.log_limited(format!("Data link: {e}"));
            }
            if t.elapsed() > Duration::from_secs(60) {
                attempt = 0;
            }
            tokio::time::sleep(backoff(attempt)).await;
            attempt += 1;
        }
    }

    async fn serve_mux(self: &Arc<Self>, io: BoxIo) {
        let (tx, mut rx) = mpsc::channel(1024);
        let driver: std::pin::Pin<Box<dyn Future<Output = String> + Send>> = match self.transport {
            t @ (Transport::H2 | Transport::Grpc) => {
                Box::pin(h2io::accept(io, t == Transport::Grpc, self.max_streams, tx))
            }
            _ => {
                let (open, driver) = link::mux(io, false, self.max_streams, tx);
                Box::pin(async move {
                    let _open = open; // nothing is opened from here, but the driver listens to it
                    driver.await
                })
            }
        };
        let accept = async {
            while let Some(s) = rx.recv().await {
                let me = self.clone();
                self.spawn(async move { me.serve(s, None).await });
            }
        };
        tokio::select! { _ = driver => {}, () = accept => {} }
    }

    async fn serve_quic(self: Arc<Self>, conn: quinn::Connection, w: proto::Welcome) {
        let dg = Datagrams::new(conn.clone(), w.fec, w.features, self.sh.st.clone());
        // quinn keeps a receive buffer for every stream the peer may open, so
        // the window follows real concurrency instead of the configured limit.
        let window =
            |streams: usize| (streams * 2).next_power_of_two().max(link::MIN_STREAMS).min(self.max_streams + 8);
        let accept = async {
            let active = Arc::new(());
            let (mut limit, mut peak) = (link::MIN_STREAMS, 0);
            let mut shrink = tokio::time::interval(Duration::from_secs(30));
            loop {
                tokio::select! {
                    r = conn.accept_bi() => {
                        let Ok((s, r)) = r else { return };
                        let (me, dg, guard) = (self.clone(), dg.clone(), active.clone());
                        self.spawn(async move {
                            let _guard = guard;
                            me.serve(Box::new(tokio::io::join(r, s)), Some(Beside::Quic(dg))).await;
                        });
                        peak = peak.max(Arc::strong_count(&active));
                        if window(peak) > limit {
                            limit = window(peak);
                            conn.set_max_concurrent_bi_streams((limit as u32).into());
                        }
                    }
                    _ = shrink.tick() => {
                        if window(peak) < limit {
                            limit = window(peak);
                            conn.set_max_concurrent_bi_streams((limit as u32).into());
                        }
                        peak = Arc::strong_count(&active);
                    }
                }
            }
        };
        let _counted = Counted::new(self.clone(), conn.clone());
        tokio::select! { () = dg.clone().run() => {}, () = accept => {} }
    }
    fn traffic(&self) -> MutexGuard<'_, Traffic> {
        self.traffic.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Warm pool of authenticated TCP connections, one user connection each.
    /// HEKATON (`lane`) uses each of them again and again.
    async fn keep_pool(self: Arc<Self>, id: String, p: Arc<Pool>, live: CancellationToken, lane: Option<Arc<Lane>>) {
        let dialling = Arc::new(Semaphore::new(64));
        let mut decay = Instant::now();
        loop {
            let missing = p.base.load(Relaxed).saturating_sub(p.ready.load(Relaxed)) + p.extra.swap(0, Relaxed);
            for _ in 0..missing {
                let Ok(slot) = dialling.clone().acquire_owned().await else { return };
                p.ready.fetch_add(1, Relaxed);
                let (me, id, p, live, lane) = (self.clone(), id.clone(), p.clone(), live.clone(), lane.clone());
                self.spawn(async move {
                    let mut slot = Some(slot);
                    // Only the idle phase ends with the session; an established
                    // user connection is independent of the control channel.
                    let taken = tokio::select! {
                        () = live.cancelled() => Err(String::new()),
                        r = async {
                            let (mut io, m) = me.dial(LinkRole::Data, &id).await?;
                            slot = None;
                            if let (Some(lane), Some(Material::Data(id))) = (&lane, m) {
                                let link = Link::new(io, id, lane.clone());
                                return Ok(Taken::Link(link.request().await.map_err(|_| String::new())?));
                            }
                            let req = read_open(&mut io).await.map_err(|_| String::new())?;
                            Ok::<_, String>(Taken::Plain(io, req))
                        } => r,
                    };
                    if let Err(e) = &taken {
                        if !e.is_empty() {
                            me.sh.log_limited(format!("Data link: {e}"));
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    drop(slot);
                    p.ready.fetch_sub(1, Relaxed);
                    p.changed.notify_one();
                    match taken {
                        Ok(Taken::Plain(io, req)) => me.handle(io, req, None).await,
                        Ok(Taken::Link(mut asked)) => {
                            // As long as the link and the session live, it serves one user after the other.
                            while let Some(link) = me.serve_link(asked, lane.as_ref()).await {
                                p.ready.fetch_add(1, Relaxed);
                                let next = tokio::select! {
                                    () = live.cancelled() => Err(io::ErrorKind::NotConnected.into()),
                                    r = link.request() => r,
                                };
                                p.ready.fetch_sub(1, Relaxed);
                                p.changed.notify_one();
                                let Ok(next) = next else { return };
                                asked = next;
                            }
                        }
                        Err(_) => {}
                    }
                });
            }
            let _ = tokio::time::timeout(Duration::from_secs(30), p.changed.notified()).await;
            if decay.elapsed().as_secs() >= 60 {
                decay = Instant::now();
                let b = p.base.load(Relaxed);
                p.base.store((b / 2).max(self.links.load(Relaxed)), Relaxed);
            }
        }
    }

    /// One user of a HEKATON link. Returns the link if it can serve another one.
    async fn serve_link(&self, asked: Asked, lane: Option<&Arc<Lane>>) -> Option<Link> {
        let (link, req) = match asked {
            Asked::Tcp(link, req) => (link, req),
            Asked::Raw(open, io) => {
                if let Some(o) = Open::decode(open) {
                    self.handle(io, o, lane.cloned().map(Beside::Lane)).await;
                }
                return None;
            }
        };
        let Some(Open::Tcp { port }) = Open::decode(req.open) else { return None };
        let r = match self.reach(port).await {
            Ok((_permit, sock)) => {
                let _g = Gauge::new(&self.sh.st.counters.tcp_active);
                let st = Meter::new(&self.sh.st);
                tokio::select! {
                    r = link.carry(sock, &[proto::OPEN_OK], Some(req), &st) => r,
                    () = self.sh.withdrawn(port) => return None,
                }
            }
            Err(code) => {
                self.sh.log_limited(self.refusal(code, port));
                let _ = link.refuse(code).await;
                return None;
            }
        };
        r.ok()
    }

    async fn serve(&self, mut io: BoxIo, dg: Option<Beside>) {
        if let Ok(Ok(req)) = tokio::time::timeout(DIAL_TIMEOUT, read_open(&mut io)).await {
            self.handle(io, req, dg).await;
        }
    }

    fn allowed(&self, port: u16) -> bool {
        if self.sh.is_lab(port) {
            return true;
        }
        let ok = self.sh.allowed(port);
        self.sh.st.port_used(port, ok);
        ok
    }

    async fn handle(&self, io: BoxIo, req: Open, dg: Option<Beside>) {
        let r = match req {
            Open::Tcp { port } => self.serve_tcp(io, port).await,
            Open::Udp { port, flow } => self.serve_udp(io, port, flow, dg).await,
            Open::Spread { port, group } => self.serve_spread(io, port, group).await,
            Open::Join { group } => self.serve_join(io, group).await,
            _ => self.serve_bench(io, req, dg).await,
        };
        // Resets by either end are normal; only policy/target errors matter.
        if let Err(e) = r
            && e.kind() == io::ErrorKind::Other
        {
            self.sh.log_limited(e.to_string());
        }
    }

    async fn serve_bench(&self, mut io: BoxIo, req: Open, dg: Option<Beside>) -> io::Result<()> {
        let Ok(_permit) = self.bench.try_acquire() else {
            io.write_all(&[proto::OPEN_LIMIT]).await?;
            return io.shutdown().await;
        };
        match req {
            Open::BenchSink { kib } => bench_sink(&mut io, bytes(kib)).await,
            Open::BenchSource { ms } => bench_source(&mut io, ms, u64::MAX, dg).await,
            Open::BenchSend { kib } => bench_source(&mut io, OLD_PHASE, bytes(kib), dg).await,
            Open::BenchTake { kib } => bench_take(io, bytes(kib)).await,
            Open::BenchGive { kib } => {
                let (mut r, mut w) = tokio::io::split(io);
                tokio::select! {
                    r = bench_source(&mut w, 1000 * (bench::MAX_SECS + 30), bytes(kib), dg) => r,
                    _ = r.read_u8() => w.shutdown().await,
                }
            }
            _ => {
                let w = {
                    let t = self.traffic();
                    let mut w = t.closed;
                    t.live.iter().for_each(|c| w.add(Wire::of(c)));
                    w
                };
                let lost = if self.transport.is_quic() { w.lost } else { bench::tcp_retransmitted() };
                io.write_all(&[proto::OPEN_OK]).await?;
                io.write_all(&[w.sent.to_be_bytes(), lost.to_be_bytes()].concat()).await?;
                io.shutdown().await
            }
        }
    }

    async fn refuse(&self, mut io: BoxIo, code: u8, port: u16) -> io::Result<()> {
        io.write_all(&[code]).await?;
        io.shutdown().await?;
        Err(io::Error::other(self.refusal(code, port)))
    }
    fn refusal(&self, code: u8, port: u16) -> String {
        format!("target {}:{port}: {}", self.target, proto::open_error(code))
    }

    /// Connect to a target port if that is allowed now; otherwise the status byte why not.
    async fn reach(&self, port: u16) -> Result<(SemaphorePermit<'_>, TcpStream), u8> {
        if !self.allowed(port) {
            return Err(proto::OPEN_DENIED);
        }
        let permit = self.conns.try_acquire().map_err(|_| proto::OPEN_LIMIT)?;
        match tokio::time::timeout(TARGET_TIMEOUT, TcpStream::connect((self.sh.place(port, self.target), port))).await {
            Ok(Ok(s)) => {
                tune(&s);
                Ok((permit, s))
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => Err(proto::OPEN_REFUSED),
            _ => Err(proto::OPEN_UNREACHABLE),
        }
    }

    async fn serve_tcp(&self, mut io: BoxIo, port: u16) -> io::Result<()> {
        let (_permit, sock) = match self.reach(port).await {
            Ok(x) => x,
            Err(code) => return self.refuse(io, code, port).await,
        };
        let _g = Gauge::new(&self.sh.st.counters.tcp_active);
        io.write_all(&[proto::OPEN_OK]).await?;
        io.flush().await?;
        let st = Meter::new(&self.sh.st);
        tokio::select! {
            r = relay(sock, io, &st, false) => r,
            () = self.sh.withdrawn(port) => Ok(()),
        }
    }

    async fn serve_spread(&self, mut io: BoxIo, port: u16, group: u32) -> io::Result<()> {
        let (_permit, sock) = match self.reach(port).await {
            Ok(x) => x,
            Err(code) => return self.refuse(io, code, port).await,
        };
        let Some((_member, more)) = self.groups.start(group) else {
            return self.refuse(io, proto::OPEN_LIMIT, port).await;
        };
        let _g = Gauge::new(&self.sh.st.counters.tcp_active);
        io.write_all(&[proto::OPEN_OK]).await?;
        io.flush().await?;
        let (st, bulk) = (Meter::new(&self.sh.st), Notify::new());
        tokio::select! {
            r = spread::run(sock, io, spread::End::Exit, more, &bulk, &st) => r,
            () = self.sh.withdrawn(port) => Ok(()),
        }
    }
    /// The connection answers for itself, after it has the link: nothing may come on a link
    /// it does not know yet.
    async fn serve_join(&self, io: BoxIo, group: u32) -> io::Result<()> {
        let mut io = match self.groups.find(group) {
            Some(to) => match to.send(io).await {
                Ok(()) => return Ok(()),
                Err(e) => e.0,
            },
            None => io,
        };
        // It may just have ended; that is nothing to report.
        io.write_all(&[proto::OPEN_UNREACHABLE]).await?;
        io.shutdown().await
    }

    async fn serve_udp(&self, mut io: BoxIo, port: u16, id: u32, dg: Option<Beside>) -> io::Result<()> {
        if !self.allowed(port) {
            return self.refuse(io, proto::OPEN_DENIED, port).await;
        }
        let Ok(_permit) = self.flows.try_acquire() else {
            return self.refuse(io, proto::OPEN_LIMIT, port).await;
        };
        let _g = Gauge::new(&self.sh.st.counters.udp_active);
        let dest = SocketAddr::new(self.sh.place(port, self.target), port);
        let any: IpAddr = if dest.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        let sock = std::net::UdpSocket::bind((any, 0))?;
        sock.connect(dest)?; // the kernel drops datagrams from anyone else
        crate::sys::grow_buffers(&sock, 2 << 20);
        let sock = udp::Batch::new(sock)?;
        // Register before confirming so no datagram can arrive too early.
        let flow = dg.map(|d| d.flow(id));
        io.write_all(&[proto::OPEN_OK]).await?;
        io.flush().await?;
        let (tx, rx) = mpsc::channel(link::FLOW_QUEUE);
        let st = &Meter::new(&self.sh.st);
        let local = async {
            loop {
                let r = sock.recv(|_, _, d| {
                    if tx.try_send(Bytes::copy_from_slice(d)).is_err() {
                        st.counters.udp_dropped.fetch_add(1, Relaxed);
                    }
                });
                if r.await.is_err() {
                    // e.g. port unreachable; the service may come back
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };
        tokio::select! {
            r = udp::relay(io, flow, true, rx, &sock, dest, None, st, self.udp_idle) => r,
            () = local => Ok(()),
            () = self.sh.withdrawn(port) => Ok(()),
        }
    }
}

async fn read_open(io: &mut BoxIo) -> io::Result<Open> {
    let mut b = [0; 7];
    io.read_exact(&mut b).await?;
    Open::decode(b).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Discard at most about `limit` bytes; closing the stream stops the sender.
async fn bench_sink(io: &mut BoxIo, limit: u64) -> io::Result<()> {
    io.write_all(&[proto::OPEN_OK]).await?;
    io.flush().await?;
    let (mut buf, mut n) = (vec![0u8; 64 * 1024], 0u64);
    while n < limit {
        match io.read(&mut buf).await? {
            0 => break,
            k => n += k as u64,
        }
    }
    io.write_all(&n.to_be_bytes()).await?;
    io.shutdown().await
}
async fn bench_take(io: BoxIo, limit: u64) -> io::Result<()> {
    let (mut r, mut w) = tokio::io::split(io);
    w.write_all(&[proto::OPEN_OK]).await?;
    w.flush().await?;
    let n = AtomicU64::new(0);
    let read = async {
        let (mut buf, mut turn) = (vec![0u8; 64 * 1024], 0u32);
        while n.load(Relaxed) < limit {
            // Otherwise the reports wait for a pause of the sender.
            turn += 1;
            if turn.is_multiple_of(crate::lab::TURN) {
                tokio::task::yield_now().await;
            }
            match r.read(&mut buf).await? {
                0 => break,
                k => n.fetch_add(k as u64, Relaxed),
            };
        }
        Ok::<_, io::Error>(())
    };
    let report = async {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            w.write_all(&n.load(Relaxed).to_be_bytes()).await?;
            w.flush().await?;
        }
    };
    tokio::select! { r = read => r?, r = report => return r }
    w.write_all(&n.load(Relaxed).to_be_bytes()).await?;
    w.shutdown().await
}
/// Send until time is up, or `limit` bytes for an older server that asked for so many.
async fn bench_source(io: &mut (impl AsyncWrite + Unpin), ms: u32, limit: u64, dg: Option<Beside>) -> io::Result<()> {
    io.write_all(&[proto::OPEN_OK]).await?;
    let lost = || match &dg {
        Some(Beside::Quic(d)) => d.lost_bytes(),
        _ => bench::tcp_retransmitted(),
    };
    let (buf, end, base) = (vec![0u8; 16 * 1024], Instant::now() + Duration::from_millis(ms.into()), lost());
    let mut sent = 0;
    while Instant::now() < end {
        // All streams of the test see the same losses, so each counts them fully.
        let left = limit.saturating_sub(sent + lost().saturating_sub(base)).min(buf.len() as u64);
        if left == 0 {
            break;
        }
        io.write_all(&buf[..left as usize]).await?;
        sent += left;
    }
    io.shutdown().await
}

fn tls_reason(e: &io::Error) -> String {
    let s = e.to_string();
    if s.contains("pairing token") { "server identity does not match the pairing token".into() } else { s }
}
