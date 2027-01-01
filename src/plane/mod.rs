//! IP tunnels whose packets pass through TITAN: TITAN UDP, Raw TCP, ICMP, Spoof and the VIP profiles. ESP uses the session
//! part of it and leaves the packets to the kernel.
//!
//! Each worker owns one queue of the TUN device and one socket, with one thread for each
//! direction. The kernel keeps a connection on one queue, so its packets stay in order.
//! Threads sleep in `poll`; with busy polling they look again for a while before.
pub mod esp;
pub mod fec;
pub mod fusion;
pub mod offload;
pub mod raw;
pub mod session;
pub mod shape;
pub mod socks;
pub mod stream;

use crate::config::Transport;
use crate::options::{Correction, Options, Profile, Side, TuningProfile, Vip};
use crate::ping::checksum;
use crate::status::{Level, Status, now};
use crate::sys::{self, Queue};
use fec::{Decoder, Encoder, More, Plan};
use fusion::Fusion;
use offload::{Joiner, VNET, split};
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use serde::Serialize;
use session::{DATA, HEAD, HELLO, Identity, LOST, Offer, PARITY, PROBE, Pending, REPLY, Session, TAG};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// What a mode means in numbers. All of them are applied, and shown as they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Tuning {
    pub workers: u16,
    pub busy_poll_us: u32,
    /// Socket buffer asked for, in bytes.
    pub buffer: u32,
    /// For sending, if it has a size of its own.
    pub send_buffer: u32,
    /// Most packets sealed before they are sent.
    pub batch: u16,
    /// Packets the interface may hold.
    pub queue: u32,
    /// Place in this server's own output queues.
    pub priority: u8,
}
impl Tuning {
    pub fn of(t: Transport, o: &Options) -> Self {
        if t.is_vip() {
            return Self::vip(o);
        }
        let cpus = std::thread::available_parallelism().map_or(1, usize::from).min(8) as u16;
        if t == Transport::Spoof && o.mode != Profile::Gaming {
            // Forged-source paths are lossy and per-packet work is ours alone:
            // many workers, large socket buffers and large batches, as the
            // fast crafted-packet tunnels do, instead of the general numbers.
            return Self {
                workers: if o.socks.is_some() {
                    1
                } else if o.workers == 0 {
                    cpus
                } else {
                    o.workers
                },
                busy_poll_us: o.busy_poll_us,
                buffer: 16 << 20,
                send_buffer: 16 << 20,
                batch: 256,
                queue: 4000,
                priority: 0,
            };
        }
        let (many, buffer, batch, queue, priority) = match o.mode {
            Profile::Throughput => (cpus, 8 << 20, 64, 1000, 0),
            Profile::Gaming => (1, 512 << 10, 1, 100, 6),
            Profile::ThroughputGaming => (cpus, 2 << 20, 16, 500, 0),
        };
        let workers = if o.socks.is_some() {
            1 // one association with the proxy
        } else if o.workers == 0 {
            many
        } else {
            o.workers
        };
        Self { workers, busy_poll_us: o.busy_poll_us, buffer, send_buffer: buffer, batch, queue, priority }
    }
    fn vip(o: &Options) -> Self {
        let v = &o.vip;
        let cpus = std::thread::available_parallelism().map_or(1, usize::from) as u16;
        let (many, buffer, most, queue, priority) = match v.tuning_profile {
            TuningProfile::Balanced => (cpus.min(4), 8 << 20, 64, 1000, 0),
            TuningProfile::Fast => (cpus.min(8), 16 << 20, 256, 4000, 0),
            TuningProfile::Latency => (1, 512 << 10, 1, 100, 6),
            TuningProfile::Resource => (1, 1 << 20, 32, 500, 0),
        };
        let (many, batch) = if v.auto_tuning { (many, v.batch_size.min(most)) } else { (1, v.batch_size) };
        let or = |n: u32| if n == 0 { buffer } else { n };
        Self {
            workers: if o.workers == 0 { many } else { o.workers },
            busy_poll_us: o.busy_poll_us,
            buffer: or(v.so_rcvbuf),
            send_buffer: or(v.so_sndbuf),
            batch,
            queue,
            priority,
        }
    }
    pub fn buffers(&self, s: &impl std::os::fd::AsFd) {
        sys::receive_buffer(s, self.buffer as i32);
        sys::send_buffer(s, self.send_buffer as i32);
    }
}

/// Signs of life of a session.
#[derive(Debug, Clone, Copy)]
pub struct Beat {
    /// After this time without packets of our own one is sent.
    keepalive: Duration,
    /// Longer than a keepalive: the client asks whether the server still knows it.
    doubt: Duration,
    /// Nothing of the peer for this long: the session is over.
    silence: Duration,
}
impl Default for Beat {
    fn default() -> Self {
        Self { keepalive: Duration::from_secs(5), doubt: Duration::from_secs(8), silence: Duration::from_secs(20) }
    }
}
impl Beat {
    pub fn of(v: &Vip) -> Self {
        let (a, b) =
            (Duration::from_secs(v.heartbeat_interval.into()), Duration::from_secs(v.heartbeat_timeout.into()));
        Self { keepalive: a, doubt: a + (b - a.min(b)) / 3, silence: b }
    }
}

struct Path {
    to: SocketAddr,
    /// Own address the peer sends to.
    from: Option<IpAddr>,
}

/// State of the connection with the other end, shared by all threads.
pub struct Link {
    sessions: RwLock<Vec<Arc<Session>>>,
    send: RwLock<Option<Arc<Session>>>,
    /// Counts changes of the two above, so that threads can keep copies.
    turn: AtomicU32,
    /// Where each worker of the peer sends from.
    paths: Vec<RwLock<Option<Path>>>,
    /// Only this address may have a session; `None` = any that proves who it is.
    fixed: Option<IpAddr>,
    epoch: Instant,
    heard: AtomicU64,
    said: AtomicU64,
    hinted: AtomicU64,
    /// What this end misses, and what the other end does: tenths of a per cent and one;
    /// 0 = not known.
    missing: AtomicU8,
    missed: AtomicU8,
    decoders: Vec<Mutex<Decoder>>,
    /// The connections inside take loss well.
    light: AtomicBool,
    /// Packets may come twice, by two paths, and parity by another one than its packets.
    twice: bool,
    control: mpsc::Sender<(SocketAddr, Option<IpAddr>, Vec<u8>)>,
    pub st: Arc<Status>,
}
fn read<T>(l: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(PoisonError::into_inner)
}
fn write<T>(l: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(PoisonError::into_inner)
}

type Messages = mpsc::Receiver<(SocketAddr, Option<IpAddr>, Vec<u8>)>;

impl Link {
    pub fn new(fixed: Option<IpAddr>, st: Arc<Status>) -> (Arc<Self>, Messages) {
        Self::over(fixed, st, false)
    }
    /// `twice`: several paths, see `fusion`.
    pub fn over(fixed: Option<IpAddr>, st: Arc<Status>, twice: bool) -> (Arc<Self>, Messages) {
        let (control, rx) = mpsc::channel(32);
        let l = Self {
            sessions: RwLock::default(),
            send: RwLock::default(),
            turn: AtomicU32::new(0),
            paths: (0..session::LANES).map(|_| RwLock::default()).collect(),
            fixed,
            epoch: Instant::now(),
            heard: AtomicU64::new(0),
            said: AtomicU64::new(0),
            hinted: AtomicU64::new(0),
            missing: AtomicU8::new(0),
            missed: AtomicU8::new(0),
            decoders: (0..session::LANES)
                .map(|_| if twice { Mutex::new(Decoder::apart()) } else { Mutex::default() })
                .collect(),
            light: AtomicBool::new(false),
            twice,
            control,
            st,
        };
        (Arc::new(l), rx)
    }
    fn clock(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }
    pub fn silent(&self) -> Duration {
        Duration::from_millis(self.clock().saturating_sub(self.heard.load(Relaxed)))
    }
    pub fn quiet(&self) -> Duration {
        Duration::from_millis(self.clock().saturating_sub(self.said.load(Relaxed)))
    }
    pub fn session(&self) -> Option<Arc<Session>> {
        read(&self.send).clone()
    }
    /// A new session takes over; the ones before stay for packets that are on their way.
    fn add(&self, s: Arc<Session>) {
        let mut all = write(&self.sessions);
        all.retain(|x| !x.old());
        let n = all.len();
        if n > 2 {
            all.drain(..n - 2);
        }
        all.push(s.clone());
        drop(all);
        if s.confirmed.load(Relaxed) {
            *write(&self.send) = Some(s);
        }
        self.heard.store(self.clock(), Relaxed);
        self.turn.fetch_add(1, Relaxed);
    }
    fn end(&self) {
        write(&self.sessions).clear();
        *write(&self.send) = None;
        self.turn.fetch_add(1, Relaxed);
    }
    fn plan(&self, mode: Correction) -> Option<Plan> {
        // The first packets decide how fast a connection becomes.
        Plan::of(mode, self.light.load(Relaxed), self.missed.load(Relaxed).checked_sub(1).unwrap_or(fec::UNKNOWN))
    }
    pub fn peer(&self) -> Option<SocketAddr> {
        read(&self.paths[0]).as_ref().map(|p| p.to)
    }
    fn set_path(&self, lane: usize, to: SocketAddr, from: Option<IpAddr>) {
        let same = read(&self.paths[lane]).as_ref().is_some_and(|p| p.to == to && p.from == from);
        if !same {
            *write(&self.paths[lane]) = Some(Path { to, from });
            self.turn.fetch_add(1, Relaxed);
        }
    }
    fn lane<T>(&self, lane: u8, f: impl FnOnce(&mut Decoder) -> T) -> T {
        f(&mut self.decoders[usize::from(lane)].lock().unwrap_or_else(PoisonError::into_inner))
    }
    /// Packets that have waited long enough for a missing one. `true`: others still wait.
    /// Only on the lanes that arrive at this worker: two that write packets of one connection
    /// would mix up their order.
    fn release(&self, wait: Duration, more: &mut More) -> bool {
        let (mut lanes, mut waits) = (more.lanes, false);
        while lanes != 0 {
            let lane = lanes.trailing_zeros() as u8;
            waits |= self.lane(lane, |d| {
                if self.twice {
                    let s = read(&self.sessions).iter().find(|s| s.local == d.session()).cloned();
                    d.late(None, wait, |k| s.as_ref().is_some_and(|s| s.repaired(lane, k)), more);
                }
                d.release(wait, more);
                d.holds()
            });
            lanes &= lanes - 1;
        }
        waits
    }
    fn path(&self, lane: usize) -> Option<(SocketAddr, Option<IpAddr>)> {
        let one = |i: usize| read(&self.paths[i]).as_ref().map(|p| (p.to, p.from));
        one(lane).or_else(|| one(0))
    }
    /// One datagram. Payload packets are opened in place: their position and length.
    /// Anything that proves nothing is dropped without an answer. Packets that could be made
    /// again with it are put into `more`.
    fn incoming(
        &self,
        all: &[Arc<Session>],
        from: SocketAddr,
        to: Option<IpAddr>,
        p: &mut [u8],
        more: &mut More,
    ) -> Option<(usize, usize)> {
        match *p.first()? {
            kind @ (DATA | PARITY | PROBE) if p.len() >= HEAD + TAG => {
                let id = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
                let Some(s) = all.iter().find(|s| s.local == id) else {
                    // The peer still uses a session of before a restart. Only the address that
                    // was configured is told so; everybody else gets no sign of life.
                    let t = self.clock();
                    if self.fixed == Some(from.ip()) && t.saturating_sub(self.hinted.load(Relaxed)) > 500 {
                        self.hinted.store(t, Relaxed);
                        let _ = self.control.try_send((from, to, p[..8].to_vec()));
                    }
                    return None;
                };
                if self.fixed.is_some_and(|a| a != from.ip()) {
                    return None;
                }
                let Some(n) = s.open(p) else {
                    if self.twice {
                        return None; // nearly always the second copy
                    }
                    self.st.counters.auth_failures.fetch_add(1, Relaxed);
                    return None;
                };
                if !s.confirmed.swap(true, Relaxed) {
                    *write(&self.send) = Some(s.clone());
                    self.turn.fetch_add(1, Relaxed);
                }
                self.heard.store(self.clock(), Relaxed);
                let k = u64::from_be_bytes(std::array::from_fn(|i| p[8 + i]));
                if kind == PROBE {
                    return Some((HEAD, n));
                }
                if kind == PARITY {
                    let lane = p[1] - session::LANES as u8;
                    more.lanes |= if self.twice { 1 << lane } else { 0 };
                    let take = |k| s.repaired(lane, k);
                    self.lane(lane, |d| d.parity(id, k, (p[2], p[3]), &p[HEAD..HEAD + n], take, more));
                    return None;
                }
                self.set_path(usize::from(p[1]), from, to);
                if p[2] != 0 && p[2] != self.missed.load(Relaxed) {
                    self.missed.store(p[2], Relaxed);
                }
                // With several paths also those that nothing repairs have their place.
                if p[3] != 0 || self.twice {
                    more.lanes |= 1 << p[1];
                    let place = more.at.len();
                    let turn = self.lane(p[1], |d| d.arrive(id, k, &p[HEAD..HEAD + n], more));
                    if self.twice && turn {
                        // It goes before what was waiting for it, and before what is repaired now.
                        more.put(place, &p[HEAD..HEAD + n]);
                    }
                    if self.twice {
                        let take = |k| s.repaired(p[1], k);
                        self.lane(p[1], |d| d.late(Some(k), Duration::ZERO, take, more));
                        return None;
                    }
                    if !turn {
                        return None;
                    }
                }
                (n > 0).then_some((HEAD, n))
            }
            HELLO | REPLY | LOST if p.len() < 512 => {
                // A full queue loses handshakes, never memory.
                let _ = self.control.try_send((from, to, p.to_vec()));
                None
            }
            _ => None,
        }
    }
}

/// Everything needed to carry packets.
pub struct Setup<'a> {
    pub ifname: &'a str,
    pub transport: Transport,
    pub options: &'a Options,
    pub side: Side,
    pub local: Option<IpAddr>,
    pub remote: IpAddr,
    pub port: u16,
    pub ttl: u8,
    /// ICMP: tells tunnels between the same two servers apart.
    pub id: u16,
}

/// What was asked for, and what the kernel gave.
#[derive(Debug, Clone, Serialize)]
pub struct Active {
    #[serde(flatten)]
    pub tuning: Tuning,
    /// Queues of the interface.
    pub queues: u16,
    /// "tcp4+tcp6", "tcp4" or "off".
    pub offload: &'static str,
    /// Datagrams handed to the kernel at once.
    pub gso: usize,
    pub gro: usize,
    pub socket_busy_poll: bool,
    /// Why something asked for is not there.
    pub notes: Vec<String>,
}

enum Wire {
    Udp {
        sock: UdpSocket,
        state: UdpSocketState,
    },
    Icmp {
        sock: Socket,
        requester: bool,
        id: u16,
    },
    Tcp(Arc<stream::Net>),
    Raw(raw::Raw),
    /// One socket for each path, and what all workers know about the paths.
    Fusion(Vec<raw::Raw>, Arc<Fusion>),
}

pub struct Plane {
    correction: Correction,
    queues: Vec<Queue>,
    wires: Vec<Arc<Wire>>,
    pub active: Active,
    stop: UnixStream,
    stopped: UnixStream,
}

const ICMP_HEAD: usize = 12;
const ICMP_MAGIC: [u8; 3] = *b"TTN";
/// Room for one packet of any size this interface can have.
const PACKET: usize = 65535 + 64;

fn bound(domain: Domain, kind: Type, proto: Option<Protocol>, s: &Setup<'_>) -> Result<Socket, String> {
    let e = |w: &'static str| move |e: io::Error| format!("{w}: {e}");
    let sock = Socket::new(domain, kind.nonblocking().cloexec(), proto).map_err(e("socket"))?;
    if let Some(n) = &s.options.nic {
        sock.bind_device(Some(n.as_bytes())).map_err(|x| format!("cannot use the network interface {n}: {x}"))?;
    }
    Ok(sock)
}
/// A socket of the tunnel's port, or of any port at the client.
pub fn udp_socket(s: &Setup<'_>, shared: bool) -> Result<UdpSocket, String> {
    let v6 = s.local.unwrap_or(s.remote).is_ipv6();
    let sock = bound(if v6 { Domain::IPV6 } else { Domain::IPV4 }, Type::DGRAM, None, s)?;
    let any: IpAddr = if v6 { std::net::Ipv6Addr::UNSPECIFIED.into() } else { std::net::Ipv4Addr::UNSPECIFIED.into() };
    let port = if s.side == Side::Server { s.port } else { 0 };
    if shared && port != 0 {
        sock.set_reuse_port(true).map_err(|e| e.to_string())?;
    }
    let at = SocketAddr::new(s.local.unwrap_or(any), port);
    sock.bind(&at.into()).map_err(|e| {
        if e.kind() == io::ErrorKind::AddrInUse {
            format!("UDP port {port} is already in use")
        } else {
            format!("cannot use {at}: {e}")
        }
    })?;
    let _ = if v6 { sock.set_unicast_hops_v6(s.ttl.into()) } else { sock.set_ttl_v4(s.ttl.into()) };
    Ok(sock.into())
}

impl Plane {
    /// Create the interface and the sockets. Nothing is sent yet.
    pub fn open(s: &Setup<'_>) -> Result<Self, String> {
        let tuning = Tuning::of(s.transport, s.options);
        let mut notes = Vec::new();
        let udp = matches!(s.transport, Transport::Udp | Transport::VipUdp);
        let multi = tuning.workers > 1;
        let want = !s.options.no_offload;
        let mut queues = Vec::new();
        let first = sys::tun_queue(s.ifname, true, multi, want).or_else(|e| {
            if e.kind() == io::ErrorKind::ResourceBusy || e.raw_os_error() == Some(libc::EBUSY) {
                return Err(e);
            }
            notes.push(format!("the kernel refused an interface with queues and large packets ({e})"));
            sys::tun_queue(s.ifname, true, false, false)
        });
        queues.push(first.map_err(|e| format!("cannot create interface {}: {e}", s.ifname))?);
        while multi && notes.is_empty() && queues.len() < usize::from(tuning.workers) {
            match sys::tun_queue(s.ifname, false, true, want) {
                Ok(q) => queues.push(q),
                Err(e) => {
                    notes.push(format!("the kernel gave {} of {} queues ({e})", queues.len(), tuning.workers));
                    break;
                }
            }
        }
        let n = queues.len();
        let offload = match (queues[0].vnet, queues[0].large) {
            (true, (true, true)) => "tcp4+tcp6",
            (true, (true, false)) => "tcp4",
            _ => {
                if want {
                    notes.push("the kernel does not hand over large packets".into());
                }
                "off"
            }
        };
        let (mut wires, mut busy) = (Vec::new(), tuning.busy_poll_us > 0);
        let net =
            (s.transport == Transport::Rawtcp).then(|| stream::Net::open(s, tuning, n)).transpose()?.map(Arc::new);
        let raw = match raw::Kind::of(s.transport, s.options, s.side) {
            Some(k) => Some(Arc::new(raw::Shared::open(s, k)?)),
            None => None,
        };
        let fused = if s.transport == Transport::Fusion {
            let all = fusion::kinds(s.side).map(|k| raw::Shared::open(s, k).map(Arc::new));
            Some((all.into_iter().collect::<Result<Vec<_>, _>>()?, Arc::new(Fusion::new(n))))
        } else {
            None
        };
        for i in 0..n {
            let wire = if let Some((all, f)) = &fused {
                let open = |r: &Arc<raw::Shared>| raw::Raw::open(s, r.clone(), &tuning, i, n);
                Wire::Fusion(all.iter().map(open).collect::<Result<_, _>>()?, f.clone())
            } else if let Some(n) = &net {
                Wire::Tcp(n.clone())
            } else if let Some(r) = &raw {
                Wire::Raw(raw::Raw::open(s, r.clone(), &tuning, i, n)?)
            } else if udp {
                let sock = udp_socket(s, n > 1)?;
                let state = UdpSocketState::new((&sock).into()).map_err(|e| format!("socket: {e}"))?;
                // quinn-udp forbids fragments; large packets of the user must get through.
                sys::allow_fragmentation(&sock);
                if i == 0 && n > 1 && s.side == Side::Server {
                    // Belongs to the whole group. Without it the kernel spreads by address,
                    // which works as well, only less evenly.
                    if let Err(e) = sys::steer_by_second_byte(&sock) {
                        notes.push(format!("packets are not steered to their worker ({e})"));
                    }
                }
                tuning.buffers(&sock);
                sys::priority(&sock, tuning.priority.into());
                busy &= tuning.busy_poll_us == 0 || sys::busy_poll(&sock, tuning.busy_poll_us).is_ok();
                Wire::Udp { sock, state }
            } else {
                let requester = s.side == Side::Client;
                let sock = bound(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4), s)?;
                let e = |w: &'static str| move |e: io::Error| format!("{w}: {e}");
                sys::icmp_accept_only(&sock, false, if requester { 0 } else { 8 }).map_err(e("ICMP filter"))?;
                if let Some(l) = s.local {
                    sock.bind(&SockAddr::from(SocketAddr::new(l, 0))).map_err(e("bind"))?;
                }
                // Connected: the kernel only delivers packets from the peer address.
                sock.connect(&SockAddr::from(SocketAddr::new(s.remote, 0))).map_err(e("connect"))?;
                sock.set_ttl_v4(s.ttl.into()).map_err(e("ttl"))?;
                // Every raw socket gets every packet: only the first one is read.
                sys::grow_buffers(&sock, if i == 0 { tuning.buffer as i32 } else { 1 << 20 });
                sys::priority(&sock, tuning.priority.into());
                Wire::Icmp { sock, requester, id: s.id }
            };
            wires.push(Arc::new(wire));
        }
        if tuning.busy_poll_us > 0 && !busy {
            notes.push("the socket refused busy polling; TITAN's own loop does it".into());
        }
        // Asked-for buffers are not always given (net.core.rmem_max caps them
        // without CAP_NET_ADMIN): say what the kernel really gave, as it
        // reports twice the usable size.
        let given = match &*wires[0] {
            Wire::Udp { sock, .. } => sys::buffer_sizes(sock),
            Wire::Raw(r) => sys::buffer_sizes(&r.sock),
            Wire::Fusion(r, _) => sys::buffer_sizes(&r[0].sock),
            Wire::Icmp { sock, .. } => sys::buffer_sizes(sock),
            Wire::Tcp(_) => None,
        };
        if let Some((rcv, snd)) = given
            && (i64::from(rcv) < i64::from(tuning.buffer) || i64::from(snd) < i64::from(tuning.send_buffer))
        {
            notes.push(format!(
                "socket buffers are {} MiB receive / {} MiB send, not the {} MiB asked for (net.core.rmem_max/wmem_max)",
                rcv / 2 / (1 << 20),
                snd / 2 / (1 << 20),
                tuning.buffer / (1 << 20)
            ));
        }
        let (gso, gro) = match &*wires[0] {
            Wire::Udp { state, .. } => (state.max_gso_segments(), state.gro_segments()),
            Wire::Raw(_) | Wire::Fusion(..) => (sys::MANY, 1),
            Wire::Icmp { .. } | Wire::Tcp(_) => (1, 1),
        };
        let (stop, stopped) = UnixStream::pair().map_err(|e| e.to_string())?;
        let active = Active { tuning, queues: n as u16, offload, gso, gro, socket_busy_poll: busy, notes };
        let correction = if repairs(s.transport) { s.options.error_correction } else { Correction::Off };
        Ok(Self { correction, queues, wires, active, stop, stopped })
    }

    /// Start the threads. They end when `Running` is dropped.
    pub fn start(self, link: Arc<Link>, prefix: Option<Arc<[u8]>>) -> Result<Running, String> {
        let mut threads = Vec::new();
        let t = self.active.tuning;
        let quit = Arc::new(AtomicBool::new(false));
        let queues: Vec<_> = self.queues.into_iter().map(Arc::new).collect();
        let limit = match self.wires.first().map(|w| &**w) {
            // One write takes any number of them.
            Some(Wire::Tcp(n)) => {
                let _ = n.queues.set(queues.clone());
                usize::from(t.batch)
            }
            Some(Wire::Raw(_) | Wire::Fusion(..)) => usize::from(t.batch),
            _ => usize::from(t.batch).min(self.active.gso.max(1) * 4),
        }
        .max(1);
        if let Some(Wire::Fusion(..)) = self.wires.first().map(|w| &**w) {
            let (w, l) = (self.wires[0].clone(), link.clone());
            let (stop, q) = (self.stopped.try_clone().map_err(|e| e.to_string())?, quit.clone());
            let b = std::thread::Builder::new().name("titan-paths".into());
            threads.push(b.spawn(move || paths(&w, &l, &stop, &q)).map_err(|e| format!("cannot start a worker: {e}"))?);
        }
        for (i, (q, w)) in queues.into_iter().zip(&self.wires).enumerate() {
            let lane = i as u8;
            let common = |q: &Arc<Queue>| -> io::Result<Worker> {
                Ok(Worker {
                    queue: q.clone(),
                    wire: w.clone(),
                    link: link.clone(),
                    stop: self.stopped.try_clone()?,
                    quit: quit.clone(),
                    lane,
                    batch: limit,
                    correction: self.correction,
                    hold: if t.batch == 1 { Duration::from_millis(1) } else { Duration::from_millis(5) },
                    spin: Duration::from_micros(t.busy_poll_us.into()),
                    prefix: prefix.clone(),
                })
            };
            let spawn = |name: String, f: Box<dyn FnOnce() + Send>| std::thread::Builder::new().name(name).spawn(f);
            let e = |e: io::Error| format!("cannot start a worker: {e}");
            let a = common(&q).map_err(e)?;
            threads.push(spawn(format!("titan-tx{i}"), Box::new(move || a.outbound())).map_err(e)?);
            if i == 0 || !matches!(**w, Wire::Icmp { .. }) {
                let b = common(&q).map_err(e)?;
                threads.push(spawn(format!("titan-rx{i}"), Box::new(move || b.inbound())).map_err(e)?);
            }
        }
        Ok(Running { wires: self.wires, active: self.active, stop: Some(self.stop), quit, threads })
    }
}

pub struct Running {
    wires: Vec<Arc<Wire>>,
    pub active: Active,
    /// Closing it ends the threads.
    stop: Option<UnixStream>,
    quit: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}
impl Running {
    /// Did a worker end by itself? Then the tunnel must be built again.
    pub fn broken(&self) -> bool {
        self.threads.iter().any(|t| t.is_finished())
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        // A busy worker looks at the flag, a sleeping one is woken.
        self.quit.store(true, Relaxed);
        self.stop = None;
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

struct Worker {
    queue: Arc<Queue>,
    wire: Arc<Wire>,
    link: Arc<Link>,
    stop: UnixStream,
    quit: Arc<AtomicBool>,
    lane: u8,
    batch: usize,
    correction: Correction,
    /// An incomplete group of packets gets its parity after this time.
    hold: Duration,
    spin: Duration,
    /// Stands in front of every datagram: the header for a SOCKS5 relay.
    prefix: Option<Arc<[u8]>>,
}

/// Packets that wait to be sent, one behind the other.
struct Out {
    buf: Vec<u8>,
    used: usize,
    sizes: Vec<usize>,
}
/// FUSION: packets of a batch that take another path than the rest of it.
struct Aside {
    /// Second copies, and parity.
    copies: Out,
    parity: Out,
    way: fusion::Way,
}
/// A packet of UDP that is short enough to go two ways at once.
fn small(p: &[u8], most: usize) -> bool {
    p.len() <= most
        && match p.first().map(|b| b >> 4) {
            Some(4) => p.get(9) == Some(&17),
            Some(6) => p.get(6) == Some(&17),
            _ => false,
        }
}
/// The probes of FUSION, on all paths.
fn paths(w: &Wire, l: &Link, stop: &UnixStream, quit: &AtomicBool) {
    let Wire::Fusion(all, f) = w else { return };
    let mut shown = Instant::now();
    let mut next = 0u64;
    while !quit.load(Relaxed) {
        let now = l.clock();
        let wait = match (l.session(), l.peer()) {
            (Some(s), Some(to)) => {
                let wait = f.round(now, s.local);
                for (i, r) in all.iter().enumerate() {
                    let mut b = [0u8; HEAD + fusion::PROBE + TAG];
                    b[HEAD..HEAD + fusion::PROBE].copy_from_slice(&f.probe(i, l.clock()));
                    let lane = session::LANES as u8 - 1;
                    let Some(k) = s.number(lane) else { continue };
                    if s.seal_as(PROBE, lane, k, [0; 2], &mut b, fusion::PROBE) {
                        f.sent(i, 1);
                        r.say(to, &b);
                    }
                }
                wait
            }
            _ => {
                f.over();
                100
            }
        };
        if shown.elapsed() >= Duration::from_secs(1) {
            shown = Instant::now();
            let v = f.show(now);
            l.st.update(|i| {
                if i.active.is_object() {
                    i.active["paths"] = v;
                }
            });
        }
        // Counted from the last one, so that the time it took does not add up.
        next = (next + wait).max(now + wait / 2).min(now + wait);
        let left = next.saturating_sub(l.clock()).max(1);
        sys::wait_any(std::iter::empty(), stop, left as i32);
    }
}

impl Joiner {
    /// Repaired packets, and those that waited for them.
    fn rest(
        &mut self,
        m: &mut More,
        c: &crate::status::Counters,
        (mut bytes, mut count): (u64, u64),
        out: &mut impl FnMut(&[IoSlice<'_>]),
    ) -> (u64, u64) {
        for (at, n) in std::mem::take(&mut m.at) {
            (bytes, count) = (bytes + n as u64, count + 1);
            self.push(&mut m.buf, at, n, out);
        }
        self.flush(&mut m.buf, out);
        c.fec_recovered.fetch_add(m.repaired, Relaxed);
        m.clear();
        (bytes, count)
    }
}

impl Worker {
    fn net(&self) -> &Arc<stream::Net> {
        match &*self.wire {
            Wire::Tcp(n) => n,
            _ => unreachable!("only Raw TCP has connections"),
        }
    }
    /// For another connection.
    fn again(&self) -> io::Result<Self> {
        Ok(Self {
            queue: self.queue.clone(),
            wire: self.wire.clone(),
            link: self.link.clone(),
            stop: self.stop.try_clone()?,
            quit: self.quit.clone(),
            prefix: None,
            ..*self
        })
    }
    /// Wait for something to read; `false` = stop. `last`: when there was something.
    fn rest(&self, fd: &impl std::os::fd::AsFd, last: Instant, wait: Option<Duration>) -> bool {
        if !self.spin.is_zero() && last.elapsed() < self.spin {
            std::hint::spin_loop();
            return true;
        }
        !sys::wait_either(fd, &self.stop, false, wait.map_or(-1, |w| w.as_millis() as i32 + 1))
    }

    fn outbound(self) {
        let tcp = matches!(*self.wire, Wire::Tcp(_));
        // The length of each packet stands before it in a connection.
        let mut front = match &*self.wire {
            Wire::Tcp(_) => 2,
            Wire::Raw(r) => r.all.kind.front(),
            _ => self.prefix.as_ref().map_or(0, |p| p.len()),
        };
        // Sealed for a session, in datagrams or connections.
        let udp = !matches!(*self.wire, Wire::Icmp { .. });
        let mut buf = vec![0u8; VNET + 65536];
        // One read can fill up to 64 KiB, which grows by the headers.
        let room = 65536 * 2 + PACKET;
        let mut out = Out { buf: vec![0; room + self.batch * 2048], used: 0, sizes: Vec::with_capacity(256) };
        let (mut turn, mut session, mut path) = (u32::MAX, None, None);
        let vnet = self.queue.vnet;
        let c = &self.link.st.counters;
        let mut last = Instant::now();
        let mut seq = 0u16;
        let mut group = Encoder::default();
        let mut plan = None;
        let lane = usize::from(self.lane);
        let mut aside = if let Wire::Fusion(all, f) = &*self.wire {
            let way = f.way(lane);
            front = all[way.main].all.kind.front();
            let new = || Out { buf: vec![0; room], used: 0, sizes: Vec::with_capacity(256) };
            Some(Aside { copies: new(), parity: new(), way })
        } else {
            None
        };
        // Games send more than that at once only when there is a lot to say.
        let most = if self.batch == 1 { 700 } else { 300 };
        loop {
            let mut idle = false;
            if group.open() && group.age() >= self.hold {
                self.close(&mut group, &mut out, &mut aside, session.as_ref(), path, front);
            }
            if self.quit.load(Relaxed) {
                return;
            }
            loop {
                let at = if vnet { 0 } else { VNET };
                let n = match (&self.queue.file).read(&mut buf[at..]) {
                    Ok(n) if n > 0 => at + n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        idle = true;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    _ => return,
                };
                let now = self.link.turn.load(Relaxed);
                if udp && now != turn {
                    self.close(&mut group, &mut out, &mut aside, session.as_ref(), path, front);
                    self.flush(&mut out, path, aside.as_ref().map_or(0, |a| a.way.main));
                    self.flush_aside(&mut aside, path);
                    (turn, session, path) = (now, self.link.session(), self.link.path(usize::from(self.lane)));
                    group.forget();
                }
                let missing = self.link.missing.load(Relaxed);
                if self.correction != Correction::Off {
                    let able = session.as_ref().is_some_and(|s| s.peer.repairs);
                    plan = self.link.plan(self.correction).filter(|_| able);
                    if aside.is_some() && able {
                        // A little always: the first loss of a path that fails is repaired too.
                        plan = plan.or(Some(Plan { data: 32, parity: 1 }));
                    }
                }
                let (mut bytes, mut count) = (0, 0);
                let mut dropped = 0;
                // Large packets of tiny segments grow most; what does not fit is lost.
                let space = out.buf.len() - PACKET.min(out.buf.len());
                let cut = split(&mut buf[..n], |len, fill| {
                    count += 1;
                    if len > PACKET - 64 || out.used > space || (tcp && HEAD + len + TAG > 65535) {
                        dropped += 1;
                        return;
                    }
                    let start = out.used;
                    if udp {
                        let Some(s): Option<&Arc<Session>> = session.as_ref().filter(|_| path.is_some()) else {
                            dropped += 1;
                            return;
                        };
                        let whole = front + HEAD + len + TAG;
                        let p = &mut out.buf[start..start + whole];
                        if tcp {
                            p[..2].copy_from_slice(&((whole - 2) as u16).to_be_bytes());
                        } else if let Some(x) = &self.prefix {
                            p[..front].copy_from_slice(x);
                        }
                        fill(&mut p[front + HEAD..front + HEAD + len]);
                        let twin = aside.is_some() && small(&p[front + HEAD..front + HEAD + len], most);
                        let Some(k) = s.number(self.lane) else {
                            dropped += 1;
                            return;
                        };
                        // A heartbeat in between ends the group; its last number is not ours.
                        let whole_group = !group.takes(k);
                        let mut full = false;
                        if let Some(plan) = plan.filter(|_| !whole_group) {
                            full = group.push(k, plan, &p[front + HEAD..front + HEAD + len]);
                        }
                        // All of them keep their place in the order, also those without a group.
                        let note = [missing, u8::from(plan.is_some())];
                        if !s.seal_as(DATA, self.lane, k, note, &mut p[front..], len) {
                            dropped += 1;
                            return;
                        }
                        if let (Wire::Raw(r), Some((to, _))) = (&*self.wire, path) {
                            r.head(p, to);
                        }
                        if let (Wire::Fusion(all, _), Some(a), Some((to, _))) = (&*self.wire, &mut aside, path) {
                            all[a.way.main].head(p, to);
                            if twin && a.way.second != a.way.main {
                                let r = &all[a.way.second];
                                let (o, at) = (r.all.kind.front(), a.copies.used);
                                let n = o + whole - front;
                                if let Some(b) = a.copies.buf.get_mut(at..at + n) {
                                    b[o..].copy_from_slice(&p[front..]);
                                    r.head(b, to);
                                    a.copies.used += n;
                                    a.copies.sizes.push(n);
                                }
                            }
                        }
                        out.used += whole;
                        out.sizes.push(whole);
                        if full || whole_group {
                            self.close(&mut group, &mut out, &mut aside, session.as_ref(), path, front);
                        }
                    } else if let Wire::Icmp { requester, id, .. } = *self.wire {
                        let whole = ICMP_HEAD + len;
                        let p = &mut out.buf[start..start + whole];
                        fill(&mut p[ICMP_HEAD..]);
                        seq = seq.wrapping_add(1);
                        icmp_head(p, requester, id, seq);
                        out.used += whole;
                        out.sizes.push(whole);
                    }
                    bytes += len as u64;
                });
                if cut.is_err() {
                    dropped += 1;
                }
                c.tx.fetch_add(bytes, Relaxed);
                c.tx_packets.fetch_add(count - dropped, Relaxed);
                if dropped > 0 {
                    c.dropped.fetch_add(dropped, Relaxed);
                }
                last = Instant::now();
                if out.sizes.len() >= self.batch || out.used + 65536 + PACKET > out.buf.len() {
                    break;
                }
            }
            self.flush(&mut out, path, aside.as_ref().map_or(0, |a| a.way.main));
            self.flush_aside(&mut aside, path);
            if let (Wire::Fusion(all, f), Some(a)) = (&*self.wire, &mut aside) {
                // All of a batch go the same way; the next one may go another.
                a.way = f.way(lane);
                front = all[a.way.main].all.kind.front();
            }
            let wait = group.open().then(|| self.hold.saturating_sub(group.age()));
            if idle && !self.rest(&self.queue.file, last, wait) {
                return;
            }
        }
    }

    /// The parity packets of a group go behind its packets.
    fn close(
        &self,
        group: &mut Encoder,
        out: &mut Out,
        aside: &mut Option<Aside>,
        s: Option<&Arc<Session>>,
        path: Option<(SocketAddr, Option<IpAddr>)>,
        mut front: usize,
    ) {
        let mut out = out;
        let mut by = None;
        if let (Wire::Fusion(all, _), Some(a)) = (&*self.wire, aside) {
            let r = &all[a.way.parity];
            (front, by, out) = (r.all.kind.front(), Some(r), &mut a.parity);
        }
        let (count, of, parity) = group.close();
        let (Some(s), Some((to, _))) = (s, path) else { return };
        for (k, b) in parity {
            let whole = front + HEAD + b.len() + TAG;
            let Some(p) = out.buf.get_mut(out.used..out.used + whole) else { return };
            if let Some(x) = &self.prefix {
                p[..front].copy_from_slice(x);
            }
            p[front + HEAD..front + HEAD + b.len()].copy_from_slice(b);
            if !s.seal_parity(self.lane, k, [count, of], &mut p[front..], b.len()) {
                return;
            }
            if let Wire::Raw(r) = &*self.wire {
                r.head(p, to);
            }
            if let Some(r) = by {
                r.head(p, to);
            }
            out.used += whole;
            out.sizes.push(whole);
            self.link.st.counters.fec_sent.fetch_add(1, Relaxed);
        }
    }

    fn flush_aside(&self, aside: &mut Option<Aside>, path: Option<(SocketAddr, Option<IpAddr>)>) {
        let (Wire::Fusion(all, f), Some(a)) = (&*self.wire, aside) else { return };
        for (out, by) in [(&mut a.copies, a.way.second), (&mut a.parity, a.way.parity)] {
            if out.sizes.is_empty() {
                continue;
            }
            if let Some((to, _)) = path {
                // Losing one of these loses nothing of the user.
                f.sent(by, out.sizes.len() as u64);
                all[by].data(to, &out.buf[..out.used], &out.sizes, &self.stop);
            }
            out.used = 0;
            out.sizes.clear();
        }
    }
    /// `by`: the path of FUSION.
    fn flush(&self, out: &mut Out, path: Option<(SocketAddr, Option<IpAddr>)>, by: usize) {
        if out.sizes.is_empty() {
            return;
        }
        match &*self.wire {
            Wire::Udp { sock, state } => {
                if let Some((to, from)) = path {
                    self.link.said.store(self.link.clock(), Relaxed);
                    let most = state.max_gso_segments().max(1);
                    let (mut i, mut at) = (0, 0);
                    while i < out.sizes.len() {
                        // Equal ones, and one shorter packet at the end.
                        let size = out.sizes[i];
                        let (mut n, mut len) = (1, size);
                        while i + n < out.sizes.len() && n < most {
                            let next = out.sizes[i + n];
                            if next > size || len + next > 65000 {
                                break;
                            }
                            (n, len) = (n + 1, len + next);
                            if next < size {
                                break;
                            }
                        }
                        let t = Transmit {
                            destination: to,
                            ecn: None,
                            contents: &out.buf[at..at + len],
                            segment_size: (n > 1).then_some(size),
                            src_ip: from,
                        };
                        if !self.send(sock, state, &t) {
                            let mut lost = 0;
                            for p in out.buf[at..at + len].chunks(size) {
                                let one = Transmit { contents: p, segment_size: None, ..t };
                                lost += u64::from(!(n > 1 && self.send(sock, state, &one)));
                            }
                            self.link.st.counters.dropped.fetch_add(lost, Relaxed);
                        }
                        (i, at) = (i + n, at + len);
                    }
                }
            }
            Wire::Tcp(net) => {
                let conn = path.and_then(|(to, _)| net.find(usize::from(self.lane), to));
                self.link.said.store(self.link.clock(), Relaxed);
                if !conn.is_some_and(|c| c.data(&out.buf[..out.used], &self.stop)) {
                    self.link.st.counters.dropped.fetch_add(out.sizes.len() as u64, Relaxed);
                }
            }
            Wire::Raw(r) => {
                self.link.said.store(self.link.clock(), Relaxed);
                let lost = match path {
                    Some((to, _)) => r.data(to, &out.buf[..out.used], &out.sizes, &self.stop),
                    None => out.sizes.len() as u64,
                };
                if lost > 0 {
                    self.link.st.counters.dropped.fetch_add(lost, Relaxed);
                }
            }
            Wire::Fusion(all, f) => {
                self.link.said.store(self.link.clock(), Relaxed);
                let n = out.sizes.len() as u64;
                // The way this worker took when it began with these packets.
                let lost = match path {
                    Some((to, _)) => {
                        f.used(n);
                        f.sent(by, n);
                        all[by].data(to, &out.buf[..out.used], &out.sizes, &self.stop)
                    }
                    None => n,
                };
                if lost > 0 {
                    self.link.st.counters.dropped.fetch_add(lost, Relaxed);
                }
            }
            Wire::Icmp { sock, .. } => {
                let mut at = 0;
                for n in &out.sizes {
                    let p = &out.buf[at..at + n];
                    let mut r = sock.send(p);
                    if matches!(&r, Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
                        sys::wait_either(sock, &self.stop, true, 10);
                        r = sock.send(p);
                    }
                    // An error may be about an earlier packet; the kernel reports it once.
                    if r.is_err() && sock.send(p).is_err() {
                        self.link.st.counters.dropped.fetch_add(1, Relaxed);
                    }
                    at += n;
                }
            }
        }
        out.used = 0;
        out.sizes.clear();
    }
    fn send(&self, sock: &UdpSocket, state: &UdpSocketState, t: &Transmit<'_>) -> bool {
        for _ in 0..2 {
            match state.try_send(sock.into(), t) {
                Ok(()) => return true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    sys::wait_either(sock, &self.stop, true, 10);
                }
                // A refusal by the network about an earlier packet.
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {}
                Err(_) => return false,
            }
        }
        false
    }

    fn inbound(self) {
        if matches!(*self.wire, Wire::Tcp(_)) {
            return stream::run(&self);
        }
        const SLOTS: usize = 64;
        // Datagrams that the kernel has joined need the most; single packets much less, but more
        // than any interface of ours has.
        let raw = matches!(*self.wire, Wire::Raw(_) | Wire::Fusion(..));
        let slot: usize = if raw { 16384 } else { 65536 };
        let slots = if raw { SLOTS } else { 16 };
        let mut buf = vec![0u8; slots * slot];
        let mut sizes = [0usize; SLOTS];
        let mut meta = [RecvMeta::default(); SLOTS];
        let (vnet, front) = (self.queue.vnet, self.prefix.is_some());
        let mut join = Joiner::new(!vnet);
        let c = &self.link.st.counters;
        let mut last = Instant::now();
        let (mut turn, mut all) = (u32::MAX, Vec::new());
        let mut more = More::default();
        // Longer than the sender waits for the end of a group.
        let fused = matches!(*self.wire, Wire::Fusion(..));
        let patience = self.hold * 2 + Duration::from_millis(if fused { 20 } else { 2 });
        let mut out = |io: &[IoSlice<'_>]| {
            let r = if vnet { (&self.queue.file).write_vectored(io) } else { (&self.queue.file).write(&io[1]) };
            if r.is_err() {
                c.dropped.fetch_add(1, Relaxed);
            }
        };
        loop {
            if self.quit.load(Relaxed) {
                return;
            }
            let (mut bytes, mut count) = (0u64, 0u64);
            let got = match &*self.wire {
                Wire::Udp { sock, state } => {
                    let r = {
                        let mut io: Vec<IoSliceMut<'_>> = buf.chunks_mut(slot).map(IoSliceMut::new).collect();
                        let n = io.len().min(quinn_udp::BATCH_SIZE);
                        state.recv(sock.into(), &mut io[..n], &mut meta[..n])
                    };
                    let now = self.link.turn.load(Relaxed);
                    if now != turn {
                        (turn, all) = (now, read(&self.link.sessions).clone());
                    }
                    let n = match r {
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
                        Err(_) => 0, // about a packet sent earlier
                    };
                    for (i, m) in meta[..n].iter().enumerate() {
                        let mut at = i * slot;
                        let end = at + m.len;
                        while at < end {
                            let len = m.stride.min(end - at);
                            let skip = if front { socks::strip(&buf[at..at + len]) } else { Some(0) };
                            if let Some(k) = skip
                                && let Some((o, n)) = {
                                    let p = &mut buf[at + k..at + len];
                                    self.link.incoming(&all, m.addr, m.dst_ip, p, &mut more)
                                }
                            {
                                (bytes, count) = (bytes + n as u64, count + 1);
                                join.push(&mut buf, at + k + o, n, &mut out);
                            }
                            if !more.at.is_empty() {
                                join.flush(&mut buf, &mut out);
                                (bytes, count) = join.rest(&mut more, c, (bytes, count), &mut out);
                            }
                            at += len;
                        }
                        // A session may have become valid with the first packet of it.
                        let now = self.link.turn.load(Relaxed);
                        if now != turn {
                            (turn, all) = (now, read(&self.link.sessions).clone());
                        }
                    }
                    n
                }
                Wire::Icmp { sock, requester, id } => {
                    let mut n = 0;
                    while n < slots {
                        let at = n * slot;
                        let Ok(len) = (&*sock).read(&mut buf[at..at + slot]) else { break };
                        n += 1;
                        if let Some(o) = icmp_payload(&buf[at..at + len], *requester, *id) {
                            self.link.heard.store(self.link.clock(), Relaxed);
                            if o < len {
                                (bytes, count) = (bytes + (len - o) as u64, count + 1);
                                join.push(&mut buf, at + o, len - o, &mut out);
                            }
                        }
                    }
                    n
                }
                Wire::Raw(r) => {
                    // An error is about a packet sent earlier.
                    let n = sys::receive_many(&r.sock, &mut buf, slot, &mut sizes[..slots]).unwrap_or(0);
                    for (i, len) in sizes[..n].iter().enumerate() {
                        let at = i * slot;
                        let now = self.link.turn.load(Relaxed);
                        if now != turn {
                            (turn, all) = (now, read(&self.link.sessions).clone());
                        }
                        let Some((from, k)) = r.all.strip(&buf[at..at + len]) else { continue };
                        if let Some((o, n)) =
                            self.link.incoming(&all, from, None, &mut buf[at + k..at + len], &mut more)
                        {
                            (bytes, count) = (bytes + n as u64, count + 1);
                            join.push(&mut buf, at + k + o, n, &mut out);
                        }
                        if !more.at.is_empty() {
                            join.flush(&mut buf, &mut out);
                            (bytes, count) = join.rest(&mut more, c, (bytes, count), &mut out);
                        }
                    }
                    n
                }
                Wire::Fusion(all_paths, f) => {
                    let mut sum = 0;
                    for (path, r) in all_paths.iter().enumerate() {
                        let n = sys::receive_many(&r.sock, &mut buf, slot, &mut sizes[..slots]).unwrap_or(0);
                        if n == 0 {
                            continue;
                        }
                        sum += n;
                        let now = self.link.turn.load(Relaxed);
                        if now != turn {
                            (turn, all) = (now, read(&self.link.sessions).clone());
                        }
                        let mut ours = 0;
                        for (i, len) in sizes[..n].iter().enumerate() {
                            let at = i * slot;
                            let Some((from, k)) = r.all.strip(&buf[at..at + len]) else { continue };
                            ours += 1;
                            let p = &mut buf[at + k..at + len];
                            let probe = p.first() == Some(&PROBE);
                            if probe {
                                f.got(path, std::mem::take(&mut ours));
                            }
                            let Some((o, n)) = self.link.incoming(&all, from, None, p, &mut more) else { continue };
                            if probe {
                                f.heard(path, &p[o..o + n], self.link.clock());
                                continue;
                            }
                            // Without a place in the order.
                            more.put(more.at.len(), &p[o..o + n]);
                        }
                        f.got(path, ours);
                        if !more.at.is_empty() {
                            // The other end wants to hear soon what arrives.
                            f.used(more.at.len() as u64);
                            (bytes, count) = join.rest(&mut more, c, (bytes, count), &mut out);
                        }
                    }
                    sum
                }
                Wire::Tcp(_) => return,
            };
            join.flush(&mut buf, &mut out);
            let waits = self.link.release(patience, &mut more).then_some(patience);
            (bytes, count) = join.rest(&mut more, c, (bytes, count), &mut out);
            c.rx.fetch_add(bytes, Relaxed);
            c.rx_packets.fetch_add(count, Relaxed);
            if got > 0 {
                last = Instant::now();
                continue;
            }
            let go = match &*self.wire {
                Wire::Udp { sock, .. } => self.rest(sock, last, waits),
                Wire::Icmp { sock, .. } => self.rest(sock, last, None),
                Wire::Raw(r) => self.rest(&r.sock, last, waits),
                Wire::Fusion(..) if !self.spin.is_zero() && last.elapsed() < self.spin => {
                    std::hint::spin_loop();
                    true
                }
                Wire::Fusion(all, _) => {
                    let ms = waits.map_or(-1, |w| w.as_millis() as i32 + 1);
                    !sys::wait_any(all.iter().map(|r| r.sock.as_fd()), &self.stop, ms)
                }
                Wire::Tcp(_) => return,
            };
            if !go {
                return;
            }
        }
    }
}

/// Methods whose packets can get lost one by one and carry the numbers of a session.
fn repairs(t: Transport) -> bool {
    matches!(t, Transport::Udp | Transport::Spoof) || t.is_vip() || t.carried()
}

fn icmp_head(p: &mut [u8], requester: bool, id: u16, seq: u16) {
    p[..4].copy_from_slice(&[if requester { 8 } else { 0 }, 0, 0, 0]);
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[6..8].copy_from_slice(&seq.to_be_bytes());
    p[8..11].copy_from_slice(&ICMP_MAGIC);
    p[11] = u8::from(requester);
    let c = checksum(p);
    p[2..4].copy_from_slice(&c.to_ne_bytes());
}
/// Where the packet of the peer starts in a raw IPv4 packet. `None` = not ours; the
/// kernel's own answers to our requests have our direction byte.
fn icmp_payload(p: &[u8], requester: bool, id: u16) -> Option<usize> {
    let ip = usize::from(p.first()? & 15) * 4;
    let b = p.get(ip..)?;
    let h = b.get(..ICMP_HEAD)?;
    (h[0] == if requester { 0 } else { 8 }
        && h[4..6] == id.to_be_bytes()
        && h[8..11] == ICMP_MAGIC
        && h[11] == u8::from(!requester)
        && checksum(b) == 0)
        .then_some(ip + ICMP_HEAD)
}

fn millis() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// Sends what is not a packet of the user.
pub enum Voice {
    Plane(Arc<Running>, Option<Arc<[u8]>>),
    Socket(Arc<esp::Doors>),
}
impl Voice {
    /// The last call was not answered: try the next one another way, if there is one.
    fn turn(&self) {
        if let Self::Socket(d) = self {
            d.turn();
        }
    }
    fn lanes(&self) -> usize {
        match self {
            Self::Plane(r, _) => r.wires.len(),
            Self::Socket(_) => 1,
        }
    }
    fn send(&self, lane: usize, to: SocketAddr, from: Option<IpAddr>, m: &[u8]) {
        match self {
            Self::Plane(r, prefix) => {
                if let Wire::Tcp(n) = &*r.wires[lane] {
                    if let Some(c) = n.find(lane, to) {
                        c.say(m);
                    }
                    return;
                }
                if let Wire::Raw(r) = &*r.wires[lane] {
                    return r.say(to, m);
                }
                if let Wire::Fusion(all, f) = &*r.wires[lane] {
                    // Which of them works is not known yet, or this keeps all of them open.
                    for (i, r) in all.iter().enumerate() {
                        f.sent(i, 1);
                        r.say(to, m);
                    }
                    return;
                }
                let Wire::Udp { sock, state } = &*r.wires[lane] else { return };
                let mut b = prefix.as_ref().map_or(vec![], |p| p.to_vec());
                b.extend(m);
                let t = Transmit { destination: to, ecn: None, contents: &b, segment_size: None, src_ip: from };
                let _ = state.try_send(sock.into(), &t);
            }
            Self::Socket(d) => d.send(to, m),
        }
    }
}

/// Is told about every new session, before the other end can use it.
pub trait Keyed: Send {
    /// The number the other end shall use for its packets to this one (ESP).
    fn number(&mut self) -> u32 {
        0
    }
    fn begin(&mut self, _s: &Session, _peer: IpAddr) -> Result<(), String> {
        Ok(())
    }
    /// The other end has proven that it has the keys.
    fn proven(&mut self, _s: &Session) -> Result<(), String> {
        Ok(())
    }
    fn tick(&mut self) {}
    fn end(&mut self) {}
}
pub struct Plain;
impl Keyed for Plain {}

pub struct Control {
    pub link: Arc<Link>,
    pub rx: Messages,
    pub identity: Identity,
    pub side: Side,
    /// Client: where the server is, or the relay that leads there.
    pub to: Option<SocketAddr>,
    pub method: u8,
    pub mtu: u16,
    pub beat: Beat,
    /// What this end adds against loss; `None`: the method has nothing like that.
    pub correction: Option<Correction>,
    /// The connections inside are TITAN's own, which take loss well.
    pub light: bool,
}
impl Control {
    /// Are the two ends set to the same?
    fn agrees(&self, s: &Session) -> Result<(), String> {
        if s.peer.method != self.method {
            return Err("the other end is set to another method".into());
        }
        let (own, code) = (self.identity.cipher.code(), s.peer.spi);
        // Only VIP tunnels have a choice; for ESP the number means something else.
        if self.method.is_ascii_lowercase() && own != code {
            let of = session::Cipher::describe;
            return Err(format!("the other end is set to {}, this one to {}", of(code), of(own)));
        }
        Ok(())
    }
}

/// Keeps a session with the other end. Ends only with an error.
pub async fn keep(mut c: Control, voice: Voice, mut keyed: Box<dyn Keyed>) -> Result<(), String> {
    let st = c.link.st.clone();
    let lanes = voice.lanes();
    let mut pending: Option<(Pending, u32, Instant)> = None;
    let (mut tries, mut next) = (0u32, Instant::now());
    let mut last_time = 0u64;
    let mut waiting: Option<Arc<Session>> = None; // server: not yet used by the client
    let mut mark: Option<u32> = None; // the session whose first use was reported
    let (mut handshakes, mut second) = (0u32, now());
    let mut told = String::new();
    let fixed = c.method.is_ascii_lowercase().then(|| c.identity.cipher.code());
    let (method, mtu, correction) = (c.method, c.mtu, c.correction);
    c.link.light.store(c.light, Relaxed);
    let (mut loss, mut looked) = (fec::Loss::default(), Instant::now());
    // VIP: the cipher stands where ESP has its number.
    let own = |spi| Offer {
        method,
        lanes: lanes as u8,
        repairs: correction.is_some(),
        mtu,
        spi: fixed.unwrap_or(spi),
        time: millis(),
    };
    let r = async {
        loop {
            let tick = Duration::from_millis(250);
            let m = tokio::time::timeout(tick, c.rx.recv()).await;
            if let Voice::Plane(r, _) = &voice
                && r.broken()
            {
                return Err("a worker of the data path has ended".to_string());
            }
            if let Ok(Some((from, at, m))) = m {
                if c.link.fixed.is_some_and(|a| a != from.ip()) {
                    st.counters.auth_failures.fetch_add(1, Relaxed);
                    let e = format!("a handshake from {} was ignored: the peer is another address", from.ip());
                    if told != e {
                        st.log(&e);
                        told = e;
                    }
                    continue;
                }
                if m.first() == Some(&DATA) {
                    if c.side == Side::Server {
                        voice.send(0, from, at, &c.identity.lost(&m[4..8]));
                    }
                    continue;
                }
                let Some(body) = c.identity.known(&m) else {
                    st.counters.auth_failures.fetch_add(1, Relaxed);
                    let e = "a handshake with another secret was refused".to_string();
                    if fixed.is_some() && told != e {
                        st.log_at(Level::Warn, &e);
                        st.update(|i| i.message.clone_from(&e));
                        told = e;
                    }
                    continue;
                };
                match (m[0], c.side) {
                    (HELLO, Side::Server) => {
                        if std::mem::replace(&mut second, now()) != second {
                            handshakes = 0;
                        }
                        handshakes += 1;
                        if handshakes > 20 {
                            continue;
                        }
                        let spi = keyed.number();
                        let r = c.identity.answer(body, own(spi)).and_then(|(m, s)| {
                            c.agrees(&s)?;
                            if c.link.twice && s.peer.time == last_time {
                                // The same one, by another path.
                                return Err(String::new());
                            }
                            if s.peer.time <= last_time {
                                return Err("an old handshake was ignored".into());
                            }
                            Ok((m, s))
                        });
                        match r {
                            Ok((m, s)) => {
                                last_time = s.peer.time;
                                keyed.begin(&s, from.ip())?;
                                let s = Arc::new(s);
                                c.link.add(s.clone());
                                st.log_at(Level::Debug, format!("Handshake of {from} answered"));
                                waiting = Some(s);
                                voice.send(0, from, at, &m);
                            }
                            Err(e) if e.is_empty() => {}
                            Err(e) => {
                                st.counters.auth_failures.fetch_add(1, Relaxed);
                                if told != e {
                                    st.log(&e);
                                    st.update(|i| i.message.clone_from(&e));
                                    told = e;
                                }
                            }
                        }
                    }
                    (REPLY, Side::Client) => {
                        let mine = body.get(4..8).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                        if pending.as_ref().map(|p| p.0.local) != mine {
                            continue;
                        }
                        let Some((p, spi, _)) = pending.take() else { continue };
                        match p.finish(body) {
                            Ok(s) => {
                                c.agrees(&s)?;
                                let _ = spi;
                                st.log_at(Level::Debug, "New keys agreed");
                                keyed.begin(&s, from.ip())?;
                                keyed.proven(&s)?;
                                (tries, mark) = (0, Some(s.local));
                                next = Instant::now() + session::renew();
                                let s = Arc::new(s);
                                c.link.set_path(0, from, at);
                                c.link.add(s.clone());
                                // Shows the server that these keys work, and every path of it.
                                greet(&voice, &c.link, &s, c.to);
                            }
                            Err(e) => st.log(e),
                        }
                    }
                    // The server was restarted and does not know this session any more.
                    (LOST, Side::Client) => {
                        let ours = c.link.session().is_some_and(|s| body[4..] == s.remote.to_be_bytes());
                        if ours && pending.is_none() {
                            next = Instant::now();
                        }
                    }
                    _ => {}
                }
            }
            if let Some(s) = &waiting
                && s.confirmed.load(Relaxed)
            {
                keyed.proven(s)?;
                if mark.is_none() {
                    st.log(format!("Session with {}", c.link.peer().map_or("?".into(), |p| p.to_string())));
                }
                mark = Some(s.local);
                greet(&voice, &c.link, s, None);
                waiting = None;
                told.clear();
            }
            // ---- time
            keyed.tick();
            let session = c.link.session();
            if let (Some(mode), Some(s)) = (correction, &session)
                && looked.elapsed() >= Duration::from_secs(1)
            {
                looked = Instant::now();
                let newest = read(&c.link.sessions).last().cloned();
                if let Some(n) = newest.and_then(|s| loss.next(s.local, s.tally())) {
                    c.link.missing.store(n + 1, Relaxed);
                }
                let of = |a: &AtomicU8| a.load(Relaxed).checked_sub(1).map(|n| f64::from(n) / 10.0);
                let plan = c.link.plan(mode).filter(|_| s.peer.repairs);
                st.update(|i| {
                    if i.active.is_object() {
                        i.active["error_correction"] = serde_json::json!({
                            "mode": mode, "peer_able": s.peer.repairs,
                            "adds": plan.map(|p| format!("{} for {}", p.parity, p.data)),
                            // Before anything is repaired.
                            "loss_in": of(&c.link.missing), "loss_out": of(&c.link.missed),
                        });
                    }
                });
            }
            if let Some(s) = &session {
                if c.link.silent() > c.beat.silence || s.old() {
                    st.log(if s.old() { "The session could not be renewed" } else { "The peer went silent" });
                    c.link.end();
                    keyed.end();
                    (mark, next) = (None, Instant::now());
                    continue;
                }
                if c.link.quiet() > c.beat.keepalive {
                    st.log_at(Level::Trace, "Heartbeat sent");
                    greet(&voice, &c.link, s, c.to);
                }
            }
            if session.is_some() && tries == 0 && c.link.silent() > c.beat.doubt {
                next = Instant::now();
            }
            if c.side == Side::Client && Instant::now() >= next {
                let Some(to) = c.to else { return Err("the address of the server is missing".into()) };
                let spi = keyed.number();
                if tries > 0 {
                    voice.turn();
                }
                let (m, p) = c.identity.hello(own(spi))?;
                voice.send(0, to, None, &m);
                st.log_at(Level::Debug, format!("Handshake sent to {to}"));
                pending = Some((p, spi, Instant::now()));
                // 1, 2 and then every 3 seconds, not all tunnels at the same moment.
                let wait = 1000u64 << tries.min(3);
                let jitter = u64::from(session::random() % 400);
                next = Instant::now() + Duration::from_millis(wait.min(3000) + jitter);
                tries += 1;
            }
        }
    }
    .await;
    c.link.end();
    keyed.end();
    r
}
/// An empty packet on every way to the peer.
fn greet(v: &Voice, l: &Link, s: &Session, to: Option<SocketAddr>) {
    l.said.store(l.clock(), Relaxed);
    for lane in 0..v.lanes() {
        // The client calls the server's one address from all its sockets.
        let Some((to, from)) = to.map(|t| (t, None)).or_else(|| l.path(lane)) else { continue };
        let mut b = [0u8; HEAD + TAG];
        // With a place in the order, so that nobody waits for its number.
        if s.seal(lane as u8, [l.missing.load(Relaxed), u8::from(s.peer.repairs)], &mut b, 0) {
            v.send(lane, to, from, &b);
        }
    }
}

/// ICMP has no session; this keeps the way through stateful firewalls open and says
/// whether anything of the peer arrives.
pub async fn knock(r: Arc<Running>) -> Result<(), String> {
    loop {
        if r.broken() {
            return Err("a worker of the data path has ended".into());
        }
        if let Wire::Icmp { sock, requester, id } = &*r.wires[0] {
            let mut p = [0u8; ICMP_HEAD];
            icmp_head(&mut p, *requester, *id, 0);
            let _ = sock.send(&p);
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn icmp_direction_and_integrity() {
        let packet = |requester, id, body: &[u8]| {
            let mut p = vec![0; ICMP_HEAD];
            p.extend(body);
            icmp_head(&mut p, requester, id, 9);
            let mut ip = vec![0u8; 20];
            ip[0] = 0x45;
            ip.extend(p);
            ip
        };
        let mut p = packet(true, 7, b"hello");
        assert_eq!(icmp_payload(&p, false, 7).map(|o| &p[o..]), Some(&b"hello"[..]));
        assert_eq!(icmp_payload(&p, false, 8), None);
        // The kernel's automatic reply: type changed, payload mirrored.
        let mut echo = p.clone();
        echo[20] = 0;
        assert_eq!(icmp_payload(&echo, true, 7), None);
        p[33] ^= 1;
        assert_eq!(icmp_payload(&p, false, 7), None);
        for n in 0..32 {
            assert_eq!(icmp_payload(&vec![0x4f; n], false, 0), None);
        }
    }
    #[test]
    fn modes_differ_in_what_is_applied() {
        let of = |mode, workers| Tuning::of(Transport::Udp, &Options { mode, workers, ..Options::default() });
        let g = of(Profile::Gaming, 0);
        assert_eq!((g.workers, g.batch), (1, 1));
        let t = of(Profile::Throughput, 0);
        assert!(t.buffer > g.buffer && t.batch > g.batch && t.workers >= 1);
        assert_eq!(of(Profile::Throughput, 3).workers, 3);
        assert_eq!(t.busy_poll_us, 0);
        let m = of(Profile::ThroughputGaming, 0);
        assert!(m.buffer < t.buffer && m.buffer > g.buffer);
    }
    #[tokio::test]
    async fn sessions_begin_move_and_end() {
        use crate::config::{Keys, Secret};
        use crate::pki;
        let ((a, ap), (b, bp)) = (pki::wg_keys().unwrap(), pki::wg_keys().unwrap());
        let id = |own: &[u8], peer: &[u8]| {
            Identity::new(&Keys {
                port: 1,
                private: Secret(pki::encode(own)),
                peer: pki::encode(peer),
                psk: Secret(pki::encode(&[7; 32])),
            })
            .unwrap()
        };
        let udp = || async { Arc::new(esp::Doors::udp(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap())) };
        let end = |sock: Arc<esp::Doors>, identity, side, to| {
            let st = Arc::new(Status::new("t"));
            let (link, rx) = Link::new(None, st);
            let (doors, l) = (sock.clone(), link.clone());
            tokio::spawn(async move { doors.listen(&l).await });
            let c = Control {
                link: link.clone(),
                rx,
                identity,
                side,
                to,
                method: b'U',
                mtu: 1400,
                beat: Beat::default(),
                correction: None,
                light: false,
            };
            (link, tokio::spawn(keep(c, Voice::Socket(sock), Box::new(Plain))))
        };
        let (s, c) = (udp().await, udp().await);
        let at = s.local().unwrap();
        let (server, _t) = end(s, id(&a, &bp), Side::Server, None);
        let (client, first) = end(c, id(&b, &ap), Side::Client, Some(at));
        let up = |l: Arc<Link>| async move {
            for _ in 0..100 {
                if l.session().is_some() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            false
        };
        assert!(up(client.clone()).await && up(server.clone()).await);
        assert_eq!(client.session().unwrap().peer.mtu, 1400);
        // The client comes back from another address with a new session.
        first.abort();
        let c2 = udp().await;
        let from = c2.local().unwrap();
        let (client, _t2) = end(c2, id(&b, &ap), Side::Client, Some(at));
        assert!(up(client).await);
        for _ in 0..50 {
            if server.peer() == Some(from) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(server.peer(), Some(from));
    }
}
