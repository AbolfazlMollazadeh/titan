//! Raw TCP: the sealed packets of TITAN UDP, one behind the other in real TCP connections,
//! each with its length in front. For networks that block or slow down UDP.
//!
//! These are connections of the kernel, with everything that belongs to them: nothing is
//! imitated and no address is made up. The price is TCP's own order: a lost segment holds
//! what follows it on the same connection. So every worker has a connection of its own.
use super::*;
use std::collections::HashMap;
use std::net::{TcpListener, TcpStream};
use std::sync::{Mutex, MutexGuard};

/// Most connections a server holds: twice what a client can have, for its reconnects.
const MOST: usize = 2 * session::LANES;
/// A connection on which nobody has proven anything is closed after this time.
const PROOF: Duration = Duration::from_secs(15);
const AGAIN: Duration = Duration::from_secs(1);
const ROOM: usize = 4 * 65536;

fn hold<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct Conn {
    s: TcpStream,
    peer: SocketAddr,
    /// Frames stay whole: one writer at a time.
    writer: Mutex<()>,
    /// Handshakes and signs of life, for whoever writes next.
    waiting: Mutex<Vec<Vec<u8>>>,
}
impl Conn {
    fn new(s: TcpStream, peer: SocketAddr, t: &Tuning) -> io::Result<Self> {
        s.set_nonblocking(true)?;
        s.set_nodelay(true)?;
        sys::stream(&s, if t.batch > 1 { 256 << 10 } else { 32 << 10 }, PROOF);
        sys::priority(&s, t.priority.into());
        if t.busy_poll_us > 0 {
            let _ = sys::busy_poll(&s, t.busy_poll_us);
        }
        Ok(Self { s, peer, writer: Mutex::default(), waiting: Mutex::default() })
    }
    fn close(&self) {
        let _ = self.s.shutdown(std::net::Shutdown::Both);
    }
    /// All of it, or the connection is over: half a frame would spoil everything behind it.
    fn put(&self, mut b: &[u8], stop: Option<&UnixStream>) -> bool {
        let begun = Instant::now();
        while !b.is_empty() {
            match (&self.s).write(b) {
                Ok(n) if n > 0 => b = &b[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let over = match stop {
                        Some(s) => sys::wait_either(&self.s, s, true, 1000),
                        None => {
                            sys::wait_write(&self.s, 50);
                            begun.elapsed() > Duration::from_millis(300)
                        }
                    };
                    if over {
                        self.close();
                        return false;
                    }
                }
                _ => {
                    self.close();
                    return false;
                }
            }
        }
        true
    }
    fn rest(&self, stop: Option<&UnixStream>) -> bool {
        let l = std::mem::take(&mut *hold(&self.waiting));
        l.iter().all(|m| self.put(m, stop))
    }
    /// Frames that are ready, from a worker.
    pub fn data(&self, b: &[u8], stop: &UnixStream) -> bool {
        let w = hold(&self.writer);
        let ok = self.put(b, Some(stop)) && self.rest(Some(stop));
        drop(w);
        // Something may have come between the last look and the end of our turn.
        if ok && !hold(&self.waiting).is_empty() {
            self.offer();
        }
        ok
    }
    /// One small message. Never waits for a worker that is sending; that one takes it along.
    pub fn say(&self, m: &[u8]) {
        let mut l = hold(&self.waiting);
        if l.len() < 16 {
            l.push([&(m.len() as u16).to_be_bytes(), m].concat());
        }
        drop(l);
        self.offer();
    }
    fn offer(&self) {
        while !hold(&self.waiting).is_empty() {
            let Ok(_w) = self.writer.try_lock() else { return };
            if !self.rest(None) {
                return;
            }
        }
    }
}

pub struct Net {
    /// The server listens; the client calls.
    listener: Option<TcpListener>,
    to: SocketAddr,
    from: Option<IpAddr>,
    nic: Option<String>,
    ttl: u8,
    tuning: Tuning,
    only: Option<IpAddr>,
    /// Client: the connection of each worker.
    lanes: Vec<RwLock<Option<Arc<Conn>>>>,
    /// Server: every connection, by the address it came from.
    known: RwLock<HashMap<SocketAddr, Arc<Conn>>>,
    pub queues: std::sync::OnceLock<Vec<Arc<Queue>>>,
}

impl Net {
    pub fn open(s: &Setup<'_>, tuning: Tuning, lanes: usize) -> Result<Self, String> {
        let server = s.side == Side::Server;
        let any: IpAddr = if s.local.unwrap_or(s.remote).is_ipv6() {
            std::net::Ipv6Addr::UNSPECIFIED.into()
        } else {
            std::net::Ipv4Addr::UNSPECIFIED.into()
        };
        let listener = if server {
            let at = SocketAddr::new(s.local.unwrap_or(any), s.port);
            let k = bound(Domain::for_address(at), Type::STREAM, None, s)?;
            let e = |e: io::Error| {
                if e.kind() == io::ErrorKind::AddrInUse {
                    format!("TCP port {} is already in use", s.port)
                } else {
                    format!("cannot use {at}: {e}")
                }
            };
            k.set_reuse_address(true).map_err(e)?;
            k.bind(&at.into()).map_err(e)?;
            k.listen(128).map_err(e)?;
            Some(k.into())
        } else {
            None
        };
        let open = s.options.learn_peer || s.remote.is_unspecified();
        Ok(Self {
            listener,
            to: SocketAddr::new(s.remote, s.port),
            from: s.local,
            nic: s.options.nic.clone(),
            ttl: s.ttl,
            tuning,
            only: (!open).then_some(s.remote),
            lanes: (0..lanes).map(|_| RwLock::default()).collect(),
            known: RwLock::default(),
            queues: std::sync::OnceLock::new(),
        })
    }
    /// The connection for a worker's packets to `to`.
    pub fn find(&self, lane: usize, to: SocketAddr) -> Option<Arc<Conn>> {
        if self.listener.is_some() {
            return read(&self.known).get(&to).cloned();
        }
        let one = |i: usize| read(&self.lanes[i]).clone();
        one(lane).or_else(|| (0..self.lanes.len()).find_map(one))
    }

    fn dial(&self, stop: &UnixStream) -> io::Result<Conn> {
        let k = Socket::new(Domain::for_address(self.to), Type::STREAM.nonblocking().cloexec(), None)?;
        if let Some(n) = &self.nic {
            k.bind_device(Some(n.as_bytes()))?;
        }
        if let Some(a) = self.from {
            k.bind(&SocketAddr::new(a, 0).into())?;
        }
        let _ = if self.to.is_ipv6() { k.set_unicast_hops_v6(self.ttl.into()) } else { k.set_ttl_v4(self.ttl.into()) };
        match k.connect(&self.to.into()) {
            Err(e) if e.raw_os_error() != Some(libc::EINPROGRESS) => return Err(e),
            _ => {}
        }
        if sys::wait_either(&k, stop, true, 5000) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if let Some(e) = k.take_error()? {
            return Err(e);
        }
        k.peer_addr().map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
        Conn::new(k.into(), self.to, &self.tuning)
    }
}

/// Client: keeps the connection of this worker and reads it.
fn call(w: &Worker, net: &Net) {
    let lane = usize::from(w.lane);
    let mut told = String::new();
    while !w.quit.load(Relaxed) {
        match net.dial(&w.stop) {
            Ok(c) => {
                told.clear();
                let c = Arc::new(c);
                *write(&net.lanes[lane]) = Some(c.clone());
                // Tells the server which connection this worker has now.
                let mut b = [0u8; HEAD + TAG];
                if let Some(s) = w.link.session()
                    && s.seal(w.lane, [0; 2], &mut b, 0)
                {
                    c.say(&b);
                }
                listen(w, &c);
                *write(&net.lanes[lane]) = None;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return,
            Err(e) => {
                let e = format!("no TCP connection to {}: {e}", net.to);
                if lane == 0 && told != e {
                    w.link.st.log(&e);
                    w.link.st.update(|i| i.message.clone_from(&e));
                    told = e;
                }
            }
        }
        sys::wait_either(&w.stop, &w.stop, false, AGAIN.as_millis() as i32);
    }
}

/// Server: takes connections, each with a thread that reads it.
fn answer(w: &Worker, net: &Arc<Net>, l: &TcpListener) {
    let mut threads: Vec<std::thread::JoinHandle<()>> = Vec::new();
    while !w.quit.load(Relaxed) {
        threads.retain(|t| !t.is_finished());
        let Ok((s, peer)) = l.accept() else {
            sys::wait_either(l, &w.stop, false, 5000);
            continue;
        };
        // Closed without a word: strangers, and more than anybody needs.
        if net.only.is_some_and(|a| a != peer.ip()) || threads.len() >= MOST {
            continue;
        }
        let (Ok(c), Ok(me)) = (Conn::new(s, peer, &net.tuning), w.again()) else { continue };
        let (c, net) = (Arc::new(c), net.clone());
        write(&net.known).insert(peer, c.clone());
        let t = std::thread::Builder::new().name("titan-rx".into()).spawn(move || {
            listen(&me, &c);
            c.close();
            write(&net.known).remove(&peer);
        });
        match t {
            Ok(t) => threads.push(t),
            Err(_) => drop(write(&w.net().known).remove(&peer)),
        }
    }
    for t in threads {
        let _ = t.join();
    }
}

pub(super) fn run(w: &Worker) {
    let net = w.net();
    match &net.listener {
        Some(l) => {
            // One for all; the workers of a server only send.
            if w.lane == 0 {
                answer(w, net, l);
            } else {
                while !w.quit.load(Relaxed) {
                    sys::wait_either(&w.stop, &w.stop, false, -1);
                }
            }
        }
        None => call(w, net),
    }
}

/// Until the connection or the tunnel ends.
fn listen(w: &Worker, c: &Conn) {
    let net = w.net();
    let server = net.listener.is_some();
    let queues = net.queues.get().map_or(&[][..], |q| q);
    let (mut buf, mut have) = (vec![0u8; ROOM], 0);
    let k = &w.link.st.counters;
    let (mut turn, mut all) = (u32::MAX, Vec::new());
    let (mut last, mut since) = (Instant::now(), Instant::now());
    let mut join = Joiner::new(!w.queue.vnet);
    loop {
        if w.quit.load(Relaxed) {
            return;
        }
        // A server closes what no worker of the peer uses (any more).
        if server && since.elapsed() > PROOF {
            since = Instant::now();
            if !w.link.paths.iter().any(|p| read(p).as_ref().is_some_and(|p| p.to == c.peer)) {
                return;
            }
        }
        match (&c.s).read(&mut buf[have..]) {
            Ok(0) => return,
            Ok(n) => have += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if !w.spin.is_zero() && last.elapsed() < w.spin {
                    std::hint::spin_loop();
                } else {
                    sys::wait_either(&c.s, &w.stop, false, 5000);
                }
                continue;
            }
            Err(_) => return,
        }
        last = Instant::now();
        // The kernel keeps a connection of a user on the queue it was written to.
        let lane = buf.get(3).map_or(0, |l| usize::from(*l));
        let queue = queues.get(lane % queues.len().max(1)).unwrap_or(&w.queue);
        let vnet = queue.vnet;
        let mut out = |io: &[IoSlice<'_>]| {
            let r = if vnet { (&queue.file).write_vectored(io) } else { (&queue.file).write(&io[1]) };
            if r.is_err() {
                k.dropped.fetch_add(1, Relaxed);
            }
        };
        let (mut at, mut bytes, mut count) = (0, 0u64, 0u64);
        while have - at >= 2 {
            let len = usize::from(u16::from_be_bytes([buf[at], buf[at + 1]]));
            if len == 0 {
                return; // not our language
            }
            if have - at < 2 + len {
                break;
            }
            let p = at + 2;
            let now = w.link.turn.load(Relaxed);
            if now != turn {
                (turn, all) = (now, read(&w.link.sessions).clone());
            }
            if let Some((o, n)) = w.link.incoming(&all, c.peer, None, &mut buf[p..p + len], &mut super::More::default())
            {
                (bytes, count) = (bytes + n as u64, count + 1);
                join.push(&mut buf, p + o, n, &mut out);
            }
            at = p + len;
        }
        join.flush(&mut buf, &mut out);
        k.rx.fetch_add(bytes, Relaxed);
        k.rx_packets.fetch_add(count, Relaxed);
        buf.copy_within(at..have, 0);
        have -= at;
    }
}
