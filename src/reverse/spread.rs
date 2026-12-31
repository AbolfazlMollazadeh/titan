//! One user connection over several links, for tunnels with more power than normal.
//!
//! A single link is held back by whatever happens to its packets: a loss, a queue, a
//! limit for each connection somewhere on the way. Here the data of one user connection
//! is cut into numbered pieces, and every link takes the next piece as soon as it can
//! send, so faster links carry more. The other end puts the pieces in order.
//!
//! A connection starts with one link. Only when it has carried [`BULK`] bytes the entry
//! asks for more, so small requests cost nothing extra. All links belong to the same
//! authenticated session and each has its own TLS; no cryptography happens here.
//!
//! A piece: length (4 bytes), offset (8), data. Length 0 ends a direction, its offset is
//! the number of bytes. What waits for a missing piece is limited for each connection
//! and for all of them together; a link that is too far ahead is not read meanwhile.
use super::fill;
use super::link::BoxIo;
use super::proto;
use crate::status::Meter;
use bytes::{Buf, Bytes, BytesMut};
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio_util::io::poll_read_buf;

const HEAD: usize = 12;
/// With its header a piece fills four TLS records exactly.
const PIECE: usize = (64 << 10) - HEAD;
/// Only connections that carry this much get more links.
pub const BULK: u64 = 256 << 10;
/// Early data of one connection.
const MOST: usize = 32 << 20;

/// Early data of all connections together.
fn budget() -> usize {
    static B: OnceLock<usize> = OnceLock::new();
    *B.get_or_init(|| (crate::sys::memory() / 16).clamp(16 << 20, 512 << 20) as usize)
}
static HELD: AtomicUsize = AtomicUsize::new(0);

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

#[derive(Default)]
struct Lot {
    next: u64,
    early: BTreeMap<u64, Bytes>,
    held: usize,
    end: Option<u64>,
}
/// Puts one direction back in order.
#[derive(Default)]
struct Order {
    lot: Mutex<Lot>,
    /// The next piece, or the end, is here.
    came: Notify,
    /// Something was taken.
    room: Notify,
}
impl Order {
    fn lot(&self) -> MutexGuard<'_, Lot> {
        self.lot.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Store a piece once there is room. The next piece always has room, and as every link
    /// brings its pieces in rising order, it never waits behind another one.
    async fn put(&self, off: u64, d: Bytes) -> io::Result<()> {
        loop {
            let room = self.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            {
                let mut l = self.lot();
                let end = off.checked_add(d.len() as u64).ok_or_else(invalid)?;
                if off < l.next || l.early.contains_key(&off) || l.end.is_some_and(|e| end > e) {
                    return Err(invalid());
                }
                let all = HELD.load(Relaxed);
                if off == l.next || (l.held + d.len() <= MOST && all + d.len() <= budget()) {
                    l.held += d.len();
                    HELD.fetch_add(d.len(), Relaxed);
                    if off == l.next {
                        self.came.notify_one();
                    }
                    l.early.insert(off, d);
                    return Ok(());
                }
            }
            // Room can also appear in another connection, which cannot tell this one.
            let _ = tokio::time::timeout(std::time::Duration::from_millis(20), room).await;
        }
    }
    fn end(&self, at: u64) -> io::Result<()> {
        let mut l = self.lot();
        let beyond = l.early.last_key_value().is_some_and(|(o, d)| o + d.len() as u64 > at);
        if at < l.next || beyond || l.end.is_some_and(|e| e != at) {
            return Err(invalid());
        }
        l.end = Some(at);
        self.came.notify_one();
        Ok(())
    }
    fn finished(&self) -> bool {
        let l = self.lot();
        l.end == Some(l.next)
    }
    /// Everything is here, taken or not.
    fn complete(&self) -> bool {
        let l = self.lot();
        l.end == Some(l.next + l.held as u64)
    }
    /// The next piece; `None` at the end.
    async fn take(&self) -> io::Result<Option<Bytes>> {
        loop {
            {
                let mut l = self.lot();
                if let Some((&off, _)) = l.early.first_key_value() {
                    if off < l.next {
                        return Err(invalid()); // pieces overlap
                    }
                    if off == l.next
                        && let Some((_, d)) = l.early.pop_first()
                    {
                        l.next += d.len() as u64;
                        l.held -= d.len();
                        HELD.fetch_sub(d.len(), Relaxed);
                        self.room.notify_waiters();
                        return Ok(Some(d));
                    }
                }
                if l.end == Some(l.next) {
                    return Ok(None);
                }
            }
            self.came.notified().await;
        }
    }
}
impl Drop for Order {
    fn drop(&mut self) {
        HELD.fetch_sub(self.lot().held, Relaxed);
    }
}

/// Read until `buf` has `n` bytes. `false` if the link ended before the first of them.
async fn want<R: AsyncRead + Unpin>(r: &mut R, buf: &mut BytesMut, n: usize) -> io::Result<bool> {
    while buf.len() < n {
        let got = std::future::poll_fn(|cx| {
            buf.reserve((HEAD + PIECE).max(n) - buf.len());
            let p = poll_read_buf(Pin::new(&mut *r), cx, buf);
            if p.is_pending() && buf.is_empty() {
                *buf = BytesMut::new(); // a silent link holds no buffer
            }
            p
        });
        if got.await? == 0 {
            return if buf.is_empty() { Ok(false) } else { Err(io::ErrorKind::UnexpectedEof.into()) };
        }
    }
    Ok(true)
}

/// Everything one link brings. Ending without the end mark is fine: the entry may give
/// up a link nobody needs any more. If data is missing then, [`run`] notices.
async fn receive<R: AsyncRead + Unpin>(mut r: R, status: bool, to: &Order, used: &AtomicBool) -> io::Result<()> {
    let mut buf = BytesMut::new();
    if status {
        if !want(&mut r, &mut buf, 1).await? {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let s = buf.get_u8();
        if s != proto::OPEN_OK {
            return Err(io::Error::other(proto::open_error(s)));
        }
    }
    while want(&mut r, &mut buf, HEAD).await? {
        used.store(true, Relaxed);
        let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let mut h = &buf[4..HEAD];
        let off = h.get_u64();
        if len == 0 {
            to.end(off)?;
            // Read what closes the link as well. A socket that is closed with unread data
            // throws away what it still had to send.
            let rest = async { while matches!(r.read(&mut [0; 64]).await, Ok(n) if n > 0) {} };
            let _ = tokio::time::timeout(std::time::Duration::from_secs(10), rest).await;
            return Ok(());
        }
        if len > PIECE {
            return Err(invalid());
        }
        if !want(&mut r, &mut buf, HEAD + len).await? {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf.advance(HEAD);
        to.put(off, buf.split_to(len).freeze()).await?;
    }
    Ok(())
}

/// What one link sends: always the next piece nobody has taken yet.
async fn send<W: AsyncWrite + Unpin>(
    mut w: W,
    answer: bool,
    pieces: &tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    total: &AtomicU64,
    used: &AtomicBool,
) -> io::Result<()> {
    if answer {
        w.write_all(&[proto::OPEN_OK]).await?;
        w.flush().await?;
    }
    loop {
        let next = pieces.lock().await.recv().await;
        let Some(d) = next else { break };
        used.store(true, Relaxed);
        w.write_all(&d).await?;
        w.flush().await?;
    }
    let mut end = [0u8; HEAD];
    end[4..].copy_from_slice(&total.load(Relaxed).to_be_bytes());
    w.write_all(&end).await?;
    w.flush().await?;
    // The other end can be done and gone as soon as it has the end mark. If anything was
    // lost before it, that end notices and says so.
    let _ = w.shutdown().await;
    Ok(())
}

/// One more link, both directions. The other end drops a link that comes when everything
/// is done, so an error of one that carried nothing means nothing.
async fn extra(
    l: BoxIo,
    answer: bool,
    order: &Order,
    pieces: &tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    total: &AtomicU64,
) -> io::Result<()> {
    let (r, w) = tokio::io::split(l);
    let used = &AtomicBool::new(false);
    match tokio::try_join!(receive(r, false, order, used), send(w, answer, pieces, total, used)) {
        Err(e) if used.load(Relaxed) => Err(e),
        _ => Ok(()),
    }
}

/// Which end of the tunnel this is.
#[derive(Clone, Copy, PartialEq)]
pub enum End {
    /// Asks for links; the first byte of `first` can be the answer of the exit.
    Entry { status: bool },
    /// Accepts links and answers each.
    Exit,
}

/// Carry one user connection over `first` and whatever links `more` brings. `bulk` is told
/// about large transfers; the entry closes `more` when no further link will come.
pub async fn run(
    mut sock: TcpStream,
    first: BoxIo,
    side: End,
    mut more: mpsc::Receiver<BoxIo>,
    bulk: &Notify,
    st: &Meter,
) -> io::Result<()> {
    let (order, passed, total) = (&Order::default(), &AtomicU64::new(0), &AtomicU64::new(0));
    let seen = |n: usize| {
        let n = n as u64;
        let before = passed.fetch_add(n, Relaxed);
        if before < BULK && before + n >= BULK {
            bulk.notify_one();
        }
    };
    // No piece waits here for long: a link that is ready takes it at once.
    let (tx, rx) = mpsc::channel::<Bytes>(1);
    let pieces = &tokio::sync::Mutex::new(rx);
    let r = {
        let (mut sr, mut sw) = sock.split();
        let read = async move {
            let (mut buf, mut off) = (BytesMut::new(), 0u64);
            loop {
                let n = fill(&mut sr, &mut buf, &[0; HEAD], PIECE).await?;
                if n == 0 {
                    total.store(off, Relaxed);
                    return Ok::<_, io::Error>(()); // drops `tx`: the links send the end
                }
                buf[..4].copy_from_slice(&(n as u32).to_be_bytes());
                buf[4..HEAD].copy_from_slice(&off.to_be_bytes());
                off += n as u64;
                st.tx(n as u64);
                seen(n);
                if tx.send(buf.split().freeze()).await.is_err() {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
            }
        };
        let write = async {
            while let Some(d) = order.take().await? {
                sw.write_all(&d).await?;
                st.rx(d.len() as u64);
                seen(d.len());
            }
            let _ = sw.shutdown().await;
            Ok::<_, io::Error>(())
        };
        let links = async {
            let (r, w) = tokio::io::split(first);
            let used = &AtomicBool::new(true);
            let receive = async {
                receive(r, side == End::Entry { status: true }, order, used).await?;
                // The first link brings the end mark, or it broke.
                let ended = order.lot().end.is_some();
                if ended { Ok(()) } else { Err(io::ErrorKind::UnexpectedEof.into()) }
            };
            let first = async { tokio::try_join!(receive, send(w, false, pieces, total, used)).map(drop) };
            tokio::pin!(first);
            let (mut others, mut open, mut done) = (FuturesUnordered::new(), true, false);
            while !(done && others.is_empty()) {
                tokio::select! {
                    r = &mut first, if !done => { r?; done = true }
                    Some(r) = others.next() => r?,
                    l = more.recv(), if open => match l {
                        Some(l) if !order.finished() => others.push(extra(l, side == End::Exit, order, pieces, total)),
                        _ => open = false,
                    }
                }
                if !(done && others.is_empty()) || order.complete() {
                    continue;
                }
                // Something is missing. The other end may have sent it on a link that is only
                // just coming: at the exit it waits here already, at the entry its answer is
                // still on the way.
                let late = match side {
                    End::Exit => more.try_recv().ok(),
                    End::Entry { .. } if passed.load(Relaxed) >= BULK => more.recv().await,
                    End::Entry { .. } => None,
                };
                match late {
                    Some(l) => others.push(extra(l, side == End::Exit, order, pieces, total)),
                    None => return Err(io::ErrorKind::UnexpectedEof.into()),
                }
            }
            Ok(())
        };
        tokio::try_join!(read, write, links).map(drop)
    };
    if let Err(e) = &r
        && e.kind() != io::ErrorKind::Other
    {
        // A broken connection must look broken, never like a normal end.
        let _ = crate::sys::reset_on_close(&sock);
    }
    r
}

/// Links of the same user connections, on the foreign server.
#[derive(Default)]
pub struct Groups(Mutex<std::collections::HashMap<u32, mpsc::Sender<BoxIo>>>);
/// Removes the group when its connection ends.
pub struct Member(Arc<Groups>, u32);
impl Groups {
    fn map(&self) -> MutexGuard<'_, std::collections::HashMap<u32, mpsc::Sender<BoxIo>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub fn start(self: &Arc<Self>, id: u32) -> Option<(Member, mpsc::Receiver<BoxIo>)> {
        let (tx, rx) = mpsc::channel(super::proto::MOST_LINKS);
        let mut m = self.map();
        if m.contains_key(&id) {
            return None;
        }
        m.insert(id, tx);
        Some((Member(self.clone(), id), rx))
    }
    pub fn find(&self, id: u32) -> Option<mpsc::Sender<BoxIo>> {
        self.map().get(&id).cloned()
    }
}
impl Drop for Member {
    fn drop(&mut self) {
        self.0.map().remove(&self.1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::Status;
    use std::time::Duration;
    use tokio::net::TcpListener;

    async fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a, b) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
        (a.unwrap(), b.unwrap().0)
    }
    fn data(n: usize, k: u8) -> Vec<u8> {
        (0..n).map(|i| (i * 31 + i / 253) as u8 ^ k).collect()
    }
    /// A user, both ends, and the service; links have different sizes and so speeds.
    async fn world(links: usize, up: usize, down: usize) -> (Vec<u8>, Vec<u8>) {
        let ((mut user, entry), (exit, mut service)) = (pair().await, pair().await);
        let (ta, ra) = mpsc::channel(8);
        let (tb, rb) = mpsc::channel(8);
        let (a, b) = tokio::io::duplex(64 << 10);
        let run = |s, io: BoxIo, side, rx, bulk: Arc<Notify>| {
            tokio::spawn(async move {
                let st = Meter::new(&Arc::new(Status::new("t")));
                super::run(s, io, side, rx, &bulk, &st).await
            })
        };
        let bulk = Arc::new(Notify::new());
        let x = run(entry, Box::new(a), End::Entry { status: false }, ra, bulk.clone());
        let y = run(exit, Box::new(b), End::Exit, rb, Arc::default());
        // Links come once the transfer is large, whatever is left of it by then.
        tokio::spawn(async move {
            bulk.notified().await;
            for i in 1..links {
                let ((mut a, b), ta, tb) = (tokio::io::duplex(1000 * i), ta.clone(), tb.clone());
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_micros(150 * i as u64)).await;
                    if tb.send(Box::new(b) as BoxIo).await.is_ok() && a.read_u8().await.is_ok() {
                        let _ = ta.send(Box::new(a) as BoxIo).await;
                    }
                });
            }
        });
        let u = tokio::spawn(async move {
            let (mut r, mut w) = user.split();
            let (d, mut got) = (data(up, 1), Vec::new());
            let send = async {
                w.write_all(&d).await.unwrap();
                w.shutdown().await.unwrap()
            };
            tokio::join!(send, async { r.read_to_end(&mut got).await.unwrap() });
            got
        });
        let (mut r, mut w) = service.split();
        let (d, mut got) = (data(down, 2), Vec::new());
        let send = async {
            w.write_all(&d).await.unwrap();
            w.shutdown().await.unwrap()
        };
        tokio::join!(send, async { r.read_to_end(&mut got).await.unwrap() });
        let back = u.await.unwrap();
        x.await.unwrap().unwrap();
        y.await.unwrap().unwrap();
        (got, back)
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn data_arrives_complete_over_any_number_of_links() {
        for (n, up, down) in [(1, 0, 10), (1, 300_000, 0), (4, 5_000_000, 7_000_000), (8, 3_000_000, 1)] {
            let (a, b) = tokio::time::timeout(Duration::from_secs(20), world(n, up, down)).await.unwrap();
            assert!(a == data(up, 1) && b == data(down, 2), "{n} links");
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn links_that_come_when_all_is_nearly_done_do_no_harm() {
        for i in 0..150 {
            let n = BULK as usize + i * 1777;
            let w = world(4, n, if i % 2 == 0 { n } else { 9 });
            let (a, _) = tokio::time::timeout(Duration::from_secs(20), w).await.unwrap();
            assert!(a == data(n, 1), "{n} bytes");
        }
    }
    #[tokio::test]
    async fn a_lost_link_never_looks_like_a_normal_end() {
        let (mut user, entry) = pair().await;
        let (a, mut b) = tokio::io::duplex(1 << 20);
        let (_tx, rx) = mpsc::channel(1);
        let t = tokio::spawn(async move {
            let st = Meter::new(&Arc::new(Status::new("t")));
            run(entry, Box::new(a), End::Entry { status: false }, rx, &Notify::new(), &st).await
        });
        let mut p = 5u32.to_be_bytes().to_vec();
        p.extend_from_slice(&0u64.to_be_bytes());
        p.extend_from_slice(b"hello");
        b.write_all(&p).await.unwrap();
        drop(b);
        assert!(t.await.unwrap().is_err());
        assert!(user.read_to_end(&mut Vec::new()).await.is_err(), "the user must see a reset");
    }
    #[tokio::test]
    async fn nonsense_is_refused_and_waiting_is_limited() {
        let o = Order::default();
        let d = Bytes::from(vec![0; PIECE]);
        o.put(0, d.clone()).await.unwrap();
        assert!(o.put(0, d.clone()).await.is_err(), "twice");
        assert_eq!(o.take().await.unwrap().unwrap().len(), PIECE);
        assert!(o.put(5, d.clone()).await.is_err(), "already there");
        let mut n = 0;
        while tokio::time::timeout(Duration::from_millis(60), o.put((n + 2) * PIECE as u64, d.clone())).await.is_ok() {
            n += 1;
        }
        assert!(n as usize * PIECE <= MOST);
        o.put(PIECE as u64, d.clone()).await.unwrap(); // what is next always fits
        assert!(o.end(PIECE as u64).is_err(), "data beyond the end");
        let mut long = (PIECE as u32 + 1).to_be_bytes().to_vec();
        long.extend_from_slice(&[0; 100]);
        assert!(receive(&long[..], false, &Order::default(), &AtomicBool::new(false)).await.is_err());
    }
}
