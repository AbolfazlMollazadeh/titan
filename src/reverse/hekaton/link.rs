//! One link: a kernel TCP connection with TLS 1.3 that carries user connections one
//! after the other, and its place on the express lane.
//!
//! On the TCP side the bytes travel in frames: length u32 | offset u64 | data. Two
//! lengths are special: `END` closes this direction of the user connection (its
//! offset is the number of bytes), `RAW` turns the link into a plain byte stream for
//! everything that is not a user TCP connection.
use super::lane::{BURST, Berth, Lane, Piece};
use crate::reverse::fill;
use crate::reverse::link::BoxIo;
use crate::reverse::proto;
use crate::status::Meter;
use bytes::{Buf, Bytes, BytesMut};
use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_util::io::poll_read_buf;

const HEAD: usize = 12;
/// Data of one frame. With its header it fills four TLS records exactly.
const CHUNK: usize = (64 << 10) - HEAD;
const END: u32 = u32::MAX;
const RAW: u32 = u32::MAX - 1;
/// How far a direction may run ahead of its oldest unacknowledged burst. The sender
/// keeps to it, so the receiver never has to store more, and refuses more.
pub(super) const AHEAD: u64 = 8 << 20;
/// Longer silence of the user starts a new burst.
const PAUSE: Duration = Duration::from_millis(100);
/// Times a burst is sent over the lane before TCP takes it.
const TRIES: u8 = 4;

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub struct Link {
    io: BoxIo,
    id: u64,
    /// Never used before, so there is no previous user to finish.
    fresh: bool,
    buf: BytesMut,
    berth: Berth,
    lane: Arc<Lane>,
    pub parked: Instant,
}

/// One user connection as the exit receives it.
pub struct Request {
    pub open: [u8; 7],
    input: Input,
    rest: Vec<u8>,
}
#[allow(clippy::large_enum_variant, reason = "one short-lived value per connection")]
pub enum Asked {
    Tcp(Link, Request),
    /// Everything else: the request and the byte stream.
    Raw([u8; 7], BoxIo),
}

/// Puts the bytes of one direction back in order.
struct Input {
    /// Offset of the next byte for the user.
    next: u64,
    early: BTreeMap<u64, Bytes>,
    end: Option<u64>,
    /// The TCP side has reached the end of this user connection.
    closed: bool,
    /// Offset and bytes to come of the present frame.
    part: (u64, usize),
}
enum Step {
    /// This many bytes at the front of the buffer are next.
    Take(usize),
    Again,
    /// More input is needed.
    Wait,
}
impl Input {
    fn new() -> Self {
        Self { next: 0, early: BTreeMap::new(), end: None, closed: false, part: (0, 0) }
    }
    fn finished(&self) -> bool {
        self.end == Some(self.next)
    }
    /// Refuse what no correct peer sends: it could make this end store without limit.
    fn check(&self, off: u64, len: usize) -> io::Result<u64> {
        let end = off.checked_add(len as u64).ok_or_else(invalid)?;
        let far = self.next.saturating_add(AHEAD + 4 * BURST as u64);
        if end > far || self.end.is_some_and(|e| end > e) { Err(invalid()) } else { Ok(end) }
    }
    fn ends(&mut self, at: u64) -> io::Result<()> {
        let beyond = self.early.last_key_value().is_some_and(|(o, d)| o + d.len() as u64 > at);
        if at < self.next || beyond || self.end.is_some_and(|e| e != at) {
            return Err(invalid());
        }
        self.end = Some(at);
        Ok(())
    }
    fn store(&mut self, off: u64, d: Bytes) -> io::Result<()> {
        let longer = self.early.get(&off).is_none_or(|o| o.len() < d.len());
        if self.check(off, d.len())? > self.next && longer {
            self.early.insert(off, d);
        }
        Ok(())
    }
    fn piece(&mut self, p: Piece) -> io::Result<()> {
        let end = p.off.checked_add(p.data.len() as u64).ok_or_else(invalid)?;
        self.store(p.off, p.data)?;
        if p.end { self.ends(end) } else { Ok(()) }
    }
    /// Data that came early and is next now.
    fn pop(&mut self) -> Option<Bytes> {
        while self.early.first_key_value().is_some_and(|(o, _)| *o <= self.next) {
            let (off, mut d) = self.early.pop_first()?;
            let known = self.next - off;
            if known < d.len() as u64 {
                d.advance(known as usize);
                self.next += d.len() as u64;
                return Some(d);
            }
        }
        None
    }
    /// Advance through the frames at the front of `buf`.
    fn step(&mut self, buf: &mut BytesMut) -> io::Result<Step> {
        let (off, left) = self.part;
        if left > 0 {
            if buf.is_empty() {
                return Ok(Step::Wait);
            }
            let mut n = left.min(buf.len());
            if off == self.next {
                return Ok(Step::Take(n)); // completed by `took`
            }
            if off < self.next {
                n = n.min(usize::try_from(self.next - off).unwrap_or(usize::MAX));
                buf.advance(n);
            } else {
                self.store(off, Bytes::copy_from_slice(&buf[..n]))?;
                buf.advance(n);
            }
            self.part = (off + n as u64, left - n);
            return Ok(Step::Again);
        }
        if self.closed || buf.len() < HEAD {
            return Ok(Step::Wait);
        }
        let len = buf.get_u32();
        let off = buf.get_u64();
        if len == END {
            self.ends(off)?;
            self.closed = true;
        } else {
            let len = len as usize;
            if len == 0 || len > CHUNK.max(BURST) {
                return Err(invalid());
            }
            self.check(off, len)?;
            self.part = (off, len);
        }
        Ok(Step::Again)
    }
    fn took(&mut self, n: usize, buf: &mut BytesMut) {
        buf.advance(n);
        self.next += n as u64;
        self.part = (self.part.0 + n as u64, self.part.1 - n);
    }
}

/// Wait for more, from either way.
async fn more<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut BytesMut,
    input: &mut Input,
    lane: &mut tokio::sync::mpsc::Receiver<Piece>,
    window: &AtomicU64,
    room: usize,
) -> io::Result<()> {
    window.store(input.next, Relaxed); // the lane takes nothing that is too far ahead of it
    let read = std::future::poll_fn(|cx| {
        buf.reserve(room);
        let n = poll_read_buf(Pin::new(&mut *r), cx, buf);
        if n.is_pending() && buf.is_empty() {
            *buf = BytesMut::new(); // a user who is silent needs no buffer
        }
        n
    });
    tokio::select! {
        biased;
        Some(p) = lane.recv() => input.piece(p),
        n = read => if n? == 0 { Err(io::ErrorKind::UnexpectedEof.into()) } else { Ok(()) },
    }
}

impl Link {
    /// `id`: secret-derived and the same on both ends.
    pub fn new(io: BoxIo, id: u64, lane: Arc<Lane>) -> Self {
        let berth = lane.berth(id);
        Self { io, id, fresh: true, buf: BytesMut::new(), berth, lane, parked: Instant::now() }
    }
    fn next_user(mut self) -> Self {
        self.id = self.id.wrapping_add(1);
        self.berth = self.lane.berth(self.id);
        self.lane.announce(self.id);
        self.fresh = false;
        self.parked = Instant::now();
        if self.buf.is_empty() {
            self.buf = BytesMut::new(); // an idle link needs no buffer
        }
        self
    }
    /// Entry: has the exit finished with this link's previous user?
    pub fn settled(&self) -> bool {
        self.fresh || self.lane.is_ready(self.id)
    }
    pub fn picked(&self) {
        self.lane.used(self.id);
    }
    /// False if the peer has closed this idle link.
    pub fn alive(&mut self) -> bool {
        self.buf.reserve(64);
        let f = std::pin::pin!(self.io.read_buf(&mut self.buf));
        !matches!(f.poll(&mut Context::from_waker(Waker::noop())), Poll::Ready(Ok(0) | Err(_)))
    }
    /// Entry: use the link for one byte stream. The peer's status byte comes first.
    pub async fn raw(self, open: [u8; 7]) -> io::Result<BoxIo> {
        let mut m = RAW.to_be_bytes().to_vec();
        m.extend_from_slice(&[0; 8]);
        m.extend_from_slice(&open);
        let Self { mut io, buf, .. } = self;
        io.write_all(&m).await?;
        io.flush().await?;
        Ok(Box::new(Rest { buf, io }))
    }
    /// Exit: wait for the next user.
    pub async fn request(mut self) -> io::Result<Asked> {
        let (mut input, mut have) = (Input::new(), Vec::new());
        loop {
            if have.len() >= 7 {
                let rest = have.split_off(7);
                let open = have[..].try_into().map_err(|_| invalid())?;
                return Ok(Asked::Tcp(self, Request { open, input, rest }));
            }
            if let Some(d) = input.pop() {
                have.extend_from_slice(&d);
                continue;
            }
            if input.finished() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let untouched = input.next == 0 && input.part.1 == 0 && input.early.is_empty();
            if untouched && self.buf.len() >= 4 && self.buf[..4] == RAW.to_be_bytes() {
                while self.buf.len() < HEAD + 7 {
                    if self.io.read_buf(&mut self.buf).await? == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                }
                self.buf.advance(HEAD);
                let open = std::array::from_fn(|i| self.buf[i]);
                self.buf.advance(7);
                return Ok(Asked::Raw(open, Box::new(Rest { buf: self.buf, io: self.io })));
            }
            match input.step(&mut self.buf)? {
                Step::Take(n) => {
                    have.extend_from_slice(&self.buf[..n]);
                    input.took(n, &mut self.buf);
                }
                Step::Again => {}
                Step::Wait => {
                    more(&mut self.io, &mut self.buf, &mut input, &mut self.berth.data, &self.berth.window, 1024)
                        .await?
                }
            }
        }
    }
    /// Exit: this user connection is not possible.
    pub async fn refuse(mut self, code: u8) -> io::Result<()> {
        let mut m = 1u32.to_be_bytes().to_vec();
        m.extend_from_slice(&[0; 8]);
        m.push(code);
        self.io.write_all(&m).await?;
        self.io.shutdown().await?;
        // Closing with unread input would reset the connection and lose the answer.
        let drain = async { while self.io.read(&mut [0; 4096]).await.is_ok_and(|n| n > 0) {} };
        let _ = tokio::time::timeout(Duration::from_secs(2), drain).await;
        Ok(())
    }
    /// Carry one user connection. The entry passes the request as `first` bytes, the
    /// exit its status byte. Returns the link if both directions ended cleanly.
    pub async fn carry(self, mut sock: TcpStream, first: &[u8], req: Option<Request>, st: &Meter) -> io::Result<Self> {
        let entry = req.is_none();
        let (mut input, rest) = req.map_or_else(|| (Input::new(), Vec::new()), |r| (r.input, r.rest));
        let Self { io, id, fresh, mut buf, mut berth, lane, parked } = self;
        let (mut lr, mut lw) = tokio::io::split(io);
        let Berth { data, acks, window, .. } = &mut berth;
        let r = {
            let (mut sr, mut sw) = sock.split();
            let up = send(&mut sr, &mut lw, id, &lane, acks, first, st);
            let down = async {
                if !rest.is_empty() {
                    sw.write_all(&rest).await?;
                    st.rx(rest.len() as u64);
                }
                // The first byte from the exit tells whether the target answered.
                let mut status = entry;
                let mut check = |d: &[u8]| -> io::Result<usize> {
                    if !std::mem::take(&mut status) || d.is_empty() {
                        return Ok(0);
                    }
                    if d[0] == proto::OPEN_OK { Ok(1) } else { Err(io::Error::other(proto::open_error(d[0]))) }
                };
                while !input.finished() {
                    if let Some(d) = input.pop() {
                        let d = &d[check(&d)?..];
                        sw.write_all(d).await?;
                        st.rx(d.len() as u64);
                        continue;
                    }
                    match input.step(&mut buf)? {
                        Step::Take(n) => {
                            let d = &buf[check(&buf[..n])?..n];
                            sw.write_all(d).await?;
                            st.rx(d.len() as u64);
                            input.took(n, &mut buf);
                        }
                        Step::Again => {}
                        Step::Wait => more(&mut lr, &mut buf, &mut input, data, window, CHUNK).await?,
                    }
                }
                let _ = sw.shutdown().await;
                // Before its next use the link must get past this connection.
                while !input.closed {
                    match input.step(&mut buf)? {
                        Step::Take(_) => return Err(invalid()),
                        Step::Again => {}
                        Step::Wait => {
                            buf.reserve(4096);
                            if lr.read_buf(&mut buf).await? == 0 {
                                return Err(io::ErrorKind::UnexpectedEof.into());
                            }
                        }
                    }
                }
                Ok::<_, io::Error>(())
            };
            tokio::try_join!(up, down).map(drop)
        };
        if let Err(e) = r {
            // A broken link must look broken to the user's program, never like a
            // normal end: it could take a part of a file for the whole.
            if e.kind() != io::ErrorKind::Other {
                let _ = crate::sys::reset_on_close(&sock);
            }
            return Err(e);
        }
        let io = lr.unsplit(lw);
        Ok(Self { io, id, fresh, buf, berth, lane, parked }.next_user())
    }
}

/// A burst without acknowledgement.
struct Out {
    off: u64,
    data: Bytes,
    at: Instant,
    tries: u8,
    born: Instant,
}
async fn frame<W: AsyncWrite + Unpin>(w: &mut W, off: u64, d: &[u8]) -> io::Result<()> {
    let mut v = Vec::with_capacity(HEAD + d.len());
    v.extend_from_slice(&(d.len() as u32).to_be_bytes());
    v.extend_from_slice(&off.to_be_bytes());
    v.extend_from_slice(d);
    w.write_all(&v).await?;
    w.flush().await
}
async fn send<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    r: &mut R,
    w: &mut W,
    id: u64,
    lane: &Arc<Lane>,
    acks: &mut tokio::sync::mpsc::Receiver<(u64, Instant)>,
    first: &[u8],
    count: &Meter,
) -> io::Result<()> {
    let mut buf = BytesMut::new();
    let (mut off, mut burst, mut last, mut eof) = (0u64, 0usize, Instant::now(), false);
    let mut out: Vec<Out> = Vec::new();
    // Room for the frame's header, then the request.
    let start = [&[0u8; HEAD][..], first].concat();
    let mut pre = first.len();
    loop {
        if eof && out.is_empty() {
            let mut f = [0u8; HEAD];
            f[..4].copy_from_slice(&END.to_be_bytes());
            f[4..].copy_from_slice(&off.to_be_bytes());
            w.write_all(&f).await?;
            return w.flush().await;
        }
        let due = out.iter().map(|o| o.at + lane.timeout(o.data.len())).min();
        let behind = out.iter().map(|o| o.off).min().is_some_and(|o| off - o > AHEAD);
        if behind {
            last = Instant::now(); // nor is this end's own waiting a pause of the user
        }
        tokio::select! {
            biased;
            Some((a, at)) = acks.recv() => {
                if let Some(i) = out.iter().position(|o| o.off == a) {
                    let o = out.swap_remove(i);
                    lane.arrived((o.tries == 0).then(|| at.saturating_duration_since(o.at)));
                }
            }
            () = async {
                match due {
                    Some(t) => tokio::time::sleep_until(t.into()).await,
                    None => std::future::pending().await,
                }
            } => {
                for i in (0..out.len()).rev() {
                    let o = &mut out[i];
                    if o.at.elapsed() < lane.timeout(o.data.len()) {
                        continue;
                    }
                    (o.tries, o.at) = (o.tries + 1, Instant::now());
                    if o.tries < TRIES && lane.up() && lane.afford(o.data.len()) {
                        lane.burst(id, o.off, &o.data, false);
                    } else {
                        let o = out.swap_remove(i);
                        if o.tries >= TRIES {
                            lane.gave_up(o.born);
                        }
                        frame(w, o.off, &o.data).await?;
                    }
                }
            }
            n = async {
                if pre > 0 {
                    // Join the request with the user's first bytes if they are there.
                    let r = tokio::time::timeout(Duration::from_millis(1), fill(r, &mut buf, &start, CHUNK - pre)).await;
                    r.unwrap_or(Ok(0))
                } else {
                    fill(r, &mut buf, &start[..HEAD], CHUNK).await
                }
            }, if !eof && !behind => {
                let mut n = n?;
                count.tx(n as u64);
                if pre > 0 {
                    if n == 0 {
                        buf = BytesMut::from(&start[..]);
                    }
                    n += std::mem::take(&mut pre);
                } else if n == 0 {
                    eof = true;
                    if lane.quick(burst) && lane.up() && lane.afford(1) {
                        lane.burst(id, off, &Bytes::new(), true); // a hint; `END` follows
                    }
                    continue;
                }
                if last.elapsed() > PAUSE {
                    burst = 0;
                }
                last = Instant::now();
                burst += n;
                if lane.quick(burst) && lane.up() && lane.afford(n) {
                    let data = Bytes::copy_from_slice(&buf[HEAD..HEAD + n]);
                    lane.burst(id, off, &data, false);
                    let now = Instant::now();
                    out.push(Out { off, data, at: now, tries: 0, born: now });
                } else {
                    buf[..4].copy_from_slice(&(n as u32).to_be_bytes());
                    buf[4..HEAD].copy_from_slice(&off.to_be_bytes());
                    w.write_all(&buf[..HEAD + n]).await?;
                    w.flush().await?;
                    last = Instant::now(); // waiting for a slow path is no pause of the user
                }
                off += n as u64;
            }
        }
    }
}

/// A byte stream with some bytes already read.
struct Rest {
    buf: BytesMut,
    io: BoxIo,
}
impl AsyncRead for Rest {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.buf.is_empty() {
            return Pin::new(&mut self.io).poll_read(cx, b);
        }
        let n = b.remaining().min(self.buf.len());
        b.put_slice(&self.buf[..n]);
        self.buf.advance(n);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Rest {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Small deterministic generator, so that a failure can be repeated.
    pub struct Rnd(pub u64);
    impl Rnd {
        pub fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        pub fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }
    fn header(len: u32, off: u64) -> Vec<u8> {
        [&len.to_be_bytes()[..], &off.to_be_bytes()].concat()
    }
    /// Everything that can be taken now.
    fn drain(i: &mut Input, buf: &mut BytesMut, out: &mut Vec<u8>) -> io::Result<()> {
        loop {
            if let Some(d) = i.pop() {
                out.extend_from_slice(&d);
                continue;
            }
            match i.step(buf)? {
                Step::Take(n) => {
                    out.extend_from_slice(&buf[..n]);
                    i.took(n, buf);
                }
                Step::Again => {}
                Step::Wait => return Ok(()),
            }
        }
    }
    #[test]
    fn both_ways_together_give_the_exact_stream() {
        for seed in 1..2000 {
            let mut r = Rnd(0x9e37_79b9_7f4a_7c15u64.wrapping_mul(seed));
            let data: Vec<u8> = (0..r.below(60_000)).map(|_| r.next() as u8).collect();
            // Cut into pieces; each goes over TCP, the lane, or both, the lane in any order.
            let (mut tcp, mut lane, mut off) = (Vec::new(), Vec::new(), 0);
            while off < data.len() {
                let n = (1 + r.below(9000) as usize).min(data.len() - off);
                let way = r.below(3);
                if way != 0 {
                    tcp.extend(header(n as u32, off as u64));
                    tcp.extend(&data[off..off + n]);
                }
                if way != 1 {
                    let p = |end| Piece { off: off as u64, data: Bytes::copy_from_slice(&data[off..off + n]), end };
                    lane.push(p(false));
                    if r.below(4) == 0 {
                        lane.push(p(off + n == data.len()));
                    }
                }
                off += n;
            }
            tcp.extend(header(END, data.len() as u64));
            let (mut i, mut buf, mut out) = (Input::new(), BytesMut::new(), Vec::new());
            let mut at = 0;
            while at < tcp.len() || !lane.is_empty() {
                if !lane.is_empty() && (at == tcp.len() || r.below(2) == 0) {
                    i.piece(lane.swap_remove(r.below(lane.len() as u64) as usize)).unwrap();
                } else {
                    let n = (1 + r.below(20_000) as usize).min(tcp.len() - at);
                    buf.extend_from_slice(&tcp[at..at + n]);
                    at += n;
                }
                drain(&mut i, &mut buf, &mut out).unwrap();
            }
            assert!(out == data && i.finished() && i.closed && i.early.is_empty(), "seed {seed}");
        }
    }
    #[test]
    fn hostile_frames_cannot_fill_the_memory() {
        let mut errors = HashSet::new();
        for seed in 1..3000 {
            let mut r = Rnd(0x2545_f491_4f6c_dd1du64.wrapping_mul(seed));
            let (mut i, mut buf, mut out) = (Input::new(), BytesMut::new(), Vec::new());
            for _ in 0..200 {
                let near = i.next + r.below(3 * AHEAD);
                let off = [near, r.next(), u64::MAX - r.below(100), r.below(2000)][r.below(4) as usize];
                let len = [r.below(3000) as u32, r.next() as u32, END, RAW][r.below(16).min(3) as usize];
                let e = if r.below(2) == 0 {
                    buf.extend_from_slice(&header(len, off));
                    buf.extend_from_slice(&vec![7; r.below(3000) as usize]);
                    drain(&mut i, &mut buf, &mut out)
                } else {
                    i.piece(Piece { off, data: vec![1; r.below(3000) as usize].into(), end: r.below(9) == 0 })
                };
                assert!(i.early.last_key_value().is_none_or(|(o, _)| *o <= i.next + AHEAD + 4 * BURST as u64));
                if let Err(e) = e {
                    errors.insert(e.kind());
                    break; // the link is closed
                }
            }
        }
        assert_eq!(errors, HashSet::from([io::ErrorKind::InvalidData]));
    }
    #[test]
    fn data_after_the_end_is_refused() {
        let mut i = Input::new();
        i.piece(Piece { off: 0, data: Bytes::from_static(b"abc"), end: true }).unwrap();
        assert!(i.piece(Piece { off: 3, data: Bytes::from_static(b"d"), end: false }).is_err());
        assert!(i.ends(2).is_err() && i.ends(4).is_err() && i.ends(3).is_ok());
    }
}
