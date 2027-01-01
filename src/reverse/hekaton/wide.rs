//! Kernel TCP sockets of tunnel links: a receive window that follows what the reader
//! really takes, with room for several rounds of loss recovery, and a short send
//! queue. Every option is set on the socket only; no system setting is touched.
//!
//! Without this, the usual limits of a distribution (`tcp_rmem` 6 MB, `tcp_wmem` 4 MB)
//! hold a link to about 3 MB per round trip: some 290 Mbit/s at 92 ms, on any line.
use crate::sys;
use bytes::{Buf, BytesMut};
use std::io;
use std::os::fd::AsFd;
use std::pin::Pin;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_util::io::poll_read_buf;

/// rustls reads 4 KiB at a time, which would be one system call each: some 90,000 per second
/// at 3 Gbit/s. The kernel is therefore asked for this much at once.
const AHEAD: usize = 64 << 10;
const STEP: Duration = Duration::from_millis(100);
/// The kernel accelerator (see accel/), then what every distribution ships.
const CONTROLLERS: [&str; 2] = ["hekaton", "bbr"];

/// Largest and first receive window. Small servers get less: the largest is 1/32 of
/// the memory, which 512 MB machines turn into 16 MB. The first window is what a
/// link may have under way before the reader has proven a rate: at 2 MB a path
/// of 150 ms stops near 100 Mbit/s however fast the line is, so it starts at a
/// quarter of the largest (8 MB at most) and `count` still trims it to what
/// really arrives.
fn limits() -> (i32, i32) {
    static L: OnceLock<(i32, i32)> = OnceLock::new();
    *L.get_or_init(|| {
        let max = (sys::memory() / 32).clamp(4 << 20, 48 << 20) as i32;
        (max, (max / 4).min(8 << 20))
    })
}

/// What all links of a tunnel share.
#[derive(Default)]
pub struct Path {
    /// Only what the kernel brings; the accelerator is made for HEKATON's many links.
    plain: bool,
    /// Rate in bytes per second the kernel currently gives a link.
    pub rate: AtomicU64,
    controller: Mutex<String>,
}
impl Path {
    pub fn new(plain: bool) -> Self {
        Self { plain, ..Self::default() }
    }
    /// Congestion control in use, empty before the first link.
    pub fn controller(&self) -> String {
        self.controller.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
    /// Choose the congestion control. Returns its name if it is not the one before.
    pub fn control(&self, s: &TcpStream) -> Option<String> {
        // Another control the administrator chose for the whole server stays.
        let chosen = self.plain && sys::congestion_control(s).is_ok_and(|c| !matches!(c.as_str(), "cubic" | "reno"));
        let all = if chosen { &[] } else { &CONTROLLERS[usize::from(self.plain)..] };
        let found = all.iter().find(|c| sys::set_congestion_control(s, c).is_ok());
        let name = found.map_or_else(|| sys::congestion_control(s).unwrap_or_default(), |c| (*c).to_string());
        let mut c = self.controller.lock().unwrap_or_else(PoisonError::into_inner);
        (*c != name).then(|| {
            c.clone_from(&name);
            name
        })
    }
}

/// Needed before the TCP handshake, which fixes the window scale.
pub fn before(fd: &impl AsFd) {
    sys::receive_buffer(fd, limits().0);
}

/// Prepare a connected or accepted link. `before` was called ahead of its handshake.
pub fn link(s: TcpStream, path: &Arc<Path>, st: &crate::status::Status) -> Wide {
    super::super::tune_link(&s);
    if let Some(c) = path.control(&s) {
        st.log(format!("Congestion control of the links: {c}"));
    }
    Wide::new(s, path.clone())
}

pub struct Wide {
    s: TcpStream,
    path: Arc<Path>,
    at: Instant,
    got: usize,
    /// Most bytes read in one step, over the last 16 steps.
    best: [usize; 16],
    n: usize,
    window: i32,
    unsent: u32,
    /// Read from the kernel but not yet asked for.
    ahead: BytesMut,
}
impl Wide {
    pub fn new(s: TcpStream, path: Arc<Path>) -> Self {
        let (max, first) = limits();
        sys::window_clamp(&s, first);
        sys::send_buffer(&s, max);
        sys::steady_retries(&s);
        let unsent = 128 << 10;
        sys::limit_unsent(&s, unsent);
        Self { s, path, at: Instant::now(), got: 0, best: [0; 16], n: 0, window: first, unsent, ahead: BytesMut::new() }
    }
    fn count(&mut self, n: usize) {
        self.got += n;
        let t = self.at.elapsed();
        if t < STEP {
            return;
        }
        self.best[self.n % 16] = (self.got as f64 * STEP.as_secs_f64() / t.as_secs_f64()) as usize;
        self.n = self.n.wrapping_add(1);
        self.got = 0;
        self.at = Instant::now();
        let rate = sys::pacing_rate(&self.s);
        self.path.rate.store(rate, Relaxed);
        // An eighth of a second, whatever the speed.
        let unsent = (rate / 8).clamp(32 << 10, 1 << 20) as u32;
        if unsent > self.unsent / 2 * 3 || unsent < self.unsent / 3 * 2 {
            sys::limit_unsent(&self.s, unsent);
            self.unsent = unsent;
        }
        let (max, first) = limits();
        let top = self.best.iter().max().copied().unwrap_or(0);
        let want = (top * 16).clamp(first as usize, max as usize) as i32;
        if want > self.window / 2 * 3 || want < self.window / 4 {
            sys::window_clamp(&self.s, want);
            self.window = want;
        }
    }
}
impl AsyncRead for Wide {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let me = &mut *self;
        if me.ahead.is_empty() {
            if b.remaining() >= AHEAD / 4 {
                let before = b.filled().len();
                let r = Pin::new(&mut me.s).poll_read(cx, b);
                if r.is_ready() {
                    me.count(b.filled().len() - before);
                }
                return r;
            }
            me.ahead.reserve(AHEAD);
            let r = poll_read_buf(Pin::new(&mut me.s), cx, &mut me.ahead);
            let Poll::Ready(Ok(n)) = r else {
                me.ahead = BytesMut::new(); // a waiting link holds no buffer
                return r.map_ok(drop);
            };
            me.count(n);
        }
        let n = me.ahead.len().min(b.remaining());
        b.put_slice(&me.ahead[..n]);
        me.ahead.advance(n);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Wide {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        self.count(0);
        Pin::new(&mut self.s).poll_write(cx, b)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.count(0);
        Pin::new(&mut self.s).poll_write_vectored(cx, b)
    }
    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.s).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.s).poll_shutdown(cx)
    }
}
