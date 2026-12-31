//! Many user connections over one HTTP/2 connection inside TLS, one stream each.
//!
//! The Iran server opens the streams, so it is the HTTP/2 client although it accepted the
//! TLS connection. `grpc` adds the message framing of gRPC to every piece of data and ends
//! streams with a `grpc-status` trailer.
//!
//! Every stream has a receive window. A window for the longest path for every one of
//! thousands of streams could fill the memory, so the streams of a link share a budget:
//! few get large windows, many get small ones.
use super::link::{BoxIo, OpenReq};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use h2::client::ResponseFuture;
use h2::{RecvStream, SendStream};
use http::{HeaderMap, HeaderValue, Request, Response};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

const FRAME: u32 = 64 << 10;
/// Data of one stream that waits for its turn on the link.
const SEND_BUFFER: usize = 512 << 10;
const LARGEST: usize = 8 << 20;
const SMALLEST: usize = 256 << 10;
/// Compression flag and length in front of a gRPC message.
const HEAD: usize = 5;
/// Streams users gave up may arrive in any number: the peer is authenticated.
const RESETS: usize = 1 << 16;

fn budget() -> usize {
    (crate::sys::memory() / 32).clamp(32 << 20, 256 << 20) as usize
}
fn window(streams: usize) -> u32 {
    // Rounded to powers of two so that the setting changes rarely.
    let w = (budget() / streams.max(1)).clamp(SMALLEST, LARGEST);
    1 << w.ilog2()
}
fn err(e: h2::Error) -> io::Error {
    if e.is_io() {
        e.into_io().unwrap_or_else(|| io::ErrorKind::Other.into())
    } else {
        io::ErrorKind::ConnectionReset.into()
    }
}

/// Counts the streams of a link.
struct Counted(Arc<AtomicUsize>);
impl Counted {
    fn new(n: &Arc<AtomicUsize>) -> Self {
        n.fetch_add(1, Relaxed);
        Self(n.clone())
    }
}
impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

enum Rx {
    Answer(ResponseFuture),
    Body(RecvStream),
}
struct Stream {
    tx: SendStream<Bytes>,
    rx: Rx,
    buf: Bytes,
    grpc: bool,
    /// The end that answers sends the trailer.
    answers: bool,
    head: BytesMut,
    /// Rest of the present message.
    left: usize,
    ended: bool,
    closed: bool,
    _counted: Counted,
}
impl Stream {
    fn boxed(tx: SendStream<Bytes>, rx: Rx, grpc: bool, n: &Arc<AtomicUsize>) -> BoxIo {
        let answers = matches!(rx, Rx::Body(_));
        Box::new(Self {
            tx,
            rx,
            buf: Bytes::new(),
            grpc,
            answers,
            head: BytesMut::new(),
            left: 0,
            ended: false,
            closed: false,
            _counted: Counted::new(n),
        })
    }
    /// Take message heads out of `buf`; true if data comes next.
    fn unwrap(&mut self) -> io::Result<bool> {
        while self.grpc && self.left == 0 && !self.buf.is_empty() {
            let n = (HEAD - self.head.len()).min(self.buf.len());
            self.head.put(self.buf.split_to(n));
            if self.head.len() == HEAD {
                if self.head[0] != 0 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                self.left = u32::from_be_bytes([self.head[1], self.head[2], self.head[3], self.head[4]]) as usize;
                self.head.clear();
            }
        }
        Ok(!self.buf.is_empty())
    }
}
impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        while !me.unwrap()? {
            if me.ended {
                return Poll::Ready(Ok(()));
            }
            match &mut me.rx {
                Rx::Answer(f) => {
                    let r = ready!(Pin::new(f).poll(cx)).map_err(err)?;
                    if !r.status().is_success() {
                        return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                    }
                    me.rx = Rx::Body(r.into_body());
                }
                Rx::Body(b) => match ready!(b.poll_data(cx)) {
                    Some(d) => {
                        me.buf = d.map_err(err)?;
                        // Our reader takes data only when it can pass it on, so what is
                        // kept here is at most this one piece.
                        b.flow_control().release_capacity(me.buf.len()).map_err(err)?;
                    }
                    None => {
                        me.ended = true;
                        if me.left > 0 || !me.head.is_empty() {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                    }
                },
            }
        }
        let most = if me.grpc { me.left } else { usize::MAX };
        let n = out.remaining().min(me.buf.len()).min(most);
        out.put_slice(&me.buf[..n]);
        me.buf.advance(n);
        if me.grpc {
            me.left -= n;
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if b.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let head = if me.grpc { HEAD } else { 0 };
        me.tx.reserve_capacity(head + b.len().min(FRAME as usize - HEAD));
        while me.tx.capacity() <= head {
            match ready!(me.tx.poll_capacity(cx)) {
                Some(r) => drop(r.map_err(err)?),
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
        let n = (me.tx.capacity() - head).min(b.len());
        let d = if me.grpc {
            let mut d = BytesMut::with_capacity(HEAD + n);
            d.put_u8(0);
            d.put_u32(n as u32);
            d.put_slice(&b[..n]);
            d.freeze()
        } else {
            Bytes::copy_from_slice(&b[..n])
        };
        me.tx.send_data(d, false).map_err(err)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(())) // the driver of the link sends
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if !std::mem::replace(&mut me.closed, true) {
            if me.grpc && me.answers {
                let mut t = HeaderMap::new();
                t.insert("grpc-status", HeaderValue::from_static("0"));
                me.tx.send_trailers(t).map_err(err)?;
            } else {
                me.tx.send_data(Bytes::new(), true).map_err(err)?;
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// The Iran end: opens a stream for every request that comes through the sender.
pub fn opener(io: BoxIo, grpc: bool) -> (mpsc::Sender<OpenReq>, impl Future<Output = String>) {
    let (tx, mut rx) = mpsc::channel::<OpenReq>(256);
    let driver = async move {
        let made = h2::client::Builder::new()
            .initial_window_size(window(1))
            .initial_connection_window_size((1 << 31) - 1)
            .max_frame_size(FRAME)
            .max_send_buffer_size(SEND_BUFFER)
            .max_concurrent_reset_streams(256)
            .enable_push(false)
            .handshake::<_, Bytes>(io);
        let (mut open, mut conn) = match made.await {
            Ok(x) => x,
            Err(e) => return format!("HTTP/2: {e}"),
        };
        let n = Arc::new(AtomicUsize::new(0));
        let count = n.clone();
        let requests = async {
            while let Some(answer) = rx.recv().await {
                if std::future::poll_fn(|cx| open.poll_ready(cx)).await.is_err() {
                    break;
                }
                let r = Request::post(if grpc { "https://titan/tunnel.Relay/Stream" } else { "https://titan/stream" });
                let r = if grpc { r.header("content-type", "application/grpc").header("te", "trailers") } else { r };
                let Ok(r) = r.body(()) else { break };
                let Ok((f, s)) = open.send_request(r, false) else { break };
                let _ = answer.send(Stream::boxed(s, Rx::Answer(f), grpc, &n));
            }
            std::future::pending::<()>().await;
        };
        let mut now = window(1);
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        let link = std::future::poll_fn(|cx| {
            while tick.poll_tick(cx).is_ready() {
                let w = window(count.load(Relaxed));
                // One change at a time: refused while the last is not confirmed.
                if w != now && conn.set_initial_window_size(w).is_ok() {
                    now = w;
                }
            }
            Pin::new(&mut conn).poll(cx)
        });
        tokio::select! {
            r = link => r.map_or_else(|e| format!("HTTP/2: {e}"), |()| "link closed".into()),
            () = requests => String::new(),
        }
    };
    (tx, driver)
}

/// The foreign end: hands every stream the peer opens to `inbound`.
pub async fn accept(io: BoxIo, grpc: bool, max_streams: usize, inbound: mpsc::Sender<BoxIo>) -> String {
    let made = h2::server::Builder::new()
        .initial_window_size(window(1))
        .initial_connection_window_size((1 << 31) - 1)
        .max_frame_size(FRAME)
        .max_send_buffer_size(SEND_BUFFER)
        .max_concurrent_streams(max_streams.clamp(16, 65536) as u32)
        .max_pending_accept_reset_streams(RESETS)
        .handshake::<_, Bytes>(io);
    let mut conn = match made.await {
        Ok(c) => c,
        Err(e) => return format!("HTTP/2: {e}"),
    };
    let n = Arc::new(AtomicUsize::new(0));
    let mut now = window(1);
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        let next = tokio::select! {
            x = conn.accept() => x,
            _ = tick.tick() => {
                let w = window(n.load(Relaxed));
                if w != now && conn.set_initial_window_size(w).is_ok() {
                    now = w;
                }
                continue;
            }
        };
        match next {
            None => return "link closed".into(),
            Some(Err(e)) => return format!("HTTP/2: {e}"),
            Some(Ok((req, mut reply))) => {
                let kind = if grpc { "application/grpc" } else { "application/octet-stream" };
                let Ok(r) = Response::builder().header("content-type", kind).body(()) else { continue };
                if let Ok(s) = reply.send_response(r, false) {
                    // A full queue means the peer opens faster than we accept: dropping resets.
                    drop(inbound.try_send(Stream::boxed(s, Rx::Body(req.into_body()), grpc, &n)));
                }
            }
        }
    }
}

/// Request and answer of `Transport::Httpup`, after which the connection is a byte stream.
pub async fn upgrade<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S, asks: bool, host: &str) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ask = format!("GET /stream HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: titan\r\n\r\n");
    let answer = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: titan\r\n\r\n";
    if asks {
        io.write_all(ask.as_bytes()).await?;
        io.flush().await?;
    }
    let mut got = Vec::with_capacity(256);
    while !got.ends_with(b"\r\n\r\n") {
        // Byte by byte: what follows belongs to the tunnel. TLS has it in memory.
        got.push(io.read_u8().await?);
        if got.len() > 4096 {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    let first = got.split(|b| *b == b'\r').next().unwrap_or_default();
    let good = if asks { first.starts_with(b"HTTP/1.1 101 ") } else { first.starts_with(b"GET ") };
    if !good {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if !asks {
        io.write_all(answer.as_bytes()).await?;
        io.flush().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;

    async fn both_ways(grpc: bool) {
        let (a, b) = tokio::io::duplex(100_000);
        let (open, driver) = opener(Box::new(a), grpc);
        let (tx, mut rx) = mpsc::channel(16);
        tokio::spawn(driver);
        tokio::spawn(accept(Box::new(b), grpc, 100, tx));
        tokio::spawn(async move {
            while let Some(s) = rx.recv().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(s);
                    tokio::io::copy(&mut r, &mut w).await.unwrap();
                    w.shutdown().await.unwrap();
                });
            }
        });
        let one = |k: usize| {
            let open = open.clone();
            async move {
                let (a, b) = oneshot::channel();
                open.send(a).await.ok().unwrap();
                let (mut r, mut w) = tokio::io::split(b.await.unwrap());
                let d: Vec<u8> = (0..3_000_000 + k).map(|i| (i * 7 + i / 251 + k) as u8).collect();
                let mut got = Vec::new();
                let send = async {
                    w.write_all(&d).await.unwrap();
                    w.shutdown().await.unwrap();
                };
                tokio::join!(send, async { r.read_to_end(&mut got).await.unwrap() });
                assert!(got == d, "stream {k}");
            }
        };
        futures_util::future::join_all((0..5).map(one)).await;
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn streams_carry_data_both_ways() {
        for grpc in [false, true] {
            tokio::time::timeout(Duration::from_secs(60), both_ways(grpc)).await.unwrap();
        }
    }
    #[tokio::test]
    async fn a_dropped_stream_is_an_error_not_an_end() {
        let (a, b) = tokio::io::duplex(100_000);
        let (open, driver) = opener(Box::new(a), false);
        let (tx, mut rx) = mpsc::channel(16);
        tokio::spawn(driver);
        tokio::spawn(accept(Box::new(b), false, 100, tx));
        let (x, y) = oneshot::channel();
        open.send(x).await.ok().unwrap();
        let mut s = y.await.unwrap();
        s.write_all(b"hello").await.unwrap();
        let mut far = rx.recv().await.unwrap();
        far.read_exact(&mut [0; 5]).await.unwrap();
        far.write_all(b"part").await.unwrap();
        drop(far);
        assert!(s.read_to_end(&mut Vec::new()).await.is_err());
    }
    #[tokio::test]
    async fn upgrade_leaves_what_follows() {
        let (mut a, mut b) = tokio::io::duplex(1000);
        let far = async {
            upgrade(&mut b, false, "").await.unwrap();
            b.write_all(b"next").await.unwrap();
        };
        let (r, ()) = tokio::join!(upgrade(&mut a, true, "192.0.2.1"), far);
        r.unwrap();
        let mut x = [0; 4];
        a.read_exact(&mut x).await.unwrap();
        assert_eq!(&x, b"next");
        let (mut a, mut b) = tokio::io::duplex(9000);
        a.write_all(&[b'x'; 5000]).await.unwrap();
        assert!(upgrade(&mut b, false, "").await.is_err());
    }
    #[test]
    fn many_streams_get_small_windows() {
        assert!(window(1) as usize <= LARGEST && window(100_000) as usize == SMALLEST && window(1) > window(5000));
    }
}
