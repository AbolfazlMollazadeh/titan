//! Measurements between two managed servers.
//!
//! The foreign server runs a small test service on its loopback address for a limited
//! time. The Iran server reaches it through the tunnel under test, on exactly the path
//! user traffic takes: a listener on Iran, the tunnel, and a connection to a local port
//! on the foreign server. Every request and every answer carries a proof made with a key
//! that only these two servers were given for this one test, so a number can neither
//! come from another server nor from a way around the tunnel.
use crate::bench;
use crate::direct::latency_summary;
use aws_lc_rs::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_util::sync::{CancellationToken, DropGuard};

const MAGIC: &[u8; 5] = b"TLAB1";
const HEAD: usize = 5 + 16 + 1 + 8;
const TAKE: u8 = 1;
const GIVE: u8 = 2;
/// Chunks of a transfer after which its task lets samples and probes have their turn. A socket
/// that is always ready (the processor is the limit) would otherwise use the whole share of
/// the task again and again, and nothing beside it would run.
pub const TURN: u32 = 2;
/// Size of a latency probe without headers: about that of a voice packet.
const PROBE: usize = 100;
/// Longest life of a test service and of a temporary tunnel.
pub const MAX_TTL: u64 = 900;
/// Longest measured time of one direction.
pub const MAX_SECS: u32 = 300;
/// Bytes a sender should stop at: none. Time and the receiver end a transfer.
const ENDLESS: u64 = u64::MAX;

fn tag(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut c = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    parts.iter().for_each(|p| c.update(p));
    let mut out = [0; 32];
    out.copy_from_slice(c.sign().as_ref());
    out
}
fn same(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// The running test service of one tunnel. Ends when dropped.
pub struct Service {
    pub port: u16,
    pub until: Instant,
    _stop: DropGuard,
}
impl Service {
    /// `id` names this server in its answers.
    pub async fn start(key: Vec<u8>, id: String, ttl: Duration) -> Result<Self, String> {
        let e = |e: io::Error| format!("test service: {e}");
        for _ in 0..20 {
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.map_err(e)?;
            let port = tcp.local_addr().map_err(e)?.port();
            let Ok(udp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await else { continue };
            let stop = CancellationToken::new();
            let (s, me) = (stop.clone(), Arc::new((key, id)));
            tokio::spawn(async move {
                tokio::select! {
                    () = s.cancelled() => {}
                    () = tokio::time::sleep(ttl) => {}
                    () = accept(tcp, me.clone(), s.clone()) => {}
                    () = echo(udp, &me.0) => {}
                }
                s.cancel();
            });
            return Ok(Self { port, until: Instant::now() + ttl, _stop: stop.drop_guard() });
        }
        Err("test service: no free local port".into())
    }
}

async fn accept(l: TcpListener, me: Arc<(Vec<u8>, String)>, stop: CancellationToken) {
    let slots = Arc::new(Semaphore::new(32));
    loop {
        let Ok((s, _)) = l.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
        let (me, stop) = (me.clone(), stop.clone());
        tokio::spawn(async move {
            let _slot = slot;
            tokio::select! { () = stop.cancelled() => {}, _ = answer(s, &me.0, &me.1) => {} }
        });
    }
}
async fn answer(mut s: TcpStream, key: &[u8], id: &str) -> io::Result<()> {
    let _ = s.set_nodelay(true);
    let mut h = [0u8; HEAD + 32];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut h)).await??;
    let (head, proof) = h.split_at(HEAD);
    if &head[..5] != MAGIC || !same(proof, &tag(key, &[b"ask", head])) {
        return Ok(());
    }
    let (nonce, cmd) = (&head[5..21], head[21]);
    let arg = u64::from_be_bytes(head[22..30].try_into().unwrap_or_default());
    s.write_all(&tag(key, &[b"answer", nonce, id.as_bytes()])).await?;
    match cmd {
        TAKE => take(s).await,
        GIVE => give(s, arg).await,
        _ => Ok(()),
    }
}
/// Count what arrives and say so ten times a second.
async fn take(s: TcpStream) -> io::Result<()> {
    let (mut r, mut w) = s.into_split();
    let n = AtomicU64::new(0);
    let read = async {
        let (mut buf, mut turn) = (vec![0u8; 128 * 1024], 0u32);
        loop {
            turn += 1;
            if turn.is_multiple_of(TURN) {
                tokio::task::yield_now().await;
            }
            match r.read(&mut buf).await? {
                0 => return Ok::<_, io::Error>(()),
                k => n.fetch_add(k as u64, Relaxed),
            };
        }
    };
    let report = async {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            w.write_all(&n.load(Relaxed).to_be_bytes()).await?;
        }
    };
    tokio::select! { r = read => r?, r = report => return r }
    w.write_all(&n.load(Relaxed).to_be_bytes()).await?;
    w.shutdown().await
}
/// Send until the other end has seen enough. A TITAN before 0.1.0-alpha.4 asks for a
/// certain number of bytes (`limit`).
async fn give(s: TcpStream, limit: u64) -> io::Result<()> {
    let (mut r, mut w) = s.into_split();
    let send = async {
        let (buf, mut left) = (vec![0x5au8; 128 * 1024], limit);
        while left > 0 {
            let n = left.min(buf.len() as u64);
            w.write_all(&buf[..n as usize]).await?;
            left -= n;
        }
        Ok(())
    };
    let r: io::Result<()> = tokio::select! { r = send => r, _ = r.read_u8() => Ok(()) };
    r?;
    w.shutdown().await
}
async fn echo(s: UdpSocket, key: &[u8]) {
    let mut b = [0u8; 2048];
    loop {
        let Ok((n, from)) = s.recv_from(&mut b).await else { continue };
        let Some((body, proof)) = b[..n].split_at_checked(PROBE - 16).filter(|_| n == PROBE) else { continue };
        if same(proof, &tag(key, &[b"probe", body])[..16]) {
            let out = [body, &tag(key, &[b"echo", body])[..16]].concat();
            let _ = s.send_to(&out, from).await;
        }
    }
}

/// What to measure. The same for every protocol of a comparison.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// Seconds before and within the measured window of each direction.
    pub warm_up: u32,
    pub seconds: u32,
    pub streams: u32,
    /// Latency probes without load, 20 ms apart.
    pub probes: u32,
    /// Upload before download.
    pub upload_first: bool,
    /// Also one connection alone: what a single download of one user gets. Unknown to
    /// nodes older than 0.1.0-alpha.8.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub single: bool,
    /// The single connection in the other direction as well. Unknown before 0.1.1.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub single_up: bool,
    /// Required by nodes older than 0.1.0-alpha.4, which stop after so many bytes; ignored here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factor: Option<f64>,
}
impl Plan {
    pub fn check(&self) -> Result<(), String> {
        let ok = self.warm_up <= 10
            && (1..=MAX_SECS).contains(&self.seconds)
            && (1..=16).contains(&self.streams)
            && (10..=500).contains(&self.probes);
        if ok { Ok(()) } else { Err("invalid test plan".into()) }
    }
    /// The same for a node before 0.1.0-alpha.4: the most it accepts.
    pub fn for_older(mut self) -> Self {
        (self.seconds, self.streams) = (self.seconds.min(20), self.streams.min(8));
        (self.limit, self.factor, self.single) = (Some(4_000_000_000), Some(1.0), false);
        self.single_up = false;
        self
    }
    /// The same for a node before 0.1.0-alpha.8.
    pub fn before_modes(mut self) -> Self {
        (self.seconds, self.single, self.single_up) = (self.seconds.min(60), false, false);
        self
    }
    /// The same for a node before 0.1.1.
    pub fn before_upload(mut self) -> Self {
        self.single_up = false;
        self
    }
    /// Measured time of the single connection.
    pub fn single_seconds(&self) -> u32 {
        if self.single { self.seconds.min(10) } else { 0 }
    }
    /// Seconds a measurement takes, about.
    pub fn duration(&self) -> u32 {
        let single = if self.single { self.warm_up + self.single_seconds() + 1 } else { 0 };
        let single = if self.single_up { 2 * single } else { single };
        2 * (self.warm_up + self.seconds) + single + self.probes / 50 + 3
    }
}

/// What a running measurement has seen so far, for whoever watches it.
#[derive(Default)]
pub struct Progress(Mutex<Value>);
impl Progress {
    pub fn look(&self) -> Value {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
    fn set(&self, k: &str, v: Value) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)[k] = v;
    }
}

/// Mbit/s between two samples (seconds, bytes).
fn rate(a: (f64, u64), b: (f64, u64)) -> f64 {
    if b.0 > a.0 { b.1.saturating_sub(a.1) as f64 * 8.0 / (b.0 - a.0) / 1e6 } else { 0.0 }
}
/// Samples in half a second: the shortest time a rate is reported for.
const HALF: usize = 5;

struct Client<'a> {
    port: u16,
    key: &'a [u8],
    id: &'a str,
}
impl Client<'_> {
    /// Open a proven connection. An answer without the right proof is no measurement.
    async fn open(&self, cmd: u8, arg: u64) -> Result<TcpStream, String> {
        let work = async {
            let e = |e: io::Error| match e.kind() {
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset => {
                    "the tunnel closed the test connection".to_string()
                }
                _ => e.to_string(),
            };
            let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)).await.map_err(e)?;
            let _ = s.set_nodelay(true);
            let mut nonce = [0u8; 16];
            crate::pki::random(&mut nonce);
            let head = [&MAGIC[..], &nonce, &[cmd], &arg.to_be_bytes()].concat();
            let proof = tag(self.key, &[b"ask", &head]);
            s.write_all(&[&head[..], &proof].concat()).await.map_err(e)?;
            let mut a = [0u8; 32];
            s.read_exact(&mut a).await.map_err(e)?;
            if !same(&a, &tag(self.key, &[b"answer", &nonce, self.id.as_bytes()])) {
                return Err("the answer did not come from the chosen foreign server".into());
            }
            Ok(s)
        };
        tokio::time::timeout(Duration::from_secs(12), work)
            .await
            .map_err(|_| "no answer through the tunnel".to_string())?
    }

    /// Latency probes until `stop`, or `count` of them.
    async fn ping(&self, count: usize, every: Duration, stop: &CancellationToken) -> Result<Value, String> {
        let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.map_err(|e| e.to_string())?;
        s.connect(SocketAddr::from((Ipv4Addr::LOCALHOST, self.port))).await.map_err(|e| e.to_string())?;
        let mut run = [0u8; 8];
        crate::pki::random(&mut run);
        let packet = |n: u64| {
            let mut b = vec![0u8; PROBE - 16];
            b[..8].copy_from_slice(&run);
            b[8..16].copy_from_slice(&n.to_be_bytes());
            let t = tag(self.key, &[b"probe", &b]);
            b.extend_from_slice(&t[..16]);
            b
        };
        let mut sent: Vec<Instant> = Vec::new();
        let mut got: Vec<Option<f64>> = Vec::new();
        let mut buf = [0u8; 2048];
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut end = None;
        loop {
            let done = sent.len() >= count || stop.is_cancelled();
            if done && end.is_none() {
                end = Some(tokio::time::Instant::now() + Duration::from_millis(1500));
            }
            let all = got.iter().all(Option::is_some);
            if done && all {
                break;
            }
            tokio::select! {
                _ = tick.tick(), if !done => {
                    let _ = s.send(&packet(sent.len() as u64)).await;
                    sent.push(Instant::now());
                    got.push(None);
                }
                () = stop.cancelled(), if !done => {}
                () = tokio::time::sleep_until(end.unwrap_or_else(tokio::time::Instant::now)), if end.is_some() => break,
                r = s.recv(&mut buf) => {
                    let Ok(n) = r else { continue };
                    let Some((body, proof)) = buf[..n].split_at_checked(PROBE - 16) else { continue };
                    if n != PROBE || body[..8] != run || !same(proof, &tag(self.key, &[b"echo", body])[..16]) {
                        continue;
                    }
                    let i = u64::from_be_bytes(body[8..16].try_into().unwrap_or_default()) as usize;
                    if let (Some(t), Some(None)) = (sent.get(i), got.get(i)) {
                        got[i] = Some(t.elapsed().as_secs_f64() * 1e3);
                    }
                }
            }
        }
        let v: Vec<f64> = got.iter().filter_map(|x| *x).collect();
        if v.is_empty() {
            return Err("no latency probe came back through the tunnel".into());
        }
        Ok(latency_summary(&v, sent.len()))
    }

    /// One direction: a warm-up of fixed length, then the window that counts. Only bytes
    /// the receiver has taken count.
    async fn phase(&self, p: &Plan, name: &str, progress: &Progress) -> Result<Value, String> {
        const STEP: f64 = 0.1;
        let upload = matches!(name, "upload" | "single_upload");
        let (got, stop) = (AtomicU64::new(0), CancellationToken::new());
        let base = bench::tcp_retransmitted();
        let one = async || -> Result<(), String> {
            let e = |e: io::Error| format!("the transfer broke off ({})", e.kind());
            let s = self.open(if upload { TAKE } else { GIVE }, ENDLESS).await?;
            let (mut r, mut w) = s.into_split();
            if !upload {
                let (mut buf, mut turn) = (vec![0u8; 128 * 1024], 0u32);
                loop {
                    turn += 1;
                    if turn.is_multiple_of(TURN) {
                        tokio::task::yield_now().await;
                    }
                    tokio::select! {
                        n = r.read(&mut buf) => match n.map_err(e)? {
                            0 => return Ok(()),
                            n => { got.fetch_add(n as u64, Relaxed); }
                        },
                        // Closing both halves ends the sender at once.
                        () = stop.cancelled() => return Ok(()),
                    }
                }
            }
            let send = async {
                let (buf, mut turn) = (vec![0x5au8; 128 * 1024], 0u32);
                loop {
                    turn += 1;
                    if turn.is_multiple_of(TURN) {
                        tokio::task::yield_now().await;
                    }
                    w.write_all(&buf).await.map_err(e)?;
                }
            };
            let watch = async {
                let mut last = 0;
                loop {
                    match r.read_u64().await {
                        Ok(n) => {
                            got.fetch_add(n.saturating_sub(last), Relaxed);
                            last = n;
                        }
                        Err(x) if x.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                        Err(x) => return Err(e(x)),
                    }
                }
            };
            // Leaving drops the connection, whatever is still under way.
            tokio::select! { r = send => r, r = watch => r, () = stop.cancelled() => Ok(()) }
        };
        let start = Instant::now();
        let mut seen: Vec<(f64, u64)> = vec![(0.0, 0)];
        let (warm_up, whole) = (f64::from(p.warm_up), f64::from(p.warm_up + p.seconds));
        let watch = async {
            loop {
                tokio::time::sleep(Duration::from_secs_f64(STEP)).await;
                let t = start.elapsed().as_secs_f64();
                seen.push((t, got.load(Relaxed)));
                let (i, now) = (seen.len() - 1, seen[seen.len() - 1]);
                let from = seen.iter().position(|s| s.0 >= warm_up).unwrap_or(i);
                progress.set(name, json!({
                    // The window that counts, once it has begun; the last half second before.
                    "mbps": if i >= from + HALF { rate(seen[from], now) } else { rate(seen[i.saturating_sub(HALF)], now) },
                    "peak_mbps": peak(&seen), "bytes": now.1, "seconds": t, "samples": i,
                }));
                if t >= whole {
                    stop.cancel();
                    return;
                }
            }
        };
        let streams = async {
            let all: Vec<_> = (0..p.streams).map(|_| one()).collect();
            let r = futures_util::future::try_join_all(all).await;
            stop.cancel();
            (r, start.elapsed().as_secs_f64())
        };
        let (r, loaded) = tokio::join!(
            async {
                tokio::select! { biased; r = streams => Some(r), () = watch => None }
            },
            self.ping(usize::MAX, Duration::from_millis(50), &stop)
        );
        if let Some((Err(e), _)) = r {
            return Err(e);
        }
        let lost = bench::tcp_retransmitted().saturating_sub(base);
        if let Some((_, t)) = r {
            // The data ended between two samples.
            seen.push((t, got.load(Relaxed)));
        }
        let to = seen.len() - 1;
        let from = seen.iter().position(|(t, _)| *t >= warm_up).unwrap_or(to);
        let series: Vec<f64> = seen
            .chunks(HALF)
            .zip(seen.chunks(HALF).skip(1))
            .map(|(a, b)| (rate(a[0], b[0]) * 100.0).round() / 100.0)
            .collect();
        // Only an older server ends the data by itself.
        let complete = r.is_none();
        Ok(json!({
            "mbps": rate(seen[from], seen[to]), "peak_mbps": peak(&seen), "bytes": seen[to].1,
            "window_bytes": seen[to].1 - seen[from].1, "window_seconds": seen[to].0 - seen[from].0,
            "warm_up_seconds": seen[from].0, "samples": to - from, "streams": p.streams, "complete": complete,
            "retransmitted_bytes": lost, "series_mbps": series, "loaded": loaded.unwrap_or(Value::Null),
            "note": if complete { "" } else { "the other server ended the transfer before its time" },
        }))
    }
}
/// Best half second.
fn peak(seen: &[(f64, u64)]) -> f64 {
    seen.windows(HALF + 1).map(|w| rate(w[0], w[HALF])).fold(0.0, f64::max)
}

/// Show that a tunnel leads to the server that was given `key`; its data stays there.
pub async fn prove(port: u16, key: &[u8], id: &str) -> Result<(), String> {
    Client { port, key, id }.open(TAKE, 0).await.map(drop)
}

/// Measure a tunnel through a local port that leads to the test service.
/// `counters` reads (received, sent) of the tunnel itself.
pub async fn measure(
    port: u16,
    key: &[u8],
    id: &str,
    p: &Plan,
    counters: impl Fn() -> (u64, u64),
    progress: &Progress,
) -> Result<Value, String> {
    let c = Client { port, key, id };
    let (t, before) = (Instant::now(), counters());
    progress.set("phase", "latency".into());
    let never = CancellationToken::new();
    // The first packets set flows and address caches up; they do not count.
    // On a slow server the first ones may come too late, so there are several attempts.
    let mut tries = 0;
    while let Err(e) = c.ping(5, Duration::from_millis(20), &never).await {
        tries += 1;
        if tries == 4 {
            return Err(e);
        }
    }
    let idle = c.ping(p.probes as usize, Duration::from_millis(20), &never).await?;
    progress.set("rtt_ms", idle["rtt_p50_ms"].clone());
    let mut v = json!({ "idle": idle });
    let mut bytes = 0;
    let one = Plan { streams: 1, seconds: p.single_seconds(), ..p.clone() };
    let both = if p.upload_first { ["upload", "download"] } else { ["download", "upload"] };
    for (name, p) in both
        .into_iter()
        .map(|n| (n, p))
        .chain(p.single.then_some(("single", &one)))
        .chain((p.single && p.single_up).then_some(("single_upload", &one)))
    {
        progress.set("phase", name.into());
        let r = c.phase(p, name, progress).await?;
        bytes += r["bytes"].as_u64().unwrap_or(0);
        v[name] = r;
        // Let queues drain, so that one direction does not disturb the next.
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
    let after = counters();
    let (rx, tx) = (after.0.saturating_sub(before.0), after.1.saturating_sub(before.1));
    let window = |k: &str| v[k]["window_bytes"].as_u64().unwrap_or(0);
    let through = rx >= window("download") + window("single") && tx >= window("upload") + window("single_upload");
    if !through {
        return Err(format!(
            "the tunnel's own counters do not show the test traffic (received {rx}, sent {tx} bytes); not counted"
        ));
    }
    let lost = ["upload", "download", "single", "single_upload"]
        .iter()
        .map(|k| v[*k]["retransmitted_bytes"].as_u64().unwrap_or(0))
        .sum::<u64>();
    v["payload_bytes"] = bytes.into();
    v["retransmitted_bytes"] = lost.into();
    v["proof"] = json!({ "tunnel_received": rx, "tunnel_sent": tx, "endpoint": id });
    v["seconds"] = t.elapsed().as_secs_f64().into();
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> Plan {
        Plan {
            warm_up: 0,
            seconds: 1,
            streams: 2,
            probes: 10,
            upload_first: true,
            single: true,
            single_up: true,
            limit: None,
            factor: None,
        }
    }
    #[tokio::test]
    async fn time_ends_a_transfer_and_nothing_else() {
        let s = Service::start(vec![1; 32], "f1".into(), Duration::from_secs(20)).await.unwrap();
        let n = AtomicU64::new(0);
        let count = || (n.fetch_add(1 << 40, Relaxed), n.load(Relaxed));
        let seen = Progress::default();
        let v = measure(s.port, &[1; 32], "f1", &plan(), count, &seen).await.unwrap();
        assert_eq!(v["idle"]["loss_percent"], 0.0);
        assert_eq!([&v["single"]["streams"], &v["download"]["streams"]], [1, 2]);
        for k in ["upload", "download", "single", "single_upload"] {
            assert!(v[k]["complete"] == true && v[k]["window_seconds"].as_f64().unwrap() >= 0.9, "{v}");
            assert!(v[k]["peak_mbps"].as_f64() >= v[k]["mbps"].as_f64() && v[k]["samples"].as_u64().unwrap() >= 5);
            assert!(seen.look()[k]["bytes"].as_u64().unwrap() > 0, "{}", seen.look());
        }
    }
    /// With a receiver in another thread, sockets are ready almost all the time, as on a server
    /// whose processor is the limit. Samples and probes must keep their pace all the same.
    #[test]
    fn a_fast_transfer_does_not_stop_the_clock() {
        let (tx, rx) = std::sync::mpsc::channel();
        let (end, ended) = tokio::sync::oneshot::channel::<()>();
        let run = || tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let far = std::thread::spawn(move || {
            run().block_on(async {
                let s = Service::start(vec![1; 32], "f1".into(), Duration::from_secs(20)).await.unwrap();
                tx.send(s.port).unwrap();
                let _ = ended.await;
            });
        });
        let c = Client { port: rx.recv().unwrap(), key: &[1; 32], id: "f1" };
        for name in ["upload", "download"] {
            let p = Plan { streams: 4, ..plan() };
            let v = run().block_on(c.phase(&p, name, &Progress::default())).unwrap();
            let secs = v["warm_up_seconds"].as_f64().unwrap() + v["window_seconds"].as_f64().unwrap();
            let sent = v["loaded"]["sent"].as_f64().unwrap();
            assert!(sent >= secs * 10.0, "{sent} probes in {secs} s: {v}");
            assert!(v["window_bytes"].as_u64().unwrap() > 0, "{v}");
        }
        end.send(()).unwrap();
        far.join().unwrap();
    }
    #[test]
    fn older_nodes_get_a_plan_they_know() {
        let v = json!(Plan { seconds: 60, streams: 16, ..plan() });
        assert!(v["limit"].is_null() && serde_json::from_value::<Plan>(v).unwrap().check().is_ok());
        let old = json!(Plan { seconds: 60, streams: 16, ..plan() }.for_older());
        assert_eq!([&old["seconds"], &old["streams"], &old["limit"]], [20, 8, 4_000_000_000_u64]);
        assert!(serde_json::from_value::<Plan>(old).unwrap().check().is_ok());
    }
    #[tokio::test]
    async fn refuses_strangers_and_leaks() {
        let s = Service::start(vec![1; 32], "f1".into(), Duration::from_secs(20)).await.unwrap();
        let zero = || (0, 0);
        let none = Progress::default();
        assert!(measure(s.port, &[2; 32], "f1", &plan(), zero, &none).await.is_err(), "wrong key");
        let c = Client { port: s.port, key: &[1; 32], id: "f2" };
        assert!(c.open(TAKE, 0).await.unwrap_err().contains("chosen foreign server"));
        let e = measure(s.port, &[1; 32], "f1", &plan(), zero, &none).await.unwrap_err();
        assert!(e.contains("own counters"), "{e}");
        let port = s.port;
        drop(s);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.is_err(), "gone with its owner");
    }
}
