//! Benchmark from the command line. It ends by time; how much it transfers is counted
//! and reported, not limited.
//!
//! This file holds the shared rules and the test for direct tunnels, which runs
//! between two CLI processes: `titan bench NAME --serve` on the peer and
//! `titan bench NAME` here. The listener exists only while that command runs, is
//! bound to the tunnel interface and accepts the tunnel peer only.
use crate::sys;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

pub const PORT: u16 = 5299;
/// Ethernet header and checksum of every outer packet.
const LINK: u64 = 18;
/// Default and longest measurement in one direction, after the warm-up.
pub const MEASURE_SECS: u32 = 10;
pub const MAX_SECS: u32 = 60;
/// Of the questions of the client. 1 limited traffic instead of time.
const VERSION: u32 = 2;
const WAIT: Duration = Duration::from_secs(15);

/// Arrival times, for the rate over the whole transfer and in its best window.
#[derive(Default)]
struct Arrivals(Vec<(f64, u64)>);
impl Arrivals {
    fn add(&mut self, t: f64, n: u64) {
        match self.0.last_mut() {
            // 5 ms resolution bounds the memory.
            Some((last, sum)) if t - *last < 0.005 => *sum += n,
            _ => self.0.push((t, n)),
        }
    }
    /// Highest rate over any window of `w` seconds, in Mbit/s.
    fn peak(&self, w: f64) -> f64 {
        let (mut from, mut sum, mut best) = (0, 0u64, 0u64);
        for (t, n) in &self.0 {
            sum += n;
            while t - self.0[from].0 > w - 0.005 {
                sum -= self.0[from].1;
                from += 1;
            }
            best = best.max(sum);
        }
        best as f64 * 8.0 / w / 1e6
    }
    fn end(&self) -> f64 {
        self.0.last().map_or(0.0, |x| x.0)
    }
}

/// Counters of this server that show where packets get lost and what they cost.
#[derive(Default, Clone)]
pub struct Health {
    cpu: Vec<[u64; 3]>, // busy, softirq, total
    values: Vec<(String, u64)>,
}
impl Health {
    pub fn read(interfaces: &[String]) -> Self {
        let file = |p: &str| fs::read_to_string(p).unwrap_or_default();
        let mut h = Self::default();
        for l in file("/proc/stat").lines().filter(|l| l.starts_with("cpu") && !l.starts_with("cpu ")) {
            let v: Vec<u64> = l.split_whitespace().skip(1).take(8).filter_map(|x| x.parse().ok()).collect();
            if v.len() == 8 {
                let total = v.iter().sum::<u64>();
                h.cpu.push([total - v[3] - v[4], v[6], total]);
            }
        }
        let (mut dropped, mut squeezed) = (0, 0);
        for l in file("/proc/net/softnet_stat").lines() {
            let mut v = l.split_whitespace().map(|x| u64::from_str_radix(x, 16).unwrap_or(0));
            v.next();
            dropped += v.next().unwrap_or(0);
            squeezed += v.next().unwrap_or(0);
        }
        h.values.push(("softnet backlog drops".into(), dropped));
        h.values.push(("softnet budget exhausted".into(), squeezed));
        for (proto, field, label) in
            [("Tcp:", "RetransSegs", "TCP segments retransmitted"), ("Udp:", "RcvbufErrors", "UDP socket buffer drops")]
        {
            h.values.push((label.into(), snmp(&file("/proc/net/snmp"), proto, field)));
        }
        h.values.push((
            "TCP memory limit reached (net.ipv4.tcp_mem)".into(),
            snmp(&file("/proc/net/netstat"), "TcpExt:", "TCPMemoryPressures"),
        ));
        for i in interfaces {
            for k in ["rx_dropped", "rx_missed_errors", "rx_fifo_errors", "tx_dropped", "tx_errors"] {
                let v = file(&format!("/sys/class/net/{i}/statistics/{k}")).trim().parse().unwrap_or(0);
                h.values.push((format!("{i} {k}"), v));
            }
        }
        h
    }
    /// Change since `self` was taken; zero counters are omitted.
    pub fn delta(&self, now: &Self) -> Value {
        let share: Vec<_> = self
            .cpu
            .iter()
            .zip(&now.cpu)
            .map(|(a, b)| {
                let total = b[2].saturating_sub(a[2]).max(1) as f64;
                let pct = |i: usize| (100.0 * b[i].saturating_sub(a[i]) as f64 / total).round();
                json!({ "busy": pct(0), "softirq": pct(1) })
            })
            .collect();
        let events: serde_json::Map<_, _> = (self.values.iter().zip(&now.values))
            .filter(|(a, b)| b.1 > a.1)
            .map(|(a, b)| (a.0.clone(), (b.1 - a.1).into()))
            .collect();
        json!({ "cpu_percent": share, "events": events })
    }
}
fn snmp(text: &str, proto: &str, field: &str) -> u64 {
    let mut rows = text.lines().filter(|l| l.starts_with(proto)).map(str::split_whitespace);
    let (Some(names), Some(mut values)) = (rows.next(), rows.next()) else { return 0 };
    let Some(i) = names.into_iter().position(|n| n == field) else { return 0 };
    values.nth(i).and_then(|v| v.parse().ok()).unwrap_or(0)
}
/// Bytes retransmitted by TCP in this network namespace. Includes other
/// connections, so it can only end a test early.
pub fn tcp_retransmitted() -> u64 {
    snmp(&fs::read_to_string("/proc/net/snmp").unwrap_or_default(), "Tcp:", "RetransSegs") * 1500
}

// ---------------------------------------------------------- direct tunnels

/// What both ends need to know about the tunnel.
#[derive(Clone)]
pub struct Target {
    pub interface: String,
    pub local: IpAddr,
    pub peer: IpAddr,
    pub mtu: u64,
    /// Outer headers per packet.
    pub overhead: u64,
    /// ICMP tunnels: the foreign server's kernel answers every echo request with
    /// an equally large reply, so what Iran sends crosses the network twice.
    pub icmp: bool,
    pub iran: bool,
}
impl Target {
    fn ip_header(&self) -> u64 {
        if self.local.is_ipv4() { 20 } else { 40 }
    }
    /// Wire bytes of a TCP segment besides its payload.
    fn tcp_header(&self) -> u64 {
        self.ip_header() + 32 + self.overhead + LINK
    }
    /// How often what this server sends crosses the network.
    fn copies(&self) -> u64 {
        if self.icmp && self.iran { 2 } else { 1 }
    }
    fn datagram(&self) -> u64 {
        self.mtu.saturating_sub(self.ip_header() + 8).clamp(64, 8900)
    }
    fn udp_header(&self) -> u64 {
        self.ip_header() + 8 + self.overhead + LINK
    }
    fn socket(&self, t: Type, p: Protocol, port: u16) -> io::Result<Socket> {
        let s = Socket::new(Domain::for_address(SocketAddr::new(self.local, 0)), t.cloexec(), Some(p))?;
        s.set_reuse_address(t == Type::STREAM)?;
        // Never reachable, and never measured, over another interface.
        s.bind_device(Some(self.interface.as_bytes()))?;
        s.bind(&SockAddr::from(SocketAddr::new(self.local, port)))?;
        Ok(s)
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
enum Kind {
    /// The client sends TCP data.
    Up,
    /// The client receives TCP data.
    Down,
    UdpUp,
    UdpDown,
    /// Totals of the server; ends the session.
    Finish,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct Ask {
    titan_bench: u32,
    kind: Kind,
    seconds: u32,
    /// Smoothed RTT known to the client, for the peak window.
    rtt_ms: f64,
    /// UDP: bits per second. The client's UDP port for `udpdown`.
    rate: f64,
    port: u16,
    cc: Option<String>,
}

fn write_json(s: &mut TcpStream, v: &impl Serialize) -> io::Result<()> {
    let b = serde_json::to_vec(v)?;
    s.write_all(&(b.len() as u32).to_be_bytes())?;
    s.write_all(&b)
}
fn read_json<T: serde::de::DeserializeOwned>(s: &mut TcpStream) -> io::Result<T> {
    let mut n = [0; 4];
    s.read_exact(&mut n)?;
    let n = u32::from_be_bytes(n) as usize;
    if n > 16 * 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut b = vec![0; n];
    s.read_exact(&mut b)?;
    Ok(serde_json::from_slice(&b)?)
}

/// Everything this end of a TCP connection has transmitted so far.
fn wire_sent(t: &Target, i: &sys::TcpInfo) -> u64 {
    (i.bytes_sent + i.segs_out * t.tcp_header()) * t.copies()
}
fn send_tcp(s: &mut TcpStream, seconds: u32) -> io::Result<Value> {
    let buf = vec![0u8; 256 * 1024];
    let (base, start) = (sys::tcp_info(s)?, Instant::now());
    let mut payload = 0;
    while start.elapsed().as_secs() < seconds.into() {
        s.write_all(&buf)?;
        payload += buf.len() as u64;
    }
    s.shutdown(std::net::Shutdown::Write)?;
    // Wait for the tail, so that its losses are counted, too.
    let end = Instant::now();
    loop {
        let i = sys::tcp_info(s)?;
        if i.unacked == 0 && i.notsent == 0 || end.elapsed() > WAIT {
            return Ok(json!({
                "payload": payload, "retransmitted": i.bytes_retrans - base.bytes_retrans,
                "retransmit_percent": 100.0 * (i.bytes_retrans - base.bytes_retrans) as f64 / payload.max(1) as f64,
                "congestion_control": sys::congestion_control(s).unwrap_or_default(),
                "min_rtt_ms": i.min_rtt_us as f64 / 1e3,
            }));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}
/// The rates come from segments as they arrive. What `read` returns would not do:
/// after a loss, data waits in the kernel and is then released all at once, which
/// looks faster than the line.
fn receive_tcp(s: &mut TcpStream, rtt_ms: f64) -> io::Result<Value> {
    let (mut buf, mut a, mut n) = (vec![0u8; 256 * 1024], Arrivals::default(), 0u64);
    let (start, mut last, mut seen) = (Instant::now(), Instant::now(), sys::tcp_info(s)?.data_segs_in);
    s.set_read_timeout(Some(Duration::from_millis(5)))?;
    loop {
        let r = s.read(&mut buf);
        let i = sys::tcp_info(s)?;
        if i.data_segs_in > seen {
            a.add(start.elapsed().as_secs_f64(), (i.data_segs_in - seen) * i.rcv_mss);
            (seen, last) = (i.data_segs_in, Instant::now());
        }
        match r {
            Ok(0) => break,
            Ok(k) => n += k as u64,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && last.elapsed() < WAIT => {}
            Err(e) => return Err(e),
        }
    }
    s.set_read_timeout(Some(WAIT))?;
    let secs = a.end().max(1e-6);
    let window = (rtt_ms / 1e3).max(0.05).min(secs);
    // Slow start needs tens of round trips on fast long paths.
    let last: u64 = a.0.iter().filter(|x| x.0 > secs * 0.75).map(|x| x.1).sum();
    let before: u64 = a.0.iter().filter(|x| x.0 > secs * 0.5 && x.0 <= secs * 0.75).map(|x| x.1).sum();
    let steady = secs * 1e3 > 20.0 * rtt_ms && last as f64 <= before as f64 * 1.2;
    Ok(json!({ "bytes": n, "seconds": secs, "mbps": n as f64 * 8.0 / secs / 1e6, "peak_mbps": a.peak(window),
        "steady": steady }))
}

/// Paced datagrams.
fn send_udp(s: &UdpSocket, t: &Target, seconds: u32, rate: f64) -> io::Result<(u64, f64)> {
    let size = t.datagram();
    let packet = (size + t.udp_header()) * t.copies();
    let per_sec = (rate / 8.0 / packet as f64).max(1.0);
    let count = (per_sec * f64::from(seconds)) as u64;
    let (mut buf, start, mut sent) = (vec![0u8; size as usize], Instant::now(), 0u64);
    for n in 0..count {
        let due = Duration::from_secs_f64(n as f64 / per_sec);
        while let Some(d) = due.checked_sub(start.elapsed()).filter(|d| !d.is_zero()) {
            std::thread::sleep(d.max(Duration::from_micros(100)));
        }
        buf[..8].copy_from_slice(&n.to_be_bytes());
        match s.send(&buf) {
            Ok(_) => sent += 1,
            // A full local queue is loss on this host, not an error.
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {}
            Err(e) => return Err(e),
        }
    }
    Ok((sent, start.elapsed().as_secs_f64()))
}
/// Receive until the sender is done (`done` turns readable) and the line is quiet.
fn receive_udp(s: &UdpSocket, done: &TcpStream) -> io::Result<Value> {
    s.set_read_timeout(Some(Duration::from_millis(20)))?;
    done.set_nonblocking(true)?;
    let (mut buf, mut n, mut bytes, mut late, mut top) = ([0u8; 9216], 0u64, 0u64, 0u64, None);
    let (start, mut first, mut last) = (Instant::now(), None, Instant::now());
    let mut finished: Option<Instant> = None;
    loop {
        match s.recv(&mut buf) {
            Ok(k) if k >= 8 => {
                let id = u64::from_be_bytes(buf[..8].try_into().unwrap_or_default());
                late += u64::from(top.is_some_and(|t| id < t));
                top = top.max(Some(id));
                (n, bytes, last) = (n + 1, bytes + k as u64, Instant::now());
                first.get_or_insert(last);
                continue;
            }
            Ok(_) => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            Err(e) => return Err(e),
        }
        if finished.is_none() {
            match done.peek(&mut [0]) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                _ => finished = Some(Instant::now()),
            }
        }
        let quiet = last.max(finished.unwrap_or(last)).elapsed();
        if finished.is_some() && quiet > Duration::from_millis(300) || start.elapsed() > WAIT * 4 {
            break;
        }
    }
    done.set_nonblocking(false)?;
    let secs = first.map_or(0.0, |f| (last - f).as_secs_f64()).max(1e-6);
    // Datagrams that crossed the network but found this socket's buffer full.
    let overflow = sys::socket_drops(s).unwrap_or(0);
    Ok(json!({ "received": n, "socket_drops": overflow, "reordered": late, "mbps": bytes as f64 * 8.0 / secs / 1e6 }))
}
fn udp_result(sent: u64, secs: f64, t: &Target, rx: &Value) -> Value {
    let (n, over) = (rx["received"].as_u64().unwrap_or(0), rx["socket_drops"].as_u64().unwrap_or(0));
    let lost = sent.saturating_sub(n + over);
    json!({ "sent": sent, "received": n, "network_lost": lost, "receiver_socket_drops": over,
        "network_loss_percent": 100.0 * lost as f64 / sent.max(1) as f64, "reordered": rx["reordered"],
        "offered_mbps": (sent * t.datagram()) as f64 * 8.0 / secs.max(1e-6) / 1e6, "received_mbps": rx["mbps"] })
}

fn tune(s: &TcpStream) -> io::Result<()> {
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(WAIT))?;
    s.set_write_timeout(Some(WAIT))
}
fn udp_socket(t: &Target) -> io::Result<UdpSocket> {
    let s = t.socket(Type::DGRAM, Protocol::UDP, 0)?;
    sys::grow_buffers(&s, 16 << 20);
    Ok(s.into())
}

/// The server half: one benchmark, then return.
pub fn serve(t: &Target) -> Result<Value, String> {
    let e = |e: io::Error| format!("benchmark: {e}");
    let l = t.socket(Type::STREAM, Protocol::TCP, PORT).map_err(e)?;
    l.listen(8).map_err(e)?;
    l.set_read_timeout(Some(Duration::from_secs(600))).map_err(e)?;
    let before = Health::read(std::slice::from_ref(&t.interface));
    let (mut wire, mut down) = (0u64, Value::Null);
    loop {
        let (s, from) = l.accept().map_err(|_| "no benchmark request within 10 minutes".to_string())?;
        if from.as_socket().map(|a| a.ip()) != Some(t.peer) {
            continue;
        }
        let mut s = TcpStream::from(s);
        tune(&s).map_err(e)?;
        let q = read_json::<Ask>(&mut s).ok().filter(|q| q.titan_bench == VERSION && q.seconds <= MAX_SECS);
        let Some(q) = q else {
            let _ = write_json(&mut s, &json!({ "error": "the peer runs a different TITAN version; update both" }));
            continue;
        };
        if q.kind == Kind::Finish {
            let h = before.delta(&Health::read(std::slice::from_ref(&t.interface)));
            wire += sys::tcp_info(&s).map(|i| wire_sent(t, &i)).unwrap_or(0) + 16 * t.tcp_header();
            write_json(&mut s, &json!({ "wire": wire, "health": h, "tcp_from_peer": down })).map_err(e)?;
            return Ok(json!({ "wire": wire, "health": h }));
        }
        let r = phase(&mut s, t, &q, &mut down);
        if let Ok(i) = sys::tcp_info(&s) {
            wire += wire_sent(t, &i);
        }
        match r {
            Ok(udp) => wire += udp,
            Err(x) => eprintln!("benchmark phase failed: {x}"),
        }
    }
}
/// Serve one phase; returns the UDP wire bytes sent.
fn phase(s: &mut TcpStream, t: &Target, q: &Ask, down: &mut Value) -> io::Result<u64> {
    if let Some(cc) = &q.cc
        && let Err(e) = sys::set_congestion_control(s, cc)
    {
        write_json(s, &json!({ "error": format!("congestion control {cc} is not available on the peer: {e}") }))?;
        return Ok(0);
    }
    match q.kind {
        Kind::Up => {
            write_json(s, &json!({}))?;
            let r = receive_tcp(s, q.rtt_ms)?;
            write_json(s, &r)?;
        }
        Kind::Down => {
            write_json(s, &json!({}))?;
            // The stream carries only data; its statistics follow with `Finish`.
            *down = send_tcp(s, q.seconds)?;
        }
        Kind::UdpUp => {
            let u = udp_socket(t)?;
            write_json(s, &json!({ "port": u.local_addr()?.port() }))?;
            let r = receive_udp(&u, s)?;
            write_json(s, &r)?;
        }
        Kind::UdpDown => {
            let u = udp_socket(t)?;
            u.connect(SocketAddr::new(t.peer, q.port))?;
            write_json(s, &json!({}))?;
            let (sent, secs) = send_udp(&u, t, q.seconds, q.rate)?;
            write_json(s, &json!({ "sent": sent, "seconds": secs }))?;
            return Ok(sent * (t.datagram() + t.udp_header()) * t.copies());
        }
        Kind::Finish => {}
    }
    Ok(0)
}

fn ask(t: &Target, q: &Ask) -> Result<(TcpStream, Value), String> {
    let s = t.socket(Type::STREAM, Protocol::TCP, 0).map_err(|e| e.to_string())?;
    s.connect_timeout(&SockAddr::from(SocketAddr::new(t.peer, PORT)), Duration::from_secs(3)).map_err(|_| {
        "for throughput, first run 'titan bench NAME --serve' on the peer server and repeat this command".to_string()
    })?;
    let mut s = TcpStream::from(s);
    let e = |e: io::Error| format!("benchmark: {e}");
    tune(&s).map_err(e)?;
    if let Some(cc) = &q.cc {
        sys::set_congestion_control(&s, cc).map_err(|e| format!("congestion control {cc}: {e}"))?;
    }
    write_json(&mut s, q).map_err(e)?;
    let v: Value = read_json(&mut s).map_err(|x| match x.kind() {
        io::ErrorKind::UnexpectedEof => "the peer runs an older TITAN version; update both".into(),
        _ => e(x),
    })?;
    match v["error"].as_str() {
        Some(x) => Err(x.into()),
        None => Ok((s, v)),
    }
}

/// The client half. `seconds`: each direction of TCP.
pub fn direct(t: &Target, seconds: u32, rtt_ms: f64, cc: Option<&str>) -> Result<Value, String> {
    let mut out = json!({ "seconds": seconds });
    let e = |e: io::Error| e.to_string();
    let before = Health::read(std::slice::from_ref(&t.interface));
    let mut q =
        Ask { titan_bench: VERSION, kind: Kind::Up, seconds, rtt_ms, rate: 0.0, port: 0, cc: cc.map(String::from) };
    let mut wire = 0;
    let mut add = |s: &TcpStream| wire += sys::tcp_info(s).map(|i| wire_sent(t, &i)).unwrap_or(0) + 2 * t.tcp_header();

    let (mut s, _) = ask(t, &q)?;
    let up = send_tcp(&mut s, q.seconds).and_then(|tx| Ok((tx, read_json::<Value>(&mut s)?)));
    add(&s);
    match up {
        Ok((tx, rx)) => out["tcp_to_peer"] = merge(rx, &tx),
        Err(x) => out["tcp_to_peer"] = json!({ "error": e(x) }),
    }
    q.kind = Kind::Down;
    let (mut s, _) = ask(t, &q)?;
    let down = receive_tcp(&mut s, rtt_ms);
    add(&s);
    out["tcp_from_peer"] = down.unwrap_or_else(|x| json!({ "error": e(x) }));

    // UDP at a rate TCP has just achieved, so that loss is not self-inflicted.
    let rate = |v: &Value| (v["mbps"].as_f64().unwrap_or(10.0) * 0.8e6).max(1e6);
    let mut udp_wire = 0;
    q = Ask { kind: Kind::UdpUp, seconds: seconds.min(3), rate: rate(&out["tcp_to_peer"]), cc: None, ..q };
    let (mut s, v) = ask(t, &q)?;
    let up = (|| {
        let u = udp_socket(t)?;
        u.connect(SocketAddr::new(t.peer, v["port"].as_u64().unwrap_or(0) as u16))?;
        let (sent, secs) = send_udp(&u, t, q.seconds, q.rate)?;
        udp_wire = sent * (t.datagram() + t.udp_header()) * t.copies();
        s.write_all(b"x")?;
        Ok::<_, io::Error>(udp_result(sent, secs, t, &read_json(&mut s)?))
    })();
    add(&s);
    out["udp_to_peer"] = up.unwrap_or_else(|x| json!({ "error": e(x) }));
    let u = udp_socket(t).map_err(e)?;
    q = Ask { kind: Kind::UdpDown, rate: rate(&out["tcp_from_peer"]), port: u.local_addr().map_err(e)?.port(), ..q };
    let (mut s, _) = ask(t, &q)?;
    let down = receive_udp(&u, &s).and_then(|rx| {
        let tx: Value = read_json(&mut s)?;
        Ok(udp_result(tx["sent"].as_u64().unwrap_or(0), tx["seconds"].as_f64().unwrap_or(0.0), t, &rx))
    });
    add(&s);
    out["udp_from_peer"] = down.unwrap_or_else(|x| json!({ "error": e(x) }));

    q = Ask { kind: Kind::Finish, seconds: 0, ..q };
    let (s, v) = ask(t, &q)?;
    add(&s);
    out["wire_bytes"] = (wire + udp_wire + v["wire"].as_u64().unwrap_or(0)).into();
    out["tcp_from_peer"] = merge(out["tcp_from_peer"].take(), &v["tcp_from_peer"]);
    out["peer_health"] = v["health"].clone();
    out["health"] = before.delta(&Health::read(std::slice::from_ref(&t.interface)));
    Ok(out)
}
fn merge(mut a: Value, b: &Value) -> Value {
    for (k, v) in b.as_object().into_iter().flatten() {
        a[k] = v.clone();
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn peak_is_the_best_window() {
        let mut a = Arrivals::default();
        (0..100).for_each(|i| a.add(f64::from(i) * 0.01, if i >= 50 { 125_000 } else { 12_500 }));
        assert!((a.peak(0.1) - 100.0).abs() < 1.0, "{}", a.peak(0.1));
    }
    #[test]
    fn snmp_lookup() {
        let t = "Ip: A\nIp: 1\nTcp: X RetransSegs Y\nTcp: 1 22 3\n";
        assert_eq!(snmp(t, "Tcp:", "RetransSegs"), 22);
        assert_eq!(snmp(t, "Udp:", "RcvbufErrors"), 0);
        assert_eq!(snmp("Tcp: a", "Tcp:", "a"), 0);
    }
}
