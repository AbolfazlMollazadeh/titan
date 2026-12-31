//! Large packets between the kernel and TITAN.
//!
//! With `IFF_VNET_HDR` the kernel hands over up to 64 KiB of one TCP connection at once
//! and takes the same back. One such read or write replaces some forty. What travels
//! between the servers stays ordinary packets: they are cut here before they are sealed,
//! and joined here after they were opened.
use crate::ping::checksum;
use std::io::IoSlice;

/// `struct virtio_net_hdr`.
pub const VNET: usize = 10;
const NEEDS_CSUM: u8 = 1;
const GSO_NONE: u8 = 0;
const GSO_TCP4: u8 = 1;
const GSO_TCP6: u8 = 4;
const GSO_ECN: u8 = 0x80;

const FIN: u8 = 0x01;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const CWR: u8 = 0x80;

/// Sum of big-endian words without the final inversion, ready to be continued.
fn sum(data: &[u8]) -> u32 {
    u32::from(!u16::from_be_bytes(checksum(data).to_ne_bytes()))
}
fn fold(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}
fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
fn put16(b: &mut [u8], i: usize, v: u16) {
    b[i..i + 2].copy_from_slice(&v.to_be_bytes());
}

/// Where the parts of a TCP packet are. `None` = anything else, options and fragments
/// included: such packets are passed on as they are.
#[derive(Clone, Copy)]
struct Tcp {
    v6: bool,
    /// Start of the TCP header.
    ip: usize,
    /// Start of the payload.
    head: usize,
}
impl Tcp {
    fn of(p: &[u8]) -> Option<Self> {
        let (v6, ip) = match p.first()? >> 4 {
            4 if p.len() >= 40 && p[0] == 0x45 && p[9] == 6 && be16(p, 6) & 0x3fff == 0 => (false, 20),
            6 if p.len() >= 60 && p[6] == 6 => (true, 40),
            _ => return None,
        };
        let total = if v6 { usize::from(be16(p, 4)) + 40 } else { usize::from(be16(p, 2)) };
        let head = ip + usize::from(p[ip + 12] >> 4) * 4;
        (head >= ip + 20 && head <= p.len() && total == p.len()).then_some(Self { v6, ip, head })
    }
    /// Pseudo header without the length.
    fn pseudo(&self, p: &[u8]) -> u32 {
        6 + if self.v6 { sum(&p[8..40]) } else { sum(&p[12..20]) }
    }
    fn valid(&self, p: &[u8]) -> bool {
        fold(self.pseudo(p) + (p.len() - self.ip) as u32 + sum(&p[self.ip..])) == 0xffff
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Malformed;

/// Cut what was read from the interface (`buf` starts with the virtio header) into
/// packets. `room(n)` gives the place for one packet of `n` bytes, `done` takes it back.
pub fn split(buf: &mut [u8], mut emit: impl FnMut(usize, &mut dyn FnMut(&mut [u8]))) -> Result<usize, Malformed> {
    if buf.len() <= VNET {
        return Err(Malformed);
    }
    let (h, p) = buf.split_at_mut(VNET);
    let (flags, kind) = (h[0], h[1] & !GSO_ECN);
    let le = |i: usize| usize::from(u16::from_ne_bytes([h[i], h[i + 1]]));
    let (size, start, offset) = (le(4), le(6), le(8));
    if kind == GSO_NONE {
        if flags & NEEDS_CSUM != 0 {
            if start + offset + 2 > p.len() {
                return Err(Malformed);
            }
            // The field holds the sum of the pseudo header already.
            let c = !fold(sum(&p[start..]));
            put16(p, start + offset, if c == 0 { 0xffff } else { c });
        }
        emit(p.len(), &mut |out| out.copy_from_slice(p));
        return Ok(1);
    }
    if !matches!(kind, GSO_TCP4 | GSO_TCP6) || size == 0 {
        return Err(Malformed);
    }
    // The length field of a packet this large may be anything; the read says how long it is.
    let v6 = kind == GSO_TCP6;
    let ip = if v6 { 40 } else { p.first().map_or(0, |b| usize::from(b & 15) * 4) };
    if ip < 20 || p.len() < ip + 20 || (p[0] >> 4 == 6) != v6 {
        return Err(Malformed);
    }
    let head = ip + usize::from(p[ip + 12] >> 4) * 4;
    if head < ip + 20 || head > p.len() {
        return Err(Malformed);
    }
    let (first, payload) = p.split_at(head);
    let t = Tcp { v6, ip, head };
    let pseudo = if v6 { t.pseudo(first) } else { 6 + sum(&first[12..20]) };
    let (id, seq, flag) = (if v6 { 0 } else { be16(first, 4) }, be32(first, ip + 4), first[ip + 13]);
    let n = payload.len().div_ceil(size).max(1);
    for i in 0..n {
        let part = &payload[i * size..payload.len().min((i + 1) * size)];
        let len = head + part.len();
        emit(len, &mut |out| {
            out[..head].copy_from_slice(first);
            out[head..].copy_from_slice(part);
            if v6 {
                put16(out, 4, (len - 40) as u16);
            } else {
                put16(out, 2, len as u16);
                put16(out, 4, id.wrapping_add(i as u16));
                put16(out, 10, 0);
                let c = !fold(sum(&out[..ip]));
                put16(out, 10, c);
            }
            out[ip + 4..ip + 8].copy_from_slice(&seq.wrapping_add((i * size) as u32).to_be_bytes());
            let mut f = flag;
            if i + 1 < n {
                f &= !(FIN | PSH);
            }
            if i > 0 {
                f &= !CWR;
            }
            out[ip + 13] = f;
            put16(out, ip + 16, 0);
            let c = !fold(pseudo + (len - ip) as u32 + sum(&out[ip..]));
            put16(out, ip + 16, c);
        });
    }
    Ok(n)
}

/// Payload packets of one connection that follow each other.
struct Run {
    at: usize,
    tcp: Tcp,
    size: usize,
    total: usize,
    next: u32,
    /// (start, length) of further payloads.
    more: Vec<(usize, usize)>,
    /// Length of the first packet.
    len: usize,
    closed: bool,
}

/// Collects opened packets, which stay where they are in the receive buffer, and writes
/// them to the interface: joined where they are one piece of a TCP stream.
#[derive(Default)]
pub struct Joiner {
    runs: Vec<Run>,
    spare: Vec<Vec<(usize, usize)>>,
    /// The interface takes only packets as they are.
    apart: bool,
    /// Reads of the interface so far, and the packets in them.
    pub writes: u64,
}
/// More payloads than this do not go into one write.
const PIECES: usize = 128;

impl Joiner {
    pub fn new(apart: bool) -> Self {
        Self { apart, ..Self::default() }
    }
    /// `buf[at..at + len]` is an IP packet.
    pub fn push(&mut self, buf: &mut [u8], at: usize, len: usize, out: &mut impl FnMut(&[IoSlice<'_>])) {
        let p = &buf[at..at + len];
        let Some(t) = Tcp::of(p).filter(|_| !self.apart) else {
            self.single(p, out);
            return;
        };
        let same = |r: &Run| {
            let q = &buf[r.at..r.at + r.len];
            r.tcp.v6 == t.v6
                && q[t.ip..t.ip + 4] == p[t.ip..t.ip + 4]
                && if t.v6 { q[8..40] == p[8..40] } else { q[12..20] == p[12..20] }
        };
        let found = self.runs.iter().position(same);
        let payload = len - t.head;
        let flags = p[t.ip + 13];
        // Only plain data. A damaged packet must arrive as it is, so that the receiver sees it.
        let plain = payload > 0 && flags & !PSH == ACK && t.valid(p);
        if let Some(i) = found {
            let r = &self.runs[i];
            let q = &buf[r.at..r.at + r.len];
            let fits = plain
                && !r.closed
                && payload <= r.size
                && r.total + payload <= 65535
                && r.more.len() < PIECES
                && be32(p, t.ip + 4) == r.next
                && r.tcp.head == t.head
                // Acknowledgement, window, options; and in IP: class, hop limit, DF.
                && q[t.ip + 8..t.ip + 12] == p[t.ip + 8..t.ip + 12]
                && q[t.ip + 14..t.ip + 16] == p[t.ip + 14..t.ip + 16]
                && q[t.ip + 18..t.head] == p[t.ip + 18..t.head]
                && if t.v6 { q[..4] == p[..4] && q[7] == p[7] } else { q[1] == p[1] && q[6] == p[6] && q[8] == p[8] };
            if fits {
                let r = &mut self.runs[i];
                r.more.push((at + t.head, payload));
                r.total += payload;
                r.next = r.next.wrapping_add(payload as u32);
                r.closed = payload < r.size || flags & PSH != 0;
                if flags & PSH != 0 {
                    buf[r.at + t.ip + 13] |= PSH;
                }
                return;
            }
            // Order within a connection is kept.
            let r = self.runs.remove(i);
            self.write(buf, r, out);
        }
        if plain {
            let next = be32(&buf[at..], t.ip + 4).wrapping_add(payload as u32);
            let closed = flags & PSH != 0;
            let more = self.spare.pop().unwrap_or_default();
            self.runs.push(Run { at, tcp: t, size: payload, total: len, next, more, len, closed });
        } else {
            self.single(&buf[at..at + len], out);
        }
    }
    pub fn flush(&mut self, buf: &mut [u8], out: &mut impl FnMut(&[IoSlice<'_>])) {
        for r in std::mem::take(&mut self.runs) {
            self.write(buf, r, out);
        }
    }
    fn single(&mut self, p: &[u8], out: &mut impl FnMut(&[IoSlice<'_>])) {
        self.writes += 1;
        out(&[IoSlice::new(&[0; VNET]), IoSlice::new(p)]);
    }
    fn write(&mut self, buf: &mut [u8], mut r: Run, out: &mut impl FnMut(&[IoSlice<'_>])) {
        if r.more.is_empty() {
            self.single(&buf[r.at..r.at + r.len], out);
        } else {
            let (t, total) = (r.tcp, r.total);
            let h = &mut buf[r.at..r.at + t.head];
            if t.v6 {
                put16(h, 4, (total - 40) as u16);
            } else {
                put16(h, 2, total as u16);
                put16(h, 10, 0);
                let c = !fold(sum(&h[..20]));
                put16(h, 10, c);
            }
            // The kernel completes the sum if the packet ever leaves this server.
            let c = fold(t.pseudo(h) + (total - t.ip) as u32);
            put16(h, t.ip + 16, c);
            let mut v = [0u8; VNET];
            v[0] = NEEDS_CSUM;
            v[1] = if t.v6 { GSO_TCP6 } else { GSO_TCP4 };
            v[2..4].copy_from_slice(&(t.head as u16).to_ne_bytes());
            v[4..6].copy_from_slice(&(r.size as u16).to_ne_bytes());
            v[6..8].copy_from_slice(&(t.ip as u16).to_ne_bytes());
            v[8..10].copy_from_slice(&16u16.to_ne_bytes());
            let mut io = Vec::with_capacity(2 + r.more.len());
            io.push(IoSlice::new(&v));
            io.push(IoSlice::new(&buf[r.at..r.at + r.len]));
            io.extend(r.more.iter().map(|(a, n)| IoSlice::new(&buf[*a..*a + *n])));
            self.writes += 1;
            out(&io);
        }
        r.more.clear();
        self.spare.push(r.more);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(v6: bool, seq: u32, flags: u8, payload: &[u8], port: u16) -> Vec<u8> {
        let ip = if v6 { 40 } else { 20 };
        let head = ip + 32;
        let mut p = vec![0u8; head];
        p.extend(payload);
        let len = p.len();
        if v6 {
            p[0] = 0x60;
            put16(&mut p, 4, (len - 40) as u16);
            (p[6], p[7], p[23], p[39]) = (6, 64, 1, 2);
        } else {
            p[0] = 0x45;
            put16(&mut p, 2, len as u16);
            (p[6], p[8], p[9], p[15], p[19]) = (0x40, 64, 6, 1, 2);
            let c = !fold(sum(&p[..20]));
            put16(&mut p, 10, c);
        }
        put16(&mut p, ip, port);
        put16(&mut p, ip + 2, 443);
        p[ip + 4..ip + 8].copy_from_slice(&seq.to_be_bytes());
        (p[ip + 12], p[ip + 13]) = (0x80, flags);
        let t = Tcp { v6, ip, head };
        let c = !fold(t.pseudo(&p) + (len - ip) as u32 + sum(&p[ip..]));
        put16(&mut p, ip + 16, c);
        assert!(Tcp::of(&p).unwrap().valid(&p));
        p
    }
    fn join(list: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let (mut buf, mut at) = (Vec::new(), Vec::new());
        for p in list {
            at.push((buf.len(), p.len()));
            buf.extend(p);
        }
        let (mut j, mut got) = (Joiner::default(), Vec::new());
        let mut out = |io: &[IoSlice<'_>]| got.push(io.iter().flat_map(|s| s.to_vec()).collect::<Vec<u8>>());
        for (a, n) in at {
            j.push(&mut buf, a, n, &mut out);
        }
        j.flush(&mut buf, &mut out);
        got
    }
    fn cut(mut large: Vec<u8>) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        split(&mut large, |n, f| {
            let mut p = vec![0; n];
            f(&mut p);
            out.push(p);
        })
        .unwrap();
        out
    }

    #[test]
    fn joined_and_cut_again_is_the_same() {
        for v6 in [false, true] {
            let data: Vec<u8> = (0..10_000u32).map(|i| (i * 7 % 251) as u8).collect();
            let parts: Vec<Vec<u8>> = data
                .chunks(1348)
                .enumerate()
                .map(|(i, c)| {
                    let mut p =
                        packet(v6, 1000 + i as u32 * 1348, if c.len() < 1348 { ACK | PSH } else { ACK }, c, 5000);
                    if !v6 {
                        put16(&mut p, 4, i as u16);
                        put16(&mut p, 10, 0);
                        let c = !fold(sum(&p[..20]));
                        put16(&mut p, 10, c);
                    }
                    p
                })
                .collect();
            let one = join(&parts);
            assert_eq!(one.len(), 1, "one write for all of it");
            assert_eq!(one[0].len(), VNET + if v6 { 72 } else { 52 } + data.len());
            assert_eq!(cut(one[0].clone()), parts);
        }
    }
    #[test]
    fn what_does_not_fit_together_stays_apart_and_in_order() {
        let d = [9u8; 1000];
        let a = |seq, flags| packet(false, seq, flags, &d, 5000);
        // A gap, a FIN, another connection in between, a damaged packet, a bare ACK.
        assert_eq!(join(&[a(0, ACK), a(2000, ACK)]).len(), 2);
        assert_eq!(join(&[a(0, ACK), a(1000, ACK | FIN)]).len(), 2);
        let other = packet(false, 0, ACK, &d, 6000);
        let r = join(&[a(0, ACK), other.clone(), a(1000, ACK)]);
        assert_eq!(r.len(), 2);
        assert!(r[0].len() > 2000 && r[1][VNET..] == other);
        let mut bad = a(1000, ACK);
        bad[700] ^= 1;
        let r = join(&[a(0, ACK), bad.clone(), a(2000, ACK)]);
        assert_eq!((r.len(), &r[1][VNET..]), (3, &bad[..]));
        let ack = packet(false, 1000, ACK, &[], 5000);
        let r = join(&[a(0, ACK), ack.clone(), a(1000, ACK)]);
        assert_eq!((r.len(), &r[1][VNET..]), (3, &ack[..]));
        // After PSH or a short packet a new piece begins.
        assert_eq!(join(&[a(0, ACK | PSH), a(1000, ACK)]).len(), 2);
        let short = packet(false, 1000, ACK, &d[..10], 5000);
        assert_eq!(join(&[a(0, ACK), short, a(1010, ACK)]).len(), 2);
        assert_eq!(join(&[packet(false, 0, ACK, &d[..10], 5000), a(10, ACK)]).len(), 2, "larger than the first");
    }
    #[test]
    fn never_more_than_an_ip_packet_can_hold() {
        let d = [1u8; 1400];
        let all: Vec<_> = (0..100).map(|i| packet(false, i * 1400, ACK, &d, 5000)).collect();
        let r = join(&all);
        assert!(r.len() >= 3 && r.iter().all(|p| p.len() <= VNET + 65535));
        assert_eq!(r.into_iter().flat_map(cut).count(), 100);
    }
    #[test]
    fn an_interface_without_offload_gets_every_packet_whole() {
        let list: Vec<_> = (0..4).map(|i| packet(false, i * 100, ACK, &[i as u8; 100], 5)).collect();
        let (mut buf, mut got) = (list.concat(), Vec::new());
        let mut j = Joiner::new(true);
        let mut out = |io: &[IoSlice<'_>]| got.push((io.len(), io[1].to_vec()));
        for (i, p) in list.iter().enumerate() {
            j.push(&mut buf, i * p.len(), p.len(), &mut out);
        }
        j.flush(&mut buf, &mut out);
        assert_eq!(got, list.into_iter().map(|p| (2, p)).collect::<Vec<_>>());
    }
    #[test]
    fn a_partial_checksum_is_completed() {
        let good = packet(false, 5, ACK, b"some data", 5000);
        let mut p = good.clone();
        let t = Tcp::of(&p).unwrap();
        let c = fold(t.pseudo(&p) + (p.len() - 20) as u32);
        put16(&mut p, 36, c);
        let mut b = vec![0u8; VNET];
        b[0] = NEEDS_CSUM;
        b[6..8].copy_from_slice(&20u16.to_ne_bytes());
        b[8..10].copy_from_slice(&16u16.to_ne_bytes());
        b.extend(p);
        assert_eq!(cut(b), [good]);
    }
    #[test]
    fn malformed_input_is_refused() {
        for n in 0..80 {
            for kind in [0u8, 1, 3, 4, 5, 0x81, 255] {
                let mut b = vec![0xffu8; n];
                if n > 1 {
                    b[1] = kind;
                }
                let _ = split(&mut b, |n, f| f(&mut vec![0; n]));
                let mut z = vec![0u8; n];
                if n > 5 {
                    (z[1], z[4]) = (kind, 1);
                }
                let _ = split(&mut z, |n, f| f(&mut vec![0; n]));
            }
        }
        // Anything can arrive from the other server, too.
        let mut x = 12345u32;
        for n in 0..3000usize {
            let p: Vec<u8> = (0..n % 90)
                .map(|i| {
                    x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                    if i == 0 { if n % 2 == 0 { 0x45 } else { 0x60 } } else { (x >> 16) as u8 }
                })
                .collect();
            if !p.is_empty() {
                assert_eq!(join(std::slice::from_ref(&p))[0][VNET..], p);
            }
        }
    }
}
