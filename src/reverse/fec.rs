//! Optional forward error correction for RAPTOR datagrams.
//!
//! Systematic single-parity XOR: every group of up to N data datagrams is
//! followed by one parity datagram, which repairs any single loss in the group.
//! Runs inside QUIC datagrams, so packets are already encrypted, authenticated
//! and replay protected. Costs at least 1/N extra bandwidth (more for sparse
//! traffic, whose groups are closed by a 10 ms timer), hence off by default.
//!
//! data:   01 | group u32 | index u8 | body
//! parity: 02 | group u32 | count u8 | xor(len u16 | body, zero padded)
use bytes::Bytes;
use std::collections::VecDeque;

pub const PLAIN: u8 = 0;
const DATA: u8 = 1;
const PARITY: u8 = 2;
/// Reserve for the header plus the parity length field.
pub const OVERHEAD: usize = 8;
/// Groups kept for repair; bounds memory to WINDOW * 32 datagrams.
const WINDOW: usize = 64;
/// Interleaving depth.
const DEPTH: usize = 8;

fn xor_into(acc: &mut Vec<u8>, body: &[u8]) {
    if acc.len() < body.len() + 2 {
        acc.resize(body.len() + 2, 0);
    }
    for (a, b) in acc.iter_mut().zip((body.len() as u16).to_be_bytes().iter().chain(body)) {
        *a ^= b;
    }
}
fn packet(kind: u8, group: u32, n: u8, body: &[u8]) -> Bytes {
    let mut v = Vec::with_capacity(6 + body.len());
    v.push(kind);
    v.extend(group.to_be_bytes());
    v.push(n);
    v.extend(body);
    v.into()
}

#[derive(Default)]
struct Slot {
    group: u32,
    count: u8,
    acc: Vec<u8>,
}
/// Consecutive datagrams go to different groups. QUIC coalesces small
/// datagrams into one packet, so without interleaving a single lost packet
/// would remove several members of the same group and defeat the parity.
pub struct Encoder {
    n: u8,
    next_group: u32,
    turn: usize,
    slots: [Slot; DEPTH],
}
impl Encoder {
    pub fn new(n: u8) -> Self {
        Self { n, next_group: 0, turn: 0, slots: Default::default() }
    }
    pub fn pending(&self) -> bool {
        self.slots.iter().any(|s| s.count > 0)
    }
    pub fn push(&mut self, body: &[u8]) -> (Bytes, Option<Bytes>) {
        self.turn = (self.turn + 1) % DEPTH;
        let s = &mut self.slots[self.turn];
        if s.count == 0 {
            s.group = self.next_group;
            self.next_group = self.next_group.wrapping_add(1);
        }
        let p = packet(DATA, s.group, s.count, body);
        xor_into(&mut s.acc, body);
        s.count += 1;
        let parity = (s.count >= self.n).then(|| s.parity());
        (p, parity)
    }
    /// Parity for all incomplete groups.
    pub fn flush(&mut self) -> Vec<Bytes> {
        self.slots.iter_mut().filter(|s| s.count > 0).map(Slot::parity).collect()
    }
}
impl Slot {
    fn parity(&mut self) -> Bytes {
        let p = packet(PARITY, self.group, self.count, &self.acc);
        self.acc.clear();
        self.count = 0;
        p
    }
}

struct Group {
    id: u32,
    seen: u32,
    acc: Vec<u8>,
    parity: Option<u8>,
    done: bool,
}
#[derive(Default)]
pub struct Decoder {
    groups: VecDeque<Group>,
}
impl Decoder {
    /// Returns (datagram to deliver now, datagram repaired by this packet).
    pub fn push(&mut self, p: Bytes) -> (Option<Bytes>, Option<Bytes>) {
        if p.len() < 6 {
            return (None, None);
        }
        let (kind, id, n) = (p[0], u32::from_be_bytes([p[1], p[2], p[3], p[4]]), p[5]);
        let body = p.slice(6..);
        let data = (kind == DATA).then(|| body.clone());
        if (kind != DATA && kind != PARITY) || n > 32 || (kind == DATA && n > 31) {
            return (None, None);
        }
        let i = match self.groups.iter().rposition(|g| g.id == id) {
            Some(i) => i,
            None => {
                if self.groups.len() >= WINDOW {
                    self.groups.pop_front();
                }
                self.groups.push_back(Group { id, seen: 0, acc: Vec::new(), parity: None, done: false });
                self.groups.len() - 1
            }
        };
        let g = &mut self.groups[i];
        if kind == DATA {
            // Also drops the late original of a datagram already repaired.
            if g.seen & (1 << n) != 0 {
                return (None, None);
            }
            g.seen |= 1 << n;
        }
        if g.done {
            return (data, None);
        }
        if kind == DATA {
            xor_into(&mut g.acc, &body);
        } else {
            if g.parity.is_some() {
                return (None, None);
            }
            g.parity = Some(n);
            if g.acc.len() < body.len() {
                g.acc.resize(body.len(), 0);
            }
            for (a, b) in g.acc.iter_mut().zip(&body) {
                *a ^= b;
            }
        }
        let Some(total) = g.parity.map(u32::from) else { return (data, None) };
        let have = g.seen.count_ones();
        if have + 1 < total {
            return (data, None);
        }
        g.done = true;
        let acc = std::mem::take(&mut g.acc);
        if have + 1 != total || acc.len() < 2 {
            return (data, None);
        }
        let len = usize::from(u16::from_be_bytes([acc[0], acc[1]]));
        let repaired = acc.get(2..2 + len).map(Bytes::copy_from_slice);
        g.seen |= 1 << g.seen.trailing_ones(); // the only missing index
        (data, repaired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn stream(n: u8, msgs: usize) -> (Vec<Vec<u8>>, Vec<Bytes>) {
        let mut e = Encoder::new(n);
        let bodies: Vec<Vec<u8>> = (0..msgs).map(|i| vec![i as u8; 1 + (i * 37) % 200]).collect();
        let mut wire = Vec::new();
        for b in &bodies {
            let (d, p) = e.push(b);
            wire.push(d);
            wire.extend(p);
        }
        wire.extend(e.flush());
        (bodies, wire)
    }
    fn decode(wire: &[Bytes]) -> Vec<Vec<u8>> {
        let mut d = Decoder::default();
        let mut out = Vec::new();
        for p in wire {
            let (a, b) = d.push(p.clone());
            out.extend(a.into_iter().chain(b).map(|b| b.to_vec()));
        }
        out.sort();
        out
    }
    #[test]
    fn repairs_any_single_loss_per_group() {
        let (mut bodies, wire) = stream(5, 23);
        bodies.sort();
        assert!(decode(&wire) == bodies);
        for lost in 0..wire.len() {
            let mut w = wire.clone();
            w.remove(lost);
            assert!(decode(&w) == bodies, "lost {lost}");
            w.reverse(); // arbitrary reordering
            assert!(decode(&w) == bodies, "lost {lost} reversed");
        }
    }
    #[test]
    fn repairs_a_burst_as_long_as_the_interleaving_depth() {
        let (mut bodies, wire) = stream(4, 64);
        bodies.sort();
        // The first DEPTH packets are all data, each from a different group.
        assert!(decode(&wire[DEPTH..]) == bodies);
    }
    #[test]
    fn two_losses_never_yield_garbage() {
        let (bodies, wire) = stream(4, 8);
        for a in 0..wire.len() {
            for b in a + 1..wire.len() {
                let w: Vec<_> =
                    wire.iter().enumerate().filter(|(i, _)| *i != a && *i != b).map(|(_, p)| p.clone()).collect();
                assert!(decode(&w).iter().all(|m| bodies.contains(m)));
            }
        }
    }
    #[test]
    fn hostile_input_is_bounded() {
        let mut d = Decoder::default();
        for i in 0..10_000u32 {
            d.push(packet((i % 5) as u8, i, (i % 256) as u8, &[1, 2, 3]));
        }
        assert!(d.groups.len() <= WINDOW);
    }
}
