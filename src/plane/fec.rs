//! Repair of lost packets without asking for them again.
//!
//! A sender adds up to six parity packets to a group of packets with consecutive numbers of
//! one lane. Any packets of a group, as many as there are parity packets, can be made again
//! at the other end. The code is a Reed-Solomon code over GF(256): parity `j` is the sum of
//! the packets times powers of `2^j`. It repairs loss and has nothing to do with security:
//! parity packets are sealed like all others, and are made from what is inside the packets.
//!
//! Nothing is added to a packet of the user. A group is known by the numbers the packets have
//! anyway, a parity packet carries its place in its own number, and the length of a packet
//! made again stands in its IP header. So a parity packet is never larger than the largest
//! packet of its group, and fits wherever that does.
//!
//! A receiver keeps the packets behind a missing one back for some milliseconds, so that a
//! repaired packet arrives in its place. TCP would otherwise take the disorder for loss, and
//! slow down as if nothing had been repaired.
use crate::options::Correction;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub const MOST: usize = 6;
/// The number of a parity packet is that of the group's first packet times this, plus its place.
pub const PLACES: u64 = 8;
const LONGEST: usize = 32;
/// Packets of a lane that are kept to repair others.
const KEPT: usize = 128;
const WAITING: usize = 16;
/// The same if parity comes another way, earlier or later than the packets it repairs.
const KEPT_LONG: usize = 4096;
const WAITING_LONG: usize = 256;

/// Every byte times 2, eight at a time.
fn double(p: &mut [u8]) {
    let (words, rest) = p.as_chunks_mut::<8>();
    for w in words {
        let x = u64::from_ne_bytes(*w);
        let high = (x >> 7) & 0x0101_0101_0101_0101;
        *w = (((x & 0x7f7f_7f7f_7f7f_7f7f) << 1) ^ (high * 0x1d)).to_ne_bytes();
    }
    for b in rest {
        *b = (*b << 1) ^ ((*b >> 7) * 0x1d);
    }
}
/// `acc = acc * 2^j + body`; what `body` lacks counts as zero.
fn step(acc: &mut Vec<u8>, j: usize, body: Option<&[u8]>) {
    for _ in 0..j {
        double(acc);
    }
    if let Some(b) = body {
        if acc.len() < b.len() {
            acc.resize(b.len(), 0);
        }
        for (a, b) in acc.iter_mut().zip(b) {
            *a ^= b;
        }
    }
}
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = (a << 1) ^ ((a >> 7) * 0x1d);
        b >>= 1;
    }
    r
}
fn power(a: u8, n: usize) -> u8 {
    (0..n).fold(1, |r, _| mul(r, a))
}
fn scale(p: &mut [u8], f: u8) {
    if f != 1 {
        let t: [u8; 256] = std::array::from_fn(|i| mul(i as u8, f));
        p.iter_mut().for_each(|b| *b = t[usize::from(*b)]);
    }
}

/// How much is added: `parity` packets for `data` packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    pub data: u8,
    pub parity: u8,
}
impl Plan {
    /// `loss`: what the other end misses, in tenths of a per cent. `light`: the connections
    /// inside take loss well, and need the room on the line more.
    pub fn of(mode: Correction, light: bool, loss: u8) -> Option<Self> {
        let p = |data, parity| Some(Self { data, parity });
        match (mode, loss) {
            (Correction::Off, _) => None,
            (Correction::Auto, 0) => None,
            (Correction::Auto, 1..=20) if light => p(32, 1),
            (Correction::Auto, _) if light => p(32, 2),
            // A single connection is only fast if about one packet in a million stays lost.
            (Correction::Auto, 1..=2) => p(32, 2),
            (Correction::Auto, 3..=10) => p(20, 3),
            (Correction::Strong, 0..=10) => p(10, 3),
            (_, 11..=20) => p(16, 5),
            (_, 21..=60) => p(12, 6),
            _ => p(8, 6),
        }
    }
}

/// The sender's end of one lane.
pub struct Encoder {
    base: u64,
    count: u8,
    plan: Plan,
    since: Instant,
    sums: [Vec<u8>; MOST],
}
impl Default for Encoder {
    fn default() -> Self {
        let plan = Plan { data: 0, parity: 0 };
        Self { base: 0, count: 0, plan, since: Instant::now(), sums: Default::default() }
    }
}
impl Encoder {
    pub fn open(&self) -> bool {
        self.count > 0
    }
    pub fn age(&self) -> Duration {
        self.since.elapsed()
    }
    /// Does packet `n` continue the group? If not, the group must be closed first.
    pub fn takes(&self, n: u64) -> bool {
        self.count == 0 || n == self.base + u64::from(self.count)
    }
    /// `true`: the group is complete.
    pub fn push(&mut self, n: u64, plan: Plan, body: &[u8]) -> bool {
        if self.count == 0 {
            (self.base, self.plan, self.since) = (n, plan, Instant::now());
            self.sums.iter_mut().for_each(Vec::clear);
        }
        for (j, s) in self.sums[..usize::from(self.plan.parity)].iter_mut().enumerate() {
            step(s, j, Some(body));
        }
        self.count += 1;
        self.count >= self.plan.data
    }
    /// The size of the group, how many parity packets it has, and these with their numbers. The
    /// next packet starts a new group. A short one gets less, so that single packets are not
    /// sent five times.
    pub fn close(&mut self) -> (u8, u8, impl Iterator<Item = (u64, &[u8])>) {
        let count = std::mem::take(&mut self.count);
        let r = usize::from(self.plan.parity.min(count + 1)) * usize::from(count > 0);
        let base = self.base;
        (count, r as u8, self.sums[..r].iter().enumerate().map(move |(j, s)| (base * PLACES + j as u64, &s[..])))
    }
    /// The numbers start again.
    pub fn forget(&mut self) {
        self.count = 0;
    }
}

struct Parity {
    base: u64,
    count: u8,
    place: usize,
    body: Vec<u8>,
    at: Instant,
}
/// Packets for the interface that are not where they arrived.
#[derive(Default)]
pub struct More {
    pub buf: Vec<u8>,
    pub at: Vec<(usize, usize)>,
    /// How many of them were made again.
    pub repaired: u64,
    /// Lanes that arrive here in order; one bit each.
    pub lanes: u128,
}
impl More {
    fn add(&mut self, b: &[u8]) {
        if !b.is_empty() {
            self.at.push((self.buf.len(), b.len()));
            self.buf.extend_from_slice(b);
        }
    }
    /// Put a packet at place `i` of the order.
    pub fn put(&mut self, i: usize, b: &[u8]) {
        if !b.is_empty() {
            self.at.insert(i, (self.buf.len(), b.len()));
            self.buf.extend_from_slice(b);
        }
    }
    pub fn clear(&mut self) {
        self.buf.clear();
        self.at.clear();
        self.repaired = 0;
    }
}

#[derive(Default)]
struct Kept {
    n: u64,
    /// Not yet handed to the interface.
    owed: bool,
    body: Vec<u8>,
}
/// The receiver's end of one lane.
#[derive(Default)]
pub struct Decoder {
    session: u32,
    kept: Vec<Kept>,
    /// The number that is due, and how many packets behind it wait since when.
    next: u64,
    held: usize,
    since: Option<Instant>,
    parity: VecDeque<Parity>,
    /// Parity comes another way.
    apart: bool,
}
impl Decoder {
    /// For parity that takes another path than the packets.
    pub fn apart() -> Self {
        Self { apart: true, ..Default::default() }
    }
    fn room(&self) -> u64 {
        if self.apart { KEPT_LONG as u64 } else { KEPT as u64 }
    }
    fn of(&mut self, session: u32) -> bool {
        if self.session != session {
            self.session = session;
            self.kept.iter_mut().for_each(|k| (k.n, k.owed) = (0, false));
            (self.next, self.held, self.since) = (0, 0, None);
            self.parity.clear();
        }
        !self.kept.is_empty()
    }
    /// Packets wait for a missing one.
    pub fn holds(&self) -> bool {
        self.held > 0 || self.apart && !self.parity.is_empty()
    }
    /// A packet that arrived while the sender repairs. `true`: it is its turn, and what is put
    /// into `more` comes behind it. `false`: it waits.
    pub fn arrive(&mut self, session: u32, n: u64, body: &[u8], more: &mut More) -> bool {
        let room = self.room();
        if !self.of(session) {
            self.kept.resize_with(self.room() as usize, Default::default);
        }
        if self.next == 0 {
            // All packets of a lane come by here if parity is apart: the first ones are only late.
            self.next = if self.apart && n <= 64 { 1 } else { n };
        }
        let far = self.held > 0 && n >= self.next + room / 2;
        if far {
            // What is missing will not come any more.
            self.settle(n, more);
        } else if self.held == 0 && n > self.next + room / 2 {
            self.next = n;
        }
        let k = &mut self.kept[(n % room) as usize];
        (k.n, k.owed) = (n, n > self.next || far);
        k.body.clear();
        k.body.extend_from_slice(body);
        if far {
            // Behind those that have waited.
            self.held += 1;
            self.drain(more);
            return false;
        }
        if n > self.next {
            self.held += 1;
            self.since.get_or_insert_with(Instant::now);
            return false;
        }
        if n == self.next {
            self.next += 1;
            // Whoever calls hands over the packet itself first.
            self.drain(more);
        }
        true
    }
    /// Hand over everything that is next in order.
    fn drain(&mut self, more: &mut More) {
        let room = self.room();
        let from = self.next;
        while self.held > 0 {
            let k = &mut self.kept[(self.next % room) as usize];
            if k.n != self.next || !k.owed {
                // The next missing one has its own time; the same one gets no more of it.
                self.since = self.since.filter(|_| self.next == from).or_else(|| Some(Instant::now()));
                return;
            }
            k.owed = false;
            more.add(&k.body);
            (self.next, self.held) = (self.next + 1, self.held - 1);
        }
        self.since = None;
    }
    /// Give up what is missing before `end`.
    fn settle(&mut self, end: u64, more: &mut More) {
        while self.held > 0 && self.next < end {
            self.drain(more);
            if self.held > 0 && self.next < end {
                self.next += 1;
            }
        }
        self.next = self.next.max(end);
        self.drain(more);
    }
    /// The first missing packet has been waited for long enough.
    pub fn release(&mut self, wait: Duration, more: &mut More) {
        while self.since.is_some_and(|s| s.elapsed() >= wait) {
            let first = self.kept.iter().filter(|k| k.owed).map(|k| k.n).min();
            let Some(first) = first else { return };
            self.settle(first, more);
        }
    }
    fn have(&self, n: u64) -> Option<&[u8]> {
        let room = self.room();
        self.kept.get((n % room) as usize).filter(|k| k.n == n).map(|k| &k.body[..])
    }
    /// A parity packet of a group with `of` of them. `take`: is this packet still missing?
    pub fn parity(
        &mut self,
        session: u32,
        n: u64,
        (count, of): (u8, u8),
        body: &[u8],
        take: impl Fn(u64) -> bool,
        more: &mut More,
    ) {
        let room = self.room();
        self.of(session);
        if self.apart && self.next == 0 {
            self.next = n / PLACES;
        }
        for (k, b) in self.repair(session, n, count, body) {
            if !take(k) {
                continue;
            }
            more.repaired += 1;
            if k < self.next {
                more.add(&b);
            } else {
                self.held += 1;
                self.kept[(k % room) as usize].owed = true;
            }
        }
        self.drain(more);
        let end = n / PLACES + u64::from(count);
        // Nothing more comes for this group.
        if !self.apart && n % PLACES + 1 == u64::from(of) && self.next != 0 && self.next < end && end - self.next < room
        {
            self.settle(end, more);
        }
    }
    /// The packets that can be made again now, with their numbers.
    fn repair(&mut self, session: u32, n: u64, count: u8, body: &[u8]) -> Vec<(u64, Vec<u8>)> {
        let room = self.room();
        self.of(session);
        let (base, place) = (n / PLACES, (n % PLACES) as usize);
        if place >= MOST || base == 0 || !(1..=LONGEST).contains(&usize::from(count)) {
            return vec![];
        }
        let miss: Vec<usize> = (0..usize::from(count)).filter(|i| self.have(base + *i as u64).is_none()).collect();
        if miss.is_empty() {
            self.parity.retain(|p| p.base != base);
            return vec![];
        }
        if self.parity.len() >= if self.apart { WAITING_LONG } else { WAITING } {
            self.parity.pop_front();
        }
        self.parity.push_back(Parity { base, count, place, body: body.to_vec(), at: Instant::now() });
        let of = |p: &&Parity| p.base == base && p.count == count;
        if self.parity.iter().filter(of).count() < miss.len() {
            return vec![];
        }
        let r = self.solve(base, usize::from(count), &miss).unwrap_or_default();
        self.parity.retain(|p| p.base != base);
        for (n, b) in &r {
            if self.kept.is_empty() {
                self.kept.resize_with(self.room() as usize, Default::default);
            }
            self.kept[(n % room) as usize] = Kept { n: *n, owed: false, body: b.clone() };
        }
        r
    }
    /// Groups whose parity came before all of their packets. Once packet `n` is here, what is
    /// missing before it is lost; `None`: so is what did not follow its parity within `wait`.
    pub fn late(&mut self, n: Option<u64>, wait: Duration, take: impl Fn(u64) -> bool, more: &mut More) {
        if self.parity.is_empty() {
            return;
        }
        let due = |p: &Parity| match n {
            Some(n) => p.base + u64::from(p.count) <= n + 1,
            None => p.at.elapsed() >= wait,
        };
        let mut all: Vec<_> = self.parity.iter().filter(|p| due(p)).map(|p| (p.base, p.count)).collect();
        all.sort_unstable();
        all.dedup();
        for (base, count) in all {
            let miss: Vec<_> = (0..usize::from(count)).filter(|i| self.have(base + *i as u64).is_none()).collect();
            let have = self.parity.iter().filter(|p| p.base == base && p.count == count).count();
            // The rest of its parity may still be on the way; then that repairs it.
            if miss.len() > have && n.is_some_and(|n| n < base + 2 * LONGEST as u64) {
                continue;
            }
            let found = if (1..=have).contains(&miss.len()) {
                self.solve(base, usize::from(count), &miss).unwrap_or_default()
            } else {
                vec![]
            };
            self.parity.retain(|p| p.base != base);
            self.hand(found, &take, more);
        }
    }
    pub fn session(&self) -> u32 {
        self.session
    }
    /// Packets that were made again.
    fn hand(&mut self, found: Vec<(u64, Vec<u8>)>, take: &impl Fn(u64) -> bool, more: &mut More) {
        let room = self.room();
        if self.kept.is_empty() {
            self.kept.resize_with(room as usize, Default::default);
        }
        for (k, b) in found {
            if !take(k) {
                continue;
            }
            more.repaired += 1;
            let ahead = k >= self.next;
            if ahead {
                self.held += 1;
            } else {
                more.add(&b);
            }
            self.kept[(k % room) as usize] = Kept { n: k, owed: ahead, body: b };
        }
        self.drain(more);
    }
    fn solve(&self, base: u64, count: usize, miss: &[usize]) -> Option<Vec<(u64, Vec<u8>)>> {
        let m = miss.len();
        let mut rows = Vec::with_capacity(m);
        for p in self.parity.iter().filter(|p| p.base == base && usize::from(p.count) == count).take(m) {
            // What the packets that are there leave of the sum.
            let mut rest = Vec::with_capacity(p.body.len());
            for i in 0..count {
                step(&mut rest, p.place, self.have(base + i as u64));
            }
            rest.resize(p.body.len().max(rest.len()), 0);
            rest.iter_mut().zip(&p.body).for_each(|(a, b)| *a ^= b);
            let g = power(2, p.place);
            rows.push((miss.iter().map(|i| power(g, count - 1 - i)).collect::<Vec<u8>>(), rest));
        }
        for i in 0..m {
            let k = (i..m).find(|r| rows[*r].0[i] != 0)?;
            rows.swap(i, k);
            let f = power(rows[i].0[i], 254);
            scale(&mut rows[i].0, f);
            scale(&mut rows[i].1, f);
            for r in (0..m).filter(|r| *r != i) {
                let f = rows[r].0[i];
                if f != 0 {
                    let (mut a, mut b) = rows[i].clone();
                    scale(&mut a, f);
                    scale(&mut b, f);
                    rows[r].0.iter_mut().zip(&a).for_each(|(x, y)| *x ^= y);
                    rows[r].1.iter_mut().zip(&b).for_each(|(x, y)| *x ^= y);
                }
            }
        }
        // Only whole IP packets with nothing but padding behind them.
        let whole = |(i, (_, mut b)): (&usize, (Vec<u8>, Vec<u8>))| {
            let n = length(&b).filter(|n| *n <= b.len() && b[*n..].iter().all(|x| *x == 0))?;
            b.truncate(n);
            Some((base + *i as u64, b))
        };
        Some(miss.iter().zip(rows).filter_map(whole).collect())
    }
}
/// Length of an IP packet as its header tells it.
fn length(p: &[u8]) -> Option<usize> {
    let be = |i: usize| Some(usize::from(u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?])));
    match p.first()? >> 4 {
        4 => be(2).filter(|n| *n >= 20),
        6 => be(4).map(|n| n + 40),
        _ => None,
    }
}

/// What this end misses, for the other end to act on.
pub struct Loss {
    session: u32,
    last: (u64, u64),
    now: f64,
}
impl Default for Loss {
    /// Some loss is expected until enough packets have shown that there is none.
    fn default() -> Self {
        Self { session: 0, last: (0, 0), now: f64::from(UNKNOWN) / 1000.0 }
    }
}
/// What is assumed of a line nobody has told anything about.
pub const UNKNOWN: u8 = 5;
impl Loss {
    /// `top`: numbers used by the sender; `got`: packets that arrived by themselves.
    /// Tenths of a per cent; `None`: too little was sent since the last answer.
    pub fn next(&mut self, session: u32, (top, got): (u64, u64)) -> Option<u8> {
        if self.session != session {
            (self.session, self.last) = (session, (0, 0));
        }
        let (want, have) = (top - self.last.0, got - self.last.1);
        if want < 50 {
            return None;
        }
        self.last = (top, got);
        let new = want.saturating_sub(have) as f64 / want as f64;
        // Quick to help, slow to stop; a few packets say little.
        let weight = 1.0 - (-(want as f64) / if new > self.now { 1000.0 } else { 5000.0 }).exp();
        self.now += (new - self.now) * weight;
        if self.now < 0.0002 {
            self.now = 0.0;
        }
        Some((self.now * 1000.0).ceil().min(254.0) as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet(i: usize, len: usize) -> Vec<u8> {
        let mut p: Vec<u8> = (0..len).map(|k| (k * 31 + i * 97 + k / 256) as u8).collect();
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p
    }
    /// Every pattern of loss that the parity can cover, with packets of different length.
    #[test]
    fn any_lost_packets_up_to_the_parity_come_back() {
        for (data, parity) in [(1u8, 2u8), (5, 1), (5, 2), (6, 3), (7, 4), (6, 6), (20, 2)] {
            let all: Vec<Vec<u8>> = (0..usize::from(data)).map(|i| packet(i, [1400, 60, 20, 333][i % 4])).collect();
            let mut e = Encoder::default();
            let base = 1000;
            for (i, p) in all.iter().enumerate() {
                assert!(e.takes(base + i as u64) && !e.takes(base + i as u64 + 1) || i == 0);
                assert_eq!(e.push(base + i as u64, Plan { data, parity }, p), i + 1 == all.len());
            }
            let (count, r, p) = e.close();
            assert_eq!(r, parity);
            let p: Vec<(u64, Vec<u8>)> = p.map(|(n, b)| (n, b.to_vec())).collect();
            assert_eq!((count, p.len()), (data, usize::from(parity)));
            assert!(p.iter().all(|x| x.1.len() <= 1400));
            let total = data + parity;
            let (mut tried, mut solved) = (0, 0);
            for lost in 0u32..1 << total {
                if lost.count_ones() != u32::from(parity) || (data > 10 && lost % 7 != 0) {
                    continue;
                }
                let mut d = Decoder::default();
                let gone = |i: usize| lost & 1 << i != 0;
                for (i, b) in all.iter().enumerate().filter(|x| !gone(x.0)) {
                    d.arrive(9, base + i as u64, b, &mut More::default());
                }
                let mut back = Vec::new();
                for (j, (n, b)) in p.iter().enumerate() {
                    if !gone(usize::from(data) + j) {
                        back.extend(d.repair(9, *n, count, b));
                    }
                }
                let want: Vec<_> =
                    (0..all.len()).filter(|i| gone(*i)).map(|i| (base + i as u64, all[i].clone())).collect();
                tried += 1;
                // Never a wrong packet; rarely parity packets that do not fit together.
                assert!(back.is_empty() || back == want);
                solved += usize::from(back == want);
            }
            assert!(solved * 100 >= tried * 99, "{data}+{parity}: {solved} of {tried}");
        }
    }
    #[test]
    fn groups_end_and_other_sessions_do_not_mix() {
        let plan = Plan { data: 4, parity: 1 };
        let mut e = Encoder::default();
        assert_eq!(e.close().2.count(), 0);
        assert!(!e.push(7, plan, &packet(1, 100)));
        assert!(!e.takes(9) && e.open());
        let p: Vec<_> = e.close().2.map(|(n, b)| (n, b.to_vec())).collect();
        assert_eq!((p.len(), p[0].0, e.open()), (1, 56, false));
        let mut d = Decoder::default();
        assert_eq!(d.repair(1, 56, 1, &p[0].1), [(7, packet(1, 100))]);
        // Strange numbers and damaged sums give nothing.
        for (n, c) in [(0, 1), (57, 0), (63, 4), (56, 33)] {
            assert!(d.repair(2, n, c, &[1; 50]).is_empty());
        }
        assert!(d.repair(3, 56, 1, &[0x45; 60]).is_empty());
        for i in 1..100_000 {
            assert!(d.arrive(4, i, &[0x45], &mut More::default()));
        }
        assert_eq!(d.kept.len(), KEPT);
        for i in 1..100 {
            d.repair(5, i * 800, 9, &[1]);
        }
        assert!(d.parity.len() <= WAITING);
    }
    /// With loss, disorder and parity that is lost too, everything arrives once, and in order
    /// as far as it can be.
    #[test]
    fn order_is_kept_and_nothing_waits_for_ever() {
        let run = |lost: &[u64], late: &[(u64, u64)], parity_lost: bool| {
            let (mut e, mut d) = (Encoder::default(), Decoder::default());
            let plan = Plan { data: 10, parity: 2 };
            type Sent = (u64, Vec<u8>, Option<(u8, u8)>);
            let mut wire: Vec<Sent> = Vec::new();
            for n in 1..=40u64 {
                let p = packet(n as usize, 40 + n as usize);
                let full = e.push(n, plan, &p);
                wire.push((n, p, None));
                if full {
                    let (c, r, b) = e.close();
                    wire.extend(b.map(|(k, b)| (k, b.to_vec(), Some((c, r)))));
                }
            }
            wire.retain(|w| if w.2.is_some() { !parity_lost } else { !lost.contains(&w.0) });
            for (n, behind) in late {
                let i = wire.iter().position(|w| w.0 == *n && w.2.is_none()).unwrap();
                let w = wire.remove(i);
                let i = wire.iter().position(|w| w.0 == *behind && w.2.is_none()).unwrap();
                wire.insert(i + 1, w);
            }
            let (mut got, mut m) = (Vec::new(), More::default());
            let len = |b: &[u8]| b.len() as u64 - 40;
            let seen = std::cell::RefCell::new(std::collections::HashSet::new());
            for (n, b, p) in &wire {
                match p {
                    Some(c) => d.parity(1, *n, *c, b, |n| seen.borrow_mut().insert(n), &mut m),
                    None => {
                        if !seen.borrow_mut().insert(*n) {
                            continue;
                        }
                        if d.arrive(1, *n, b, &mut m) {
                            got.push(*n);
                        }
                    }
                }
                got.extend(m.at.iter().map(|(a, l)| len(&m.buf[*a..a + l])));
                m.clear();
            }
            let before = got.len();
            d.release(Duration::ZERO, &mut m);
            got.extend(m.at.iter().map(|(a, l)| len(&m.buf[*a..a + l])));
            assert!(!d.holds() && d.since.is_none());
            (got, before)
        };
        let all: Vec<u64> = (1..=40).collect();
        let without = |x: &[u64]| all.iter().copied().filter(|n| !x.contains(n)).collect::<Vec<_>>();
        assert_eq!(run(&[], &[], false), (all.clone(), 40));
        assert_eq!(run(&[2, 3, 15, 31, 40], &[], false), (all.clone(), 40));
        // Too much in one group: the rest goes on without waiting for the time to pass.
        assert_eq!(run(&[4, 5, 6, 12], &[], false), (without(&[4, 5, 6]), 37));
        assert_eq!(run(&[10, 9, 8, 20], &[], false), (without(&[8, 9, 10]), 37));
        // Later packets of the network in their place.
        assert_eq!(run(&[], &[(3, 6), (20, 22)], false), (all.clone(), 40));
        // Far behind the missing one, without any parity.
        let (mut d, mut m) = (Decoder::default(), More::default());
        let mut got = Vec::new();
        for n in (5..90u64).filter(|n| *n != 7) {
            if d.arrive(1, n, &n.to_be_bytes(), &mut m) {
                got.push(n);
            }
            got.extend(m.at.iter().map(|(a, l)| u64::from_be_bytes(m.buf[*a..a + l].try_into().unwrap())));
            m.clear();
        }
        assert_eq!(got, (5..90).filter(|n| *n != 7).collect::<Vec<_>>());
        let (got, before) = run(&[3, 30], &[], true);
        assert_eq!(got, without(&[3, 30]));
        assert!(before < 38);
    }

    /// Packets that keep coming do not prolong the time a lost one is waited for.
    #[test]
    fn a_lost_packet_holds_the_others_only_for_a_moment() {
        let (mut d, mut more) = (Decoder::apart(), More::default());
        assert!(d.arrive(7, 1, &packet(1, 50), &mut more));
        let t = Instant::now();
        let mut n = 3;
        while more.at.is_empty() && t.elapsed() < Duration::from_millis(500) {
            assert!(!d.arrive(7, n, &packet(n as usize, 50), &mut more));
            d.parity(7, (n + 30) * PLACES, (2, 1), &[0; 50], |_| true, &mut more);
            d.late(Some(n), Duration::ZERO, |_| true, &mut more);
            d.release(Duration::from_millis(20), &mut more);
            n += 1;
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(t.elapsed() < Duration::from_millis(200), "{:?}", t.elapsed());
        assert_eq!(more.at.len() as u64, n - 3);
    }
    /// Parity that overtakes its packets, or comes long after them: both repair, in order.
    #[test]
    fn parity_on_another_way() {
        for early in [true, false] {
            let (mut e, mut d, mut more, mut got) =
                (Encoder::default(), Decoder::apart(), More::default(), Vec::<Vec<u8>>::new());
            let taken = std::cell::RefCell::new(std::collections::BTreeSet::new());
            let take = |k: u64| taken.borrow_mut().insert(k);
            let (mut all, mut parity) = (vec![], vec![]);
            for g in 0..40u64 {
                for i in 0..10 {
                    let p = packet((g * 10 + i) as usize, 100 + i as usize);
                    e.push(1 + g * 10 + i, Plan { data: 10, parity: 1 }, &p);
                    all.push((1 + g * 10 + i, p));
                }
                let (count, of, p) = e.close();
                parity.extend(p.map(|(k, b)| (k, (count, of), b.to_vec())));
            }
            let mut flush = |more: &mut More, first: Option<&[u8]>| {
                got.extend(first.map(<[u8]>::to_vec));
                got.extend(more.at.iter().map(|(a, n)| more.buf[*a..*a + *n].to_vec()));
                more.clear();
            };
            // The parity of a group runs 25 packets before its end, or 200 behind it.
            let mut next = 0;
            for (i, (n, b)) in all.iter().enumerate() {
                while next < parity.len() && if early { next * 10 < i + 15 } else { next * 10 + 210 < i } {
                    let (k, c, b) = &parity[next];
                    d.parity(7, *k, *c, b, take, &mut more);
                    flush(&mut more, None);
                    next += 1;
                }
                // One of every group is lost, at every place once.
                if (i / 10 + i) % 10 == 0 {
                    continue;
                }
                if !take(*n) {
                    continue;
                }
                let turn = d.arrive(7, *n, b, &mut more);
                flush(&mut more, turn.then_some(&b[..]));
                d.late(Some(*n), Duration::ZERO, take, &mut more);
                flush(&mut more, None);
            }
            for (k, c, b) in &parity[next..] {
                d.parity(7, *k, *c, b, take, &mut more);
                flush(&mut more, None);
            }
            d.late(None, Duration::ZERO, take, &mut more);
            flush(&mut more, None);
            assert_eq!(got.len(), all.len(), "early: {early}");
            assert!(got.iter().zip(&all).all(|(a, b)| *a == b.1), "early: {early}: out of order");
            assert!(!d.holds());
        }
    }
    #[test]
    fn loss_and_what_is_done_about_it() {
        let mut l = Loss::default();
        assert_eq!(l.next(1, (40, 40)), None);
        assert_eq!(l.next(1, (100, 100)), Some(UNKNOWN), "not enough to be sure");
        assert_eq!(l.next(1, (100_000, 100_000)), Some(0));
        assert_eq!(l.next(1, (110_000, 109_900)), Some(10));
        let mut last = 10;
        for i in 1..30 {
            let n = l.next(1, (110_000 + i * 1000, 109_900 + i * 1000)).unwrap();
            assert!(n <= last);
            last = n;
        }
        assert_eq!(last, 0);
        assert_eq!(l.next(2, (10_000, 5000)), Some(254));
        assert_eq!(Plan::of(Correction::Auto, false, 0), None);
        assert_eq!(Plan::of(Correction::Off, false, 200), None);
        assert!(Plan::of(Correction::Strong, true, 0).is_some());
        for l in 0..=255 {
            for m in [Correction::Auto, Correction::Strong] {
                for p in [Plan::of(m, false, l), Plan::of(m, true, l)] {
                    assert!(p.is_none_or(|p| usize::from(p.parity) <= MOST && usize::from(p.data) <= LONGEST));
                }
            }
        }
    }
    #[test]
    #[ignore = "prints numbers"]
    fn speed() {
        let p = packet(0, 1400);
        for parity in 1..=6 {
            let mut e = Encoder::default();
            let t = Instant::now();
            for n in 1..200_000u64 {
                if e.push(n, Plan { data: 20, parity }, &p) {
                    e.close().2.for_each(drop);
                }
            }
            println!("20+{parity}: {:.1} Gbit/s", 200_000.0 * 1400.0 * 8.0 / t.elapsed().as_secs_f64() / 1e9);
        }
    }
}
