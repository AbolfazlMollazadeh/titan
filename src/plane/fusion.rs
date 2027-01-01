//! FUSION: one tunnel over several IP protocols at the same time.
//!
//! Networks that filter often treat each protocol by itself: one is blocked tonight, another one
//! gets slow, a third one loses packets. Here the sealed packets of one session travel behind the
//! headers of ESP, AH, GRE, L2TP and ICMP between the same two servers.
//!
//! * Every sending worker ("lane") stays on one path, so that the packets of a connection keep
//!   their order. The lanes are spread over the good paths.
//! * Parity packets, which repair losses, go another way than the packets they repair.
//! * Small packets of UDP go two ways at once; the one that arrives second is a replay and dropped.
//! * Both ends send small sealed probes on every path, several a second. They say what arrived on
//!   each path and when. So each end knows about its own direction, also if only one is blocked,
//!   and leaves a path that is blocked or loses packets in well under a second.
//!
//! Nothing here is about secrecy: keys, sealing and protection against replays are those of the
//! session, the same as for all encrypted methods. Nor is it a disguise: who looks at the line sees
//! packets with these protocol numbers, not conversations of real programs with them.
use super::raw::Kind;
use super::shape::Shape;
use crate::options::Side;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError};

pub const PATHS: usize = 5;
pub const NAMES: [&str; PATHS] = ["ESP", "AH", "GRE", "L2TP", "ICMP"];
/// Only used for data while fewer than two others are good: networks limit ping, and so do servers.
const ICMP: usize = 4;
/// Milliseconds between two probes: without traffic, with some, and with a lot of it. A little
/// traffic has a second copy or parity for every packet, so that it can wait for the verdict.
const PACE: [u64; 3] = [500, 100, 30];
pub const CALM: u64 = PACE[0];
/// Packets a second, both ways, from which on it is a lot.
const LOT: u64 = 400;
/// So many probes in a row that do not arrive: the path is down.
const MISSED: u64 = 4;
/// Paths that are slower than the best one by more (ms) get no lanes, and no parity.
const SLOWER: f64 = 15.0;
const LATE: f64 = 20.0;
/// Loss that makes a path worse than the others.
const LOSSY: f64 = 0.03;
/// A path that lost packets is left alone for so long (ms); each time twice as long.
const REST: u64 = 10_000;
const MOST_REST: u64 = 300_000;
const NEVER: u16 = u16::MAX;
/// Version and path, time, sent; then of each path: echo, held, sent, arrived.
pub const PROBE: usize = 2 + 4 + 4 + PATHS * 14;

/// The headers, in the order of `NAMES`.
pub fn kinds(side: Side) -> [Kind; PATHS] {
    let ty = if side == Side::Client { 8 } else { 0 };
    [Kind::Shape(Shape::Esp), Kind::Shape(Shape::Ah), Kind::Gre, Kind::Shape(Shape::L2tp), Kind::Icmp { ty, code: 0 }]
}

/// What the workers count.
#[derive(Default)]
struct Count {
    sent: AtomicU64,
    got: AtomicU64,
}
/// The last probe of the other end on a path.
#[derive(Default, Clone, Copy)]
struct Heard {
    stamp: u32,
    at: u64,
    sent: u32,
    got: u32,
}
/// What this end knows about sending on a path.
#[derive(Clone, Default)]
struct Path {
    up: bool,
    /// The other end has heard something on it at all.
    ever: bool,
    rtt: Option<f64>,
    /// The last measurement began and ended on this path; otherwise the answer came another way.
    whole: u64,
    loss: f64,
    /// The pair that the next measurement of loss begins with.
    base: Option<(u32, u32, u64)>,
    /// Since when it loses more than is usual; 0: it does not.
    bad: u64,
    /// Data went over it lately, so that `loss` says something.
    used: u64,
    until: u64,
    rest: u64,
    /// Not chosen again before it has been up for a moment.
    since: u64,
}
struct State {
    heard: [Heard; PATHS],
    paths: [Path; PATHS],
    /// Time of the newest probe that was taken, in the clock of the other end.
    newest: Option<u32>,
    session: u32,
    begun: u64,
    /// The first report of the other end is here.
    known: bool,
    lanes: Vec<u8>,
    moved: u64,
    moves: u64,
    /// The pace of the probes, since when, and the one before. How many more rounds it is kept.
    pace: usize,
    paced: u64,
    paced_before: usize,
    keep: u8,
    /// The last round.
    last: u64,
}
pub struct Fusion {
    count: [Count; PATHS],
    /// For each lane: path of its data, path of its second copies, path of its parity.
    table: Vec<AtomicU32>,
    /// Packets of users since the last round.
    busy: AtomicU64,
    state: Mutex<State>,
}

/// Which way a lane goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Way {
    pub main: usize,
    /// `main`: there is no other one.
    pub second: usize,
    pub parity: usize,
}

impl Fusion {
    pub fn new(lanes: usize) -> Self {
        let start = |i: usize| (i % 4) as u8;
        let f = Self {
            count: Default::default(),
            table: (0..lanes).map(|_| AtomicU32::new(0)).collect(),
            busy: AtomicU64::new(0),
            state: Mutex::new(State {
                heard: Default::default(),
                paths: Default::default(),
                newest: None,
                session: 0,
                begun: 0,
                known: false,
                lanes: (0..lanes).map(start).collect(),
                moved: 0,
                moves: 0,
                pace: 0,
                paced: 0,
                paced_before: 0,
                keep: 0,
                last: 0,
            }),
        };
        f.write(&f.lock());
        f
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub fn sent(&self, path: usize, n: u64) {
        self.count[path].sent.fetch_add(n, Relaxed);
    }
    pub fn got(&self, path: usize, n: u64) {
        self.count[path].got.fetch_add(n, Relaxed);
    }
    /// The workers have sent or received packets of a user.
    pub fn used(&self, n: u64) {
        self.busy.fetch_add(n, Relaxed);
    }
    pub fn way(&self, lane: usize) -> Way {
        let [_, main, second, parity] = self.table[lane % self.table.len()].load(Relaxed).to_be_bytes();
        Way { main: main.into(), second: second.into(), parity: parity.into() }
    }
    /// The path that other messages can be heard on first: nothing is known, so all are used.
    pub fn first(&self) -> usize {
        self.way(0).main
    }

    /// Once for every round of probes. Milliseconds until the next one.
    pub fn round(&self, now: u64, session: u32) -> u64 {
        let mut s = self.lock();
        if s.session != session {
            // New keys, or the other end was started again: its numbers may have begun at zero. A
            // path stays as good as it was.
            if !s.known {
                s.begun = now;
            }
            s.session = session;
            s.newest = None;
            s.paths.iter_mut().for_each(|p| p.base = None);
        }
        let n = self.busy.swap(0, Relaxed);
        let rate = n * 1000 / now.saturating_sub(s.last).max(1);
        s.last = now;
        let want = if n == 0 { 0 } else { 1 + usize::from(rate >= LOT) };
        // Faster at once, slower after a while.
        s.keep = if want >= s.pace { 40 } else { s.keep.saturating_sub(1) };
        if want > s.pace || s.keep == 0 {
            (s.paced_before, s.pace, s.paced, s.keep) = (s.pace, want, now, 40);
        }
        PACE[s.pace]
    }
    /// No session any more.
    pub fn over(&self) {
        let mut s = self.lock();
        if s.session != 0 {
            (s.session, s.known, s.newest) = (0, false, None);
            s.heard = Default::default();
            for p in &mut s.paths {
                *p = Path { until: p.until, rest: p.rest, ..Default::default() };
            }
        }
    }
    /// The probe of `path`.
    pub fn probe(&self, path: usize, now: u64) -> [u8; PROBE] {
        let mut b = [0u8; PROBE];
        (b[0], b[1]) = (1, path as u8);
        b[2..6].copy_from_slice(&stamp(now).to_be_bytes());
        // The probe itself counts: it is one of those that have to arrive.
        b[6..10].copy_from_slice(&((self.count[path].sent.load(Relaxed) + 1) as u32).to_be_bytes());
        let s = self.lock();
        for (h, b) in s.heard.iter().zip(b[10..].chunks_exact_mut(14)) {
            let held = if h.stamp == 0 { NEVER } else { now.saturating_sub(h.at).min(u64::from(NEVER - 1)) as u16 };
            b[..4].copy_from_slice(&h.stamp.to_be_bytes());
            b[4..6].copy_from_slice(&held.to_be_bytes());
            b[6..10].copy_from_slice(&h.sent.to_be_bytes());
            b[10..14].copy_from_slice(&h.got.to_be_bytes());
        }
        b
    }
    /// A probe that arrived on `path`, opened. `got` already counts it.
    pub fn heard(&self, path: usize, b: &[u8], now: u64) {
        if b.len() < PROBE || b[0] != 1 || usize::from(b[1]) != path {
            return;
        }
        let word = |at: usize| u32::from_be_bytes(std::array::from_fn(|i| b[at + i]));
        let mut s = self.lock();
        let time = word(2);
        s.heard[path] = Heard { stamp: time, at: now, sent: word(6), got: self.count[path].got.load(Relaxed) as u32 };
        // Slower paths bring older news; only the delay of their own is of use then.
        let fresh = s.newest.is_none_or(|n| time.wrapping_sub(n) < u32::MAX / 2);
        if fresh {
            s.newest = Some(time);
            s.known = true;
        }
        let age = now.saturating_sub(s.begun);
        // What has arrived may still be a probe of the slower pace before, and the news of it takes time.
        let before = PACE[s.paced_before].max(PACE[s.pace]);
        let pace = if now.saturating_sub(s.paced) < before + 300 { before } else { PACE[s.pace] };
        let limit = pace * MISSED;
        for q in 0..PATHS {
            let at = 10 + q * 14;
            let (echo, held) = (word(at), u16::from_be_bytes([b[at + 4], b[at + 5]]));
            let p = &mut s.paths[q];
            if echo != 0 && held != NEVER && (q == path || now.saturating_sub(p.whole) > 3000) {
                let t = f64::from(stamp(now).wrapping_sub(echo)) - f64::from(held);
                if (0.0..60_000.0).contains(&t) {
                    // The smallest of late is what the path takes; the rest is waiting somewhere.
                    p.rtt = Some(p.rtt.map_or(t, |r| if t < r { r + (t - r) * 0.5 } else { r + (t - r) * 0.05 }));
                    if q == path {
                        p.whole = now;
                    }
                }
            }
            if !fresh {
                continue;
            }
            let up = held != NEVER && u64::from(held) <= limit;
            if up && !p.up {
                p.since = now;
            }
            p.ever |= held != NEVER;
            // In the first moment silence says nothing yet.
            p.up = up || (p.up && age < limit);
            if !p.up {
                // What was lost meanwhile says nothing about the path once it is back.
                p.base = None;
                continue;
            }
            if held != NEVER {
                p.measure((word(at + 6), word(at + 10)), now);
            }
        }
        if fresh {
            s.judge(now);
            s.assign(now);
            self.write(&s);
        }
    }
    fn write(&self, s: &State) {
        for (lane, t) in self.table.iter().enumerate() {
            let main = usize::from(s.lanes[lane]);
            let (second, parity) = s.second(main);
            t.store(u32::from_be_bytes([0, main as u8, second as u8, parity as u8]), Relaxed);
        }
    }
    /// For people.
    pub fn show(&self, now: u64) -> Value {
        let s = self.lock();
        let one = |i: usize| {
            let p = &s.paths[i];
            let lanes = s.lanes.iter().filter(|l| usize::from(**l) == i).count();
            let state = match p {
                _ if !s.known => "unknown",
                p if !p.up => "down",
                p if p.until > now => "resting",
                _ if lanes > 0 => "in use",
                _ => "ready",
            };
            json!({
                "name": NAMES[i], "state": state, "lanes": lanes,
                "rtt_ms": p.rtt.filter(|_| p.up).map(|r| (r * 10.0).round() / 10.0),
                "loss": (p.loss * 1000.0).round() / 10.0,
                "sent": self.count[i].sent.load(Relaxed), "arrived": self.count[i].got.load(Relaxed),
            })
        };
        json!({ "moves": s.moves, "list": (0..PATHS).map(one).collect::<Vec<_>>() })
    }
}
/// Never zero.
fn stamp(now: u64) -> u32 {
    (now as u32).wrapping_add(1).max(1)
}

impl Path {
    /// `sent` by this end when a probe left, `got` by the other when it arrived.
    fn measure(&mut self, (sent, got): (u32, u32), now: u64) {
        let Some((a, b, since)) = self.base else {
            self.base = Some((sent, got, now));
            return;
        };
        let (want, have) = (sent.wrapping_sub(a), got.wrapping_sub(b));
        if want > u32::MAX / 2 || have > u32::MAX / 2 {
            // One of them was started again.
            self.base = Some((sent, got, now));
            return;
        }
        // Workers hand over their packets a moment apart, so a few never say anything.
        if want < 200 {
            return;
        }
        self.base = Some((sent, got, now));
        // Probes alone need longer; they say nothing about a path that is full.
        if now.saturating_sub(since) < 5000 {
            self.used = now;
        }
        let new = f64::from(want.saturating_sub(have)) / f64::from(want);
        self.loss += (new - self.loss) * if new > 0.3 { 1.0 } else { 0.4 };
        self.bad = if self.loss < LOSSY {
            0
        } else if self.bad == 0 {
            now
        } else {
            self.bad
        };
    }
    fn good(&self, now: u64) -> bool {
        self.up && self.until <= now
    }
}
impl State {
    /// Which paths lose more than the line as a whole does?
    fn judge(&mut self, now: u64) {
        let fresh = |p: &Path| p.used != 0 && now.saturating_sub(p.used) < 5000;
        for i in 0..PATHS {
            let p = &self.paths[i];
            if !fresh(p) {
                if p.used != 0 && now.saturating_sub(p.used) > 30_000 {
                    (self.paths[i].loss, self.paths[i].used, self.paths[i].bad) = (0.0, 0, 0);
                }
                continue;
            }
            // All of them may be getting worse; a moment shows that.
            let lasts = now.saturating_sub(p.bad);
            if p.until > now || p.bad == 0 || lasts < 300 {
                continue;
            }
            let others = (0..PATHS).filter(|k| *k != i).map(|k| &self.paths[k]);
            let least = others.filter(|o| o.up && o.used > p.bad).map(|o| o.loss).reduce(f64::min);
            // Nothing was sent on the others that could tell: a bad path is left all the same.
            if least.map_or(lasts > 3000 && p.loss > 0.1, |l| p.loss > l * 2.0 + 0.01) {
                let p = &mut self.paths[i];
                // A path that was good for a long time starts anew.
                p.rest = if now.saturating_sub(p.until) > 600_000 { REST } else { (p.rest * 2).clamp(REST, MOST_REST) };
                p.until = now + p.rest;
                (p.loss, p.used, p.bad) = (0.0, 0, 0);
            }
        }
    }
    /// Paths for data, the best first.
    fn able(&self, now: u64) -> Vec<usize> {
        let of = |f: &dyn Fn(&Path) -> bool| (0..PATHS).filter(|i| f(&self.paths[*i])).collect::<Vec<_>>();
        let mut all = of(&|p| p.good(now) && now.saturating_sub(p.since) >= 1000);
        if all.is_empty() {
            all = of(&|p| p.good(now));
        }
        if all.is_empty() {
            all = of(&|p| p.up);
        }
        if all.iter().filter(|i| **i != ICMP).count() >= 2 {
            all.retain(|i| *i != ICMP);
        }
        let best = all.iter().filter_map(|i| self.paths[*i].rtt).fold(f64::MAX, f64::min);
        all.retain(|i| self.paths[*i].rtt.is_none_or(|t| t <= best + SLOWER));
        all
    }
    fn assign(&mut self, now: u64) {
        let able = self.able(now);
        // The first reports have not heard of every path yet; and nothing may be better than what is used.
        if able.is_empty() || now.saturating_sub(self.begun) < 1000 {
            return;
        }
        let load = |l: &[u8], i: usize| l.iter().filter(|x| usize::from(**x) == i).count();
        for k in 0..self.lanes.len() {
            if !able.contains(&usize::from(self.lanes[k])) {
                let to = able.iter().copied().min_by_key(|i| load(&self.lanes, *i)).unwrap_or(0);
                self.lanes[k] = to as u8;
                (self.moved, self.moves) = (now, self.moves + 1);
            }
        }
        // A path that came back gets its share, one lane at a time.
        if now.saturating_sub(self.moved) < 5000 {
            return;
        }
        let least = able.iter().copied().min_by_key(|i| load(&self.lanes, *i)).unwrap_or(0);
        let most = able.iter().copied().max_by_key(|i| load(&self.lanes, *i)).unwrap_or(0);
        if load(&self.lanes, most) > load(&self.lanes, least) + 1
            && let Some(l) = self.lanes.iter_mut().find(|l| usize::from(**l) == most)
        {
            *l = least as u8;
            (self.moved, self.moves) = (now, self.moves + 1);
        }
    }
    /// For second copies, and for parity: that one may not come too late.
    fn second(&self, main: usize) -> (usize, usize) {
        let time = |i: usize| self.paths[i].rtt.unwrap_or(f64::MAX);
        let all = (0..PATHS).filter(|i| *i != main && self.paths[*i].up && self.paths[*i].until == 0);
        let all: Vec<_> = all.chain((0..PATHS).filter(|i| *i != main && self.paths[*i].up)).collect();
        // Those that never failed come first, among them the fastest; ICMP only if there is no other.
        let clean = |i: usize| (self.paths[i].until != 0, i == ICMP);
        let best = all.into_iter().min_by(|a, b| clean(*a).cmp(&clean(*b)).then(time(*a).total_cmp(&time(*b))));
        let Some(s) = best else { return (main, main) };
        let near = time(s) != f64::MAX && time(s) <= time(main) + LATE;
        (s, if near { s } else { main })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two ends and the paths between them. `line(path, from the first end)`: delay in ms, or lost.
    struct Lab {
        a: Fusion,
        b: Fusion,
        now: u64,
        next: [u64; 2],
        way: Vec<(u64, bool, usize, [u8; PROBE])>,
        /// Packets for each lane and 10 ms.
        rate: u64,
    }
    impl Lab {
        fn new(lanes: usize, rate: u64) -> Self {
            Self { a: Fusion::new(lanes), b: Fusion::new(lanes), now: 5, next: [5; 2], way: vec![], rate }
        }
        fn run(&mut self, ms: u64, line: impl Fn(usize, bool) -> Option<(u64, u64)>) {
            let end = self.now + ms;
            while self.now < end {
                self.now += 1;
                let now = self.now;
                for (k, first) in [(0, true), (1, false)] {
                    let (from, to) = if first { (&self.a, &self.b) } else { (&self.b, &self.a) };
                    if now.is_multiple_of(10) && self.rate > 0 {
                        from.used(self.rate * 4);
                        for l in 0..from.table.len() {
                            let p = from.way(l).main;
                            from.sent(p, self.rate);
                            // Per cent that gets lost.
                            if let Some((_, lost)) = line(p, first) {
                                to.got(p, self.rate * (100 - lost) / 100);
                            }
                        }
                    }
                    if now >= self.next[k] {
                        self.next[k] = now + from.round(now, 1);
                        for p in 0..PATHS {
                            let m = from.probe(p, now);
                            from.sent(p, 1);
                            if let Some((delay, _)) = line(p, first) {
                                self.way.push((now + delay, first, p, m));
                            }
                        }
                    }
                }
                let (due, rest): (Vec<_>, Vec<_>) = self.way.drain(..).partition(|m| m.0 <= now);
                self.way = rest;
                for (_, first, p, m) in due {
                    let to = if first { &self.b } else { &self.a };
                    to.got(p, 1);
                    to.heard(p, &m, now);
                }
            }
        }
        fn mains(&self) -> Vec<usize> {
            let mut v: Vec<_> = (0..self.a.table.len()).map(|l| self.a.way(l).main).collect();
            v.sort_unstable();
            v
        }
    }
    /// As the real line that this was made for: L2TP takes a longer way.
    const TIMES: [u64; PATHS] = [40, 41, 42, 54, 42];

    #[test]
    fn lanes_are_spread_and_slower_paths_wait() {
        let mut l = Lab::new(4, 100);
        l.run(15_000, |p, _| Some((TIMES[p], 0)));
        // Neither L2TP, which is 28 ms slower, nor ICMP.
        assert_eq!(l.mains().into_iter().max(), Some(2));
        assert_eq!(l.mains().into_iter().collect::<std::collections::BTreeSet<_>>().len(), 3);
        for i in 0..4 {
            let w = l.a.way(i);
            assert!(w.second != w.main && w.parity == w.second && w.second < 3, "{w:?}");
        }
        let moves = l.a.lock().moves;
        l.run(60_000, |p, _| Some((TIMES[p], 0)));
        assert_eq!(l.a.lock().moves, moves, "a calm line moves nothing");
        let r = l.a.lock().paths[3].rtt.unwrap();
        assert!((105.0..112.0).contains(&r), "{r}");
    }
    #[test]
    fn a_blocked_path_is_left_soon_and_used_again() {
        let mut l = Lab::new(4, 50);
        l.run(10_000, |p, _| Some((TIMES[p], 0)));
        assert!(l.mains().contains(&0));
        // ESP is blocked, in our direction only.
        let cut = |p: usize, first: bool| (p != 0 || !first).then_some((TIMES[p], 0));
        l.run(400, cut);
        assert!(!l.mains().contains(&0), "{:?}", l.mains());
        assert!((0..4).all(|i| l.a.way(i).second != 0));
        // The other direction goes on.
        assert!((0..4).any(|i| l.b.way(i).main == 0));
        l.run(20_000, |p, _| Some((TIMES[p], 0)));
        assert!(l.mains().contains(&0));
    }
    #[test]
    fn a_path_that_loses_data_rests_but_a_full_line_moves_nothing() {
        let mut l = Lab::new(4, 50);
        l.run(10_000, |p, _| Some((TIMES[p], 0)));
        // Probes pass, a part of the data does not.
        l.run(3000, |p, _| Some((TIMES[p], if p == 1 { 20 } else { 0 })));
        assert!(!l.mains().contains(&1), "{:?}", l.mains());
        let moves = l.a.lock().moves;
        l.run(6000, |p, _| Some((TIMES[p], 4)));
        assert!(l.a.lock().paths.iter().filter(|p| p.until > l.now).count() <= 1);
        assert_eq!(l.a.lock().moves, moves);
    }
    #[test]
    fn with_one_path_left_it_is_used_and_all_gone_changes_nothing() {
        let mut l = Lab::new(2, 50);
        l.run(5000, |p, _| Some((TIMES[p], 0)));
        l.run(3000, |p, _| (p == 4).then_some((TIMES[p], 0)));
        assert_eq!(l.mains(), [4, 4]);
        assert_eq!(l.a.way(0), Way { main: 4, second: 4, parity: 4 });
        l.run(3000, |_, _| None);
        assert_eq!(l.mains(), [4, 4]);
        l.a.over();
        l.run(8000, |p, _| Some((TIMES[p], 0)));
        assert!(l.mains().iter().all(|p| *p < 3));
    }
    #[test]
    fn what_is_not_a_probe_is_ignored() {
        let (a, b) = (Fusion::new(1), Fusion::new(1));
        a.round(5, 1);
        let m = b.probe(2, 77);
        for n in 0..PROBE {
            a.heard(2, &m[..n], 9);
        }
        a.heard(1, &m, 9);
        assert!(!a.lock().known);
        a.heard(2, &m, 9);
        assert!(a.lock().known);
        assert_eq!(a.show(9)["list"][0]["state"], "down");
    }
}
