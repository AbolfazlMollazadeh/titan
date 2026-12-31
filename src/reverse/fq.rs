//! Send queue for user datagrams of one QUIC connection.
//!
//! The congestion window of a new or idle connection starts far below what a
//! user may send at once and needs several round trips to catch up. This queue
//! holds the difference, so the ramp costs a short delay instead of loss. It must
//! not turn into permanent delay: once it has not been empty for [`grace`], the
//! path really is too slow and the tolerated wait shrinks to [`STANDING`].
//!
//! The backlog leaves at [`CATCH_UP`] times the rate at which datagrams arrive.
//! The congestion window alone would release it at up to twice the capacity of
//! the path, since it is still doubling, and lose there what was saved here.
//!
//! Flows take turns (deficit round robin), so one that sends too much delays and
//! loses its own datagrams, not those of a call or a DNS query next to it.
use bytes::Bytes;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// Longest wait of a datagram while the path is overloaded.
const STANDING: Duration = Duration::from_millis(50);
/// Speed of clearing a backlog, relative to the arrival rate.
pub const CATCH_UP: f64 = 1.2;
/// Arrivals are averaged over up to this many slots of this length.
const SLOTS: usize = 8;
const SLOT: Duration = Duration::from_millis(25);
/// Bytes a flow may send per turn.
const QUANTUM: usize = 16 * 1024;

/// Time a connection gets to catch up: twelve doublings of its window.
pub fn grace(rtt: Duration) -> Duration {
    (rtt * 12).clamp(Duration::from_millis(500), Duration::from_secs(3))
}

#[derive(Default)]
struct Sub {
    q: VecDeque<(Instant, Bytes)>,
    credit: usize,
}
/// Arrival rate while there is a backlog.
#[derive(Default)]
struct Meter {
    slots: VecDeque<(Instant, usize)>,
}
impl Meter {
    fn add(&mut self, n: usize, now: Instant) {
        match self.slots.back_mut() {
            Some((t, b)) if now.saturating_duration_since(*t) < SLOT => *b += n,
            _ => {
                self.slots.push_back((now, n));
                if self.slots.len() > SLOTS {
                    self.slots.pop_front();
                }
            }
        }
    }
    /// Bytes per second.
    fn rate(&self, now: Instant) -> f64 {
        let Some((t, _)) = self.slots.front() else { return 0.0 };
        let sum: usize = self.slots.iter().map(|(_, n)| n).sum();
        sum as f64 / now.saturating_duration_since(*t).max(SLOT / 2).as_secs_f64()
    }
}

#[derive(Default)]
pub struct FairQueue {
    flows: HashMap<u32, Sub>,
    turn: VecDeque<u32>,
    bytes: usize,
    since: Option<Instant>,
    arrivals: Meter,
    /// Bytes that may leave now, and when that was computed.
    allowance: f64,
    at: Option<Instant>,
}
impl FairQueue {
    pub fn is_empty(&self) -> bool {
        self.turn.is_empty()
    }
    pub fn bytes(&self) -> usize {
        self.bytes
    }
    /// Whether pacing lets another datagram go.
    pub fn ready(&mut self, now: Instant, catch_up: f64) -> bool {
        let rate = self.arrivals.rate(now) * catch_up;
        let t = now.saturating_duration_since(self.at.replace(now).unwrap_or(now));
        // Timers are only accurate to a millisecond or two.
        let burst = (rate * 0.005).max(QUANTUM as f64);
        self.allowance = (self.allowance + rate * t.as_secs_f64()).min(burst);
        self.allowance > 0.0
    }
    pub fn push(&mut self, flow: u32, d: Bytes, now: Instant) {
        if self.since.is_none() {
            (self.since, self.at, self.allowance) = (Some(now), None, QUANTUM as f64);
            self.arrivals.slots.clear();
        }
        self.arrivals.add(d.len(), now);
        self.bytes += d.len();
        let s = self.flows.entry(flow).or_default();
        if s.q.is_empty() {
            s.credit = QUANTUM;
            self.turn.push_back(flow);
        }
        s.q.push_back((now, d));
    }
    /// Next datagram in fair order, and how many had to be given up on the way.
    pub fn pop(&mut self, now: Instant, grace: Duration) -> (Option<Bytes>, u64) {
        // Full patience for one grace period, then less and less for two more.
        let late = self.since.map_or(Duration::ZERO, |t| now.saturating_duration_since(t)).saturating_sub(grace);
        let limit = grace.saturating_sub(late / 2).max(STANDING);
        let mut dropped = 0;
        while let Some(&id) = self.turn.front() {
            let Some(s) = self.flows.get_mut(&id) else {
                self.turn.pop_front();
                continue;
            };
            while let Some((t, d)) = s.q.front()
                && now.saturating_duration_since(*t) > limit
            {
                self.bytes -= d.len();
                s.q.pop_front();
                dropped += 1;
            }
            let Some(len) = s.q.front().map(|(_, d)| d.len()) else {
                self.flows.remove(&id);
                self.turn.pop_front();
                continue;
            };
            if len > s.credit {
                s.credit += QUANTUM.max(len);
                self.turn.rotate_left(1);
                continue;
            }
            s.credit -= len;
            self.allowance -= len as f64;
            let d = s.q.pop_front().map(|(_, d)| d);
            self.bytes -= len;
            if s.q.is_empty() {
                self.flows.remove(&id);
                self.turn.pop_front();
            }
            if self.turn.is_empty() {
                self.since = None;
            }
            return (d, dropped);
        }
        self.since = None;
        (None, dropped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const GRACE: Duration = Duration::from_secs(1);
    fn d(n: usize) -> Bytes {
        vec![0; n].into()
    }
    #[test]
    fn a_ramp_is_delayed_not_lost() {
        let (mut q, t) = (FairQueue::default(), Instant::now());
        (0..5000).for_each(|_| q.push(1, d(1200), t));
        for i in 0..5000 {
            let (p, lost) = q.pop(t + GRACE.mul_f64(f64::from(i) / 5001.0), GRACE);
            assert!(p.is_some() && lost == 0);
        }
        assert!(q.is_empty() && q.bytes() == 0 && q.flows.is_empty());
    }
    #[test]
    fn overload_does_not_become_standing_delay() {
        // 2 datagrams arrive per one sent, every millisecond.
        let (mut q, t) = (FairQueue::default(), Instant::now());
        let mut lost = 0;
        for ms in 0..6000 {
            let now = t + Duration::from_millis(ms);
            q.push(1, d(1000), now);
            q.push(1, d(1000), now);
            lost += q.pop(now, GRACE).1;
        }
        assert!(q.bytes() <= 2 * 52 * 1000, "{} bytes waiting", q.bytes());
        assert!((5850..6000).contains(&lost), "{lost} lost, {} left", q.bytes());
    }
    #[test]
    fn a_backlog_leaves_little_faster_than_it_grows() {
        // 1 MB/s for a second; the first half is held back by the window.
        let (mut q, t) = (FairQueue::default(), Instant::now());
        let (mut early, mut n) = (0, 0);
        for ms in 0..1000 {
            let now = t + Duration::from_millis(ms);
            q.push(1, d(1000), now);
            while ms >= 500 && !q.is_empty() && q.ready(now, CATCH_UP) {
                q.pop(now, GRACE);
                (n, early) = (n + 1, if ms < 600 { early + 1 } else { early });
            }
        }
        assert!((110..=140).contains(&early), "{early} in 100 ms");
        assert!((600..=650).contains(&n), "{n}");
    }
    #[test]
    fn a_small_flow_is_not_affected_by_a_flood() {
        let (mut q, t) = (FairQueue::default(), Instant::now());
        (0..10_000).for_each(|_| q.push(1, d(1200), t));
        q.push(2, d(200), t);
        let mut sent = 0;
        while let (Some(p), _) = q.pop(t, GRACE) {
            sent += p.len();
            if p.len() == 200 {
                break;
            }
        }
        assert!(sent <= QUANTUM + 200, "waited for {sent} bytes");
    }
    #[test]
    fn floods_share_equally_by_bytes() {
        let (mut q, t) = (FairQueue::default(), Instant::now());
        (0..4000).for_each(|_| q.push(1, d(1200), t));
        (0..40_000).for_each(|_| q.push(2, d(120), t));
        let mut n = [0usize; 2];
        for _ in 0..11_000 {
            let p = q.pop(t, GRACE).0.unwrap().len();
            n[usize::from(p == 120)] += p;
        }
        assert!(n[0].abs_diff(n[1]) < 2 * QUANTUM, "{n:?}");
    }
}
