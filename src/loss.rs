//! How many packets the way between the servers loses, for those who choose between tunnels.
//!
//! TCP repairs losses by itself, so a tunnel over TCP looks healthy while it crawls. What gives
//! it away is how much its connections have to send again. Each end knows that of its own
//! direction from the kernel and tells the other one. Tunnels that carry IP packets are asked
//! with small probes instead: one a second, more only after one was lost.
use crate::ping::Pinger;
use crate::sockdiag::Link;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Older observations say nothing about now.
pub const WINDOW: Duration = Duration::from_secs(30);
/// Less than this, about 200 full packets, is no evidence.
const ENOUGH: u64 = 300_000;
/// The connections are looked at this often.
pub const LOOK: Duration = Duration::from_secs(3);

/// What the TCP connections of one tunnel sent, and sent again.
#[derive(Default)]
pub struct Resent {
    known: HashMap<u64, (u64, u64)>,
    begun: bool,
    seen: VecDeque<(Instant, u64, u64)>,
}
impl Resent {
    pub fn look<'a>(&mut self, links: impl Iterator<Item = &'a Link>, now: Instant) {
        let (mut sent, mut again, mut known) = (0, 0, HashMap::new());
        for l in links {
            // What a connection did before the first look is history.
            let start = if self.begun { (0, 0) } else { (l.bytes_sent, l.bytes_retransmitted) };
            // One that ended meanwhile may be there twice, the last figures at the end.
            let was = known.get(&l.cookie).or_else(|| self.known.get(&l.cookie)).copied().unwrap_or(start);
            sent += l.bytes_sent.saturating_sub(was.0);
            again += l.bytes_retransmitted.saturating_sub(was.1);
            known.insert(l.cookie, (l.bytes_sent, l.bytes_retransmitted));
        }
        (self.known, self.begun) = (known, true);
        self.seen.push_back((now, sent, again));
        while self.seen.front().is_some_and(|s| now.duration_since(s.0) > WINDOW) {
            self.seen.pop_front();
        }
    }
    /// Per cent of what was sent. `None`: too little to say.
    pub fn percent(&self) -> Option<f64> {
        let (sent, again) = self.seen.iter().fold((0, 0), |a, s| (a.0 + s.1, a.1 + s.2));
        (sent >= ENOUGH).then(|| (100.0 * again as f64 / sent as f64).min(100.0))
    }
}

/// An answer later than this is as good as none.
const LATE: Duration = Duration::from_millis(1500);
const CALM: Duration = Duration::from_secs(1);
const BURST: Duration = Duration::from_millis(100);
/// So many settled probes make a rate. In a calm window there are fewer, all of them answered.
const PROBES: usize = 60;

/// The outcome of the probes of the last time.
#[derive(Default)]
struct Echoes {
    out: VecDeque<(u16, Instant, bool)>,
    suspect: Option<Instant>,
}
impl Echoes {
    fn answered(&mut self, seq: u16) {
        if let Some(e) = self.out.iter_mut().rev().find(|e| e.0 == seq) {
            e.2 = true;
        }
    }
    fn settle(&mut self, now: Instant) {
        while self.out.front().is_some_and(|e| now.duration_since(e.1) > WINDOW) {
            self.out.pop_front();
        }
        let lost = |e: &&(u16, Instant, bool)| !e.2 && now.duration_since(e.1) > LATE;
        self.suspect = self.out.iter().rev().find(lost).map(|e| e.1);
    }
    /// Time to the next probe: quick while there is something to find out.
    fn pace(&self, now: Instant) -> Duration {
        if self.suspect.is_some_and(|t| now.duration_since(t) < WINDOW) { BURST } else { CALM }
    }
    fn percent(&self, now: Instant) -> Option<f64> {
        let settled = self.out.iter().filter(|e| e.2 || now.duration_since(e.1) > LATE);
        let (n, back) = settled.fold((0, 0), |a, e| (a.0 + 1, a.1 + usize::from(e.2)));
        match n {
            // Nobody answers at all: that is a matter of the peer, or of the tunnel being down.
            _ if back == 0 => None,
            _ if n == back => (n >= 10).then_some(0.0),
            n => (n >= PROBES).then(|| 100.0 * (n - back) as f64 / n as f64),
        }
    }
}

/// Watches one IP tunnel from the inside.
pub struct Probe {
    ping: Option<Pinger>,
    echoes: Echoes,
    next: Instant,
}
impl Probe {
    pub fn new() -> Self {
        Self { ping: None, echoes: Echoes::default(), next: Instant::now() }
    }
    /// To be called about ten times a second while the tunnel is up.
    pub fn tick(&mut self, peer: IpAddr, own: IpAddr, device: &str, now: Instant) {
        if let Some(p) = &self.ping {
            for seq in p.answers() {
                self.echoes.answered(seq);
            }
        }
        self.echoes.settle(now);
        if now < self.next {
            return;
        }
        if self.ping.is_none() {
            self.ping = Pinger::new(peer, Some(own), Some(device)).ok();
        }
        match self.ping.as_mut().map(Pinger::fire) {
            Some(Ok(seq)) => {
                self.echoes.out.push_back((seq, now, false));
                self.next = now + self.echoes.pace(now);
            }
            // The interface may have been made anew.
            _ => (self.ping, self.next) = (None, now + CALM),
        }
    }
    pub fn percent(&self, now: Instant) -> Option<f64> {
        self.echoes.percent(now)
    }
}
impl Default for Probe {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn link(cookie: u64, sent: u64, again: u64) -> Link {
        Link { cookie, bytes_sent: sent, bytes_retransmitted: again, ..Link::default() }
    }
    #[test]
    fn what_is_sent_again() {
        let (mut r, t) = (Resent::default(), Instant::now());
        let at = |s| t + Duration::from_secs(s);
        // Everything before the first look does not count.
        r.look([link(1, 9_000_000, 900_000)].iter(), at(0));
        assert_eq!(r.percent(), None);
        r.look([link(1, 9_100_000, 900_000)].iter(), at(3));
        assert_eq!(r.percent(), None, "too little to say");
        // A new connection counts from its beginning, one that ended is forgotten.
        r.look([link(1, 9_900_000, 940_000), link(2, 100_000, 10_000)].iter(), at(6));
        assert_eq!(r.percent(), Some(5.0));
        r.look([link(2, 900_000, 10_000), link(2, 1_100_000, 10_000)].iter(), at(9));
        assert_eq!(r.percent(), Some(2.5), "the same one twice");
        r.look([link(2, 1_100_000, 10_000)].iter(), at(60));
        assert_eq!(r.percent(), None, "what is old does not count");
    }
    #[test]
    fn probes() {
        let (mut e, t) = (Echoes::default(), Instant::now());
        let at = |ms: u64| t + Duration::from_millis(ms);
        for i in 0..12u16 {
            e.out.push_back((i, at(u64::from(i) * 1000), true));
        }
        e.settle(at(13_000));
        assert_eq!((e.percent(at(13_000)), e.pace(at(13_000))), (Some(0.0), CALM));
        e.out.push_back((12, at(13_000), false));
        e.settle(at(14_000));
        assert_eq!(e.pace(at(14_000)), CALM, "it may still come");
        e.settle(at(14_600));
        assert_eq!((e.percent(at(14_600)), e.pace(at(14_600))), (None, BURST), "one lost probe is no rate");
        for i in 13..113u16 {
            e.out.push_back((i, at(14_600 + u64::from(i) * 100), i % 10 != 0));
        }
        let end = at(28_000);
        e.settle(end);
        let p = e.percent(end).unwrap();
        assert!((9.0..12.0).contains(&p), "{p}");
        e.out.iter_mut().for_each(|e| e.2 = false);
        assert_eq!(e.percent(end), None, "nobody answers");
    }
}
