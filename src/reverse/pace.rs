//! Congestion control for RAPTOR lanes.
//!
//! quinn paces at 1.25 x window / RTT and has no separate pacing rate. A BBR
//! window of twice the path capacity, harmless with real BBR pacing, therefore
//! overdrives the bottleneck by a factor of two inside quinn. This controller
//! uses the same kind of model (delivery rate x minimum RTT) but keeps the window
//! itself close to that product:
//!
//! * startup doubles the window every round trip; it pauses as soon as a queue
//!   builds up and ends when delivery stops growing or packets are lost;
//! * afterwards one round in eight probes for more, the next one drains; a probe
//!   that only caused loss makes the following ones smaller;
//! * loss above the path's own while cruising means that the bottleneck has no
//!   buffer for the usual surplus: the window is trimmed until it stops;
//! * the lowest loss of recent rounds, which include a drained one, is a property
//!   of the path and is compensated; it does not reduce the window;
//! * much more loss than that, or ECN marks, means overload: startup ends and old
//!   measurements are discarded;
//! * if the queue does not empty in a drain round, others are filling it: the
//!   window share is raised step by step so that the tunnel is not starved, and
//!   a constant part makes competing tunnels converge to equal shares.
//!
//! Lanes of one tunnel share what they learn about the path ([`Memory`]). As in
//! IETF "Careful Resume", a cold lane that runs out of window may jump to half of
//! a recently proven window; one lane at a time, and withdrawn on heavy loss.
use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use std::any::Any;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Older knowledge about the path is not trusted.
const LIFETIME: Duration = Duration::from_secs(600);
const MAX_WINDOW: u64 = 64 << 20;
/// Same value as quinn's BBR.
const INITIAL_WINDOW: u64 = 240_000;
/// A jump that is not confirmed within this many round trips ends.
const JUMP_ROUNDS: u32 = 4;
/// Rounds a delivery rate stays valid (maximum filter).
const RATES: usize = 10;
const CYCLE: u8 = 8;
const PROBE: f64 = 1.25;
const DRAIN: f64 = 0.75;
/// Normal and highest share of the path capacity kept in flight.
const GAIN: f64 = 1.05;
const MAX_GAIN: f64 = 2.0;
/// Added to the window while others compete. Windows that only follow the measured
/// share would keep any unequal split; with the same constant for everyone only
/// equal shares are stable.
const EQUALIZER: u64 = 256 * 1024;
/// Cycles that loss-based neighbours get to recover.
const PATIENCE: u8 = 6;
/// This much loss above the path's own means overload.
const HEAVY_LOSS: f64 = 0.2;
/// Loss above the path's own that pauses startup, as a share of the window.
const STARTUP_LOSS: f64 = 0.05;
/// Loss above the path's own that trims the window or a probe.
const TRIM_LOSS: f64 = 0.01;
const MIN_TRIM: f64 = 0.85;
const MIN_PROBE: f64 = 1.05;
/// The fastest of this many packets decides whether there is a queue.
const RTT_SAMPLES: u8 = 16;
/// Fewer lost packets prove nothing.
const LOSS_SAMPLE: u64 = 32;
/// Path loss is compensated up to this.
const MAX_PATH_LOSS: f64 = 0.2;
/// Scheduling slack; matters only on paths with a very small RTT.
const SLACK: Duration = Duration::from_millis(2);
const MIN_RTT_AGE: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Path {
    /// Bytes delivered per minimum RTT by one lane, and when.
    proven: Option<(u64, Instant)>,
    /// One lane may jump at a time.
    lease: Option<Instant>,
}
#[derive(Default)]
pub struct Memory(Mutex<Path>);
impl Memory {
    fn with<T>(&self, f: impl FnOnce(&mut Path) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
    fn learn(&self, window: u64, now: Instant) {
        self.with(|p| match &mut p.proven {
            Some((w, at)) if now.saturating_duration_since(*at) < LIFETIME && window < *w => {
                if window >= *w / 2 {
                    *at = now;
                }
            }
            x => *x = Some((window.min(MAX_WINDOW), now)),
        });
    }
    /// Half of the proven window, if it is worth it and no other lane jumps.
    fn grant(&self, above: u64, now: Instant, rtt: Duration) -> Option<u64> {
        self.with(|p| {
            let (w, at) = p.proven?;
            let free = p.lease.is_none_or(|until| now >= until);
            if !free || w / 2 <= above || now.saturating_duration_since(at) >= LIFETIME {
                return None;
            }
            p.lease = Some(now + rtt * JUMP_ROUNDS);
            Some(w / 2)
        })
    }
    fn end(&self, failed: bool) {
        self.with(|p| {
            p.lease = None;
            if failed && let Some((w, _)) = &mut p.proven {
                *w /= 2;
            }
        });
    }
}

#[derive(Default)]
pub struct Factory {
    memory: Arc<Memory>,
}
impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Lane::new(self.memory.clone(), now, mtu))
    }
}

/// What happened since the current round started.
#[derive(Clone, Copy, Default)]
struct Round {
    sent: u64,
    acked: u64,
    /// Part of `acked` that was not limited by missing user data.
    busy: u64,
    lost: u64,
    ecn: bool,
    rtt: Option<Duration>,
}
impl Round {
    fn loss(&self) -> f64 {
        self.lost as f64 / (self.lost + self.acked).max(1) as f64
    }
}
#[derive(Clone)]
struct Lane {
    memory: Arc<Memory>,
    mtu: u64,
    window: u64,
    min_rtt: Option<(Duration, Instant)>,
    started: Instant,
    round: Round,
    /// Delivery rates (bytes/s) of the last busy rounds.
    rates: [f64; RATES],
    next: usize,
    /// Loss of the last busy rounds; NaN = no data.
    losses: [f64; RATES],
    startup: bool,
    best: f64,
    stalled: u8,
    phase: u8,
    gain: f64,
    /// Correction for bottlenecks that drop instead of queueing.
    trim: f64,
    probe: f64,
    /// Cycles without another attempt at a larger share, after one ended in loss.
    crowded: u8,
    /// Rate before the present probe, and how many in a row found much more.
    before: f64,
    grown: u8,
    /// Fastest of the latest packets, their number, and what it says.
    recent: (Duration, u8),
    queue: bool,
    /// End of a granted jump.
    jump: Option<Instant>,
}
impl Lane {
    fn new(memory: Arc<Memory>, now: Instant, mtu: u16) -> Self {
        Self {
            memory,
            mtu: mtu.into(),
            window: INITIAL_WINDOW,
            min_rtt: None,
            started: now,
            round: Round::default(),
            rates: [0.0; RATES],
            next: 0,
            losses: [f64::NAN; RATES],
            startup: true,
            best: 0.0,
            stalled: 0,
            phase: 1,
            gain: GAIN,
            trim: 1.0,
            probe: PROBE,
            crowded: 0,
            before: 0.0,
            grown: 0,
            recent: (Duration::MAX, 0),
            queue: false,
            jump: None,
        }
    }
    fn rate(&self) -> f64 {
        self.rates.iter().copied().fold(0.0, f64::max)
    }
    fn path_loss(&self) -> f64 {
        if self.losses.iter().any(|l| l.is_nan()) {
            return 0.0;
        }
        self.losses.iter().copied().fold(MAX_PATH_LOSS, f64::min)
    }
    fn model(&self, gain: f64) -> u64 {
        let rtt = self.min_rtt.map_or(Duration::ZERO, |r| r.0) + SLACK;
        let bdp = self.rate() * rtt.as_secs_f64();
        let extra = if self.gain > GAIN || self.crowded > 0 { EQUALIZER.min(bdp as u64 / 4) } else { 0 };
        (bdp * gain / (1.0 - self.path_loss())) as u64 + extra.max(16 * self.mtu)
    }
    fn set(&mut self, window: u64) {
        self.window = window.clamp(16 * self.mtu, MAX_WINDOW);
    }
    /// Loss that pauses startup until the round shows whether delivery still
    /// grows: measured against the window, so that a few early
    /// reports of a round do not count as much as all of it.
    fn startup_loss(&self) -> bool {
        self.startup_loss_of(&self.round)
    }
    fn startup_loss_of(&self, r: &Round) -> bool {
        let usual = self.losses.iter().copied().fold(0.0, f64::max).min(MAX_PATH_LOSS);
        r.lost > LOSS_SAMPLE * self.mtu && r.lost as f64 > (usual + STARTUP_LOSS) * self.window as f64
    }
    fn heavy_loss(&self, r: &Round) -> bool {
        r.lost > LOSS_SAMPLE * self.mtu && r.loss() > HEAVY_LOSS + self.path_loss()
    }
    /// The same before the round is over: compared with the whole window, since
    /// losses can be reported before the first acknowledgement of the round.
    fn heavy_so_far(&self) -> bool {
        self.heavy_loss(&self.round) && self.round.lost as f64 > HEAVY_LOSS * self.window as f64
    }
    fn end_jump(&mut self, failed: bool) {
        if self.jump.take().is_some() {
            self.memory.end(failed);
        }
    }
    fn end_round(&mut self, now: Instant) {
        let Some((rtt, _)) = self.min_rtt else { return };
        let t = now.saturating_duration_since(self.started);
        if t < rtt.max(SLACK) {
            return;
        }
        let r = std::mem::take(&mut self.round);
        self.started = now;
        if self.jump.is_some_and(|until| now >= until) {
            self.end_jump(false);
        }
        // An idle gap makes the round long and its average meaningless.
        if r.acked == 0 || t > rtt.max(SLACK) * 3 {
            return;
        }
        let rate = r.acked as f64 / t.as_secs_f64();
        let busy = r.busy * 2 > r.acked;
        let overload = r.ecn || self.heavy_loss(&r);
        self.memory.learn((rate * rtt.as_secs_f64()) as u64, now);
        if overload {
            // Older, higher rates no longer describe the path.
            self.rates = [0.0; RATES];
        }
        if busy || overload || rate > self.rate() {
            self.rates[self.next] = rate;
            self.losses[self.next] = r.loss();
            self.next = (self.next + 1) % RATES;
        }
        // Even the fastest packet of the round had to wait.
        let queued = r.rtt.is_some_and(|x| x > rtt.mul_f64(1.25) + SLACK);
        let packets = ((r.lost + r.acked) / self.mtu).max(1) as f64;
        let noise = 3.0 * (self.path_loss().max(r.loss() / 2.0) / packets).sqrt();
        let excess = r.loss() - self.path_loss() - noise;
        let dropping = self.startup_loss_of(&r);
        if overload {
            (self.startup, self.gain, self.phase) = (false, GAIN, 1);
            self.end_jump(!r.ecn);
        } else if !busy {
            return; // the window was not needed, so it was not tested either
        } else if self.startup {
            if rate > self.best * 1.25 && !queued {
                (self.best, self.stalled) = (rate, 0);
                return;
            }
            self.stalled += 1;
            if self.stalled < 3 && !queued && !dropping {
                return;
            }
            (self.startup, self.phase) = (false, 1);
            self.end_jump(false);
        } else {
            if self.phase == 1 {
                self.gain = match (queued, self.crowded) {
                    (true, 0) => (self.gain + 0.5).min(MAX_GAIN),
                    (true, _) => self.gain,
                    (false, _) => GAIN.max(self.gain - 0.25),
                };
                self.crowded = self.crowded.saturating_sub(1);
            }
            // What a round causes is reported in the next one.
            if self.phase == 1 {
                self.probe = if self.rate() > self.before * 1.03 || excess < TRIM_LOSS {
                    (1.0 + (self.probe - 1.0) * 2.0).min(PROBE)
                } else {
                    (1.0 + (self.probe - 1.0) / 2.0).max(MIN_PROBE)
                };
            } else if self.phase > 2 || self.phase == 0 {
                let dropped = excess > TRIM_LOSS && r.lost > 4 * self.mtu;
                if dropped && self.gain > GAIN {
                    // The buffer is full: a larger share would only be loss.
                    (self.gain, self.crowded) = ((self.gain * 0.85).max(GAIN), PATIENCE);
                }
                self.trim = if dropped {
                    (self.trim * (1.0 - excess / 2.0)).max(MIN_TRIM)
                } else {
                    (self.trim + 0.005).min(1.0)
                };
            }
            self.phase = (self.phase + 1) % CYCLE;
            if self.phase == 2 && queued {
                self.phase = CYCLE / 2; // do not wait long to claim the share
            }
            if self.phase == 3 {
                // The path has become faster: probe on, then double again.
                self.grown = if !queued && self.rate() > self.before * 1.12 { self.grown + 1 } else { 0 };
                if self.grown > 0 {
                    self.phase = 0;
                }
                if self.grown > 2 {
                    (self.startup, self.best, self.stalled, self.grown) = (true, 0.0, 0, 0);
                }
            }
            if self.phase == 0 {
                self.before = self.rate();
            }
        }
        let gain = match self.phase {
            0 => self.gain * self.trim * self.probe,
            1 => DRAIN,
            _ => self.gain * self.trim,
        };
        self.set(self.model(gain));
    }
    fn acked(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool) {
        let rtt = now.saturating_duration_since(sent);
        if self.min_rtt.is_none_or(|(r, at)| rtt <= r || now.saturating_duration_since(at) > MIN_RTT_AGE) {
            self.min_rtt = Some((rtt, now));
        }
        self.recent = (self.recent.0.min(rtt), self.recent.1 + 1);
        if self.recent.1 == RTT_SAMPLES {
            let base = self.min_rtt.map_or(rtt, |r| r.0);
            self.queue = self.recent.0 > base.mul_f64(1.125) + SLACK;
            self.recent = (Duration::MAX, 0);
        }
        self.round.rtt = Some(self.round.rtt.map_or(rtt, |r| r.min(rtt)));
        self.round.acked += bytes;
        if !app_limited {
            self.round.busy += bytes;
            if self.startup && !self.queue && !self.startup_loss() {
                self.set(self.window + bytes);
            }
        }
        self.end_round(now);
    }
}
impl Controller for Lane {
    fn on_sent(&mut self, now: Instant, bytes: u64, _last_packet: u64) {
        self.end_round(now);
        self.round.sent += bytes;
        // Only a lane that is really using up its window asks for more.
        if self.round.sent > self.window / 2
            && self.jump.is_none()
            && let Some((rtt, _)) = self.min_rtt
            && let Some(w) = self.memory.grant(self.window, now, rtt)
        {
            self.set(w);
            (self.startup, self.best, self.stalled) = (true, 0.0, 0);
            self.jump = Some(now + rtt * JUMP_ROUNDS);
        }
    }
    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, _rtt: &RttEstimator) {
        self.acked(now, sent, bytes, app_limited);
    }
    fn on_congestion_event(&mut self, now: Instant, _sent: Instant, persistent: bool, lost: u64) {
        self.round.lost += lost;
        self.round.ecn |= lost == 0;
        // Startup overshoots by up to a factor of two: undo that at once, long
        // before the round ends.
        if self.startup && self.heavy_so_far() {
            (self.startup, self.gain, self.phase) = (false, GAIN, 1);
            self.set(self.window / 2);
            self.end_jump(true);
        }
        if persistent {
            self.end_jump(true);
            *self = Self { min_rtt: self.min_rtt, ..Self::new(self.memory.clone(), now, self.mtu as u16) };
        }
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu.into();
        self.set(self.window);
    }
    fn window(&self) -> u64 {
        self.window
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        // A clone (path migration) must not release the original's lease.
        Box::new(Self { jump: None, ..self.clone() })
    }
    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const RTT: Duration = Duration::from_millis(100);
    const PKT: u64 = 1400;

    /// A bottleneck of `cap` bytes per RTT with `buf` bytes of tail-drop buffer
    /// and random loss, advanced in steps of one RTT with user data always waiting.
    struct Sim {
        lane: Lane,
        now: Instant,
        cap: u64,
        buf: u64,
        loss: f64,
    }
    impl Sim {
        fn new(memory: &Arc<Memory>, cap: u64, buf: u64, loss: f64) -> Self {
            let now = Instant::now();
            Self { lane: Lane::new(memory.clone(), now, PKT as u16), now, cap, buf, loss }
        }
        /// Returns (sent, lost) bytes.
        fn rtt(&mut self) -> (u64, u64) {
            let w = self.lane.window();
            let sent_at = self.now;
            (0..w / PKT).for_each(|n| self.lane.on_sent(sent_at, PKT, n));
            let arrived = (w as f64 * (1.0 - self.loss)) as u64;
            let through = arrived.min(self.cap + self.buf);
            let queue = through.saturating_sub(self.cap);
            let first = RTT + RTT.mul_f64(queue as f64 / self.cap as f64 / 2.0);
            let took = RTT + RTT.mul_f64(queue as f64 / self.cap as f64);
            self.lane.acked(sent_at + first, sent_at, through / 2, false);
            if w > through {
                self.lane.on_congestion_event(sent_at + took, sent_at, false, w - through);
            }
            self.now += took;
            self.lane.acked(self.now, sent_at, through / 2, false);
            (w, w - through)
        }
        fn run(&mut self, n: usize) -> (u64, u64) {
            (0..n).map(|_| self.rtt()).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
        }
    }

    #[test]
    fn fills_the_path_without_flooding_shallow_buffers() {
        for buf in [0, 100_000, 4_000_000] {
            let mut s = Sim::new(&Arc::default(), 4_000_000, buf, 0.0);
            s.run(20);
            let (sent, lost) = s.run(80);
            assert!((sent - lost) as f64 > 0.9 * 80.0 * 4e6, "buffer {buf}: delivered {}", sent - lost);
            assert!((lost as f64) < 0.08 * sent as f64, "buffer {buf}: lost {lost} of {sent}");
        }
    }
    #[test]
    fn random_loss_does_not_collapse_the_window() {
        let mut s = Sim::new(&Arc::default(), 4_000_000, 1_000_000, 0.1);
        s.run(30);
        let (sent, lost) = s.run(80);
        assert!((sent - lost) as f64 > 0.85 * 80.0 * 4e6, "delivered {}", sent - lost);
    }
    #[test]
    fn follows_a_capacity_drop() {
        let mut s = Sim::new(&Arc::default(), 4_000_000, 200_000, 0.0);
        s.run(30);
        s.cap = 1_000_000;
        s.run(20);
        let (sent, lost) = s.run(40);
        assert!((lost as f64) < 0.12 * sent as f64, "lost {lost} of {sent}");
    }
    #[test]
    fn a_cold_lane_jumps_to_half_of_the_proven_window_once_it_needs_it() {
        let m = Arc::<Memory>::default();
        Sim::new(&m, 4_000_000, 1_000_000, 0.0).run(30);
        let (mut a, mut b) = (Sim::new(&m, 4_000_000, 1_000_000, 0.0), Sim::new(&m, 4_000_000, 1_000_000, 0.0));
        a.lane.min_rtt = Some((RTT, a.now));
        b.lane.min_rtt = Some((RTT, b.now));
        a.lane.on_sent(a.now, 50_000, 0);
        assert_eq!(a.lane.window(), INITIAL_WINDOW, "a trickle needs no jump");
        a.lane.on_sent(a.now, 100_000, 1);
        assert!((1_500_000..2_500_000).contains(&a.lane.window()), "{}", a.lane.window());
        b.lane.on_sent(b.now, 150_000, 0);
        assert_eq!(b.lane.window(), INITIAL_WINDOW, "one lane at a time");
        b.lane.on_sent(a.now + RTT * 5, 150_000, 1);
        b.lane.on_sent(a.now + RTT * 5, 150_000, 2);
        assert!(b.lane.window() > INITIAL_WINDOW, "an unconfirmed jump does not block others");
    }
    #[test]
    fn heavy_loss_withdraws_a_jump() {
        let (m, t) = (Arc::<Memory>::default(), Instant::now());
        m.learn(4_000_000, t);
        let mut a = Lane::new(m.clone(), t, PKT as u16);
        a.min_rtt = Some((RTT, t));
        a.on_sent(t, 200_000, 0);
        assert_eq!(a.window(), 2_000_000);
        a.acked(t + RTT / 2, t, 10_000, true);
        a.on_congestion_event(t + RTT / 2, t, false, 500_000);
        assert!(a.window() <= 1_100_000 && a.jump.is_none());
        assert_eq!(m.grant(0, t, RTT), Some(1_000_000), "the memory is halved as well");
    }
    #[test]
    fn knowledge_expires_and_is_bounded() {
        let (m, t) = (Arc::<Memory>::default(), Instant::now());
        m.learn(u64::MAX, t);
        assert_eq!(m.grant(0, t, RTT), Some(MAX_WINDOW / 2));
        m.end(false);
        assert_eq!(m.grant(0, t + LIFETIME, RTT), None);
        m.learn(1000, t + LIFETIME);
        assert_eq!(m.grant(0, t + LIFETIME, RTT), Some(500));
    }
}
