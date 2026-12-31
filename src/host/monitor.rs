//! The thorough check of a tunnel: 100 echo requests to the inner address of the peer, five
//! minutes after the server has started and then every ten minutes. Off unless asked for.
use crate::ping::Pinger;
use serde::Serialize;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

const FIRST: u64 = 300;
const EVERY: u64 = 600;
pub const COUNT: u32 = 100;

pub fn enabled(state: &Path) -> bool {
    state.join("monitor").exists()
}
pub fn enable(state: &Path, on: bool) -> Result<(), String> {
    let p = state.join("monitor");
    if on {
        return crate::config::write(&p, "on\n");
    }
    match std::fs::remove_file(&p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{}: {e}", p.display())),
        _ => Ok(()),
    }
}

/// When to check, in seconds since the server has started.
#[derive(Debug, Default)]
pub struct Schedule {
    last: Option<u64>,
    busy: bool,
}
impl Schedule {
    /// Is a check due? If so, it counts as running until `done`.
    pub fn due(&mut self, uptime: u64) -> bool {
        let time = self.last.map_or(uptime >= FIRST, |l| uptime >= l + EVERY);
        if !time || self.busy {
            return false;
        }
        (self.last, self.busy) = (Some(uptime), true);
        true
    }
    pub fn done(&mut self) {
        self.busy = false;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Report {
    pub at: u64,
    pub sent: u32,
    pub received: u32,
    /// `None` = nothing could be sent, which says nothing about the path.
    pub loss_percent: Option<f64>,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    /// Standard deviation, as `ping` calls it.
    pub mdev_ms: Option<f64>,
    pub error: Option<String>,
}
/// `failed`: requests that did not leave this server, and why.
pub fn report(ms: &[f64], sent: u32, failed: Option<String>) -> Report {
    let n = ms.len() as f64;
    let avg = (!ms.is_empty()).then(|| ms.iter().sum::<f64>() / n);
    let mdev = avg.map(|a| (ms.iter().map(|x| (x - a) * (x - a)).sum::<f64>() / n).sqrt());
    Report {
        at: crate::status::now(),
        sent,
        received: ms.len() as u32,
        loss_percent: (sent > 0).then(|| 100.0 * f64::from(sent - ms.len() as u32) / f64::from(sent)),
        min_ms: ms.iter().copied().reduce(f64::min),
        avg_ms: avg,
        max_ms: ms.iter().copied().reduce(f64::max),
        mdev_ms: mdev,
        error: failed,
    }
}

pub async fn ping(peer: IpAddr, own: IpAddr, device: &str, count: u32) -> Report {
    let mut p = match Pinger::new(peer, Some(own), Some(device)) {
        Ok(p) => p,
        Err(e) => return report(&[], 0, Some(format!("the check could not run: {e}"))),
    };
    let (mut ms, mut sent, mut failed) = (Vec::new(), 0, None);
    for i in 0..count {
        if i > 0 {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        match p.try_ping(Duration::from_secs(1)).await {
            Ok(r) => {
                sent += 1;
                ms.extend(r.map(|d| d.as_secs_f64() * 1000.0));
            }
            Err(e) => failed = Some(format!("not all requests could be sent: {e}")),
        }
    }
    report(&ms, sent, failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn two_hours_on_a_simulated_clock() {
        let (mut s, mut at) = (Schedule::default(), vec![]);
        for t in 0..7200 {
            if s.due(t) {
                at.push(t);
                s.done();
            }
        }
        assert_eq!(at[..3], [300, 900, 1500]);
        assert_eq!(at.len(), 12);
        // One that takes too long is not joined by a second one.
        let mut s = Schedule::default();
        assert!(s.due(5000), "an engine that starts late checks at once");
        assert!(!s.due(5601) && !s.due(9000));
        s.done();
        assert!(s.due(9001) && !s.due(9002));
    }
    #[test]
    fn numbers_as_ping_has_them() {
        let r = report(&[10.0, 20.0, 30.0], 4, None);
        assert_eq!((r.loss_percent, r.avg_ms, r.min_ms, r.max_ms), (Some(25.0), Some(20.0), Some(10.0), Some(30.0)));
        assert!((r.mdev_ms.unwrap() - 8.165).abs() < 0.001);
        let r = report(&[], 0, Some("x".into()));
        assert!(r.loss_percent.is_none(), "nothing sent is not 100 % loss");
        assert_eq!(report(&[], 5, None).loss_percent, Some(100.0));
    }
    #[tokio::test]
    async fn a_check_that_cannot_run() {
        let r = ping([192, 0, 2, 1].into(), [192, 0, 2, 9].into(), "nosuch0", 3).await;
        assert!(r.error.is_some() && r.loss_percent.is_none(), "{r:?}");
    }
}
