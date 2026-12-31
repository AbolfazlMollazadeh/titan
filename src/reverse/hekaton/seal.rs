//! Protection of express-lane datagrams: AES-256-GCM with keys from the TLS 1.3
//! exporter of the control link, a key change every 2^22 packets, and a replay window.
//!
//! Packet: tag u32 | number u64 | sealed body. Tag and number are authenticated too.
//! Both ends derive one secret per direction, so no key is ever used by two senders,
//! and the packet number is never reused under a key.
use aws_lc_rs::{aead, hkdf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{PoisonError, RwLock};

pub const HEAD: usize = 12;
pub const OVERHEAD: usize = HEAD + 16;
/// AES-GCM should not protect more than 2^23 packets of this size with one key
/// (RFC 9001, B.1); half of that leaves a margin.
const PHASE: u32 = 22;
/// Packets that may overtake each other. Older ones count as replayed.
const WINDOW: u64 = 1 << 14;
const LABEL: &[u8] = b"EXPORTER-titan-hekaton-lane-v1";

/// Secrets of one session, from its control link.
pub struct Secrets {
    pub tag: u32,
    to_server: [u8; 32],
    to_client: [u8; 32],
}
impl Secrets {
    /// `export(label, context)` is the exporter of the TLS connection.
    pub fn new(export: impl Fn(&[u8], &[u8]) -> Result<[u8; 32], String>) -> Result<Self, String> {
        let t = export(LABEL, b"tag")?;
        Ok(Self {
            tag: u32::from_be_bytes([t[0], t[1], t[2], t[3]]),
            to_server: export(LABEL, b"to server")?,
            to_client: export(LABEL, b"to client")?,
        })
    }
    pub fn pair(&self, server: bool) -> (Sealer, Opener) {
        let (tx, rx) = if server { (&self.to_client, &self.to_server) } else { (&self.to_server, &self.to_client) };
        (Sealer::new(self.tag, tx), Opener::new(self.tag, rx))
    }
}

/// The key of one phase and what the next one is made of.
struct Phase {
    key: aead::LessSafeKey,
    next: [u8; 32],
}
impl Phase {
    fn new(secret: &[u8; 32]) -> Self {
        // The secret is uniformly random, so HKDF-Expand alone is the right step.
        let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, secret);
        let expand = |label: &[u8]| {
            let mut out = [0u8; 32];
            prk.expand(&[label], hkdf::HKDF_SHA256)
                .and_then(|o| o.fill(&mut out))
                .expect("32 bytes are a valid HKDF length");
            out
        };
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, &expand(b"titan hekaton key")).expect("key length");
        Self { key: aead::LessSafeKey::new(key), next: expand(b"titan hekaton next") }
    }
    fn follow(&self) -> Self {
        Self::new(&self.next)
    }
}

fn nonce(number: u64) -> aead::Nonce {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&number.to_be_bytes());
    aead::Nonce::assume_unique_for_key(n)
}

pub struct Sealer {
    tag: u32,
    number: AtomicU64,
    /// Number of the present phase, its key, and the one before for late callers.
    keys: RwLock<(u64, Phase, Option<Phase>)>,
}
impl Sealer {
    fn new(tag: u32, secret: &[u8; 32]) -> Self {
        Self { tag, number: AtomicU64::new(1), keys: RwLock::new((0, Phase::new(secret), None)) }
    }
    /// `None` only if the key change could not be followed; the packet then counts as lost.
    pub fn seal(&self, body: &[&[u8]]) -> Option<Vec<u8>> {
        let number = self.number.fetch_add(1, Relaxed);
        let phase = number >> PHASE;
        let mut p = Vec::with_capacity(OVERHEAD + body.iter().map(|b| b.len()).sum::<usize>());
        p.extend_from_slice(&self.tag.to_be_bytes());
        p.extend_from_slice(&number.to_be_bytes());
        body.iter().for_each(|b| p.extend_from_slice(b));
        if self.keys.read().unwrap_or_else(PoisonError::into_inner).0 < phase {
            let mut k = self.keys.write().unwrap_or_else(PoisonError::into_inner);
            while k.0 < phase {
                let next = k.1.follow();
                let old = std::mem::replace(&mut k.1, next);
                k.2 = Some(old);
                k.0 += 1;
            }
        }
        let k = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        let key = if k.0 == phase { &k.1.key } else { &k.2.as_ref().filter(|_| k.0 == phase + 1)?.key };
        let (head, body) = p.split_at_mut(HEAD);
        let tag = key.seal_in_place_separate_tag(nonce(number), aead::Aad::from(&*head), body).ok()?;
        p.extend_from_slice(tag.as_ref());
        Some(p)
    }
    pub fn sent(&self) -> u64 {
        self.number.load(Relaxed) - 1
    }
}

pub struct Opener {
    tag: u32,
    phase: u64,
    keys: [Option<Phase>; 3], // before, present, next
    /// Highest number accepted, and which of the numbers below it have been seen.
    pub top: u64,
    seen: Box<[u64; (WINDOW / 64) as usize]>,
    pub accepted: u64,
}
impl Opener {
    fn new(tag: u32, secret: &[u8; 32]) -> Self {
        let now = Phase::new(secret);
        let next = now.follow();
        Self { tag, phase: 0, keys: [None, Some(now), Some(next)], top: 0, seen: Box::new([0; _]), accepted: 0 }
    }
    fn slot(number: u64) -> (usize, u64) {
        ((number % WINDOW / 64) as usize, 1 << (number % 64))
    }
    /// Decrypt in place. Returns the packet number and the body, or nothing for
    /// anything that is damaged, forged, replayed, or too old.
    pub fn open<'a>(&mut self, p: &'a mut [u8]) -> Option<(u64, &'a mut [u8])> {
        if p.len() <= OVERHEAD || p[..4] != self.tag.to_be_bytes() {
            return None;
        }
        let (head, body) = p.split_at_mut(HEAD);
        let number = u64::from_be_bytes(head[4..].try_into().ok()?);
        let (i, bit) = Self::slot(number);
        if number == 0 || number.saturating_add(WINDOW) <= self.top || number <= self.top && self.seen[i] & bit != 0 {
            return None;
        }
        // Only the neighbours of the present phase are known, so a forged number
        // cannot make this end derive keys.
        let which = ((number >> PHASE) + 1).checked_sub(self.phase)?;
        let key = self.keys.get(usize::try_from(which).ok()?)?.as_ref()?;
        let body = key.key.open_in_place(nonce(number), aead::Aad::from(&*head), body).ok()?;
        // Authentic from here on.
        if which == 2 {
            let [_, now, next] = std::mem::take(&mut self.keys);
            let after = next.as_ref().map(Phase::follow);
            self.keys = [now, next, after];
            self.phase += 1;
        }
        if number > self.top {
            if number - self.top >= WINDOW {
                self.seen.fill(0);
            } else {
                for n in self.top + 1..number {
                    let (i, bit) = Self::slot(n);
                    self.seen[i] &= !bit;
                }
            }
            self.top = number;
        }
        self.seen[i] |= bit;
        self.accepted += 1;
        Some((number, body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn secrets(s: u8) -> Secrets {
        Secrets::new(|_, c| Ok([s ^ c[c.len() - 1]; 32])).unwrap()
    }
    fn pair() -> (Sealer, Opener) {
        (secrets(1).pair(true).0, secrets(1).pair(false).1)
    }
    #[test]
    fn a_packet_is_accepted_once() {
        let (tx, mut rx) = pair();
        let p = tx.seal(&[b"he", b"llo"]).unwrap();
        assert_eq!(rx.open(&mut p.clone()).unwrap().1, b"hello");
        assert!(rx.open(&mut p.clone()).is_none());
    }
    #[test]
    fn reordering_is_fine_within_the_window_only() {
        let (tx, mut rx) = pair();
        let all: Vec<_> = (0..WINDOW + 10).map(|_| tx.seal(&[b"x"]).unwrap()).collect();
        assert!(rx.open(&mut all[100].clone()).is_some());
        assert!(rx.open(&mut all[3].clone()).is_some());
        assert!(rx.open(&mut all[3].clone()).is_none());
        assert!(rx.open(&mut all.last().unwrap().clone()).is_some());
        assert!(rx.open(&mut all[5].clone()).is_none(), "older than the window");
        for p in &all[10..all.len() - 1] {
            assert!(rx.open(&mut p.clone()).is_some() != std::ptr::eq(p, &all[100]));
        }
        assert!(all[10..].iter().all(|p| rx.open(&mut p.clone()).is_none()));
    }
    #[test]
    fn every_changed_bit_is_noticed() {
        let (tx, mut rx) = pair();
        let p = tx.seal(&[b"some bytes"]).unwrap();
        for i in 0..p.len() * 8 {
            let mut q = p.clone();
            q[i / 8] ^= 1 << (i % 8);
            assert!(rx.open(&mut q).is_none(), "bit {i}");
        }
        for n in 0..p.len() {
            assert!(rx.open(&mut p[..n].to_vec()).is_none());
        }
        assert!(rx.open(&mut p.clone()).is_some());
    }
    #[test]
    fn sessions_and_directions_are_separate() {
        let (a, b) = (secrets(1), secrets(2));
        let p = a.pair(true).0.seal(&[b"x"]).unwrap();
        assert!(a.pair(true).1.open(&mut p.clone()).is_none(), "own packet reflected");
        assert!(b.pair(false).1.open(&mut p.clone()).is_none(), "other session");
        let mut q = p.clone();
        q[..4].copy_from_slice(&b.tag.to_be_bytes());
        assert!(b.pair(false).1.open(&mut q).is_none());
        assert!(a.pair(false).1.open(&mut p.clone()).is_some());
    }
    #[test]
    fn keys_change_on_both_sides() {
        let (tx, mut rx) = pair();
        for phase in 0..4u64 {
            tx.number.store((phase << PHASE) + 7, Relaxed);
            let late = tx.seal(&[b"late"]).unwrap();
            assert_eq!(rx.open(&mut tx.seal(&[b"a"]).unwrap()).unwrap().1, b"a");
            tx.number.store(((phase + 1) << PHASE) - 1, Relaxed);
            let last = tx.seal(&[b"last"]).unwrap();
            let first = tx.seal(&[b"first"]).unwrap();
            assert_eq!(rx.open(&mut first.clone()).unwrap().1, b"first");
            assert_eq!(rx.open(&mut last.clone()).unwrap().1, b"last");
            assert!(rx.open(&mut late.clone()).is_none(), "outside the window");
        }
        // A jump over a whole phase cannot be followed, and must not be.
        tx.number.store(9 << PHASE, Relaxed);
        assert!(rx.open(&mut tx.seal(&[b"x"]).unwrap()).is_none());
    }
}
