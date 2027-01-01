//! Who the other end is, and the keys of a session.
//!
//! The handshake is Noise (IKpsk2, X25519, AES-256-GCM, SHA-256) from the `snow` library:
//! both ends know the other's public key beforehand and share a secret of the pairing
//! code. Data keys come from its result through HKDF. Packets carry their number; the
//! number is the nonce and the protection against replays. A new handshake every few
//! minutes gives new keys, so that an old recording cannot be opened later.
use crate::config::Keys;
use crate::options::{Algorithm, Vip};
use crate::pki;
use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::{hkdf, hmac, pbkdf2};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const PATTERN: &str = "Noise_IKpsk2_25519_AESGCM_SHA256";
const PROLOGUE: &[u8] = b"titan ip tunnel 1";
const VIP: &[u8] = b"titan vip tunnel 1";
/// Kind, worker, two spare bytes, receiver's session, number.
pub const HEAD: usize = 16;
pub const TAG: usize = 16;
pub const HELLO: u8 = 1;
pub const REPLY: u8 = 2;
pub const LOST: u8 = 3;
pub const DATA: u8 = 4;
/// Repairs lost packets of its lane, see `fec`. Only for an end that has said it knows them.
pub const PARITY: u8 = 5;
/// Says what arrived on each path of FUSION. In a lane of its own, the last one.
pub const PROBE: u8 = 6;
const MAC: usize = 16;
/// Most sending workers of one end.
pub const LANES: usize = 128;
/// In the number of lanes: this end can repair packets.
const REPAIRS: u8 = 0x80;
/// A key is not used for longer than this, whatever happens.
pub const EXPIRE: Duration = Duration::from_secs(600);
/// AES-GCM stays far below its limits.
const MOST: u64 = 1 << 36;

/// Time between two handshakes.
pub fn renew() -> Duration {
    static T: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *T.get_or_init(|| {
        // For tests, which cannot wait for minutes.
        let s = std::env::var("TITAN_RENEW_SECS").ok().and_then(|s| s.parse().ok()).filter(|s| (2..=180).contains(s));
        Duration::from_secs(s.unwrap_or(180))
    })
}

/// What each end tells the other, sealed by the handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offer {
    /// `b'U'` or `b'E'`: both ends must run the same method.
    pub method: u8,
    pub lanes: u8,
    /// Understands parity packets and what a header says about loss.
    pub repairs: bool,
    pub mtu: u16,
    /// ESP: the number of the association that leads to this end.
    pub spi: u32,
    /// Milliseconds since 1970: an old message is not taken again.
    pub time: u64,
}
impl Offer {
    fn pack(self) -> [u8; 17] {
        let mut b = [1u8; 17];
        // An older version reads this as a number of lanes, and does nothing with it.
        (b[1], b[2]) = (self.method, if self.repairs { self.lanes.min(127) | REPAIRS } else { self.lanes.min(127) });
        b[3..5].copy_from_slice(&self.mtu.to_be_bytes());
        b[5..9].copy_from_slice(&self.spi.to_be_bytes());
        b[9..].copy_from_slice(&self.time.to_be_bytes());
        b
    }
    fn unpack(b: &[u8]) -> Result<Self, String> {
        let b: &[u8; 17] = b.try_into().map_err(|_| "the other end runs an unknown version of this method")?;
        if b[0] != 1 {
            return Err(format!("the other end runs version {} of this method, this one version 1", b[0]));
        }
        let mut time = [0; 8];
        time.copy_from_slice(&b[9..]);
        Ok(Self {
            method: b[1],
            lanes: (b[2] & !REPAIRS).max(1),
            repairs: b[2] & REPAIRS != 0,
            mtu: u16::from_be_bytes([b[3], b[4]]),
            spi: u32::from_be_bytes([b[5], b[6], b[7], b[8]]),
            time: u64::from_be_bytes(time),
        })
    }
}

fn expand(secret: &[u8], label: &[u8], out: &mut [u8]) -> Result<(), String> {
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, PROLOGUE).extract(secret);
    let r = prk.expand(&[label], Len(out.len())).and_then(|o| o.fill(out));
    r.map_err(|_| "key derivation failed".into())
}

/// How data packets are protected. Both ends must be set to the same.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cipher {
    pub algorithm: Algorithm,
    /// Not encrypted. The check value stays: GMAC, or Poly1305 with an empty message.
    pub open: bool,
}
impl Cipher {
    /// Told to the other end, so that a difference has a name.
    pub fn code(self) -> u32 {
        self.algorithm as u32 | u32::from(self.open) << 8
    }
    pub fn describe(code: u32) -> String {
        let a = Algorithm::ALL.get((code & 0xff) as usize).map_or("another cipher", |a| a.1);
        if code >> 8 == 0 { a.into() } else { format!("encryption off ({a} for the check value)") }
    }
    fn key(self, raw: &[u8]) -> Result<LessSafeKey, String> {
        // Keys of different kinds never are the same.
        let (alg, len, label): (_, usize, &[u8]) = match (self.algorithm, self.open) {
            (Algorithm::Aes256, false) => (&AES_256_GCM, 32, b"data"),
            (Algorithm::Aes256, true) => (&AES_256_GCM, 32, b"check aes256"),
            (Algorithm::ChaCha20, false) => (&CHACHA20_POLY1305, 32, b"data chacha20"),
            (Algorithm::ChaCha20, true) => (&CHACHA20_POLY1305, 32, b"check chacha20"),
            (Algorithm::Aes128, false) => (&AES_128_GCM, 16, b"data aes128"),
            (Algorithm::Aes128, true) => (&AES_128_GCM, 16, b"check aes128"),
        };
        let mut k = [0; 32];
        expand(raw, label, &mut k[..len])?;
        UnboundKey::new(alg, &k[..len]).map(LessSafeKey::new).map_err(|_| "invalid key".to_string())
    }
}

/// Keys of one direction.
pub struct Raw(pub [u8; 32]);
impl Raw {
    /// Key and salt of an ESP association (RFC 4106: the salt follows the key).
    pub fn esp(&self) -> Result<[u8; 36], String> {
        let mut k = [0; 36];
        expand(&self.0, b"esp", &mut k)?;
        Ok(k)
    }
}

/// Numbers that arrived, so that none is taken twice.
#[derive(Default)]
struct Window {
    top: u64,
    /// How many arrived by themselves.
    got: u64,
    bits: [u64; 32],
}
impl Window {
    const SIZE: u64 = 32 * 64;
    fn fresh(&mut self, n: u64) -> bool {
        // 0 is never sent.
        if n == 0 || n + Self::SIZE <= self.top {
            return false;
        }
        let place = |n: u64| ((n / 64 % 32) as usize, 1u64 << (n % 64));
        if n > self.top {
            // Forget the words that the window has moved over.
            let (from, to) = (self.top / 64, n / 64);
            for w in (from + 1..=to).take(32) {
                self.bits[(w % 32) as usize] = 0;
            }
            if to - from > 32 {
                self.bits = [0; 32];
            }
            self.top = n;
        } else if n / 64 + 32 <= self.top / 64 {
            return false;
        }
        let (w, b) = place(n);
        let new = self.bits[w] & b == 0;
        self.bits[w] |= b;
        new
    }
}

pub struct Session {
    /// How the other end addresses this session, and how it wants to be addressed.
    pub local: u32,
    pub remote: u32,
    pub born: Instant,
    pub peer: Offer,
    pub out: Raw,
    pub back: Raw,
    /// The other end has used it: it is safe to send with it.
    pub confirmed: AtomicBool,
    cipher: Cipher,
    seal: LessSafeKey,
    open: LessSafeKey,
    sent: Vec<AtomicU64>,
    /// Data packets, and behind them the parity packets, which have numbers of their own.
    seen: Vec<Mutex<Window>>,
}
fn nonce(lane: u8, n: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[0] = lane;
    b[4..].copy_from_slice(&n.to_be_bytes());
    Nonce::assume_unique_for_key(b)
}
impl Session {
    fn new(
        cipher: Cipher,
        (local, remote): (u32, u32),
        out: [u8; 32],
        back: [u8; 32],
        peer: Offer,
        sure: bool,
    ) -> Result<Self, String> {
        Ok(Self {
            local,
            remote,
            born: Instant::now(),
            peer,
            cipher,
            seal: cipher.key(&out)?,
            open: cipher.key(&back)?,
            out: Raw(out),
            back: Raw(back),
            confirmed: AtomicBool::new(sure),
            sent: (0..LANES).map(|_| AtomicU64::new(0)).collect(),
            seen: (0..2 * LANES).map(|_| Mutex::default()).collect(),
        })
    }
    /// Seal `buf[HEAD..HEAD + n]` in place; the packet is `HEAD + n + TAG` long.
    pub fn seal(&self, lane: u8, note: [u8; 2], buf: &mut [u8], n: usize) -> bool {
        self.number(lane).is_some_and(|k| self.seal_as(DATA, lane, k, note, buf, n))
    }
    /// The number of the next packet of a lane. No number is given twice.
    pub fn number(&self, lane: u8) -> Option<u64> {
        // Only this lane counts here; the order of the load and the store does not matter.
        let k = self.sent[usize::from(lane)].fetch_add(1, Relaxed) + 1;
        (k <= MOST).then_some(k)
    }
    /// Parity packet `k`; `note`: how many packets and parity packets its group has. The first number of the
    /// group is part of `k`, so that it is new for each of them.
    pub fn seal_parity(&self, lane: u8, k: u64, note: [u8; 2], buf: &mut [u8], n: usize) -> bool {
        self.seal_as(PARITY, lane | LANES as u8, k, note, buf, n)
    }
    /// `note`: what this end misses, and whether the packet belongs to a group.
    pub fn seal_as(&self, kind: u8, lane: u8, k: u64, note: [u8; 2], buf: &mut [u8], n: usize) -> bool {
        let (head, body) = buf[..HEAD + n + TAG].split_at_mut(HEAD);
        head[..4].copy_from_slice(&[kind, lane, note[0], note[1]]);
        head[4..8].copy_from_slice(&self.remote.to_be_bytes());
        head[8..].copy_from_slice(&k.to_be_bytes());
        if self.cipher.open {
            let (whole, tag) = buf[..HEAD + n + TAG].split_at_mut(HEAD + n);
            let t = self.seal.seal_in_place_separate_tag(nonce(lane, k), Aad::from(&*whole), &mut []);
            return t.map(|t| tag.copy_from_slice(t.as_ref())).is_ok();
        }
        let (body, tag) = body.split_at_mut(n);
        match self.seal.seal_in_place_separate_tag(nonce(lane, k), Aad::from(&*head), body) {
            Ok(t) => {
                tag.copy_from_slice(t.as_ref());
                true
            }
            Err(_) => false,
        }
    }
    /// Open a data packet in place; the length of what is behind its header.
    pub fn open(&self, p: &mut [u8]) -> Option<usize> {
        let (head, body) = p.split_at_mut_checked(HEAD)?;
        let lane = head[1];
        let window = self.seen.get(usize::from(lane)).filter(|_| (head[0] == PARITY) == (lane >= LANES as u8))?;
        let n = u64::from_be_bytes(std::array::from_fn(|i| head[8 + i]));
        let len = if self.cipher.open {
            let len = body.len().checked_sub(TAG)?;
            let (whole, tag) = p.split_at_mut(HEAD + len);
            self.open.open_in_place(nonce(lane, n), Aad::from(&*whole), tag).ok()?;
            len
        } else {
            self.open.open_in_place(nonce(lane, n), Aad::from(&*head), body).ok()?.len()
        };
        // Only numbers of packets that were proven to be genuine move the window.
        let mut w = window.lock().unwrap_or_else(PoisonError::into_inner);
        let new = w.fresh(n);
        w.got += u64::from(new);
        new.then_some(len)
    }
    /// A packet was made again. `false`: it had arrived after all; from now on it is not taken.
    pub fn repaired(&self, lane: u8, n: u64) -> bool {
        self.seen[usize::from(lane)].lock().unwrap_or_else(PoisonError::into_inner).fresh(n)
    }
    /// Data packets the other end has sent, and those that arrived.
    pub fn tally(&self) -> (u64, u64) {
        self.seen[..LANES - 1].iter().fold((0, 0), |(a, b), w| {
            let w = w.lock().unwrap_or_else(PoisonError::into_inner);
            (a + w.top, b + w.got)
        })
    }
    pub fn old(&self) -> bool {
        self.born.elapsed() > EXPIRE
    }
}

/// The long-term secrets of one end.
pub struct Identity {
    private: Vec<u8>,
    peer: Vec<u8>,
    psk: [u8; 32],
    mac: hmac::Key,
    prologue: &'static [u8],
    pub cipher: Cipher,
}
impl Identity {
    pub fn new(k: &Keys) -> Result<Self, String> {
        Self::with(k, PROLOGUE, Cipher::default(), None)
    }
    /// Of a VIP tunnel. A secret of the administrator is added to that of the pairing, never
    /// put in its place: a weak one takes nothing away.
    pub fn vip(k: &Keys, v: &Vip) -> Result<Self, String> {
        let extra = v.psk.as_ref().map(|p| {
            let mut d = [0u8; 32];
            let n = std::num::NonZeroU32::new(v.kdf_iterations).unwrap_or(std::num::NonZeroU32::MIN);
            pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, n, VIP, p.0.as_bytes(), &mut d);
            d
        });
        Self::with(k, VIP, Cipher { algorithm: v.algorithm, open: !v.enable_encryption }, extra)
    }
    fn with(k: &Keys, prologue: &'static [u8], cipher: Cipher, extra: Option<[u8; 32]>) -> Result<Self, String> {
        let (private, peer) = (pki::decode(&k.private.0)?, pki::decode(&k.peer)?);
        let mut psk: [u8; 32] = pki::decode(&k.psk.0)?.try_into().map_err(|_| "invalid tunnel key")?;
        if let Some(x) = extra {
            expand(&[psk, x].concat(), b"both secrets", &mut psk)?;
        }
        if private.len() != 32 || peer.len() != 32 {
            return Err("invalid tunnel key".into());
        }
        let mut m = [0; 32];
        expand(&psk, b"knock", &mut m)?;
        Ok(Self { private, peer, psk, mac: hmac::Key::new(hmac::HMAC_SHA256, &m), prologue, cipher })
    }
    fn noise(&self, first: bool) -> Result<snow::HandshakeState, String> {
        let e = |e: snow::Error| format!("handshake: {e}");
        let b = snow::Builder::new(PATTERN.parse().map_err(e)?);
        let b = b
            .local_private_key(&self.private)
            .and_then(|b| b.psk(2, &self.psk))
            .and_then(|b| b.prologue(self.prologue));
        let b = b.map_err(e)?;
        if first { b.remote_public_key(&self.peer).and_then(|b| b.build_initiator()) } else { b.build_responder() }
            .map_err(e)
    }
    fn sign(&self, mut m: Vec<u8>) -> Vec<u8> {
        let t = hmac::sign(&self.mac, &m);
        m.extend(&t.as_ref()[..MAC]);
        m
    }
    /// Tells a client that its session is not known here.
    pub fn lost(&self, id: &[u8]) -> Vec<u8> {
        self.sign([&[LOST, 0, 0, 0], id].concat())
    }
    /// Cheap to check, and nobody without the pairing code can make it: strangers get no
    /// answer and cost next to nothing.
    pub fn known<'a>(&self, m: &'a [u8]) -> Option<&'a [u8]> {
        let (body, t) = m.split_at_checked(m.len().checked_sub(MAC)?)?;
        let want = hmac::sign(&self.mac, body);
        aws_lc_rs::constant_time::verify_slices_are_equal(&want.as_ref()[..MAC], t).ok()?;
        Some(body)
    }

    /// Client: the first message, and what is needed to read the answer.
    pub fn hello(&self, own: Offer) -> Result<(Vec<u8>, Pending), String> {
        let mut noise = self.noise(true)?;
        let local = random();
        let mut m = vec![HELLO, 0, 0, 0];
        m.extend(local.to_be_bytes());
        let mut b = [0u8; 256];
        let n = noise.write_message(&own.pack(), &mut b).map_err(|e| e.to_string())?;
        m.extend(&b[..n]);
        Ok((self.sign(m), Pending { noise, local, cipher: self.cipher }))
    }
    /// Server: check a first message and answer it. `body` has passed `known`.
    pub fn answer(&self, body: &[u8], own: Offer) -> Result<(Vec<u8>, Session), String> {
        let bad = |_| "a handshake with other keys was refused".to_string();
        let remote = body.get(4..8).ok_or("short handshake")?;
        let remote = u32::from_be_bytes([remote[0], remote[1], remote[2], remote[3]]);
        let mut noise = self.noise(false)?;
        let mut b = [0u8; 256];
        let n = noise.read_message(&body[8..], &mut b).map_err(bad)?;
        // IK proves the key; whose it is must be checked here.
        if noise.get_remote_static() != Some(&self.peer[..]) {
            return Err("a handshake with other keys was refused".into());
        }
        let peer = Offer::unpack(&b[..n])?;
        let local = random();
        let mut m = vec![REPLY, 0, 0, 0];
        m.extend(remote.to_be_bytes());
        m.extend(local.to_be_bytes());
        let n = noise.write_message(&own.pack(), &mut b).map_err(|e| e.to_string())?;
        m.extend(&b[..n]);
        let (to_server, to_client) = noise.dangerously_get_raw_split();
        Ok((self.sign(m), Session::new(self.cipher, (local, remote), to_client, to_server, peer, false)?))
    }
}
pub struct Pending {
    noise: snow::HandshakeState,
    cipher: Cipher,
    pub local: u32,
}
impl Pending {
    /// Client: the answer of the server. `body` has passed `known`.
    pub fn finish(mut self, body: &[u8]) -> Result<Session, String> {
        let remote = body.get(8..12).ok_or("short handshake")?;
        let remote = u32::from_be_bytes([remote[0], remote[1], remote[2], remote[3]]);
        let mut b = [0u8; 256];
        let n = self.noise.read_message(&body[12..], &mut b).map_err(|_| "the server's answer has other keys")?;
        let peer = Offer::unpack(&b[..n])?;
        let (to_server, to_client) = self.noise.dangerously_get_raw_split();
        Session::new(self.cipher, (self.local, remote), to_server, to_client, peer, true)
    }
}
pub fn random() -> u32 {
    let mut b = [0; 4];
    pki::random(&mut b);
    // Small numbers are reserved as SPI.
    u32::from_be_bytes(b).max(256)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Secret;
    fn ends() -> (Identity, Identity) {
        let ((a, ap), (b, bp)) = (pki::wg_keys().unwrap(), pki::wg_keys().unwrap());
        let k = |own: &[u8], peer: &[u8]| Keys {
            port: 1,
            private: Secret(pki::encode(own)),
            peer: pki::encode(peer),
            psk: Secret(pki::encode(&[7; 32])),
        };
        (Identity::new(&k(&a, &bp)).unwrap(), Identity::new(&k(&b, &ap)).unwrap())
    }
    const O: Offer = Offer { method: b'U', lanes: 2, repairs: true, mtu: 1420, spi: 0, time: 5 };
    fn session() -> (Session, Session) {
        let (c, s) = ends();
        let (m, p) = c.hello(O).unwrap();
        let (r, server) = s.answer(s.known(&m).unwrap(), Offer { mtu: 1300, ..O }).unwrap();
        let client = p.finish(c.known(&r).unwrap()).unwrap();
        assert_eq!((client.peer.mtu, server.peer), (1300, O));
        (client, server)
    }
    fn packet(s: &Session, lane: u8, body: &[u8]) -> Vec<u8> {
        let mut b = vec![0; HEAD];
        b.extend(body);
        b.extend([0; TAG]);
        assert!(s.seal(lane, [0; 2], &mut b, body.len()));
        b
    }
    #[test]
    fn both_directions_and_no_replay() {
        let (c, s) = session();
        for (from, to) in [(&c, &s), (&s, &c)] {
            for lane in [0, 1, 127] {
                let p = packet(from, lane, b"hello");
                assert_eq!(p[4..8], to.local.to_be_bytes());
                let mut q = p.clone();
                assert_eq!(to.open(&mut q), Some(5));
                assert_eq!(&q[HEAD..HEAD + 5], b"hello");
                assert_eq!(to.open(&mut p.clone()), None, "a replay");
                for i in 0..p.len() {
                    let mut x = packet(from, lane, b"hello");
                    x[i] ^= 1;
                    assert!(to.open(&mut x).is_none(), "byte {i} changed");
                }
            }
        }
        // Not a packet of its own direction.
        assert_eq!(c.open(&mut packet(&c, 0, b"x")), None);
        assert_ne!(c.out.esp().unwrap()[..], c.back.esp().unwrap()[..]);
        assert_eq!(c.out.esp().unwrap()[..], s.back.esp().unwrap()[..]);
    }
    #[test]
    fn every_cipher_and_the_secret_of_the_administrator() {
        let ((a, ap), (b, bp)) = (pki::wg_keys().unwrap(), pki::wg_keys().unwrap());
        let keys = |own: &[u8], peer: &[u8]| Keys {
            port: 1,
            private: Secret(pki::encode(own)),
            peer: pki::encode(peer),
            psk: Secret(pki::encode(&[7; 32])),
        };
        let pair = |v: &Vip, w: &Vip| {
            let (c, s) = (Identity::vip(&keys(&a, &bp), v).unwrap(), Identity::vip(&keys(&b, &ap), w).unwrap());
            let (m, p) = c.hello(O).unwrap();
            let (r, server) = s.answer(s.known(&m)?, O).ok()?;
            Some((p.finish(c.known(&r)?).ok()?, server))
        };
        for (algorithm, _) in Algorithm::ALL {
            for enable_encryption in [true, false] {
                let v = Vip { algorithm, enable_encryption, kdf_iterations: 10_000, ..Vip::default() };
                let (c, s) = pair(&v, &v).unwrap();
                let p = packet(&c, 3, b"hello world");
                assert_eq!(p[HEAD..HEAD + 11] == *b"hello world", !enable_encryption);
                assert_eq!(s.open(&mut p.clone()), Some(11));
                assert_eq!(s.open(&mut p.clone()), None, "a replay");
                for i in 0..p.len() {
                    let mut x = packet(&c, 3, b"hello world");
                    x[i] ^= 1;
                    assert!(s.open(&mut x).is_none(), "{algorithm:?} {enable_encryption} byte {i}");
                }
                assert_eq!(s.open(&mut packet(&c, 0, b"")), Some(0));
                // Set differently, nothing of it is accepted.
                let (_, other) = pair(&v, &Vip { enable_encryption: !enable_encryption, ..v.clone() }).unwrap();
                assert_eq!(other.open(&mut packet(&c, 0, b"x")), None);
            }
        }
        let with = |p: &str| Vip { psk: Some(Secret(p.into())), kdf_iterations: 10_000, ..Vip::default() };
        assert!(pair(&with("one secret of mine"), &with("one secret of mine")).is_some());
        assert!(pair(&with("one secret of mine"), &with("one secret of Mine")).is_none());
        assert!(pair(&with("one secret of mine"), &Vip::default()).is_none());
        assert!(!format!("{:?}", with("one secret of mine")).contains("secret"));
    }
    #[test]
    fn parity_packets_have_numbers_of_their_own() {
        let (c, s) = session();
        let mut b = vec![7u8; HEAD + 20 + TAG];
        assert!(c.seal_parity(1, 8, [5, 1], &mut b, 20));
        assert_eq!((b[0], b[1], b[2]), (PARITY, 129, 5));
        // It cannot pass for data, nor data for it.
        for (kind, lane) in [(DATA, 129), (PARITY, 1), (DATA, 1)] {
            let mut x = b.clone();
            (x[0], x[1]) = (kind, lane);
            assert_eq!(s.open(&mut x), None);
        }
        assert_eq!(s.open(&mut b.clone()), Some(20));
        assert_eq!(s.open(&mut b), None, "a replay");
        assert_eq!(s.tally(), (0, 0));
        let (first, second) = (packet(&c, 1, b"one"), packet(&c, 1, b"two"));
        assert_eq!(s.open(&mut second.clone()), Some(3));
        assert_eq!(s.tally(), (2, 1));
        assert!(s.repaired(1, 1) && !s.repaired(1, 1) && !s.repaired(1, 2));
        assert_eq!(s.open(&mut first.clone()), None, "late, and made again before");
        assert_eq!(s.tally(), (2, 1));
    }
    /// What versions before 0.1.4 send and read.
    #[test]
    fn an_older_end_is_recognised() {
        let old = Offer { repairs: false, ..O }.pack();
        assert_eq!(old[2], 2);
        assert!(!Offer::unpack(&old).unwrap().repairs);
        assert_eq!(O.pack()[2].clamp(1, LANES as u8), 128);
        assert_eq!(Offer::unpack(&O.pack()).unwrap(), O);
    }
    #[test]
    fn strangers_and_wrong_keys() {
        let (c, s) = ends();
        let (other, _) = ends();
        let (m, _) = other.hello(O).unwrap();
        // Same shared secret, but another key pair.
        assert!(s.answer(s.known(&m).unwrap(), O).is_err());
        let (mut m, p) = c.hello(O).unwrap();
        assert!(s.known(&m[..m.len() - 1]).is_none() && s.known(&[]).is_none());
        let (r, _) = s.answer(s.known(&m).unwrap(), O).unwrap();
        m[20] ^= 1;
        assert!(s.known(&m).is_none());
        // The answer to somebody else.
        let (_, p2) = c.hello(O).unwrap();
        assert!(p2.finish(c.known(&r).unwrap()).is_err());
        assert!(p.finish(c.known(&r).unwrap()).is_ok());
    }
    #[test]
    fn window() {
        let mut w = Window::default();
        assert!(!w.fresh(0));
        for n in [1, 3, 2, 100, 64, 2000] {
            assert!(w.fresh(n) && !w.fresh(n), "{n}");
        }
        assert!(w.fresh(65) && !w.fresh(100));
        assert!(w.fresh(10_000) && !w.fresh(1999) && w.fresh(9999) && w.fresh(8100) && !w.fresh(7000));
        assert!(w.fresh(1 << 40) && !w.fresh(10_001) && w.fresh((1 << 40) - 5));
        let mut w = Window::default();
        for n in 1..10_000u64 {
            assert!(w.fresh(n), "{n}");
        }
    }
}
