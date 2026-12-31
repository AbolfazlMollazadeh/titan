//! Sign-in: Argon2id password hashes, random session cookies kept only as hashes, one
//! CSRF token per session, and a limit on failed attempts.
use super::db::{Db, Result};
use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::params;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use titan_core::{pki, status::now};

/// Longest life of a session, however busy it is.
const LIFE: u64 = 24 * 3600;
pub const IDLE_MINUTES: u64 = 120;

pub fn random_text(bytes: usize) -> String {
    let mut b = vec![0; bytes];
    pki::random(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

pub fn check_password_rules(p: &str) -> Result<()> {
    let ok = (10..=200).contains(&p.chars().count())
        && p.chars().any(char::is_alphabetic)
        && p.chars().any(|c| !c.is_alphabetic());
    if ok { Ok(()) } else { Err("the password needs 10 or more characters, with letters and a digit or symbol".into()) }
}
pub fn check_name(n: &str) -> Result<()> {
    let ok = (3..=32).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    if ok { Ok(()) } else { Err("the user name needs 3-32 characters: letters, digits, - _ .".into()) }
}

pub fn hash(password: &str) -> Result<String> {
    let mut b = [0u8; 16];
    pki::random(&mut b);
    let salt = SaltString::encode_b64(&b).map_err(|e| e.to_string())?;
    // Defaults of the crate: Argon2id, 19 MiB, 2 passes (OWASP).
    Argon2::default().hash_password(password.as_bytes(), &salt).map(|h| h.to_string()).map_err(|e| e.to_string())
}
/// Takes the same time whether or not the user name is right.
pub fn verify(account: Option<(String, String)>, name: &str, password: &str) -> bool {
    const NOBODY: &str = "$argon2id$v=19$m=19456,t=2,p=1$bm9ib2R5bm9ib2R5$MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE";
    let (user, hash) = account.unwrap_or((String::new(), NOBODY.into()));
    let good =
        PasswordHash::new(&hash).is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok());
    good && !user.is_empty() && user == name
}

fn token_hash(t: &str) -> String {
    pki::encode(&pki::fingerprint(t.as_bytes()))
}

#[derive(Clone, Debug)]
pub struct Session {
    pub hash: String,
    pub csrf: String,
    pub user: String,
}

impl Db {
    /// Returns the cookie value and the CSRF token.
    pub fn sign_in(&self, ip: &str, agent: &str) -> Result<(String, String)> {
        let (token, csrf) = (random_text(32), random_text(24));
        let agent: String = agent.chars().filter(|c| !c.is_control()).take(120).collect();
        self.run("DELETE FROM sessions WHERE hash NOT IN (SELECT hash FROM sessions ORDER BY seen DESC LIMIT 19)", [])?;
        self.run(
            "INSERT INTO sessions VALUES(?1, ?2, ?3, ?3, ?4, ?5)",
            params![token_hash(&token), csrf, now(), ip, agent],
        )?;
        Ok((token, csrf))
    }
    pub fn idle_limit(&self) -> u64 {
        self.setting("idle_minutes").and_then(|v| v.parse().ok()).unwrap_or(IDLE_MINUTES) * 60
    }
    /// `active`: this request is something the user did, not a page left open.
    pub fn session(&self, token: &str, active: bool) -> Option<Session> {
        let h = token_hash(token);
        let (csrf, created, seen): (String, u64, u64) = self
            .one("SELECT csrf, created, seen FROM sessions WHERE hash = ?1", [&h], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .ok()??;
        let t = now();
        if t > created + LIFE || t > seen + self.idle_limit() {
            let _ = self.run("DELETE FROM sessions WHERE hash = ?1", [&h]);
            return None;
        }
        if active && t > seen + 30 {
            let _ = self.run("UPDATE sessions SET seen = ?2 WHERE hash = ?1", params![h, t]);
        }
        Some(Session { hash: h, csrf, user: self.account().ok()??.0 })
    }
}

/// Failed attempts per address, and of everybody together.
#[derive(Default)]
pub struct Gate {
    by: HashMap<IpAddr, (u32, Instant)>,
}
const FREE: u32 = 5;
const FORGET: Duration = Duration::from_secs(3600);
impl Gate {
    fn pause(n: u32) -> Duration {
        Duration::from_secs(if n < FREE { 0 } else { (30u64 << (n - FREE).min(5)).min(900) })
    }
    /// Seconds this address still has to wait.
    pub fn wait(&self, ip: IpAddr) -> Option<u64> {
        let (n, at) = self.by.get(&ip)?;
        let left = Self::pause(*n).checked_sub(at.elapsed())?;
        (!left.is_zero()).then(|| left.as_secs() + 1)
    }
    pub fn fail(&mut self, ip: IpAddr) {
        if self.by.len() >= 4096 {
            self.by.retain(|_, (_, at)| at.elapsed() < FORGET);
            if self.by.len() >= 4096 {
                self.by.clear();
            }
        }
        let e = self.by.entry(ip).or_insert((0, Instant::now()));
        if e.1.elapsed() > FORGET {
            e.0 = 0;
        }
        *e = (e.0 + 1, Instant::now());
    }
    pub fn good(&mut self, ip: IpAddr) {
        self.by.remove(&ip);
    }
}

/// Without an early exit at the first difference.
pub fn same(a: &str, b: &str) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn passwords() {
        let h = hash("Correct-horse-9").unwrap();
        assert!(h.starts_with("$argon2id$") && !h.contains("horse"));
        let acc = || Some(("admin".to_string(), h.clone()));
        assert!(verify(acc(), "admin", "Correct-horse-9"));
        assert!(!verify(acc(), "admin", "correct-horse-9") && !verify(acc(), "root", "Correct-horse-9"));
        assert!(!verify(None, "", "") && !verify(None, "admin", "x"));
        assert!(check_password_rules("short1").is_err() && check_password_rules("onlyletters").is_err());
        assert!(check_password_rules("long enough 1").is_ok());
        assert!(check_name("admin").is_ok() && check_name("a b c").is_err());
    }
    #[test]
    fn attempts_are_limited_per_address() {
        let (mut g, a, b) = (Gate::default(), "192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        for _ in 0..4 {
            g.fail(a);
        }
        assert!(g.wait(a).is_none());
        g.fail(a);
        assert!(g.wait(a).unwrap() <= 31 && g.wait(b).is_none());
        g.fail(a);
        assert!(g.wait(a).unwrap() > 31);
        g.good(a);
        assert!(g.wait(a).is_none());
        assert_eq!(Gate::pause(100).as_secs(), 900);
    }
    #[test]
    fn sessions_end() {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        super::super::db::migrate(&mut c, std::path::Path::new("/nonexistent"), super::super::db::SCHEMA).unwrap();
        let db = Db(c);
        db.set_account("admin", "x").unwrap();
        let (t, csrf) = db.sign_in("::1", "test").unwrap();
        assert_eq!(db.session(&t, true).unwrap().csrf, csrf);
        assert!(db.session("nonsense", true).is_none());
        let stored: String = db.one("SELECT hash FROM sessions", [], |r| r.get(0)).unwrap().unwrap();
        assert_ne!(stored, t);
        db.run("UPDATE sessions SET seen = seen - 7300", []).unwrap();
        assert!(db.session(&t, true).is_none());
        let (t, _) = db.sign_in("::1", "test").unwrap();
        db.set_account("admin", "y").unwrap(); // a new password signs everybody out
        assert!(db.session(&t, true).is_none());
        assert!(same("a", "a") && !same("a", "b") && !same("a", "ab"));
    }
}
