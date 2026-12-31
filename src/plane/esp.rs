//! ESP: the packets are standard IPsec in tunnel mode (RFC 4303) and stay in the kernel.
//! TITAN's part is the key exchange, on the tunnel's UDP port, and a new pair of
//! associations every few minutes. An interface of its own (`xfrm`) with its own number
//! keeps all of this apart from other IPsec connections of the server.
use super::Keyed;
use super::session::{Session, random};
use crate::netlink::{Association, Netlink, NlError};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

/// Packets with the old keys may still be on their way.
const OVERLAP: Duration = Duration::from_secs(15);

fn say(what: &str, e: &NlError) -> String {
    match e.errno {
        libc::EOPNOTSUPP | libc::EPROTONOSUPPORT | libc::ENOENT => {
            format!("{what}: this kernel lacks a part of IPsec (modules xfrm_interface, esp4, gcm)")
        }
        _ => format!("{what}: {e}"),
    }
}

/// Number of a tunnel's interface and associations; never one a person would choose.
pub fn number(name: &str) -> u32 {
    let h = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, format!("titan-esp|{name}").as_bytes());
    let h = h.as_ref();
    0x5400_0000 | u32::from_be_bytes([0, h[0], h[1], h[2]])
}

pub fn cleanup(name: &str) {
    if let Ok(mut nl) = Netlink::xfrm() {
        nl.forget_xfrm(number(name));
    }
}

pub struct Esp {
    local: Ipv4Addr,
    /// Where the policies lead now; a peer may move to another address.
    remote: Option<Ipv4Addr>,
    id: u32,
    offered: u32,
    /// Associations of earlier keys, and when they go.
    old: Vec<(Ipv4Addr, u32, Instant)>,
    now: Vec<(Ipv4Addr, u32)>,
    st: std::sync::Arc<crate::status::Status>,
}
impl Esp {
    pub fn new(name: &str, local: Ipv4Addr, st: std::sync::Arc<crate::status::Status>) -> Self {
        let id = number(name);
        // Associations that a run before this one left in use: packets keep flowing until
        // new keys are there.
        let left = Netlink::xfrm().and_then(|mut nl| nl.associations()).unwrap_or_default();
        let now = left.iter().filter(|a| a.id == id).filter_map(|a| Some((a.to?, a.spi))).collect();
        Self { local, remote: None, id, offered: 0, old: vec![], now, st }
    }
    fn add(&mut self, from: Ipv4Addr, to: Ipv4Addr, spi: u32, key: [u8; 36]) -> Result<(), String> {
        let mut nl = Netlink::xfrm().map_err(|e| say("IPsec", &e))?;
        nl.add_association(&Association { from, to, spi, key, id: self.id })
            .map_err(|e| say("cannot install the IPsec keys", &e))?;
        self.now.push((to, spi));
        Ok(())
    }
    fn sweep(&mut self) {
        let due: Vec<_> = self.old.extract_if(.., |o| o.2 <= Instant::now()).collect();
        if let (false, Ok(mut nl)) = (due.is_empty(), Netlink::xfrm()) {
            for (to, spi, _) in due {
                let _ = nl.delete_association(to, spi);
            }
        }
    }
}
impl Keyed for Esp {
    fn number(&mut self) -> u32 {
        self.offered = random();
        self.offered
    }
    fn begin(&mut self, s: &Session, peer: IpAddr) -> Result<(), String> {
        let IpAddr::V4(peer) = peer.to_canonical() else { return Err("ESP needs IPv4 between the servers".into()) };
        if self.remote != Some(peer) {
            let mut nl = Netlink::xfrm().map_err(|e| say("IPsec", &e))?;
            nl.set_policies(self.local, peer, self.id).map_err(|e| say("cannot set the IPsec policy", &e))?;
            self.remote = Some(peer);
        }
        // Ready to receive before the other end can send. The earlier ones stay in use
        // until the other end has shown that it has the new keys.
        self.add(peer, self.local, self.offered, s.back.esp()?)
    }
    fn proven(&mut self, s: &Session) -> Result<(), String> {
        let new = self.now.pop();
        let until = Instant::now() + OVERLAP;
        self.old.extend(self.now.drain(..).map(|(a, s)| (a, s, until)));
        self.now.extend(new);
        let Some(peer) = self.remote else { return Err("no peer".into()) };
        self.add(self.local, peer, s.peer.spi, s.out.esp()?)?;
        self.st.update(|i| i.rekeyed = Some(crate::status::now()));
        Ok(())
    }
    fn tick(&mut self) {
        self.sweep();
    }
    fn end(&mut self) {
        let all: Vec<_> = self.now.drain(..).chain(self.old.drain(..).map(|o| (o.0, o.1))).collect();
        if let Ok(mut nl) = Netlink::xfrm() {
            for (to, spi) in all {
                let _ = nl.delete_association(to, spi);
            }
        }
    }
}
