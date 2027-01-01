//! Management connection between a node, in Iran or abroad, and the web panel.
//!
//! The node calls the panel (never the other way round): TLS 1.3 with pinned
//! certificates on both ends, on the panel's own port, told apart from browsers by its
//! ALPN name. The panel can ask only for what [`Op`] lists. There is no request that
//! runs a command, reads a file or opens a connection of the caller's choice.
use crate::config::{Identity, Role, Secret};
use crate::{lab, pki};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const ALPN: &[u8] = b"titan-node/1";
pub const VERSION: u32 = 1;
/// Largest message: reports of a node with many tunnels, or its log lines.
const MAX: usize = 4 << 20;
/// Silence after which either end gives the connection up.
/// Long enough to ride out a short Iran<->foreign disruption without either
/// end tearing the management connection down; heartbeats are far more
/// frequent than this, so a truly dead peer is still noticed.
pub const SILENCE: std::time::Duration = std::time::Duration::from_secs(90);
const PREFIX: &str = "titannode1_";
/// Codes for additional Iran servers. Versions that know only foreign nodes refuse them.
const PREFIX_IRAN: &str = "titannode2_";
/// What a node understands. 2: ports, probes, temporary tunnels, measurements, Iran nodes.
/// 3: tests that end by time only, their progress, proof of where a tunnel leads.
/// 4: balancers, modes.
/// 5: the nine methods, IP tunnels with settings, dry runs, boot switch, server settings.
/// 6: balancers that leave a tunnel that loses packets.
pub const API: u32 = 6;

/// What a new node needs: whom to call, how to recognise it, and a one-time secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    pub fingerprint: [u8; 32],
    pub secret: [u8; 32],
    pub port: u16,
    pub host: String,
    pub role: Role,
}
impl Code {
    pub fn encode(&self) -> String {
        let mut b = [&self.fingerprint[..], &self.secret, &self.port.to_be_bytes(), self.host.as_bytes()].concat();
        let sum = pki::fingerprint(&b);
        b.extend(&sum[..4]);
        let prefix = if self.role == Role::Iran { PREFIX_IRAN } else { PREFIX };
        format!("{prefix}{}", B64URL.encode(b))
    }
    pub fn decode(s: &str) -> Result<Self, String> {
        let bad = || "invalid join code: copy it again from the panel".to_string();
        // The whole command of the panel is as good as the code in it.
        let s = s.split_whitespace().find(|w| w.starts_with("titannode")).unwrap_or_default();
        let (role, s) = match s.strip_prefix(PREFIX_IRAN) {
            Some(s) => (Role::Iran, s),
            None => (Role::Foreign, s.strip_prefix(PREFIX).ok_or_else(bad)?),
        };
        let b = B64URL.decode(s).map_err(|_| bad())?;
        let end = b.len().checked_sub(4).filter(|n| *n > 66).ok_or_else(bad)?;
        if pki::fingerprint(&b[..end])[..4] != b[end..] {
            return Err(bad());
        }
        let host = String::from_utf8(b[66..end].to_vec()).ok().filter(|h| valid_host(h)).ok_or_else(bad)?;
        let mut c =
            Self { fingerprint: [0; 32], secret: [0; 32], port: u16::from_be_bytes([b[64], b[65]]), host, role };
        c.fingerprint.copy_from_slice(&b[..32]);
        c.secret.copy_from_slice(&b[32..64]);
        Ok(c)
    }
}
/// The panel keeps only this of the secret; proofs are made with it on both ends.
pub fn secret_key(secret: &[u8]) -> [u8; 32] {
    pki::fingerprint(secret)
}
/// A name or an address, without anything a shell or a URL would treat specially.
pub fn valid_host(h: &str) -> bool {
    if h.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    (1..=253).contains(&h.len())
        && h.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// `/etc/titan/node.toml` of a foreign node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub panel: String,
    pub port: u16,
    pub panel_fingerprint: String,
    /// Until the panel has accepted this node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<crate::config::Secret>,
    pub identity: Identity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
    pub info: Info,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Info {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub version: String,
    /// `API` of the node; nodes before that number was introduced send nothing.
    #[serde(default)]
    pub api: u32,
    /// "iran" or "foreign", as the node was joined.
    #[serde(default)]
    pub role: String,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Welcome {
    pub ok: bool,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "m", rename_all = "lowercase")]
pub enum ToNode {
    Ask {
        id: u64,
        op: Op,
    },
    /// Seconds between two reports.
    Pace {
        secs: u32,
    },
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "m", rename_all = "lowercase")]
pub enum FromNode {
    Report { load: Value, engine: Value, rss: u64 },
    Compat { report: Value },
    Answer { id: u64, ok: bool, data: Value },
}

/// Everything the panel can ask of a node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Op {
    /// Create the half of a tunnel that belongs to the node's role.
    Create {
        spec: Value,
    },
    /// Change settings of a tunnel; the engine checks every one of them.
    Set {
        name: String,
        changes: Vec<(String, String)>,
    },
    Start {
        name: String,
        /// Now only (needs 5); left out for older nodes.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        once: bool,
    },
    Stop {
        name: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        once: bool,
    },
    Restart {
        name: String,
    },
    Delete {
        name: String,
    },
    Logs {
        name: Option<String>,
    },
    // ---- the rest needs `Info::api` 2: an older node ends the connection over it
    Status {
        name: String,
    },
    /// Change port rules (Iran nodes).
    Rules {
        name: String,
        changes: Vec<Value>,
        dry: bool,
    },
    /// A new pairing code of a reverse tunnel (Iran nodes).
    Token {
        name: String,
    },
    /// Are ports and addresses free? Changes nothing.
    Probe {
        ask: Value,
    },
    Capabilities,
    Path {
        name: Option<String>,
        remote: Option<std::net::IpAddr>,
    },
    LabServe {
        name: String,
        key: Secret,
        id: String,
        ttl: u64,
    },
    LabMeasure {
        name: String,
        port: u16,
        key: Secret,
        id: String,
        plan: lab::Plan,
    },
    // ---- needs `Info::api` 3
    /// How far a measurement is.
    LabLook {
        name: String,
    },
    /// Does the tunnel lead to the server that holds this key?
    LabProve {
        name: String,
        port: u16,
        key: Secret,
        id: String,
    },
    // ---- needs 4
    Balancers,
    /// What holds the users of a tunnel back; watches them for two seconds.
    Users {
        name: String,
    },
    /// Create or change a balancer (Iran nodes).
    Balance {
        spec: Value,
        dry: bool,
    },
    Unbalance {
        name: String,
    },
    // ---- needs 5
    /// Start with the server?
    Boot {
        name: String,
        on: bool,
    },
    /// Give back what a dry run has reserved.
    Release {
        operation: String,
    },
    Pool {
        name: String,
        #[serde(default)]
        add: String,
        #[serde(default)]
        remove: Vec<std::net::IpAddr>,
        #[serde(default)]
        replace: Vec<(std::net::IpAddr, std::net::IpAddr)>,
    },
    Ping {
        name: String,
        count: u32,
    },
    Iperf {
        name: String,
        serve: bool,
        seconds: u32,
        streams: u8,
        udp: bool,
        down: bool,
    },
    /// Settings and the three services of the server, see `host::Ask`.
    System {
        ask: Value,
    },
    Audit,
    // ---- 2 again
    LabStop {
        name: String,
    },
    /// Switch the kernel accelerator on or off.
    Accel {
        on: bool,
    },
    /// Measure load and drops for five seconds. Changes nothing.
    Diagnose,
}
impl Op {
    /// The `Info::api` a node needs for this.
    pub fn needs(&self) -> u32 {
        match self {
            Self::Boot { .. }
            | Self::Release { .. }
            | Self::Pool { .. }
            | Self::Ping { .. }
            | Self::Iperf { .. }
            | Self::System { .. }
            | Self::Audit
            | Self::Start { once: true, .. }
            | Self::Stop { once: true, .. } => 5,
            Self::Create { spec }
                if !(spec["dry"].is_null() && spec["operation"].is_null() && spec["settings"].is_null()) =>
            {
                5
            }
            Self::Balance { spec, .. } if !spec["max_loss"].is_null() => 6,
            Self::Balancers | Self::Users { .. } | Self::Balance { .. } | Self::Unbalance { .. } => 4,
            Self::LabLook { .. } | Self::LabProve { .. } => 3,
            Self::Create { .. }
            | Self::Set { .. }
            | Self::Start { .. }
            | Self::Stop { .. }
            | Self::Restart { .. }
            | Self::Delete { .. }
            | Self::Logs { .. }
            | Self::Accel { .. }
            | Self::Diagnose => 1,
            _ => 2,
        }
    }
    /// Longest time the engine may take.
    pub fn limit(&self) -> std::time::Duration {
        std::time::Duration::from_secs(match self {
            Self::LabMeasure { plan, .. } => 30 + u64::from(plan.duration()),
            Self::Path { .. } | Self::Ping { .. } | Self::System { .. } => 60,
            Self::Iperf { seconds, .. } => 30 + u64::from(*seconds),
            // Only a look at the machine; the new-tunnel page waits on it.
            Self::Capabilities => 10,
            _ => 40,
        })
    }
    /// Does it change something that belongs into the next report?
    pub fn changes(&self) -> bool {
        if let Self::System { ask } = self {
            return !matches!(ask["do"].as_str(), Some("look" | "preview"));
        }
        if let Self::Create { spec } = self {
            return spec["dry"] != true;
        }
        !matches!(
            self,
            Self::Logs { .. }
                | Self::Diagnose
                | Self::Status { .. }
                | Self::Users { .. }
                | Self::Balancers
                | Self::Probe { .. }
                | Self::Capabilities
                | Self::Path { .. }
                | Self::LabServe { .. }
                | Self::LabMeasure { .. }
                | Self::LabLook { .. }
                | Self::LabProve { .. }
                | Self::LabStop { .. }
                | Self::Release { .. }
                | Self::Ping { .. }
                | Self::Iperf { .. }
                | Self::Audit
                | Self::Rules { dry: true, .. }
                | Self::Balance { dry: true, .. }
        )
    }
    /// The engine request that answers this, if it is one for the engine. `role`: what
    /// this server is; it does nothing that belongs to the other end.
    pub fn request(&self, role: Role) -> Result<Option<Value>, String> {
        let v = serde_json::to_value(self).map_err(|e| e.to_string())?;
        match self {
            Self::Balance { .. }
            | Self::Unbalance { .. }
            | Self::Rules { .. }
            | Self::Token { .. }
            | Self::LabMeasure { .. }
            | Self::LabProve { .. }
                if role != Role::Iran =>
            {
                Err("this belongs to the Iran end of a tunnel".into())
            }
            Self::LabServe { .. } if role != Role::Foreign => Err("this belongs to the foreign end of a tunnel".into()),
            Self::Accel { .. } | Self::Diagnose => Ok(None),
            Self::Create { spec } => {
                // A node holds halves of its own role only.
                if spec["role"] != serde_json::json!(role) {
                    return Err("a node creates only its own half of a tunnel".into());
                }
                Ok(Some(v))
            }
            _ => Ok(Some(v)),
        }
    }
}

pub async fn write<T: Serialize>(w: &mut (impl AsyncWrite + Unpin), m: &T) -> io::Result<()> {
    let b = serde_json::to_vec(m)?;
    if b.len() > MAX {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut out = (b.len() as u32).to_be_bytes().to_vec();
    out.extend(b);
    w.write_all(&out).await?;
    w.flush().await
}
/// `max`: strangers may send only a little.
pub async fn read<T: DeserializeOwned>(r: &mut (impl AsyncRead + Unpin), max: usize) -> io::Result<T> {
    let n = r.read_u32().await? as usize;
    if n > max.min(MAX) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut b = Vec::new();
    // Grows with what arrives, not with what is announced.
    r.take(n as u64).read_to_end(&mut b).await?;
    if b.len() < n {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(serde_json::from_slice(&b)?)
}
pub const LARGE: usize = MAX;
pub const SMALL: usize = 8 << 10;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn codes() {
        let c =
            Code { fingerprint: [1; 32], secret: [2; 32], port: 8443, host: "203.0.113.7".into(), role: Role::Foreign };
        let s = c.encode();
        assert_eq!(Code::decode(&format!(" {s}\n")).unwrap(), c);
        assert!(s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'));
        assert!(Code::decode(&s[..s.len() - 2]).is_err() && Code::decode("titannode1_AAAA").is_err());
        let iran = Code { role: Role::Iran, ..c.clone() }.encode();
        assert!(iran.starts_with("titannode2_") && Code::decode(&iran).unwrap().role == Role::Iran);
        let evil = Code { host: "a;reboot".into(), ..c };
        assert!(Code::decode(&evil.encode()).is_err());
        assert!(
            valid_host("panel.example.com") && valid_host("2001:db8::1") && !valid_host("-a.b") && !valid_host("a b")
        );
    }
    #[test]
    fn a_node_does_only_what_is_listed() {
        for bad in [
            r#"{"op":"exec","command":"id"}"#,
            r#"{"op":"accel","on":true,"path":"/bin/sh"}"#,
            r#"{"op":"bench","name":"x"}"#,
            r#"{"op":"overview"}"#,
            r#"{"op":"probe","ask":{},"file":"/etc/shadow"}"#,
            r#"{"op":"ping","name":"a","count":1,"host":"192.0.2.1"}"#,
        ] {
            assert!(serde_json::from_str::<Op>(bad).is_err(), "{bad}");
        }
        let iran = Op::Create { spec: serde_json::json!({ "role": "iran", "transport": "tcp" }) };
        assert!(iran.request(Role::Foreign).is_err() && iran.request(Role::Iran).is_ok());
        for only_iran in [r#"{"op":"token","name":"x"}"#, r#"{"op":"rules","name":"x","changes":[],"dry":false}"#] {
            let op: Op = serde_json::from_str(only_iran).unwrap();
            assert!(op.request(Role::Foreign).is_err() && op.request(Role::Iran).is_ok());
        }
        let stop = Op::Stop { name: "a".into(), once: false }.request(Role::Foreign).unwrap().unwrap();
        assert_eq!(stop, serde_json::json!({ "op": "stop", "name": "a" }));
        assert!(Op::Diagnose.request(Role::Foreign).unwrap().is_none());
    }
    #[test]
    fn capabilities_answer_quickly_or_not_at_all() {
        // The new-tunnel page waits on this; it must stay well under its patience.
        assert!(Op::Capabilities.limit() <= std::time::Duration::from_secs(10));
    }
    #[tokio::test]
    async fn sizes_are_limited() {
        let mut b = Vec::new();
        write(&mut b, &ToNode::Pace { secs: 3 }).await.unwrap();
        assert!(matches!(read::<ToNode>(&mut &b[..], SMALL).await.unwrap(), ToNode::Pace { secs: 3 }));
        assert!(read::<ToNode>(&mut &b[..], 5).await.is_err());
        assert!(read::<ToNode>(&mut &[0xff, 0xff, 0xff, 0xff, 1][..], LARGE).await.is_err());
        assert!(read::<ToNode>(&mut &b[..b.len() - 1], SMALL).await.is_err());
    }
}
