//! Control messages: length-prefixed JSON, at most 4 KiB, strictly typed.
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const VERSION: u32 = 1;
const MAX_MSG: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkRole {
    Control,
    Data,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Hello {
    pub version: u32,
    pub role: LinkRole,
    pub transport: String,
    pub session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
    /// Optional abilities of the foreign server; versions before 0.1.0-alpha.2
    /// send and expect nothing here.
    #[serde(default)]
    pub features: u32,
}
/// Knows `BenchSend` and `BenchStats` and limits what it accepts for a test.
pub const BENCH_BUDGET: u32 = 1;
/// Joins datagrams that arrive in two parts.
pub const SPLIT: u32 = 2;
/// Knows `BenchTake` and `BenchGive`.
pub const BENCH_LIVE: u32 = 4;
/// Knows `Spread` and `Join`.
pub const SPREAD: u32 = 8;
/// Everything this version can do.
pub const FEATURES: u32 = BENCH_BUDGET | SPLIT | BENCH_LIVE | SPREAD;
/// Links of one user connection at most.
pub const MOST_LINKS: usize = 8;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Welcome {
    pub ok: bool,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub fec: u8,
    /// Optional abilities of the Iran server.
    #[serde(default)]
    pub features: u32,
    /// Power of the tunnel, see `config::Power`.
    #[serde(default)]
    pub power: u8,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "m", rename_all = "lowercase")]
pub enum Ctl {
    Ping {
        t: u64,
        /// Per cent of its data this end had to send again lately. Older versions do not
        /// say it and do not mind it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lost: Option<f64>,
    },
    Pong {
        t: u64,
    },
    /// Server asks for `n` more pooled TCP connections.
    Need {
        n: u16,
    },
    Bye,
}

pub async fn write_msg<T: Serialize>(w: &mut (impl AsyncWrite + Unpin), m: &T) -> io::Result<()> {
    let b = serde_json::to_vec(m)?;
    if b.len() > MAX_MSG {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut out = (b.len() as u16).to_be_bytes().to_vec();
    out.extend(b);
    w.write_all(&out).await?;
    w.flush().await
}
pub async fn read_msg<T: DeserializeOwned>(r: &mut (impl AsyncRead + Unpin)) -> io::Result<T> {
    let n = usize::from(r.read_u16().await?);
    if n > MAX_MSG {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut b = vec![0; n];
    r.read_exact(&mut b).await?;
    Ok(serde_json::from_slice(&b)?)
}

pub const OPEN_OK: u8 = 0;
pub const OPEN_DENIED: u8 = 1;
pub const OPEN_REFUSED: u8 = 2;
pub const OPEN_UNREACHABLE: u8 = 3;
pub const OPEN_LIMIT: u8 = 4;
pub fn open_error(code: u8) -> &'static str {
    match code {
        OPEN_DENIED => "target port not allowed by peer",
        OPEN_REFUSED => "target refused the connection",
        OPEN_UNREACHABLE => "target unreachable",
        OPEN_LIMIT => "peer connection limit reached",
        _ => "protocol error",
    }
}

/// `kib` of a benchmark stream that ends when the server that asked has seen enough.
pub const ENDLESS: u32 = u32::MAX;

/// First bytes of every server-opened stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Open {
    Tcp {
        port: u16,
    },
    Udp {
        port: u16,
        flow: u32,
    },
    /// Peer discards everything and reports the byte count. It accepts this many
    /// KiB; 0 comes from older servers and means: until the stream ends.
    BenchSink {
        kib: u32,
    },
    /// Peer sends data for this many milliseconds. Superseded by `BenchSend`,
    /// still served for older servers.
    BenchSource {
        ms: u32,
    },
    /// Peer sends at most this many KiB, less if data has to be retransmitted.
    BenchSend {
        kib: u32,
    },
    /// Peer reports the bytes it has sent on this tunnel so far (0 if it cannot
    /// tell) and those it had to retransmit, both as u64.
    BenchStats,
    /// Peer discards everything and reports the bytes received so far ten times a
    /// second and at the end, each as u64.
    BenchTake {
        kib: u32,
    },
    /// Peer sends at most this many KiB, until it receives one byte.
    BenchGive {
        kib: u32,
    },
    /// A user connection that may use several links, see `spread`.
    Spread {
        port: u16,
        group: u32,
    },
    /// One more link for it.
    Join {
        group: u32,
    },
}
impl Open {
    pub fn encode(self) -> [u8; 7] {
        let (k, port, x) = match self {
            Open::Tcp { port } => (1u8, port, 0u32),
            Open::Udp { port, flow } => (2, port, flow),
            Open::BenchSink { kib } => (3, 0, kib),
            Open::BenchSource { ms } => (4, 0, ms),
            Open::BenchSend { kib } => (5, 0, kib),
            Open::BenchStats => (6, 0, 0),
            Open::BenchTake { kib } => (7, 0, kib),
            Open::BenchGive { kib } => (8, 0, kib),
            Open::Spread { port, group } => (9, port, group),
            Open::Join { group } => (10, 0, group),
        };
        let mut b = [0; 7];
        b[0] = k;
        b[1..3].copy_from_slice(&port.to_be_bytes());
        b[3..].copy_from_slice(&x.to_be_bytes());
        b
    }
    pub fn decode(b: [u8; 7]) -> Option<Self> {
        let port = u16::from_be_bytes([b[1], b[2]]);
        let x = u32::from_be_bytes([b[3], b[4], b[5], b[6]]);
        match b[0] {
            1 if port > 0 => Some(Open::Tcp { port }),
            2 if port > 0 => Some(Open::Udp { port, flow: x }),
            3 => Some(Open::BenchSink { kib: x }),
            4 => Some(Open::BenchSource { ms: x.min(30_000) }),
            5 => Some(Open::BenchSend { kib: x }),
            6 => Some(Open::BenchStats),
            7 => Some(Open::BenchTake { kib: x }),
            8 => Some(Open::BenchGive { kib: x }),
            9 if port > 0 => Some(Open::Spread { port, group: x }),
            10 => Some(Open::Join { group: x }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn open_roundtrip() {
        for o in [
            Open::Tcp { port: 443 },
            Open::Udp { port: 53, flow: 77 },
            Open::BenchSink { kib: 3 },
            Open::BenchStats,
            Open::BenchTake { kib: 70_000 },
            Open::BenchGive { kib: 1 },
            Open::BenchSource { ms: 9 },
            Open::BenchSend { kib: 5 },
            Open::Spread { port: 443, group: u32::MAX },
            Open::Join { group: 7 },
        ] {
            assert_eq!(Open::decode(o.encode()), Some(o));
        }
        assert_eq!(Open::decode([1, 0, 0, 0, 0, 0, 0]), None);
        assert_eq!(Open::decode([11; 7]), None);
    }
    #[tokio::test]
    async fn oversized_and_garbage_messages_are_rejected() {
        assert!(read_msg::<Ctl>(&mut &[0xff, 0xff, 1][..]).await.is_err());
        assert!(read_msg::<Ctl>(&mut &[0, 2, b'{', b'}'][..]).await.is_err());
        let mut v = Vec::new();
        write_msg(&mut v, &Ctl::Need { n: 3 }).await.unwrap();
        assert!(matches!(read_msg::<Ctl>(&mut &v[..]).await.unwrap(), Ctl::Need { n: 3 }));
    }
}
