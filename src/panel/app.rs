//! What all parts of the panel share.
use super::auth::Gate;
use super::db::{Db, Result};
use super::hub::Hub;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;
use titan_core::config::{Identity, Role};
use titan_core::mgmt::Op;
use titan_core::{ctl, mgmt, pki};
use tokio::sync::{Notify, Semaphore, watch};

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `/etc/titan/panel.toml`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub port: u16,
    /// Omitted = all addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<IpAddr>,
    /// First part of the address of every page; anything else answers "not found".
    pub path: String,
    /// Name or address under which browsers and nodes reach this server.
    pub address: String,
    /// A certificate of your own (PEM). Omitted = made by the panel itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<PathBuf>,
    /// How nodes recognise this panel, whatever certificate browsers see.
    pub identity: Identity,
}
impl Config {
    pub fn file() -> PathBuf {
        ctl::config_dir().join("panel.toml")
    }
    pub fn load() -> Result<Self> {
        let p = Self::file();
        let s = std::fs::read_to_string(&p).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => "the web panel is not set up (titan panel setup)".to_string(),
            _ => format!("{}: {e}", p.display()),
        })?;
        toml::from_str(&s).map_err(|e| format!("{}: {}", p.display(), e.message()))
    }
    pub fn save(&self) -> Result<()> {
        let text = toml::to_string(self).map_err(|e| e.to_string())?;
        write_private(&Self::file(), text.as_bytes())
    }
    pub fn url(&self) -> String {
        format!("https://{}:{}/{}/", host_in_url(&self.address), self.port, self.path)
    }
}
pub fn host_in_url(h: &str) -> String {
    if h.contains(':') { format!("[{h}]") } else { h.into() }
}
pub fn check_path(p: &str) -> Result<()> {
    let ok = (6..=64).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok && p != "join" { Ok(()) } else { Err("the secret path needs 6-64 characters: letters, digits, - _".into()) }
}
/// Replaced as a whole, readable by root only.
pub fn write_private(p: &Path, data: &[u8]) -> Result<()> {
    let tmp = p.with_extension("tmp");
    let write = || {
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, p)
    };
    write().map_err(|e: std::io::Error| format!("{}: {e}", p.display()))
}

/// A server that can be one end of a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The server of the panel, always an Iran end.
    Here,
    Node(i64),
}
impl End {
    /// 0 is this server.
    pub fn of(id: i64) -> Self {
        if id == 0 { Self::Here } else { Self::Node(id) }
    }
    pub fn id(self) -> i64 {
        match self {
            Self::Here => 0,
            Self::Node(id) => id,
        }
    }
    /// How the panel names a tunnel whose Iran end this is: names are unique only there.
    pub fn key(self, tunnel: &str) -> String {
        match self {
            Self::Here => tunnel.into(),
            Self::Node(id) => format!("{tunnel}@{id}"),
        }
    }
    /// Iran end and name of a tunnel.
    pub fn split(key: &str) -> (Self, &str) {
        match key.split_once('@').and_then(|(n, id)| Some((n, id.parse().ok()?))) {
            Some((n, id)) => (Self::Node(id), n),
            None => (Self::Here, key),
        }
    }
}

pub struct App {
    /// Tunnels of this server's engine, as it reported them last.
    pub local: Mutex<Value>,
    /// The comparison or test that is running, for the pages.
    pub job: Mutex<Value>,
    /// Paths of the same run that wait for their turn.
    pub queue: Mutex<std::collections::VecDeque<super::compare::Ask>>,
    /// Finished creations by operation number, so that a repeated request gets the same answer.
    pub made: Mutex<std::collections::VecDeque<(String, Value)>>,
    pub job_stop: Mutex<Option<tokio_util::sync::CancellationToken>>,
    pub config: RwLock<Config>,
    pub db: Mutex<Db>,
    pub gate: Mutex<Gate>,
    /// One password check at a time: each needs 19 MB.
    pub checking: Semaphore,
    pub hub: Hub,
    pub live: watch::Sender<Arc<Value>>,
    pub viewers: AtomicUsize,
    /// Look at everything now instead of at the next tick.
    pub poke: Notify,
    pub web_tls: RwLock<Arc<rustls::ServerConfig>>,
    pub node_tls: Arc<rustls::ServerConfig>,
    /// Hash of the browser certificate's public key, for the join command.
    pub pin: RwLock<String>,
    pub compat: Mutex<(u64, Value)>,
    pub tests: AtomicU64,
    /// When the panel last tried to find the far half of a tunnel by itself.
    pub relinks: Mutex<std::collections::HashMap<String, std::time::Instant>>,
    /// Changes of tunnels and rules go one after the other: each may touch two servers.
    pub change: tokio::sync::Mutex<()>,
}
impl App {
    pub fn db(&self) -> MutexGuard<'_, Db> {
        lock(&self.db)
    }
    pub fn config(&self) -> Config {
        self.config.read().unwrap_or_else(PoisonError::into_inner).clone()
    }
    /// Ask the server at one end of a tunnel: this one, or a node.
    pub async fn at(&self, end: End, op: Op) -> Result<Value> {
        match end {
            End::Here => {
                let req = op.request(Role::Iran)?.ok_or("not a request for the engine")?;
                ctl::call(&req, op.limit()).await
            }
            End::Node(id) => self.hub.ask(id, op).await,
        }
    }
    pub async fn engine(&self, req: Value) -> Result<Value> {
        ctl::call(&req, Duration::from_secs(40)).await
    }
    pub fn web_tls(&self) -> Arc<rustls::ServerConfig> {
        self.web_tls.read().unwrap_or_else(PoisonError::into_inner).clone()
    }
    pub fn snapshot(&self) -> Arc<Value> {
        self.live.borrow().clone()
    }
    /// The present report on the kernel of this server, not older than a minute.
    pub async fn compat(&self) -> Value {
        let t = titan_core::status::now();
        {
            let c = lock(&self.compat);
            if t < c.0 + 60 {
                return c.1.clone();
            }
        }
        let engine = self.engine(json!({ "op": "overview" })).await.ok();
        let v =
            tokio::task::spawn_blocking(move || titan_core::compat::report(engine.as_ref())).await.unwrap_or_default();
        *lock(&self.compat) = (t, v.clone());
        v
    }
    pub fn code(&self, secret: [u8; 32], role: Role) -> Result<String> {
        let c = self.config();
        let cert = pki::decode(&c.identity.cert)?;
        Ok(mgmt::Code { fingerprint: pki::fingerprint(&cert), secret, port: c.port, host: c.address, role }.encode())
    }
}
