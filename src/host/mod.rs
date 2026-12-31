//! What an administrator may change on the server itself, and only on request: kernel
//! settings, IP forwarding, a few services of other programs. Installing TITAN or making
//! a tunnel calls nothing here.
pub mod audit;
pub mod iperf;
pub mod monitor;
pub mod services;
pub mod tuning;

use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "do", rename_all = "lowercase", deny_unknown_fields)]
pub enum Ask {
    /// Everything below, as it is now. Changes nothing.
    Look,
    /// What a profile would change. Changes nothing.
    Preview {
        profile: tuning::Profile,
    },
    Apply {
        profile: tuning::Profile,
    },
    /// Back to what was there before; changes somebody else has made since then stay.
    Restore,
    Forwarding {
        on: bool,
    },
    /// The thorough connection check every ten minutes.
    Monitor {
        on: bool,
    },
    Service {
        unit: services::Unit,
        action: services::Action,
    },
}
impl Ask {
    pub fn changes(&self) -> bool {
        !matches!(self, Self::Look | Self::Preview { .. })
    }
}

/// One request; blocking. `state`: where the engine keeps what it has to remember.
pub fn answer(ask: &Ask, state: &Path, log: &dyn Fn(String)) -> Result<Value, String> {
    let t = tuning::Tuner { file: state.join("system.json"), proc: PathBuf::from("/proc/sys") };
    match ask {
        Ask::Look => {
            let mut v = t.look()?;
            v["monitor"] = monitor::enabled(state).into();
            v["services"] = services::list().into();
            v["programs"] = json!({
                "haproxy": crate::forward::haproxy::find().map(|p| p.1).ok(),
                "nftables": program("nft").is_some(), "iperf3": program("iperf3").is_some(),
            });
            Ok(v)
        }
        Ask::Preview { profile } => t.preview(*profile),
        Ask::Apply { profile } => {
            let v = t.apply(*profile)?;
            log(format!("System profile {} applied on request", profile.name()));
            Ok(v)
        }
        Ask::Restore => {
            let v = t.restore()?;
            log("System profile taken back on request".into());
            Ok(v)
        }
        Ask::Forwarding { on } => {
            let v = t.forwarding(*on)?;
            log(format!("IP forwarding switched {} on request", if *on { "on" } else { "off" }));
            Ok(v)
        }
        Ask::Monitor { on } => {
            monitor::enable(state, *on)?;
            log(format!("Connection check every ten minutes switched {}", if *on { "on" } else { "off" }));
            Ok(json!({ "monitor": on }))
        }
        Ask::Service { unit, action } => {
            let v = services::act(*unit, *action)?;
            log(format!("{} {} on request", unit.name(), action.name()));
            Ok(v)
        }
    }
}

pub fn program(name: &str) -> Option<PathBuf> {
    ["/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}
