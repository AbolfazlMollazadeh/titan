//! Port forwarding rules: names, descriptions and switched-off entries.
//!
//! The setting `forward` in the tunnel's own file stays the only truth about what is
//! forwarded; `titan set NAME forward=...` and older versions keep working. This file
//! (`rules/NAME.toml`) adds what that list cannot hold. Whenever both are read, they are
//! brought together: an entry of `forward` without a rule gets one, and a rule that is
//! switched on but no longer in `forward` was removed there.
use crate::ports;
use crate::status::now;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

pub const MAX_RULES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// One entry of `forward`, always with its protocol: `443/tcp`, `8000-8010=9000-9010/both`.
    pub ports: String,
    pub enabled: bool,
    #[serde(default)]
    pub created: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    #[serde(default)]
    pub next: u32,
    #[serde(default, rename = "rule", skip_serializing_if = "Vec::is_empty")]
    pub list: Vec<Rule>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "do", rename_all = "lowercase", deny_unknown_fields)]
pub enum Change {
    Add {
        #[serde(default)]
        name: String,
        #[serde(default)]
        description: String,
        ports: String,
        #[serde(default = "yes")]
        enabled: bool,
    },
    Edit {
        id: u32,
        name: Option<String>,
        description: Option<String>,
        ports: Option<String>,
        enabled: Option<bool>,
    },
    Delete {
        id: u32,
    },
}
fn yes() -> bool {
    true
}

/// One entry in its normal form, with an explicit protocol.
pub fn normal(entry: &str, both: bool) -> Result<String, String> {
    let e: String = entry.chars().filter(|c| !c.is_whitespace()).collect();
    if e.contains(',') {
        return Err("one rule holds one port or one range".into());
    }
    ports::parse(&e, both)?;
    let (p, proto) = e.rsplit_once('/').unwrap_or((&e, if both { "both" } else { "tcp" }));
    // `443=443` and `443` are the same.
    let p = match p.split_once('=') {
        Some((a, b)) if a == b => a,
        _ => p,
    };
    Ok(format!("{p}/{proto}"))
}

fn clean(s: &str, max: usize, what: &str) -> Result<String, String> {
    let s = s.trim();
    if s.chars().count() > max {
        return Err(format!("the {what} is longer than {max} characters"));
    }
    if s.chars().any(char::is_control) {
        return Err(format!("the {what} contains control characters"));
    }
    Ok(s.into())
}

impl Rules {
    fn add(&mut self, name: &str, description: String, ports: String, enabled: bool) {
        self.next = self.next.max(self.list.iter().map(|r| r.id).max().unwrap_or(0) + 1).max(1);
        let name = if name.is_empty() {
            format!("Port {}", ports.split(['=', '/']).next().unwrap_or_default())
        } else {
            name.into()
        };
        self.list.push(Rule { id: self.next, name, description, ports, enabled, created: now() });
        self.next += 1;
    }
    /// The value of `forward` for the rules that are on.
    pub fn forward(&self) -> String {
        self.list.iter().filter(|r| r.enabled).map(|r| r.ports.as_str()).collect::<Vec<_>>().join(",")
    }
    /// Bring the rules in line with what `forward` says. True if something changed.
    pub fn reconcile(&mut self, forward: &str, both: bool) -> bool {
        let want: Vec<String> =
            forward.split(',').filter(|s| !s.trim().is_empty()).filter_map(|s| normal(s, both).ok()).collect();
        let before = self.clone();
        self.list.retain(|r| !r.enabled || want.contains(&r.ports));
        for w in want {
            if self.list.iter().any(|r| r.enabled && r.ports == w) {
                continue;
            }
            // Switched on again through `forward`.
            if let Some(r) = self.list.iter_mut().find(|r| r.ports == w) {
                r.enabled = true;
            } else {
                self.add("", String::new(), w, true);
            }
        }
        *self != before
    }
    pub fn apply(&mut self, c: &Change, both: bool) -> Result<(), String> {
        const NAME: usize = 40;
        const TEXT: usize = 200;
        match c {
            Change::Add { name, description, ports, enabled } => {
                if self.list.len() >= MAX_RULES {
                    return Err(format!("a tunnel holds at most {MAX_RULES} rules"));
                }
                let (name, text) = (clean(name, NAME, "name")?, clean(description, TEXT, "description")?);
                self.add(&name, text, normal(ports, both)?, *enabled);
            }
            Change::Edit { id, name, description, ports, enabled } => {
                let r =
                    self.list.iter_mut().find(|r| r.id == *id).ok_or_else(|| format!("no rule with number {id}"))?;
                if let Some(n) = name {
                    let n = clean(n, NAME, "name")?;
                    if n.is_empty() {
                        return Err("the rule needs a name".into());
                    }
                    r.name = n;
                }
                if let Some(d) = description {
                    r.description = clean(d, TEXT, "description")?;
                }
                if let Some(p) = ports {
                    r.ports = normal(p, both)?;
                }
                r.enabled = enabled.unwrap_or(r.enabled);
            }
            Change::Delete { id } => {
                let n = self.list.len();
                self.list.retain(|r| r.id != *id);
                if self.list.len() == n {
                    return Err(format!("no rule with number {id}"));
                }
            }
        }
        // Also between rules that are off: they could not be switched on together.
        for (i, a) in self.list.iter().enumerate() {
            for b in &self.list[i + 1..] {
                if ports::parse(&format!("{},{}", a.ports, b.ports), both).is_err() {
                    return Err(format!(
                        "{} and {} use the same listen port ({} and {})",
                        a.name, b.name, a.ports, b.ports
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Directory of the rule files.
#[derive(Clone, Debug)]
pub struct Shelf(pub PathBuf);
impl Shelf {
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(format!("{name}.toml"))
    }
    /// A damaged file costs names and descriptions, never the forwarding itself.
    pub fn load(&self, name: &str) -> Rules {
        fs::read_to_string(self.path(name)).ok().and_then(|s| toml::from_str(&s).ok()).unwrap_or_default()
    }
    pub fn save(&self, name: &str, r: &Rules) -> Result<(), String> {
        let (path, tmp) = (self.path(name), self.0.join(format!(".{name}.tmp")));
        let text = toml::to_string(r).map_err(|e| e.to_string())?;
        let write = || {
            fs::create_dir_all(&self.0)?;
            let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            fs::rename(&tmp, &path)
        };
        write().map_err(|e: std::io::Error| format!("{}: {e}", path.display()))
    }
    pub fn remove(&self, name: &str) {
        let _ = fs::remove_file(self.path(name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn add(p: &str) -> Change {
        Change::Add { name: String::new(), description: String::new(), ports: p.into(), enabled: true }
    }
    #[test]
    fn normal_form() {
        assert_eq!(normal(" 443 = 443 ", false).unwrap(), "443/tcp");
        assert_eq!(normal("53", true).unwrap(), "53/both");
        assert_eq!(normal("1-3=5-7/udp", true).unwrap(), "1-3=5-7/udp");
        assert!(normal("1,2", false).is_err() && normal("", false).is_err() && normal("1;id", false).is_err());
    }
    #[test]
    fn follows_the_forward_setting() {
        let mut r = Rules::default();
        assert!(r.reconcile("443,8443=1/udp", false));
        assert_eq!(r.list.len(), 2);
        r.apply(
            &Change::Edit { id: 1, name: Some("Web".into()), description: None, ports: None, enabled: Some(false) },
            false,
        )
        .unwrap();
        assert_eq!(r.forward(), "8443=1/udp");
        assert!(!r.reconcile("8443=1/udp", false)); // the switched-off rule stays
        assert!(r.reconcile("443", false)); // switched on by the CLI, the other one removed
        assert_eq!((r.list.len(), r.list[0].name.as_str(), r.list[0].enabled), (1, "Web", true));
        assert!(!r.reconcile("443/tcp", false));
    }
    #[test]
    fn refuses_conflicts_and_bad_text() {
        let mut r = Rules::default();
        r.apply(&add("100-200"), false).unwrap();
        assert!(r.clone().apply(&add("150"), false).unwrap_err().contains("same listen port"));
        r.apply(&add("150/udp"), false).unwrap();
        assert!(r.apply(&Change::Delete { id: 9 }, false).is_err());
        let long = Change::Edit { id: 1, name: Some("x".repeat(41)), description: None, ports: None, enabled: None };
        assert!(r.apply(&long, false).is_err());
        r.apply(&Change::Delete { id: 2 }, false).unwrap();
        r.apply(&add("9"), false).unwrap();
        assert_eq!(r.list[1].id, 3); // numbers are not used again
    }
}
