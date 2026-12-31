//! Profiles of kernel settings. Nothing is written to `/etc/sysctl.*`: TITAN keeps what it
//! has changed and what was there before, sets it again after a restart of the server, and
//! gives a value back only if nobody else has changed it in the meantime.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// Highest throughput: large buffers and queues.
    Fast,
    /// For servers that do other work too.
    Balance,
    /// Short queues and busy polling.
    Latency,
}
impl Profile {
    pub const ALL: [Self; 3] = [Self::Fast, Self::Balance, Self::Latency];
    pub fn name(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Balance => "balance",
            Self::Latency => "latency",
        }
    }
    fn note(self) -> &'static str {
        match self {
            Self::Fast => "Large buffers for the highest throughput over long paths. Uses more memory under load.",
            Self::Balance => "Moderate buffers. Suits servers that also do other work.",
            Self::Latency => "Short queues and busy polling. Costs CPU time, also while little is going on.",
        }
    }
}

struct Key {
    name: &'static str,
    /// In the order of `Profile::ALL`; empty = this profile leaves it alone.
    value: [&'static str; 3],
    effect: &'static str,
}
const fn key(name: &'static str, value: [&'static str; 3], effect: &'static str) -> Key {
    Key { name, value, effect }
}
const KEYS: [Key; 16] = [
    key("net.core.rmem_max", ["67108864", "16777216", "16777216"], "Largest receive buffer any program may ask for"),
    key("net.core.wmem_max", ["67108864", "16777216", "16777216"], "Largest send buffer any program may ask for"),
    key(
        "net.ipv4.tcp_rmem",
        ["4096 131072 67108864", "4096 131072 16777216", "4096 131072 16777216"],
        "Receive buffer of every TCP connection on this server",
    ),
    key(
        "net.ipv4.tcp_wmem",
        ["4096 65536 67108864", "4096 65536 16777216", "4096 65536 16777216"],
        "Send buffer of every TCP connection on this server",
    ),
    key(
        "net.ipv4.udp_rmem_min",
        ["16384", "8192", "16384"],
        "Receive buffer every UDP socket keeps under memory pressure",
    ),
    key("net.core.netdev_max_backlog", ["16384", "5000", "2000"], "Packets that may wait for a CPU"),
    key(
        "net.core.somaxconn",
        ["8192", "4096", "4096"],
        "Connections that may wait to be accepted by any server program",
    ),
    key("net.core.default_qdisc", ["fq", "fq", "fq"], "Queue of network interfaces that come up from now on"),
    key(
        "net.ipv4.tcp_congestion_control",
        ["bbr", "bbr", "bbr"],
        "How new TCP connections of all programs find their speed",
    ),
    key("net.ipv4.tcp_mtu_probing", ["1", "1", "1"], "TCP finds smaller paths by itself when ICMP is filtered"),
    key("net.ipv4.tcp_window_scaling", ["1", "1", "1"], "TCP may have more than 64 KiB under way"),
    key("net.ipv4.tcp_sack", ["1", "1", "1"], "TCP sends only what was lost again"),
    key(
        "net.ipv4.tcp_fastopen",
        ["3", "3", "3"],
        "Programs that ask for it save one round trip at the start of a connection",
    ),
    key("net.ipv4.tcp_notsent_lowat", ["", "", "131072"], "Unsent data a TCP connection may hold back in the kernel"),
    key(
        "net.core.busy_poll",
        ["", "", "50"],
        "Programs that wait for packets poll the network card for 50 microseconds: more CPU",
    ),
    key("net.core.busy_read", ["", "", "50"], "The same for blocking reads: more CPU"),
];
const FORWARD: &str = "net.ipv4.ip_forward";

/// A value TITAN has set, and what was there before.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Mark {
    before: String,
    value: String,
}
#[derive(Debug, Default, Serialize, Deserialize)]
struct Snapshot {
    #[serde(default)]
    profile: Option<Profile>,
    #[serde(default)]
    marks: BTreeMap<String, Mark>,
    #[serde(default)]
    forwarding: Option<Mark>,
    #[serde(default)]
    boot: String,
}

pub struct Tuner {
    pub file: PathBuf,
    pub proc: PathBuf,
}
fn plain(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}
fn boot() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().into()
}

impl Tuner {
    fn path(&self, k: &str) -> PathBuf {
        self.proc.join(k.replace('.', "/"))
    }
    fn get(&self, k: &str) -> Option<String> {
        std::fs::read_to_string(self.path(k)).ok().map(|s| plain(&s))
    }
    fn put(&self, k: &str, v: &str) -> Result<(), String> {
        std::fs::write(self.path(k), v).map_err(|e| format!("{k} = {v}: {e}"))?;
        match self.get(k) {
            Some(now) if now == v => Ok(()),
            now => Err(format!("{k} = {v}: the kernel keeps {}", now.unwrap_or_default())),
        }
    }
    fn load(&self) -> Result<Snapshot, String> {
        match std::fs::read_to_string(&self.file) {
            Ok(s) => serde_json::from_str(&s).map_err(|_| format!("{} is damaged", self.file.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Snapshot::default()),
            Err(e) => Err(format!("{}: {e}", self.file.display())),
        }
    }
    fn save(&self, s: &mut Snapshot) -> Result<(), String> {
        s.boot = boot();
        crate::config::write(&self.file, &serde_json::to_string_pretty(s).map_err(|e| e.to_string())?)
    }

    pub fn look(&self) -> Result<Value, String> {
        let s = self.load()?;
        let ours = s.marks.iter().filter(|(k, m)| self.get(k).as_deref() == Some(&m.value)).count();
        Ok(json!({
            "profile": s.profile, "changed": s.marks.len(), "still_set": ours,
            "profiles": Profile::ALL.iter().map(|p| json!({ "id": p, "note": p.note() })).collect::<Vec<_>>(),
            "forwarding": self.get(FORWARD).as_deref() == Some("1"), "forwarding_by_titan": s.forwarding.is_some(),
            "congestion": self.get("net.ipv4.tcp_congestion_control"),
        }))
    }

    pub fn preview(&self, p: Profile) -> Result<Value, String> {
        let s = self.load()?;
        let rows = KEYS.iter().filter(|k| !k.value[p as usize].is_empty()).map(|k| {
            let (now, want) = (self.get(k.name), k.value[p as usize]);
            let foreign = s.marks.get(k.name).is_some_and(|m| now.as_deref() != Some(&m.value));
            json!({ "key": k.name, "current": now, "proposed": want, "effect": k.effect,
                "change": now.as_deref().is_some_and(|n| n != want),
                "requirement": if now.is_none() { "Not available on this server; it will be left out" }
                    else if foreign { "Changed by somebody else since TITAN set it" } else { "None; no restart needed" } })
        });
        let rows: Vec<_> = rows.collect();
        // Settings of the profile before that this one does not have go back.
        let back =
            s.marks.iter().filter(|(k, _)| !KEYS.iter().any(|x| x.name == *k && !x.value[p as usize].is_empty()));
        let back: Vec<_> =
            back.map(|(k, m)| json!({ "key": k, "current": self.get(k), "proposed": m.before })).collect();
        Ok(json!({ "profile": p, "note": p.note(), "rows": rows, "given_back": back,
            "scope": "These settings are for the whole server: every program on it is affected." }))
    }

    /// All or nothing.
    pub fn apply(&self, p: Profile) -> Result<Value, String> {
        let mut s = self.load()?;
        let old: BTreeMap<_, _> = std::mem::take(&mut s.marks);
        let (mut undo, mut left) = (Vec::<(String, String)>::new(), Vec::new());
        let mut work = || -> Result<BTreeMap<String, Mark>, String> {
            let mut marks = BTreeMap::new();
            for k in &KEYS {
                let want = k.value[p as usize];
                let Some(now) = self.get(k.name) else {
                    if !want.is_empty() {
                        left.push(json!({ "key": k.name, "reason": "not available on this server" }));
                    }
                    continue;
                };
                let mark = old.get(k.name).filter(|m| m.value == now);
                if want.is_empty() {
                    if let Some(m) = mark {
                        undo.push((k.name.into(), now.clone()));
                        self.put(k.name, &m.before)?;
                    }
                    continue;
                }
                let before = mark.map_or(now.clone(), |m| m.before.clone());
                if now != want {
                    undo.push((k.name.into(), now.clone()));
                    if let Err(e) = self.put(k.name, want) {
                        // A kernel without BBR or fq is no reason to refuse the rest.
                        if matches!(k.name, "net.ipv4.tcp_congestion_control" | "net.core.default_qdisc") {
                            left.push(json!({ "key": k.name, "reason": e }));
                            undo.pop();
                            continue;
                        }
                        return Err(e);
                    }
                }
                if before != want {
                    marks.insert(k.name.to_string(), Mark { before, value: want.into() });
                }
            }
            Ok(marks)
        };
        let r = work().and_then(|marks| {
            s.marks = marks;
            s.profile = Some(p);
            self.save(&mut s)
        });
        if let Err(e) = r {
            let back = undo.iter().rev().filter(|(k, v)| self.put(k, v).is_err()).count();
            return Err(format!(
                "{e}; {}",
                if back == 0 { "nothing was changed" } else { "some values could not be put back" }
            ));
        }
        Ok(json!({ "profile": p, "changed": s.marks.len(), "left_out": left }))
    }

    pub fn restore(&self) -> Result<Value, String> {
        let mut s = self.load()?;
        if s.profile.is_none() {
            return Err("no profile was applied".into());
        }
        let (mut kept, mut failed, mut done) = (Vec::new(), Vec::new(), 0);
        for (k, m) in std::mem::take(&mut s.marks) {
            let now = self.get(&k);
            if now.as_deref() != Some(&m.value) {
                kept.push(json!({ "key": k, "current": now }));
            } else if let Err(e) = self.put(&k, &m.before) {
                failed.push(e);
                s.marks.insert(k, m);
            } else {
                done += 1;
            }
        }
        if failed.is_empty() {
            s.profile = None;
        }
        self.save(&mut s)?;
        if failed.is_empty() {
            Ok(
                json!({ "restored": done, "kept": kept, "note": "Values somebody else has changed since were left as they are." }),
            )
        } else {
            Err(failed.join("; "))
        }
    }

    pub fn forwarding(&self, on: bool) -> Result<Value, String> {
        let mut s = self.load()?;
        let now = self.get(FORWARD).ok_or("this server has no IPv4 forwarding switch")?;
        if on {
            if now != "1" {
                self.put(FORWARD, "1")?;
                s.forwarding = Some(Mark { before: now, value: "1".into() });
            }
        } else {
            let Some(m) = s.forwarding.take() else {
                return Err(if now == "1" {
                    "IP forwarding was switched on by somebody else, not by TITAN; it is left as it is".into()
                } else {
                    "IP forwarding is off already".into()
                });
            };
            if now == m.value {
                self.put(FORWARD, &m.before)?;
            }
        }
        self.save(&mut s)?;
        Ok(json!({ "forwarding": self.get(FORWARD).as_deref() == Some("1") }))
    }

    /// After a restart of the server: set again what an administrator had asked for. A key
    /// that now starts with another value than before was changed on purpose and is left.
    pub fn resume(&self) -> Result<Vec<String>, String> {
        let mut s = self.load()?;
        if s.boot == boot() || (s.profile.is_none() && s.forwarding.is_none()) {
            return Ok(vec![]);
        }
        let mut said = Vec::new();
        let mut again = |k: &str, m: &Mark| match self.get(k) {
            Some(now) if now == m.value => true,
            Some(now) if now == m.before => match self.put(k, &m.value) {
                Ok(()) => true,
                Err(e) => {
                    said.push(e);
                    false
                }
            },
            now => {
                said.push(format!("{k} is {} now; the system profile leaves it", now.unwrap_or_default()));
                false
            }
        };
        s.marks.retain(|k, m| again(k, m));
        if let Some(m) = s.forwarding.clone()
            && !again(FORWARD, &m)
        {
            s.forwarding = None;
        }
        self.save(&mut s)?;
        Ok(said)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tuner(name: &str) -> Tuner {
        let d = std::env::temp_dir().join(format!("titan-tune-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for k in &KEYS {
            let p = d.join("sys").join(k.name.replace('.', "/"));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "4096\t10 20\n").unwrap();
        }
        std::fs::write(d.join("sys/net/ipv4/ip_forward"), "0\n").unwrap();
        Tuner { file: d.join("state/system.json"), proc: d.join("sys") }
    }
    #[test]
    fn apply_and_restore_respect_others() {
        let t = tuner("a");
        let v = t.preview(Profile::Fast).unwrap();
        assert_eq!(v["rows"].as_array().unwrap().len(), 13);
        assert!(!t.file.exists() && t.get("net.core.rmem_max").unwrap() == "4096 10 20", "a preview changes nothing");
        t.apply(Profile::Latency).unwrap();
        assert_eq!(t.get("net.core.busy_poll").unwrap(), "50");
        t.apply(Profile::Fast).unwrap();
        assert_eq!(t.get("net.core.busy_poll").unwrap(), "4096 10 20", "not part of the other profile");
        assert_eq!(t.get("net.core.rmem_max").unwrap(), "67108864");
        t.put("net.core.wmem_max", "777").unwrap();
        let r = t.restore().unwrap();
        assert_eq!(r["kept"][0]["key"], "net.core.wmem_max");
        assert_eq!(t.get("net.core.wmem_max").unwrap(), "777");
        assert_eq!(t.get("net.core.rmem_max").unwrap(), "4096 10 20", "the value before the first profile");
        assert!(t.restore().is_err());
    }
    #[test]
    fn a_failure_changes_nothing() {
        let t = tuner("b");
        let p = t.path("net.core.somaxconn");
        std::fs::remove_file(&p).unwrap();
        std::fs::create_dir(&p).unwrap();
        // Not readable: left out, the rest is applied.
        assert_eq!(t.apply(Profile::Balance).unwrap()["left_out"][0]["key"], "net.core.somaxconn");
        assert_eq!(t.restore().unwrap()["kept"].as_array().unwrap().len(), 0);
        assert_eq!(t.get("net.core.rmem_max").unwrap(), "4096 10 20");
    }
    #[test]
    fn after_a_restart() {
        let t = tuner("c");
        t.apply(Profile::Fast).unwrap();
        t.forwarding(true).unwrap();
        assert!(t.resume().unwrap().is_empty(), "same boot");
        let mut s = t.load().unwrap();
        for k in &KEYS {
            std::fs::write(t.path(k.name), "4096 10 20").unwrap();
        }
        t.put(FORWARD, "0").unwrap();
        t.put("net.core.wmem_max", "5").unwrap();
        s.boot = "another".into();
        std::fs::write(&t.file, serde_json::to_string(&s).unwrap()).unwrap();
        let said = t.resume().unwrap();
        assert!(said.len() == 1 && said[0].contains("wmem_max"), "{said:?}");
        assert_eq!(t.get("net.core.rmem_max").unwrap(), "67108864");
        assert_eq!(t.get(FORWARD).unwrap(), "1");
        assert_eq!(t.get("net.core.wmem_max").unwrap(), "5");
        t.forwarding(false).unwrap();
        assert_eq!(t.get(FORWARD).unwrap(), "0");
        t.put(FORWARD, "1").unwrap();
        assert!(t.forwarding(false).is_err(), "not ours");
    }
}
