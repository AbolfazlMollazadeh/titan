//! Who changed what on this server's engine. Names and keys only, never values: those may be
//! secrets.
use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Mutex;

const MAX: u64 = 512 << 10;

pub struct Audit {
    file: PathBuf,
    lock: Mutex<()>,
}
/// Requests that change nothing, or belong to a test that leaves nothing behind.
const QUIET: [&str; 20] = [
    "version",
    "list",
    "status",
    "probe",
    "capabilities",
    "labserve",
    "labmeasure",
    "users",
    "lablook",
    "labprove",
    "labstop",
    "path",
    "overview",
    "balancers",
    "logs",
    "release",
    "bench",
    "ping",
    "iperf",
    "audit",
];

impl Audit {
    pub fn new(file: PathBuf) -> Self {
        Self { file, lock: Mutex::default() }
    }
    fn old(&self) -> PathBuf {
        self.file.with_extension("old")
    }
    /// `q`: the request as it came; `by`: which program sent it.
    pub fn note(&self, by: &str, q: &Value, r: &Result<Value, String>) {
        let op = q["op"].as_str().unwrap_or_default();
        let spec = &q["spec"];
        let look = q["dry"] == true || spec["dry"] == true || !spec["temporary"].is_null();
        let harmless = op == "system" && matches!(q["ask"]["do"].as_str(), Some("look" | "preview"));
        // Tests make and remove many tunnels of their own.
        let test = op == "delete" && q["name"].as_str().is_some_and(|n| n.starts_with("lab-"));
        if QUIET.contains(&op) || look || harmless || test {
            return;
        }
        let name = q["name"].as_str().or(spec["name"].as_str()).or(q["ask"]["unit"].as_str()).unwrap_or_default();
        let mut keys: Vec<&str> =
            q["changes"].as_array().into_iter().flatten().filter_map(|c| c[0].as_str().or(c["do"].as_str())).collect();
        keys.extend(["do", "profile", "action"].iter().filter_map(|k| q["ask"][k].as_str()));
        keys.extend(q["ask"]["on"].as_bool().map(|on| if on { "on" } else { "off" }));
        let mut v = json!({ "at": crate::status::now(), "by": by, "op": op, "name": name, "ok": r.is_ok() });
        if !keys.is_empty() {
            v["what"] = keys.join(", ").into();
        }
        if let Err(e) = r {
            v["error"] = e.chars().take(200).collect::<String>().into();
        }
        let _l = self.lock.lock();
        if std::fs::metadata(&self.file).is_ok_and(|m| m.len() > MAX) {
            let _ = std::fs::rename(&self.file, self.old());
        }
        if let Some(d) = self.file.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let f = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(&self.file);
        let _ = f.and_then(|mut f| writeln!(f, "{v}"));
    }
    /// The latest first.
    pub fn read(&self, max: usize) -> Vec<Value> {
        let text = |p: PathBuf| std::fs::read_to_string(p).unwrap_or_default();
        let new = text(self.file.clone());
        let mut v: Vec<Value> = new.lines().rev().take(max).filter_map(|l| serde_json::from_str(l).ok()).collect();
        if v.len() < max {
            let rest = max - v.len();
            v.extend(text(self.old()).lines().rev().take(rest).filter_map(|l| serde_json::from_str(l).ok()));
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn values_are_not_kept() {
        let f = std::env::temp_dir().join(format!("titan-audit-{}", std::process::id())).join("audit.log");
        let a = Audit::new(f.clone());
        a.note("cli", &json!({ "op": "set", "name": "a", "changes": [["socks_auth", "me:geheim"]] }), &Ok(json!({})));
        a.note("panel", &json!({ "op": "create", "spec": { "name": "b", "token": "geheim" } }), &Err("no".into()));
        a.note("panel", &json!({ "op": "create", "spec": { "name": "b", "dry": true } }), &Ok(json!({})));
        a.note("cli", &json!({ "op": "list" }), &Ok(json!({})));
        let v = a.read(10);
        assert_eq!(v.len(), 2);
        assert!(v[0]["name"] == "b" && v[0]["ok"] == false && v[1]["what"] == "socks_auth" && v[1]["by"] == "cli");
        assert!(!std::fs::read_to_string(&f).unwrap().contains("geheim"));
        std::fs::remove_dir_all(f.parent().unwrap()).unwrap();
    }
}
