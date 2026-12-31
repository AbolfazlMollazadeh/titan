//! Three services of other programs that belong to forwarding. No other unit can be named.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Unit {
    Haproxy,
    Danted,
    Sockd,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Start,
    Stop,
    Restart,
    Reload,
    Enable,
    Disable,
}
impl Unit {
    pub const ALL: [Self; 3] = [Self::Haproxy, Self::Danted, Self::Sockd];
    pub fn name(self) -> &'static str {
        match self {
            Self::Haproxy => "haproxy",
            Self::Danted => "danted",
            Self::Sockd => "sockd",
        }
    }
    fn about(self) -> &'static str {
        match self {
            Self::Haproxy => "TCP proxy. TITAN's HAProxy forwarding engine runs apart from this service.",
            Self::Danted => "SOCKS server (Dante, Debian and Ubuntu package)",
            Self::Sockd => "SOCKS server (Dante, built from source)",
        }
    }
}
impl Action {
    pub fn name(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Reload => "reload",
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }
}

fn systemctl(args: &[&str]) -> Result<String, String> {
    ask("systemctl", args)
}
/// Start with the server, or not. `systemctl` itself writes the links, and on Debian also those
/// of an old start script, which the sandbox of the engine forbids; the service manager may.
fn at_boot(unit: &str, on: bool) -> Result<(), String> {
    const M: [&str; 4] =
        ["call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager"];
    let bus = |rest: &[&str]| ask("busctl", &[&["--system"], &M[..], rest].concat());
    let done = if on {
        bus(&["EnableUnitFiles", "asbb", "1", unit, "false", "true"])
    } else {
        bus(&["DisableUnitFiles", "asb", "1", unit, "false"])
    };
    match done {
        Ok(_) => bus(&["Reload"]).map(drop),
        Err(e) => {
            // Without a bus.
            let a = if on { Action::Enable } else { Action::Disable };
            systemctl(&["--no-ask-password", a.name(), unit]).map(drop).map_err(|f| format!("{f} ({e})"))
        }
    }
}
fn ask(program: &str, args: &[&str]) -> Result<String, String> {
    let mut c = Command::new(program);
    // A unit that hangs must not hold the engine's answer for minutes.
    let o = c.args(args).env("SYSTEMD_PAGER", "").output().map_err(|e| format!("{program}: {e}"))?;
    if o.status.success() {
        return Ok(String::from_utf8_lossy(&o.stdout).into_owned());
    }
    let e = String::from_utf8_lossy(&o.stderr);
    let e = e.lines().find(|l| l.starts_with("Failed")).or(e.lines().last());
    Err(e.unwrap_or("no reason was given").chars().take(300).collect())
}
fn parse(u: Unit, text: &str) -> Value {
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).unwrap_or("");
    let there = get("LoadState") == "loaded";
    let mut v = json!({ "unit": u, "about": u.about(), "installed": there });
    if there {
        v["state"] = get("ActiveState").into();
        v["detail"] = get("SubState").into();
        v["result"] = get("Result").into();
        v["at_boot"] = (get("UnitFileState") == "enabled").into();
        v["can_reload"] = (get("CanReload") == "yes").into();
        v["memory"] = get("MemoryCurrent").parse::<u64>().ok().into();
        v["since"] = get("ActiveEnterTimestamp").into();
    }
    v
}
pub fn look(u: Unit) -> Value {
    let unit = format!("{}.service", u.name());
    let p = "LoadState,ActiveState,SubState,Result,UnitFileState,CanReload,MemoryCurrent,ActiveEnterTimestamp";
    match systemctl(&["show", "-p", p, &unit]) {
        Ok(t) => parse(u, &t),
        Err(e) => json!({ "unit": u, "about": u.about(), "installed": false, "error": e }),
    }
}
pub fn list() -> Vec<Value> {
    Unit::ALL.map(look).into()
}
pub fn act(u: Unit, a: Action) -> Result<Value, String> {
    if look(u)["installed"] != true {
        return Err(format!("{} is not installed on this server", u.name()));
    }
    let unit = format!("{}.service", u.name());
    if u == Unit::Haproxy && matches!(a, Action::Start | Action::Restart | Action::Reload) {
        // A file with a mistake would end a service that runs.
        let (p, _) = crate::forward::haproxy::find()?;
        let o =
            Command::new(p).args(["-c", "-q", "-f", "/etc/haproxy/haproxy.cfg"]).output().map_err(|e| e.to_string())?;
        if !o.status.success() {
            let e = String::from_utf8_lossy(&o.stderr);
            let e = e.lines().find(|l| l.contains("ALERT")).unwrap_or("see: haproxy -c -f /etc/haproxy/haproxy.cfg");
            return Err(format!("/etc/haproxy/haproxy.cfg has a mistake, nothing was done: {e}"));
        }
    }
    match a {
        Action::Enable | Action::Disable => at_boot(&unit, a == Action::Enable)?,
        _ => systemctl(&["--no-ask-password", "--job-mode=replace", a.name(), &unit]).map(drop)?,
    }
    // A program that ends at once has not started.
    if matches!(a, Action::Start | Action::Restart) {
        std::thread::sleep(std::time::Duration::from_millis(700));
    }
    let v = look(u);
    if matches!(a, Action::Start | Action::Restart) && v["state"] != "active" {
        return Err(format!("{} did not stay up: see 'journalctl -u {}' on the server", u.name(), u.name()));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_these() {
        for bad in ["ssh", "haproxy.service", "titan", "../x", "haproxy;id"] {
            assert!(serde_json::from_value::<Unit>(json!(bad)).is_err());
        }
        assert!(serde_json::from_value::<Action>(json!("mask")).is_err());
        let v = parse(
            Unit::Danted,
            "LoadState=loaded\nActiveState=active\nUnitFileState=disabled\nMemoryCurrent=[not set]\n",
        );
        assert!(v["installed"] == true && v["state"] == "active" && v["at_boot"] == false && v["memory"].is_null());
        assert_eq!(parse(Unit::Sockd, "LoadState=not-found\n")["installed"], false);
    }
}
