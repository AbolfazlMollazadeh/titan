//! Forwarding by an installed HAProxy: TCP only.
//!
//! TITAN runs an instance of its own with a file of its own; the server's HAProxy service
//! and its configuration are not touched. A new file is checked before it is used, and a
//! change of ports hands the listening sockets to the new process, so that connections
//! that are open go on.
use super::kernel::{Run, runs};
use crate::config::{Direct, Tunnel};
use crate::status::Status;
use std::collections::HashMap;
use std::fmt::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};

/// Where sockets and files of running tunnels are.
pub static RUN: OnceLock<PathBuf> = OnceLock::new();
const PLACES: [&str; 3] = ["/usr/sbin/haproxy", "/usr/local/sbin/haproxy", "/usr/bin/haproxy"];
const MAX_CONNECTIONS: u32 = 20_000;

/// The program and its version; `Err` = why it cannot be used.
pub fn find() -> Result<(PathBuf, String), String> {
    let p = PLACES.iter().map(PathBuf::from).find(|p| p.is_file());
    let p = p.ok_or("HAProxy is not installed on this server (package haproxy, version 2.0 or newer)")?;
    let o = std::process::Command::new(&p).arg("-v").output().map_err(|e| format!("cannot run HAProxy: {e}"))?;
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    let v = version(&text).ok_or("cannot read the version of HAProxy")?;
    if v.0 < 2 {
        return Err(format!("HAProxy {}.{} is too old; 2.0 or newer is needed", v.0, v.1));
    }
    let word = text.split_whitespace().skip_while(|w| *w != "version").nth(1).unwrap_or("?");
    Ok((p, word.to_string()))
}
fn version(s: &str) -> Option<(u32, u32)> {
    let v = s.split_whitespace().skip_while(|w| *w != "version").nth(1)?;
    let mut n = v.split(['.', '-']);
    Some((n.next()?.parse().ok()?, n.next()?.parse().ok()?))
}

pub struct Proxy {
    program: PathBuf,
    iface: String,
    own: IpAddr,
    peer: IpAddr,
    bind: Option<IpAddr>,
    dir: PathBuf,
    name: String,
    now: tokio::sync::Mutex<Now>,
    st: Arc<Status>,
}
#[derive(Default)]
struct Now {
    child: Option<Child>,
    /// Processes that still serve connections of before a change.
    old: Vec<Child>,
    runs: Vec<Run>,
    private: Vec<Run>,
    turn: u32,
    /// Bytes from and to users and connections of the processes before this one.
    before: HashMap<String, [u64; 4]>,
}

impl Proxy {
    pub fn new(t: &Tunnel, d: &Direct, st: &Arc<Status>) -> Result<Self, String> {
        let (program, version) = find()?;
        let dir = RUN.get().cloned().unwrap_or_else(|| "/run/titan".into()).join("haproxy");
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        check_udp(&runs(t.forward(), t.transport.both())?)?;
        st.log(format!("Forwarding engine: HAProxy {version}"));
        Ok(Self {
            program,
            iface: t.iface(),
            own: d.address.ip,
            peer: d.peer_address,
            bind: t.relay.bind,
            dir,
            name: t.name.clone(),
            now: tokio::sync::Mutex::default(),
            st: st.clone(),
        })
    }
    fn path(&self, turn: u32, end: &str) -> PathBuf {
        self.dir.join(format!("{}.{turn}.{end}", self.name))
    }
    fn file(&self, turn: u32, runs: &[Run], private: &[Run]) -> String {
        // Two descriptors for each connection, and some for the program itself.
        let limit = crate::system::open_files().unwrap_or(1024);
        let most = MAX_CONNECTIONS.min((limit.saturating_sub(200) / 2) as u32).max(100);
        let mut s = format!(
            "# Written by TITAN for tunnel {}. Changes are lost.\n\
             global\n maxconn {most}\n stats socket {} mode 600 level admin expose-fd listeners\n\
             hard-stop-after 1h\n log stderr format raw daemon notice\n\
             defaults\n mode tcp\n maxconn {most}\n timeout connect 10s\n timeout client 1h\n timeout server 1h\n\
             option clitcpka\n option srvtcpka\n retries 2\n",
            self.name,
            self.path(turn, "sock").display()
        );
        let mut one = |r: &Run, bind: String| {
            let to = if r.lo == r.target { String::new() } else { format!(":{}", r.target) };
            let to = if r.lo == r.hi && to.is_empty() { format!(":{}", r.lo) } else { to };
            let ports = if r.lo == r.hi { r.lo.to_string() } else { format!("{}-{}", r.lo, r.hi) };
            let _ = writeln!(
                s,
                "listen p{}\n bind {bind}:{ports}\n server titan {}{to} source {} interface {}",
                r.lo, self.peer, self.own, self.iface
            );
        };
        for r in runs {
            one(r, self.bind.map_or("*".into(), |b| b.to_string()));
        }
        for r in private {
            one(r, "127.0.0.1".into());
        }
        s
    }
    pub async fn start(&self, spec: &str) -> Result<(), String> {
        let mut n = self.now.lock().await;
        self.apply(&mut n, runs(spec, false)?, vec![]).await
    }
    /// Would HAProxy take this? Starts nothing.
    pub async fn check(&self, spec: &str) -> Result<(), String> {
        let r = runs(spec, false)?;
        if r.is_empty() {
            return Ok(());
        }
        let file = self.path(0, "check");
        std::fs::write(&file, self.file(0, &r, &[])).map_err(|e| format!("{}: {e}", file.display()))?;
        let r = self.valid(&file).await;
        let _ = std::fs::remove_file(&file);
        r
    }
    async fn valid(&self, file: &PathBuf) -> Result<(), String> {
        let o = Command::new(&self.program).arg("-c").arg("-f").arg(file).output().await.map_err(|e| e.to_string())?;
        if o.status.success() {
            return Ok(());
        }
        let e = String::from_utf8_lossy(&o.stderr).into_owned();
        let e = e.lines().find(|l| l.contains("ALERT")).unwrap_or("no reason given");
        Err(format!("HAProxy refused the configuration: {e}"))
    }
    pub async fn change(&self, spec: &str, both: bool) -> Result<(), String> {
        let r = runs(spec, both)?;
        check_udp(&r)?;
        let mut n = self.now.lock().await;
        let private = n.private.clone();
        self.apply(&mut n, r, private).await
    }
    pub async fn private(&self, port: u16, target: Option<u16>) -> Result<(), String> {
        let mut n = self.now.lock().await;
        let mut p = n.private.clone();
        p.retain(|r| r.lo != port);
        p.extend(target.map(|target| Run { udp: false, lo: port, hi: port, target }));
        let r = n.runs.clone();
        self.apply(&mut n, r, p).await
    }

    /// Check, start, and only then let the former process go.
    async fn apply(&self, n: &mut Now, runs: Vec<Run>, private: Vec<Run>) -> Result<(), String> {
        n.old.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
        if runs.is_empty() && private.is_empty() {
            // Nothing to serve; HAProxy refuses a file without listeners.
            if let Some(c) = n.child.take() {
                soft_stop(&c);
                n.old.push(c);
            }
            (n.runs, n.private) = (runs, private);
            return Ok(());
        }
        let turn = n.turn + 1;
        let (file, sock) = (self.path(turn, "cfg"), self.path(turn, "sock"));
        std::fs::write(&file, self.file(turn, &runs, &private)).map_err(|e| format!("{}: {e}", file.display()))?;
        let gone = |p: &PathBuf| drop(std::fs::remove_file(p));
        if let Err(e) = self.valid(&file).await {
            gone(&file);
            return Err(e);
        }
        // The former process answers no more questions once it was told to go.
        let seen = if n.child.is_some() { self.statistics(n.turn).await } else { None }.unwrap_or_default();
        let mut c = Command::new(&self.program);
        c.arg("-db").arg("-f").arg(&file).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
        if let Some(pid) = n.child.as_ref().and_then(Child::id) {
            c.arg("-x").arg(self.path(n.turn, "sock")).arg("-sf").arg(pid.to_string());
        }
        let mut child = c.kill_on_drop(true).spawn().map_err(|e| format!("cannot start HAProxy: {e}"))?;
        let mut said = child.stderr.take().map(|e| BufReader::new(e).lines());
        let mut last = String::new();
        let ready = async {
            loop {
                if tokio::net::UnixStream::connect(&sock).await.is_ok() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        };
        let words = async {
            if let Some(l) = &mut said {
                while let Ok(Some(x)) = l.next_line().await {
                    if x.contains("ALERT") || last.is_empty() {
                        last = x;
                    }
                }
            }
        };
        let up = tokio::select! {
            biased;
            up = tokio::time::timeout(Duration::from_secs(5), ready) => up.is_ok(),
            () = words => false,
        };
        if !up {
            // The former process keeps its ports: nothing has changed.
            drop(child);
            gone(&file);
            gone(&sock);
            return Err(format!("HAProxy did not start: {last}"));
        }
        if let Some(l) = said {
            let st = self.st.clone();
            tokio::spawn(async move {
                let mut l = l;
                while let Ok(Some(x)) = l.next_line().await {
                    if x.contains("ALERT") || x.contains("emerg") || x.contains("alert") {
                        st.log(format!("HAProxy: {x}"));
                    }
                }
            });
        }
        if n.turn > 0 {
            gone(&self.path(n.turn, "cfg"));
        }
        for (k, v) in seen {
            let b = n.before.entry(k).or_default();
            (b[0], b[1], b[3]) = (b[0] + v[0], b[1] + v[1], b[3] + v[3]);
        }
        if n.turn > 0 {
            gone(&self.path(n.turn, "sock"));
        }
        if let Some(c) = n.child.replace(child) {
            n.old.push(c);
        }
        (n.runs, n.private, n.turn) = (runs, private, turn);
        Ok(())
    }

    /// Has the process ended by itself?
    pub async fn over(&self) -> String {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let mut n = self.now.lock().await;
            if let Some(c) = &mut n.child
                && let Ok(Some(s)) = c.try_wait()
            {
                return format!("HAProxy ended ({s})");
            }
            if n.child.is_some() {
                self.report(&n).await;
            }
        }
    }
    async fn report(&self, n: &Now) {
        let Some(m) = self.statistics(n.turn).await else { return };
        for r in &n.runs {
            let key = format!("p{}", r.lo);
            if let Some(v) = m.get(&key) {
                let b = n.before.get(&key).copied().unwrap_or_default();
                self.st.set_use(false, r.lo, b[1] + v[1], b[0] + v[0], b[3] + v[3], Some(v[2]));
            }
        }
    }
    async fn statistics(&self, turn: u32) -> Option<HashMap<String, [u64; 4]>> {
        let work = async {
            let mut s = tokio::net::UnixStream::connect(self.path(turn, "sock")).await.ok()?;
            s.write_all(b"show stat -1 1 -1\n").await.ok()?;
            let mut text = String::new();
            s.read_to_string(&mut text).await.ok()?;
            Some(text)
        };
        tokio::time::timeout(Duration::from_secs(2), work).await.ok()?.map(|t| parse(&t))
    }
    pub async fn stop(&self) {
        let mut n = self.now.lock().await;
        for mut c in n.child.take().into_iter().chain(std::mem::take(&mut n.old)) {
            let _ = c.kill().await;
        }
        let _ = std::fs::remove_file(self.path(n.turn, "cfg"));
        let _ = std::fs::remove_file(self.path(n.turn, "sock"));
    }
}
fn soft_stop(c: &Child) {
    if let Some(pid) = c.id() {
        // SAFETY: a signal to our own child, which has not been waited for.
        unsafe { libc::kill(pid as i32, libc::SIGUSR1) };
    }
}
fn check_udp(r: &[Run]) -> Result<(), String> {
    match r.iter().find(|r| r.udp) {
        Some(r) => Err(format!("HAProxy forwards only TCP. Port {} is also set for UDP: write {}/tcp", r.lo, r.lo)),
        None => Ok(()),
    }
}
/// Frontends of `show stat`: bytes from and to users, connections now and in total.
fn parse(s: &str) -> HashMap<String, [u64; 4]> {
    let mut lines = s.lines();
    let head: Vec<_> = lines.next().unwrap_or("").trim_start_matches("# ").split(',').collect();
    let at = |n: &str| head.iter().position(|h| *h == n);
    let Some(want) = ["bin", "bout", "scur", "stot"].map(at).into_iter().collect::<Option<Vec<_>>>() else {
        return HashMap::new();
    };
    let row = |l: &str| {
        let f: Vec<_> = l.split(',').collect();
        let v = |i: usize| f.get(want[i]).and_then(|x| x.parse().ok()).unwrap_or(0);
        (f.get(1) == Some(&"FRONTEND")).then(|| (f[0].to_string(), [v(0), v(1), v(2), v(3)]))
    };
    lines.filter_map(row).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions_and_statistics() {
        assert_eq!(version("HAProxy version 2.8.5-1ubuntu3 2024/04/01 - https://haproxy.org/"), Some((2, 8)));
        assert_eq!(version("HA-Proxy version 1.8.8-1 2018/04/19"), Some((1, 8)));
        let m = parse(
            "# pxname,svname,qcur,qmax,scur,smax,slim,stot,bin,bout\np443,FRONTEND,,,2,3,9,17,100,200,\np443,titan,0,0,2,3,,17,100,200\n",
        );
        assert_eq!(m["p443"], [100, 200, 2, 17]);
        assert_eq!(m.len(), 1);
        assert!(
            check_udp(&runs("443/both", false).unwrap()).is_err() && check_udp(&runs("443", false).unwrap()).is_ok()
        );
    }
}
