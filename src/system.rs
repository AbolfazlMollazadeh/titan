//! Load and identity of this server, read from /proc.
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

pub fn file(p: impl AsRef<Path>) -> String {
    fs::read_to_string(p).unwrap_or_default().trim().to_string()
}

/// (busy, total) clock ticks of all CPUs together.
pub fn cpu_ticks() -> (u64, u64) {
    let s = file("/proc/stat");
    let v: Vec<u64> =
        s.lines().next().unwrap_or("").split_whitespace().skip(1).take(8).filter_map(|x| x.parse().ok()).collect();
    let total: u64 = v.iter().sum();
    (total - v.get(3).unwrap_or(&0) - v.get(4).unwrap_or(&0), total)
}
pub fn cpus() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// (used, total) memory in bytes.
pub fn memory() -> (u64, u64) {
    let s = file("/proc/meminfo");
    let get = |k: &str| {
        s.lines().find_map(|l| l.strip_prefix(k)?.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0) * 1024
    };
    let total = get("MemTotal:");
    (total.saturating_sub(get("MemAvailable:")), total)
}
/// How many files one process of this service may open.
pub fn open_files() -> Option<u64> {
    let s = file("/proc/self/limits");
    s.lines().find(|l| l.starts_with("Max open files"))?.split_whitespace().nth(3)?.parse().ok()
}
pub fn uptime() -> u64 {
    file("/proc/uptime").split('.').next().and_then(|s| s.parse().ok()).unwrap_or(0)
}

/// Resident memory and CPU ticks (user and system) of a process.
pub fn process(pid: u32) -> Option<(u64, u64)> {
    let status = file(format!("/proc/{pid}/status"));
    let rss = status.lines().find_map(|l| l.strip_prefix("VmRSS:")?.split_whitespace().next()?.parse::<u64>().ok())?;
    let stat = file(format!("/proc/{pid}/stat"));
    let f: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    Some((rss * 1024, f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?))
}

/// (used, total) of the file system that holds the root directory, in bytes.
pub fn disk() -> Option<(u64, u64)> {
    let s = crate::sys::statvfs("/")?;
    // What only root may still use counts as used, as in `df`.
    let used = s.0.saturating_sub(s.1);
    Some((used, used + s.2))
}
/// (used, total) swap; total 0 = there is none.
pub fn swap() -> (u64, u64) {
    let s = file("/proc/meminfo");
    let get = |k: &str| {
        s.lines().find_map(|l| l.strip_prefix(k)?.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0) * 1024
    };
    let total = get("SwapTotal:");
    (total.saturating_sub(get("SwapFree:")), total)
}

/// Program that listens on a port, for a message; best effort.
pub fn listener(udp: bool, port: u16) -> Option<String> {
    let mut inodes = Vec::new();
    for f in if udp { ["/proc/net/udp", "/proc/net/udp6"] } else { ["/proc/net/tcp", "/proc/net/tcp6"] } {
        for l in file(f).lines().skip(1) {
            let v: Vec<&str> = l.split_whitespace().collect();
            let (Some(a), Some(state), Some(inode)) = (v.get(1), v.get(3), v.get(9)) else { continue };
            let here = a.rsplit_once(':').and_then(|(_, p)| u16::from_str_radix(p, 16).ok()) == Some(port);
            if here && (udp || *state == "0A") {
                inodes.push(format!("socket:[{inode}]"));
            }
        }
    }
    for p in fs::read_dir("/proc").ok()?.flatten().filter(|p| p.file_name().to_string_lossy().parse::<u32>().is_ok()) {
        let Ok(fds) = fs::read_dir(p.path().join("fd")) else { continue };
        for l in fds.flatten().filter_map(|f| fs::read_link(f.path()).ok()) {
            if inodes.iter().any(|i| l.as_os_str() == i.as_str()) {
                return Some(file(p.path().join("comm")));
            }
        }
    }
    None
}

pub struct Os {
    pub id: String,
    pub version: String,
    pub pretty: String,
    pub codename: String,
}
pub fn os() -> Os {
    let s = file("/etc/os-release");
    let get = |k: &str| {
        let v = s.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("");
        v.trim_matches('"').chars().filter(|c| !c.is_control()).take(80).collect::<String>()
    };
    Os { id: get("ID="), version: get("VERSION_ID="), pretty: get("PRETTY_NAME="), codename: get("VERSION_CODENAME=") }
}
pub fn kernel() -> String {
    file("/proc/sys/kernel/osrelease")
}
pub fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    }
}
pub fn hostname() -> String {
    file("/proc/sys/kernel/hostname").chars().filter(|c| c.is_ascii_graphic()).take(64).collect()
}

/// What decides how much a tunnel can do here.
pub fn hardware() -> Value {
    let s = file("/proc/cpuinfo");
    let get = |keys: &[&str]| {
        s.lines().find_map(|l| {
            l.split_once(':').filter(|(k, _)| keys.contains(&k.trim())).map(|(_, v)| v.trim().to_string())
        })
    };
    let clean = |s: String| s.chars().filter(|c| !c.is_control()).take(60).collect::<String>();
    let (used, total) = memory();
    json!({
        "model": get(&["model name", "Model", "Hardware"]).map(clean),
        "aes": get(&["flags", "Features"]).map(|f| f.split_whitespace().any(|x| x == "aes")),
        "memory_total": total, "memory_free": total.saturating_sub(used), "load": load_average().first(),
        "congestion": file("/proc/sys/net/ipv4/tcp_congestion_control"), "bbr": crate::sys::congestion_controls_loadable("bbr"),
    })
}

/// Over 1, 5 and 15 minutes.
pub fn load_average() -> Vec<f64> {
    file("/proc/loadavg").split_whitespace().take(3).filter_map(|x| x.parse().ok()).collect()
}
fn limit(path: &str) -> Option<u64> {
    file(path).trim().parse().ok()
}
/// Turns the two ever-growing CPU counters into a load since the last call.
#[derive(Default)]
pub struct Load(u64, u64);
impl Load {
    pub fn read(&mut self) -> Value {
        let (busy, total) = cpu_ticks();
        let d = total.saturating_sub(self.1);
        let cpu = (self.1 > 0 && d > 0).then(|| 100.0 * busy.saturating_sub(self.0) as f64 / d as f64);
        (self.0, self.1) = (busy, total);
        let (used, size) = memory();
        let (swap_used, swap_total) = swap();
        let disk = disk();
        json!({ "cpu_percent": cpu, "memory_used": used, "memory_total": size, "uptime": uptime(), "cpus": cpus(),
            "swap_used": swap_used, "swap_total": swap_total, "disk_used": disk.map(|d| d.0), "disk_total": disk.map(|d| d.1),
            "congestion": file("/proc/sys/net/ipv4/tcp_congestion_control").trim(),
            "rmem_max": limit("/proc/sys/net/core/rmem_max"), "wmem_max": limit("/proc/sys/net/core/wmem_max"),
            "load_average": load_average(), "at": crate::status::now() })
    }
}
