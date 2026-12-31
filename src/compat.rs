//! Kernel compatibility of the HEKATON accelerator, in words an operator can act on.
//! Everything here only reads. Nothing is loaded, installed or changed.
use crate::system::{self, file};
use crate::{ctl, sys};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

pub const HELPER: &str = "/usr/local/lib/titan/titan-accel";
/// Older kernels do not let a BPF congestion control set the pacing rate.
const NEEDED: (u32, u32) = (6, 0);

pub fn number(release: &str) -> (u32, u32) {
    let mut n = release.split(['.', '-']).map(|x| x.parse().unwrap_or(0));
    (n.next().unwrap_or(0), n.next().unwrap_or(0))
}

/// What to install for a newer kernel, only from the distribution's own archive.
struct Upgrade {
    command: String,
    package: String,
    expected: &'static str,
}
fn upgrade(os: &system::Os) -> Option<Upgrade> {
    let hwe = |v: &str, expected| Upgrade {
        package: format!("linux-generic-hwe-{v}"),
        command: format!("apt-get update && apt-get install --install-recommends linux-generic-hwe-{v}"),
        expected,
    };
    match (os.id.as_str(), os.version.as_str()) {
        ("ubuntu", "22.04") => Some(hwe("22.04", "6.8 (Ubuntu 22.04 hardware enablement kernel)")),
        ("ubuntu", "24.04") => Some(hwe("24.04", "the newest hardware enablement kernel of Ubuntu 24.04")),
        _ => None,
    }
}

fn free_mb(path: &str) -> Option<u64> {
    let c = std::ffi::CString::new(path).ok()?;
    // SAFETY: `c` is a valid C string and `s` a plain struct the kernel fills in.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(c.as_ptr(), &raw mut s) } == 0).then(|| s.f_bavail as u64 * s.f_frsize as u64 / 1_000_000)
}

fn installed() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir("/boot")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_string_lossy().strip_prefix("vmlinuz-").map(String::from))
        .collect();
    v.sort_by_key(|k| number(k));
    v
}

/// The full report. `engine`: the engine's overview, if it is running.
pub fn report(engine: Option<&Value>) -> Value {
    let (os, kernel) = (system::os(), system::kernel());
    let mut items = Vec::new();
    let mut add = |id: &str, label: &str, state: &str, detail: String| {
        items.push(json!({ "id": id, "label": label, "state": state, "detail": detail }));
    };
    let config = file(format!("/boot/config-{kernel}"));
    let option = |k: &str| (!config.is_empty()).then(|| config.lines().any(|l| l == format!("{k}=y")));

    let known = matches!(os.id.as_str(), "ubuntu" | "debian");
    let pretty = if os.pretty.is_empty() { "unknown".to_string() } else { os.pretty.clone() };
    add(
        "os",
        "Operating system",
        if known { "SUPPORTED" } else { "UNSUPPORTED" },
        if known { pretty.clone() } else { format!("{pretty}: not tested with TITAN") },
    );
    let arch = system::arch();
    let arch_ok = matches!(arch, "amd64" | "arm64");
    add("arch", "Architecture", if arch_ok { "SUPPORTED" } else { "UNSUPPORTED" }, arch.into());
    let kernel_ok = number(&kernel) >= NEEDED;
    let why = if kernel_ok { kernel.clone() } else { format!("{kernel}: the accelerator needs Linux 6.0 or newer") };
    add("kernel", "Kernel version", if kernel_ok { "SUPPORTED" } else { "UNSUPPORTED" }, why);

    let bpf =
        Path::new("/proc/sys/kernel/unprivileged_bpf_disabled").exists() && option("CONFIG_BPF_SYSCALL") != Some(false);
    let jit = option("CONFIG_BPF_JIT") != Some(false) && file("/proc/sys/net/core/bpf_jit_enable") != "0";
    let (state, why) = match (bpf, jit) {
        (true, true) => ("SUPPORTED", "BPF programs and their compiler (JIT) are available"),
        (true, false) => ("UNSUPPORTED", "the BPF compiler (JIT) is off; the kernel needs it for a congestion control"),
        _ => ("UNSUPPORTED", "this kernel was built without BPF"),
    };
    add("bpf", "BPF", state, why.into());
    let btf = Path::new("/sys/kernel/btf/vmlinux").exists();
    let why = if btf {
        "/sys/kernel/btf/vmlinux is present"
    } else {
        "the kernel does not describe its data types (BTF), so the accelerator cannot adapt to it"
    };
    add("btf", "BTF type information", if btf { "SUPPORTED" } else { "UNSUPPORTED" }, why.into());

    // PID 1 is what will start the loader.
    let status = file("/proc/1/status");
    let bounding =
        status.lines().find_map(|l| l.strip_prefix("CapBnd:")).and_then(|s| u64::from_str_radix(s.trim(), 16).ok());
    let missing: Vec<&str> = [(12, "CAP_NET_ADMIN"), (21, "CAP_SYS_ADMIN"), (38, "CAP_PERFMON"), (39, "CAP_BPF")]
        .into_iter()
        .filter(|(bit, _)| bounding.is_some_and(|b| b >> bit & 1 == 0))
        .map(|x| x.1)
        .collect();
    let lockdown = file("/sys/kernel/security/lockdown");
    let locked = lockdown.contains("[confidentiality]");
    let caps_ok = missing.is_empty() && !locked;
    let why = if locked {
        "the kernel is locked down (confidentiality mode), which forbids BPF".to_string()
    } else if missing.is_empty() {
        "nothing prevents the loader from doing its work".into()
    } else {
        format!("this server (a container?) lacks {}", missing.join(", "))
    };
    add("capabilities", "Required capabilities", if caps_ok { "SUPPORTED" } else { "UNSUPPORTED" }, why);

    let possible = arch_ok && kernel_ok && bpf && jit && btf && caps_ok;
    let here = Path::new(HELPER).exists();
    let loaded = file("/proc/sys/net/ipv4/tcp_available_congestion_control").split_whitespace().any(|c| c == "hekaton");
    let boot = Path::new("/etc/systemd/system/multi-user.target.wants/titan-accel.service").exists();
    let failed = boot && !loaded && possible && here;
    let (state, why) = if loaded {
        ("ACTIVE", if boot { "loaded, and loaded again at every boot" } else { "loaded, but not at the next boot" })
    } else if !possible {
        ("UNSUPPORTED", "not possible on this kernel, see above")
    } else if !here {
        ("AVAILABLE BUT DISABLED", "this kernel can run it, but the accelerator is not installed")
    } else if failed {
        ("ERROR", "enabled at boot but not loaded: see 'journalctl -u titan-accel'")
    } else {
        ("AVAILABLE BUT DISABLED", "this kernel can run it: titan accel enable")
    };
    add("accelerator", "HEKATON accelerator", state, why.into());

    let has_bbr = sys::congestion_controls_loadable("bbr");
    let why = if has_bbr {
        "BBR, which the kernel brings along"
    } else {
        "the system's default congestion control; BBR is not available"
    };
    add("fallback", "Without the accelerator", if has_bbr { "SUPPORTED" } else { "FALLBACK" }, why.into());

    // What the links that exist right now really use.
    let mut used: BTreeMap<String, u64> = BTreeMap::new();
    let (mut tunnels, mut links) = (0, 0);
    for t in engine.and_then(|e| e["tunnels"].as_array()).into_iter().flatten().filter(|t| t["transport"] == "hekaton")
    {
        tunnels += 1;
        for (k, n) in t["links"]["congestion_control"].as_object().into_iter().flatten() {
            *used.entry(k.clone()).or_default() += n.as_u64().unwrap_or(0);
            links += n.as_u64().unwrap_or(0);
        }
    }
    let list = used.iter().map(|(k, n)| format!("{n} with {k}")).collect::<Vec<_>>().join(", ");
    let fast = used.get("hekaton").copied().unwrap_or(0);
    let (state, why) = if engine.is_none() {
        ("ERROR", ctl::DOWN.to_string())
    } else if tunnels == 0 {
        ("SUPPORTED", "no HEKATON tunnel on this server yet".into())
    } else if links == 0 {
        ("FALLBACK", "no link is connected right now".into())
    } else if fast == links {
        ("ACTIVE", format!("{links} links, all accelerated in the direction this server sends"))
    } else if fast > 0 {
        ("ACTIVE", format!("{links} links: {list}; the others follow as they are renewed"))
    } else {
        ("FALLBACK", format!("{links} links: {list}"))
    };
    add("connections", "Active connections", state, why);

    let up = upgrade(&os);
    let boot_free = free_mb("/boot").or_else(|| free_mb("/"));
    let enough = boot_free.is_some_and(|m| m >= 400) && free_mb("/").is_some_and(|m| m >= 2600);
    let advice = if kernel_ok && !btf {
        "Install a kernel of your distribution that includes BTF."
    } else if kernel_ok {
        "No kernel upgrade is needed for the accelerator."
    } else if up.is_some() {
        "A newer kernel from your distribution would make the accelerator possible. TITAN works without it, with BBR."
    } else {
        "This release offers no newer kernel in its own archive. A newer release of the distribution would. TITAN works without it, with BBR."
    };
    let overall = if loaded && fast > 0 {
        "ACTIVE"
    } else if failed {
        "ERROR"
    } else if loaded {
        "ACTIVE"
    } else if possible {
        "AVAILABLE BUT DISABLED"
    } else {
        "UNSUPPORTED"
    };
    json!({
        "state": overall, "os": pretty, "os_id": os.id, "os_version": os.version, "arch": arch, "kernel": kernel,
        "hostname": system::hostname(), "accelerator": { "possible": possible, "installed": here, "loaded": loaded, "boot": boot },
        "items": items,
        "upgrade": {
            "needed": !kernel_ok, "current": number(&system::kernel()).0.to_string() + "." + &number(&system::kernel()).1.to_string(),
            "advice": advice,
            "expected": up.as_ref().map(|u| u.expected), "command": up.as_ref().map(|u| &u.command), "package": up.as_ref().map(|u| &u.package),
            "benefits": "Allows the HEKATON accelerator: one shared model of the path for all links, which holds the speed on paths with loss or small buffers.",
            "risks": "A new kernel can behave differently with drivers and other software of this server. Try it on a server you can reach through your provider's console.",
            "disk": { "boot_free_mb": boot_free, "root_free_mb": free_mb("/"), "enough": enough, "needed": "about 400 MB on /boot and 2600 MB on /" },
            "reboot": "The new kernel runs after a reboot. TITAN never reboots by itself.",
            "installed_kernels": installed(),
            "rollback": format!("The present kernel stays installed. To go back: reboot, choose 'Advanced options' in the boot menu and there Linux {kernel}. Once it runs, remove the new one with 'apt-get remove' if you like."),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions() {
        assert_eq!(number("6.8.0-163-generic"), (6, 8));
        assert_eq!(number("7.0.0-48-generic"), (7, 0));
        assert!(number("5.15.0-1") < NEEDED && number("") < NEEDED && number("6.0.0") >= NEEDED);
    }
    #[test]
    fn report_is_complete_and_in_known_words() {
        let e = json!({ "tunnels": [
            { "transport": "hekaton", "links": { "congestion_control": { "hekaton": 3, "bbr": 1 } } },
            { "transport": "tcp", "links": { "congestion_control": { "cubic": 9 } } }
        ] });
        let r = report(Some(&e));
        let words = ["SUPPORTED", "ACTIVE", "AVAILABLE BUT DISABLED", "UNSUPPORTED", "FALLBACK", "ERROR"];
        let items = r["items"].as_array().unwrap();
        assert_eq!(items.len(), 9);
        assert!(items.iter().all(|i| words.contains(&i["state"].as_str().unwrap())));
        assert!(words.contains(&r["state"].as_str().unwrap()));
        let c = items.iter().find(|i| i["id"] == "connections").unwrap();
        assert!(
            c["state"] == "ACTIVE" && c["detail"].as_str().unwrap().starts_with("4 links: 1 with bbr, 3 with hekaton"),
            "{c}"
        );
        assert_eq!(report(None)["items"][8]["state"], "ERROR");
    }
}
