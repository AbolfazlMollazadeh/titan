//! A measurement by an installed iperf3 through a tunnel. Both ends live for one test only.
use serde_json::{Value, json};
use std::net::IpAddr;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

pub const PORT: u16 = 5201;
pub const MAX_SECS: u32 = 30;
/// The server end goes away after this time even if nobody has called.
const WAIT: u64 = 60;

fn program() -> Result<std::path::PathBuf, String> {
    super::program("iperf3").ok_or_else(|| "iperf3 is not installed on this server (package iperf3)".into())
}
/// Serves one test on the inner address of the tunnel, then ends.
pub async fn serve(own: IpAddr) -> Result<impl Future<Output = ()> + Send + use<>, String> {
    let mut c = Command::new(program()?);
    c.args(["-s", "-1", "-B", &own.to_string(), "-p", &PORT.to_string()]);
    let mut child = c
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("iperf3: {e}"))?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    if let Ok(Some(_)) = child.try_wait() {
        return Err(format!("iperf3 could not listen on {own}:{PORT}: is another test running?"));
    }
    Ok(async move {
        let _ = tokio::time::timeout(Duration::from_secs(WAIT), child.wait()).await;
    })
}
/// `down`: the other end sends.
pub async fn run(own: IpAddr, peer: IpAddr, secs: u32, streams: u8, udp: bool, down: bool) -> Result<Value, String> {
    let mut c = Command::new(program()?);
    c.args([
        "-J",
        "-c",
        &peer.to_string(),
        "-B",
        &own.to_string(),
        "-p",
        &PORT.to_string(),
        "--connect-timeout",
        "4000",
    ]);
    c.args(["-t", &secs.to_string(), "-P", &streams.to_string()]);
    if udp {
        c.args(["-u", "-b", "1G"]);
    }
    if down {
        c.arg("-R");
    }
    c.stdin(Stdio::null()).kill_on_drop(true);
    let o = tokio::time::timeout(Duration::from_secs(u64::from(secs) + 15), c.output()).await;
    let o = o.map_err(|_| "iperf3 did not end in time")?.map_err(|e| format!("iperf3: {e}"))?;
    let v: Value = serde_json::from_slice(&o.stdout).map_err(|_| "iperf3 gave no result")?;
    result(&v, udp, down)
}
fn result(v: &Value, udp: bool, down: bool) -> Result<Value, String> {
    if let Some(e) = v["error"].as_str() {
        return Err(format!("iperf3: {}", e.chars().take(200).collect::<String>()));
    }
    let end = &v["end"];
    let got = if udp && end["sum_received"].is_null() { &end["sum"] } else { &end["sum_received"] };
    let bits = got["bits_per_second"].as_f64().ok_or("iperf3 gave no result")?;
    Ok(json!({
        "mbps": bits / 1e6, "udp": udp, "direction": if down { "download" } else { "upload" },
        "seconds": got["seconds"], "retransmits": end["sum_sent"]["retransmits"],
        "loss_percent": if udp { end["sum"]["lost_percent"].clone() } else { Value::Null },
        "jitter_ms": if udp { end["sum"]["jitter_ms"].clone() } else { Value::Null },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn answers() {
        let v = json!({ "end": { "sum_sent": { "retransmits": 3 }, "sum_received": { "bits_per_second": 5e8, "seconds": 5.0 } } });
        let r = result(&v, false, true).unwrap();
        assert!(
            r["mbps"] == 500.0 && r["direction"] == "download" && r["retransmits"] == 3 && r["loss_percent"].is_null()
        );
        assert!(result(&json!({ "error": "unable to connect" }), false, true).unwrap_err().contains("unable"));
        assert!(result(&json!({}), true, false).is_err());
    }
}
