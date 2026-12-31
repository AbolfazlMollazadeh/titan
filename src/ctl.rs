//! Client of the engine's control socket: one JSON request, one JSON answer.
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

pub fn run_dir() -> PathBuf {
    std::env::var_os("TITAN_RUN").map_or_else(|| "/run/titan".into(), PathBuf::from)
}
pub fn config_dir() -> PathBuf {
    std::env::var_os("TITAN_CONFIG").map_or_else(|| "/etc/titan".into(), PathBuf::from)
}

/// Largest answer that is accepted: many tunnels with many rules and their log lines.
const MAX: u64 = 16 << 20;
pub const DOWN: &str = "the TITAN engine is not running (systemctl start titan)";

pub fn answer(line: &str) -> Result<Value, String> {
    let mut v: Value = serde_json::from_str(line).map_err(|_| "no answer from the engine".to_string())?;
    if v["ok"] == true { Ok(v["data"].take()) } else { Err(v["error"].as_str().unwrap_or("unknown error").into()) }
}

/// For the panel and the agent.
pub async fn call(req: &Value, limit: Duration) -> Result<Value, String> {
    let work = async {
        let s = tokio::net::UnixStream::connect(run_dir().join("control.sock")).await.map_err(|_| DOWN.to_string())?;
        let (r, mut w) = s.into_split();
        let e = |e: std::io::Error| format!("engine communication failed: {e}");
        w.write_all(format!("{req}\n").as_bytes()).await.map_err(e)?;
        let mut line = String::new();
        BufReader::new(r.take(MAX)).read_line(&mut line).await.map_err(e)?;
        answer(&line)
    };
    tokio::time::timeout(limit, work).await.map_err(|_| "the TITAN engine did not answer in time".to_string())?
}
