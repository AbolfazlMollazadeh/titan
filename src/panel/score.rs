//! Turning measurements into a ranking. Only what was measured counts: no protocol is
//! preferred, and nothing is filled in for one that has no result.
use serde_json::{Value, json};

/// Results this close together (as a share of the better one) are the same.
const TIE: f64 = 0.01;

/// Median of positive finite numbers.
pub fn median(v: &[f64]) -> Option<f64> {
    let mut v: Vec<f64> = v.iter().copied().filter(|x| x.is_finite() && *x > 0.0).collect();
    v.sort_by(f64::total_cmp);
    let n = v.len();
    match n {
        0 => None,
        _ if n % 2 == 1 => Some(v[n / 2]),
        _ => Some(f64::midpoint(v[n / 2 - 1], v[n / 2])),
    }
}

/// Why a round is no measurement; `None` if it is one: enough arrived in both directions
/// for long enough, and latency probes came back.
pub fn flaw(r: &Value) -> Option<String> {
    if let Some(e) = r["error"].as_str() {
        return Some(e.into());
    }
    for name in ["download", "upload"] {
        let d = &r[name];
        if !d["mbps"].as_f64().is_some_and(|m| m.is_finite() && m > 0.0) {
            return Some(format!("nothing measurable arrived in the {name} direction"));
        }
        let secs = d["window_seconds"].as_f64().unwrap_or(0.0);
        if secs < 0.3 {
            return Some(format!("the {name} was measured for {secs:.2} seconds only, too short to count"));
        }
    }
    let rtt = r["idle"]["rtt_p50_ms"].as_f64().is_some_and(|m| m.is_finite() && m > 0.0);
    (!rtt).then(|| "no latency probe came back".into())
}

/// Medians and spread of one protocol over its valid rounds.
pub fn summarize(rounds: &[Value]) -> Value {
    let ok: Vec<&Value> = rounds.iter().filter(|r| flaw(r).is_none()).collect();
    let all = |f: &dyn Fn(&Value) -> Option<f64>| ok.iter().filter_map(|r| f(r)).collect::<Vec<f64>>();
    let mid = |v: Vec<f64>| {
        let mut v = v;
        v.sort_by(f64::total_cmp);
        (!v.is_empty()).then(|| v[(v.len() - 1) / 2])
    };
    let spread = |v: &[f64]| {
        let lo = v.iter().copied().fold(f64::INFINITY, f64::min);
        let hi = v.iter().copied().fold(0.0, f64::max);
        (!v.is_empty()).then(|| json!([lo, hi]))
    };
    let down = all(&|r| r["download"]["mbps"].as_f64());
    let up = all(&|r| r["upload"]["mbps"].as_f64());
    let rtt = all(&|r| r["idle"]["rtt_p50_ms"].as_f64());
    let best = |f: &dyn Fn(&Value) -> Option<f64>| all(f).into_iter().reduce(f64::max);
    let sum =
        |k: &str| -> u64 { ok.iter().flat_map(|r| [&r["download"], &r["upload"]]).filter_map(|d| d[k].as_u64()).sum() };
    json!({
        "valid_rounds": ok.len(), "rounds": rounds.len(),
        "download_mbps": median(&down), "upload_mbps": median(&up), "rtt_p50_ms": median(&rtt),
        "rtt_p95_ms": median(&all(&|r| r["idle"]["rtt_p95_ms"].as_f64())),
        "jitter_ms": mid(all(&|r| r["idle"]["jitter_ms"].as_f64())),
        "loss_percent": mid(all(&|r| r["idle"]["loss_percent"].as_f64())),
        "loaded_download_rtt_ms": median(&all(&|r| r["download"]["loaded"]["rtt_p50_ms"].as_f64())),
        "loaded_upload_rtt_ms": median(&all(&|r| r["upload"]["loaded"]["rtt_p50_ms"].as_f64())),
        "download_range": spread(&down), "upload_range": spread(&up), "rtt_range": spread(&rtt),
        "peak_download_mbps": best(&|r| r["download"]["peak_mbps"].as_f64()),
        "peak_upload_mbps": best(&|r| r["upload"]["peak_mbps"].as_f64()),
        "single_mbps": median(&all(&|r| r["single"]["mbps"].as_f64())),
        "single_upload_mbps": median(&all(&|r| r["single_upload"]["mbps"].as_f64())),
        // Of the busier of the two servers, with everything else that ran there.
        "cpu_percent": median(&all(&|r| r["cpu"]["percent"].as_f64())),
        "mbit_per_cpu_second": median(&all(&|r| r["cpu"]["mbit_per_second"].as_f64())),
        "samples": sum("samples"), "bytes": sum("bytes"),
    })
}

/// Awards and scores for `rows` (each with `transport` and `summary`), in place.
/// Score = 100 * (0.35 * down / best down + 0.35 * up / best up + 0.30 * best RTT / RTT).
pub fn rank(rows: &mut [Value]) -> Value {
    let num = |r: &Value, k: &str| r["summary"][k].as_f64().filter(|x| x.is_finite() && *x > 0.0);
    // Whoever failed, was cancelled or lost a round is shown, but wins nothing.
    let whole = |r: &Value| !matches!(r["status"].as_str(), Some("failed" | "partial" | "cancelled" | "unavailable"));
    let full =
        |r: &Value| whole(r).then_some((num(r, "download_mbps")?, num(r, "upload_mbps")?, num(r, "rtt_p50_ms")?));
    let best = |f: &dyn Fn(&(f64, f64, f64)) -> f64, low: bool| {
        let all = rows.iter().filter_map(full).map(|x| f(&x));
        if low { all.fold(f64::INFINITY, f64::min) } else { all.fold(0.0, f64::max) }
    };
    let (down, up, rtt) = (best(&|x| x.0, false), best(&|x| x.1, false), best(&|x| x.2, true));
    for r in rows.iter_mut() {
        r["score"] = full(r)
            .map(|(d, u, l)| 100.0 * (0.35 * d / down + 0.35 * u / up + 0.30 * rtt / l))
            .map_or(Value::Null, |s| ((s * 10.0).round() / 10.0).into());
    }
    let winners = |get: &dyn Fn(&Value) -> Option<f64>, range: Option<&str>, low: bool| {
        // A protocol without all three numbers is not comparable with the others.
        let all: Vec<(&Value, f64)> =
            rows.iter().filter(|r| full(r).is_some()).filter_map(|r| Some((r, get(r)?))).collect();
        let better = |a: f64, b: f64| if low { a < b } else { a > b };
        let Some(top) = all.iter().map(|x| x.1).reduce(|a, b| if better(b, a) { b } else { a }) else {
            return json!({ "winners": [], "close": [] });
        };
        let tied = |v: f64| (v - top).abs() <= TIE * top.max(v);
        let names = |f: &dyn Fn(&(&Value, f64)) -> bool| {
            all.iter().filter(|x| f(x)).map(|x| x.0["transport"].clone()).collect::<Vec<_>>()
        };
        let win = names(&|x| tied(x.1));
        // Ranges of the rounds overlap: another test could come out the other way round.
        let edge = range.and_then(|k| {
            all.iter()
                .filter(|x| tied(x.1))
                .filter_map(|x| x.0["summary"][k][usize::from(low)].as_f64())
                .reduce(|a, b| if better(a, b) { b } else { a })
        });
        let close = names(&|x| {
            !tied(x.1)
                && range
                    .zip(edge)
                    .is_some_and(|(k, e)| x.0["summary"][k][usize::from(!low)].as_f64().is_some_and(|v| !better(e, v)))
        });
        json!({ "winners": win, "close": close, "value": top })
    };
    json!({
        "download": winners(&|r| num(r, "download_mbps"), Some("download_range"), false),
        "upload": winners(&|r| num(r, "upload_mbps"), Some("upload_range"), false),
        "ping": winners(&|r| num(r, "rtt_p50_ms"), Some("rtt_range"), true),
        "overall": winners(&|r| r["score"].as_f64(), None, false),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn round(d: f64, u: f64, l: f64) -> Value {
        json!({ "download": { "mbps": d, "window_seconds": 3.0, "complete": true, "loaded": { "rtt_p50_ms": 2.0 * l } },
            "upload": { "mbps": u, "window_seconds": 3.0, "complete": true, "loaded": { "rtt_p50_ms": 3.0 * l } },
            "idle": { "rtt_p50_ms": l, "rtt_p95_ms": l * 1.2, "jitter_ms": 0.0, "loss_percent": 0.0 } })
    }
    fn row(name: &str, rounds: &[Value]) -> Value {
        json!({ "transport": name, "summary": summarize(rounds) })
    }
    #[test]
    fn awards_are_independent_and_the_formula_holds() {
        let mut r = [
            row("gre", &[round(900.0, 300.0, 50.0)]),
            row("quic", &[round(450.0, 600.0, 60.0)]),
            row("tcp", &[round(450.0, 300.0, 40.0)]),
        ];
        let a = rank(&mut r);
        assert_eq!(a["download"]["winners"], json!(["gre"]));
        assert_eq!(a["upload"]["winners"], json!(["quic"]));
        assert_eq!(a["ping"]["winners"], json!(["tcp"]));
        // 35 + 17.5 + 24, 17.5 + 35 + 20, 17.5 + 17.5 + 30
        assert_eq!([&r[0]["score"], &r[1]["score"], &r[2]["score"]], [76.5, 72.5, 65.0]);
        assert_eq!(a["overall"]["winners"], json!(["gre"]));
    }
    #[test]
    fn ties_are_shared_and_overlaps_are_named() {
        let mut r = [
            row("a", &[round(100.0, 50.0, 10.0), round(110.0, 50.0, 10.0), round(120.0, 50.0, 10.0)]),
            row("b", &[round(109.5, 50.0, 10.0), round(110.5, 50.0, 10.0), round(111.0, 50.0, 10.0)]),
            row("c", &[round(90.0, 50.0, 10.0), round(95.0, 50.0, 10.0), round(105.0, 50.0, 10.0)]),
            row("d", &[round(50.0, 50.0, 10.0), round(51.0, 50.0, 10.0), round(52.0, 50.0, 10.0)]),
        ];
        let a = rank(&mut r);
        assert_eq!(a["download"]["winners"], json!(["a", "b"]));
        assert_eq!(a["download"]["close"], json!(["c"]));
        assert_eq!(a["upload"]["winners"].as_array().unwrap().len(), 4);
    }
    #[test]
    fn nothing_valid_means_no_winner() {
        let bad = [
            json!({ "error": "x" }),
            round(0.0, 5.0, 1.0),
            round(f64::NAN, 5.0, 1.0),
            json!({ "download": { "mbps": 5.0, "window_seconds": 0.1 }, "upload": { "mbps": 5.0, "window_seconds": 3.0 }, "idle": { "rtt_p50_ms": 1.0 } }),
        ];
        let mut r = [row("a", &bad), row("b", &[])];
        assert_eq!(r[0]["summary"]["valid_rounds"], 0);
        let a = rank(&mut r);
        for k in ["download", "upload", "ping", "overall"] {
            assert_eq!(a[k]["winners"], json!([]), "{k}");
        }
        assert!(r[0]["score"].is_null() && r[1]["score"].is_null());
    }
    #[test]
    fn incomplete_never_wins() {
        let mut r = [row("a", &[round(900.0, 900.0, 1.0)]), row("b", &[round(10.0, 10.0, 9.0)])];
        r[0]["status"] = "partial".into();
        r[1]["status"] = "ok".into();
        let a = rank(&mut r);
        for k in ["download", "upload", "ping", "overall"] {
            assert_eq!(a[k]["winners"], json!(["b"]), "{k}");
        }
        assert!(r[0]["score"].is_null() && r[1]["score"] == 100.0);
    }
    #[test]
    fn swapped_directions_swap_the_awards() {
        let mut r = [row("a", &[round(10.0, 90.0, 5.0)]), row("b", &[round(90.0, 10.0, 5.0)])];
        let a = rank(&mut r);
        assert_eq!((&a["download"]["winners"], &a["upload"]["winners"]), (&json!(["b"]), &json!(["a"])));
        assert_eq!(a["overall"]["winners"], json!(["a", "b"]));
    }
    #[test]
    fn medians() {
        assert_eq!(median(&[3.0, 1.0, 2.0]), Some(2.0));
        assert_eq!(median(&[1.0, 2.0]), Some(1.5));
        assert_eq!(median(&[0.0, -1.0, f64::NAN]), None);
    }
}
