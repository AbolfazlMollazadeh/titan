//! Tests between two managed servers: a comparison of all protocols, the speed of one
//! tunnel, the path below it and its MTU.
//!
//! A comparison builds every tunnel anew, with a name, ports, addresses and keys of its
//! own, and removes it again. The engines hold such tunnels only in memory and end them
//! by themselves after a while, so that neither a crash of the panel nor a lost
//! connection leaves anything behind. Tunnels in use are never touched.
use super::advise::{self, Goal, Setup};
use super::api::{Refusal, Reply};
use super::app::{App, End, lock};
use super::db::Result;
use super::plan::{Plan, Want, build, end_name, ends, ends_from, lab_key, plan, random_u16, twin};
use super::score;
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use titan_core::catalog::{self, Method};
use titan_core::config::{Power, Transport};
use titan_core::lab;
use titan_core::mgmt::Op;
use titan_core::options::{Forwarder, Profile, TuningProfile};
use titan_core::status::now;
use tokio_util::sync::CancellationToken;

type Answer = std::result::Result<Reply, Refusal>;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    #[serde(default)]
    iran: i64,
    node: i64,
    /// Methods by id or stored name. Empty = all that both servers can use.
    #[serde(default)]
    transports: Vec<String>,
    /// Three rounds instead of one.
    #[serde(default)]
    full: bool,
    /// Measured seconds of each direction of each round, after the warm-up.
    #[serde(default = "seconds")]
    seconds: u32,
    /// Pages and scripts of older versions send a traffic limit. There is none any more.
    #[serde(default, rename = "megabytes")]
    _megabytes: Option<u64>,
    /// How much the reverse tunnels of the test may spend.
    #[serde(default)]
    mode: Power,
    /// What the IP tunnels of the test are tuned for.
    #[serde(default)]
    profile: Profile,
    /// Who forwards the port of the test in an IP tunnel: the same as for users later.
    #[serde(default)]
    engine: Forwarder,
    /// Tunnel port of the reverse protocols, if a firewall lets only some through.
    port: Option<u16>,
    /// Only say what would happen.
    #[serde(default)]
    dry: bool,
    /// More paths, as Iran and foreign server, tested one after another with the same choices.
    #[serde(default)]
    also: Vec<(i64, i64)>,
    /// Find the best tunnel for this: look at all encrypted ones, then at the best again.
    #[serde(default)]
    goal: Option<Goal>,
    /// With `goal`: also those that do not encrypt.
    #[serde(default)]
    open: bool,
    /// Follows from the goal and the hardware of both servers.
    #[serde(skip)]
    setup: Option<Setup>,
    /// Starts a run of its own when its turn comes; these are its paths.
    #[serde(skip)]
    fresh: Option<Value>,
}
fn seconds() -> u32 {
    5
}
/// Paths of one run.
const MOST_PATHS: usize = 24;
impl Ask {
    fn rounds(&self) -> u32 {
        match self.goal {
            Some(_) => advise::ROUNDS,
            None if self.full => 3,
            None => 1,
        }
    }
    fn chose(&self, m: &Method) -> bool {
        self.transports.iter().any(|t| Method::find(t).is_ok_and(|x| x.id == m.id))
    }
    fn lab(&self, round: u32) -> lab::Plan {
        let upload_first = !round.is_multiple_of(2);
        if self.goal.is_some() {
            // A first look at all, then a closer one at the best.
            let first = round == 0;
            let p = lab_plan(if first { 2 } else { 3 }, if first { 50 } else { 100 }, upload_first);
            return lab::Plan { single_up: !first, ..p };
        }
        lab_plan(self.seconds, if self.full { 150 } else { 75 }, upload_first)
    }
}
/// Nothing but time ends a transfer. Two seconds are what a long path needs to get up to
/// speed; they do not count. Users come with many connections, so the test has several.
fn lab_plan(seconds: u32, probes: u32, upload_first: bool) -> lab::Plan {
    lab::Plan {
        warm_up: 2,
        seconds,
        streams: 8,
        probes,
        upload_first,
        single: true,
        single_up: true,
        limit: None,
        factor: None,
    }
}
fn check_seconds(s: u32) -> std::result::Result<(), Refusal> {
    if (2..=lab::MAX_SECS).contains(&s) {
        Ok(())
    } else {
        Err(format!("choose 2-{} seconds for each direction", lab::MAX_SECS).into())
    }
}
const BUSY: &str = "another test is running; two at once would disturb each other";
/// How long a new tunnel may take to connect: several attempts of its foreign end.
const PATIENCE: Duration = Duration::from_secs(30);
/// Setting up, connecting and removing one tunnel, about.
const SETUP: u32 = 7;

/// One row for each method, with the reason where it cannot be tested.
fn rows(app: &Arc<App>, a: &Ask, iran: End, foreign: End, ci: &Value, cf: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    for m in catalog::all() {
        let mut why: Vec<(End, String)> = Vec::new();
        for (e, c) in [(iran, ci), (foreign, cf)] {
            match c["methods"].as_array().and_then(|l| l.iter().find(|x| x["id"] == m.id)) {
                Some(x) if x["ok"] == true && x["identity"] == m.identity() => {}
                Some(x) if x["ok"] == true => why.push((e, "Upgrade required: another version of this method".into())),
                // A version that listed this place without an engine.
                Some(x) if x["identity"] != m.identity() => {
                    why.push((e, "Upgrade required: this version does not have the method".into()));
                }
                Some(x) => why.push((e, x["reason"].as_str().unwrap_or("unavailable").to_string())),
                None => why.push((e, "Upgrade required: this version does not know the method".into())),
            }
        }
        // Users would go the same way.
        let direct = m.transport.is_some_and(Transport::is_direct);
        if direct && a.engine != Forwarder::Titan {
            let id = json!(a.engine);
            let x = ci["engines"].as_array().and_then(|l| l.iter().find(|x| x["id"] == id));
            if let Some(r) = x.filter(|x| x["ok"] != true) {
                why.push((iran, r["reason"].as_str().unwrap_or("forwarding engine unavailable").into()));
            }
        }
        let mut why: Vec<String> = match &why[..] {
            [(_, a), (_, b)] if a == b => vec![a.clone()],
            _ => why.iter().map(|(e, r)| format!("{}: {r}", end_name(app, *e))).collect(),
        };
        let status = if !why.is_empty() {
            "unavailable"
        } else if m.transport == Some(Transport::Spoof) {
            // A test cannot invent the forged addresses of the two ends.
            why.push("needs the forged addresses of both ends: make it under New tunnel, then measure it there".into());
            "skipped"
        } else if a.goal.is_some() && !a.open && !m.encrypted() {
            why.push("it does not encrypt".into());
            "skipped"
        } else if a.transports.is_empty() && m.transport.is_some_and(|t| t.shape().is_some()) {
            // Ten times TITAN UDP behind another header: whether the line lets it pass is the question,
            // and the connection test answers that for all of them in a minute.
            why.push("only when chosen by name; `titan conntest` shows which of these pass".into());
            "skipped"
        } else if a.transports.is_empty() || a.chose(m) {
            "waiting"
        } else {
            why.push("not selected".into());
            "skipped"
        };
        let mut v = m.describe();
        (v["direct"], v["status"], v["reason"], v["rounds"]) =
            (direct.into(), status.into(), why.join("; ").into(), json!([]));
        out.push(v);
    }
    out
}

struct Job {
    app: Arc<App>,
    id: i64,
    stop: CancellationToken,
}
impl Job {
    fn show(&self, f: impl FnOnce(&mut Value)) {
        f(&mut lock(&self.app.job));
        self.app.poke.notify_one();
    }
}

fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        v.swap(i, usize::from(random_u16()) % (i + 1));
    }
}

enum Turn {
    /// Nothing may be running; these paths follow.
    First(Vec<Ask>),
    /// The place is held by the run this belongs to.
    Next,
}

/// Claim the one place for tests and run `work`; its row in `tests` keeps the outcome.
fn start<F>(
    app: &Arc<App>,
    kind: &str,
    subject: &str,
    first: Value,
    turn: Turn,
    work: impl FnOnce(Arc<Job>) -> F + Send + 'static,
) -> Answer
where
    F: Future<Output = Result<Value>> + Send + 'static,
{
    if let Turn::First(more) = turn {
        if app.tests.compare_exchange(0, 1, Relaxed, Relaxed).is_err() {
            return Err(BUSY.into());
        }
        *lock(&app.queue) = more.into();
    }
    let r = {
        let db = app.db();
        db.run(
            "INSERT INTO tests(at, kind, subject, state, result) VALUES(?1, ?2, ?3, 'running', 'null')",
            params![now(), kind, subject],
        )
        .map(|_| db.0.last_insert_rowid())
    };
    let id = match r {
        Ok(id) => id,
        Err(e) => {
            app.tests.store(0, Relaxed);
            return Err(e.into());
        }
    };
    let stop = CancellationToken::new();
    *lock(&app.job_stop) = Some(stop.clone());
    let mut v = first;
    v["queued"] = lock(&app.queue).iter().filter(|a| a.fresh.is_some()).count().into();
    (v["id"], v["kind"], v["subject"], v["started"]) = (id.into(), kind.into(), subject.into(), now().into());
    if v["run"].is_null() {
        v["run"] = id.into();
    }
    *lock(&app.job) = v;
    app.poke.notify_one();
    let job = Arc::new(Job { app: app.clone(), id, stop });
    let app = app.clone();
    tokio::spawn(async move {
        let cancelled = job.stop.clone();
        let id = job.id;
        // A panic in here must not block all tests until the panel restarts.
        let r = tokio::spawn(work(job)).await.unwrap_or_else(|_| Err("internal error".into()));
        let (state, v) = match r {
            Ok(v) if cancelled.is_cancelled() => ("cancelled", v),
            Ok(v) => ("done", v),
            Err(_) if cancelled.is_cancelled() => ("cancelled", json!({ "error": "cancelled" })),
            Err(e) => ("failed", json!({ "error": e })),
        };
        let _ =
            app.db().run("UPDATE tests SET state = ?2, result = ?3 WHERE id = ?1", params![id, state, v.to_string()]);
        if advance(&app, &cancelled).await {
            return;
        }
        *lock(&app.job) = Value::Null;
        *lock(&app.job_stop) = None;
        app.tests.store(0, Relaxed);
        app.poke.notify_one();
    });
    Ok(Reply::Json(json!({ "id": id })))
}

/// The next path of a run, if there is one. A path that cannot be tested gets its row, too.
fn advance<'a>(app: &'a Arc<App>, stop: &'a CancellationToken) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
    Box::pin(async move {
        loop {
            let next = lock(&app.queue).pop_front();
            let Some(mut a) = next else { return false };
            let (run, paths) = match &a.fresh {
                Some(p) => (Value::Null, p.clone()),
                None => {
                    let j = lock(&app.job);
                    (j["run"].clone(), j["paths"].clone())
                }
            };
            let pair = pair(app, a.iran, a.node);
            let subject = format!(
                "{} - {}",
                pair["iran"]["name"].as_str().unwrap_or("?"),
                pair["foreign"]["name"].as_str().unwrap_or("?")
            );
            let ready = prepare(app, &mut a).await;
            if stop.is_cancelled() && a.fresh.is_none() {
                continue;
            }
            let r = match ready {
                Ok((iran, foreign, mut first)) => {
                    (first["run"], first["paths"]) = (run.clone(), paths.clone());
                    start(app, "compare", &subject, first.clone(), Turn::Next, move |j| {
                        self::run(j, a, iran, foreign, first)
                    })
                }
                Err(e) => Err(e),
            };
            let Err(e) = r else { return true };
            let v = json!({ "error": e.text, "pair": pair, "run": run, "paths": paths });
            let _ = app.db().run(
                "INSERT INTO tests(at, kind, subject, state, result) VALUES(?1, 'compare', ?2, 'failed', ?3)",
                params![now(), subject, v.to_string()],
            );
        }
    })
}

/// Ends the present run. Runs that were started after it keep their turn.
pub fn cancel(app: &App) -> Answer {
    {
        let mut q = lock(&app.queue);
        while q.front().is_some_and(|a| a.fresh.is_none()) {
            q.pop_front();
        }
    }
    match lock(&app.job_stop).as_ref() {
        Some(c) => {
            c.cancel();
            Ok(Reply::Json(json!({})))
        }
        None => Err("no test is running that can be cancelled".into()),
    }
}

fn pair(app: &App, iran: i64, foreign: i64) -> Value {
    let one = |id| json!({ "id": id, "name": end_name(app, End::of(id)) });
    json!({ "iran": one(iran), "foreign": one(foreign) })
}

/// Both ends, and what a comparison between them would do.
async fn prepare(app: &Arc<App>, a: &mut Ask) -> std::result::Result<(End, End, Value), Refusal> {
    let (iran, foreign) = ends(app, a.iran, a.node)?;
    let (ci, cf) = tokio::join!(app.at(iran, Op::Capabilities), app.at(foreign, Op::Capabilities));
    let (ci, cf) = (ci?, cf?);
    let mut advice = Value::Null;
    if let Some(goal) = a.goal {
        // Its own addresses do not contain the one it is reached at: something translates.
        let p = plan(app, &Want::between(iran.id(), foreign.id(), "ipip")).await.ok();
        let fact = |e: End, c: &Value, ip: Option<String>| {
            let own = c["addresses"].as_array().filter(|l| !l.is_empty());
            let nat = own.zip(ip).is_some_and(|(l, ip)| !l.iter().any(|x| x[1] == ip.as_str()));
            let mut f = advise::facts(&end_name(app, e), c, nat);
            f["hardware_known"] = c["hardware"].is_object().into();
            f
        };
        let x = fact(iran, &ci, p.as_ref().map(|p| p.iran_ip.to_string()));
        let y = fact(foreign, &cf, p.as_ref().map(|p| p.foreign_ip.to_string()));
        let s = advise::setup(goal, &x, &y);
        (a.mode, a.profile, a.setup, a.engine) = (s.power, s.profile, Some(s), Forwarder::Titan);
        advice = json!({ "goal": goal, "open": a.open, "facts": [x, y], "hardware": advise::hardware(goal, &s, &x, &y), "tips": advise::tips(&[&x, &y]) });
    }
    let a = &*a;
    let rows = rows(app, a, iran, foreign, &ci, &cf);
    let able = rows.iter().filter(|r| r["status"] == "waiting").count() as u64;
    let each = a.lab(0);
    // Tests, seconds, and seconds of them at full speed.
    let (steps, time, load) = (0..a.rounds()).fold((0, 0, 0), |(n, t, l), r| {
        let k = if a.goal.is_some() && r > 0 { able.min(advise::FINALISTS as u64) } else { able };
        let p = a.lab(r);
        let one = p.single_seconds() + p.warm_up;
        let busy = 2 * (p.warm_up + p.seconds) + if p.single_up { 2 * one } else { one };
        (n + k, t + k * u64::from(SETUP + p.duration()), l + k * u64::from(busy))
    });
    let planned = json!({
        "steps": steps, "seconds": time, "load_seconds": load,
        "rounds": a.rounds(), "warm_up": each.warm_up, "window": each.seconds, "streams": each.streams,
        "full": a.full, "port": a.port, "mode": a.mode, "profile": a.profile, "engine": a.engine, "single": each.single_seconds(),
    });
    if able == 0 && !a.dry {
        return Err("none of the chosen protocols can be used between these two servers".into());
    }
    // A plan names every protocol; a test is only about those that were chosen.
    let (rows, unavailable): (Vec<Value>, Vec<Value>) = if a.dry {
        (rows, vec![])
    } else {
        // "All" means all that work here; only what somebody chose by name is missed.
        let mine = |r: &&Value| a.goal.is_some() || catalog::all().any(|m| r["id"] == m.id && a.chose(m));
        let gone = |r: &&Value| r["status"] == "unavailable" || (a.goal.is_some() && r["status"] == "skipped");
        let not = rows.iter().filter(mine).filter(gone);
        let not = not
            .map(|r| json!({ "transport": r["transport"], "id": r["id"], "name": r["name"], "reason": r["reason"] }))
            .collect();
        (rows.into_iter().filter(|r| r["status"] == "waiting").collect(), not)
    };
    let first = json!({ "pair": pair(app, a.iran, a.node), "plan": planned, "transports": rows, "unavailable": unavailable, "done": 0, "used_bytes": 0, "find": advice });
    Ok((iran, foreign, first))
}

pub async fn compare(app: &Arc<App>, mut a: Ask) -> Answer {
    check_seconds(a.seconds)?;
    for t in &a.transports {
        Method::find(t)?;
    }
    if a.goal.is_some() && !(a.transports.is_empty() && a.also.is_empty()) {
        return Err("the best tunnel is looked for between two servers, among all protocols".into());
    }
    let mut paths = vec![(a.iran, a.node)];
    for p in std::mem::take(&mut a.also) {
        if !paths.contains(&p) {
            paths.push(p);
        }
    }
    if paths.len() > MOST_PATHS {
        return Err(format!("choose at most {MOST_PATHS} paths for one run").into());
    }
    let (iran, foreign, mut first) = prepare(app, &mut a).await?;
    if a.dry {
        return Ok(Reply::Json(first));
    }
    first["paths"] = paths.iter().map(|p| pair(app, p.0, p.1)).collect();
    // While tests of other servers run, this one waits: two at once would disturb each
    // other on a server they share, and on the way there.
    let waiting = {
        let running = app.tests.load(Relaxed) != 0 && lock(&app.job)["kind"] == "compare";
        let mut q = lock(&app.queue);
        if running {
            if q.len() + paths.len() > 2 * MOST_PATHS {
                return Err("too many tests are waiting already".into());
            }
            q.push_back(Ask { fresh: Some(first["paths"].clone()), ..a.clone() });
            q.extend(paths[1..].iter().map(|p| Ask { iran: p.0, node: p.1, ..a.clone() }));
            // Comparisons, not the paths in them.
            Some(q.iter().filter(|a| a.fresh.is_some()).count())
        } else {
            None
        }
    };
    if let Some(n) = waiting {
        lock(&app.job)["queued"] = n.into();
        app.poke.notify_one();
        return Ok(Reply::Json(json!({ "queued": n })));
    }
    let more = paths[1..].iter().map(|p| Ask { iran: p.0, node: p.1, ..a.clone() }).collect();
    let subject = format!("{} - {}", end_name(app, iran), end_name(app, foreign));
    start(app, "compare", &subject, first.clone(), Turn::First(more), move |j| run(j, a, iran, foreign, first))
}

async fn run(j: Arc<Job>, a: Ask, iran: End, foreign: End, first: Value) -> Result<Value> {
    let mut rows = first["transports"].as_array().cloned().unwrap_or_default();
    let mut used = 0u64;
    let mut done = 0u64;
    let mut order = Vec::new();
    // What the path below the tunnels looks like. For comparison only, never a result.
    j.show(|v| v["phase"] = "checking the path between the servers".into());
    let below = below(&j.app, iran, foreign).await;
    for round in 0..a.rounds() {
        // Conditions drift; no protocol gets the same place in every round.
        let mut turn: Vec<usize> = (0..rows.len()).collect();
        if a.goal.is_some() && round > 0 {
            if round == 1 {
                let best = advise::order(&rows);
                for i in best.into_iter().take(advise::FINALISTS) {
                    (rows[i]["finalist"], rows[i]["status"]) = (true.into(), "measured".into());
                }
                let n = rows.iter().filter(|r| r["finalist"] == true).count() as u64;
                j.show(|v| {
                    for (i, r) in rows.iter().enumerate().filter(|(_, r)| r["finalist"] == true) {
                        (v["transports"][i]["finalist"], v["transports"][i]["status"]) =
                            (true.into(), r["status"].clone());
                    }
                    // Fewer may have got through than were to be looked at again.
                    v["plan"]["steps"] = (rows.len() as u64 + n * u64::from(a.rounds() - 1)).into();
                });
            }
            turn.retain(|i| rows[*i]["finalist"] == true);
        }
        shuffle(&mut turn);
        order.push(turn.iter().map(|i| rows[*i]["transport"].clone()).collect::<Vec<_>>());
        for i in turn {
            if j.stop.is_cancelled() {
                break;
            }
            let t: Transport = rows[i]["transport"].as_str().unwrap_or_default().parse()?;
            j.show(|v| {
                v["current"] = t.name().into();
                v["round"] = (round + 1).into();
                v["transports"][i]["status"] = "running".into();
                v["transports"][i]["stage"] = "building".into();
            });
            let lab = a.lab(round);
            let r = step(&j, i, t, iran, foreign, &lab, &a).await;
            let list = rows[i]["rounds"].as_array_mut().ok_or("internal error")?;
            match r {
                Ok(v) => {
                    used += v["payload_bytes"].as_u64().unwrap_or(0);
                    list.push(v);
                }
                Err(e) if j.stop.is_cancelled() => list.push(json!({ "error": "cancelled", "detail": e })),
                Err(e) => list.push(json!({ "error": e })),
            }
            done += 1;
            let sum = score::summarize(list);
            let ok = sum["valid_rounds"].as_u64().unwrap_or(0);
            let left = round + 1 < a.rounds() && (a.goal.is_none() || round > 0);
            if let Some(x) = list.iter().rev().find_map(|r| r["variant"].as_str()).map(String::from) {
                rows[i]["variant"] = x.into();
            }
            let list = rows[i]["rounds"].as_array().ok_or("internal error")?;
            let errors: Vec<String> = list.iter().filter_map(score::flaw).collect();
            let why = errors.last().cloned().unwrap_or_default();
            let (status, reason) = match (ok, left) {
                (0, true) => ("waiting", why),
                (0, false) => ("failed", why),
                (n, _) if n < list.len() as u64 => ("partial", why),
                (_, true) => ("measured", String::new()),
                _ => ("ok", String::new()),
            };
            (rows[i]["summary"], rows[i]["status"], rows[i]["reason"]) = (sum, status.into(), reason.into());
            if let Some(g) = a.goal {
                advise::score(g, &mut rows);
            }
            let shown = rows[i].clone();
            let points: Vec<Value> = rows.iter().map(|r| r["score"].clone()).collect();
            j.show(|v| {
                v["transports"][i] = shown;
                v["transports"][i]["rounds"] = Value::Null;
                // The order the page shows, by what is known so far.
                if let Some(l) = v["transports"].as_array_mut() {
                    if a.goal.is_some() {
                        l.iter_mut().zip(points).for_each(|(r, s)| r["score"] = s);
                    } else {
                        score::rank(l);
                    }
                }
                (v["done"], v["used_bytes"], v["current"]) = (done.into(), used.into(), Value::Null);
            });
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    let cancelled = j.stop.is_cancelled();
    for r in &mut rows {
        let n = r["summary"]["valid_rounds"].as_u64().unwrap_or(0);
        r["used"] = r["rounds"]
            .as_array()
            .and_then(|l| l.iter().rev().find(|x| !x["used"].is_null()))
            .map_or(Value::Null, |x| x["used"].clone());
        if matches!(r["status"].as_str(), Some("waiting" | "measured")) {
            let (s, why) = if n > 0 {
                ("partial", "the test ended before all rounds")
            } else {
                ("cancelled", "the test ended before its turn")
            };
            (r["status"], r["reason"]) = (s.into(), why.into());
        }
    }
    let awards = score::rank(&mut rows);
    let advice = match (a.goal, &a.setup) {
        (Some(g), Some(s)) => {
            advise::score(g, &mut rows);
            let f = &first["find"]["facts"];
            // Half a test is no advice.
            if cancelled { Value::Null } else { advise::verdict(g, s, &rows, &f[0], &f[1]) }
        }
        _ => Value::Null,
    };
    let count = |s: &[&str]| rows.iter().filter(|r| r["status"].as_str().is_some_and(|x| s.contains(&x))).count();
    let unavailable = first["unavailable"].as_array().map_or(0, Vec::len);
    Ok(json!({
        "run": first["run"].as_i64().unwrap_or(j.id), "paths": first["paths"], "pair": first["pair"], "plan": first["plan"], "finished": now(), "below": below, "find": first["find"], "advice": advice, "transports": rows, "awards": awards, "order": order,
        "used_bytes": used, "cancelled": cancelled, "unavailable": first["unavailable"],
        "coverage": { "all": rows.len() + unavailable, "available": rows.len(), "measured": count(&["ok"]), "partial": count(&["partial"]),
            "failed": count(&["failed", "cancelled"]), "skipped": 0, "complete": count(&["ok"]) == rows.len() },
        "score_formula": "100 * (0.35 * download / best download + 0.35 * upload / best upload + 0.30 * lowest RTT / RTT)",
    }))
}

/// Echo requests between the hosts themselves, outside of every tunnel.
async fn below(app: &Arc<App>, iran: End, foreign: End) -> Value {
    let w = Want::between(iran.id(), foreign.id(), "ipip");
    match plan(app, &w).await {
        Ok(p) => app
            .at(iran, Op::Path { name: None, remote: Some(p.foreign_ip) })
            .await
            .unwrap_or_else(|e| json!({ "error": e })),
        Err(e) => json!({ "error": e.text }),
    }
}

/// Build one tunnel, measure it, remove it. Whatever happens, both halves are removed.
#[allow(clippy::too_many_arguments, reason = "what to build, where and how to measure it")]
async fn step(j: &Job, row: usize, t: Transport, iran: End, foreign: End, lab: &lab::Plan, a: &Ask) -> Result<Value> {
    let port = a.port;
    let show = |live: Value| {
        j.show(|v| {
            (v["transports"][row]["stage"], v["transports"][row]["live"]) = ("testing".into(), live);
        });
    };
    let app = &j.app;
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let name: String =
        "lab-".chars().chain((0..7).map(|_| ALPHABET[usize::from(random_u16()) % ALPHABET.len()] as char)).collect();
    let mut w = Want::between(iran.id(), foreign.id(), t.name());
    w.name.clone_from(&name);
    if t.is_direct() {
        if t.is_vip() {
            // The same thing under the names of this family.
            let p = a.setup.map_or(
                match a.profile {
                    Profile::Throughput => TuningProfile::Balanced,
                    Profile::Gaming => TuningProfile::Latency,
                    Profile::ThroughputGaming => TuningProfile::Fast,
                },
                |s| s.vip,
            );
            if a.setup.is_some_and(|s| s.chacha) {
                w.iran_settings.push(("algorithm".into(), "chacha20-poly1305".into()));
                w.foreign_settings.push(("algorithm".into(), "chacha20-poly1305".into()));
            }
            w.iran_settings.push(("tuning_profile".into(), p.name().into()));
            w.foreign_settings.push(("tuning_profile".into(), p.name().into()));
        } else {
            w.mode = a.profile.name().into();
        }
        w.engine = a.engine.name().into();
    } else {
        w.mode = a.mode.name().into();
    }
    if !t.is_direct() {
        w.port = Some(match port {
            Some(p) => p,
            None => {
                let near = 20_000 + random_u16() % 10_000;
                let ask = json!({ "ports": [[false, near], [true, near]], "alternatives": 1 });
                let v = app.at(iran, Op::Probe { ask }).await?;
                v["alternatives"][0].as_u64().ok_or("no free port for the test")? as u16
            }
        });
    } else if t.paired() {
        w.port = Some(30_000 + random_u16() % 10_000);
    } else if t.keyed() {
        // Tells its packets apart from those of a tunnel in use between the same servers.
        w.key = Some(2 + u32::from(random_u16() % 65000));
    }
    let mut p = plan(app, &w).await.map_err(|e| e.text)?;
    let ttl = u64::from(lab.duration()) + 60;
    // Kinds without a key exist once per pair. The test then runs through the tunnel that
    // is there, next to its users, and says so.
    let there = twin(app, iran, t, p.foreign_ip).filter(|_| t.single());
    if let Some(x) = there {
        let used = x["name"].as_str().unwrap_or_default().to_string();
        if x["status"]["state"] != "connected" {
            return Err(format!(
                "only one tunnel of this kind fits between two servers; {used} is there and not connected"
            ));
        }
        let mut v = measure(j, iran, foreign, &used, &used, lab, &show).await?;
        v["through_existing"] = used.into();
        return Ok(v);
    }
    if let Some(x) = p.problems.first() {
        return Err(format!("{}: {}", x["server"].as_str().unwrap_or(""), x["text"].as_str().unwrap_or("")));
    }
    p.name.clone_from(&name);
    let stage = |s: &str| j.show(|v| v["transports"][row]["stage"] = s.into());
    let work = async {
        build(app, &p, Some(ttl), true, "").await?;
        stage("connecting");
        let up = connected(app, &p, &name).await?;
        stage("connected");
        // Links that are kept ready come up in this time; the measurement finds them there.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        // By now all connections of the tunnel are there.
        let look = async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let v = variant(t, &app.at(iran, Op::Status { name: name.clone() }).await.unwrap_or(up));
            j.show(|x| x["transports"][row]["variant"] = v.clone().into());
            v
        };
        let (r, how) = tokio::join!(measure(j, iran, foreign, &name, &name, lab, &show), look);
        let mut v = r?;
        v["variant"] = how.into();
        Ok(v)
    };
    let r = tokio::select! { r = work => r, () = j.stop.cancelled() => Err("cancelled".into()) };
    stage("removing");
    let (a, b) = tokio::join!(remove(app, iran, &name), remove(app, foreign, &name));
    let left: Vec<String> = [(iran, a), (foreign, b)]
        .into_iter()
        .filter_map(|(e, r)| Some(format!("{}: {}", end_name(app, e), r.err()?)))
        .collect();
    r.map(|mut v| {
        v["cleaned"] = left.is_empty().into();
        if !left.is_empty() {
            v["cleanup"] = format!("{}; the engine removes it by itself within {ttl} seconds", left.join("; ")).into();
        }
        v["tunnel_port"] = json!(p.port);
        // For a tunnel made from this result: how it was set up, without anything temporary.
        v["used"] = json!({ "mode": w.mode, "engine": w.engine, "server": p.report["server"], "effective": p.report["effective"] });
        v
    })
}
/// Until the server itself says that nothing of this name is there.
async fn remove(app: &App, e: End, name: &str) -> Result<()> {
    let mut last = "it is still there".to_string();
    for _ in 0..4 {
        match app.at(e, Op::Delete { name: name.into() }).await {
            Err(x) if x.starts_with("no tunnel named") => return Ok(()),
            Err(x) => {
                last = x;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Ok(_) => {}
        }
    }
    Err(last)
}

/// What the Iran end has noticed of a peer that did not get through. Says what was
/// observed, not whose fault it is.
fn seen(p: &Plan, iran: &Value) -> String {
    let t = p.transport;
    let Some(port) = p.port.filter(|_| !t.numbered()) else {
        return format!("No {} packets of the other server got through", catalog::display(t));
    };
    let kind = if p.transport.is_quic() || p.transport.holds(true) { "UDP" } else { "TCP" };
    if iran["status"]["message"].as_str().is_some_and(|m| m.contains(titan_core::reverse::server::KNOCKED)) {
        format!(
            "Packets of the foreign server did reach {kind} port {port} in Iran, but the handshake was not finished: later packets or the answers were lost"
        )
    } else {
        format!(
            "Nothing of the foreign server arrived at {kind} port {port} in Iran: it was lost or filtered on the way"
        )
    }
}

/// Wait until both ends say that their peer answers.
async fn connected(app: &App, p: &Plan, name: &str) -> Result<Value> {
    let t = Instant::now();
    loop {
        let ask = || Op::Status { name: name.into() };
        let (a, b) = tokio::join!(app.at(p.iran, ask()), app.at(p.foreign, ask()));
        let (a, b) = (a?, b?);
        if a["status"]["state"] == "connected" && b["status"]["state"] == "connected" {
            return Ok(a);
        }
        if t.elapsed() > PATIENCE {
            let say = |e: End, v: &Value| {
                let m = v["status"]["message"].as_str().unwrap_or_default();
                format!(
                    "{} says {}{}{m}",
                    end_name(app, e),
                    v["status"]["state"].as_str().unwrap_or("?"),
                    if m.is_empty() { "" } else { ": " }
                )
            };
            return Err(format!(
                "no connection within {} seconds. {}; {}. {}",
                PATIENCE.as_secs(),
                say(p.iran, &a),
                say(p.foreign, &b),
                seen(p, &a)
            ));
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
}

/// How the tunnel was set up, as far as the engine reports it.
fn variant(t: Transport, s: &Value) -> String {
    let cc = s["links"]["congestion_control"].as_object().and_then(|m| m.keys().next().cloned());
    let links = s["links"]["links"].as_u64().filter(|n| *n > 0);
    let many = |n: u64, one: &str| format!("{n} {one}{}", if n == 1 { "" } else { "s" });
    let mtu = s["status"]["mtu"].as_u64().map(|m| format!("MTU {m}"));
    let cc = cc.map(|c| if c == "hekaton" { "accelerator".into() } else { c.to_uppercase() });
    match t {
        Transport::Quic => "1 connection · paced".into(),
        Transport::Raptor => "several lanes · paced".into(),
        _ if t.is_direct() => mtu.unwrap_or_else(|| "standard".into()),
        _ => [links.map(|n| many(n, "link")), cc].into_iter().flatten().collect::<Vec<_>>().join(" · "),
    }
}

/// Measure a connected tunnel between the two servers. `show` gets what it has seen so far.
async fn measure(
    j: &Job,
    iran: End,
    foreign: End,
    name: &str,
    far: &str,
    lab: &lab::Plan,
    show: &(impl Fn(Value) + Sync),
) -> Result<Value> {
    let app = &j.app;
    let key = lab_key();
    // Changes with every measurement, so that an old answer cannot pass for a new one.
    let id = format!("node-{}-{}-{}", foreign.id(), j.id, random_u16());
    let ttl = u64::from(lab.duration()) + 40;
    let s = app.at(foreign, Op::LabServe { name: far.into(), key: key.clone(), id: id.clone(), ttl }).await?;
    let port = s["port"].as_u64().ok_or("the test service did not start")? as u16;
    let api = match iran {
        End::Here => u32::MAX,
        End::Node(id) => app.hub.get(id).map_or(0, |o| o.api),
    };
    let older = api < 3;
    let plan = match api {
        ..3 => lab.clone().for_older(),
        3 => lab.clone().before_modes(),
        4 => lab.clone().before_upload(),
        _ => lab.clone(),
    };
    // The other end counts for itself: what arrived must have left there, and the reverse.
    let count = || async {
        let v = app.at(foreign, Op::Status { name: far.into() }).await.ok()?;
        Some((v["counters"]["rx_bytes"].as_u64()?, v["counters"]["tx_bytes"].as_u64()?))
    };
    // The whole machine, because the kernel carries some tunnels alone.
    let ticks = |e| async move {
        let v = app.at(e, Op::Probe { ask: json!({}) }).await.ok()?;
        Some((v["cpu_ticks"][0].as_u64()?, v["cpu_ticks"][1].as_u64()?))
    };
    let before = count().await;
    let cpu = tokio::join!(ticks(iran), ticks(foreign));
    let op = Op::LabMeasure { name: name.into(), port, key, id, plan };
    let watch = async {
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if older {
                show(Value::Null);
                std::future::pending::<()>().await;
            }
            if let Ok(v) = app.at(iran, Op::LabLook { name: name.into() }).await {
                show(v);
            }
        }
    };
    let r = tokio::select! {
        r = app.at(iran, op) => r,
        () = watch => Err("internal error".into()),
        () = j.stop.cancelled() => Err("cancelled".into()),
    };
    let after = tokio::join!(ticks(iran), ticks(foreign));
    let end = |n: &str| Op::LabStop { name: n.into() };
    let _ = tokio::join!(app.at(iran, end(name)), app.at(foreign, end(far)));
    let mut v = r?;
    if let Some(((r0, t0), (r1, t1))) = before.zip(count().await) {
        let window = |k: &[&str]| k.iter().filter_map(|k| v[*k]["window_bytes"].as_u64()).sum::<u64>();
        let (rx, tx) = (r1.saturating_sub(r0), t1.saturating_sub(t0));
        if rx < window(&["upload", "single_upload"]) || tx < window(&["download", "single"]) {
            return Err(format!(
                "the counters of the foreign server do not show the test traffic (received {rx}, sent {tx} bytes); not counted"
            ));
        }
        (v["proof"]["foreign_received"], v["proof"]["foreign_sent"]) = (rx.into(), tx.into());
    }
    let spent = |a: Option<(u64, u64)>, b: Option<(u64, u64)>| {
        let ((b0, t0), (b1, t1)) = a.zip(b)?;
        Some((b1.saturating_sub(b0) as f64, t1.saturating_sub(t0) as f64)).filter(|x| x.0 > 0.0 && x.1 > 0.0)
    };
    // Both or nothing: the busier one cannot be named otherwise.
    if let Some((x, y)) = spent(cpu.0, after.0).zip(spent(cpu.1, after.1)) {
        let percent = |x: (f64, f64)| 100.0 * x.0 / x.1;
        let mbit = v["payload_bytes"].as_f64().unwrap_or(0.0) * 8.0 / 1e6;
        v["cpu"] = json!({ "iran_percent": percent(x), "foreign_percent": percent(y), "percent": percent(x).max(percent(y)),
            "mbit_per_second": mbit / (x.0.max(y.0) / 100.0) });
    }
    v["at"] = now().into();
    Ok(v)
}

/// A tunnel of the live state with both ends reachable.
async fn tunnel(app: &Arc<App>, key: &str) -> Result<(End, String, End, String, Transport, Value)> {
    let s = app.snapshot();
    let t = s["tunnels"].as_array().and_then(|l| l.iter().find(|t| t["id"] == key)).ok_or("no such tunnel")?;
    if t["half_only"] == true {
        return Err("only one half of this tunnel is known to the panel; a test needs both ends, so join the other server or run it from the command line there".into());
    }
    let (iran, name) = End::split(key);
    let (node, far) = match (t["node"]["id"].as_i64(), t["far"]["name"].as_str()) {
        (Some(n), Some(f)) => (n, f.to_string()),
        _ => super::relink::find(app, key).await?,
    };
    let (iran, foreign) = ends_from(app, iran.id(), node, 2)?;
    Ok((iran, name.into(), foreign, far, t["transport"].as_str().unwrap_or_default().parse()?, t.clone()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Speed {
    tunnel: String,
    seconds: u32,
    #[serde(default, rename = "megabytes")]
    _megabytes: Option<u64>,
}
/// Speed of a tunnel in use, both directions, next to its users.
pub async fn speed(app: &Arc<App>, s: Speed) -> Answer {
    check_seconds(s.seconds)?;
    if app.tests.load(Relaxed) != 0 {
        return Err(BUSY.into());
    }
    let (iran, name, foreign, far, t, row) = tunnel(app, &s.tunnel).await?;
    if row["state"] != "connected" {
        return Err("the tunnel is not connected".into());
    }
    let lab = lab_plan(s.seconds, 75, false);
    let first = json!({ "plan": { "steps": 1, "seconds": lab.duration(), "window": s.seconds, "warm_up": lab.warm_up, "single": lab.single_seconds() }, "done": 0, "phase": "measuring" });
    start(app, "speed", &s.tunnel, first, Turn::First(Vec::new()), move |j| async move {
        let show = |live: Value| j.show(|v| v["live"] = live);
        let mut v = measure(&j, iran, foreign, &name, &far, &lab, &show).await?;
        let flaw = score::flaw(&v);
        (v["transport"], v["summary"]) = (t.name().into(), score::summarize(std::slice::from_ref(&v)));
        v["flaw"] = json!(flaw);
        Ok(v)
    })
}

/// What fits through a tunnel, or between two servers, in both directions.
pub async fn mtu(app: &Arc<App>, data: &Value) -> Answer {
    if let Some(key) = data["tunnel"].as_str() {
        let (iran, name, foreign, far, t, _) = tunnel(app, key).await?;
        let first = json!({ "plan": { "steps": 1, "seconds": 25, "bytes": 500_000 }, "done": 0, "phase": "probing packet sizes" });
        return start(app, "mtu", key, first, Turn::First(Vec::new()), move |j| async move {
            let ask = |n: String| Op::Path { name: Some(n), remote: None };
            let (a, b) = tokio::join!(j.app.at(iran, ask(name)), j.app.at(foreign, ask(far)));
            Ok(verdict(t, a, b))
        });
    }
    let (iran, foreign) = ends(app, data["iran"].as_i64().unwrap_or(0), data["node"].as_i64().unwrap_or(0))?;
    let subject = format!("{} - {}", end_name(app, iran), end_name(app, foreign));
    let first =
        json!({ "plan": { "steps": 1, "seconds": 20, "bytes": 200_000 }, "done": 0, "phase": "probing the path" });
    start(app, "path", &subject, first, Turn::First(Vec::new()), move |j| async move {
        let p = plan(&j.app, &Want::between(iran.id(), foreign.id(), "ipip")).await.map_err(|e| e.text)?;
        let ask = |ip| Op::Path { name: None, remote: Some(ip) };
        let (a, b) = tokio::join!(j.app.at(iran, ask(p.foreign_ip)), j.app.at(foreign, ask(p.iran_ip)));
        let show = |r: Result<Value>| r.unwrap_or_else(|e| json!({ "error": e }));
        Ok(json!({ "iran": show(a), "foreign": show(b), "below": true }))
    })
}
/// Both directions must have answered before anything is recommended.
fn verdict(t: Transport, a: Result<Value>, b: Result<Value>) -> Value {
    let show = |r: Result<Value>| r.unwrap_or_else(|e| json!({ "error": e }));
    let (a, b) = (show(a), show(b));
    let of = |v: &Value| v["tunnel"]["recommended"].as_u64();
    let best = of(&a).zip(of(&b)).map(|(x, y)| x.min(y));
    let now = a["tunnel"]["mtu"].as_u64();
    let blocked = |v: &Value| v["path_mtu"].is_null();
    let text = if !t.is_direct() {
        "This protocol carries streams, not packets: the kernel fits them to the path by itself, and there is no inner MTU to set.".into()
    } else if blocked(&a) || blocked(&b) {
        "Inconclusive: the network does not answer echo requests of the needed size. The MTU was not judged and should stay as it is.".into()
    } else if best == now && b["tunnel"]["mtu"].as_u64() == now {
        "The tunnel uses exactly what fits.".into()
    } else {
        format!("{} fits; the tunnel uses {}.", best.unwrap_or(0), now.unwrap_or(0))
    };
    json!({ "iran": a, "foreign": b, "recommended": best.filter(|_| t.is_direct()), "current": now, "conclusive": t.is_direct() && best.is_some(), "text": text, "transport": t.name() })
}

/// Set the MTU on both ends, check that packets of that size pass, or set it back.
pub async fn apply_mtu(app: &Arc<App>, key: &str, mtu: u32) -> std::result::Result<Value, Refusal> {
    let (iran, name, foreign, far, t, _) = tunnel(app, key).await?;
    if !t.is_direct() {
        return Err("this protocol has no inner MTU".into());
    }
    if app.tests.load(Relaxed) != 0 {
        return Err("a test is running; wait for its end".into());
    }
    let set = |e: End, n: &str, v: String| app.at(e, Op::Set { name: n.into(), changes: vec![("mtu".into(), v)] });
    let old = |v: &Value| {
        v["settings"]
            .as_array()
            .and_then(|s| s.iter().find(|s| s[0] == "mtu"))
            .and_then(|s| s[1].as_str())
            .unwrap_or("auto")
            .to_string()
    };
    // Asked now: the live state may be older than the last change.
    let ask = |n: &str| Op::Status { name: n.into() };
    let (was_here, was_far) = (old(&app.at(iran, ask(&name)).await?), old(&app.at(foreign, ask(&far)).await?));
    let work = async {
        set(iran, &name, mtu.to_string()).await?;
        set(foreign, &far, mtu.to_string()).await?;
        for (e, n) in [(iran, &name), (foreign, &far)] {
            let v = app.at(e, Op::Path { name: Some(n.clone()), remote: None }).await?;
            if v["tunnel"]["answered"] != true {
                return Err(format!("{}: the peer did not answer through the tunnel", end_name(app, e)));
            }
            // It passes in pieces, which costs packets and is what the check is there to avoid.
            let most = v["path_mtu"].as_u64().zip(v["tunnel"]["overhead"].as_u64()).map(|(p, o)| p.saturating_sub(o));
            if let Some(m) = most.filter(|m| u64::from(mtu) > *m) {
                return Err(format!("{}: only {m} bytes fit through the path in one packet", end_name(app, e)));
            }
            if v["tunnel"]["mtu_works"] != true {
                return Err(format!("{}: packets of {mtu} bytes do not pass", end_name(app, e)));
            }
        }
        Ok::<_, String>(())
    };
    if let Err(e) = work.await {
        let (a, b) = (set(iran, &name, was_here).await, set(foreign, &far, was_far).await);
        let note = if a.is_ok() && b.is_ok() {
            "the MTU from before is back on both servers"
        } else {
            "the MTU from before could not be restored everywhere"
        };
        return Err(format!("{e}; {note}").into());
    }
    Ok(json!({ "mtu": mtu, "verified": true }))
}
