//! Fallback: more tunnels with other protocols between the same two servers, which take the
//! users over, in their order, when the one before is cut off or loses too many packets. They
//! are connected all the time, so that nothing has to be set up at that moment. A balancer in
//! the order "main, then spares" owns the ports of all.
use super::api::{self, Answer, Refusal};
use super::app::{App, End};
use super::plan::{self, Want};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use titan_core::catalog::Method;
use titan_core::config::Transport;
use titan_core::mgmt::Op;
use titan_core::ports;

/// A free name made from another one, at most 12 characters.
fn beside(name: &str, end: &str, taken: &dyn Fn(&str) -> bool) -> Option<String> {
    let make = |end: String| {
        let short: String = name.chars().take(12 - end.len()).collect();
        format!("{}{end}", short.trim_end_matches('-'))
    };
    std::iter::once(make(end.into())).chain((2..100).map(|i| make(format!("{end}{i}")))).find(|n| !taken(n))
}
/// The ports as a balancer takes them: with their protocol, which has another default there.
fn listen(rules: &Value, both: bool) -> Result<(Vec<u64>, String), String> {
    let open: Vec<_> = rules.as_array().into_iter().flatten().filter(|r| r["enabled"] == true).collect();
    let mut all = Vec::new();
    for e in open.iter().filter_map(|r| r["ports"].as_str()).flat_map(|p| p.split(',')) {
        ports::parse(e, both)?;
        all.push(if e.contains('/') {
            e.trim().into()
        } else {
            format!("{}/{}", e.trim(), if both { "both" } else { "tcp" })
        });
    }
    Ok((open.iter().filter_map(|r| r["id"].as_u64()).collect(), all.join(",")))
}

/// More would only cost: every spare keeps its connections and its probes going.
const MOST: usize = 4;

/// The protocols that were asked for, without repeats.
fn wanted(data: &Value, own: Transport) -> Result<Vec<Method>, String> {
    let one = data["transport"].as_str().into_iter();
    let ids: Vec<&str> =
        one.chain(data["transports"].as_array().into_iter().flatten().filter_map(Value::as_str)).collect();
    if ids.is_empty() {
        return Err("choose a protocol".into());
    }
    if ids.len() > MOST {
        return Err(format!("at most {MOST} protocols can wait behind a tunnel"));
    }
    let mut all: Vec<Method> = Vec::new();
    for id in ids {
        let m = Method::find(id)?;
        let t = m.transport.ok_or("this protocol cannot be used")?;
        if t == own {
            return Err("the fallback needs another protocol: what blocks one blocks the other".into());
        }
        if t == Transport::Spoof {
            return Err(
                "Spoof needs the forged addresses of both ends: make that tunnel first, then put both in a balancer"
                    .into(),
            );
        }
        if all.iter().any(|a| a.transport == m.transport) {
            return Err(format!("{} is chosen twice", m.name));
        }
        all.push(*m);
    }
    Ok(all)
}

/// Runs to its end, also if the browser goes away in the middle.
pub async fn add(app: &Arc<App>, key: &str, data: &Value) -> Answer {
    let (app, key, data) = (app.clone(), key.to_string(), data.clone());
    let work =
        async move { if data["remove"] == true { remove(&app, &key).await } else { build(&app, &key, &data).await } };
    tokio::spawn(work).await.map_err(|_| Refusal::from("the work was interrupted".to_string()))?
}
/// Ports can only be moved once the foreign server can be told to accept them.
async fn seen(app: &Arc<App>, key: &str) -> Result<(), String> {
    let look = async {
        while !api::both_seen(app, key) {
            app.poke.notify_one();
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    };
    let r = tokio::time::timeout(Duration::from_secs(20), look).await;
    r.map_err(|_| "the foreign server does not report the tunnel".to_string())
}

async fn build(app: &Arc<App>, key: &str, data: &Value) -> Answer {
    let (end, name) = End::split(key);
    // A tunnel that was made a moment ago is not reported yet.
    seen(app, key).await?;
    let t = api::describe(app, key).await?;
    let own: Transport = t["transport"].as_str().unwrap_or_default().parse()?;
    if t["role"] != "iran" {
        return Err("a fallback is added on the Iran server".into());
    }
    let methods = wanted(data, own)?;
    let limit = match &data["max_loss"] {
        Value::Null => None,
        v => Some(v.as_u64().filter(|l| (1..=50).contains(l)).ok_or("the loss limit must be 1-50 per cent")?),
    };
    if limit.is_some()
        && let End::Node(id) = end
        && app.hub.get(id).is_some_and(|o| o.api < 6)
    {
        return Err("this Iran server runs an older version that does not watch packet loss; update it first".into());
    }
    if let Some(b) = t["balancers"].as_array().and_then(|b| b.first()).and_then(Value::as_str) {
        return Err(format!("{name} belongs to balancer {b} already; add a tunnel to it there").into());
    }
    let node = api::link(&app.db(), key).ok_or("the foreign server of this tunnel is not linked to the panel")?;
    let (ids, listen) = listen(&t["rules"], own.both())?;
    if ids.is_empty() {
        return Err("this tunnel has no open port; add one first".into());
    }
    let snapshot = app.snapshot();
    let names = |list: &'static str| -> Vec<String> {
        let all = snapshot[list].as_array().into_iter().flatten();
        all.filter_map(|t| t["name"].as_str().map(Into::into)).collect()
    };
    let (mut tunnels, groups) = (names("tunnels"), names("balancers"));
    let group = beside(name, "", &|n| groups.iter().any(|g| g == n)).ok_or("no free name")?;
    let set = |k: &str| api::setting(&t, k).filter(|v| !v.is_empty() && v != "auto" && v != "none");
    let target_host = api::far_name(app, key)
        .and_then(|(id, far)| api::far_setting(app, id, &far, "target_host"))
        .and_then(|h| h.parse().ok());
    // From here on every failure leads back to how it was.
    let switch = |on: bool| {
        let changes: Vec<Value> = ids.iter().map(|id| json!({ "do": "edit", "id": id, "enabled": on })).collect();
        json!({ "tunnel": key, "changes": changes, "confirm": true })
    };
    let undo = async |e: Refusal, spares: &[String], ports: bool| {
        let mut fine = !ports || api::change_ports(app, switch(true)).await.is_ok();
        for s in spares {
            fine &= api::tunnel(app, &end.key(s), "delete", json!({ "force": true })).await.is_ok();
        }
        let note = if fine { "everything is as it was" } else { "check the ports and the tunnels" };
        Refusal::from(format!("{}; {note}", e.text))
    };
    let mut spares: Vec<String> = Vec::new();
    for m in &methods {
        let made = async {
            let spare = beside(name, "-b", &|n| tunnels.iter().any(|t| t == n)).ok_or("no free name")?;
            let mut w =
                Want::between(if let End::Node(id) = end { id } else { 0 }, node, m.transport.unwrap_or(own).name());
            w.name.clone_from(&spare);
            w.target_host = target_host;
            plan::create(app, w).await?;
            Ok::<_, Refusal>(spare)
        };
        match made.await {
            Ok(s) => {
                tunnels.push(s.clone());
                spares.push(s);
            }
            Err(mut e) => {
                e.text = format!("{}: {}", m.name, e.text);
                return Err(undo(e, &spares, false).await);
            }
        }
    }
    for s in &spares {
        if let Err(e) = seen(app, &end.key(s)).await {
            return Err(undo(e.into(), &spares, false).await);
        }
    }
    if let Err(e) = api::change_ports(app, switch(false)).await {
        return Err(undo(e, &spares, true).await);
    }
    let members: Vec<Value> =
        std::iter::once(name).chain(spares.iter().map(String::as_str)).map(|n| json!({ "tunnel": n })).collect();
    let mut spec = json!({ "name": group, "listen": listen, "strategy": "failover", "members": members });
    if let Some(l) = limit {
        spec["max_loss"] = l.into();
    }
    if let Some(b) = set("bind") {
        spec["bind"] = b.into();
    }
    match api::balance(app, json!({ "iran": match end { End::Node(id) => id, End::Here => 0 }, "spec": spec, "confirm": true, "new": true })).await {
        Ok(_) => api::done(json!({ "backup": end.key(&spares[0]), "balancer": end.key(&group) })),
        Err(e) => Err(undo(e, &spares, true).await),
    }
}

/// The way back: the tunnel gets its ports again, the spares go.
async fn remove(app: &Arc<App>, key: &str) -> Answer {
    let (end, name) = End::split(key);
    let t = api::describe(app, key).await?;
    let own: Transport = t["transport"].as_str().unwrap_or_default().parse()?;
    let all = app.at(end, Op::Balancers).await?;
    let first = |g: &&Value| g["strategy"] == "failover" && g["members"][0]["tunnel"] == name;
    let g = all.as_array().into_iter().flatten().find(first).ok_or("this tunnel has no fallback")?;
    let spares: Vec<&str> =
        g["members"].as_array().into_iter().flatten().skip(1).filter_map(|m| m["tunnel"].as_str()).collect();
    // Rules that wait for their port, and ports that were added to the balancer later.
    let (group, open) = (g["name"].as_str().unwrap_or_default(), g["listen"].as_str().unwrap_or_default());
    let changes = give_back(&t["rules"], open, own.both())?;
    api::unbalance(app, &end.key(group)).await?;
    if let Err(e) = api::change_ports(app, json!({ "tunnel": key, "changes": changes, "confirm": true })).await {
        return Err(format!("the ports are closed now, open them on {name}: {}", e.text).into());
    }
    let mut left = Vec::new();
    for s in spares {
        if api::tunnel(app, &end.key(s), "delete", json!({ "force": true })).await.is_err() {
            left.push(s);
        }
    }
    let note = (!left.is_empty()).then(|| format!("Not deleted: {}", left.join(", ")));
    api::done(json!({ "note": note }))
}
fn give_back(rules: &Value, open: &str, both: bool) -> Result<Vec<Value>, String> {
    let mut left: Vec<&str> = open.split(',').map(str::trim).filter(|p| !p.is_empty()).collect();
    let mut changes = Vec::new();
    for r in rules.as_array().into_iter().flatten().filter(|r| r["enabled"] != true) {
        let on = listen(&json!([{ "id": r["id"], "ports": r["ports"], "enabled": true }]), both)?.1;
        if on.split(',').all(|p| left.contains(&p)) {
            left.retain(|p| !on.split(',').any(|o| o == *p));
            changes.push(json!({ "do": "edit", "id": r["id"], "enabled": true }));
        }
    }
    // Without a protocol a balancer means both.
    let full = |p: &str| if p.contains('/') { p.to_string() } else { format!("{p}/both") };
    changes.extend(left.into_iter().map(|p| json!({ "do": "add", "ports": full(p) })));
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_and_ports() {
        assert_eq!(beside("tunnel-1", "-b", &|_| false).unwrap(), "tunnel-1-b");
        assert_eq!(beside("a-long-name1", "-b", &|n| n == "a-long-nam-b").unwrap(), "a-long-na-b2");
        assert_eq!(beside("a-long-name1", "", &|_| false).unwrap(), "a-long-name1");
        let r = json!([{ "id": 1, "ports": "443=8443", "enabled": true }, { "id": 2, "ports": "9", "enabled": false },
            { "id": 4, "ports": "53/udp", "enabled": true }]);
        assert_eq!(listen(&r, false).unwrap(), (vec![1, 4], "443=8443/tcp,53/udp".into()));
        assert_eq!(listen(&r, true).unwrap().1, "443=8443/both,53/udp");
        // Back again: what was open, not what was closed before, and a port that came later.
        let r = json!([{ "id": 1, "ports": "443=8443", "enabled": false }, { "id": 2, "ports": "9", "enabled": false },
            { "id": 4, "ports": "53/udp", "enabled": false }]);
        let back = give_back(&r, "443=8443/tcp,53/udp,7000", false).unwrap();
        assert_eq!(
            json!(back),
            json!([{ "do": "edit", "id": 1, "enabled": true }, { "do": "edit", "id": 4, "enabled": true },
            { "do": "add", "ports": "7000/both" }])
        );
    }
    #[test]
    fn protocols() {
        let w = |v: Value| wanted(&v, Transport::Tcp).map(|m| m.iter().map(|m| m.id).collect::<Vec<_>>());
        assert_eq!(
            w(json!({ "transports": ["reverse.hekaton", "reverse.ws"] })).unwrap(),
            ["reverse.hekaton", "reverse.ws"]
        );
        assert_eq!(w(json!({ "transport": "vip.udp" })).unwrap(), ["vip.udp"]);
        for bad in [
            json!({}),
            json!({ "transports": ["reverse.tcp"] }),
            json!({ "transports": ["vip.udp", "vip.udp"] }),
            json!({ "transport": "x" }),
        ] {
            assert!(w(bad).is_err());
        }
    }
}
