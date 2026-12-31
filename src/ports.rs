//! Port mapping syntax: `443`, `8000-8010`, `443=8443`, `53/udp`, `51820/both`.
use std::collections::HashSet;

pub const MAX_LISTENERS: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mapping {
    pub udp: bool,
    pub listen: u16,
    pub target: u16,
}

fn range(s: &str) -> Result<(u16, u16), String> {
    let port = |p: &str| {
        let t = p.trim();
        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid port '{t}'"));
        }
        match t.parse::<u16>() {
            Ok(n) if n > 0 => Ok(n),
            _ => Err(format!("port '{t}' is out of range (1-65535)")),
        }
    };
    let (a, b) = match s.split_once('-') {
        Some((a, b)) => (port(a)?, port(b)?),
        None => (port(s)?, port(s)?),
    };
    if a > b { Err(format!("invalid range '{}'", s.trim())) } else { Ok((a, b)) }
}

/// Parse a comma separated list. `default_both` selects TCP+UDP when an entry
/// has no explicit protocol suffix (used by RAPTOR and HEKATON); otherwise TCP is assumed.
pub fn parse(spec: &str, default_both: bool) -> Result<Vec<Mapping>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (ports, protos): (&str, &[bool]) = match item.rsplit_once('/') {
            Some((p, "tcp")) => (p, &[false]),
            Some((p, "udp")) => (p, &[true]),
            Some((p, "both")) => (p, &[false, true]),
            Some((_, x)) => return Err(format!("unknown protocol '{x}' (use tcp, udp or both)")),
            None if default_both => (item, &[false, true]),
            None => (item, &[false]),
        };
        let (listen, target) = ports.split_once('=').unwrap_or((ports, ports));
        let ((a, b), (c, d)) = (range(listen)?, range(target)?);
        if b - a != d - c {
            return Err(format!("'{item}': both sides of a mapping must have the same length"));
        }
        for i in 0..=(b - a) {
            for &udp in protos {
                if !seen.insert((udp, a + i)) {
                    let proto = if udp { "udp" } else { "tcp" };
                    return Err(format!("port {}/{proto} is mapped more than once", a + i));
                }
                out.push(Mapping { udp, listen: a + i, target: c + i });
                if out.len() > MAX_LISTENERS {
                    return Err(format!("too many forwarded ports (maximum {MAX_LISTENERS})"));
                }
            }
        }
    }
    if out.is_empty() { Err("at least one forward port is required".into()) } else { Ok(out) }
}

/// Destination allow-list on the foreign side, e.g. `443,8000-8100`.
pub fn parse_allow(spec: &str) -> Result<Vec<(u16, u16)>, String> {
    spec.split(',').map(str::trim).filter(|s| !s.is_empty()).map(range).collect()
}

/// Every port, in a form that all versions understand.
pub const ANY: &str = "1-65535";

/// Value of `allow_ports` for what a user typed: `any`, `none` or a list.
pub fn allow_value(v: &str) -> Result<String, String> {
    match v.trim() {
        "any" => Ok(ANY.into()),
        "none" => Ok(String::new()),
        v => parse_allow(v).map(|_| v.into()),
    }
}

/// Shortest list that allows exactly the targets of these mappings.
pub fn targets(maps: &[Mapping]) -> String {
    let mut p: Vec<u16> = maps.iter().map(|m| m.target).collect();
    p.sort_unstable();
    p.dedup();
    let mut out: Vec<(u16, u16)> = Vec::new();
    for n in p {
        match out.last_mut() {
            Some((_, hi)) if u32::from(*hi) + 1 == u32::from(n) => *hi = n,
            _ => out.push((n, n)),
        }
    }
    let text = out.iter().map(|(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") });
    text.collect::<Vec<_>>().join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_documented_forms() {
        let m = parse("443, 8443", false).unwrap();
        assert_eq!(m[1], Mapping { udp: false, listen: 8443, target: 8443 });
        let m = parse("1000-1002=2000-2002/udp", false).unwrap();
        assert_eq!(m[2], Mapping { udp: true, listen: 1002, target: 2002 });
        assert_eq!(parse("53/both", false).unwrap().len(), 2);
        assert_eq!(parse("53", true).unwrap().len(), 2);
        assert_eq!(parse("53/tcp,53/udp", false).unwrap().len(), 2);
        assert_eq!(parse("65535", false).unwrap().len(), 1);
    }
    #[test]
    fn allow_lists() {
        assert_eq!(targets(&parse("443,80=8001,81=8002,82=8000,53/both,443/udp", false).unwrap()), "53,443,8000-8002");
        assert_eq!(targets(&parse("65535,65534", false).unwrap()), "65534-65535");
        assert_eq!(allow_value("any").unwrap(), "1-65535");
        assert_eq!(parse_allow(&allow_value("none").unwrap()).unwrap(), []);
        assert_eq!(parse_allow(&allow_value(" ").unwrap()).unwrap(), []);
        assert!(allow_value("443,x").is_err() && allow_value("443/tcp").is_err());
    }
    #[test]
    fn rejects_bad_input() {
        for s in [
            "",
            ",",
            "0",
            "65536",
            "-1",
            "+5",
            "a",
            "10-5",
            "443,443",
            "440-445,443",
            "1-3=1-2",
            "80/sctp",
            "80=",
            "1-65535",
            "443;reboot",
            "443/tcp/udp",
        ] {
            assert!(parse(s, false).is_err(), "accepted {s:?}");
        }
    }
}
