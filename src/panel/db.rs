//! The panel's own data: account, nodes, history, audit log. SQLite, one file.
//!
//! Nothing here is needed to carry traffic: tunnels and port rules live in the engine's
//! configuration, which the CLI and this panel share.
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use titan_core::status::now;

/// One step per version, with its way back. Never edit a released step; add one.
const STEPS: [(&str, &str); 3] = [
    (
        "CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
         CREATE TABLE account(id INTEGER PRIMARY KEY CHECK (id = 1), name TEXT NOT NULL, hash TEXT NOT NULL, changed INTEGER NOT NULL);
         CREATE TABLE sessions(hash TEXT PRIMARY KEY, csrf TEXT NOT NULL, created INTEGER NOT NULL, seen INTEGER NOT NULL, ip TEXT NOT NULL, agent TEXT NOT NULL) WITHOUT ROWID;
         CREATE TABLE nodes(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, fingerprint TEXT NOT NULL UNIQUE, created INTEGER NOT NULL, seen INTEGER NOT NULL, address TEXT NOT NULL, info TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE enrollments(id TEXT PRIMARY KEY, key TEXT NOT NULL, name TEXT NOT NULL, code TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, node INTEGER, purpose TEXT NOT NULL) WITHOUT ROWID;
         CREATE TABLE links(tunnel TEXT PRIMARY KEY, node INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE, sync INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
         CREATE TABLE audit(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, who TEXT NOT NULL, ip TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, result TEXT NOT NULL);
         CREATE TABLE events(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT NOT NULL);
         CREATE TABLE totals(scope TEXT PRIMARY KEY, rx INTEGER NOT NULL, tx INTEGER NOT NULL, since INTEGER NOT NULL) WITHOUT ROWID;
         CREATE TABLE samples(scope TEXT NOT NULL, res INTEGER NOT NULL, at INTEGER NOT NULL, up REAL, rx INTEGER, tx INTEGER, peak_rx REAL, peak_tx REAL, rtt REAL, jitter REAL, loss REAL, retrans REAL, cpu REAL, mem REAL, engine_cpu REAL, engine_mem REAL, conns REAL, accel REAL, PRIMARY KEY(scope, res, at)) WITHOUT ROWID;
         CREATE TABLE observations(id INTEGER PRIMARY KEY, started INTEGER NOT NULL, ends INTEGER NOT NULL, stopped INTEGER, note TEXT NOT NULL);",
        "DROP TABLE settings; DROP TABLE account; DROP TABLE sessions; DROP TABLE enrollments; DROP TABLE links; DROP TABLE nodes; DROP TABLE audit; DROP TABLE events; DROP TABLE totals; DROP TABLE samples; DROP TABLE observations;",
    ),
    (
        "CREATE TABLE tests(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, state TEXT NOT NULL, result TEXT NOT NULL);
         CREATE INDEX events_at ON events(at);",
        "DROP INDEX events_at; DROP TABLE tests;",
    ),
    (
        "ALTER TABLE nodes ADD COLUMN role TEXT NOT NULL DEFAULT 'foreign';
         ALTER TABLE enrollments ADD COLUMN role TEXT NOT NULL DEFAULT 'foreign';
         INSERT INTO totals SELECT 'fleet', rx, tx, since FROM totals WHERE scope = 'server';
         INSERT INTO samples SELECT 'fleet', res, at, up, rx, tx, peak_rx, peak_tx, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, conns, NULL FROM samples WHERE scope = 'server';",
        // The version before knows neither Iran nodes nor tunnels between two nodes. They
        // stay in the copy that is made before every step; the tunnels themselves go on.
        "DELETE FROM links WHERE tunnel LIKE '%@%' OR node IN (SELECT id FROM nodes WHERE role = 'iran');
         DELETE FROM totals WHERE scope LIKE '%@%' OR scope = 'fleet';
         DELETE FROM samples WHERE scope LIKE '%@%' OR scope = 'fleet';
         DELETE FROM enrollments WHERE role = 'iran'; DELETE FROM nodes WHERE role = 'iran';
         DELETE FROM tests WHERE kind NOT IN ('bench', 'diagnose');
         ALTER TABLE enrollments DROP COLUMN role; ALTER TABLE nodes DROP COLUMN role;",
    ),
];
pub const SCHEMA: u32 = STEPS.len() as u32;
/// Rows kept of the logs.
const LOG_ROWS: u32 = 5000;

pub fn path() -> PathBuf {
    std::env::var_os("TITAN_PANEL_DATA").map_or_else(|| "/var/lib/titan".into(), PathBuf::from).join("panel.db")
}

pub type Result<T> = std::result::Result<T, String>;
fn e(e: rusqlite::Error) -> String {
    format!("panel database: {e}")
}

pub struct Db(pub Connection);

fn version(c: &Connection) -> Result<u32> {
    c.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(e)
}
pub fn copy(c: &Connection, to: &Path) -> Result<()> {
    let _ = std::fs::remove_file(to);
    c.execute("VACUUM INTO ?1", [to.to_string_lossy()]).map_err(e)?;
    let _ = std::fs::set_permissions(to, std::os::unix::fs::PermissionsExt::from_mode(0o600));
    Ok(())
}

/// Bring a database to `want`, in either direction. A copy is made first, and every
/// step happens completely or not at all.
pub fn migrate(c: &mut Connection, file: &Path, want: u32) -> Result<()> {
    let have = version(c)?;
    if want > SCHEMA || have > SCHEMA {
        return Err(format!(
            "the panel database has version {have}, this program knows versions up to {SCHEMA}; \
             run 'titan-panel migrate' of the newer program first"
        ));
    }
    if have == want {
        return Ok(());
    }
    if have > 0 {
        copy(c, &file.with_file_name(format!("panel.db.v{have}.bak")))?;
    }
    let t = c.transaction().map_err(e)?;
    if want > have {
        for (up, _) in &STEPS[have as usize..want as usize] {
            t.execute_batch(up).map_err(e)?;
        }
    } else {
        for (_, down) in STEPS[want as usize..have as usize].iter().rev() {
            t.execute_batch(down).map_err(e)?;
        }
    }
    t.pragma_update(None, "user_version", want).map_err(e)?;
    t.commit().map_err(e)
}

pub fn connect(file: &Path) -> Result<Connection> {
    if let Some(d) = file.parent() {
        std::fs::create_dir_all(d).map_err(|x| format!("{}: {x}", d.display()))?;
        let _ = std::fs::set_permissions(d, std::os::unix::fs::PermissionsExt::from_mode(0o700));
    }
    let c = Connection::open(file).map_err(e)?;
    let _ = std::fs::set_permissions(file, std::os::unix::fs::PermissionsExt::from_mode(0o600));
    c.busy_timeout(std::time::Duration::from_secs(5)).map_err(e)?;
    c.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA cache_size=-1024;
         PRAGMA journal_size_limit=2097152; PRAGMA temp_store=MEMORY;",
    )
    .map_err(e)?;
    Ok(c)
}

impl Db {
    pub fn open(file: &Path) -> Result<Self> {
        let mut c = connect(file)?;
        migrate(&mut c, file, SCHEMA)?;
        Ok(Self(c))
    }
    pub fn run(&self, sql: &str, p: impl rusqlite::Params) -> Result<usize> {
        self.0.prepare_cached(sql).map_err(e)?.execute(p).map_err(e)
    }
    pub fn one<T>(
        &self,
        sql: &str,
        p: impl rusqlite::Params,
        f: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Option<T>> {
        self.0.prepare_cached(sql).map_err(e)?.query_row(p, f).optional().map_err(e)
    }
    pub fn all<T>(
        &self,
        sql: &str,
        p: impl rusqlite::Params,
        f: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>> {
        let mut s = self.0.prepare_cached(sql).map_err(e)?;
        let v = s.query_map(p, f).map_err(e)?.collect::<rusqlite::Result<_>>().map_err(e)?;
        Ok(v)
    }

    pub fn setting(&self, key: &str) -> Option<String> {
        self.one("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0)).ok().flatten()
    }
    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.run("INSERT INTO settings VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2", [key, value])
            .map(drop)
    }
    pub fn account(&self) -> Result<Option<(String, String)>> {
        self.one("SELECT name, hash FROM account WHERE id = 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
    }
    /// Changing the account ends every session.
    pub fn set_account(&self, name: &str, hash: &str) -> Result<()> {
        self.run(
            "INSERT INTO account VALUES(1, ?1, ?2, ?3) ON CONFLICT(id) DO UPDATE SET name = ?1, hash = ?2, changed = ?3",
            params![name, hash, now()],
        )?;
        self.run("DELETE FROM sessions", []).map(drop)
    }

    pub fn audit(&self, who: &str, ip: &str, action: &str, target: &str, result: &str) {
        let cut = |s: &str| s.chars().filter(|c| !c.is_control()).take(200).collect::<String>();
        let _ = self.run(
            "INSERT INTO audit(at, who, ip, action, target, result) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![now(), cut(who), ip, action, cut(target), cut(result)],
        );
    }
    pub fn event(&self, kind: &str, subject: &str, detail: &str) {
        let _ = self.run(
            "INSERT INTO events(at, kind, subject, detail) VALUES(?1, ?2, ?3, ?4)",
            params![now(), kind, subject, detail],
        );
    }
    pub fn events(&self, from: u64, to: u64, limit: u32) -> Result<Vec<Value>> {
        self.all(
            "SELECT at, kind, subject, detail FROM events WHERE at BETWEEN ?1 AND ?2 ORDER BY id DESC LIMIT ?3",
            params![from, to, limit],
            |r| {
                Ok(json!({ "at": r.get::<_, u64>(0)?, "kind": r.get::<_, String>(1)?, "subject": r.get::<_, String>(2)?, "detail": r.get::<_, String>(3)? }))
            },
        )
    }
    pub fn audit_log(&self, limit: u32) -> Result<Vec<Value>> {
        self.all("SELECT at, who, ip, action, target, result FROM audit ORDER BY id DESC LIMIT ?1", [limit], |r| {
            Ok(json!({ "at": r.get::<_, u64>(0)?, "who": r.get::<_, String>(1)?, "ip": r.get::<_, String>(2)?, "action": r.get::<_, String>(3)?, "target": r.get::<_, String>(4)?, "result": r.get::<_, String>(5)? }))
        })
    }

    /// Remove what is older than its use. `keep_from`: start of the observation whose
    /// fine samples are still wanted.
    pub fn prune(&self, keep_from: Option<u64>) -> Result<()> {
        let t = now();
        let fine = keep_from.unwrap_or(u64::MAX).min(t - 2 * 3600);
        self.run("DELETE FROM samples WHERE res = 10 AND at < ?1", [fine])?;
        self.run("DELETE FROM samples WHERE res = 60 AND at < ?1", [t - 8 * 86400])?;
        for table in ["audit", "events"] {
            self.run(&format!("DELETE FROM {table} WHERE id <= (SELECT MAX(id) FROM {table}) - {LOG_ROWS}"), [])?;
        }
        self.run("DELETE FROM tests WHERE id <= (SELECT MAX(id) FROM tests) - 200", [])?;
        self.run("DELETE FROM enrollments WHERE expires < ?1", [t - 86400])?;
        self.run("DELETE FROM sessions WHERE created < ?1", [t - 30 * 86400])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn migrates_both_ways_and_keeps_the_data() {
        let d = std::env::temp_dir().join(format!("titan-db-{}", std::process::id()));
        let f = d.join("panel.db");
        let mut c = connect(&f).unwrap();
        migrate(&mut c, &f, 1).unwrap();
        c.execute("INSERT INTO settings VALUES('a', 'b')", []).unwrap();
        drop(c);
        let db = Db::open(&f).unwrap();
        assert_eq!((version(&db.0).unwrap(), db.setting("a").as_deref()), (SCHEMA, Some("b")));
        assert!(f.with_file_name("panel.db.v1.bak").exists());
        db.run("INSERT INTO tests(at, kind, subject, state, result) VALUES(1, 'x', 'x', 'x', 'x')", []).unwrap();
        let Db(mut c) = db;
        migrate(&mut c, &f, 1).unwrap();
        assert!(c.execute("SELECT * FROM tests", []).is_err());
        c.pragma_update(None, "user_version", 99).unwrap();
        drop(c);
        assert!(Db::open(&f).err().unwrap().contains("version 99"));
        std::fs::remove_dir_all(&d).unwrap();
    }
    #[test]
    fn the_version_before_gets_no_iran_nodes() {
        let d = std::env::temp_dir().join(format!("titan-db-roles-{}", std::process::id()));
        let f = d.join("panel.db");
        let Db(mut c) = Db::open(&f).unwrap();
        c.execute_batch(
            "INSERT INTO nodes(id, name, fingerprint, created, seen, address, info, role)
               VALUES(1, 'Paris', 'a', 1, 1, '', '', 'foreign'), (2, 'Shiraz', 'b', 1, 1, '', '', 'iran');
             INSERT INTO links(tunnel, node) VALUES('own', 1), ('far@2', 1);",
        )
        .unwrap();
        let all = |c: &Connection, q: &str| -> String { c.query_row(q, [], |r| r.get(0)).unwrap() };
        migrate(&mut c, &f, 2).unwrap();
        assert_eq!(all(&c, "SELECT group_concat(name) FROM nodes"), "Paris");
        assert_eq!(all(&c, "SELECT group_concat(tunnel) FROM links"), "own");
        assert!(f.with_file_name("panel.db.v3.bak").exists());
        migrate(&mut c, &f, SCHEMA).unwrap();
        assert_eq!(all(&c, "SELECT name || role FROM nodes"), "Parisforeign");
        drop(c);
        std::fs::remove_dir_all(&d).unwrap();
    }
    #[test]
    fn logs_are_bounded() {
        let mut c = Connection::open_in_memory().unwrap();
        migrate(&mut c, Path::new("/nonexistent"), SCHEMA).unwrap();
        let db = Db(c);
        for i in 0..LOG_ROWS + 50 {
            db.audit("a", "1", "x", &format!("{i}\n\x1b[0m"), "ok");
        }
        db.prune(None).unwrap();
        let n: u32 = db.one("SELECT COUNT(*) FROM audit", [], |r| r.get(0)).unwrap().unwrap();
        assert_eq!(n, LOG_ROWS);
        assert!(!db.audit_log(1).unwrap()[0]["target"].as_str().unwrap().contains('\n'));
    }
}
