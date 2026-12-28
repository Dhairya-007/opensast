use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::model::{Category, Counts, EngineId, Finding, Scan, ScanStatus, Severity};

/// One scan in a project's history, with its change from the scan before.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TrendPoint {
    pub id: String,
    pub started_at: String,
    pub status: String,
    pub counts: Counts,
    pub added: u32,
    pub fixed: u32,
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

/// Best effort: a database that cannot be narrowed is still better than no
/// database, so this never fails a scan. Unix only — Windows inherits the
/// directory's ACL.
#[cfg(unix)]
fn restrict_to_owner(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

#[cfg(not(unix))]
fn restrict_to_owner(_path: &Path) {}

impl Store {
    pub fn open(dir: &Path) -> Result<Store> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("opensast.db");
        let conn = Connection::open(&path).context("opening database")?;
        // WAL lets the dashboard read while a scan is writing.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        // The database holds file paths, code snippets and the location of every
        // finding from every repository scanned. README.md calls it sensitive and
        // config.json is deliberately 600, but SQLite created these 644 — readable
        // by every account on the machine. WAL is enabled first so the -wal and
        // -shm files exist by the time they are locked down.
        restrict_to_owner(&path);
        restrict_to_owner(&path.with_extension("db-wal"));
        restrict_to_owner(&path.with_extension("db-shm"));
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA).context("applying schema")?;
        migrate(&conn).context("migrating the database")?;
        let orphaned = recover_interrupted(&conn).context("recovering interrupted scans")?;
        if orphaned > 0 {
            tracing::warn!("marked {orphaned} interrupted scan(s) as failed");
        }
        Ok(Store {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub async fn create_scan(&self, scan: &Scan) -> Result<()> {
        let c = self.conn.lock().await;
        c.execute(
            "INSERT INTO scans (id, project, path, status, started_at, finished_at, engines, languages, message)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                scan.id,
                scan.project,
                scan.path,
                scan.status.as_str(),
                scan.started_at,
                scan.finished_at,
                scan.engines.join(","),
                scan.languages.join(","),
                scan.message,
            ],
        )?;
        Ok(())
    }

    pub async fn set_status(
        &self,
        id: &str,
        status: ScanStatus,
        message: Option<&str>,
    ) -> Result<()> {
        let c = self.conn.lock().await;
        let finished = matches!(
            status,
            ScanStatus::Passed | ScanStatus::Failed | ScanStatus::Error
        )
        .then(crate::now);
        c.execute(
            "UPDATE scans SET status=?2, message=COALESCE(?3, message),
             finished_at=COALESCE(?4, finished_at) WHERE id=?1",
            params![id, status.as_str(), message, finished],
        )?;
        Ok(())
    }

    /// Records where a scan's source actually is.
    ///
    /// A scan created from a git URL has nowhere to point until the clone
    /// finishes, so it is recorded with a placeholder and corrected here. The
    /// file endpoint serves relative to this value, so leaving the placeholder
    /// in place made the state directory browsable.
    pub async fn set_scan_path(&self, id: &str, path: &str) -> Result<()> {
        let c = self.conn.lock().await;
        c.execute("UPDATE scans SET path=?2 WHERE id=?1", params![id, path])?;
        Ok(())
    }

    /// Corrects the engine list a scan was recorded with. A scan of a cloned
    /// repository is recorded before the clone exists, so before its
    /// `.opensast.toml` can be read.
    pub async fn set_engines(&self, id: &str, engines: &[EngineId]) -> Result<()> {
        let names: Vec<&str> = engines.iter().map(|e| e.as_str()).collect();
        let c = self.conn.lock().await;
        c.execute(
            "UPDATE scans SET engines=?2 WHERE id=?1",
            params![id, names.join(",")],
        )?;
        Ok(())
    }

    pub async fn set_languages(&self, id: &str, langs: &[String]) -> Result<()> {
        let c = self.conn.lock().await;
        c.execute(
            "UPDATE scans SET languages=?2 WHERE id=?1",
            params![id, langs.join(",")],
        )?;
        Ok(())
    }

    pub async fn append_log(&self, scan_id: &str, line: &str) -> Result<()> {
        let c = self.conn.lock().await;
        c.execute(
            "INSERT INTO logs (scan_id, at, line) VALUES (?1,?2,?3)",
            params![scan_id, crate::now(), line],
        )?;
        Ok(())
    }

    pub async fn logs(&self, scan_id: &str, after: i64) -> Result<Vec<(i64, String, String)>> {
        let c = self.conn.lock().await;
        let mut stmt = c.prepare(
            "SELECT rowid, at, line FROM logs WHERE scan_id=?1 AND rowid>?2 ORDER BY rowid",
        )?;
        let rows = stmt
            .query_map(params![scan_id, after], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub async fn save_findings(&self, scan_id: &str, findings: &[Finding]) -> Result<()> {
        let mut c = self.conn.lock().await;
        let tx = c.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO findings
                 (scan_id, fingerprint, engine, also, rule_id, title, description, severity,
                  file, line, end_line, cwe, owasp, remediation, snippet, reference, suppressed,
                  category, deep_link, package)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)",
            )?;
            for f in findings {
                stmt.execute(params![
                    scan_id,
                    f.fingerprint,
                    f.engine.as_str(),
                    f.also_reported_by
                        .iter()
                        .map(|e| e.as_str())
                        .collect::<Vec<_>>()
                        .join(","),
                    f.rule_id,
                    f.title,
                    f.description,
                    f.severity.as_str(),
                    f.file,
                    f.line,
                    f.end_line,
                    f.cwe.join(","),
                    f.owasp.join(","),
                    f.remediation,
                    f.snippet,
                    f.reference,
                    f.suppressed,
                    f.category.as_str(),
                    f.deep_link,
                    f.package
                        .as_ref()
                        .and_then(|p| serde_json::to_string(p).ok()),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub async fn findings(&self, scan_id: &str) -> Result<Vec<Finding>> {
        let c = self.conn.lock().await;
        let mut stmt = c.prepare(
            "SELECT fingerprint, engine, also, rule_id, title, description, severity, file,
                    line, end_line, cwe, owasp, remediation, snippet, reference, suppressed,
                    category, deep_link, package
             FROM findings WHERE scan_id=?1",
        )?;
        let mut out = stmt
            .query_map(params![scan_id], |r| {
                let also: String = r.get(2)?;
                let cwe: String = r.get(10)?;
                let owasp: String = r.get(11)?;
                Ok(Finding {
                    fingerprint: r.get(0)?,
                    engine: EngineId::parse(&r.get::<_, String>(1)?).unwrap_or(EngineId::Sonar),
                    also_reported_by: split(&also)
                        .iter()
                        .filter_map(|s| EngineId::parse(s))
                        .collect(),
                    rule_id: r.get(3)?,
                    title: r.get(4)?,
                    description: r.get(5)?,
                    severity: Severity::parse(&r.get::<_, String>(6)?),
                    file: r.get(7)?,
                    line: r.get(8)?,
                    end_line: r.get(9)?,
                    cwe: split(&cwe),
                    owasp: split(&owasp),
                    remediation: r.get(12)?,
                    snippet: r.get(13)?,
                    reference: r.get(14)?,
                    suppressed: r.get(15)?,
                    category: Category::parse(&r.get::<_, String>(16)?),
                    deep_link: r.get(17)?,
                    // JSON in one column: the shape may grow, and a column per
                    // field would need a migration each time it does.
                    package: r
                        .get::<_, Option<String>>(18)?
                        .and_then(|j| serde_json::from_str(&j).ok()),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // Worst first, with suppressed findings last: that is the order a
        // reviewer wants to work in.
        out.sort_by(|a, b| {
            a.suppressed
                .cmp(&b.suppressed)
                .then(b.severity.cmp(&a.severity))
                .then(a.file.cmp(&b.file))
                .then(a.line.cmp(&b.line))
        });
        Ok(out)
    }

    pub async fn scan(&self, id: &str) -> Result<Option<Scan>> {
        let c = self.conn.lock().await;
        let scan = c
            .query_row(
                "SELECT id, project, path, status, started_at, finished_at, engines, languages, message
                 FROM scans WHERE id=?1",
                params![id],
                row_to_scan,
            )
            .optional()?;
        drop(c);
        match scan {
            Some(mut s) => {
                s.counts = self.counts(id).await?;
                Ok(Some(s))
            }
            None => Ok(None),
        }
    }

    pub async fn scans(&self, limit: u32) -> Result<Vec<Scan>> {
        let c = self.conn.lock().await;
        let mut stmt = c.prepare(
            "SELECT id, project, path, status, started_at, finished_at, engines, languages, message
             FROM scans ORDER BY started_at DESC, rowid DESC LIMIT ?1",
        )?;
        let mut scans = stmt
            .query_map(params![limit], row_to_scan)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for s in &mut scans {
            s.counts = counts_inner(&c, &s.id)?;
        }
        Ok(scans)
    }

    pub async fn counts(&self, scan_id: &str) -> Result<Counts> {
        let c = self.conn.lock().await;
        counts_inner(&c, scan_id)
    }

    /// Fingerprints seen in any earlier scan of the same project, so the UI can
    /// mark what this change actually introduced.
    pub async fn known_fingerprints(&self, project: &str, before: &str) -> Result<Vec<String>> {
        let c = self.conn.lock().await;
        let mut stmt = c.prepare(
            "SELECT DISTINCT f.fingerprint FROM findings f
             JOIN scans s ON s.id = f.scan_id
             WHERE s.project = ?1 AND s.id != ?2 AND s.started_at <= (
               SELECT started_at FROM scans WHERE id = ?2
             )",
        )?;
        let rows = stmt
            .query_map(params![project, before], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(rows)
    }

    /// Records where a project's source lives, so re-scans need no retyping.
    pub async fn set_project_path(&self, key: &str, path: &str) -> Result<()> {
        let c = self.conn.lock().await;
        c.execute(
            "INSERT INTO project_paths (project_key, path, updated_at) VALUES (?1,?2,?3)
             ON CONFLICT(project_key) DO UPDATE SET path=excluded.path, updated_at=excluded.updated_at",
            params![key, path, crate::now()],
        )?;
        Ok(())
    }

    pub async fn project_path(&self, key: &str) -> Result<Option<String>> {
        let c = self.conn.lock().await;
        Ok(c.query_row(
            "SELECT path FROM project_paths WHERE project_key=?1",
            params![key],
            |r| r.get(0),
        )
        .optional()?)
    }

    pub async fn project_paths(&self) -> Result<BTreeMap<String, String>> {
        let c = self.conn.lock().await;
        let mut stmt = c.prepare("SELECT project_key, path FROM project_paths")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (k, v) = row?;
            out.insert(k, v);
        }
        Ok(out)
    }

    pub async fn forget_project_path(&self, key: &str) -> Result<()> {
        let c = self.conn.lock().await;
        c.execute(
            "DELETE FROM project_paths WHERE project_key=?1",
            params![key],
        )?;
        Ok(())
    }

    /// The most recent OpenSAST scan for a project, so the UI can show its own
    /// result next to SonarQube's.
    pub async fn latest_scan_for(&self, project: &str) -> Result<Option<Scan>> {
        let c = self.conn.lock().await;
        let found: Option<String> = c
            .query_row(
                "SELECT id FROM scans WHERE project=?1 ORDER BY started_at DESC, rowid DESC LIMIT 1",
                params![project],
                |r| r.get(0),
            )
            .optional()?;
        drop(c);
        match found {
            Some(id) => self.scan(&id).await,
            None => Ok(None),
        }
    }

    /// Every finished scan of a project, oldest first, with how many findings
    /// each one introduced and resolved relative to the scan before it.
    ///
    /// Computed by fingerprint in SQL rather than in the browser: comparing two
    /// scans otherwise means shipping every finding of every scan to the client
    /// just to diff them.
    pub async fn trend(&self, project: &str) -> Result<Vec<TrendPoint>> {
        let c = self.conn.lock().await;

        let mut stmt = c.prepare(
            "SELECT id, started_at, status FROM scans
             WHERE project=?1 AND status IN ('passed','failed')
             ORDER BY started_at ASC, rowid ASC",
        )?;
        let scans = stmt
            .query_map(params![project], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut out: Vec<TrendPoint> = Vec::with_capacity(scans.len());
        let mut previous: Option<String> = None;

        for (id, started_at, status) in scans {
            let counts = counts_inner(&c, &id)?;
            let (added, fixed) = match &previous {
                None => (counts.total(), 0),
                Some(prev) => {
                    let added: u32 = c.query_row(
                        "SELECT COUNT(*) FROM findings f
                         WHERE f.scan_id=?1 AND f.suppressed=0
                           AND NOT EXISTS (SELECT 1 FROM findings g
                                           WHERE g.scan_id=?2 AND g.fingerprint=f.fingerprint)",
                        params![id, prev],
                        |r| r.get(0),
                    )?;
                    let fixed: u32 = c.query_row(
                        "SELECT COUNT(*) FROM findings f
                         WHERE f.scan_id=?2 AND f.suppressed=0
                           AND NOT EXISTS (SELECT 1 FROM findings g
                                           WHERE g.scan_id=?1 AND g.fingerprint=f.fingerprint)",
                        params![id, prev],
                        |r| r.get(0),
                    )?;
                    (added, fixed)
                }
            };
            previous = Some(id.clone());
            out.push(TrendPoint {
                id,
                started_at,
                status,
                counts,
                added,
                fixed,
            });
        }
        Ok(out)
    }

    pub async fn delete_scan(&self, id: &str) -> Result<()> {
        let c = self.conn.lock().await;
        c.execute("DELETE FROM scans WHERE id=?1", params![id])?;
        Ok(())
    }
}

/// A scan only moves out of `running` when the process that started it says so,
/// so one killed mid-scan stays `running` forever and the dashboard spins on it
/// indefinitely. Nothing can still be running at startup, because the only thing
/// that could be running it is this process, which has just begun.
fn recover_interrupted(c: &Connection) -> Result<usize> {
    let n = c.execute(
        "UPDATE scans
         SET status = 'error',
             finished_at = COALESCE(finished_at, ?1),
             message = COALESCE(message, 'interrupted: the process running this scan exited before it finished')
         WHERE status IN ('running', 'queued')",
        params![crate::now()],
    )?;
    Ok(n)
}

/// `CREATE TABLE IF NOT EXISTS` leaves an existing table untouched, so a column
/// added in a later release never appears in a database created by an earlier
/// one. Every new column has to be added here too, or upgrading breaks the
/// install rather than the fresh case that tests cover.
fn migrate(c: &Connection) -> Result<()> {
    for (table, column, decl) in [
        ("findings", "suppressed", "INTEGER NOT NULL DEFAULT 0"),
        ("findings", "category", "TEXT NOT NULL DEFAULT 'code'"),
        ("findings", "deep_link", "TEXT"),
        ("findings", "package", "TEXT"),
    ] {
        if !has_column(c, table, column)? {
            c.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl};"))?;
            tracing::info!("migrated: added {table}.{column}");
        }
    }
    Ok(())
}

fn has_column(c: &Connection, table: &str, column: &str) -> Result<bool> {
    // pragma_table_info takes the table name as a bound parameter, so this is
    // not string-interpolating untrusted input into SQL.
    let mut stmt = c.prepare("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2")?;
    Ok(stmt.exists(params![table, column])?)
}

fn counts_inner(c: &Connection, scan_id: &str) -> Result<Counts> {
    let mut stmt = c.prepare(
        "SELECT severity, COUNT(*) FROM findings
             WHERE scan_id=?1 AND suppressed=0 GROUP BY severity",
    )?;
    let mut counts = Counts::default();
    let rows = stmt.query_map(params![scan_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
    })?;
    for row in rows {
        let (sev, n) = row?;
        match Severity::parse(&sev) {
            Severity::Critical => counts.critical = n,
            Severity::High => counts.high = n,
            Severity::Medium => counts.medium = n,
            Severity::Low => counts.low = n,
            Severity::Info => counts.info = n,
        }
    }
    Ok(counts)
}

fn row_to_scan(r: &rusqlite::Row) -> rusqlite::Result<Scan> {
    let engines: String = r.get(6)?;
    let languages: String = r.get(7)?;
    Ok(Scan {
        id: r.get(0)?,
        project: r.get(1)?,
        path: r.get(2)?,
        status: ScanStatus::parse(&r.get::<_, String>(3)?),
        started_at: r.get(4)?,
        finished_at: r.get(5)?,
        engines: split(&engines),
        languages: split(&languages),
        counts: Counts::default(),
        message: r.get(8)?,
    })
}

fn split(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(String::from)
        .collect()
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS scans (
    id          TEXT PRIMARY KEY,
    project     TEXT NOT NULL,
    path        TEXT NOT NULL,
    status      TEXT NOT NULL,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    engines     TEXT NOT NULL DEFAULT '',
    languages   TEXT NOT NULL DEFAULT '',
    message     TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    scan_id     TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    engine      TEXT NOT NULL,
    also        TEXT NOT NULL DEFAULT '',
    rule_id     TEXT NOT NULL,
    title       TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL,
    file        TEXT NOT NULL,
    line        INTEGER NOT NULL DEFAULT 0,
    end_line    INTEGER,
    cwe         TEXT NOT NULL DEFAULT '',
    owasp       TEXT NOT NULL DEFAULT '',
    remediation TEXT,
    snippet     TEXT,
    reference   TEXT,
    suppressed  INTEGER NOT NULL DEFAULT 0,
    category    TEXT NOT NULL DEFAULT 'code',
    deep_link   TEXT,
    package     TEXT,
    PRIMARY KEY (scan_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS findings_fp ON findings(fingerprint);
CREATE TABLE IF NOT EXISTS logs (
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    at      TEXT NOT NULL,
    line    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS logs_scan ON logs(scan_id);

-- Where each SonarQube project's source lives on this machine. SonarQube keeps
-- analysis results, not code, so nothing on the server can tell us this; it is
-- set once per project and then every re-scan is one click.
CREATE TABLE IF NOT EXISTS project_paths (
    project_key TEXT PRIMARY KEY,
    path        TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
"#;

#[cfg(test)]
mod tests {
    use super::*;

    /// Reproduces the upgrade path: a database created before `suppressed`
    /// existed must gain the column rather than fail every query.
    #[tokio::test]
    async fn package_data_survives_the_database() {
        let dir = std::env::temp_dir().join(format!("opensast-pkg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir).unwrap();
        let scan = crate::scan::new_scan(&crate::scan::ScanRequest {
            project: "p".into(),
            path: dir.clone(),
            engines: vec![EngineId::Trivy],
            baseline: None,
            image: None,
        });
        store.create_scan(&scan).await.unwrap();
        let mut f: Finding = serde_json::from_value(serde_json::json!({
            "fingerprint": "fp", "engine": "trivy", "rule_id": "CVE-1", "title": "t",
            "severity": "high", "file": "requirements.txt", "line": 0, "category": "dependency",
            "package": {"name": "django", "version": "2.2.0", "ecosystem": "pip",
                        "fixed": ["2.2.28", "3.2.13"]}
        }))
        .unwrap();
        f.suppressed = false;
        store.save_findings(&scan.id, &[f]).await.unwrap();
        let back = store.findings(&scan.id).await.unwrap();
        let p = back[0].package.as_ref().expect("package read back");
        assert_eq!(p.name, "django");
        assert_eq!(p.fixed, vec!["2.2.28", "3.2.13"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrates_a_database_missing_a_later_column() {
        let dir = std::env::temp_dir().join(format!("opensast-migrate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Build the pre-migration shape by hand.
        {
            let c = Connection::open(dir.join("opensast.db")).unwrap();
            c.execute_batch(
                "CREATE TABLE findings (
                    scan_id TEXT NOT NULL, fingerprint TEXT NOT NULL, engine TEXT NOT NULL,
                    also TEXT NOT NULL DEFAULT '', rule_id TEXT NOT NULL, title TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL,
                    file TEXT NOT NULL, line INTEGER NOT NULL DEFAULT 0, end_line INTEGER,
                    cwe TEXT NOT NULL DEFAULT '', owasp TEXT NOT NULL DEFAULT '',
                    remediation TEXT, snippet TEXT, reference TEXT,
                    PRIMARY KEY (scan_id, fingerprint));",
            )
            .unwrap();
            assert!(!has_column(&c, "findings", "suppressed").unwrap());
        }

        // Opening through Store must repair it.
        Store::open(&dir).unwrap();

        let c = Connection::open(dir.join("opensast.db")).unwrap();
        assert!(has_column(&c, "findings", "suppressed").unwrap());
        // Re-opening must be a no-op rather than an error.
        drop(c);
        Store::open(&dir).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn interrupted_scans_do_not_stay_running_forever() {
        let dir = std::env::temp_dir().join(format!("opensast-orphan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let store = Store::open(&dir).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            for (id, status) in [
                ("a", ScanStatus::Running),
                ("b", ScanStatus::Queued),
                ("c", ScanStatus::Passed),
            ] {
                let scan = Scan {
                    id: id.into(),
                    project: "p".into(),
                    path: "/tmp".into(),
                    status,
                    started_at: crate::now(),
                    finished_at: None,
                    engines: vec![],
                    languages: vec![],
                    counts: Counts::default(),
                    message: None,
                };
                store.create_scan(&scan).await.unwrap();
            }
        });
        drop(store);

        // Re-opening stands in for a restart after the process was killed.
        let store = Store::open(&dir).unwrap();
        rt.block_on(async {
            let a = store.scan("a").await.unwrap().unwrap();
            assert_eq!(a.status, ScanStatus::Error);
            assert!(a.message.unwrap().contains("interrupted"));
            assert!(a.finished_at.is_some());

            assert_eq!(
                store.scan("b").await.unwrap().unwrap().status,
                ScanStatus::Error
            );
            // A finished scan must not be touched.
            assert_eq!(
                store.scan("c").await.unwrap().unwrap().status,
                ScanStatus::Passed
            );
        });

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// README.md tells the reader to treat this file as sensitive: it holds the
    /// paths, snippets and locations of every finding from every repository
    /// scanned. config.json is chmod 600; SQLite left these 644.
    #[cfg(unix)]
    #[test]
    fn the_database_is_readable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("opensast-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _store = Store::open(&dir).unwrap();
        for name in ["opensast.db", "opensast.db-wal", "opensast.db-shm"] {
            let p = dir.join(name);
            if !p.exists() {
                continue;
            }
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name} is mode {mode:o}, expected 600");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fresh_database_already_has_every_column() {
        let dir = std::env::temp_dir().join(format!("opensast-fresh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Store::open(&dir).unwrap();
        let c = Connection::open(dir.join("opensast.db")).unwrap();
        for col in [
            "suppressed",
            "category",
            "fingerprint",
            "severity",
            "reference",
        ] {
            assert!(has_column(&c, "findings", col).unwrap(), "missing {col}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
