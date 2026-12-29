//! SQLite storage for captured deliveries, behind the `capture-store` feature.

use std::path::Path;

use rusqlite::{Connection, params};

use crate::{CapturedDelivery, Provider};

/// Apart from [`crate::TestkitError`], which is the same with and without this feature.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CaptureError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub struct CaptureStore {
    conn: Connection,
}

impl CaptureStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CaptureError> {
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, CaptureError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), CaptureError> {
        self.conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;

             CREATE TABLE IF NOT EXISTS captures (
                 delivery_id TEXT PRIMARY KEY,
                 provider TEXT NOT NULL,
                 verified INTEGER NOT NULL,
                 received_at_ms INTEGER NOT NULL,
                 target_status INTEGER,
                 target_duration_ms INTEGER,
                 headers_json TEXT NOT NULL,
                 raw_body BLOB NOT NULL,
                 method TEXT,
                 path TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_captures_time ON captures(received_at_ms DESC);",
        )?;
        // Vaults created before `method`/`path` existed gain the columns in place.
        let columns: Vec<String> = self
            .conn
            .prepare("SELECT name FROM pragma_table_info('captures')")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<_, _>>()?;
        for column in ["method", "path"] {
            if !columns.iter().any(|c| c == column) {
                self.conn
                    .execute_batch(&format!("ALTER TABLE captures ADD COLUMN {column} TEXT"))?;
            }
        }
        Ok(())
    }

    pub fn record(&mut self, item: &CapturedDelivery) -> Result<(), CaptureError> {
        let headers_json = serde_json::to_string(&item.headers)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO captures (
                delivery_id, provider, verified, received_at_ms,
                target_status, target_duration_ms, headers_json, raw_body, method, path
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                item.delivery_id,
                item.provider.map_or(UNKNOWN_PROVIDER, Provider::as_str),
                i32::from(item.verified),
                item.received_at_ms,
                item.target_status,
                item.target_duration_ms,
                headers_json,
                item.raw_body,
                item.method,
                item.path,
            ],
        )?;
        Ok(())
    }

    /// Most recent captures first.
    pub fn list_recent(&self, limit: u32) -> Result<Vec<CapturedDelivery>, CaptureError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {CAPTURE_COLUMNS} FROM captures
             ORDER BY received_at_ms DESC, rowid DESC
             LIMIT ?1"
        ))?;
        let rows = stmt.query_map(params![limit], read_capture_row)?;
        rows.map(|row| row?.into_delivery()).collect()
    }

    /// Looks up one capture by its delivery ID.
    pub fn get(&self, delivery_id: &str) -> Result<Option<CapturedDelivery>, CaptureError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {CAPTURE_COLUMNS} FROM captures WHERE delivery_id = ?1"
        ))?;
        let mut rows = stmt.query_map(params![delivery_id], read_capture_row)?;
        rows.next().map(|row| row?.into_delivery()).transpose()
    }
}

/// Stored in the `provider` column when no signature scheme was recognized.
pub const UNKNOWN_PROVIDER: &str = "unknown";

const CAPTURE_COLUMNS: &str = "delivery_id, provider, verified, received_at_ms, \
     target_status, target_duration_ms, headers_json, raw_body, method, path";

struct CaptureRow {
    delivery_id: String,
    provider: String,
    verified: bool,
    received_at_ms: i64,
    target_status: Option<u16>,
    target_duration_ms: Option<u32>,
    headers_json: String,
    raw_body: Vec<u8>,
    method: Option<String>,
    path: Option<String>,
}

fn read_capture_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CaptureRow> {
    Ok(CaptureRow {
        delivery_id: r.get(0)?,
        provider: r.get(1)?,
        verified: r.get::<_, i32>(2)? != 0,
        received_at_ms: r.get(3)?,
        target_status: r.get(4)?,
        target_duration_ms: r.get(5)?,
        headers_json: r.get(6)?,
        raw_body: r.get(7)?,
        method: r.get(8)?,
        path: r.get(9)?,
    })
}

impl CaptureRow {
    fn into_delivery(self) -> Result<CapturedDelivery, CaptureError> {
        Ok(CapturedDelivery {
            delivery_id: self.delivery_id,
            provider: Provider::parse(&self.provider),
            verified: self.verified,
            received_at_ms: self.received_at_ms,
            method: self.method.unwrap_or_else(|| "POST".to_owned()),
            path: self.path,
            target_status: self.target_status,
            target_duration_ms: self.target_duration_ms,
            headers: serde_json::from_str(&self.headers_json)?,
            raw_body: self.raw_body,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::new_delivery_id;

    #[test]
    fn preserves_the_exact_bytes() {
        let mut store = CaptureStore::open_in_memory().expect("open");
        let exact_bytes = b"{\n  \"unformatted\" : true \n}".to_vec();
        store
            .record(&CapturedDelivery {
                delivery_id: "del_1".to_owned(),
                provider: Some(Provider::Stripe),
                verified: true,
                received_at_ms: 1_764_590_000_000,
                method: "POST".to_owned(),
                path: Some("/webhooks/stripe".to_owned()),
                target_status: Some(200),
                target_duration_ms: Some(14),
                headers: BTreeMap::new(),
                raw_body: exact_bytes.clone(),
            })
            .expect("record");

        let rows = store.list_recent(10).expect("list");
        assert_eq!(rows[0].raw_body, exact_bytes);
    }

    #[test]
    fn captures_of_one_millisecond_do_not_replace_each_other() {
        // Same second, same body length: previously both mapped to one key and the first was lost.
        let mut store = CaptureStore::open_in_memory().expect("store");
        for body in [b"{\"id\":\"evt_a\"}", b"{\"id\":\"evt_b\"}"] {
            store
                .record(&CapturedDelivery {
                    delivery_id: new_delivery_id(1_764_590_000_123),
                    provider: Some(Provider::Stripe),
                    verified: true,
                    received_at_ms: 1_764_590_000_123,
                    method: "POST".to_owned(),
                    path: None,
                    target_status: Some(200),
                    target_duration_ms: Some(1),
                    headers: BTreeMap::new(),
                    raw_body: body.to_vec(),
                })
                .expect("record");
        }
        let listed = store.list_recent(10).expect("list");
        assert_eq!(listed.len(), 2);
        // Ties on `received_at_ms` list the later insert first.
        assert_eq!(listed[0].raw_body, b"{\"id\":\"evt_b\"}");
        let first = store
            .get(&listed[1].delivery_id)
            .expect("get")
            .expect("found");
        assert_eq!(first.raw_body, b"{\"id\":\"evt_a\"}");
        assert!(store.get("del_missing").expect("get").is_none());
    }

    #[test]
    fn migrates_old_vaults_and_keeps_unknown_provider_captures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("old.db");
        // Schema and rows as written before `method`/`path` and unknown providers existed.
        let old = Connection::open(&path).expect("old db");
        old.execute_batch(
            "CREATE TABLE captures (
                 delivery_id TEXT PRIMARY KEY, provider TEXT NOT NULL, verified INTEGER NOT NULL,
                 received_at_ms INTEGER NOT NULL, target_status INTEGER, target_duration_ms INTEGER,
                 headers_json TEXT NOT NULL, raw_body BLOB NOT NULL);
             INSERT INTO captures VALUES ('del_old', 'stripe', 1, 5, 200, 3, '{}', X'7B7D');",
        )
        .expect("old rows");
        drop(old);

        let mut store = CaptureStore::open(&path).expect("migrated");
        let legacy = store.get("del_old").expect("get").expect("row");
        assert_eq!(legacy.provider, Some(Provider::Stripe));
        assert_eq!((legacy.method.as_str(), legacy.path), ("POST", None));
        assert_eq!(legacy.raw_body, b"{}");

        let unknown = CapturedDelivery {
            delivery_id: "del_unknown".to_owned(),
            provider: None,
            verified: false,
            received_at_ms: 6,
            method: "PUT".to_owned(),
            path: Some("/hooks/custom?tenant=a".to_owned()),
            target_status: Some(204),
            target_duration_ms: Some(1),
            headers: BTreeMap::from([("x-custom-signature".to_owned(), "abc".to_owned())]),
            raw_body: b"a=1&b=2".to_vec(),
        };
        store.record(&unknown).expect("record unknown");
        assert_eq!(store.get("del_unknown").expect("get"), Some(unknown));
        // Reopening an already migrated vault is a no-op.
        drop(store);
        assert_eq!(
            CaptureStore::open(&path)
                .expect("reopen")
                .list_recent(5)
                .expect("list")
                .len(),
            2
        );
    }
}
