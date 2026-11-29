//! SQLite state file at `%LOCALAPPDATA%\AgentLink\hub.db`.
//!
//! Foundation creates the file and a `schema_meta` table. Later packages add
//! their own tables. Open a new connection per call; WAL allows that.

use std::path::{Path, PathBuf};

use rusqlite::Connection;

use crate::error::Error;

#[derive(Debug, Clone)]
pub struct StateDb {
    path: PathBuf,
}

impl StateDb {
    pub fn open(path: &Path) -> Result<Self, Error> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let db = Self {
            path: path.to_path_buf(),
        };
        let conn = db.connect()?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('core_schema', '1');
            ",
        )?;
        Ok(db)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn connect(&self) -> Result<Connection, Error> {
        Ok(Connection::open(&self.path)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_schema_meta() {
        let dir = tempfile::tempdir().unwrap();
        let db = StateDb::open(&dir.path().join("hub.db")).unwrap();
        let conn = db.connect().unwrap();
        let value: String = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'core_schema'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(value, "1");
    }
}
