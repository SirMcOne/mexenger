//! Apertura de la base cifrada y migraciones.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use openmls_sqlite_storage::SqliteStorageProvider;
use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::error::{mls, CoreError, Result};
use crate::mls::MlsCodec;

/// Migraciones propias, en orden. `user_version` indica cuántas se aplicaron.
const MIGRATIONS: &[&str] = &[
    include_str!("schema.sql"),
    include_str!("002_push.sql"),
    include_str!("003_devices.sql"),
    include_str!("004_archive.sql"),
    include_str!("005_media.sql"),
    include_str!("006_groups.sql"),
];

pub struct Db {
    pub conn: Connection,
    _lock: File,
}

/// Un fallo nunca borra ni recrea el archivo.
pub fn open(path: &Path, key: &[u8; 32]) -> Result<Db> {
    let mut lock_path = PathBuf::from(path).into_os_string();
    lock_path.push(".lock");
    let lock = OpenOptions::new().create(true).truncate(false).write(true).open(lock_path)?;
    lock.try_lock().map_err(|_| CoreError::Locked)?;

    let mut conn = Connection::open(path)?;
    let pragma = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", *Zeroizing::new(hex::encode(key))));
    conn.execute_batch(&pragma)?;
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
        .map_err(|_| CoreError::WrongKey)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;
         PRAGMA secure_delete = ON; PRAGMA busy_timeout = 5000;",
    )?;
    SqliteStorageProvider::<MlsCodec, _>::new(&mut conn).run_migrations().map_err(mls)?;

    let have = conn.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))? as usize;
    if have > MIGRATIONS.len() {
        return Err(CoreError::Invalid("base creada por una versión más reciente"));
    }
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(have) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", i as u32 + 1)?;
        tx.commit()?;
    }
    Ok(Db { conn, _lock: lock })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_and_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.db");
        let db = open(&p, &[1; 32]).unwrap();
        assert!(matches!(open(&p, &[1; 32]), Err(CoreError::Locked)));
        drop(db);
        assert!(matches!(open(&p, &[2; 32]), Err(CoreError::WrongKey)));
        assert_ne!(&std::fs::read(&p).unwrap()[..15], b"SQLite format 3");
        open(&p, &[1; 32]).unwrap();
    }
}
