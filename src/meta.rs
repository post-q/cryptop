//! SQLite metadata sidecar for the report store (`meta.db`, WAL):
//! which runs observed, and the observation window each Parquet chunk
//! covers. Crash-safe by design — every write is a WAL transaction,
//! so a killed process leaves committed state only. Bookkeeping only;
//! the domain data stays in the Parquet chunks next to `meta.db`.
//!
//! The SQLite in the binary is the shared `sqlite3_cryptop`
//! amalgamation build.rs compiles from the vendor tree; these are
//! hand-rolled FFI bindings over the small API surface the sidecar
//! needs. Schema lives in `migrations/*.sql`, applied in order at
//! open with `PRAGMA user_version` tracking.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Heartbeat interval: how often `last_seen` is refreshed while the
/// run observes. The worst-case "stopped observing" uncertainty for a
/// killed run.
const BEAT_SECS: u64 = 30;

/// Ordered embedded migrations: `(version, sql)`.
const MIGRATIONS: &[(u32, &str)] = &[(1, include_str!("../migrations/0001_init.sql"))];

// sqlite3 FFI: the subset this sidecar uses. All values bound into
// statements are integers or fixed string literals — no external text
// reaches the SQL, so statements are formatted directly.
#[repr(C)]
struct Sqlite3 {
    _opaque: [u8; 0],
}
#[repr(C)]
struct Sqlite3Stmt {
    _opaque: [u8; 0],
}

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_OPEN_READWRITE: c_int = 0x2;
const SQLITE_OPEN_CREATE: c_int = 0x4;
/// Column type: 64-bit integer.
const SQLITE_INTEGER: c_int = 1;
/// Column type: text.
const SQLITE_TEXT: c_int = 3;

unsafe extern "C" {
    fn sqlite3_open_v2(
        filename: *const c_char,
        db: *mut *mut Sqlite3,
        flags: c_int,
        vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close_v2(db: *mut Sqlite3) -> c_int;
    fn sqlite3_errmsg(db: *mut Sqlite3) -> *const c_char;
    fn sqlite3_exec(
        db: *mut Sqlite3,
        sql: *const c_char,
        callback: *const c_void,
        user_data: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_prepare_v2(
        db: *mut Sqlite3,
        sql: *const c_char,
        byte_len: c_int,
        stmt: *mut *mut Sqlite3Stmt,
        tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_step(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_finalize(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_column_type(stmt: *mut Sqlite3Stmt, col: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: *mut Sqlite3Stmt, col: c_int) -> i64;
    fn sqlite3_column_text(stmt: *mut Sqlite3Stmt, col: c_int) -> *const u8;
    fn sqlite3_last_insert_rowid(db: *mut Sqlite3) -> i64;
    fn sqlite3_free(ptr: *mut c_void);
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// One run's row in the `runs` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunWindow {
    pub run_id: i64,
    pub start_ts: i64,
    pub end_ts: Option<i64>,
    pub stop_kind: String,
}

/// One chunk's observation window from the `chunks` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkWindow {
    pub chunk_id: u64,
    pub run_id: Option<i64>,
    pub first_ts: i64,
    pub last_ts: i64,
    pub domains: u64,
    pub new: u64,
}

/// Owned handle to the open `meta.db`.
struct Db {
    ptr: *mut Sqlite3,
}

impl Db {
    fn open(path: &Path) -> Result<Db, String> {
        let c_path = CString::new(path.as_os_str().to_string_lossy().as_bytes())
            .map_err(|e| e.to_string())?;
        let mut ptr = std::ptr::null_mut();
        let rc = unsafe {
            sqlite3_open_v2(
                c_path.as_ptr(),
                &mut ptr,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                std::ptr::null(),
            )
        };
        if rc != SQLITE_OK {
            // The handle may still carry a message; close and report.
            let msg = if !ptr.is_null() {
                let m = unsafe { CStr::from_ptr(sqlite3_errmsg(ptr)) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { sqlite3_close_v2(ptr) };
                m
            } else {
                format!("sqlite error {rc}")
            };
            return Err(msg);
        }
        Ok(Db { ptr })
    }

    fn errmsg(&self) -> String {
        unsafe { CStr::from_ptr(sqlite3_errmsg(self.ptr)) }
            .to_string_lossy()
            .into_owned()
    }

    /// Runs one or more statements; each statement autocommits.
    fn exec(&self, sql: &str) -> Result<(), String> {
        let c_sql = CString::new(sql).map_err(|e| e.to_string())?;
        let mut err: *mut c_char = std::ptr::null_mut();
        let rc = unsafe {
            sqlite3_exec(
                self.ptr,
                c_sql.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                &mut err,
            )
        };
        if rc != SQLITE_OK {
            let msg = if !err.is_null() {
                let m = unsafe { CStr::from_ptr(err) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { sqlite3_free(err.cast()) };
                m
            } else {
                self.errmsg()
            };
            return Err(msg);
        }
        Ok(())
    }

    /// Last row id of the current connection.
    fn last_insert_rowid(&self) -> i64 {
        unsafe { sqlite3_last_insert_rowid(self.ptr) }
    }

    /// Single integer query; a NULL or missing row reads as 0.
    fn query_i64(&self, sql: &str) -> Result<i64, String> {
        let rows = self.query(sql, 1)?;
        Ok(rows.first().and_then(|r| r[0]).unwrap_or(0))
    }

    /// Generic row reader: every column becomes `Some(i64)` for
    /// integers, `Some(i64)` with 0 replaced semantics for NULL, or
    /// `None` for NULL integers; text columns carry `Some` with the
    /// sentinel handled by the caller. Keep it simple: returns
    /// `Vec<Vec<Option<i64>>>` plus a parallel text map when needed.
    fn query(&self, sql: &str, ncols: usize) -> Result<Vec<Vec<Option<i64>>>, String> {
        let c_sql = CString::new(sql).map_err(|e| e.to_string())?;
        let mut stmt = std::ptr::null_mut();
        let rc = unsafe {
            sqlite3_prepare_v2(
                self.ptr,
                c_sql.as_ptr(),
                -1,
                &mut stmt,
                std::ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK {
            return Err(self.errmsg());
        }
        let mut rows = Vec::new();
        loop {
            let rc = unsafe { sqlite3_step(stmt) };
            if rc == SQLITE_DONE {
                break;
            }
            if rc != SQLITE_ROW {
                let msg = self.errmsg();
                unsafe { sqlite3_finalize(stmt) };
                return Err(msg);
            }
            let mut row = Vec::with_capacity(ncols);
            for col in 0..ncols as c_int {
                if unsafe { sqlite3_column_type(stmt, col) } == SQLITE_INTEGER {
                    row.push(Some(unsafe { sqlite3_column_int64(stmt, col) }));
                } else {
                    row.push(None);
                }
            }
            rows.push(row);
        }
        unsafe { sqlite3_finalize(stmt) };
        Ok(rows)
    }

    /// Single text column per row (the `stop_kind` column).
    fn query_text_pairs(&self, sql: &str, ncols: usize) -> Result<Vec<(Vec<i64>, String)>, String> {
        let c_sql = CString::new(sql).map_err(|e| e.to_string())?;
        let mut stmt = std::ptr::null_mut();
        let rc = unsafe {
            sqlite3_prepare_v2(
                self.ptr,
                c_sql.as_ptr(),
                -1,
                &mut stmt,
                std::ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK {
            return Err(self.errmsg());
        }
        let mut rows = Vec::new();
        loop {
            let rc = unsafe { sqlite3_step(stmt) };
            if rc == SQLITE_DONE {
                break;
            }
            if rc != SQLITE_ROW {
                let msg = self.errmsg();
                unsafe { sqlite3_finalize(stmt) };
                return Err(msg);
            }
            let mut ints = Vec::with_capacity(ncols - 1);
            for col in 0..(ncols as c_int - 1) {
                if unsafe { sqlite3_column_type(stmt, col) } == SQLITE_INTEGER {
                    ints.push(unsafe { sqlite3_column_int64(stmt, col) });
                } else {
                    ints.push(0);
                }
            }
            let text_col = ncols as c_int - 1;
            let text = if unsafe { sqlite3_column_type(stmt, text_col) } == SQLITE_TEXT {
                let p = unsafe { sqlite3_column_text(stmt, text_col) };
                if p.is_null() {
                    String::new()
                } else {
                    unsafe { CStr::from_ptr(p.cast()) }
                        .to_string_lossy()
                        .into_owned()
                }
            } else {
                String::new()
            };
            rows.push((ints, text));
        }
        unsafe { sqlite3_finalize(stmt) };
        Ok(rows)
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { sqlite3_close_v2(self.ptr) };
        }
    }
}

pub struct Meta {
    /// Taken on graceful close; `None` afterwards makes the `Drop`
    /// stop a no-op.
    conn: Option<Db>,
    run_id: i64,
    last_beat: Instant,
}

impl Meta {
    /// Opens (creating if needed) `meta.db` under `dir`: applies
    /// pending migrations, marks runs left open by a killed process,
    /// and opens this run.
    pub fn open(dir: &Path) -> Result<Meta, String> {
        let db = Db::open(&dir.join("meta.db"))?;
        // WAL: committed transactions survive SIGKILL; NORMAL keeps
        // fsync cost at checkpoints. A concurrent writer waits.
        db.exec("PRAGMA journal_mode = WAL")?;
        db.exec("PRAGMA synchronous = NORMAL")?;
        db.exec("PRAGMA busy_timeout = 5000")?;
        let current = db.query_i64("PRAGMA user_version")?;
        for (version, sql) in MIGRATIONS.iter().filter(|(v, _)| (*v as i64) > current) {
            db.exec(sql)?;
            db.exec(&format!("PRAGMA user_version = {version}"))?;
        }
        // Runs with no end were observing when their process died.
        db.exec("UPDATE runs SET stop_kind = 'killed' WHERE end_ts IS NULL")?;
        let now = now_epoch();
        db.exec(&format!(
            "INSERT INTO runs(start_ts, last_seen, stop_kind) VALUES ({now}, {now}, 'running')"
        ))?;
        Ok(Meta {
            run_id: db.last_insert_rowid(),
            conn: Some(db),
            last_beat: Instant::now(),
        })
    }

    /// Refreshes `last_seen` when the beat interval elapsed. Returns
    /// the failure message when the write failed.
    pub fn beat_if_due(&mut self) -> Option<String> {
        if self.last_beat.elapsed().as_secs() < BEAT_SECS {
            return None;
        }
        self.last_beat = Instant::now();
        self.sql_err(self.conn_ref().map(|db| {
            db.exec(&format!(
                "UPDATE runs SET last_seen = {} WHERE run_id = {}",
                now_epoch(),
                self.run_id
            ))
        }))
    }

    /// Records the observation window of a chunk this run wrote.
    pub fn record_chunk(
        &self,
        chunk_id: u64,
        first_ts: i64,
        last_ts: i64,
        domains: u64,
        new: u64,
    ) -> Option<String> {
        self.sql_err(self.conn_ref().map(|db| {
            db.exec(&format!(
                "INSERT INTO chunks(chunk_id, run_id, first_ts, last_ts, domains, new)
                 VALUES ({chunk_id}, {}, {first_ts}, {last_ts}, {domains}, {new})",
                self.run_id
            ))
        }))
    }

    /// Backfills a window for an existing chunk folded at replay; the
    /// writing run is unknown, so `run_id` stays NULL.
    pub fn backfill_chunk(&self, chunk_id: u64, first_ts: i64, last_ts: i64, domains: u64) {
        if let Some(db) = self.conn.as_ref() {
            let _ = db.exec(&format!(
                "INSERT OR IGNORE INTO chunks(chunk_id, first_ts, last_ts, domains, new)
                 VALUES ({chunk_id}, {first_ts}, {last_ts}, {domains}, 0)"
            ));
        }
    }

    /// All-time count of domains first seen and flushed: summed
    /// first-sight events. Domains never flushed or re-observed after
    /// fold-cap forgetting add on top, tracked by the caller.
    pub fn new_total(&self) -> u64 {
        match self.conn.as_ref() {
            Some(db) => db
                .query_i64("SELECT COALESCE(SUM(new), 0) FROM chunks")
                .unwrap_or(0)
                .max(0) as u64,
            None => 0,
        }
    }

    /// Run windows for inspection, newest first.
    pub fn runs(&self) -> Vec<RunWindow> {
        let Ok(rows) = self.conn.as_ref().map_or(Ok(Vec::new()), |db| {
            db.query_text_pairs(
                "SELECT run_id, start_ts, end_ts, stop_kind FROM runs ORDER BY run_id DESC",
                4,
            )
        }) else {
            return Vec::new();
        };
        rows.into_iter()
            .map(|(ints, kind)| RunWindow {
                run_id: ints[0],
                start_ts: ints[1],
                // NULL end reads as 0; a real run ended at epoch 0.
                end_ts: (ints[2] != 0).then_some(ints[2]),
                stop_kind: kind,
            })
            .collect()
    }

    /// Chunk windows for inspection, by chunk id.
    pub fn chunk_windows(&self) -> Vec<ChunkWindow> {
        let Ok(rows) = self.conn.as_ref().map_or(Ok(Vec::new()), |db| {
            db.query(
                "SELECT chunk_id, run_id, first_ts, last_ts, domains, new
                 FROM chunks ORDER BY chunk_id",
                6,
            )
        }) else {
            return Vec::new();
        };
        rows.into_iter()
            .map(|row| ChunkWindow {
                chunk_id: row[0].unwrap_or(0).max(0) as u64,
                run_id: row[1].filter(|v| *v != 0),
                first_ts: row[2].unwrap_or(0),
                last_ts: row[3].unwrap_or(0),
                domains: row[4].unwrap_or(0).max(0) as u64,
                new: row[5].unwrap_or(0).max(0) as u64,
            })
            .collect()
    }

    /// Graceful stop: closes the run. Called on drop.
    pub fn close(&mut self) {
        if let Some(db) = self.conn.take() {
            let now = now_epoch();
            let _ = db.exec(&format!(
                "UPDATE runs SET end_ts = {now}, last_seen = {now}, stop_kind = 'graceful'
                 WHERE run_id = {}",
                self.run_id
            ));
        }
    }

    fn conn_ref(&self) -> Option<&Db> {
        self.conn.as_ref()
    }

    /// Maps a failed `Result` into the failure-message convention.
    fn sql_err(&self, res: Option<Result<(), String>>) -> Option<String> {
        res.and_then(|r| r.err())
    }
}

impl Drop for Meta {
    fn drop(&mut self) {
        self.close();
    }
}
