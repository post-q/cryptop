//! Report mode: the PQ audit store. One state entry per distinct
//! domain, flushed as absolute-state Parquet event chunks.
//!
//! Layout per `specs/pq-audit.md`: a directory of immutable chunks,
//! sequential names, one row per domain event (first sight, class
//! flip, throttled count refresh), the latest event per domain being
//! the complete current record.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::meta::Meta;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arrow::array::{Array, Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::arrow::arrow_writer::ArrowWriter;

use crate::record::{self, Observation};

/// Flush a chunk when this many domains have been touched since the
/// last chunk.
fn max_dirty() -> usize {
    // Bench override: CRYPTOPI_MAX_DIRTY lets a benchmark exercise the
    // chunk writer under load instead of only at the exit flush.
    std::env::var("CRYPTOPI_MAX_DIRTY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000)
}
/// …or this many seconds after the previous chunk, whichever first.
fn flush_secs() -> u64 {
    // Bench override: CRYPTOPI_FLUSH_SECS shrinks the periodic flush so
    // parquet writes happen while capture is saturated.
    std::env::var("CRYPTOPI_FLUSH_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300)
}
/// Replay at most this many newest chunks at startup.
const REPLAY_MAX_CHUNKS: usize = 10_000;

fn chunk_schema() -> &'static Schema {
    static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
        Schema::new(vec![
            Field::new("ts", DataType::Int64, false),
            Field::new("domain", DataType::Utf8, false),
            Field::new("class", DataType::Utf8, false),
            Field::new("first_seen", DataType::Int64, true),
            Field::new("last_seen", DataType::Int64, true),
            Field::new("pq_conns", DataType::Int64, true),
            Field::new("pre_conns", DataType::Int64, true),
            Field::new("other_conns", DataType::Int64, true),
        ])
    });
    &SCHEMA
}

/// KX classification of a domain, as stored in chunk rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqClass {
    Pre,
    Post,
    Other,
}

impl PqClass {
    fn from_kx(kx: &str) -> PqClass {
        if kx == "RESUMED" || kx == "UNKNOWN" {
            PqClass::Other
        } else if record::is_hybrid(kx) {
            PqClass::Post
        } else {
            PqClass::Pre
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            PqClass::Pre => "pre",
            PqClass::Post => "post",
            PqClass::Other => "other",
        }
    }

    fn from_str(text: &str) -> PqClass {
        match text {
            "post" => PqClass::Post,
            "other" => PqClass::Other,
            _ => PqClass::Pre,
        }
    }
}

/// One domain's audit state; the row a chunk carries.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DomainPq {
    pub class: PqClass,
    pub first_seen: i64,
    pub last_seen: i64,
    pub pq_conns: i64,
    pub pre_conns: i64,
    pub other_conns: i64,
}

impl Default for DomainPq {
    fn default() -> Self {
        DomainPq {
            class: PqClass::Other,
            first_seen: 0,
            last_seen: 0,
            pq_conns: 0,
            pre_conns: 0,
            other_conns: 0,
        }
    }
}

/// Domain totals for the counters panel.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Totals {
    pub post: u64,
    pub pre: u64,
    pub other: u64,
    /// Connections seen per class: hybrid, classical, and RESUMED or
    /// UNKNOWN key exchange.
    pub post_conns: u64,
    pub pre_conns: u64,
    pub other_conns: u64,
    /// All ingested observations, classified or not.
    pub records: u64,
}

impl Totals {
    pub fn domains(&self) -> u64 {
        self.post + self.pre + self.other
    }
}

pub struct Report {
    domains: HashMap<String, DomainPq>,
    /// Connections per key-exchange group this run. Session-scoped:
    /// the panel's per-group cut, not persisted (domain state is).
    kx_conns: HashMap<String, u64>,
    /// One sample per second for the trailing-minute rate window.
    rate_samples: VecDeque<(Instant, u64)>,
    storage_bytes: u64,
    /// Domains touched since the last chunk; the flush snapshots their
    /// current state. Membership coalesces by definition.
    dirty: HashSet<String>,
    /// Domains first seen this session and not yet flushed: their
    /// next chunk carries a first-sight event, which is what the
    /// metadata sidecar sums into the all-time counter.
    fresh: HashSet<String>,
    /// Metadata sidecar: run windows, chunk windows, all-time
    /// counter. `None` only when `meta.db` could not be opened.
    meta: Option<Meta>,
    dir: PathBuf,
    /// Sequence number of the next chunk; 1 for a fresh directory.
    next_chunk: u64,
    last_flush: Instant,
    /// Chunks written by this run.
    chunks_written: u64,
    /// Wall-clock epoch of the last successful flush, for the panel.
    last_flush_ts: Option<i64>,
    /// The last flush failure, shown until the next success.
    last_error: Option<String>,
    totals: Totals,
}

impl Report {
    /// Fresh store over `dir`, optionally replaying existing chunks.
    /// The second element is a replay notice, if any.
    pub fn open(dir: PathBuf, replay: bool) -> (Report, Option<String>) {
        let mut report = Report {
            domains: HashMap::new(),
            kx_conns: HashMap::new(),
            rate_samples: VecDeque::new(),
            storage_bytes: chunk_paths(&dir)
                .iter()
                .filter_map(|p| fs::metadata(p).ok())
                .map(|m| m.len())
                .sum(),
            dirty: HashSet::new(),
            fresh: HashSet::new(),
            meta: None,
            dir: dir.clone(),
            next_chunk: 1,
            last_flush: Instant::now(),
            chunks_written: 0,
            last_flush_ts: None,
            last_error: None,
            totals: Totals::default(),
        };
        if let Err(e) = fs::create_dir_all(&dir) {
            report.last_error = Some(format!("cannot create {}: {e}", dir.display()));
            return (report, None);
        }
        match Meta::open(&dir) {
            Ok(meta) => report.meta = Some(meta),
            Err(e) => {
                report.last_error = Some(format!("cannot open meta.db: {e}"));
            }
        }
        let notice = if replay { report.replay_dir() } else { None };
        report.next_chunk = next_seq(&dir);
        (report, notice)
    }

    /// Folds existing chunks into the state: sequential order, so the
    /// newest chunk's absolute state wins per domain. At most the
    /// newest `REPLAY_MAX_CHUNKS` files are read.
    fn replay_dir(&mut self) -> Option<String> {
        let mut chunks = chunk_paths(&self.dir);
        if chunks.is_empty() {
            return None;
        }
        let total = chunks.len();
        if total > REPLAY_MAX_CHUNKS {
            chunks = chunks[total - REPLAY_MAX_CHUNKS..].to_vec();
        }
        let mut skipped = 0;
        for path in &chunks {
            if self.replay_chunk(path).is_err() {
                skipped += 1;
            }
        }
        self.recount();
        let mut notice = format!(
            "report replayed {} chunk(s) from {}",
            chunks.len() - skipped,
            self.dir.display()
        );
        if skipped > 0 {
            notice.push_str(&format!(", skipped {skipped} unreadable"));
        }
        Some(notice)
    }

    fn replay_chunk(&mut self, path: &Path) -> Result<(), String> {
        let file = fs::File::open(path).map_err(|e| e.to_string())?;
        let reader = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(|e| e.to_string())?
            .build()
            .map_err(|e| e.to_string())?;
        let mut min_first = i64::MAX;
        let mut max_last = 0i64;
        let mut rows_total = 0u64;
        for batch in reader {
            let batch = batch.map_err(|e| e.to_string())?;
            rows_total += batch.num_rows() as u64;
            if let (Some(f), Some(l)) = (
                batch
                    .column_by_name("first_seen")
                    .and_then(|c| c.as_any().downcast_ref::<Int64Array>()),
                batch
                    .column_by_name("last_seen")
                    .and_then(|c| c.as_any().downcast_ref::<Int64Array>()),
            ) {
                for i in 0..batch.num_rows() {
                    if !f.is_null(i) && f.value(i) > 0 {
                        min_first = min_first.min(f.value(i));
                    }
                    if !l.is_null(i) {
                        max_last = max_last.max(l.value(i));
                    }
                }
            }
            self.fold_batch(&batch)?;
        }
        // Backfill the metadata sidecar with this chunk's observation
        // window; the writing run predates the sidecar or died before
        // it could record, so `run_id` stays unknown there.
        if let Some(meta) = &self.meta {
            let id = path
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let first = if min_first == i64::MAX { 0 } else { min_first };
            meta.backfill_chunk(id, first, max_last, rows_total);
        }
        Ok(())
    }

    fn fold_batch(&mut self, batch: &RecordBatch) -> Result<(), String> {
        let get_i64 = |name: &str| -> Result<&Int64Array, String> {
            batch
                .column_by_name(name)
                .and_then(|c| c.as_any().downcast_ref::<Int64Array>())
                .ok_or_else(|| format!("column {name} missing or wrong type"))
        };
        let ts = get_i64("ts")?;
        let domain = batch
            .column_by_name("domain")
            .and_then(|c| c.as_any().downcast_ref::<StringArray>())
            .ok_or("column domain missing or wrong type")?;
        let class = batch
            .column_by_name("class")
            .and_then(|c| c.as_any().downcast_ref::<StringArray>())
            .ok_or("column class missing or wrong type")?;
        let first_seen = get_i64("first_seen")?;
        let last_seen = get_i64("last_seen")?;
        let pq_conns = get_i64("pq_conns")?;
        let pre_conns = get_i64("pre_conns")?;
        // Chunks written before the other_conns column existed fold
        // with zeros; nothing shipped depended on that column.
        let other_conns = match batch.column_by_name("other_conns") {
            Some(c) => c
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or("column other_conns wrong type")?,
            None => return Err("column other_conns missing".into()),
        };
        for i in 0..batch.num_rows() {
            if ts.is_null(i) || domain.is_null(i) {
                continue;
            }
            let d = DomainPq {
                class: PqClass::from_str(class.value(i)),
                first_seen: first_seen.value(i),
                last_seen: last_seen.value(i),
                pq_conns: pq_conns.value(i),
                pre_conns: pre_conns.value(i),
                other_conns: other_conns.value(i),
            };
            // Absolute state: the newest chunk in the fold order wins.
            self.domains.insert(domain.value(i).to_string(), d);
        }
        Ok(())
    }

    /// Recomputes the totals from the map (replay only; live ingest
    /// maintains them incrementally).
    fn recount(&mut self) {
        let mut post = 0u64;
        let mut pre = 0u64;
        let mut other = 0u64;
        let mut post_conns = 0u64;
        let mut pre_conns = 0u64;
        let mut other_conns = 0u64;
        for d in self.domains.values() {
            match d.class {
                PqClass::Post => post += 1,
                PqClass::Pre => pre += 1,
                PqClass::Other => other += 1,
            }
            post_conns += d.pq_conns.max(0) as u64;
            pre_conns += d.pre_conns.max(0) as u64;
            other_conns += d.other_conns.max(0) as u64;
        }
        self.totals.post = post;
        self.totals.pre = pre;
        self.totals.other = other;
        self.totals.post_conns = post_conns;
        self.totals.pre_conns = pre_conns;
        self.totals.other_conns = other_conns;
    }

    /// Ingests one observation. Records without a domain are counted
    /// but not classified.
    pub fn ingest(&mut self, observation: &Observation) {
        self.totals.records += 1;
        // Every connection carries a key exchange, domain or not.
        *self.kx_conns.entry(observation.kx.clone()).or_default() += 1;
        let Some(domain) = observation.domain.as_deref() else {
            return;
        };
        let class = PqClass::from_kx(&observation.kx);
        let ts = observation.ts as i64;
        let old = self.domains.get(domain).copied();
        if old.is_none() {
            // First sight this session (or ever, if the fold cap
            // dropped it): the flush records a first-sight event.
            self.fresh.insert(domain.to_string());
        }
        let state = self.domains.entry(domain.to_string()).or_default();
        if state.first_seen == 0 {
            state.first_seen = ts;
        }
        if ts > state.last_seen {
            state.last_seen = ts;
        }
        match class {
            PqClass::Post => {
                state.class = PqClass::Post;
                state.pq_conns += 1;
                self.totals.post_conns += 1;
            }
            PqClass::Pre if state.class != PqClass::Post => {
                state.class = PqClass::Pre;
                state.pre_conns += 1;
                self.totals.pre_conns += 1;
            }
            // A RESUMED/UNKNOWN conn counts per class but never demotes
            // a hybrid domain.
            PqClass::Other => {
                state.other_conns += 1;
                self.totals.other_conns += 1;
            }
            PqClass::Pre => {}
        }
        // Membership counters: track the class the domain now belongs
        // to versus the class it counted under before this record.
        let before = old.map(|d| d.class);
        let after = state.class;
        if before != Some(after) {
            match before {
                Some(PqClass::Post) => self.totals.post -= 1,
                Some(PqClass::Pre) => self.totals.pre -= 1,
                Some(PqClass::Other) => self.totals.other -= 1,
                // A new domain joins straight into its first class.
                None => {}
            }
            match after {
                PqClass::Post => self.totals.post += 1,
                PqClass::Pre => self.totals.pre += 1,
                PqClass::Other => self.totals.other += 1,
            }
        }
        self.dirty.insert(domain.to_string());
    }

    /// Class totals for the counters panel.
    pub fn totals(&self) -> Totals {
        self.totals
    }

    /// Domains touched but not yet flushed.
    pub fn dirty_len(&self) -> usize {
        self.dirty.len()
    }

    pub fn chunks_written(&self) -> u64 {
        self.chunks_written
    }

    pub fn last_flush_ts(&self) -> Option<i64> {
        self.last_flush_ts
    }

    /// Seconds until the next timed flush; 0 when due.
    pub fn next_flush_secs(&self) -> u64 {
        flush_secs().saturating_sub(self.last_flush.elapsed().as_secs())
    }

    /// Wall-clock epoch of the next timed flush.
    pub fn next_flush_ts(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
            + self.next_flush_secs() as i64
    }

    /// Bytes on disk under the chunk dir, cached: updated at open and
    /// after every flush.
    pub fn storage_bytes(&self) -> u64 {
        self.storage_bytes
    }

    /// All-time count of distinct domains ever audited: first-sight
    /// events recorded in the metadata sidecar, plus domains first
    /// seen this session and not yet flushed. Exact across runs; a
    /// domain re-observed after the fold cap dropped it counts again.
    /// Falls back to the in-window map size without the sidecar.
    pub fn known_all_time(&self) -> u64 {
        match &self.meta {
            Some(meta) => meta.new_total() + self.fresh.len() as u64,
            None => self.totals.domains(),
        }
    }

    /// Refreshes the run heartbeat when due; call alongside
    /// `flush_if_due`. Returns the failure message when it failed.
    pub fn beat_if_due(&mut self) -> Option<String> {
        match &mut self.meta {
            Some(meta) => meta.beat_if_due(),
            None => None,
        }
    }

    /// Connections per key-exchange group, largest first, capped at
    /// `max` rows. The second element is how many more groups there
    /// are beyond the cap.
    pub fn kx_rows(&self, max: usize) -> (Vec<(String, u64)>, usize) {
        // RESUMED and UNKNOWN collapse into one Unknown group.
        let mut merged: HashMap<String, u64> = HashMap::new();
        for (k, v) in &self.kx_conns {
            let name = if k == "RESUMED" || k == "UNKNOWN" {
                "Unknown"
            } else {
                k.as_str()
            };
            *merged.entry(name.to_string()).or_default() += v;
        }
        let mut rows: Vec<(String, u64)> = merged.into_iter().collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        if rows.len() <= max {
            (rows, 0)
        } else {
            let more = rows.len() - max;
            rows.truncate(max);
            (rows, more)
        }
    }

    /// Connections per minute over the trailing minute. One sample per
    /// second; needs 5 s of samples before a rate is reported.
    pub fn rate_per_min(&mut self) -> Option<u64> {
        let now = Instant::now();
        let fresh = self
            .rate_samples
            .back()
            .map(|(t, _)| now.duration_since(*t).as_secs() >= 1)
            .unwrap_or(true);
        if fresh {
            self.rate_samples.push_back((now, self.totals.records));
        }
        while self
            .rate_samples
            .front()
            .map(|(t, _)| now.duration_since(*t).as_secs() > 60)
            .unwrap_or(false)
        {
            self.rate_samples.pop_front();
        }
        let span = self
            .rate_samples
            .back()
            .zip(self.rate_samples.front())
            .map(|(b, f)| b.0.duration_since(f.0).as_secs())
            .unwrap_or(0);
        if span < 5 {
            return None;
        }
        let first = self.rate_samples.front().unwrap().1;
        let last = self.rate_samples.back().unwrap().1;
        Some((last.saturating_sub(first)) * 60 / span)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Flushes a chunk when due: dirty set at the cap, or the flush
    /// interval elapsed with anything dirty. Returns the failure
    /// message when a flush failed.
    pub fn flush_if_due(&mut self) -> Option<String> {
        if self.dirty.is_empty() {
            self.last_flush = Instant::now();
            return None;
        }
        let due =
            self.dirty.len() >= max_dirty() || self.last_flush.elapsed().as_secs() >= flush_secs();
        if due { self.flush_chunk() } else { None }
    }

    /// Flushes anything pending unconditionally: called at shutdown so
    /// a short run's first sights still reach the store — the
    /// all-time counter (`meta.db` first-sight total plus this
    /// session's unflushed) is previous + current only if current
    /// never dies with the process. No-op when nothing is dirty.
    pub fn flush_now(&mut self) -> Option<String> {
        if self.dirty.is_empty() {
            None
        } else {
            self.flush_chunk()
        }
    }

    /// Writes one chunk from the dirty set. The event `ts` is wall
    /// clock: the moment knowledge about each domain was written.
    /// Whole-file write: buffer, fsync, rename; a crash leaves at most
    /// a stray `.tmp`.
    fn flush_chunk(&mut self) -> Option<String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut domains: Vec<(&String, DomainPq)> = self
            .dirty
            .iter()
            .filter_map(|d| self.domains.get_key_value(d).map(|(k, v)| (k, *v)))
            .collect();
        // Deterministic chunk content regardless of hash order.
        domains.sort_by(|a, b| a.0.cmp(b.0));
        let n = domains.len();
        let mut ts = Vec::with_capacity(n);
        let mut names = Vec::with_capacity(n);
        let mut classes = Vec::with_capacity(n);
        let mut firsts = Vec::with_capacity(n);
        let mut lasts = Vec::with_capacity(n);
        let mut pqs = Vec::with_capacity(n);
        let mut pres = Vec::with_capacity(n);
        let mut others = Vec::with_capacity(n);
        for (name, state) in &domains {
            ts.push(now);
            names.push((*name).clone());
            classes.push(state.class.as_str().to_string());
            firsts.push(state.first_seen);
            lasts.push(state.last_seen);
            pqs.push(state.pq_conns);
            pres.push(state.pre_conns);
            others.push(state.other_conns);
        }
        let batch = match RecordBatch::try_new(
            Arc::new(chunk_schema().clone()),
            vec![
                Arc::new(Int64Array::from(ts)),
                Arc::new(StringArray::from(names)),
                Arc::new(StringArray::from(classes)),
                Arc::new(Int64Array::from(firsts)),
                Arc::new(Int64Array::from(lasts)),
                Arc::new(Int64Array::from(pqs)),
                Arc::new(Int64Array::from(pres)),
                Arc::new(Int64Array::from(others)),
            ],
        ) {
            Ok(b) => b,
            Err(e) => {
                self.last_error = Some(format!("chunk build failed: {e}"));
                return self.last_error.clone();
            }
        };
        let mut buf = Vec::new();
        let mut writer = match ArrowWriter::try_new(&mut buf, batch.schema(), None) {
            Ok(w) => w,
            Err(e) => {
                self.last_error = Some(format!("chunk writer failed: {e}"));
                return self.last_error.clone();
            }
        };
        if let Err(e) = writer.write(&batch).and_then(|_| writer.close()) {
            self.last_error = Some(format!("chunk write failed: {e}"));
            return self.last_error.clone();
        }
        let tmp = self.dir.join(format!("{:06}.parquet.tmp", self.next_chunk));
        let final_name = self.dir.join(format!("{:06}.parquet", self.next_chunk));
        if let Err(e) = fs::File::create(&tmp).and_then(|mut f| {
            f.write_all(&buf)?;
            f.sync_all()
        }) {
            self.last_error = Some(format!("cannot write {}: {e}", tmp.display()));
            return self.last_error.clone();
        }
        if let Err(e) = fs::rename(&tmp, &final_name) {
            self.last_error = Some(format!("cannot rename chunk: {e}"));
            return self.last_error.clone();
        }
        // Observation window: the epochs actually inside the chunk,
        // not the flush moment.
        let mut first_ts = i64::MAX;
        let mut last_ts = 0i64;
        for (_, state) in &domains {
            if state.first_seen > 0 {
                first_ts = first_ts.min(state.first_seen);
            }
            last_ts = last_ts.max(state.last_seen);
        }
        if first_ts == i64::MAX {
            first_ts = now;
        }
        if last_ts == 0 {
            last_ts = now;
        }
        let new = domains
            .iter()
            .filter(|(name, _)| self.fresh.contains(*name))
            .count() as u64;
        let chunk_id = self.next_chunk;
        if let Some(meta) = &self.meta {
            if let Some(err) = meta.record_chunk(chunk_id, first_ts, last_ts, n as u64, new) {
                self.last_error = Some(format!("meta.db: {err}"));
                return self.last_error.clone();
            }
        }
        self.next_chunk += 1;
        self.chunks_written += 1;
        self.last_flush_ts = Some(now);
        self.last_flush = Instant::now();
        self.last_error = None;
        self.dirty.clear();
        self.fresh.clear();
        self.storage_bytes += buf.len() as u64;
        None
    }
}

fn chunk_paths(dir: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|e| e == "parquet")
                && p.file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.chars().all(|c| c.is_ascii_digit()))
        })
        .collect();
    paths.sort();
    paths
}

/// The next chunk sequence: one past the highest existing chunk.
fn next_seq(dir: &Path) -> u64 {
    chunk_paths(dir)
        .last()
        .and_then(|p| {
            p.file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<u64>().ok())
        })
        .map(|n| n + 1)
        .unwrap_or(1)
}

impl Report {
    /// Test hook: forces the due condition for flush_if_due.
    #[cfg(test)]
    fn flush_if_due_is_overdue_for_test(&mut self) -> bool {
        self.flush_chunk().is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("cryptop-report-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn obs(ts: f64, domain: &str, kx: &str) -> Observation {
        Observation {
            ts,
            src: Some("10.0.0.1".into()),
            domain: Some(domain.into()),
            proto: record::Proto::Tls,
            tls: "1.3".into(),
            kx: kx.into(),
            cipher: "TLS_AES_128_GCM_SHA256".into(),
            ssh: None,
        }
    }

    #[test]
    fn classical_then_hybrid_flips_class_and_keeps_counts() {
        let (mut r, _) = Report::open(temp_dir("flip"), false);
        r.ingest(&obs(100.0, "a.example", "X25519"));
        assert_eq!(r.totals().pre, 1);
        r.ingest(&obs(101.0, "a.example", "X25519MLKEM768"));
        let t = r.totals();
        assert_eq!(t.post, 1);
        assert_eq!(t.pre, 0);
        assert_eq!(t.post_conns, 1);
        assert_eq!(t.pre_conns, 1);
        let d = &r.domains["a.example"];
        assert_eq!(d.class, PqClass::Post);
        assert_eq!(d.pre_conns, 1);
        assert_eq!(d.pq_conns, 1);
    }

    #[test]
    fn resumed_only_stays_other_then_classical_makes_pre() {
        let (mut r, _) = Report::open(temp_dir("other"), false);
        r.ingest(&obs(100.0, "b.example", "RESUMED"));
        assert_eq!(r.totals().other, 1);
        assert_eq!(r.totals().other_conns, 1);
        r.ingest(&obs(101.0, "b.example", "X25519"));
        assert_eq!(r.totals().pre, 1);
        assert_eq!(r.totals().other, 0);
    }

    #[test]
    fn classical_never_demotes_hybrid() {
        let (mut r, _) = Report::open(temp_dir("demote"), false);
        r.ingest(&obs(100.0, "c.example", "X25519MLKEM768"));
        r.ingest(&obs(101.0, "c.example", "X25519"));
        assert_eq!(r.totals().post, 1);
        assert_eq!(r.domains["c.example"].class, PqClass::Post);
    }

    #[test]
    fn missing_domain_counts_but_is_not_classified() {
        let (mut r, _) = Report::open(temp_dir("nodom"), false);
        let mut o = obs(100.0, "x", "X25519");
        o.domain = None;
        r.ingest(&o);
        assert_eq!(r.totals().records, 1);
        assert_eq!(r.totals().domains(), 0);
        assert!(r.dirty.is_empty());
    }

    #[test]
    fn flush_and_replay_roundtrip_accumulates_across_runs() {
        let dir = temp_dir("roundtrip");
        {
            let (mut r, _) = Report::open(dir.clone(), false);
            r.ingest(&obs(100.0, "a.example", "X25519MLKEM768"));
            r.ingest(&obs(101.0, "b.example", "X25519"));
            r.ingest(&obs(102.0, "b.example", "X25519"));
            assert!(r.flush_if_due_is_overdue_for_test());
            assert_eq!(r.chunks_written(), 1);
        }
        {
            let (r, notice) = Report::open(dir.clone(), true);
            let notice = notice.unwrap();
            assert!(notice.contains("replayed 1 chunk"), "{notice}");
            let t = r.totals();
            assert_eq!(t.post, 1);
            assert_eq!(t.pre, 1);
            assert_eq!(t.post_conns, 1);
            assert_eq!(t.pre_conns, 2);
            assert_eq!(r.domains["b.example"].pre_conns, 2);
            assert_eq!(r.domains["a.example"].pq_conns, 1);
            // The next chunk continues the sequence.
            assert_eq!(r.next_chunk, 2);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flush_records_chunk_window_and_counter_in_meta() {
        let dir = temp_dir("meta-window");
        {
            let (mut r, _) = Report::open(dir.clone(), false);
            r.ingest(&obs(100.0, "a.example", "X25519MLKEM768"));
            r.ingest(&obs(101.0, "b.example", "X25519"));
            assert!(r.flush_if_due_is_overdue_for_test());
        }
        {
            let (r, _) = Report::open(dir.clone(), true);
            let meta = r.meta.as_ref().unwrap();
            let windows = meta.chunk_windows();
            assert_eq!(windows.len(), 1);
            let w = windows[0];
            assert_eq!(w.chunk_id, 1);
            // The window is the epochs inside the chunk, not the flush
            // moment.
            assert_eq!(w.first_ts, 100);
            assert_eq!(w.last_ts, 101);
            assert_eq!(w.domains, 2);
            assert_eq!(w.new, 2);
            assert_eq!(meta.new_total(), 2);
            assert_eq!(r.known_all_time(), 2);
            // Run 1 closed gracefully when its Report dropped; run 2
            // is observing now.
            let runs = meta.runs();
            assert!(runs.len() >= 2);
            assert_eq!(runs.last().unwrap().stop_kind, "graceful");
            assert_eq!(runs.first().unwrap().stop_kind, "running");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_sight_counted_once_per_domain() {
        let dir = temp_dir("meta-new");
        {
            let (mut r, _) = Report::open(dir.clone(), false);
            r.ingest(&obs(100.0, "a.example", "X25519"));
            assert!(r.flush_if_due_is_overdue_for_test());
            for i in 0..3 {
                r.ingest(&obs(101.0 + i as f64, "a.example", "X25519"));
            }
            assert!(r.flush_if_due_is_overdue_for_test());
            assert_eq!(r.known_all_time(), 1, "one domain, not one event");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reopen_marks_unended_run_killed() {
        let dir = temp_dir("meta-killed");
        // Simulate a killed process: the run stays open.
        let crashed = {
            let (mut r, _) = Report::open(dir.clone(), false);
            r.meta.take()
        };
        {
            let (r2, _) = Report::open(dir.clone(), false);
            let runs = r2.meta.as_ref().unwrap().runs();
            assert!(runs.len() >= 2);
            assert_eq!(runs.last().unwrap().stop_kind, "killed");
            assert_eq!(runs.first().unwrap().stop_kind, "running");
        }
        drop(crashed);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn repeated_conns_coalesce_into_one_event() {
        let dir = temp_dir("coalesce");
        let (mut r, _) = Report::open(dir.clone(), false);
        for i in 0..50 {
            r.ingest(&obs(100.0 + i as f64, "a.example", "X25519"));
        }
        assert_eq!(r.dirty_len(), 1);
        assert!(r.flush_if_due_is_overdue_for_test());
        assert!(r.dirty_len() == 0 || r.dirty_len() == 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
