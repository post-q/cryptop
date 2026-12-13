//! App state: aggregation, sorting, selection, masking, and the view model.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Instant;

use crate::reader::{LogReader, Notice};
use crate::record::{self};
use crate::report::Report;
use crate::view::{
    self, ACCENT, AMBER, BORDER, Cell, Distribution, MINT, MUTED, RED, ReportPanel, RowView, TEXT,
    ViewModel,
};

/// Screen rows above the table body: header, blank, distribution,
/// rule, column header.
const ROWS_TOP: usize = 5;

/// Keyboard input, mapped from the terminal's key events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    PgUp,
    PgDn,
    Home,
    End,
    Mask,
    /// Toggle the detail view of the selected row.
    Space,
    /// Close the detail view.
    Esc,
    /// Cycle the configuration filter.
    Filter,
    /// A printable character typed while the filter prompt is open.
    Char(char),
    /// Backspace while the filter prompt is open.
    Backspace,
    /// Enter: keeps the filter and ends editing while the prompt is
    /// open.
    Enter,
    /// Left mouse click on the table row at the given screen row.
    Click(u16),
    Quit,
    Other,
}

/// Grouping key: (SRC, DEST, TLS, KX, CIPHER). The same destination
/// reached from two machines shows as two rows.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct RowKey {
    src: String,
    domain: String,
    proto: record::Proto,
    tls: String,
    kx: String,
    cipher: String,
}

#[derive(Debug, Clone)]
struct RowState {
    conns: u64,
    last_seen: f64,
    /// The selected row's modal extras; SSH rows only.
    ssh: Option<record::SshDetail>,
}

pub struct App {
    reader: Option<LogReader>,
    /// Optional sibling `ssh.log` tailing next to `reader`; `None` in
    /// sensor mode or when the file does not exist.
    ssh_reader: Option<LogReader>,
    /// Set when the app runs an in-process zeek capture instead of a log
    /// file; `reader` is None then.
    sensor: Option<Box<dyn SensorSource>>,
    log_display: String,
    interval: u64,
    map: HashMap<RowKey, RowState>,
    /// Rows in sort order; rebuilt only when a poll added records.
    sorted: Vec<(RowKey, RowState)>,
    records: u64,
    notice: Option<String>,
    masked: bool,
    detail_on: bool,
    /// Applied text filter: rows whose SRC, DEST, TLS, KX or CIPHER
    /// contains the text, case-insensitively. `None` shows everything.
    filter: Option<String>,
    /// `Some` while the filter prompt is open; the text under edit
    /// starts from the applied filter.
    filter_edit: Option<String>,
    /// The rows the table shows: `sorted` with the filter applied.
    shown: Vec<(RowKey, RowState)>,
    /// Stored as the key of the selected row, not as a row number.
    selection: Option<RowKey>,
    /// First visible row index.
    top: usize,
    /// Modal body scroll offset (top wrapped line index).
    modal_scroll: usize,
    /// Highest legal modal scroll offset, as of the last view model.
    modal_max_scroll: usize,
    /// When the app started, for the report header's uptime.
    started: Instant,
    /// Set in report mode: ingest goes to the PQ audit store and the
    /// table body is replaced by the counters panel.
    report: Option<Report>,
}

/// What App polls in sensor mode. Implemented by the embedded-zeek sensor;
/// file mode uses `LogReader` directly.
pub trait SensorSource {
    /// Newly observed connections.
    fn drain(&mut self) -> Vec<record::Observation>;
    /// Status-bar notice, if any. Returns None for a healthy running sensor.
    fn notice(&mut self) -> Option<String>;
    /// Name shown in the status bar, e.g. `zeek eth0`.
    fn display(&self) -> String;
}

impl App {
    pub fn new(log: PathBuf, interval: u64) -> App {
        let log_display = log
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| log.display().to_string());
        App {
            reader: Some(LogReader::new(log.clone())),
            ssh_reader: LogReader::sibling_ssh(&log),
            sensor: None,
            log_display,
            interval,
            map: HashMap::new(),
            sorted: Vec::new(),
            records: 0,
            notice: None,
            masked: false,
            detail_on: false,
            filter: None,
            filter_edit: None,
            shown: Vec::new(),
            selection: None,
            top: 0,
            modal_scroll: 0,
            modal_max_scroll: 0,
            report: None,
            started: Instant::now(),
        }
    }

    /// Sensor mode: the app ingests from `sensor` instead of a log file.
    pub fn with_sensor(sensor: Box<dyn SensorSource>, interval: u64) -> App {
        let log_display = sensor.display();
        let mut app = App {
            reader: None,
            ssh_reader: None,
            sensor: Some(sensor),
            log_display,
            interval,
            map: HashMap::new(),
            sorted: Vec::new(),
            records: 0,
            notice: None,
            masked: false,
            detail_on: false,
            filter: None,
            filter_edit: None,
            shown: Vec::new(),
            selection: None,
            top: 0,
            modal_scroll: 0,
            modal_max_scroll: 0,
            report: None,
            started: Instant::now(),
        };
        // Seed the status line with the sensor's first notice.
        app.notice = app.sensor.as_mut().unwrap().notice();
        app
    }

    /// Report mode: ingest feeds the PQ audit store instead of the row
    /// map, and existing chunks are replayed into it. Storage happens
    /// only in this mode; `dir` comes from `-d` or the state default.
    pub fn enable_report(&mut self, dir: PathBuf) {
        let (report, replayed) = Report::open(dir, true);
        let replayed = replayed.or_else(|| report.last_error().map(str::to_string));
        if let Some(n) = replayed {
            self.notice = Some(n);
        }
        self.report = Some(report);
    }

    /// Final flush at shutdown: pending first sights must reach the
    /// chunk store, or every run shorter than the flush interval
    /// loses its domains from the all-time count.
    pub fn flush_on_exit(&mut self) {
        if let Some(report) = self.report.as_mut() {
            if let Some(err) = report.flush_now() {
                self.notice = Some(err);
            }
        }
    }

    /// Read newly observed connections. Returns true when anything on
    /// screen changed.
    pub fn poll(&mut self) -> bool {
        let (lines, ssh_lines, observations, notice);
        if let Some(sensor) = self.sensor.as_mut() {
            lines = Vec::new();
            ssh_lines = Vec::new();
            observations = sensor.drain();
            notice = sensor.notice();
        } else {
            let poll = match self.reader.as_mut().unwrap().poll() {
                Ok(poll) => poll,
                Err(_) => return false,
            };
            lines = poll.lines;
            ssh_lines = match self.ssh_reader.as_mut() {
                Some(ssh) => match ssh.poll() {
                    Ok(poll) => poll.lines,
                    Err(_) => Vec::new(),
                },
                None => Vec::new(),
            };
            observations = Vec::new();
            notice = poll.notice.as_ref().map(Notice::text);
        }

        let mut changed = notice != self.notice;
        self.notice = notice;

        let mut added = false;
        for line in &lines {
            if let Some(observation) = record::parse(line) {
                changed = true;
                added |= self.absorb(observation);
            }
        }
        for line in &ssh_lines {
            if let Some(observation) = record::parse_ssh(line) {
                changed = true;
                added |= self.absorb(observation);
            }
        }
        for observation in observations {
            changed = true;
            added |= self.absorb(observation);
        }

        if let Some(report) = self.report.as_mut() {
            let before = report.chunks_written();
            if let Some(err) = report.flush_if_due() {
                changed = true;
                self.notice = Some(err);
            } else if report.chunks_written() != before {
                changed = true;
                self.notice = None;
            }
            if let Some(err) = report.beat_if_due() {
                changed = true;
                self.notice = Some(err);
            }
        }

        if added {
            self.resort();
        }
        self.normalize_selection();
        changed
    }

    /// Routes one observation: the report store in report mode, the
    /// exploded row map otherwise. Returns true when the display data
    /// changed.
    fn absorb(&mut self, observation: record::Observation) -> bool {
        if let Some(report) = self.report.as_mut() {
            report.ingest(&observation);
            return true;
        }
        self.ingest(observation)
    }

    /// Aggregates one observation into the map. Returns true when a row
    /// was added.
    fn ingest(&mut self, observation: record::Observation) -> bool {
        self.records += 1;
        let Some(domain) = observation.domain else {
            return false;
        };
        let key = RowKey {
            // A record without an address still cannot happen in
            // practice; `?` keeps the row if it does.
            src: observation.src.unwrap_or_else(|| "?".to_string()),
            domain,
            proto: observation.proto,
            tls: observation.tls,
            kx: observation.kx,
            cipher: observation.cipher,
        };
        let state = self.map.entry(key).or_insert(RowState {
            conns: 0,
            last_seen: observation.ts,
            ssh: None,
        });
        state.conns += 1;
        if observation.ts > state.last_seen {
            state.last_seen = observation.ts;
        }
        if observation.ssh.is_some() {
            state.ssh = observation.ssh;
        }
        true
    }

    /// LAST SEEN newest first, then CONNS highest first, then the key
    /// ascending so equal rows never swap places.
    fn resort(&mut self) {
        let mut rows: Vec<(RowKey, RowState)> = self
            .map
            .iter()
            .map(|(k, s)| (k.clone(), s.clone()))
            .collect();
        rows.sort_by(|a, b| {
            b.1.last_seen
                .partial_cmp(&a.1.last_seen)
                .unwrap_or(Ordering::Equal)
                .then_with(|| b.1.conns.cmp(&a.1.conns))
                .then_with(|| a.0.cmp(&b.0))
        });
        self.sorted = rows;
        self.apply_filter();
    }

    /// Rebuild the rows the table shows from the sort order.
    fn apply_filter(&mut self) {
        self.shown = self
            .sorted
            .iter()
            .filter(|(key, _)| self.matches(key))
            .cloned()
            .collect();
    }

    fn matches(&self, key: &RowKey) -> bool {
        let Some(filter) = &self.filter else {
            return true;
        };
        let filter = filter.to_lowercase();
        [
            key.src.as_str(),
            key.domain.as_str(),
            key.tls.as_str(),
            key.kx.as_str(),
            key.cipher.as_str(),
        ]
        .iter()
        .any(|cell| cell.to_lowercase().contains(&filter))
    }

    /// A vanished row falls back to the last row; the first poll
    /// selects the first row.
    fn normalize_selection(&mut self) {
        if self.shown.is_empty() {
            self.selection = None;
            return;
        }
        let present = self
            .selection
            .as_ref()
            .is_some_and(|s| self.shown.iter().any(|(k, _)| k == s));
        if !present {
            let idx = if self.selection.is_some() {
                self.shown.len() - 1
            } else {
                0
            };
            self.selection = Some(self.shown[idx].0.clone());
        }
    }

    /// Handle one key. `page` is the number of visible rows. Returns
    /// true when the screen changed.
    pub fn on_key(&mut self, key: Key, page: usize) -> bool {
        // Report mode has no rows: navigation, filter, masking and
        // detail keys have no target.
        if self.report.is_some() {
            return false;
        }
        // While the filter prompt is open, printable characters edit
        // the text live; `Enter` keeps the filter, `Esc` clears it.
        // Navigation and other keys have no effect.
        if self.filter_edit.is_some() {
            return match key {
                Key::Char(c) => {
                    self.filter_edit.as_mut().unwrap().push(c);
                    true
                }
                Key::Backspace => {
                    self.filter_edit.as_mut().unwrap().pop();
                    true
                }
                Key::Enter => {
                    let text = self.filter_edit.take().unwrap();
                    self.set_filter(text);
                    true
                }
                Key::Esc => {
                    self.filter_edit = None;
                    self.set_filter(String::new());
                    true
                }
                _ => false,
            };
        }
        match key {
            Key::Mask => {
                self.masked = !self.masked;
                true
            }
            Key::Space => {
                if self.shown.is_empty() {
                    return false;
                }
                self.detail_on = !self.detail_on;
                self.modal_scroll = 0;
                true
            }
            Key::Esc => {
                if self.detail_on {
                    self.detail_on = false;
                    true
                } else {
                    false
                }
            }
            Key::Filter => {
                // The prompt starts from the applied filter so typing
                // extends it; `Enter` keeps it, `Esc` clears it.
                self.filter_edit = Some(self.filter.clone().unwrap_or_default());
                true
            }
            Key::Char(_) | Key::Backspace | Key::Enter => false,
            Key::Click(pos) => {
                // A click on a table row selects that row. Rows start
                // at `ROWS_TOP`; clicks elsewhere are ignored.
                let pos = pos as usize;
                if pos < ROWS_TOP || pos >= ROWS_TOP + page.max(1) {
                    return false;
                }
                let idx = self.top + (pos - ROWS_TOP);
                match self.shown.get(idx) {
                    Some((key, _)) => {
                        self.selection = Some(key.clone());
                        true
                    }
                    None => false,
                }
            }
            Key::Other | Key::Quit => false,
            Key::Up | Key::Down | Key::PgUp | Key::PgDn | Key::Home | Key::End => {
                // While the modal is open these scroll its body; the
                // offset is clamped against the wrapped content.
                if self.detail_on {
                    let page = page.max(1);
                    let old = self.modal_scroll;
                    let new = match key {
                        Key::Up => old.saturating_sub(1),
                        Key::Down => (old + 1).min(self.modal_max_scroll),
                        Key::PgUp => old.saturating_sub(page),
                        Key::PgDn => (old + page).min(self.modal_max_scroll),
                        Key::Home => 0,
                        Key::End => self.modal_max_scroll,
                        _ => old,
                    };
                    self.modal_scroll = new;
                    return new != old;
                }
                let Some(idx) = self
                    .selection
                    .as_ref()
                    .and_then(|s| self.shown.iter().position(|(k, _)| k == s))
                else {
                    return false;
                };
                let page = page.max(1);
                let new = match key {
                    Key::Up => idx.saturating_sub(1),
                    Key::Down => (idx + 1).min(self.shown.len() - 1),
                    Key::PgUp => idx.saturating_sub(page),
                    Key::PgDn => (idx + page).min(self.shown.len() - 1),
                    Key::Home => 0,
                    Key::End => self.shown.len() - 1,
                    _ => idx,
                };
                if new == idx {
                    return false;
                }
                self.selection = Some(self.shown[new].0.clone());
                true
            }
        }
    }

    /// Applies a new filter text; an empty text shows everything.
    fn set_filter(&mut self, text: String) {
        self.filter = if text.is_empty() { None } else { Some(text) };
        self.apply_filter();
        self.normalize_selection();
    }

    /// True while the filter prompt is open; printable keys edit the
    /// filter instead of running their shortcuts.
    pub fn filter_editing(&self) -> bool {
        self.filter_edit.is_some()
    }

    /// Build the view model for a terminal of `width` × `height`.
    pub fn view_model(&mut self, width: usize, height: usize) -> ViewModel {
        if self.report.is_some() {
            return self.report_view_model(width, height);
        }
        let longest_kx = self
            .shown
            .iter()
            .map(|(k, _)| k.kx.chars().count())
            .max()
            .unwrap_or(0);
        let longest_src = self
            .shown
            .iter()
            .map(|(k, _)| k.src.chars().count())
            .max()
            .unwrap_or(0);
        let widths = view::widths(width, longest_kx, longest_src);
        let selected = self
            .selection
            .as_ref()
            .and_then(|s| self.shown.iter().position(|(k, _)| k == s));
        // The modal overlays the table without changing the layout.
        let modal_open = self.detail_on && selected.is_some();

        // Screen chrome: the five rows above the table body plus the
        // two footer rows.
        let chrome = ROWS_TOP + 2;
        let visible = height.saturating_sub(chrome).max(1);
        let total = self.shown.len();

        // Scroll just enough to bring the selection back into view.
        let mut top = self.top;
        if let Some(sel) = selected {
            if sel < top {
                top = sel;
            } else if sel >= top + visible {
                top = sel + 1 - visible;
            }
        }
        top = top.min(total.saturating_sub(visible));
        self.top = top;

        let masked = self.masked;
        let rows = self
            .shown
            .iter()
            .enumerate()
            .map(|(i, (key, state))| {
                let selected = Some(i) == selected;
                let domain = if masked {
                    view::masked_domain(&key.domain)
                } else {
                    key.domain.clone()
                };
                // The selected row shows the full SRC; when it is
                // longer than the column it flows over DEST, and DEST
                // is drawn to the right of it (hidden when too little
                // room remains).
                let src_text = if selected {
                    key.src.clone()
                } else {
                    view::cut(&key.src, widths.src)
                };
                let overflow = if selected {
                    src_text.chars().count().saturating_sub(widths.src)
                } else {
                    0
                };
                let dest_text = if overflow == 0 {
                    view::cut(&domain, widths.dest)
                } else {
                    let avail = widths.dest.saturating_sub(overflow);
                    if avail >= 4 {
                        format!("{}{}", " ".repeat(overflow), view::cut(&domain, avail))
                    } else {
                        String::new()
                    }
                };
                RowView {
                    selected,
                    // While the modal is open the table underneath is
                    // dimmed: muted foreground, no emphasis, no
                    // selection strip.
                    dim: modal_open,
                    cells: vec![
                        Cell {
                            text: src_text,
                            fg: TEXT,
                            bold: false,
                            italic: false,
                            underline: false,
                        },
                        Cell {
                            text: dest_text,
                            fg: TEXT,
                            bold: false,
                            italic: false,
                            underline: false,
                        },
                        Cell {
                            text: key.tls.clone(),
                            fg: tls_style(&key.tls).0,
                            bold: tls_style(&key.tls).1,
                            italic: false,
                            underline: false,
                        },
                        // RESUMED and UNKNOWN are both unclassified,
                        // but session resumption is marked italic so
                        // the two never read as the same thing.
                        Cell {
                            text: key.kx.clone(),
                            fg: kx_fg(&key.kx),
                            bold: false,
                            italic: key.kx == "RESUMED",
                            underline: false,
                        },
                        Cell {
                            text: view::cut(&view::short_cipher(&key.cipher), widths.cipher),
                            fg: TEXT,
                            bold: false,
                            italic: false,
                            underline: false,
                        },
                        Cell {
                            text: view::format_ts(state.last_seen),
                            fg: TEXT,
                            bold: false,
                            italic: false,
                            underline: false,
                        },
                    ],
                }
            })
            .collect();

        let modal = if modal_open {
            selected.map(|sel| {
                let (key, state) = &self.shown[sel];
                modal_sections(masked, key, state)
            })
        } else {
            None
        };
        // Layout for the current viewport, recomputed every frame;
        // the scroll offset is clamped and stored back so keys keep
        // working against the real content height.
        let modal_view = modal.as_ref().map(|sections| {
            let content =
                view::modal_content(sections, width as u16, height as u16, self.modal_scroll);
            self.modal_scroll = content.scroll;
            self.modal_max_scroll = content
                .lines
                .len()
                .saturating_sub(content.body_h() as usize);
            content
        });

        let domains = self
            .map
            .keys()
            .map(|k| &k.domain)
            .collect::<HashSet<_>>()
            .len();
        let mut segments: Vec<Vec<Cell>> = vec![
            vec![Cell::text(self.log_display.clone())],
            vec![Cell::muted("records"), Cell::text(self.records.to_string())],
            vec![Cell::muted("domains"), Cell::text(domains.to_string())],
            vec![Cell::text(format!("every {}s", self.interval))],
            vec![Cell::muted(if self.masked {
                "mask on"
            } else {
                "mask off"
            })],
        ];
        if let Some(text) = &self.filter {
            segments.push(vec![Cell::muted("filter"), Cell::text(text.clone())]);
        }
        if let Some(notice) = &self.notice {
            segments.push(vec![Cell {
                text: notice.clone(),
                fg: ACCENT,
                bold: false,
                italic: false,
                underline: false,
            }]);
        }
        let (header, header_text) = build_header(segments);

        let mut distribution = Distribution::default();
        for key in self.map.keys() {
            if record::is_hybrid(&key.kx) {
                distribution.hybrid += 1;
            } else if key.kx == "RESUMED" || key.kx == "UNKNOWN" {
                distribution.other += 1;
            } else {
                distribution.classical += 1;
            }
        }

        ViewModel {
            header_text,
            header,
            distribution,
            distribution_label: "Observed KX configurations".to_string(),
            report: None,
            col_header: col_header_cells(),
            rows,
            footer: footer_cells(self.filter_edit.as_deref()),
            modal,
            modal_view,
            selected,
            top,
            visible,
            total,
            too_narrow: widths.too_narrow,
            widths,
        }
    }

    /// The report-mode view model: same chrome, an audit body instead
    /// of the table: summary counters, the per-key-exchange table and
    /// the storage state. No rows are rendered at any domain count.
    fn report_view_model(&mut self, width: usize, height: usize) -> ViewModel {
        let report = self.report.as_mut().unwrap();
        let totals = report.totals();
        let mut segments: Vec<Vec<Cell>> = vec![
            vec![Cell::text(self.log_display.clone())],
            vec![
                Cell::muted("Uptime"),
                Cell::text(view::fmt_uptime(self.started.elapsed())),
            ],
        ];
        if let Some(error) = report.last_error() {
            segments.push(vec![
                Cell::muted("persistence"),
                Cell::text(error.to_string()),
            ]);
        }
        if let Some(notice) = &self.notice {
            segments.push(vec![Cell::text(notice.clone())]);
        }
        let (header, header_text) = build_header(segments);

        // Per-key-exchange cut of this session, coloured by the class
        // the group belongs to; the store merges RESUMED and UNKNOWN
        // into one Unknown group.
        let (rows, more) = report.kx_rows(12);
        let kx_rows = rows
            .into_iter()
            .map(|(kx, conns)| {
                let fg = if kx == "Unknown" {
                    MUTED
                } else if record::is_hybrid(&kx) {
                    MINT
                } else {
                    AMBER
                };
                view::KxRow { kx, conns, fg }
            })
            .collect();
        let panel = ReportPanel {
            records: totals.records,
            rate: report.rate_per_min(),
            // Exact across runs: first-sight events in meta.db plus
            // this session's unflushed first sights.
            domains: report.known_all_time(),
            kx_rows,
            more_groups: more,
            dirty: report.dirty_len(),
            storage_bytes: report.storage_bytes(),
            next_save: Some(view::format_clock(report.next_flush_ts() as f64)),
            dir: report.dir().display().to_string(),
            error: report.last_error().map(str::to_string),
        };
        // The class distribution lives in the body rows now.
        let distribution = Distribution::default();

        // Same chrome geometry; the body area stays unused for rows.
        let chrome = ROWS_TOP + 2;
        let visible = height.saturating_sub(chrome).max(1);
        let widths = view::widths(width, 0, 0);

        ViewModel {
            header_text,
            header,
            distribution,
            distribution_label: "Observed KX domains".to_string(),
            report: Some(panel),
            col_header: Vec::new(),
            rows: Vec::new(),
            footer: report_footer(),
            modal: None,
            modal_view: None,
            selected: None,
            top: 0,
            visible,
            total: 0,
            too_narrow: None,
            widths,
        }
    }
}

/// Semantic colours for the KX column only: mint for hybrid
/// post-quantum, amber for classical, muted for `RESUMED`/`UNKNOWN`.
fn kx_fg(kx: &str) -> crate::view::Rgb {
    if record::is_hybrid(kx) {
        MINT
    } else if kx == "RESUMED" || kx == "UNKNOWN" {
        MUTED
    } else {
        AMBER
    }
}

/// TLS version colour, independent of the KX classification: 1.3 is
/// neutral, 1.2 amber (previous generation), 1.1/1.0 red (deprecated),
/// SSL bold red (obsolete), anything else muted. A protocol version
/// says nothing about the negotiated key exchange.
fn tls_style(tls: &str) -> (crate::view::Rgb, bool) {
    match tls {
        "1.3" => (TEXT, false),
        // A different protocol, not a TLS version.
        "SSH" => (TEXT, false),
        "1.2" => (AMBER, false),
        "1.1" | "1.0" => (RED, false),
        t if t.starts_with("SSL") => (RED, true),
        _ => (MUTED, false),
    }
}

/// The modal's three sections for the selected row. Values are never
/// truncated; masking applies to every domain reference. Facts come
/// from the record only: the suite name names the symmetric cipher,
/// hash and authentication; the curve names the key exchange group.
/// "not applicable" marks mechanisms the suite or session does not
/// carry at all, "unknown" marks missing evidence.
fn modal_sections(masked: bool, key: &RowKey, state: &RowState) -> Vec<view::ModalSection> {
    use view::{Auth, ModalRow, ModalSection};

    if key.proto == record::Proto::Ssh {
        return ssh_modal_sections(masked, key, state);
    }

    let domain = if masked {
        view::masked_domain(&key.domain)
    } else {
        key.domain.clone()
    };
    let rows = |label: &str, value: String, fg: view::Rgb, bold: bool| ModalRow {
        label: label.to_string(),
        value,
        fg,
        bold,
    };

    let parts = view::cipher_parts(&key.cipher);

    // Classification precedence: a negotiated curve decides, then
    // resumption (no key exchange happened), then the suite's own
    // key-exchange family (every suite family in practice is
    // classical), then unknown evidence.
    let (kx_value, kx_fg, classification, class_fg) = if key.kx != "RESUMED" && key.kx != "UNKNOWN"
    {
        let class = if record::is_hybrid(&key.kx) {
            "hybrid"
        } else {
            "classical"
        };
        (
            key.kx.clone(),
            kx_fg(&key.kx),
            class.to_string(),
            kx_fg(&key.kx),
        )
    } else if key.kx == "RESUMED" {
        (
            "not applicable (session resumption)".to_string(),
            MUTED,
            "resumed".to_string(),
            MUTED,
        )
    } else if let Some(suite_kx) = &parts.kx {
        (
            "unknown".to_string(),
            MUTED,
            format!("classical ({suite_kx}, from suite)"),
            AMBER,
        )
    } else {
        ("unknown".to_string(), MUTED, "unknown".to_string(), MUTED)
    };

    let auth = match (&parts.auth, key.cipher == "?") {
        (Some(Auth::Named(name)), _) => name.clone(),
        (Some(Auth::Anonymous), _) => "none (anonymous)".to_string(),
        (None, true) => "unknown".to_string(),
        (None, false) => "not applicable (not carried by this suite)".to_string(),
    };

    vec![
        ModalSection {
            title: "Connection".to_string(),
            rows: vec![
                rows("Source", key.src.clone(), TEXT, false),
                rows("Domain", domain, TEXT, false),
                rows(
                    "TLS version",
                    key.tls.clone(),
                    tls_style(&key.tls).0,
                    tls_style(&key.tls).1,
                ),
                rows("Cipher suite", key.cipher.clone(), TEXT, false),
            ],
        },
        ModalSection {
            title: "Cryptography".to_string(),
            rows: vec![
                rows("Key exchange", kx_value, kx_fg, false),
                rows("Classification", classification, class_fg, true),
                rows("Symmetric cipher", parts.cipher, TEXT, false),
                rows("Hash", parts.hash, TEXT, false),
                rows("Authentication", auth, TEXT, false),
            ],
        },
        ModalSection {
            title: "Observations".to_string(),
            rows: vec![
                rows("Connections", state.conns.to_string(), TEXT, false),
                rows("Last seen", view::format_ts(state.last_seen), TEXT, false),
            ],
        },
    ]
}

/// The modal's sections for an SSH row. Facts come from the record
/// only; zeek's `-` means the field was absent, shown as `unknown`.
fn ssh_modal_sections(masked: bool, key: &RowKey, state: &RowState) -> Vec<view::ModalSection> {
    use view::{ModalRow, ModalSection};

    let domain = if masked {
        view::masked_domain(&key.domain)
    } else {
        key.domain.clone()
    };
    let rows = |label: &str, value: String, fg: view::Rgb, bold: bool| ModalRow {
        label: label.to_string(),
        value,
        fg,
        bold,
    };

    let ssh = state.ssh.clone().unwrap_or_default();

    let classify = |kx: &str| -> (&str, view::Rgb) {
        if kx == "UNKNOWN" {
            ("unknown", MUTED)
        } else if record::is_hybrid(kx) {
            ("hybrid", MINT)
        } else {
            ("classical", AMBER)
        }
    };
    let (class, class_fg) = classify(&key.kx);
    let host_key = if ssh.host_key_alg == "-" && ssh.host_key_fingerprint == "-" {
        "unknown".to_string()
    } else {
        format!(
            "{} {}",
            ssh.host_key_alg.trim(),
            ssh.host_key_fingerprint.trim()
        )
        .trim()
        .to_string()
    };
    let auth = if ssh.auth_attempts > 0 {
        let outcome = if ssh.auth_success {
            "success"
        } else {
            "failed"
        };
        format!(
            "{outcome} ({} attempt{})",
            ssh.auth_attempts,
            if ssh.auth_attempts == 1 { "" } else { "s" }
        )
    } else {
        "unknown".to_string()
    };
    let direction = if ssh.direction == "-" {
        "unknown".to_string()
    } else {
        ssh.direction.clone()
    };

    vec![
        ModalSection {
            title: "Connection".to_string(),
            rows: vec![
                rows("Source", key.src.clone(), TEXT, false),
                rows("Host", domain, TEXT, false),
                rows("Protocol", "SSH".to_string(), TEXT, false),
                rows("Client version", ssh.client, TEXT, false),
                rows("Server version", ssh.server, TEXT, false),
            ],
        },
        ModalSection {
            title: "Cryptography".to_string(),
            rows: vec![
                rows("Key exchange", key.kx.clone(), kx_fg(&key.kx), false),
                rows("Classification", class.to_string(), class_fg, true),
                rows("Symmetric cipher", key.cipher.clone(), TEXT, false),
                rows("MAC", dash_unknown(&ssh.mac), TEXT, false),
                rows("Compression", dash_unknown(&ssh.compression), TEXT, false),
                rows("Host key", host_key, TEXT, false),
            ],
        },
        ModalSection {
            title: "Observations".to_string(),
            rows: vec![
                rows("Connections", state.conns.to_string(), TEXT, false),
                rows("Last seen", view::format_ts(state.last_seen), TEXT, false),
                rows("Direction", direction, TEXT, false),
                rows("Auth", auth, TEXT, false),
            ],
        },
    ]
}

/// zeek writes `-` for an absent string field.
fn dash_unknown(value: &str) -> String {
    if value == "-" {
        "unknown".to_string()
    } else {
        value.to_string()
    }
}

fn col_header_cells() -> Vec<Cell> {
    let bold = |text: &str| Cell {
        bold: true,
        ..Cell::plain(text)
    };
    vec![
        Cell::plain(""),
        bold("SRC"),
        bold("DEST"),
        bold("TLS"),
        bold("KX"),
        bold("CIPHER"),
        // The sort column carries the arrow.
        bold("LAST SEEN ↓"),
    ]
}

/// Header cells shared by both modes: app identity plus the runtime
/// statistics, joined with quiet dividers. Returns the styled cells
/// and their plain text.
fn build_header(segments: Vec<Vec<Cell>>) -> (Vec<Cell>, String) {
    let stats_text = segments
        .iter()
        .map(|cells| {
            cells
                .iter()
                .map(|c| c.text.clone())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join(" · ");
    let header_text = format!("cryptop │ {stats_text}");
    let mut header: Vec<Cell> = vec![Cell {
        text: "cryptop".to_string(),
        fg: ACCENT,
        bold: true,
        italic: false,
        underline: true,
    }];
    // A quiet divider separates the application identity from the
    // runtime statistics.
    header.push(Cell {
        text: " │ ".to_string(),
        fg: BORDER,
        bold: false,
        italic: false,
        underline: false,
    });
    for (si, segment) in segments.iter().enumerate() {
        if si > 0 {
            header.push(Cell::muted(" · "));
        }
        for (ci, cell) in segment.iter().enumerate() {
            if ci > 0 {
                header.push(Cell::muted(" "));
            }
            header.push(cell.clone());
        }
    }
    (header, header_text)
}

/// The report-mode footer: no table keys exist, only the mode hint.
fn report_footer() -> Vec<Cell> {
    vec![
        Cell {
            fg: ACCENT,
            ..Cell::plain("--report")
        },
        Cell::muted(" audit  "),
        Cell {
            fg: ACCENT,
            ..Cell::plain("q")
        },
        Cell::muted(" quit"),
    ]
}

/// The footer keyboard hints, or the filter prompt while it is open:
/// the text under edit plus a block cursor.
fn footer_cells(editing: Option<&str>) -> Vec<Cell> {
    if let Some(text) = editing {
        return vec![
            Cell {
                fg: ACCENT,
                ..Cell::plain("f ")
            },
            Cell::text(format!("{text}█")),
        ];
    }
    let mut cells = Vec::new();
    for (key, desc) in [
        ("↑↓", "move"),
        ("PgUp/PgDn", "page"),
        ("Home/End", "jump"),
        ("Space", "detail"),
        ("f", "filter"),
        ("b", "mask"),
        ("q", "quit"),
    ] {
        if !cells.is_empty() {
            cells.push(Cell::muted("  "));
        }
        cells.push(Cell {
            fg: ACCENT,
            ..Cell::plain(key)
        });
        cells.push(Cell::muted(format!(" {desc}")));
    }
    cells
}

#[cfg(test)]
mod report_seam_tests {
    use super::*;
    use crate::record::Observation;

    struct FakeSensor {
        obs: Vec<Observation>,
    }
    impl SensorSource for FakeSensor {
        fn drain(&mut self) -> Vec<Observation> {
            std::mem::take(&mut self.obs)
        }
        fn notice(&mut self) -> Option<String> {
            None
        }
        fn display(&self) -> String {
            "fake:eth0".into()
        }
    }

    fn obs(ts: f64, domain: &str, kx: &str) -> Observation {
        Observation {
            ts,
            src: Some("10.0.0.1".into()),
            domain: Some(domain.into()),
            proto: record::Proto::Ssh,
            tls: "1.3".into(),
            kx: kx.into(),
            cipher: "?".into(),
            ssh: None,
        }
    }

    #[test]
    fn sensor_report_mode_ingests_drained_observations() {
        let mut app = App::with_sensor(
            Box::new(FakeSensor {
                obs: vec![
                    obs(1.0, "a.example", "X25519"),
                    obs(2.0, "b.example", "X25519MLKEM768"),
                ],
            }),
            5,
        );
        app.enable_report(std::env::temp_dir());
        assert!(app.poll(), "ingest must flag change");
        let vm = app.view_model(100, 30);
        let panel = vm.report.unwrap();
        assert_eq!(
            panel.records, 2,
            "drained observations must reach the report store"
        );
        assert_eq!(panel.domains, 2);
        assert_eq!(panel.storage_bytes, 0);
        assert_eq!(panel.kx_rows.len(), 2, "one row per key-exchange group");
        // Both groups have one conn; the tie sorts by name.
        assert_eq!(panel.kx_rows[0].kx, "X25519");
        assert_eq!(panel.kx_rows[0].conns, 1);
        assert_eq!(panel.kx_rows[1].kx, "X25519MLKEM768");
        assert_eq!(panel.kx_rows[1].conns, 1);
        assert!(panel.next_save.is_some());
        assert_eq!(vm.header_text, "cryptop │ fake:eth0 · Uptime 00:00");
    }
}
