//! App state: aggregation, sorting, selection, masking, and the view model.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use crate::reader::{LogReader, Notice};
use crate::record;
use crate::view::{
    self, ACCENT, AMBER, BORDER, Cell, Distribution, MINT, MUTED, RED, RowView, TEXT, ViewModel,
};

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
    Enter,
    /// Close the detail view.
    Esc,
    /// Cycle the configuration filter.
    Filter,
    Quit,
    Other,
}

/// What the table shows; the header statistics and the distribution
/// bar always describe every observed configuration. KX filters and
/// TLS filters are independent of each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Hybrid,
    Classical,
    Other,
    Tls13,
    Tls12,
    Legacy,
    NotTls13,
}

impl Filter {
    fn next(self) -> Filter {
        match self {
            Filter::All => Filter::Hybrid,
            Filter::Hybrid => Filter::Classical,
            Filter::Classical => Filter::Other,
            Filter::Other => Filter::Tls13,
            Filter::Tls13 => Filter::Tls12,
            Filter::Tls12 => Filter::Legacy,
            Filter::Legacy => Filter::NotTls13,
            Filter::NotTls13 => Filter::All,
        }
    }

    fn label(self) -> Option<&'static str> {
        match self {
            Filter::All => None,
            Filter::Hybrid => Some("hybrid"),
            Filter::Classical => Some("classical"),
            Filter::Other => Some("other"),
            Filter::Tls13 => Some("tls 1.3"),
            Filter::Tls12 => Some("tls 1.2"),
            Filter::Legacy => Some("legacy"),
            Filter::NotTls13 => Some("non-1.3"),
        }
    }
}

/// Grouping key: (DOMAIN, TLS, KX, CIPHER). IP addresses are not part
/// of the key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct RowKey {
    domain: String,
    tls: String,
    kx: String,
    cipher: String,
}

#[derive(Debug, Clone)]
struct RowState {
    conns: u64,
    last_seen: f64,
}

pub struct App {
    reader: LogReader,
    log_display: String,
    interval: u64,
    map: HashMap<RowKey, RowState>,
    /// Rows in sort order; rebuilt only when a poll added records.
    sorted: Vec<(RowKey, RowState)>,
    records: u64,
    notice: Option<String>,
    masked: bool,
    detail_on: bool,
    filter: Filter,
    /// The rows the table shows: `sorted` with the filter applied.
    shown: Vec<(RowKey, RowState)>,
    /// Stored as the key of the selected row, not as a row number.
    selection: Option<RowKey>,
    /// First visible row index.
    top: usize,
}

impl App {
    pub fn new(log: PathBuf, interval: u64) -> App {
        let log_display = log
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| log.display().to_string());
        App {
            reader: LogReader::new(log),
            log_display,
            interval,
            map: HashMap::new(),
            sorted: Vec::new(),
            records: 0,
            notice: None,
            masked: false,
            detail_on: false,
            filter: Filter::All,
            shown: Vec::new(),
            selection: None,
            top: 0,
        }
    }

    /// Read newly appended log records. Returns true when anything on
    /// screen changed.
    pub fn poll(&mut self) -> bool {
        let poll = match self.reader.poll() {
            Ok(poll) => poll,
            Err(_) => return false,
        };
        let notice = poll.notice.as_ref().map(Notice::text);
        let mut changed = notice != self.notice;
        self.notice = notice;

        let mut added = false;
        for line in &poll.lines {
            if let Some(observation) = record::parse(line) {
                self.records += 1;
                changed = true;
                if let Some(domain) = observation.domain {
                    let key = RowKey {
                        domain,
                        tls: observation.tls,
                        kx: observation.kx,
                        cipher: observation.cipher,
                    };
                    let state = self.map.entry(key).or_insert(RowState {
                        conns: 0,
                        last_seen: observation.ts,
                    });
                    state.conns += 1;
                    if observation.ts > state.last_seen {
                        state.last_seen = observation.ts;
                    }
                    added = true;
                }
            }
        }

        if added {
            self.resort();
        }
        self.normalize_selection();
        changed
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
            .filter(|(key, _)| self.matches(&key.kx, &key.tls))
            .cloned()
            .collect();
    }

    fn matches(&self, kx: &str, tls: &str) -> bool {
        match self.filter {
            Filter::All => true,
            Filter::Hybrid => record::is_hybrid(kx),
            Filter::Classical => !record::is_hybrid(kx) && kx != "RESUMED" && kx != "UNKNOWN",
            Filter::Other => kx == "RESUMED" || kx == "UNKNOWN",
            Filter::Tls13 => tls == "1.3",
            Filter::Tls12 => tls == "1.2",
            Filter::Legacy => tls_is_deprecated(tls),
            Filter::NotTls13 => tls != "1.3",
        }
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
        match key {
            Key::Mask => {
                self.masked = !self.masked;
                true
            }
            Key::Enter => {
                if self.shown.is_empty() {
                    return false;
                }
                self.detail_on = !self.detail_on;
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
                self.filter = self.filter.next();
                self.apply_filter();
                self.normalize_selection();
                true
            }
            Key::Other | Key::Quit => false,
            Key::Up | Key::Down | Key::PgUp | Key::PgDn | Key::Home | Key::End => {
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

    /// Build the view model for a terminal of `width` × `height`.
    pub fn view_model(&mut self, width: usize, height: usize) -> ViewModel {
        let longest_kx = self
            .shown
            .iter()
            .map(|(k, _)| k.kx.chars().count())
            .max()
            .unwrap_or(0);
        let widths = view::widths(width, longest_kx);
        let selected = self
            .selection
            .as_ref()
            .and_then(|s| self.shown.iter().position(|(k, _)| k == s));
        let detail = self.detail_on && selected.is_some();

        // Screen chrome: header, blank line, distribution bar, rule,
        // column header, rule, footer; the detail view takes one more
        // row.
        let chrome = 7 + usize::from(detail);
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
                    "*".repeat(key.domain.chars().count())
                } else {
                    key.domain.clone()
                };
                RowView {
                    selected,
                    cells: vec![
                        Cell {
                            text: view::cut(&domain, widths.domain),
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
                            text: state.conns.to_string(),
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

        let detail_cells = if detail {
            selected.map(|sel| {
                let (key, state) = &self.shown[sel];
                let domain = if masked {
                    "*".repeat(key.domain.chars().count())
                } else {
                    key.domain.clone()
                };
                detail_cells(&domain, key, state)
            })
        } else {
            None
        };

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
        if let Some(label) = self.filter.label() {
            segments.push(vec![Cell::muted("filter"), Cell::text(label)]);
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
            col_header: col_header_cells(),
            rows,
            footer: footer_cells(),
            detail: detail_cells,
            selected,
            top,
            visible,
            total,
            too_narrow: widths.too_narrow,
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
        "1.2" => (AMBER, false),
        "1.1" | "1.0" => (RED, false),
        t if t.starts_with("SSL") => (RED, true),
        _ => (MUTED, false),
    }
}

/// TLS 1.1, 1.0 and any SSL version, for the legacy filter.
fn tls_is_deprecated(tls: &str) -> bool {
    matches!(tls, "1.1" | "1.0") || tls.starts_with("SSL")
}

fn detail_cells(domain: &str, key: &RowKey, state: &RowState) -> Vec<Cell> {
    let mut cells = Vec::new();
    for (label, value) in [
        ("DOMAIN", domain.to_string()),
        ("TLS", key.tls.clone()),
        ("KX", key.kx.clone()),
        ("CIPHER", key.cipher.clone()),
        ("conns", state.conns.to_string()),
        ("last", view::format_ts(state.last_seen)),
    ] {
        if !cells.is_empty() {
            cells.push(Cell::muted(" · "));
        }
        cells.push(Cell::muted(format!("{label} ")));
        cells.push(Cell::text(value));
    }
    cells
}

fn col_header_cells() -> Vec<Cell> {
    let bold = |text: &str| Cell {
        bold: true,
        ..Cell::plain(text)
    };
    vec![
        Cell::plain(""),
        bold("DOMAIN"),
        bold("TLS"),
        bold("KX"),
        bold("CIPHER"),
        bold("CONNS"),
        // The sort column carries the arrow.
        bold("LAST SEEN ↓"),
    ]
}

fn footer_cells() -> Vec<Cell> {
    let mut cells = Vec::new();
    for (key, desc) in [
        ("↑↓", "move"),
        ("PgUp/PgDn", "page"),
        ("Home/End", "jump"),
        ("Enter", "detail"),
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
