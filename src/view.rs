//! Pure layout, theme, and the view model the screen is drawn from.

use chrono::TimeZone;
use fake::Fake;
use fake::faker::internet::en::DomainSuffix;
use fake::faker::lorem::en::Word;
use rand::RngExt;
use rand::{SeedableRng, rngs::StdRng};

/// Tokyo Night-inspired RGB palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

/// Largest SRC column width. Every IPv4 fits, so the cap only bites
/// on long IPv6 addresses, which are cut with a `...` suffix; without
/// it a 39-character IPv6 would starve DEST and CIPHER.
pub const SRC_MAX: usize = 19;

pub const BG: Rgb = Rgb(0x11, 0x13, 0x18);
pub const TEXT: Rgb = Rgb(0xCD, 0xD6, 0xE0);
pub const MUTED: Rgb = Rgb(0x78, 0x83, 0x95);
pub const BORDER: Rgb = Rgb(0x30, 0x36, 0x40);
pub const ACCENT: Rgb = Rgb(0x60, 0xA5, 0xFA);
pub const MINT: Rgb = Rgb(0x5E, 0xEA, 0xD4);
pub const AMBER: Rgb = Rgb(0xFB, 0xBF, 0x24);
pub const RED: Rgb = Rgb(0xF7, 0x76, 0x8E);
pub const SELECT: Rgb = Rgb(0x25, 0x33, 0x47);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub text: String,
    pub fg: Rgb,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
}

impl Cell {
    pub fn text(text: impl Into<String>) -> Cell {
        Cell {
            fg: TEXT,
            ..Cell::plain(text)
        }
    }

    pub fn muted(text: impl Into<String>) -> Cell {
        Cell {
            fg: MUTED,
            ..Cell::plain(text)
        }
    }

    pub fn plain(text: impl Into<String>) -> Cell {
        Cell {
            text: text.into(),
            fg: TEXT,
            bold: false,
            italic: false,
            underline: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowView {
    pub selected: bool,
    /// Table is dimmed underneath the modal: muted foreground, no
    /// emphasis and no selection strip.
    pub dim: bool,
    pub cells: Vec<Cell>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Widths {
    pub indicator: usize,
    pub src: usize,
    pub dest: usize,
    pub tls: usize,
    pub kx: usize,
    pub cipher: usize,
    pub last_seen: usize,
    /// Set when the terminal cannot fit DEST and CIPHER at 6 columns
    /// each; the value is the minimum terminal width.
    pub too_narrow: Option<usize>,
}

/// Column widths from the terminal width, the longest KX label and the
/// longest SRC. SRC gets at least 13 and grows with the longest IP, up
/// to [`SRC_MAX`]; DEST is the dominant column; TLS/KX/LAST SEEN stay
/// compact; CIPHER adapts. One character of padding at each screen
/// edge; the last terminal column is reserved for the scrollbar rail.
pub fn widths(term: usize, longest_kx: usize, longest_src: usize) -> Widths {
    let indicator = 1;
    let src = 13.max(longest_src).min(SRC_MAX);
    // The LAST SEEN header carries the sort arrow ("LAST SEEN ↓",
    // eleven characters), so the column is eleven wide and the
    // `HH:MM:SS` values never collide with the rail.
    let last_seen = 11;
    let tls = 4;
    let kx = 16.max(longest_kx);
    let fixed = indicator + src + tls + kx + last_seen;
    let gaps = 12; // six two-space gaps between the seven columns
    let edges = 2;
    let rail = 1;
    let spare = term.saturating_sub(fixed + gaps + edges + rail);
    let dest = spare * 60 / 100;
    let cipher = spare.saturating_sub(dest);
    let too_narrow = if dest < 6 || cipher < 6 {
        Some(fixed + gaps + edges + rail + 12)
    } else {
        None
    };
    Widths {
        indicator,
        src,
        dest,
        tls,
        kx,
        cipher,
        last_seen,
        too_narrow,
    }
}

/// Key-exchange mix across distinct aggregated relationships.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Distribution {
    pub hybrid: usize,
    pub classical: usize,
    pub other: usize,
}

impl Distribution {
    pub fn total(&self) -> usize {
        self.hybrid + self.classical + self.other
    }
}

/// One key-exchange row of the report panel's per-group table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KxRow {
    pub kx: String,
    pub conns: u64,
    pub fg: Rgb,
}

/// The report-mode body: summary counters, the per-key-exchange
/// table, and the storage state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReportPanel {
    /// All ingested connections, classified or not.
    pub records: u64,
    /// Connections per minute over the trailing minute.
    pub rate: Option<u64>,
    pub domains: u64,
    /// Per-key-exchange rows, largest first (session cut).
    pub kx_rows: Vec<KxRow>,
    /// Groups beyond the row cap.
    pub more_groups: usize,
    /// Domains touched but not yet flushed.
    pub dirty: usize,
    /// Bytes persisted under the chunk dir.
    pub storage_bytes: u64,
    /// Local `HH:MM` of the next timed flush.
    pub next_save: Option<String>,
    pub dir: String,
    /// Flush or replay error, if any.
    pub error: Option<String>,
}

/// Thousands separators: `12842913` → `12,842,913`.
pub fn fmt_thousands(mut n: u64) -> String {
    if n == 0 {
        return "0".to_string();
    }
    let mut groups = Vec::new();
    while n > 0 {
        groups.push(format!("{:03}", n % 1000));
        n /= 1000;
    }
    let last = groups.pop().unwrap();
    let mut out = last.trim_start_matches('0').to_string();
    if out.is_empty() {
        out.push('0');
    }
    for g in groups.into_iter().rev() {
        out.push(',');
        out.push_str(&g);
    }
    out
}

/// Binary byte units, one decimal: `2.4 GiB`, `512 MiB`, `18 KiB`.
pub fn fmt_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Uptime compactly: `04d 12h` beyond a day, clock-style `00:48`
/// (hours:minutes) within it.
pub fn fmt_uptime(elapsed: std::time::Duration) -> String {
    let secs = elapsed.as_secs();
    if secs >= 86_400 {
        format!("{:02}d {}h", secs / 86_400, (secs % 86_400) / 3600)
    } else {
        format!("{:02}:{:02}", secs / 3600, (secs % 3600) / 60)
    }
}

/// One label/value line of a modal section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModalRow {
    pub label: String,
    pub value: String,
    pub fg: Rgb,
    pub bold: bool,
}

/// A titled group of label/value rows inside the modal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModalSection {
    pub title: String,
    pub rows: Vec<ModalRow>,
}

/// Preferred modal width in cells; content may ask for less, the
/// viewport may force less.
pub const MODAL_MAX_W: u16 = 80;

/// One styled run of text in a wrapped modal line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModalSpan {
    pub text: String,
    pub fg: Rgb,
    pub bold: bool,
}

/// One pre-wrapped line of modal content, ready to render.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModalLine {
    pub spans: Vec<ModalSpan>,
}

/// The renderable form of the modal: wrapped lines plus the geometry
/// for the current terminal. Recomputed from the frame size on every
/// view model build; nothing is cached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModalContent {
    /// All wrapped lines; rendering shows the `scroll`-offset window.
    pub lines: Vec<ModalLine>,
    pub scrollable: bool,
    /// Clamped scroll offset (top line index).
    pub scroll: usize,
    /// Outer modal size for the current viewport.
    pub w: u16,
    pub h: u16,
    /// Full-screen mode: the modal takes the whole viewport.
    pub full: bool,
}

impl ModalContent {
    /// The scrollable body height inside the border.
    pub fn body_h(&self) -> u16 {
        self.h.saturating_sub(2)
    }
}

const MODAL_LABEL_W: u16 = 15; // label column plus one gap column
const MODAL_MIN_VALUE_W: u16 = 10;
const MODAL_MIN_VIEWPORT_W: u16 = MODAL_LABEL_W + MODAL_MIN_VALUE_W + 2; // 27
const MODAL_MIN_VIEWPORT_H: u16 = 8;

/// Lay the modal out for the current viewport: width from the
/// content, capped at `MODAL_MAX_W` and the viewport (outer margin 2,
/// progressively reduced on narrow terminals); height from the wrapped
/// content with the same progressive vertical margins; full-screen
/// detail view when the viewport is too small for anything else. The
/// scroll offset is clamped against the wrapped content.
pub fn modal_content(
    sections: &[ModalSection],
    width: u16,
    height: u16,
    scroll: usize,
) -> ModalContent {
    let full = width < MODAL_MIN_VIEWPORT_W || height < MODAL_MIN_VIEWPORT_H;
    let natural = sections
        .iter()
        .flat_map(|s| s.rows.iter().map(|r| r.value.chars().count() as u16))
        .chain(sections.iter().map(|s| s.title.chars().count() as u16 + 2))
        .max()
        .unwrap_or(0)
        .saturating_add(MODAL_LABEL_W + 2);

    let (w, h) = if full {
        (width, height)
    } else {
        // Width: preferred 80, content-sized, margin 2; margins
        // shrink to 1 and 0 before the panel ever overflows.
        let w = if natural <= width.saturating_sub(4) {
            MODAL_MAX_W.min(natural).min(width.saturating_sub(4))
        } else if natural <= width.saturating_sub(2) {
            MODAL_MAX_W.min(natural).min(width.saturating_sub(2))
        } else {
            MODAL_MAX_W.min(natural).min(width)
        };
        let value_w = w.saturating_sub(2 + MODAL_LABEL_W).max(1);
        let content_h = build_lines(sections, value_w).len() as u16 + 2;
        // Height: margin 2 on both sides always; content taller than
        // that scrolls instead of eating into the margins.
        let h = content_h.min(height.saturating_sub(4));
        (w, h)
    };

    let value_w = w.saturating_sub(2 + MODAL_LABEL_W).max(1);
    let lines = build_lines(sections, value_w);
    let body_h = h.saturating_sub(2) as usize;
    let scrollable = lines.len() > body_h;
    let max_scroll = lines.len().saturating_sub(body_h);
    ModalContent {
        scrollable,
        scroll: scroll.min(max_scroll),
        w,
        h,
        full,
        lines,
    }
}

/// Wrap the sections into styled lines: section titles accent-bold,
/// labels muted in a fixed column, values wrapping, never truncating.
fn build_lines(sections: &[ModalSection], value_w: u16) -> Vec<ModalLine> {
    let value_w = value_w as usize;
    let mut lines = Vec::new();
    for (si, section) in sections.iter().enumerate() {
        if si > 0 {
            lines.push(ModalLine::default());
        }
        lines.push(ModalLine {
            spans: vec![ModalSpan {
                text: format!(" {} ", section.title),
                fg: ACCENT,
                bold: true,
            }],
        });
        for row in &section.rows {
            for (j, chunk) in wrap(&row.value, value_w).into_iter().enumerate() {
                let value = ModalSpan {
                    text: chunk,
                    fg: row.fg,
                    bold: row.bold,
                };
                if j == 0 {
                    lines.push(ModalLine {
                        spans: vec![
                            ModalSpan {
                                text: format!(
                                    "{:<width$} ",
                                    row.label,
                                    width = MODAL_LABEL_W as usize - 1
                                ),
                                fg: MUTED,
                                bold: false,
                            },
                            value,
                        ],
                    });
                } else {
                    // Wrapped continuation under the value column.
                    lines.push(ModalLine {
                        spans: vec![
                            ModalSpan {
                                text: " ".repeat(MODAL_LABEL_W as usize),
                                fg: MUTED,
                                bold: false,
                            },
                            value,
                        ],
                    });
                }
            }
        }
    }
    lines
}

/// Chunk `text` into runs of at most `width` characters.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= width {
        return vec![text.to_string()];
    }
    chars.chunks(width).map(|c| c.iter().collect()).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewModel {
    /// Header line as plain text.
    pub header_text: String,
    pub header: Vec<Cell>,
    pub distribution: Distribution,
    /// The distribution's measurement basis shown after the bar:
    /// "Observed KX configurations", or "Observed KX domains" in
    /// report mode.
    pub distribution_label: String,
    /// Report-mode counters panel; `None` in normal mode. When set,
    /// the table body is not rendered.
    pub report: Option<ReportPanel>,
    pub col_header: Vec<Cell>,
    /// All rows in sort order; `selected` marks the highlighted one.
    pub rows: Vec<RowView>,
    pub footer: Vec<Cell>,
    /// The modal's semantic content for the selected row, when open.
    pub modal: Option<Vec<ModalSection>>,
    /// The same modal laid out for the current viewport: wrapped
    /// lines, geometry and scroll state.
    pub modal_view: Option<ModalContent>,
    pub selected: Option<usize>,
    /// First visible row index.
    pub top: usize,
    pub visible: usize,
    pub total: usize,
    pub widths: Widths,
    pub too_narrow: Option<usize>,
}

/// Normalize a cipher suite for the table. TLS 1.3 suites stay
/// compact: `TLS_AES_128_GCM_SHA256` becomes `AES-128-GCM / SHA256`.
/// TLS 1.2 suites are `KX_AUTH_WITH_cipher_hash`: the key exchange is
/// redundant with the KX column and dropped, the authentication
/// algorithm moves into parentheses:
/// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` becomes
/// `AES-128-GCM / SHA256 (RSA)`. A bare `RSA_WITH_…` suite is static
/// RSA **key transport**, not authentication, and is marked
/// `(RSA-KX)` instead — the KX column shows no curve for those. The
/// detail view shows the complete suite as it appeared in the log.
pub fn short_cipher(raw: &str) -> String {
    if raw == "?" {
        return raw.to_string();
    }
    let name = raw.strip_prefix("TLS_").unwrap_or(raw);
    let split = ["SHA256", "SHA384", "SM3"]
        .iter()
        .find_map(|h| name.strip_suffix(&format!("_{h}")).map(|core| (core, *h)));
    let (core, hash) = match split {
        Some((core, hash)) => (core, hash),
        None => (name, ""),
    };

    // TLS 1.3 suites have no WITH: keep them compact.
    let Some((kx_auth, cipher)) = core.split_once("_WITH_") else {
        let pretty = dashes(core);
        let pretty = if pretty == "CHACHA20-POLY1305" {
            "ChaCha20-Poly1305"
        } else {
            &pretty
        };
        return with_hash(pretty, hash);
    };

    // TLS 1.2: the leading token(s) name the key exchange — redundant
    // with the KX column unless it is static RSA key transport.
    let curve_kx_prefixes = ["ECDHE_", "DHE_", "ECDH_", "DH_", "SRP_SHA_"];
    let had_curve_kx = curve_kx_prefixes.iter().any(|p| kx_auth.starts_with(p));
    let mut auth = kx_auth.to_string();
    for p in curve_kx_prefixes {
        if let Some(rest) = auth.strip_prefix(p) {
            auth = rest.to_string();
            break;
        }
    }
    let auth = dashes(&auth);
    let cipher = dashes(cipher);
    let cipher = if cipher == "CHACHA20-POLY1305" {
        "ChaCha20-Poly1305"
    } else {
        &cipher
    };

    let auth = if auth.is_empty() || auth == "anon" {
        String::new()
    } else if !had_curve_kx && auth == "RSA" {
        // No ECDHE/DHE in front: this RSA is the key exchange itself,
        // not a signature algorithm.
        "(RSA-KX)".to_string()
    } else {
        format!("({auth})")
    };

    let mut text = with_hash(cipher, hash);
    if !auth.is_empty() {
        text.push(' ');
        text.push_str(&auth);
    }
    text
}

fn dashes(text: &str) -> String {
    text.replace('_', "-")
}

fn with_hash(cipher: &str, hash: &str) -> String {
    if hash.is_empty() {
        cipher.to_string()
    } else {
        format!("{cipher} / {hash}")
    }
}

/// The cryptographic components of a cipher suite, parsed from the
/// raw identifier for the modal. `kx`/`auth` are `None` when the suite
/// does not carry them (TLS 1.3 suites negotiate both outside the
/// suite) — unavailable information is distinct from that.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CipherParts {
    pub kx: Option<String>,
    pub auth: Option<Auth>,
    pub cipher: String,
    pub hash: String,
}

/// Authentication as named by the suite, or none by design
/// (anonymous suites carry no authentication at all).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Auth {
    Named(String),
    Anonymous,
}

pub fn cipher_parts(raw: &str) -> CipherParts {
    let unknown = |cipher: &str, hash: &str| CipherParts {
        kx: None,
        auth: None,
        cipher: cipher.to_string(),
        hash: hash.to_string(),
    };
    if raw == "?" {
        return unknown("unknown", "unknown");
    }
    let name = raw.strip_prefix("TLS_").unwrap_or(raw);
    let split = ["SHA256", "SHA384", "SM3"]
        .iter()
        .find_map(|h| name.strip_suffix(&format!("_{h}")).map(|core| (core, *h)));
    let (core, hash) = match split {
        Some((core, hash)) => (core, hash),
        None => (name, "unknown"),
    };
    let pretty = |s: &str| {
        let d = s.replace('_', "-");
        if d == "CHACHA20-POLY1305" {
            "ChaCha20-Poly1305".to_string()
        } else {
            d
        }
    };
    let Some((kx_auth, cipher)) = core.split_once("_WITH_") else {
        // No WITH: a TLS 1.3 suite carries neither key exchange nor
        // authentication; the symmetric part and hash are known.
        return CipherParts {
            kx: None,
            auth: None,
            cipher: pretty(core),
            hash: hash.to_string(),
        };
    };

    // TLS 1.2: `KX_AUTH_WITH_…`. A bare RSA suite is RSA key
    // transport — the key exchange — and still authenticates with an
    // RSA certificate.
    const KX_PREFIXES: [&str; 5] = ["ECDHE", "DHE", "ECDH", "DH", "SRP_SHA"];
    let (kx, auth) = if kx_auth == "RSA" {
        (
            "RSA (key transport)".to_string(),
            Some(Auth::Named("RSA".to_string())),
        )
    } else {
        match KX_PREFIXES.iter().find_map(|p| {
            kx_auth
                .strip_prefix(&format!("{p}_"))
                .map(|rest| (*p, Some(rest)))
                .or((kx_auth == *p).then_some((*p, None)))
        }) {
            Some((p, rest)) => (
                p.to_string(),
                rest.map(|rest| match rest {
                    "anon" => Auth::Anonymous,
                    other => Auth::Named(pretty(other)),
                }),
            ),
            // Unknown breakdown (PSK, SRP, …): report the whole left
            // side as the suite's key material, authentication
            // unknown.
            None => (pretty(kx_auth), None),
        }
    };
    CipherParts {
        kx: Some(kx),
        auth,
        cipher: pretty(cipher),
        hash: hash.to_string(),
    }
}

/// Replace a domain with a plausible fake one for `b` masking. The
/// mapping is deterministic per domain: an FNV-1a hash of the name
/// seeds the faker, so a domain keeps the same fake name across
/// refreshes, sort orders and sessions. Nothing of the real name
/// (length, structure, TLD) survives. Fake names have 1-3 lorem
/// labels plus a random suffix.
pub fn masked_domain(domain: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in domain.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut rng = StdRng::seed_from_u64(hash);
    let labels = rng.random_range(1..=3usize);
    let mut parts: Vec<String> = (0..labels)
        .map(|_| Word().fake_with_rng(&mut rng))
        .collect();
    parts.push(DomainSuffix().fake_with_rng(&mut rng));
    parts.join(".")
}

/// Cut DOMAIN and CIPHER to their column with a `...` suffix.
pub fn cut(text: &str, width: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= width {
        return text.to_string();
    }
    if width > 3 {
        let mut cut: String = chars[..width - 3].iter().collect();
        cut.push_str("...");
        cut
    } else {
        chars[..width].iter().collect()
    }
}

/// Unix seconds in local time as `HH:MM` (used for the next save).
pub fn format_clock(ts: f64) -> String {
    let secs = ts.floor();
    if !secs.is_finite() {
        return "?".to_string();
    }
    match chrono::Local.timestamp_opt(secs as i64, 0).single() {
        Some(time) => time.format("%H:%M").to_string(),
        None => "?".to_string(),
    }
}

/// Unix seconds, floored to the second, in local time as `HH:MM:SS`.
pub fn format_ts(ts: f64) -> String {
    let secs = ts.floor();
    if !secs.is_finite() {
        return "?".to_string();
    }
    match chrono::Local.timestamp_opt(secs as i64, 0).single() {
        Some(time) => time.format("%H:%M:%S").to_string(),
        None => "?".to_string(),
    }
}
