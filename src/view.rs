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
    pub cells: Vec<Cell>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Widths {
    pub indicator: usize,
    pub domain: usize,
    pub tls: usize,
    pub kx: usize,
    pub cipher: usize,
    pub conns: usize,
    pub last_seen: usize,
    /// Set when the terminal cannot fit DOMAIN and CIPHER at 6 columns
    /// each; the value is the minimum terminal width.
    pub too_narrow: Option<usize>,
}

/// Column widths from the terminal width and the longest KX label.
/// DOMAIN is the dominant column, TLS/KX/CONNS/LAST SEEN stay compact,
/// CIPHER adapts. One character of padding at each screen edge; the
/// last terminal column is reserved for the scrollbar rail.
pub fn widths(term: usize, longest_kx: usize) -> Widths {
    let indicator = 1;
    let tls = 4;
    let conns = 6;
    // The LAST SEEN header carries the sort arrow ("LAST SEEN ↓",
    // eleven characters), so the column is eleven wide and the
    // `HH:MM:SS` values never collide with the rail.
    let last_seen = 11;
    let kx = 16.max(longest_kx);
    let fixed = indicator + tls + conns + last_seen + kx;
    let gaps = 12; // six two-space gaps between the seven columns
    let edges = 2;
    let rail = 1;
    let spare = term.saturating_sub(fixed + gaps + edges + rail);
    let domain = spare * 60 / 100;
    let cipher = spare.saturating_sub(domain);
    let too_narrow = if domain < 6 || cipher < 6 {
        Some(fixed + gaps + edges + rail + 12)
    } else {
        None
    };
    Widths {
        indicator,
        domain,
        tls,
        kx,
        cipher,
        conns,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewModel {
    /// Header line as plain text.
    pub header_text: String,
    pub header: Vec<Cell>,
    pub distribution: Distribution,
    pub col_header: Vec<Cell>,
    /// All rows in sort order; `selected` marks the highlighted one.
    pub rows: Vec<RowView>,
    pub footer: Vec<Cell>,
    /// Full, untruncated values of the selected row, when open.
    pub detail: Option<Vec<Cell>>,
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
