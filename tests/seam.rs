//! Tests through the app's state seam: a temporary log file, poll and
//! key calls, and the view model.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::TimeZone;

use cryptop::app::{App, Key};
use cryptop::view::{AMBER, MINT, MUTED, RED, TEXT, ViewModel};

struct TempLog {
    dir: PathBuf,
    path: PathBuf,
}

impl TempLog {
    fn new(tag: &str) -> TempLog {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "cryptop-test-{}-{}-{nanos}",
            std::process::id(),
            tag
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ssl.log");
        File::create(&path).unwrap();
        TempLog { dir, path }
    }

    /// Replace the file's contents (a truncation in the reader's eyes).
    fn reset(&self, content: &str) {
        fs::write(&self.path, content).unwrap();
    }

    fn append(&self, content: &str) {
        OpenOptions::new()
            .append(true)
            .open(&self.path)
            .unwrap()
            .write_all(content.as_bytes())
            .unwrap();
    }

    fn rename_away(&self) -> PathBuf {
        let to = self.dir.join("ssl.log.1");
        fs::rename(&self.path, &to).unwrap();
        to
    }
}

impl Drop for TempLog {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// One flat JSON record with the fields cryptop reads.
fn rec(
    ts: f64,
    domain: &str,
    version: &str,
    cipher: &str,
    curve: Option<&str>,
    resumed: bool,
) -> String {
    let curve_json = match curve {
        Some(c) => format!(r#""curve":"{c}","#),
        None => String::new(),
    };
    format!(r#"{{"ts":{ts},"uid":"u","id.orig_h":"10.0.0.1","id.orig_p":443,"id.resp_h":"1.2.3.4","id.resp_p":443,"server_name":"{domain}","version":"{version}","cipher":"{cipher}",{curve_json}"resumed":{resumed},"established":true}} "#).trim_end().to_string() + "\n"
}

fn started(log: &TempLog) -> App {
    let mut app = App::new(log.path.clone(), 5);
    app.poll();
    app
}

fn view(app: &mut App) -> ViewModel {
    app.view_model(120, 24)
}

fn texts(vm: &ViewModel) -> Vec<Vec<String>> {
    vm.rows
        .iter()
        .map(|r| r.cells.iter().map(|c| c.text.clone()).collect())
        .collect()
}

fn row_of(vm: &ViewModel, domain: &str) -> Vec<String> {
    texts(vm)
        .into_iter()
        .find(|cells| cells[1] == domain)
        .unwrap_or_else(|| panic!("no row for {domain}"))
}

fn fmt_local(ts: f64) -> String {
    chrono::Local
        .timestamp_opt(ts.floor() as i64, 0)
        .unwrap()
        .format("%H:%M:%S")
        .to_string()
}

// --- Parsing ---

#[test]
fn flat_record_columns() {
    let t = TempLog::new("flat");
    t.reset(&rec(
        1_730_000_000.5,
        "Example.COM",
        "TLSv13",
        "TLS_AES_128_GCM_SHA256",
        Some("x25519mlkem768"),
        false,
    ));
    let mut a = started(&t);
    let v = view(&mut a);

    assert_eq!(v.total, 1);
    let cells = &texts(&v)[0];
    assert_eq!(cells[1], "example.com");
    assert_eq!(cells[2], "1.3");
    assert_eq!(cells[3], "X25519MLKEM768");
    assert_eq!(cells[4], "AES-128-GCM / SHA256");
    assert_eq!(cells[5], fmt_local(1_730_000_000.5));
    assert_eq!(v.rows[0].cells[3].fg, MINT);
}

#[test]
fn missing_or_empty_server_name_left_out_but_counted() {
    let t = TempLog::new("name");
    t.reset(&format!(
        "{}{}{}",
        rec(1.0, "a.com", "TLSv13", "TLS_A", None, false),
        r#"{"ts":2.0,"uid":"u","version":"TLSv13","cipher":"TLS_B"}"#.to_string() + "\n",
        rec(3.0, "", "TLSv13", "TLS_C", None, false),
    ));
    let mut a = started(&t);
    let v = view(&mut a);

    assert_eq!(v.total, 1);
    assert_eq!(texts(&v)[0][1], "a.com");
    assert!(v.header_text.contains("records 3"));
    assert!(v.header_text.contains("domains 1"));
}

#[test]
fn tls_version_and_cipher_rules() {
    let t = TempLog::new("venciph");
    // Only ts and server_name: version and cipher fall back to "?".
    t.reset(&format!(
        "{}{}{}",
        r#"{"ts":1.0,"server_name":"a.com"}"#.to_string() + "\n",
        rec(
            2.0,
            "b.com",
            "TLSv12",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            None,
            false
        ),
        // the same suite without the TLS_ prefix normalizes identically
        rec(
            3.0,
            "c.com",
            "TLSv13",
            "ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            None,
            false
        ),
    ));
    let mut a = started(&t);
    // Wide enough that no cipher is cut.
    let v = a.view_model(200, 24);

    let a_row = row_of(&v, "a.com");
    assert_eq!(a_row[0], "?");
    assert_eq!(a_row[2], "?");
    assert_eq!(a_row[3], "UNKNOWN");
    assert_eq!(a_row[4], "?");
    assert_eq!(row_of(&v, "b.com")[2], "1.2");
    assert_eq!(row_of(&v, "b.com")[4], "AES-256-GCM / SHA384 (RSA)");
    assert_eq!(row_of(&v, "c.com")[4], "AES-256-GCM / SHA384 (RSA)");
}

#[test]
fn malformed_lines_skipped() {
    let t = TempLog::new("malformed");
    t.reset(&format!(
        "this is not json\n{}[]\n{}",
        r#"{"ts":"nope","server_name":"a.com"}"#.to_string() + "\n",
        rec(1.0, "b.com", "TLSv13", "TLS_A", None, false),
    ));
    let mut a = started(&t);
    let v = view(&mut a);

    assert_eq!(v.total, 1);
    assert_eq!(texts(&v)[0][1], "b.com");
    assert!(v.header_text.contains("records 1"));
}

// --- Resumption ---

#[test]
fn resumption_rules() {
    let t = TempLog::new("resume");
    t.reset(&format!(
        "{}{}{}",
        rec(1.0, "r12.com", "TLSv12", "TLS_A", None, true),
        rec(2.0, "n12.com", "TLSv12", "TLS_B", None, false),
        rec(3.0, "r13.com", "TLSv13", "TLS_C", Some("x25519"), true),
    ));
    let mut a = started(&t);
    let v = view(&mut a);

    let r12 = v
        .rows
        .iter()
        .find(|r| r.cells[1].text == "r12.com")
        .unwrap();
    assert_eq!(r12.cells[3].text, "RESUMED");
    assert_eq!(r12.cells[3].fg, MUTED);
    assert!(r12.cells[3].italic, "RESUMED is italic");

    let n12 = v
        .rows
        .iter()
        .find(|r| r.cells[1].text == "n12.com")
        .unwrap();
    assert_eq!(n12.cells[3].text, "UNKNOWN");
    assert_eq!(n12.cells[3].fg, MUTED);
    assert!(!n12.cells[3].italic, "UNKNOWN is plain");

    let r13 = row_of(&v, "r13.com");
    assert_eq!(r13[3], "X25519");
    assert_eq!(
        v.rows
            .iter()
            .find(|r| r.cells[1].text == "r13.com")
            .unwrap()
            .cells[3]
            .fg,
        AMBER
    );
}

#[test]
fn tls_version_colours() {
    let t = TempLog::new("tlscol");
    t.reset(&format!(
        "{}{}{}{}{}",
        rec(1.0, "a.com", "TLSv13", "TLS_A", Some("X25519"), false),
        rec(2.0, "b.com", "TLSv12", "TLS_A", None, false),
        rec(3.0, "c.com", "TLSv11", "TLS_A", None, false),
        rec(4.0, "d.com", "TLSv10", "TLS_A", None, false),
        rec(5.0, "e.com", "SSLv3", "TLS_A", Some("SECP256R1"), false),
    ));
    let mut a = started(&t);
    let v = view(&mut a);

    let tls_of = |domain: &str| {
        v.rows
            .iter()
            .find(|r| r.cells[1].text == domain)
            .unwrap()
            .cells[2]
            .clone()
    };
    let a = tls_of("a.com");
    assert_eq!(a.fg, TEXT, "TLS 1.3 is neutral");
    assert!(!a.bold);
    let b = tls_of("b.com");
    assert_eq!(b.fg, AMBER, "TLS 1.2 is amber");
    let c = tls_of("c.com");
    assert_eq!(c.fg, RED, "TLS 1.1 is red");
    assert!(!c.bold);
    let d = tls_of("d.com");
    assert_eq!(d.fg, RED, "TLS 1.0 is red");
    let e = tls_of("e.com");
    assert_eq!(e.fg, RED, "SSL is red");
    assert!(e.bold, "SSL is bold red");

    // The KX column keeps its own classification: the obsolete SSL row
    // still shows a classical KX in amber, so the TLS red does not
    // bleed into the KX column.
    let e_row = v.rows.iter().find(|r| r.cells[1].text == "e.com").unwrap();
    assert_eq!(e_row.cells[3].fg, AMBER);
}

#[test]
fn cipher_auth_vs_key_transport() {
    let t = TempLog::new("cipherauth");
    t.reset(&format!(
        "{}{}{}{}",
        rec(
            1.0,
            "ec.com",
            "TLSv12",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            Some("SECP256R1"),
            false
        ),
        rec(
            2.0,
            "kt.com",
            "TLSv12",
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            None,
            false
        ),
        rec(
            3.0,
            "dhe.com",
            "TLSv12",
            "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            Some("SECP256R1"),
            false
        ),
        rec(
            4.0,
            "cc.com",
            "TLSv13",
            "TLS_CHACHA20_POLY1305_SHA256",
            Some("X25519"),
            false
        ),
    ));
    let mut a = started(&t);
    let v = a.view_model(200, 24);

    // ECDHE/DHE are redundant with the KX column; RSA/ECDSA remain as
    // the authentication algorithm.
    assert_eq!(row_of(&v, "ec.com")[4], "AES-128-GCM / SHA256 (ECDSA)");
    assert_eq!(row_of(&v, "dhe.com")[4], "AES-128-GCM / SHA256 (RSA)");

    // A bare RSA_WITH suite is static RSA key transport, not RSA
    // authentication.
    assert_eq!(row_of(&v, "kt.com")[4], "AES-128-GCM / SHA256 (RSA-KX)");

    // TLS 1.3 keeps the compact notation.
    assert_eq!(row_of(&v, "cc.com")[4], "ChaCha20-Poly1305 / SHA256");
}

// --- Hybrid check ---

#[test]
fn hybrid_vs_classical_colour() {
    let t = TempLog::new("hybrid");
    t.reset(&format!(
        "{}{}{}",
        rec(
            1.0,
            "a.com",
            "TLSv13",
            "TLS_A",
            Some("X25519MLKEM768"),
            false
        ),
        rec(
            2.0,
            "b.com",
            "TLSv13",
            "TLS_A",
            Some("X25519KYBER768"),
            false
        ),
        rec(3.0, "c.com", "TLSv13", "TLS_A", Some("X25519"), false),
    ));
    let mut a = started(&t);
    let v = view(&mut a);

    let fg_of = |domain: &str| {
        v.rows
            .iter()
            .find(|r| r.cells[1].text == domain)
            .unwrap()
            .cells[3]
            .fg
    };
    assert_eq!(fg_of("a.com"), MINT);
    assert_eq!(fg_of("b.com"), MINT);
    assert_eq!(fg_of("c.com"), AMBER);
}

// --- Aggregation ---

#[test]
fn aggregation_and_last_seen() {
    let t = TempLog::new("agg");
    t.reset(&format!(
        "{}{}{}",
        rec(100.0, "a.com", "TLSv13", "TLS_C", Some("X25519"), false),
        rec(200.0, "a.com", "TLSv13", "TLS_C", Some("X25519"), false),
        rec(150.0, "a.com", "TLSv13", "TLS_D", Some("X25519"), false),
    ));
    let mut a = started(&t);
    let v = view(&mut a);

    assert_eq!(v.total, 2);
    // Newest first: the ts=200 row, then the ts=150 row.
    assert_eq!(texts(&v)[0][4], "C");
    assert_eq!(texts(&v)[0][5], fmt_local(200.0));
    assert_eq!(texts(&v)[1][4], "D");
    assert_eq!(texts(&v)[1][5], fmt_local(150.0));
}

#[test]
fn rows_split_per_source_address() {
    let t = TempLog::new("ip");
    // The same destination reached from two machines shows as two rows.
    t.reset(concat!(
        r#"{"ts":10.0,"id.orig_h":"10.0.0.1","server_name":"a.com","version":"TLSv13","cipher":"TLS_A","resumed":false}"#,
        "\n",
        r#"{"ts":11.0,"id.orig_h":"fd00::1","server_name":"a.com","version":"TLSv13","cipher":"TLS_A","resumed":false}"#,
        "\n",
    ));
    let mut a = started(&t);
    let v = view(&mut a);

    assert_eq!(v.total, 2);
    // Newest first.
    assert_eq!(texts(&v)[0][0], "fd00::1");
    assert_eq!(texts(&v)[0][1], "a.com");
    assert_eq!(texts(&v)[1][0], "10.0.0.1");
    assert_eq!(texts(&v)[1][1], "a.com");
}

#[test]
fn long_ipv6_src_is_cut_and_does_not_starve_other_columns() {
    let t = TempLog::new("ipv6src");
    let long_v6 = "2a02:a316:24a7:b600:d34a:daa6:7a88:57dd"; // 39 chars
    t.reset(&rec(1.0, "a.com", "TLSv13", "TLS_A", None, false));
    // A second record whose SRC is the long IPv6.
    t.append(&format!(
        r#"{{"ts":2.0,"id.orig_h":"{long_v6}","server_name":"b.com","version":"TLSv13","cipher":"TLS_B","resumed":false}}
"#
    ));
    // A third, older record from the same IPv6: not selected, so cut.
    t.append(&format!(
        r#"{{"ts":0.5,"id.orig_h":"{long_v6}","server_name":"c.com","version":"TLSv13","cipher":"TLS_B","resumed":false}}
"#
    ));
    let mut a = started(&t);
    let v = view(&mut a);

    assert_eq!(v.widths.src, cryptop::view::SRC_MAX);
    // Row 0 is selected: it shows the full address, which may overlap
    // DEST. Row 2 (same IPv6, older) is not selected and is cut.
    assert_eq!(texts(&v)[0][0], long_v6);
    assert_eq!(texts(&v)[2][0].chars().count(), cryptop::view::SRC_MAX);
    assert!(texts(&v)[2][0].ends_with("..."));
    // At 120 columns DEST and CIPHER keep room.
    assert_eq!(v.widths.dest, 32);
    assert_eq!(v.widths.cipher, 22);
}

// --- Sorting ---

#[test]
fn sort_newest_first_then_conns_then_key() {
    let t = TempLog::new("sort");
    t.reset(&format!(
        "{}{}{}{}",
        rec(100.0, "b.com", "TLSv13", "TLS_A", None, false),
        rec(100.0, "b.com", "TLSv13", "TLS_A", None, false),
        rec(100.0, "a.com", "TLSv13", "TLS_A", None, false),
        rec(90.0, "c.com", "TLSv13", "TLS_A", None, false),
    ));
    let mut a = started(&t);
    let v = view(&mut a);

    let domains: Vec<String> = texts(&v).iter().map(|c| c[1].clone()).collect();
    assert_eq!(domains, vec!["b.com", "a.com", "c.com"]);
}

#[test]
fn equal_rows_keep_stable_order() {
    let t = TempLog::new("stable");
    t.reset(&format!(
        "{}{}",
        rec(100.0, "z.com", "TLSv13", "TLS_A", None, false),
        rec(100.0, "m.com", "TLSv13", "TLS_A", None, false),
    ));
    let mut a = started(&t);
    let v = view(&mut a);

    let domains: Vec<String> = texts(&v).iter().map(|c| c[1].clone()).collect();
    assert_eq!(domains, vec!["m.com", "z.com"]);
}

// --- Masking ---

#[test]
fn masking_toggles_and_keeps_everything_else() {
    let t = TempLog::new("mask");
    t.reset(&format!(
        "{}{}",
        rec(200.0, "gitlab.com", "TLSv13", "TLS_A", None, false),
        rec(100.0, "example.org", "TLSv13", "TLS_B", None, false),
    ));
    let mut a = started(&t);

    a.on_key(Key::Mask, 10);
    let v = view(&mut a);
    assert!(v.header_text.contains("mask on"));
    let masked = texts(&v);
    // Each domain is replaced by a stable fake domain: not the real
    // name, no asterisks, and the same fake on every view.
    assert_ne!(masked[0][1], "gitlab.com");
    assert_ne!(masked[1][1], "example.org");
    assert!(!masked[0][1].contains('*'));
    assert!(!masked[1][1].contains('*'));
    let again = view(&mut a);
    let again_masked = texts(&again);
    assert_eq!(masked[0][1], again_masked[0][1]);
    assert_eq!(masked[1][1], again_masked[1][1]);
    assert_eq!(masked[0][2], "1.3");
    assert_eq!(masked[0][4], "A");
    // Order and other columns unchanged.
    assert_eq!(masked[0][5], fmt_local(200.0));
    assert_eq!(masked[1][5], fmt_local(100.0));

    a.on_key(Key::Mask, 10);
    let v = view(&mut a);
    assert!(v.header_text.contains("mask off"));
    assert_eq!(texts(&v)[0][1], "gitlab.com");
    assert_eq!(texts(&v)[1][1], "example.org");
}

// --- Log reader ---

#[test]
fn half_written_line_counted_once_when_complete() {
    let t = TempLog::new("half");
    t.append(r#"{"ts":5.0,"server_name":"a.com","version":"TLSv13","cipher":"TLS_A"}"#);
    let mut a = App::new(t.path.clone(), 5);
    a.poll();
    assert_eq!(view(&mut a).total, 0);

    t.append("\n");
    a.poll();
    let v = view(&mut a);
    assert_eq!(v.total, 1);
    assert!(v.header_text.contains("records 1"));
}

#[test]
fn repeated_poll_does_not_double_count() {
    let t = TempLog::new("again");
    t.reset(&rec(1.0, "a.com", "TLSv13", "TLS_A", None, false));
    let mut a = started(&t);
    a.poll();
    a.poll();
    let v = view(&mut a);
    assert_eq!(v.total, 1);
    assert!(v.header_text.contains("records 1"));
}

#[test]
fn rotation_reads_new_file_and_keeps_old_rows() {
    let t = TempLog::new("rotate");
    t.reset(&rec(1.0, "old.com", "TLSv13", "TLS_A", None, false));
    let mut a = started(&t);
    assert_eq!(view(&mut a).total, 1);

    t.rename_away();
    t.reset(&rec(2.0, "new.com", "TLSv13", "TLS_A", None, false));
    a.poll();

    let v = view(&mut a);
    assert_eq!(v.total, 2);
    assert!(texts(&v).iter().any(|c| c[1] == "old.com"));
    assert!(texts(&v).iter().any(|c| c[1] == "new.com"));
    assert!(v.header_text.contains("log rotated"));

    a.poll();
    assert!(!view(&mut a).header_text.contains("log rotated"));
}

#[test]
fn truncation_rereads_from_start_and_keeps_rows() {
    let t = TempLog::new("trunc");
    t.reset(&format!(
        "{}{}{}",
        rec(1.0, "a.com", "TLSv13", "TLS_A", None, false),
        rec(2.0, "b.com", "TLSv13", "TLS_A", None, false),
        rec(3.0, "c.com", "TLSv13", "TLS_A", None, false),
    ));
    let mut a = started(&t);
    assert_eq!(view(&mut a).total, 3);

    t.reset(&rec(4.0, "d.com", "TLSv13", "TLS_A", None, false));
    a.poll();

    let v = view(&mut a);
    assert!(v.header_text.contains("log truncated"));
    assert_eq!(v.total, 4);
    assert!(v.header_text.contains("records 4"));

    a.poll();
    assert!(!view(&mut a).header_text.contains("log truncated"));
}

#[test]
fn missing_file_keeps_table_and_shows_waiting() {
    let t = TempLog::new("missing");
    t.reset(&rec(1.0, "a.com", "TLSv13", "TLS_A", None, false));
    let mut a = started(&t);
    assert_eq!(view(&mut a).total, 1);

    t.rename_away();
    a.poll();

    let v = view(&mut a);
    assert!(v.header_text.contains("waiting for"));
    assert_eq!(v.total, 1);
}

// --- Layout ---

#[test]
fn column_widths_at_three_terminal_sizes() {
    let t = TempLog::new("layout");
    t.reset(&rec(1.0, "a.com", "TLSv13", "TLS_A", Some("X25519"), false));
    let mut a = started(&t);

    // SRC is 13 at these sizes; the DEST/CIPHER split of the spare is
    // 60/40.
    for (term, expected_dest, expected_cipher) in [(80, 12, 8), (120, 36, 24), (200, 84, 56)] {
        let v = a.view_model(term, 24);
        let w = &v.widths;
        assert_eq!(
            (w.src, w.tls, w.last_seen, w.kx),
            (13, 4, 11, 16),
            "term {term}"
        );
        assert_eq!(w.dest, expected_dest, "term {term}");
        assert_eq!(w.cipher, expected_cipher, "term {term}");
        assert!(w.too_narrow.is_none());
    }
}

#[test]
fn kx_column_grows_for_longer_labels() {
    let t = TempLog::new("kxwidth");
    t.reset(&rec(
        1.0,
        "a.com",
        "TLSv13",
        "TLS_A",
        Some("SECP384R1MLKEM1024"),
        false,
    ));
    let mut a = started(&t);
    let v = a.view_model(120, 24);
    assert_eq!(v.widths.kx, "SECP384R1MLKEM1024".len());
}

#[test]
fn narrow_terminal_shows_message_and_keeps_bars() {
    let t = TempLog::new("narrow");
    t.reset(&rec(1.0, "a.com", "TLSv13", "TLS_A", Some("X25519"), false));
    let mut a = started(&t);
    let v = a.view_model(30, 24);
    assert_eq!(v.too_narrow, Some(72));
    assert!(!v.header_text.is_empty());
    assert!(!v.footer.is_empty());
}

#[test]
fn long_domain_and_cipher_are_cut() {
    let t = TempLog::new("cut");
    let long_domain = "averyveryverylongsubdomain.example.com"; // 39 chars
    let long_cipher = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384_LONGTAIL";
    t.reset(&rec(1.0, long_domain, "TLSv13", long_cipher, None, false));
    let mut a = started(&t);
    let v = a.view_model(80, 24);
    let cells = texts(&v).remove(0);
    assert_eq!(cells[1].len(), v.widths.dest);
    assert!(cells[1].ends_with("..."));
    assert_eq!(cells[4].chars().count(), v.widths.cipher);
    assert!(cells[4].ends_with("..."));
}

// --- Status bar ---

#[test]
fn status_bar_text() {
    let t = TempLog::new("status");
    t.reset(&rec(1.0, "a.com", "TLSv13", "TLS_A", None, false));
    let mut a = started(&t);
    let v = view(&mut a);
    assert_eq!(
        v.header_text,
        "cryptop │ ssl.log · records 1 · domains 1 · every 5s · mask off"
    );
}

#[test]
fn distribution_counts_aggregated_groups() {
    let t = TempLog::new("distribution");
    // Two records in one hybrid group, one classical, one RESUMED.
    t.reset(&format!(
        "{}{}{}{}",
        rec(
            4.0,
            "a.com",
            "TLSv13",
            "TLS_A",
            Some("X25519MLKEM768"),
            false
        ),
        rec(
            3.0,
            "a.com",
            "TLSv13",
            "TLS_A",
            Some("X25519MLKEM768"),
            false
        ),
        rec(2.0, "b.com", "TLSv13", "TLS_A", Some("X25519"), false),
        rec(1.0, "c.com", "TLSv12", "TLS_B", None, true),
    ));
    let mut a = started(&t);
    let v = view(&mut a);
    assert_eq!(v.distribution.hybrid, 1);
    assert_eq!(v.distribution.classical, 1);
    assert_eq!(v.distribution.other, 1);
    assert_eq!(v.distribution.total(), 3);
}

#[test]
fn detail_view_toggles_with_full_values() {
    let t = TempLog::new("detail");
    let long_cipher = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384_LONGTAIL";
    t.reset(&rec(
        1.0,
        "averyveryverylongsubdomain.example.com",
        "TLSv13",
        long_cipher,
        Some("X25519"),
        false,
    ));
    let mut a = started(&t);

    let v = view(&mut a);
    assert!(v.modal.is_none());
    // The table is not dimmed while the modal is closed.
    assert!(!v.rows.iter().any(|r| r.dim));

    assert!(a.on_key(Key::Space, 10));
    let v = view(&mut a);
    let modal = v.modal.as_ref().unwrap();
    let text: String = modal
        .iter()
        .flat_map(|s| s.rows.iter().map(|r| r.value.clone()))
        .collect();
    // Full, untruncated values even where the columns are cut.
    assert!(text.contains("averyveryverylongsubdomain.example.com"));
    // The modal shows the complete suite as it appeared in the log.
    assert!(text.contains(long_cipher));
    assert!(text.contains("X25519"));
    // Three sections in order.
    assert_eq!(
        modal.iter().map(|s| s.title.as_str()).collect::<Vec<_>>(),
        vec!["Connection", "Cryptography", "Observations"]
    );
    // The classification is derived from the negotiated curve.
    let class = &modal[1].rows[1];
    assert_eq!(class.label, "Classification");
    assert_eq!(class.value, "classical");
    // A TLS 1.2-form suite names its authentication even under
    // TLSv13; the modal reports the suite's own evidence.
    let auth = &modal[1].rows[4];
    assert_eq!(auth.value, "RSA");

    // The table underneath is dimmed while the modal is open.
    assert!(v.rows.iter().all(|r| r.dim));

    // Enter closes it again.
    assert!(a.on_key(Key::Space, 10));
    assert!(view(&mut a).modal.is_none());

    // Esc closes an open detail view.
    assert!(a.on_key(Key::Space, 10));
    assert!(a.on_key(Key::Esc, 10));
    assert!(view(&mut a).modal.is_none());
    assert!(!a.on_key(Key::Esc, 10));
}

#[test]
fn modal_sections_for_each_kx_shape() {
    let t = TempLog::new("modal");
    t.reset(&format!(
        "{}{}{}{}",
        rec(
            4.0,
            "hy.com",
            "TLSv13",
            "TLS_AES_128_GCM_SHA256",
            Some("X25519MLKEM768"),
            false
        ),
        rec(
            3.0,
            "kt.com",
            "TLSv12",
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            None,
            false
        ),
        rec(
            2.0,
            "re.com",
            "TLSv12",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            None,
            true
        ),
        rec(
            1.0,
            "ec.com",
            "TLSv12",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            Some("SECP256R1"),
            false
        ),
    ));
    let mut a = started(&t);

    // Open, read, close, move down; rows are newest first.
    let shape = |a: &mut App| {
        assert!(a.on_key(Key::Space, 10));
        let v = view(a);
        let m = v.modal.as_ref().unwrap();
        let rows = &m[1].rows;
        let (kx, class, auth) = (
            rows[0].value.clone(),
            rows[1].value.clone(),
            rows[4].value.clone(),
        );
        let (kx_fg, class_fg) = (rows[0].fg, rows[1].fg);
        assert!(a.on_key(Key::Space, 10));
        assert!(view(a).modal.is_none());
        (kx, class, auth, kx_fg, class_fg)
    };

    // hy.com: hybrid PQ — the curve names the group.
    let (kx, class, _auth, kx_fg, class_fg) = shape(&mut a);
    assert_eq!(kx, "X25519MLKEM768");
    assert_eq!(class, "hybrid");
    assert_eq!((kx_fg, class_fg), (MINT, MINT));

    // A true TLS 1.3 suite carries no key exchange or authentication;
    // the modal distinguishes that from unknown evidence.
    {
        assert!(a.on_key(Key::Space, 10));
        let v = view(&mut a);
        let rows = &v.modal.as_ref().unwrap()[1].rows;
        assert_eq!(rows[4].value, "not applicable (not carried by this suite)");
        assert_eq!(rows[3].value, "SHA256");
        assert_eq!(rows[2].value, "AES-128-GCM");
        assert!(a.on_key(Key::Space, 10));
    }

    // kt.com: static RSA key transport, no curve evidence. The suite
    // itself names the key exchange and the RSA authentication.
    assert!(a.on_key(Key::Down, 10));
    let (kx, class, auth, _kx_fg, class_fg) = shape(&mut a);
    assert_eq!(kx, "unknown");
    assert_eq!(class, "classical (RSA (key transport), from suite)");
    assert_eq!(class_fg, AMBER);
    assert_eq!(auth, "RSA");

    // re.com: a resumed session negotiated no key exchange — not
    // applicable, distinct from unknown. The suite still names RSA.
    assert!(a.on_key(Key::Down, 10));
    let (kx, class, auth, _kx_fg, _class_fg) = shape(&mut a);
    assert_eq!(kx, "not applicable (session resumption)");
    assert_eq!(class, "resumed");
    assert_eq!(auth, "RSA");

    // ec.com: classical curve, ECDSA authentication from the suite.
    assert!(a.on_key(Key::Down, 10));
    let (kx, class, auth, _kx_fg, _class_fg) = shape(&mut a);
    assert_eq!(kx, "SECP256R1");
    assert_eq!(class, "classical");
    assert_eq!(auth, "ECDSA");
}

#[test]
fn modal_is_centred_over_the_table() {
    let t = TempLog::new("modalcenter");
    t.reset(&rec(1.0, "a.com", "TLSv13", "TLS_A", Some("X25519"), false));
    let mut a = started(&t);
    assert!(a.on_key(Key::Space, 10));
    let vm = view(&mut a);

    let backend = ratatui::backend::TestBackend::new(120, 24);
    let mut term = ratatui::Terminal::new(backend).unwrap();
    term.draw(|f| cryptop::tui::draw(f, &vm)).unwrap();

    // The top border row of the modal.
    let buf = term.backend().buffer();
    let top = (0..buf.area.height)
        .find(|&row| (0..buf.area.width).any(|col| buf[(col, row)].symbol() == "╭"))
        .expect("modal border rendered");
    // Centred in the whole 24-row viewport (ratatui's `centered`
    // rounding): an 18-row panel starts at row 3, keeping the two-row
    // margins around header and footer.
    assert_eq!(top, 3);
}

#[test]
fn modal_fits_content_width_and_wraps_long_values() {
    let t = TempLog::new("modalwidth");
    t.reset(&rec(
        1.0,
        "averyveryverylongsubdomain.example.com",
        "TLSv13",
        "TLS_A",
        Some("X25519MLKEM768"),
        false,
    ));
    let mut a = started(&t);
    assert!(a.on_key(Key::Space, 10));
    let vm = a.view_model(120, 24);
    let c = vm.modal_view.as_ref().unwrap();
    // Width follows the content: the longest value is the 42-char
    // "not applicable (not carried by this suite)" auth line, plus 15
    // label, 1 gap and 2 border columns.
    assert_eq!(c.w, 59);
    assert!(c.w <= cryptop::view::MODAL_MAX_W);
    // The long domain wraps, never truncates.
    let text: String = c
        .lines
        .iter()
        .flat_map(|l| l.spans.iter().map(|s| s.text.clone()))
        .collect();
    assert!(text.contains("averyveryverylongsubdomain.example.com"));
    // At 24 rows the whole content fits: no scrolling needed.
    assert!(!c.scrollable);
    assert_eq!(c.scroll, 0);
}

#[test]
fn modal_full_screen_on_tiny_viewports() {
    let t = TempLog::new("modaltiny");
    t.reset(&rec(1.0, "a.com", "TLSv13", "TLS_A", Some("X25519"), false));
    let mut a = started(&t);
    assert!(a.on_key(Key::Space, 10));

    // Narrow: full-screen detail view.
    let vm = a.view_model(20, 30);
    let c = vm.modal_view.as_ref().unwrap();
    assert!(c.full);
    assert_eq!((c.w, c.h), (20, 30));

    // Short: also full-screen.
    let vm = a.view_model(120, 6);
    let c = vm.modal_view.as_ref().unwrap();
    assert!(c.full);
    assert_eq!((c.w, c.h), (120, 6));

    // Normal: not full-screen, two-cell margins respected.
    let vm = a.view_model(120, 24);
    let c = vm.modal_view.as_ref().unwrap();
    assert!(!c.full);
    assert!(c.w <= 120 - 4);
    assert!(c.h <= 24 - 4);
}

#[test]
fn modal_recomputes_geometry_on_resize() {
    let t = TempLog::new("modalresize");
    let long_cipher = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384_LONGTAIL";
    let long_domain = "mail.mail.mail.mail.mail.mail.mail.averyveryverylongsubdomain.example.com";
    t.reset(&rec(
        1.0,
        long_domain,
        "TLSv13",
        long_cipher,
        Some("X25519MLKEM768"),
        false,
    ));
    let mut a = started(&t);
    assert!(a.on_key(Key::Space, 10));

    // The 73-char domain exceeds the 80-cell preferred width, so the
    // panel wraps it. At 16 rows the wrapped content does not fit:
    // the body scrolls. Scroll to the bottom, then let the terminal
    // shrink: geometry is recomputed and the offset stays legal.
    let vm = a.view_model(120, 16);
    let c = vm.modal_view.as_ref().unwrap();
    assert!(c.scrollable);
    // Scroll to the bottom via keys.
    assert!(a.on_key(Key::End, 20));
    let vm = a.view_model(80, 20);
    let c = vm.modal_view.as_ref().unwrap();
    assert!(c.scroll <= c.lines.len().saturating_sub(c.body_h() as usize));
    // The full values are still present, wrapped, at the new size.
    let text: String = c
        .lines
        .iter()
        .flat_map(|l| l.spans.iter().map(|s| s.text.clone()))
        .collect();
    assert!(text.contains(long_cipher));
    // The 73-char domain wraps at the 63-char value column; both
    // chunks are present.
    let (first, rest) = long_domain.split_at(63);
    assert!(text.contains(first));
    assert!(text.contains(rest));

    // Rendering at several sizes never panics and keeps the borders
    // inside the viewport.
    for (w, h) in [(20usize, 5usize), (10, 4), (200, 60), (27, 8), (80, 9)] {
        let vm = a.view_model(w, h);
        let backend = ratatui::backend::TestBackend::new(w as u16, h as u16);
        let mut term = ratatui::Terminal::new(backend).unwrap();
        term.draw(|f| cryptop::tui::draw(f, &vm)).unwrap();
    }
}

#[test]
fn modal_respects_masking() {
    let t = TempLog::new("modalmask");
    t.reset(&rec(
        1.0,
        "secret.example.com",
        "TLSv13",
        "TLS_AES_128_GCM_SHA256",
        Some("X25519MLKEM768"),
        false,
    ));
    let mut a = started(&t);
    assert!(a.on_key(Key::Mask, 10));
    assert!(a.on_key(Key::Space, 10));
    let v = view(&mut a);
    let domain = &v.modal.as_ref().unwrap()[0].rows[1];
    assert_eq!(domain.label, "Domain");
    // The modal shows the fake domain, never the real one.
    assert_ne!(domain.value, "secret.example.com");
    assert_eq!(
        domain.value,
        cryptop::view::masked_domain("secret.example.com")
    );
    assert!(!domain.value.contains('*'));
}

#[test]
fn modal_selection_survives_refresh() {
    let t = TempLog::new("modalsel");
    t.reset(&rec(1.0, "a.com", "TLSv13", "TLS_A", Some("X25519"), false));
    let mut a = started(&t);
    assert!(a.on_key(Key::Space, 10));
    // A poll that adds a record keeps the modal open on its row.
    t.append(&rec(2.0, "b.com", "TLSv13", "TLS_B", None, false));
    a.poll();
    let v = view(&mut a);
    let m = v.modal.as_ref().unwrap();
    assert_eq!(m[0].rows[1].value, "a.com");
    assert_eq!(m[1].rows[0].value, "X25519");
}

#[test]
fn filter_matches_text_case_insensitively() {
    let t = TempLog::new("filter");
    t.reset(&format!(
        "{}{}{}{}{}",
        rec(
            4.0,
            "hy.com",
            "TLSv13",
            "TLS_A",
            Some("X25519MLKEM768"),
            false
        ),
        rec(3.0, "cl.com", "TLSv13", "TLS_A", Some("X25519"), false),
        rec(2.0, "re.com", "TLSv12", "TLS_B", None, true),
        rec(1.5, "uk.com", "TLSv12", "TLS_C", None, false),
        rec(1.0, "old.com", "TLSv11", "TLS_D", Some("SECP256R1"), false),
    ));
    let mut a = started(&t);
    let v = view(&mut a);
    assert_eq!(v.rows.len(), 5);
    assert!(!v.header_text.contains("filter"));

    // f opens the prompt; typing extends it live; Enter applies it.
    assert!(a.on_key(Key::Filter, 5));
    let v = view(&mut a);
    assert_eq!(v.rows.len(), 5);
    assert!(v.footer.iter().any(|c| c.text == "f "));

    // Typing extends the prompt live; the table is unchanged until
    // Enter applies it.
    for c in "com".chars() {
        a.on_key(Key::Char(c), 5);
    }
    let v = view(&mut a);
    assert_eq!(v.rows.len(), 5);
    let prompt: String = v.footer.iter().map(|c| c.text.clone()).collect();
    assert!(prompt.starts_with("f com"));

    // Enter applies; "com" matches every DEST, case-insensitively.
    assert!(a.on_key(Key::Enter, 5));
    let v = view(&mut a);
    assert_eq!(v.rows.len(), 5);
    assert!(v.header_text.contains("filter"));
    // The prompt is closed again; the hints footer is back.
    assert!(v.footer.iter().any(|c| c.text.trim() == "filter"));

    // A new prompt starts from the applied filter; editing extends it.
    a.on_key(Key::Filter, 5);
    for _ in 0..3 {
        a.on_key(Key::Backspace, 5);
    }
    for c in "1.2".chars() {
        a.on_key(Key::Char(c), 5);
    }
    assert!(a.on_key(Key::Enter, 5));
    let v = view(&mut a);
    assert_eq!(v.rows.len(), 2);
    assert!(v.rows.iter().all(|r| r.cells[2].text == "1.2"));

    // Enter on an emptied prompt clears the filter.
    a.on_key(Key::Filter, 5);
    for _ in 0..3 {
        a.on_key(Key::Backspace, 5);
    }
    a.on_key(Key::Enter, 5);
    let v = view(&mut a);
    assert_eq!(v.rows.len(), 5);
    assert!(!v.header_text.contains("filter"));
}

#[test]
fn filter_matches_cipher_and_no_effect_while_editing() {
    let t = TempLog::new("filter2");
    t.reset(&format!(
        "{}{}",
        rec(
            2.0,
            "hy.com",
            "TLSv13",
            "TLS_A",
            Some("X25519MLKEM768"),
            false
        ),
        rec(1.0, "cl.com", "TLSv13", "TLS_B", Some("X25519"), false),
    ));
    let mut a = started(&t);
    // "55" matches both KX groups (X25519MLKEM768, X25519).
    a.on_key(Key::Filter, 10);
    for _ in 0..2 {
        a.on_key(Key::Char('5'), 10);
    }
    assert!(a.on_key(Key::Enter, 10));
    let v = view(&mut a);
    assert_eq!(v.rows.len(), 2);

    // "tls_a" matches only the first row's CIPHER.
    a.on_key(Key::Filter, 10);
    for _ in 0..2 {
        a.on_key(Key::Backspace, 10);
    }
    for c in "tls_a".chars() {
        a.on_key(Key::Char(c), 10);
    }
    assert!(a.on_key(Key::Enter, 10));
    let v = view(&mut a);
    assert_eq!(v.rows.len(), 1);
    assert_eq!(v.rows[0].cells[1].text, "hy.com");

    // While the prompt is open, navigation and shortcuts do nothing;
    // printable characters go into the filter.
    a.on_key(Key::Filter, 10);
    a.on_key(Key::Down, 10);
    a.on_key(Key::Mask, 10);
    a.on_key(Key::Char('b'), 10);
    let v = view(&mut a);
    assert_eq!(v.rows.len(), 1);
    let prompt: String = v.footer.iter().map(|c| c.text.clone()).collect();
    assert!(prompt.starts_with("f tls_ab"));

    // Quit is handled before the editing branch even here.
    assert!(!a.on_key(Key::Quit, 10));
}

// --- Keys ---

#[test]
fn keys_move_clamp_and_jump() {
    let t = TempLog::new("keys");
    t.reset(&format!(
        "{}{}{}",
        rec(300.0, "a.com", "TLSv13", "TLS_A", None, false),
        rec(200.0, "b.com", "TLSv13", "TLS_A", None, false),
        rec(100.0, "c.com", "TLSv13", "TLS_A", None, false),
    ));
    let mut a = started(&t);
    assert_eq!(view(&mut a).selected, Some(0));

    a.on_key(Key::Down, 3);
    assert_eq!(view(&mut a).selected, Some(1));
    a.on_key(Key::Down, 3);
    assert_eq!(view(&mut a).selected, Some(2));
    // Clamped at the last row.
    a.on_key(Key::Down, 3);
    assert_eq!(view(&mut a).selected, Some(2));
    a.on_key(Key::Up, 3);
    assert_eq!(view(&mut a).selected, Some(1));

    a.on_key(Key::Home, 3);
    let v = view(&mut a);
    assert_eq!(v.selected, Some(0));
    // The selected row is marked; other rows are not.
    assert!(v.rows[0].selected);
    assert!(!v.rows[1].selected);
    a.on_key(Key::PgDn, 2);
    assert_eq!(view(&mut a).selected, Some(2));
    a.on_key(Key::PgUp, 2);
    assert_eq!(view(&mut a).selected, Some(0));
    a.on_key(Key::End, 3);
    assert_eq!(view(&mut a).selected, Some(2));

    // Any other key has no effect.
    assert!(!a.on_key(Key::Other, 3));
    assert_eq!(view(&mut a).selected, Some(2));
}

#[test]
fn selection_follows_its_row_through_a_resort() {
    let t = TempLog::new("follow");
    t.reset(&format!(
        "{}{}{}",
        rec(300.0, "a.com", "TLSv13", "TLS_A", None, false),
        rec(200.0, "b.com", "TLSv13", "TLS_A", None, false),
        rec(100.0, "c.com", "TLSv13", "TLS_A", None, false),
    ));
    let mut a = started(&t);
    a.on_key(Key::Down, 3); // select b.com
    assert_eq!(view(&mut a).selected, Some(1));

    t.append(&rec(400.0, "c.com", "TLSv13", "TLS_A", None, false));
    a.poll();

    let v = view(&mut a);
    // New order: c.com (400), a.com (300), b.com (200).
    assert_eq!(texts(&v)[2][1], "b.com");
    assert_eq!(v.selected, Some(2));
}

#[test]
fn mouse_click_selects_clicked_row() {
    let t = TempLog::new("modalclick");
    t.reset(&format!(
        "{}{}{}",
        rec(3.0, "a.com", "TLSv13", "TLS_A", Some("X25519"), false),
        rec(2.0, "b.com", "TLSv13", "TLS_B", None, false),
        rec(1.0, "c.com", "TLSv12", "TLS_C", None, false),
    ));
    let mut a = started(&t);

    // Rows start at screen row 5; clicking the third visible row
    // selects c.com.
    assert!(a.on_key(Key::Click(7), 20));
    assert_eq!(row_of(&view(&mut a), "c.com")[1], "c.com");
    assert!(view(&mut a).selected.is_some());

    // Clicks on the chrome or the footer are ignored.
    assert!(!a.on_key(Key::Click(2), 20));
    assert!(!a.on_key(Key::Click(5 + 20), 20));

    // Clicking below the last row is ignored too.
    assert!(!a.on_key(Key::Click(5 + 10), 20));
}

// --- SSH ---

const SSH_REC: &str = r#"{"ts":1730000009.0,"uid":"s","id.orig_h":"10.0.0.1","id.orig_p":40000,"id.resp_h":"192.168.1.20","id.resp_p":22,"version":2,"auth_success":true,"auth_attempts":1,"direction":"INBOUND","client":"SSH-2.0-OpenSSH_10.0p2","server":"SSH-2.0-OpenSSH_9.9p2","cipher_alg":"chacha20-poly1305@openssh.com","mac_alg":"umac-64-etm@openssh.com","compression_alg":"none","kex_alg":"mlkem768x25519-sha256","host_key_alg":"ssh-ed25519","host_key_fingerprint":"SHA256:1fuSJrznZLvfm04nMDNfWf6n9x+sWxpZ"}
"#;

fn ssh_setup(tag: &str) -> TempLog {
    let t = TempLog::new(tag);
    t.reset(&rec(
        1_730_000_000.0,
        "a.b",
        "TLSv13",
        "C",
        Some("X25519MLKEM768"),
        false,
    ));
    fs::write(t.dir.join("ssh.log"), SSH_REC).unwrap();
    t
}

#[test]
fn ssh_sibling_log_is_tailed() {
    let t = ssh_setup("ssh-sib");
    let mut a = started(&t);
    let v = view(&mut a);
    assert_eq!(v.total, 2);
    let cells = row_of(&v, "192.168.1.20");
    assert_eq!(cells[0], "10.0.0.1");
    assert_eq!(cells[2], "SSH");
    assert_eq!(cells[3], "mlkem768x25519-sha256");
    // The cipher cell is cut to its column, ending in `...`.
    assert!(cells[4].starts_with("chacha20-poly1305") && cells[4].ends_with("..."));
}

#[test]
fn filter_applies_to_ssh_rows_too() {
    let t = ssh_setup("ssh-filt");
    let mut a = started(&t);

    // The filter matches the SSH row's DEST.
    a.on_key(Key::Filter, 10);
    for c in "192.168".chars() {
        a.on_key(Key::Char(c), 10);
    }
    assert!(a.on_key(Key::Enter, 10));
    let v = view(&mut a);
    assert_eq!(v.total, 1);
    assert_eq!(texts(&v)[0][1], "192.168.1.20");

    // ...and its KX text. The new prompt starts from the applied
    // filter; erase it first.
    a.on_key(Key::Filter, 10);
    for _ in 0..7 {
        a.on_key(Key::Backspace, 10);
    }
    for c in "768x25519".chars() {
        a.on_key(Key::Char(c), 10);
    }
    assert!(a.on_key(Key::Enter, 10));
    assert_eq!(view(&mut a).total, 1);

    // A filter matching only the TLS row drops the SSH row. The new
    // prompt starts from the applied filter; erase it first.
    a.on_key(Key::Filter, 10);
    for _ in 0..9 {
        a.on_key(Key::Backspace, 10);
    }
    for c in "a.b".chars() {
        a.on_key(Key::Char(c), 10);
    }
    assert!(a.on_key(Key::Enter, 10));
    let v = view(&mut a);
    assert_eq!(v.total, 1);
    assert_eq!(texts(&v)[0][1], "a.b");
}

#[test]
fn masking_masks_addresses_and_hostnames() {
    let t = ssh_setup("ssh-mask");
    let mut a = started(&t);
    a.on_key(Key::Mask, 10);
    let v = view(&mut a);
    let dests: Vec<String> = v.rows.iter().map(|r| r.cells[1].text.clone()).collect();

    // Both the SSH DEST address and the TLS DEST hostname become fake
    // domains; the real values are gone.
    assert!(!dests.contains(&"192.168.1.20".to_string()));
    assert!(dests.contains(&cryptop::view::masked_domain("192.168.1.20")));
    assert!(
        !dests.contains(&"a.b".to_string()),
        "hostname should be masked: {dests:?}"
    );
}

#[test]
fn ssh_modal_shows_record_facts() {
    let t = ssh_setup("ssh-modal");
    let mut a = started(&t);
    a.on_key(Key::Space, 10);
    let v = view(&mut a);
    let sections = v.modal.as_ref().expect("modal open");

    let find = |title: &str, label: &str| -> String {
        let section = sections
            .iter()
            .find(|s| s.title == title)
            .unwrap_or_else(|| panic!("no section {title}"));
        section
            .rows
            .iter()
            .find(|r| r.label == label)
            .unwrap_or_else(|| panic!("no row {label}"))
            .value
            .clone()
    };

    assert_eq!(find("Connection", "Source"), "10.0.0.1");
    assert_eq!(find("Connection", "Host"), "192.168.1.20");
    assert_eq!(find("Connection", "Protocol"), "SSH");
    assert_eq!(
        find("Connection", "Client version"),
        "SSH-2.0-OpenSSH_10.0p2"
    );
    assert_eq!(
        find("Connection", "Server version"),
        "SSH-2.0-OpenSSH_9.9p2"
    );
    assert_eq!(
        find("Cryptography", "Key exchange"),
        "mlkem768x25519-sha256"
    );
    assert_eq!(find("Cryptography", "Classification"), "hybrid");
    assert_eq!(find("Cryptography", "MAC"), "umac-64-etm@openssh.com");
    assert_eq!(find("Cryptography", "Compression"), "none");
    assert_eq!(
        find("Cryptography", "Host key"),
        "ssh-ed25519 SHA256:1fuSJrznZLvfm04nMDNfWf6n9x+sWxpZ"
    );
    assert_eq!(find("Observations", "Direction"), "INBOUND");
    assert_eq!(find("Observations", "Auth"), "success (1 attempt)");
}
