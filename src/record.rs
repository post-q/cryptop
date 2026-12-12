//! Parsing one Zeek JSON `ssl.log` line into an observation.

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Tls,
    Ssh,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    pub ts: f64,
    /// `id.orig_h`, shown exactly as Zeek recorded it; `None` when
    /// missing or empty.
    pub src: Option<String>,
    /// ASCII-lowercased server name (TLS) or `id.resp_h` address (SSH);
    /// `None` when missing or empty.
    pub domain: Option<String>,
    pub proto: Proto,
    pub tls: String,
    pub kx: String,
    pub cipher: String,
    /// `Some` only for SSH observations; the modal's extra fields.
    pub ssh: Option<SshDetail>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct SshDetail {
    pub auth_success: bool,
    pub auth_attempts: u64,
    pub direction: String,
    pub client: String,
    pub server: String,
    pub mac: String,
    pub compression: String,
    pub host_key_alg: String,
    pub host_key_fingerprint: String,
}

/// Parse one ssl.log line. Returns `None` for a malformed line: not a
/// JSON object, or no numeric `ts`.
pub fn parse(line: &str) -> Option<Observation> {
    let value: Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    let ts = object.get("ts").and_then(Value::as_f64)?;

    Some(observation_from_parts(
        ts,
        object.get("id.orig_h").and_then(Value::as_str),
        object.get("server_name").and_then(Value::as_str),
        object.get("version").and_then(Value::as_str),
        object.get("cipher").and_then(Value::as_str),
        object.get("curve").and_then(Value::as_str),
        object
            .get("resumed")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    ))
}

/// Parse one ssh.log line, same malformed rules as `parse`.
pub fn parse_ssh(line: &str) -> Option<Observation> {
    let value: Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    let ts = object.get("ts").and_then(Value::as_f64)?;

    let detail = SshDetail {
        auth_success: object
            .get("auth_success")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        auth_attempts: object
            .get("auth_attempts")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        direction: text(object.get("direction")),
        client: text(object.get("client")),
        server: text(object.get("server")),
        mac: text(object.get("mac_alg")),
        compression: text(object.get("compression_alg")),
        host_key_alg: text(object.get("host_key_alg")),
        host_key_fingerprint: text(object.get("host_key_fingerprint")),
    };
    Some(observation_from_ssh_parts(
        ts,
        object.get("id.orig_h").and_then(Value::as_str),
        object.get("id.resp_h").and_then(Value::as_str),
        object.get("kex_alg").and_then(Value::as_str),
        object.get("cipher_alg").and_then(Value::as_str),
        detail,
    ))
}

fn text(value: Option<&Value>) -> String {
    value.and_then(Value::as_str).unwrap_or("-").to_string()
}

/// Builds an observation from already-extracted ssl.log fields. Shared by
/// the JSON log parser and the embedded-zeek decoder so both paths derive
/// domain, TLS version and KX identically.
pub fn observation_from_parts(
    ts: f64,
    src: Option<&str>,
    server_name: Option<&str>,
    version: Option<&str>,
    cipher: Option<&str>,
    curve: Option<&str>,
    resumed: bool,
) -> Observation {
    let src = verbatim_src(src);
    let domain = server_name
        .map(str::to_ascii_lowercase)
        .filter(|d| !d.is_empty());

    let tls = version
        .map(short_version)
        .unwrap_or_else(|| "?".to_string());

    let curve = curve.filter(|c| !c.is_empty());
    let kx = key_exchange(curve, resumed, &tls);

    let cipher = cipher
        .map(str::to_string)
        .unwrap_or_else(|| "?".to_string());

    Observation {
        ts,
        src,
        domain,
        proto: Proto::Tls,
        tls,
        kx,
        cipher,
        ssh: None,
    }
}

/// Builds an observation from already-extracted ssh.log fields, shared
/// by the JSON log parser and the embedded-zeek decoder.
pub fn observation_from_ssh_parts(
    ts: f64,
    src: Option<&str>,
    host: Option<&str>,
    kex: Option<&str>,
    cipher: Option<&str>,
    ssh: SshDetail,
) -> Observation {
    let src = verbatim_src(src);
    let domain = host.map(str::to_ascii_lowercase).filter(|d| !d.is_empty());
    let kx = kex
        .filter(|k| !k.is_empty())
        .unwrap_or("UNKNOWN")
        .to_string();
    let cipher = cipher.filter(|c| !c.is_empty()).unwrap_or("?").to_string();
    Observation {
        ts,
        src,
        domain,
        proto: Proto::Ssh,
        tls: "SSH".to_string(),
        kx,
        cipher,
        ssh: Some(ssh),
    }
}

/// `id.orig_h`, shown exactly as Zeek recorded it; `None` when missing
/// or empty.
fn verbatim_src(src: Option<&str>) -> Option<String> {
    src.filter(|s| !s.is_empty()).map(str::to_string)
}

/// `TLSv13` becomes `1.3`; other strings are shown as they are.
fn short_version(version: &str) -> String {
    match version.strip_prefix("TLSv") {
        Some(rest) => {
            let chars: Vec<char> = rest.chars().collect();
            if chars.len() >= 2 && !rest.contains('.') {
                let (head, last) = chars.split_at(chars.len() - 1);
                format!("{}.{}", head.iter().collect::<String>(), last[0])
            } else {
                rest.to_string()
            }
        }
        None => version.to_string(),
    }
}

/// KX rule, in order: a non-empty curve wins (a resumed TLS 1.3 session
/// still negotiates a key share); otherwise a resumed TLS 1.2 session
/// shows `RESUMED`; otherwise `UNKNOWN`.
fn key_exchange(curve: Option<&str>, resumed: bool, tls: &str) -> String {
    if let Some(curve) = curve {
        return curve.to_ascii_uppercase();
    }
    if resumed && tls == "1.2" {
        return "RESUMED".to_string();
    }
    "UNKNOWN".to_string()
}

/// Hybrid post-quantum key exchange, by name. Covers the TLS curve
/// labels (uppercase, e.g. `X25519MLKEM768`) and the SSH `kex_alg`
/// names (lowercase, e.g. `mlkem768x25519-sha256`).
pub fn is_hybrid(kx: &str) -> bool {
    const PQ: [&str; 10] = [
        "mlkem", "sntrup", "kyber", "ntru", "frodo", "hqc", "bike", "sike", "sidh", "mceliece",
    ];
    let lower = kx.to_ascii_lowercase();
    PQ.iter().any(|p| lower.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_log_line() {
        let line = r#"{"ts":1796935150.745868,"uid":"CBhSIw2u6qu096XOae","id.orig_h":"127.0.0.1","id.orig_p":58340,"id.resp_h":"10.0.0.9","id.resp_p":22,"version":2,"auth_success":true,"auth_attempts":1,"direction":"INBOUND","client":"SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4","server":"SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4","cipher_alg":"chacha20-poly1305@openssh.com","mac_alg":"umac-64-etm@openssh.com","compression_alg":"none","kex_alg":"mlkem768x25519-sha256","host_key_alg":"ssh-ed25519","host_key_fingerprint":"SHA256:1fuSJrznZLvfm04nMDNfWf6n9x"}"#;
        let obs = parse_ssh(line).unwrap();
        assert_eq!(obs.proto, Proto::Ssh);
        assert_eq!(obs.domain.as_deref(), Some("10.0.0.9"));
        assert_eq!(obs.tls, "SSH");
        assert_eq!(obs.kx, "mlkem768x25519-sha256");
        assert!(is_hybrid(&obs.kx));
        let ssh = obs.ssh.unwrap();
        assert!(ssh.auth_success);
        assert_eq!(ssh.auth_attempts, 1);
        assert_eq!(ssh.mac, "umac-64-etm@openssh.com");
        assert_eq!(ssh.compression, "none");
        assert_eq!(
            ssh.host_key_fingerprint,
            "SHA256:1fuSJrznZLvfm04nMDNfWf6n9x"
        );
    }

    #[test]
    fn missing_ssh_fields_fall_back() {
        let line = r#"{"ts":1.0,"id.resp_h":"10.0.0.9","auth_success":false,"auth_attempts":2}"#;
        let obs = parse_ssh(line).unwrap();
        assert_eq!(obs.kx, "UNKNOWN");
        assert_eq!(obs.cipher, "?");
        let ssh = obs.ssh.unwrap();
        assert!(!ssh.auth_success);
        assert_eq!(ssh.auth_attempts, 2);
        assert_eq!(ssh.direction, "-");
        assert_eq!(ssh.client, "-");
    }

    #[test]
    fn ssh_line_without_host_is_not_shown() {
        let line = r#"{"ts":1.0,"kex_alg":"curve25519-sha256"}"#;
        let obs = parse_ssh(line).unwrap();
        assert_eq!(obs.domain, None);
    }

    #[test]
    fn classifies_ssh_kex_names() {
        assert!(is_hybrid("mlkem768x25519-sha256"));
        assert!(is_hybrid("sntrup761x25519-sha512@openssh.com"));
        assert!(is_hybrid("X25519MLKEM768"));
        assert!(!is_hybrid("curve25519-sha256"));
        assert!(!is_hybrid("diffie-hellman-group14-sha256"));
        assert!(!is_hybrid("rsa1024-sha1"));
    }

    #[test]
    fn malformed_ssh_line_is_none() {
        assert_eq!(parse_ssh("not json"), None);
        assert_eq!(parse_ssh(r#"{"ts":"no"}"#), None);
        assert_eq!(parse_ssh("[]"), None);
    }
}
