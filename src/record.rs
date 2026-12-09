//! Parsing one Zeek JSON `ssl.log` line into an observation.

use serde_json::Value;

#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    pub ts: f64,
    /// ASCII-lowercased server name; `None` when missing or empty.
    pub domain: Option<String>,
    pub tls: String,
    pub kx: String,
    pub cipher: String,
}

/// Parse one log line. Returns `None` for a malformed line: not a JSON
/// object, or no numeric `ts`.
pub fn parse(line: &str) -> Option<Observation> {
    let value: Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    let ts = object.get("ts").and_then(Value::as_f64)?;

    let domain = object
        .get("server_name")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .filter(|d| !d.is_empty());

    let tls = object
        .get("version")
        .and_then(Value::as_str)
        .map(short_version)
        .unwrap_or_else(|| "?".to_string());

    let curve = object
        .get("curve")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty());
    let resumed = object
        .get("resumed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let kx = key_exchange(curve, resumed, &tls);

    let cipher = object
        .get("cipher")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| "?".to_string());

    Some(Observation {
        ts,
        domain,
        tls,
        kx,
        cipher,
    })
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

/// Hybrid post-quantum key exchange.
pub fn is_hybrid(kx: &str) -> bool {
    kx.contains("MLKEM") || kx.contains("KYBER")
}
