//! Decoding of the shim's serialized log records into observations.
//! The layouts are defined in shim/zeek_shim.cc (v1, little-endian).

use crate::record;
use crate::record::Observation;

pub const MAGIC_SSL: u8 = 0xC1;
pub const MAGIC_SSH: u8 = 0xC2;

pub const FLAG_RESUMED: u8 = 0x01;
pub const FLAG_ESTABLISHED: u8 = 0x02;
pub const FLAG_AUTH_SUCCESS: u8 = 0x01;

/// Minimum ssl record: magic + flags + ts + five empty u16-length strings.
const MIN_SSL_LEN: usize = 19;

/// Minimum ssh record: magic + flags + ts + attempts + eleven empty strings.
const MIN_SSH_LEN: usize = 34;

/// One drained record, before mapping into an Observation.
#[derive(Debug, PartialEq)]
pub enum Raw {
    Ssl {
        resumed: bool,
        established: bool,
        ts: f64,
        orig_h: String,
        server_name: String,
        version: String,
        cipher: String,
        curve: String,
    },
    Ssh {
        auth_success: bool,
        ts: f64,
        attempts: u16,
        orig_h: String,
        host: String,
        kex: String,
        cipher: String,
        mac: String,
        compression: String,
        direction: String,
        client: String,
        server: String,
        host_key_alg: String,
        host_key_fingerprint: String,
    },
}

/// Walks a drain buffer of back-to-back records, decoding as many as are
/// well-formed and returning how many bytes were consumed. A truncated or
/// malformed tail (can only happen under a shim contract violation) is
/// ignored: the sensor treats the record as lost rather than crashing.
pub fn decode_all(buf: &[u8]) -> (Vec<Raw>, usize) {
    let mut raws = Vec::new();
    let mut offset = 0;
    while offset < buf.len() {
        let Some((raw, len)) = decode_one(&buf[offset..]) else {
            break;
        };
        offset += len;
        raws.push(raw);
    }
    (raws, offset)
}

fn decode_one(buf: &[u8]) -> Option<(Raw, usize)> {
    match buf[0] {
        MAGIC_SSL => decode_ssl(buf),
        MAGIC_SSH => decode_ssh(buf),
        _ => None,
    }
}

fn decode_ssl(buf: &[u8]) -> Option<(Raw, usize)> {
    if buf.len() < MIN_SSL_LEN {
        return None;
    }
    let flags = buf[1];
    let ts = f64::from_le_bytes(buf[2..10].try_into().ok()?);
    let mut offset = 10;
    let orig_h = take_string(buf, &mut offset)?;
    let server_name = take_string(buf, &mut offset)?;
    let version = take_string(buf, &mut offset)?;
    let cipher = take_string(buf, &mut offset)?;
    let curve = take_string(buf, &mut offset)?;
    Some((
        Raw::Ssl {
            resumed: flags & FLAG_RESUMED != 0,
            established: flags & FLAG_ESTABLISHED != 0,
            ts,
            orig_h,
            server_name,
            version,
            cipher,
            curve,
        },
        offset,
    ))
}

fn decode_ssh(buf: &[u8]) -> Option<(Raw, usize)> {
    if buf.len() < MIN_SSH_LEN {
        return None;
    }
    let flags = buf[1];
    let ts = f64::from_le_bytes(buf[2..10].try_into().ok()?);
    let attempts = u16::from_le_bytes([buf[10], buf[11]]);
    let mut offset = 12;
    let orig_h = take_string(buf, &mut offset)?;
    let host = take_string(buf, &mut offset)?;
    let kex = take_string(buf, &mut offset)?;
    let cipher = take_string(buf, &mut offset)?;
    let mac = take_string(buf, &mut offset)?;
    let compression = take_string(buf, &mut offset)?;
    let direction = take_string(buf, &mut offset)?;
    let client = take_string(buf, &mut offset)?;
    let server = take_string(buf, &mut offset)?;
    let host_key_alg = take_string(buf, &mut offset)?;
    let host_key_fingerprint = take_string(buf, &mut offset)?;
    Some((
        Raw::Ssh {
            auth_success: flags & FLAG_AUTH_SUCCESS != 0,
            ts,
            attempts,
            orig_h,
            host,
            kex,
            cipher,
            mac,
            compression,
            direction,
            client,
            server,
            host_key_alg,
            host_key_fingerprint,
        },
        offset,
    ))
}

fn take_string(buf: &[u8], offset: &mut usize) -> Option<String> {
    if *offset + 2 > buf.len() {
        return None;
    }
    let len = u16::from_le_bytes([buf[*offset], buf[*offset + 1]]) as usize;
    *offset += 2;
    if *offset + len > buf.len() {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[*offset..*offset + len]).into_owned();
    *offset += len;
    Some(text)
}

/// Maps a raw record into the Observation the JSON log parser would
/// produce for the same fields.
pub fn into_observation(raw: Raw) -> Observation {
    match raw {
        Raw::Ssl {
            resumed,
            established: _,
            ts,
            orig_h,
            server_name,
            version,
            cipher,
            curve,
        } => record::observation_from_parts(
            ts,
            Some(&orig_h),
            Some(server_name.as_str()),
            Some(&version),
            Some(&cipher),
            Some(&curve),
            resumed,
        ),
        Raw::Ssh {
            auth_success,
            ts,
            attempts,
            orig_h,
            host,
            kex,
            cipher,
            mac,
            compression,
            direction,
            client,
            server,
            host_key_alg,
            host_key_fingerprint,
        } => record::observation_from_ssh_parts(
            ts,
            Some(&orig_h),
            Some(&host),
            Some(&kex),
            Some(&cipher),
            record::SshDetail {
                auth_success,
                auth_attempts: u64::from(attempts),
                direction,
                client,
                server,
                mac,
                compression,
                host_key_alg,
                host_key_fingerprint,
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn encode(
        resumed: bool,
        established: bool,
        ts: f64,
        orig_h: &str,
        server_name: &str,
        version: &str,
        cipher: &str,
        curve: &str,
    ) -> Vec<u8> {
        let mut out = vec![
            MAGIC_SSL,
            FLAG_RESUMED * resumed as u8 + FLAG_ESTABLISHED * established as u8,
        ];
        out.extend_from_slice(&ts.to_le_bytes());
        for text in [orig_h, server_name, version, cipher, curve] {
            out.extend_from_slice(&(text.len() as u16).to_le_bytes());
            out.extend_from_slice(text.as_bytes());
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_ssh(
        auth_success: bool,
        ts: f64,
        attempts: u16,
        orig_h: &str,
        host: &str,
        kex: &str,
        cipher: &str,
        mac: &str,
        compression: &str,
        direction: &str,
        client: &str,
        server: &str,
        host_key_alg: &str,
        host_key_fp: &str,
    ) -> Vec<u8> {
        let mut out = vec![MAGIC_SSH, FLAG_AUTH_SUCCESS * auth_success as u8];
        out.extend_from_slice(&ts.to_le_bytes());
        out.extend_from_slice(&attempts.to_le_bytes());
        for text in [
            orig_h,
            host,
            kex,
            cipher,
            mac,
            compression,
            direction,
            client,
            server,
            host_key_alg,
            host_key_fp,
        ] {
            out.extend_from_slice(&(text.len() as u16).to_le_bytes());
            out.extend_from_slice(text.as_bytes());
        }
        out
    }

    #[test]
    fn decodes_hybrid_record() {
        let buf = encode(
            true,
            true,
            1_700_000_000.5,
            "10.0.0.1",
            "mail.example.com",
            "TLSv13",
            "TLS_AES_128_GCM_SHA256",
            "X25519MLKEM768",
        );
        let (mut raws, consumed) = decode_all(&buf);
        assert_eq!(consumed, buf.len());
        assert_eq!(raws.len(), 1);
        let obs = into_observation(raws.remove(0));
        assert_eq!(obs.src.as_deref(), Some("10.0.0.1"));
        assert_eq!(obs.domain.as_deref(), Some("mail.example.com"));
        assert_eq!(obs.tls, "1.3");
        assert_eq!(obs.kx, "X25519MLKEM768");
        assert_eq!(obs.cipher, "TLS_AES_128_GCM_SHA256");
    }

    #[test]
    fn empty_server_name_means_no_domain() {
        let buf = encode(
            false,
            true,
            1.0,
            "10.0.0.1",
            "",
            "TLSv12",
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            "",
        );
        let (mut raws, _) = decode_all(&buf);
        let obs = into_observation(raws.remove(0));
        assert_eq!(obs.domain, None);
        assert_eq!(obs.tls, "1.2");
        assert_eq!(obs.kx, "UNKNOWN");
    }

    #[test]
    fn empty_curve_with_resume_is_resumed_kx() {
        let buf = encode(
            true,
            false,
            2.0,
            "10.0.0.1",
            "a.b",
            "TLSv12",
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            "",
        );
        let (mut raws, _) = decode_all(&buf);
        let obs = into_observation(raws.remove(0));
        assert_eq!(obs.kx, "RESUMED");
    }

    #[test]
    fn decodes_ssh_record() {
        let buf = encode_ssh(
            true,
            1_700_000_000.5,
            1,
            "10.0.0.2",
            "10.0.0.7",
            "mlkem768x25519-sha256",
            "chacha20-poly1305@openssh.com",
            "umac-64-etm@openssh.com",
            "none",
            "INBOUND",
            "SSH-2.0-OpenSSH_10.0",
            "SSH-2.0-OpenSSH_9.9",
            "ssh-ed25519",
            "SHA256:1fuSJrznZLvfm04nMDNfWf6n9x",
        );
        let (mut raws, consumed) = decode_all(&buf);
        assert_eq!(consumed, buf.len());
        let obs = into_observation(raws.remove(0));
        assert_eq!(obs.src.as_deref(), Some("10.0.0.2"));
        assert_eq!(obs.domain.as_deref(), Some("10.0.0.7"));
        assert_eq!(obs.tls, "SSH");
        assert_eq!(obs.kx, "mlkem768x25519-sha256");
        assert_eq!(obs.cipher, "chacha20-poly1305@openssh.com");
        let ssh = obs.ssh.unwrap();
        assert!(ssh.auth_success);
        assert_eq!(ssh.auth_attempts, 1);
        assert_eq!(ssh.direction, "INBOUND");
        assert_eq!(ssh.host_key_alg, "ssh-ed25519");
    }

    #[test]
    fn decodes_mixed_buffer() {
        let mut buf = encode(false, true, 1.0, "10.0.0.1", "a.b", "TLSv13", "C", "X25519");
        buf.extend(encode_ssh(
            true,
            2.0,
            1,
            "10.0.0.2",
            "10.0.0.7",
            "curve25519-sha256",
            "C",
            "M",
            "none",
            "INBOUND",
            "cl",
            "sv",
            "ssh-ed25519",
            "SHA256:x",
        ));
        let (raws, consumed) = decode_all(&buf);
        assert_eq!(raws.len(), 2);
        assert_eq!(consumed, buf.len());
        assert!(matches!(raws[0], Raw::Ssl { .. }));
        assert!(matches!(raws[1], Raw::Ssh { .. }));
    }

    #[test]
    fn malformed_tail_is_ignored() {
        let mut buf = encode(
            false, false, 1.0, "10.0.0.1", "a.b", "TLSv13", "C", "X25519",
        );
        buf.extend_from_slice(&[MAGIC_SSL, 0x00]); // truncated record
        let (raws, consumed) = decode_all(&buf);
        assert_eq!(raws.len(), 1);
        assert_eq!(consumed, buf.len() - 2);
    }

    #[test]
    fn bad_magic_stops_walk() {
        let mut buf = vec![0x42, 0, 0, 0];
        buf.extend_from_slice(&encode(
            false, false, 1.0, "10.0.0.1", "a.b", "TLSv13", "C", "X25519",
        ));
        let (raws, _) = decode_all(&buf);
        assert!(raws.is_empty());
    }
}
