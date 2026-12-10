//! Decoding of the shim's serialized ssl.log records into observations.
//! The layout is defined in shim/zeek_shim.cc (v1, little-endian).

use crate::record;
use crate::record::Observation;

pub const MAGIC: u8 = 0xC1;

pub const FLAG_RESUMED: u8 = 0x01;
pub const FLAG_ESTABLISHED: u8 = 0x02;

/// Minimum record size: magic + flags + ts + four empty u16-length strings.
pub const MIN_LEN: usize = 17;

/// One drained record, before mapping into an Observation.
#[derive(Debug, PartialEq)]
pub struct Raw {
    pub resumed: bool,
    pub established: bool,
    pub ts: f64,
    server_name: String,
    version: String,
    pub cipher: String,
    pub curve: String,
}

/// Walks a drain buffer of back-to-back records, decoding as many as are
/// well-formed and returning how many bytes were consumed. A truncated or
/// malformed tail (can only happen under a shim contract violation) is
/// ignored: the sensor treats the record as lost rather than crashing.
pub fn decode_all(buf: &[u8]) -> (Vec<Raw>, usize) {
    let mut raws = Vec::new();
    let mut offset = 0;
    while offset + MIN_LEN <= buf.len() {
        let Some((raw, len)) = decode_one(&buf[offset..]) else {
            break;
        };
        offset += len;
        raws.push(raw);
    }
    (raws, offset)
}

fn decode_one(buf: &[u8]) -> Option<(Raw, usize)> {
    if buf[0] != MAGIC {
        return None;
    }
    let flags = buf[1];
    let ts = f64::from_le_bytes(buf[2..10].try_into().ok()?);
    let mut offset = 10;
    let server_name = take_string(buf, &mut offset)?;
    let version = take_string(buf, &mut offset)?;
    let cipher = take_string(buf, &mut offset)?;
    let curve = take_string(buf, &mut offset)?;
    let raw = Raw {
        resumed: flags & FLAG_RESUMED != 0,
        established: flags & FLAG_ESTABLISHED != 0,
        ts,
        server_name,
        version,
        cipher,
        curve,
    };
    Some((raw, offset))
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

/// Maps a raw record into the same Observation the ssl.log parser produces
/// for the identical fields, via the shared derivation in `record`.
pub fn into_observation(raw: Raw) -> Observation {
    record::observation_from_parts(
        raw.ts,
        Some(raw.server_name.as_str()),
        Some(&raw.version),
        Some(&raw.cipher),
        Some(&raw.curve),
        raw.resumed,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(
        resumed: bool,
        established: bool,
        ts: f64,
        server_name: &str,
        version: &str,
        cipher: &str,
        curve: &str,
    ) -> Vec<u8> {
        let mut out = vec![
            MAGIC,
            FLAG_RESUMED * resumed as u8 + FLAG_ESTABLISHED * established as u8,
        ];
        out.extend_from_slice(&ts.to_le_bytes());
        for text in [server_name, version, cipher, curve] {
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
            "mail.example.com",
            "TLSv13",
            "TLS_AES_128_GCM_SHA256",
            "X25519MLKEM768",
        );
        let (mut raws, consumed) = decode_all(&buf);
        assert_eq!(consumed, buf.len());
        assert_eq!(raws.len(), 1);
        let obs = into_observation(raws.remove(0));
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
    fn malformed_tail_is_ignored() {
        let mut buf = encode(false, false, 1.0, "a.b", "TLSv13", "C", "X25519");
        buf.extend_from_slice(&[MAGIC, 0x00]); // truncated record
        let (mut raws, consumed) = decode_all(&buf);
        assert_eq!(raws.len(), 1);
        assert_eq!(consumed, buf.len() - 2);
    }

    #[test]
    fn bad_magic_stops_walk() {
        let mut buf = vec![0x42, 0, 0, 0];
        buf.extend_from_slice(&encode(false, false, 1.0, "a.b", "TLSv13", "C", "X25519"));
        let (mut raws, _) = decode_all(&buf);
        assert!(raws.is_empty());
    }
}
