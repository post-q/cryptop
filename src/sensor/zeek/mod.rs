//! In-process Zeek capture sensor, behind the `embedded-zeek` feature.
//!
//! One sensor per process: Zeek's globals do not survive `cleanup`, so a
//! restart means restarting cryptop. Spawning the zeek thread, draining
//! records, and status/drop accounting live here; App only sees the
//! `SensorSource` trait from `app`.

pub mod ffi;
pub mod records;

use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crate::record::Observation;

/// Status codes reported by the shim (see zeek_shim.cc).
pub const STATUS_STARTING: i32 = 0;
pub const STATUS_RUNNING: i32 = 1;
pub const STATUS_FAILED: i32 = 2;
pub const STATUS_STOPPED: i32 = 3;

/// How often the drain loop runs while the sensor is starting up.
const START_POLL: Duration = Duration::from_millis(50);

/// A started zeek sensor. Dropping it signals the zeek thread to stop; the
/// shim's own thread wrapper joins it before teardown returns.
pub struct Sensor {
    interface: String,
    /// Drain buffer sized for many records per call; oversized single
    /// records cannot occur (records are ~100 bytes).
    drain_buf: Vec<u8>,
}

impl Sensor {
    /// Validates the capture configuration and spawns the zeek thread.
    /// `interface` must exist (checked here, not by Zeek, so a bad name is
    /// a clean error rather than a Zeek FatalError); capture privileges are
    /// checked by actually opening a raw capture device (AF_PACKET on
    /// Linux, BPF on macOS).
    pub fn start(
        interface: &str,
        bpf_filter: Option<&str>,
        scripts_dir: &Path,
    ) -> io::Result<Self> {
        check_interface(interface)?;
        check_capture_privilege()?;
        let scripts_dir = scripts_dir.to_path_buf();
        let rc = ffi::start(interface, bpf_filter, &scripts_dir);
        if rc != 0 {
            return Err(io::Error::other(format!("zeek start rejected (code {rc})")));
        }
        Ok(Sensor {
            interface: interface.to_string(),
            drain_buf: vec![0u8; 64 * 1024],
        })
    }

    /// Current status code and accumulated dropped-record count.
    pub fn status(&self) -> i32 {
        ffi::status()
    }

    pub fn dropped(&self) -> u64 {
        ffi::dropped()
    }

    /// Drains whatever records are queued right now.
    pub fn drain(&mut self) -> Vec<Observation> {
        // The shim copies whole records back-to-back; decode_all walks them.
        let mut drained = Vec::new();
        loop {
            self.drain_buf.fill(0);
            let n = ffi::drain(&mut self.drain_buf);
            if n == 0 {
                break;
            }
            let (raws, consumed) = records::decode_all(&self.drain_buf[..n]);
            if std::env::var_os("CRYPTOPI_TRACE").is_some() {
                let heads: Vec<String> = raws
                    .iter()
                    .take(4)
                    .map(|raw| match raw {
                        records::Raw::Ssh { host, kex, .. } => {
                            format!("ssh host={host:?} kex={kex:?}")
                        }
                        records::Raw::Ssl { server_name, .. } => {
                            format!("ssl sni={server_name:?}")
                        }
                    })
                    .collect();
                eprintln!(
                    "[dbg-rs] n={n} raws={} consumed={consumed} {heads:?}",
                    raws.len()
                );
            }
            drained.extend(raws.into_iter().map(records::into_observation));
            if n < self.drain_buf.len() {
                break;
            }
        }
        drained
    }
}

impl Drop for Sensor {
    fn drop(&mut self) {
        ffi::stop();
    }
}

impl crate::app::SensorSource for Sensor {
    fn drain(&mut self) -> Vec<Observation> {
        Sensor::drain(self)
    }

    fn notice(&mut self) -> Option<String> {
        match self.status() {
            STATUS_STARTING => Some("zeek starting…".to_string()),
            STATUS_FAILED => Some(format!("capture failed: {}", ffi::error())),
            STATUS_RUNNING => {
                let dropped = ffi::dropped();
                if dropped > 0 {
                    Some(format!("dropped {dropped} (queue full)"))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn display(&self) -> String {
        format!("zeek:{}", self.interface)
    }
}

/// Interface must exist on this host: Zeek would otherwise FatalError
/// (process-wide exit) from inside the sensor thread.
fn check_interface(interface: &str) -> io::Result<()> {
    if interface.contains("::") || interface.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid interface name: {interface}"),
        ));
    }
    let path = PathBuf::from(format!("/sys/class/net/{interface}"));
    if !path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no such network interface: {interface}"),
        ));
    }
    Ok(())
}

/// First non-loopback interface, in the order /sys/class/net lists them.
/// `None` means this host has no usable live capture interface (e.g. all
/// loopback containers).
pub fn first_interface() -> Option<String> {
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .ok()?
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    names.sort();
    names.into_iter().find(|name| name != "lo")
}

/// AF_PACKET raw sockets need CAP_NET_RAW; attempt one so a privilege
/// problem is a clean error instead of Zeek's process-exiting FatalError.
fn check_capture_privilege() -> io::Result<()> {
    match ffi::probe_capture_privilege() {
        Ok(()) => Ok(()),
        Err(message) => Err(io::Error::other(format!(
            "cannot open a packet socket: {message}; run cryptop with CAP_NET_RAW \
             (e.g. sudo setcap cap_net_raw=eep <binary>)"
        ))),
    }
}

/// Waits until the sensor thread reports a definite status (running or
/// failed), bounded by `timeout`. Returns the status code.
pub fn wait_started(sensor: &Sensor, timeout: Duration) -> i32 {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match sensor.status() {
            STATUS_RUNNING | STATUS_FAILED => return sensor.status(),
            _ => {}
        }
        if std::time::Instant::now() >= deadline {
            return sensor.status();
        }
        thread::sleep(START_POLL);
    }
}

/// Zeek's scripts tree, embedded at build time from the install the binary
/// was linked against (source build or prebuilt bundle).
static EMBEDDED_SCRIPTS: include_dir::Dir = include_dir::include_dir!("$CRYPTOPI_ZEEK_SCRIPTS_SRC");

/// Scripts tree for the feature-built binary: extracted from the embedded
/// tree into a per-process temp dir, so the binary is self-contained.
/// CRYPTOPI_ZEEK_SCRIPTS points at an external tree and skips extraction.
pub fn scripts_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("CRYPTOPI_ZEEK_SCRIPTS") {
        return PathBuf::from(dir);
    }
    let target = std::env::temp_dir().join(format!("cryptop-zeek-scripts-{}", std::process::id()));
    extract(&EMBEDDED_SCRIPTS, &target);
    target
}

fn extract(dir: &include_dir::Dir, base: &Path) {
    // Remove stale leftovers from a previous run of the same pid or a
    // different binary version sharing the pid.
    let _ = std::fs::remove_dir_all(base);
    extract_rec(dir, base, 0);
}

fn extract_rec(dir: &include_dir::Dir, base: &Path, depth: usize) {
    assert!(depth < 16, "extract: embedded tree deeper than 16 levels");
    std::fs::create_dir_all(base).unwrap_or_else(|e| panic!("creating {}: {e}", base.display()));
    for entry in dir.entries() {
        match entry {
            include_dir::DirEntry::Dir(sub) => {
                let name = sub.path().file_name().expect("embedded dir without a name");
                extract_rec(sub, &base.join(name), depth + 1);
            }
            include_dir::DirEntry::File(file) => {
                let name = file
                    .path()
                    .file_name()
                    .expect("embedded file without a name");
                std::fs::write(base.join(name), file.contents())
                    .unwrap_or_else(|e| panic!("writing {}: {e}", base.join(name).display()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_first_non_loopback() {
        let first = first_interface();
        // Any workstation has at least one non-loopback interface; a
        // container may not, so only assert a sane shape.
        if let Some(name) = first {
            assert!(!name.is_empty());
            assert_ne!(name, "lo");
        }
    }

    #[test]
    fn rejects_missing_interface() {
        let err = check_interface("definitely-not-an-iface").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn extracts_embedded_scripts() {
        // The extraction target is only about the final layout; CRYPTOPI
        // never runs against it directly. Assert zeek's entry script and
        // the tree size are there.
        let dir = std::env::temp_dir().join("cryptop-zeek-scripts-test-extract");
        extract(&EMBEDDED_SCRIPTS, &dir);
        assert!(dir.join("base/init-bare.zeek").is_file());
        assert!(dir.join("base/frameworks/logging/main.zeek").is_file());
        let count = walkdir(&dir, 0);
        assert!(count > 600, "only {count} script files extracted");
        std::fs::remove_dir_all(&dir).ok();
    }

    fn walkdir(dir: &Path, depth: usize) -> usize {
        if depth > 8 {
            return 0;
        }
        let mut n = 0;
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    n += walkdir(&e.path(), depth + 1);
                } else {
                    n += 1;
                }
            }
        }
        n
    }

    #[test]
    fn rejects_odd_interface_names() {
        assert!(check_interface("af_packet::eth0").is_err());
        assert!(check_interface("eth0/x").is_err());
    }
}
