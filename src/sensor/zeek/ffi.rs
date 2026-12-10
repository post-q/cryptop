//! Raw FFI to the C++ shim. See shim/zeek_shim.cc for the ABI contract.

use std::os::raw::{c_char, c_int};
use std::path::Path;

#[repr(C)]
struct CryptopZeekConfig {
    interface: *const c_char,
    bpf_filter: *const c_char, // may be null
    scripts_dir: *const c_char,
}

unsafe extern "C" {
    fn cryptop_zeek_start(cfg: *const CryptopZeekConfig) -> c_int;
    fn cryptop_zeek_drain(buf: *mut u8, cap: c_int) -> c_int;
    fn cryptop_zeek_stop();
    fn cryptop_zeek_status() -> c_int;
    fn cryptop_zeek_error(buf: *mut c_char, cap: c_int);
    fn cryptop_zeek_dropped() -> u64;
}

/// The shim's error message buffer; 512 bytes is ample.
pub const ERROR_BUF: usize = 512;

/// Starts the sensor thread. `rc != 0` means it was rejected outright
/// (null config, or a second start: Zeek globals do not survive cleanup).
pub fn start(interface: &str, bpf_filter: Option<&str>, scripts_dir: &Path) -> i32 {
    let iface_buf = c_buf(interface, 256);
    let scripts_buf = c_buf(&scripts_dir.to_string_lossy(), 4096);
    let (bpf_ptr, bpf_buf) = match bpf_filter {
        Some(bpf) => {
            let buf = c_buf(bpf, 1024);
            (buf.as_ptr() as *const c_char, buf)
        }
        None => (std::ptr::null(), Vec::new()),
    };
    let cfg = CryptopZeekConfig {
        interface: iface_buf.as_ptr() as *const c_char,
        bpf_filter: bpf_ptr,
        scripts_dir: scripts_buf.as_ptr() as *const c_char,
    };
    // The C buffers must outlive the call; `_` keeps them alive.
    unsafe { cryptop_zeek_start(&cfg) }
}

/// Copies bytes into a NUL-terminated heap buffer for the C side.
fn c_buf(value: &str, max: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(max);
    buf.extend_from_slice(value.as_bytes());
    buf.push(0);
    buf
}

/// Drains queued records into `buf`; returns how many bytes were copied.
pub fn drain(buf: &mut [u8]) -> usize {
    assert!(buf.len() <= i32::MAX as usize, "drain buffer too large");
    let n = unsafe { cryptop_zeek_drain(buf.as_mut_ptr(), buf.len() as c_int) };
    n as usize
}

pub fn stop() {
    unsafe { cryptop_zeek_stop() }
}

pub fn status() -> i32 {
    unsafe { cryptop_zeek_status() }
}

pub fn error() -> String {
    let mut buf = vec![0 as c_char; ERROR_BUF];
    unsafe { cryptop_zeek_error(buf.as_mut_ptr(), ERROR_BUF as c_int) };
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn dropped() -> u64 {
    unsafe { cryptop_zeek_dropped() }
}

/// Probe socket for the privilege pre-check, provided by the shim.
unsafe extern "C" {
    fn cryptop_probe_socket() -> c_int;
    fn cryptop_probe_close(fd: c_int) -> c_int;
}

/// Tries to open an AF_PACKET raw socket; Err on failure (typically
/// missing CAP_NET_RAW).
pub fn probe_capture_privilege() -> Result<(), String> {
    let fd = unsafe { cryptop_probe_socket() };
    if fd < 0 {
        return Err(io_err().to_string());
    }
    unsafe { cryptop_probe_close(fd) };
    Ok(())
}

fn io_err() -> std::io::Error {
    std::io::Error::last_os_error()
}
