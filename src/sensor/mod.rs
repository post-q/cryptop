//! Sensor sources. `Source` is the seam App consumes: file mode wraps the
//! incremental log reader; `zeek-embed` adds an in-process Zeek capture.
//! Module contents are feature-gated; the module itself is always compiled.

#[cfg(feature = "zeek-embed")]
pub mod zeek;
