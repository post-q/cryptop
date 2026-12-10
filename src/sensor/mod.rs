//! Sensor sources. `Source` is the seam App consumes: file mode wraps the
//! incremental log reader; `embedded-zeek` adds an in-process Zeek capture.
//! Module contents are feature-gated; the module itself is always compiled.

#[cfg(feature = "embedded-zeek")]
pub mod zeek;
