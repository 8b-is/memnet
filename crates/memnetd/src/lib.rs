//! `memnetd`: Cross-platform zero-float, zero-unsafe, zero-external-dep
//! MemNet neighbor daemon library for Linux, Windows, and macOS.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

pub mod daemon;
pub mod l2_frame;
pub mod modem;
pub mod serial_link;
pub mod udp_link;
