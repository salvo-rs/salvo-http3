#![forbid(unsafe_code)]
#![cfg_attr(feature = "quinn", doc = include_str!("../README.md"))]
#![cfg_attr(
    not(feature = "quinn"),
    doc = "HTTP/3 and WebTransport server support for Salvo."
)]

pub use h3::*;
pub use h3_datagram;

pub mod server;
pub mod webtransport;

#[cfg(feature = "quinn")]
pub use h3_quinn as quinn;
