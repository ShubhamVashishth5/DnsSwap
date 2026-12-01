//! PocketDNS: a tiny DNS server that answers locally mapped hostnames and
//! forwards everything else. The binary in `main.rs` is a thin wrapper.

pub mod config;
pub mod names;
pub mod store;
