//! Library half of the EVTX viewer.
//!
//! The binary (`src/main.rs`) owns the HTTP server and the UI; everything that
//! parses, indexes, filters or describes events lives here so it can be tested
//! from `tests/` without booting a server.

pub mod catalog;
pub mod config;
pub mod csvout;
pub mod findings;
pub mod investigate;
pub mod logon;
pub mod mcp;
pub mod model;
pub mod parse;
pub mod query;
pub mod sanitize;
pub mod timeline;
