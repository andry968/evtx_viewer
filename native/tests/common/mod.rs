#![allow(dead_code)]

//! Shared helpers for the integration tests. Every event is synthetic: the
//! tests never need the network, and only `parse_tests.rs` touches a file.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use evtx_viewer::model::{is_notable, Event, Level, SessionData};

pub fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

#[allow(clippy::too_many_arguments)]
pub fn event(
    record_id: &str,
    event_id: u32,
    level: Level,
    ts: i64,
    source: &str,
    channel: &str,
    computer: &str,
    message: &str,
    data: &[(&str, &str)],
) -> Event {
    Event {
        search_hay: Box::default(),
        user_hay: Box::default(),
        ip_hay: Box::default(),
        record_id: record_id.to_string(),
        event_id,
        level,
        time: chrono::DateTime::<chrono::Utc>::from_timestamp(ts, 0)
            .expect("valid timestamp")
            .format("%Y-%m-%d %H:%M:%S")
            .to_string(),
        ts: Some(ts),
        source: Arc::from(source),
        channel: Arc::from(channel),
        computer: Arc::from(computer),
        task: Arc::from(""),
        message: message.to_string(),
        data: data
            .iter()
            .map(|(key, value)| (Arc::from(*key), (*value).to_string()))
            .collect::<Vec<_>>()
            .into_boxed_slice(),
        notable: is_notable(event_id),
        chunk: 0,
        rec_no: record_id.parse().unwrap_or(0),
    }
}

/// A logon/logoff record, the shape `logon::build_logon_sessions` expects.
pub fn logon_event(
    record_id: &str,
    event_id: u32,
    ts: i64,
    user: &str,
    logon_id: &str,
    logon_type: &str,
) -> Event {
    event(
        record_id,
        event_id,
        Level::Information,
        ts,
        "Microsoft-Windows-Security-Auditing",
        "Security",
        "DC01",
        if event_id == 4624 {
            "An account was successfully logged on"
        } else {
            "An account was logged off"
        },
        &[
            ("TargetUserName", user),
            ("TargetLogonId", logon_id),
            ("LogonType", logon_type),
            ("IpAddress", "10.20.30.40"),
        ],
    )
}

pub fn session(events: Vec<Event>) -> SessionData {
    evtx_viewer::parse::finalize(
        events,
        evtx_viewer::parse::ParseStats::default(),
        Path::new("tests/fixtures/synthetic.evtx"),
    )
}

pub fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect()
}

/// Maps the indices returned by `filter_events` back to record ids, which is
/// what the assertions read.
pub fn record_ids<'a>(data: &'a SessionData, idxs: &[u32]) -> Vec<&'a str> {
    idxs.iter()
        .map(|&i| data.events[i as usize].record_id.as_str())
        .collect()
}
