//! A deliberately plain benchmark: build a large synthetic session, then time
//! the filter paths the UI and the MCP tools use.
//!
//! Run it explicitly — it is ignored by default because it takes seconds and
//! asserts nothing:
//!
//! ```text
//! cargo test --offline --test filter_bench -- --ignored --nocapture
//! ```

mod common;

use std::collections::HashMap;
use std::time::Instant;

use common::{event, session};
use evtx_viewer::model::{Event, Level};
use evtx_viewer::query;

const EVENTS: usize = 195_000;

fn synthetic() -> Vec<Event> {
    let levels = [
        Level::Information,
        Level::Information,
        Level::Information,
        Level::Warning,
        Level::Error,
    ];
    (0..EVENTS)
        .map(|i| {
            let user = match i % 7 {
                0 => "alice",
                1 => "bob",
                2 => "svc_backup",
                _ => "administrator",
            };
            event(
                &format!("{}", i + 1),
                match i % 3 {
                    0 => 4624,
                    1 => 4688,
                    _ => 4625,
                },
                levels[i % levels.len()],
                1_600_000_000 + i as i64,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                &format!("WS{:03}", i % 40),
                "An account attempted to log on to this computer with a long-ish \
                 descriptive message that resembles a real event record",
                &[
                    ("TargetUserName", user),
                    (
                        "IpAddress",
                        &format!("10.0.{}.{}", (i / 256) % 256, i % 256),
                    ),
                    ("LogonType", "3"),
                    ("ProcessName", "C:\\Windows\\System32\\svchost.exe"),
                ],
            )
        })
        .collect()
}

fn timed(label: &str, params: &[(&str, &str)], data: &evtx_viewer::model::SessionData) {
    let params: HashMap<String, String> = params
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    query::filter_events(data, &params); // warm up

    let rounds = 5;
    let start = Instant::now();
    let mut rows = 0;
    for _ in 0..rounds {
        rows = query::filter_events(data, &params).len();
    }
    let per_call = start.elapsed() / rounds;
    println!("{label:<22} {rows:>7} rows   {per_call:?} per call");
}

/// The pre-P1.4 approach: rebuild and lowercase each event's haystack on every
/// query, and lowercase the data keys/values to answer a user filter.
fn legacy_contains(data: &evtx_viewer::model::SessionData, needle: &str) -> usize {
    let needle = needle.to_lowercase();
    data.events
        .iter()
        .filter(|ev| {
            let mut hay = String::new();
            hay.push_str(&ev.message);
            hay.push(' ');
            hay.push_str(&ev.event_id.to_string());
            hay.push(' ');
            hay.push_str(&ev.source);
            hay.push(' ');
            hay.push_str(&ev.computer);
            hay.push(' ');
            hay.push_str(&ev.channel);
            for (_, value) in ev.data.iter() {
                hay.push(' ');
                hay.push_str(value);
            }
            hay.to_lowercase().contains(&needle)
        })
        .count()
}

fn legacy_user(data: &evtx_viewer::model::SessionData, needle: &str) -> usize {
    data.events
        .iter()
        .filter(|ev| {
            ev.data.iter().any(|(key, value)| {
                key.to_lowercase().contains("username") && value.to_lowercase().contains(needle)
            })
        })
        .count()
}

fn compare(label: &str, legacy: impl Fn() -> usize, precomputed: impl Fn() -> usize) {
    let rounds = 5;
    let start = Instant::now();
    let mut rows = 0;
    for _ in 0..rounds {
        rows = legacy();
    }
    let before = start.elapsed() / rounds;

    let start = Instant::now();
    for _ in 0..rounds {
        rows = precomputed();
    }
    let after = start.elapsed() / rounds;
    println!("{label:<22} {rows:>7} rows   before {before:?}   after {after:?}");
}

#[test]
#[ignore = "benchmark: run with --ignored --nocapture"]
fn filter_latency_on_a_large_session() {
    let parse_start = Instant::now();
    let data = session(synthetic());
    let hay_bytes: usize = data.events.iter().map(|e| e.search_hay.len()).sum();
    println!(
        "built {} events in {:?}; search haystack {:.1} MB ({:.0} bytes/event)",
        data.events.len(),
        parse_start.elapsed(),
        hay_bytes as f64 / (1024.0 * 1024.0),
        hay_bytes as f64 / data.events.len() as f64,
    );

    timed("no filter", &[], &data);
    timed("level=Error", &[("level", "Error")], &data);
    timed("event_id=4625", &[("event_id", "4625")], &data);
    timed("user=svc_backup", &[("user", "svc_backup")], &data);
    timed("ip=10.0.1.7", &[("ip", "10.0.1.7")], &data);
    timed("search=svchost", &[("search", "svchost")], &data);
    timed(
        "search=/logon.*computer/",
        &[("search", "/logon.*computer/")],
        &data,
    );
    timed(
        "user+level+search",
        &[
            ("user", "svc_backup"),
            ("level", "Error"),
            ("search", "svchost"),
        ],
        &data,
    );

    println!("\nprecomputed field vs rebuilding it per query:");
    compare(
        "search=svchost",
        || legacy_contains(&data, "svchost"),
        || {
            let mut params = HashMap::new();
            params.insert("search".to_string(), "svchost".to_string());
            query::filter_events(&data, &params).len()
        },
    );
    compare(
        "user=svc_backup",
        || legacy_user(&data, "svc_backup"),
        || {
            let mut params = HashMap::new();
            params.insert("user".to_string(), "svc_backup".to_string());
            query::filter_events(&data, &params).len()
        },
    );
}
