//! Investigation helpers: neighbours, failed-logon bursts and user timelines.

mod common;

use common::{event, logon_event, session};
use evtx_viewer::investigate;
use evtx_viewer::model::{Event, Level};

fn traffic(n: i64, step: i64) -> Vec<Event> {
    (0..n)
        .map(|i| {
            event(
                &format!("{}", i + 1),
                4688,
                Level::Information,
                1_000 + i * step,
                "Microsoft-Windows-Security-Auditing",
                "Security",
                "WS01",
                &format!("process {i}"),
                &[("TargetUserName", "alice")],
            )
        })
        .collect()
}

fn failed_logon(record_id: &str, ts: i64, user: &str, ip: &str) -> Event {
    event(
        record_id,
        4625,
        Level::Information,
        ts,
        "Microsoft-Windows-Security-Auditing",
        "Security",
        "DC01",
        "An account failed to log on",
        &[("TargetUserName", user), ("IpAddress", ip)],
    )
}

#[test]
fn neighbors_are_centred_and_chronological() {
    let data = session(traffic(10, 60)); // ts 1000, 1060 … 1540
    let found = investigate::neighbors(&data, "5", 120, 20, 20).expect("anchor exists");

    assert_eq!(found.window_seconds, 120);
    assert_eq!(found.record_id, "5");
    // Anchor at 1240 ± 120 → 1120, 1180, 1240, 1300, 1360.
    let ids: Vec<&str> = found.events.iter().map(|e| e.record_id.as_str()).collect();
    assert_eq!(ids, ["3", "4", "5", "6", "7"]);

    let anchor = found
        .events
        .iter()
        .find(|e| e.record_id == "5")
        .expect("anchor is included");
    assert_eq!(anchor.distance_seconds, 0);
    assert_eq!(anchor.user, "alice");

    let first = &found.events[0];
    assert_eq!(first.distance_seconds, -120);
    let last = found.events.last().expect("non-empty");
    assert_eq!(last.distance_seconds, 120);
    assert!(!found.truncated);
}

#[test]
fn neighbors_respect_the_before_and_after_caps() {
    let data = session(traffic(60, 60));
    let found = investigate::neighbors(&data, "30", 600, 3, 2).expect("anchor exists");
    assert_eq!(found.events.len(), 6, "3 before + anchor + 2 after");
    assert!(found.truncated, "the window held more events");
    let anchor = found
        .events
        .iter()
        .position(|e| e.record_id == "30")
        .expect("anchor included");
    assert_eq!(anchor, 3);
}

#[test]
fn neighbors_with_a_zero_window_returns_only_the_same_second() {
    let mut events = traffic(3, 60);
    events.push(event(
        "99",
        4624,
        Level::Information,
        1_120,
        "Microsoft-Windows-Security-Auditing",
        "Security",
        "WS01",
        "same second",
        &[],
    ));
    let data = session(events);
    let found = investigate::neighbors(&data, "3", 0, 20, 20).expect("anchor exists");
    let ids: Vec<&str> = found.events.iter().map(|e| e.record_id.as_str()).collect();
    assert_eq!(ids, ["3", "99"]);
}

#[test]
fn text_from_the_log_is_sanitised_before_it_is_returned() {
    let mut events = traffic(3, 60);
    events[0].message = "before\u{1b}[31mred\u{1b}[0m\u{200b}after".to_string();
    let data = session(events);
    let found = investigate::neighbors(&data, "1", 0, 20, 20).expect("anchor exists");
    assert_eq!(found.events[0].message.value, "beforeredafter");
    assert!(found.events[0].message.untrusted);
}

#[test]
fn neighbors_reject_unknown_or_untimed_records() {
    let data = session(traffic(3, 60));
    assert!(investigate::neighbors(&data, "nope", 300, 20, 20).is_err());

    let mut untimed = event(
        "1",
        4688,
        Level::Information,
        1_000,
        "src",
        "Security",
        "WS01",
        "no timestamp",
        &[],
    );
    untimed.ts = None;
    let data = session(vec![untimed]);
    assert!(investigate::neighbors(&data, "1", 300, 20, 20).is_err());
}

#[test]
fn failed_logon_bursts_group_by_user_and_ip() {
    let mut events: Vec<Event> = (0..6)
        .map(|i| failed_logon(&format!("{}", i + 1), 1_000 + i * 10, "alice", "10.0.0.9"))
        .collect();
    events.extend(
        (0..6).map(|i| failed_logon(&format!("{}", i + 100), 1_000 + i * 10, "bob", "10.0.0.7")),
    );

    let bursts = investigate::failed_logon_bursts(&events, 300, 5);
    assert_eq!(bursts.len(), 2);
    assert_eq!(bursts[0].count, 6);
    assert_eq!(bursts[0].record_ids.len(), 6);
    assert!(!bursts[0].evidence_truncated);
    assert_eq!(bursts[0].first_ts, Some(1_000));
    assert_eq!(bursts[0].last_ts, Some(1_050));

    let users: Vec<&str> = bursts.iter().map(|b| b.user.as_str()).collect();
    assert!(users.contains(&"alice") && users.contains(&"bob"));
}

#[test]
fn failed_logon_bursts_ignore_sparse_and_unrelated_events() {
    let sparse: Vec<Event> = (0..6)
        .map(|i| failed_logon(&format!("{}", i + 1), 1_000 + i * 500, "alice", "10.0.0.9"))
        .collect();
    assert!(investigate::failed_logon_bursts(&sparse, 300, 5).is_empty());

    let mut unrelated = sparse;
    unrelated.push(event(
        "50",
        4624,
        Level::Information,
        1_100,
        "src",
        "Security",
        "DC01",
        "successful logon",
        &[("TargetUserName", "alice"), ("IpAddress", "10.0.0.9")],
    ));
    assert!(investigate::failed_logon_bursts(&unrelated, 300, 5).is_empty());
}

#[test]
fn failed_logon_bursts_cap_evidence_and_floor_min_count() {
    let events: Vec<Event> = (0..25)
        .map(|i| failed_logon(&format!("{}", i + 1), 1_000 + i, "alice", "10.0.0.9"))
        .collect();
    let bursts = investigate::failed_logon_bursts(&events, 300, 5);
    assert_eq!(bursts[0].count, 25);
    assert_eq!(bursts[0].record_ids.len(), investigate::MAX_EVIDENCE);
    assert!(bursts[0].evidence_truncated);

    // min_count 1 is floored to 2: a single failure is not a burst.
    let single = vec![failed_logon("1", 1_000, "alice", "10.0.0.9")];
    assert!(investigate::failed_logon_bursts(&single, 300, 1).is_empty());
}

#[test]
fn user_logons_pair_and_describe_each_session() {
    let events = vec![
        logon_event("1", 4624, 1_000, "alice", "0x1", "10"),
        logon_event("2", 4634, 1_300, "alice", "0x1", "10"),
        logon_event("3", 4624, 1_100, "alice", "0x2", "3"),
    ];
    let report = investigate::logons_for_user(&events, "alice", 100);

    assert_eq!(report.paired, 1);
    assert_eq!(report.still_open, 1);
    assert_eq!(report.matched_logoffs, 1);
    assert_eq!(report.unmatched_logoffs, 0);
    assert_eq!(report.entries.len(), 3);
    assert!(!report.truncated);

    let closed = report
        .entries
        .iter()
        .find(|e| e.record_id == "1")
        .expect("logon entry");
    assert_eq!(closed.kind, "logon");
    assert_eq!(closed.status, "closed");
    assert_eq!(closed.duration_seconds, Some(300));
    assert_eq!(closed.paired_record_id.as_deref(), Some("2"));
    assert_eq!(closed.logon_type, "10");

    let open = report
        .entries
        .iter()
        .find(|e| e.record_id == "3")
        .expect("open logon");
    assert_eq!(open.status, "still_open");
    assert!(open.paired_record_id.is_none());
    assert!(open.duration_seconds.is_none());

    let logoff = report
        .entries
        .iter()
        .find(|e| e.record_id == "2")
        .expect("logoff entry");
    assert_eq!(logoff.status, "matched");
    assert_eq!(logoff.paired_record_id.as_deref(), Some("1"));
}

#[test]
fn user_logons_are_filtered_and_matched_case_insensitively() {
    let events = vec![
        logon_event("1", 4624, 1_000, "Alice", "0x1", "3"),
        logon_event("2", 4624, 1_050, "bob", "0x2", "3"),
        logon_event("3", 4634, 1_100, "alice", "0x1", "3"),
    ];
    let report = investigate::logons_for_user(&events, "ALICE", 100);
    assert_eq!(report.entries.len(), 2);
    assert_eq!(report.paired, 1);
    assert!(report.entries.iter().all(|e| e.record_id != "2"));
}

#[test]
fn user_logons_limit_truncates_rows_but_not_counts() {
    let mut events = Vec::new();
    for (i, user) in ["alice", "alice", "alice"].iter().enumerate() {
        let logon_id = format!("0x{}", i + 1);
        events.push(logon_event(
            &format!("{}", i * 2 + 1),
            4624,
            1_000 + i as i64 * 100,
            user,
            &logon_id,
            "3",
        ));
        events.push(logon_event(
            &format!("{}", i * 2 + 2),
            4634,
            1_050 + i as i64 * 100,
            user,
            &logon_id,
            "3",
        ));
    }
    let report = investigate::logons_for_user(&events, "alice", 2);
    assert_eq!(report.entries.len(), 2);
    assert_eq!(report.paired, 3);
    assert!(report.truncated);
    // Newest first.
    assert_eq!(report.entries[0].record_id, "6");
}

#[test]
fn user_logons_count_unmatched_logoffs() {
    let events = vec![logon_event("1", 4634, 1_000, "alice", "0x9", "3")];
    let report = investigate::logons_for_user(&events, "alice", 100);
    assert_eq!(report.paired, 0);
    assert_eq!(report.still_open, 0);
    assert_eq!(report.unmatched_logoffs, 1);
    assert_eq!(report.entries[0].status, "unmatched");
}
