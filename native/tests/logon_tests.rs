//! 4624/4634 pairing, including the cases a real log always contains.

mod common;

use common::logon_event;
use evtx_viewer::logon::build_logon_sessions;

#[test]
fn pairs_a_logon_with_its_logoff() {
    let events = vec![
        logon_event("1", 4624, 1_000, "alice", "0x1f", "10"),
        logon_event("2", 4634, 1_300, "alice", "0x1f", "10"),
    ];
    let report = build_logon_sessions(&events, 100);

    assert_eq!(report.paired, 1);
    assert_eq!(report.open, 0);
    assert!(!report.truncated);
    assert_eq!(report.sessions.len(), 1);

    let session = &report.sessions[0];
    assert_eq!(session.user, "alice");
    assert_eq!(session.logon_id, "0x1f");
    assert_eq!(session.logon_type, "10");
    assert_eq!(session.ip, "10.20.30.40");
    assert_eq!(session.computer, "DC01");
    assert_eq!(session.duration, 300);
    assert_eq!(session.record_id, "1");
}

#[test]
fn a_logon_without_a_logoff_stays_open() {
    let events = vec![
        logon_event("1", 4624, 1_000, "alice", "0x1f", "3"),
        logon_event("2", 4624, 1_100, "bob", "0x20", "3"),
    ];
    let report = build_logon_sessions(&events, 100);

    assert_eq!(report.paired, 0);
    assert_eq!(report.open, 2);
    assert!(report.sessions.is_empty());
}

#[test]
fn a_logoff_without_a_logon_is_ignored() {
    let events = vec![logon_event("1", 4634, 1_000, "alice", "0x1f", "3")];
    let report = build_logon_sessions(&events, 100);

    assert_eq!(report.paired, 0);
    assert_eq!(report.open, 0);
    assert!(report.sessions.is_empty());
}

#[test]
fn logon_ids_are_scoped_to_the_user() {
    // Two users share a logon id in this synthetic log; only the matching user
    // may consume the logoff.
    let events = vec![
        logon_event("1", 4624, 1_000, "alice", "0x1", "3"),
        logon_event("2", 4624, 1_010, "bob", "0x1", "3"),
        logon_event("3", 4634, 1_100, "bob", "0x1", "3"),
    ];
    let report = build_logon_sessions(&events, 100);

    assert_eq!(report.paired, 1);
    assert_eq!(report.open, 1);
    assert_eq!(report.sessions[0].user, "bob");
    assert_eq!(report.sessions[0].record_id, "2");
}

#[test]
fn events_are_ordered_by_timestamp_before_pairing() {
    // The log is written in reverse order; the logoff must not pair backwards.
    let events = vec![
        logon_event("2", 4634, 1_900, "alice", "0x1", "3"),
        logon_event("1", 4624, 1_000, "alice", "0x1", "3"),
    ];
    let report = build_logon_sessions(&events, 100);

    assert_eq!(report.paired, 1);
    assert_eq!(report.open, 0);
    assert_eq!(report.sessions[0].duration, 900);
}

#[test]
fn a_logoff_before_its_logon_cannot_pair() {
    let events = vec![
        logon_event("1", 4634, 900, "alice", "0x1", "3"),
        logon_event("2", 4624, 1_000, "alice", "0x1", "3"),
    ];
    let report = build_logon_sessions(&events, 100);

    assert_eq!(report.paired, 0);
    assert_eq!(report.open, 1);
}

#[test]
fn repeated_logons_with_one_id_pair_in_order() {
    let events = vec![
        logon_event("1", 4624, 1_000, "alice", "0x1", "3"),
        logon_event("2", 4624, 1_100, "alice", "0x1", "3"),
        logon_event("3", 4634, 1_200, "alice", "0x1", "3"),
        logon_event("4", 4634, 1_300, "alice", "0x1", "3"),
    ];
    let report = build_logon_sessions(&events, 100);

    assert_eq!(report.paired, 2);
    assert_eq!(report.open, 0);
}

#[test]
fn limit_truncates_rows_but_keeps_the_true_count() {
    let events = vec![
        logon_event("1", 4624, 1_000, "alice", "0x1", "3"),
        logon_event("2", 4634, 1_100, "alice", "0x1", "3"),
        logon_event("3", 4624, 1_200, "bob", "0x2", "3"),
        logon_event("4", 4634, 1_300, "bob", "0x2", "3"),
        logon_event("5", 4624, 1_400, "carol", "0x3", "3"),
        logon_event("6", 4634, 1_500, "carol", "0x3", "3"),
    ];
    let report = build_logon_sessions(&events, 2);

    assert_eq!(report.paired, 3);
    assert_eq!(report.sessions.len(), 2);
    assert!(report.truncated);
    // Newest first.
    assert_eq!(report.sessions[0].user, "carol");
}

#[test]
fn records_without_a_logon_id_are_skipped() {
    let mut logon = logon_event("1", 4624, 1_000, "alice", "", "3");
    logon.data = Box::new([]);
    let events = vec![logon];
    let report = build_logon_sessions(&events, 100);

    assert_eq!(report.paired, 0);
    assert_eq!(report.open, 0);
}
