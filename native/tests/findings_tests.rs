//! The findings engine: bursts, single-event rules, filters and evidence caps.

mod common;

use common::event;
use evtx_viewer::catalog::Priority;
use evtx_viewer::findings::{self, MAX_EVIDENCE};
use evtx_viewer::model::Event;
use evtx_viewer::model::Level;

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
        &[
            ("TargetUserName", user),
            ("IpAddress", ip),
            ("LogonType", "3"),
        ],
    )
}

fn logs_cleared(record_id: &str, ts: i64) -> Event {
    event(
        record_id,
        1102,
        Level::Information,
        ts,
        "Microsoft-Windows-Eventlog",
        "Security",
        "DC01",
        "The audit log was cleared",
        &[("SubjectUserName", "admin")],
    )
}

fn ids(values: &[u32]) -> Vec<String> {
    values.iter().map(|v| v.to_string()).collect()
}

#[test]
fn burst_fires_at_the_threshold_and_not_below_it() {
    let below: Vec<Event> = (0..4)
        .map(|i| failed_logon(&format!("{}", i + 1), 1_000 + i * 10, "alice", "10.0.0.9"))
        .collect();
    let found = findings::evaluate(&below, Some(&ids(&[])), None);
    assert!(
        found.iter().all(|f| f.rule_id != "failed_logon_burst"),
        "four failures must not reach min_count 5"
    );

    let at_threshold: Vec<Event> = (0..5)
        .map(|i| failed_logon(&format!("{}", i + 1), 1_000 + i * 10, "alice", "10.0.0.9"))
        .collect();
    let found = findings::evaluate(&at_threshold, None, None);
    let burst = found
        .iter()
        .find(|f| f.rule_id == "failed_logon_burst")
        .expect("five failures in 40s must fire");
    assert_eq!(burst.count, 5);
    assert_eq!(burst.priority, Priority::High);
    assert_eq!(burst.evidence.len(), 5);
    assert!(burst.mitre.iter().any(|t| t == "T1110"));
    assert!(burst.summary.contains("failed_logon_burst"));
    assert!(!burst.rationale.is_empty());
}

#[test]
fn a_window_that_never_holds_enough_does_not_fire() {
    // Five failures, one every 100s: any 300s window holds at most four.
    let events: Vec<Event> = (0..5)
        .map(|i| failed_logon(&format!("{}", i + 1), 1_000 + i * 100, "alice", "10.0.0.9"))
        .collect();
    let found = findings::evaluate(&events, None, None);
    assert!(found.iter().all(|f| f.rule_id != "failed_logon_burst"));
}

#[test]
fn bursts_are_scoped_to_account_and_source() {
    let mut events: Vec<Event> = (0..3)
        .map(|i| failed_logon(&format!("{}", i + 1), 1_000 + i * 10, "alice", "10.0.0.9"))
        .collect();
    events.extend(
        (0..3).map(|i| failed_logon(&format!("{}", i + 4), 1_010 + i * 10, "alice", "10.0.0.7")),
    );
    let found = findings::evaluate(&events, None, None);
    assert!(
        found.iter().all(|f| f.rule_id != "failed_logon_burst"),
        "three failures per source is below the threshold"
    );
}

#[test]
fn evidence_is_capped_but_the_count_is_not() {
    let events: Vec<Event> = (0..25)
        .map(|i| failed_logon(&format!("{}", i + 1), 1_000 + i, "alice", "10.0.0.9"))
        .collect();
    let found = findings::evaluate(&events, None, None);
    let burst = found
        .iter()
        .find(|f| f.rule_id == "failed_logon_burst")
        .expect("25 failures in 25s must fire");
    assert_eq!(burst.count, 25);
    assert_eq!(burst.evidence.len(), MAX_EVIDENCE);
    assert!(burst.evidence_truncated);
}

#[test]
fn single_event_rules_report_the_matching_record() {
    let events = vec![logs_cleared("77", 1_500)];
    let found = findings::evaluate(&events, None, None);
    let cleared = found
        .iter()
        .find(|f| f.rule_id == "audit_log_cleared")
        .expect("1102 is a critical finding");
    assert_eq!(cleared.priority, Priority::Critical);
    assert_eq!(cleared.count, 1);
    assert_eq!(cleared.evidence, ["77"]);
    assert_eq!(cleared.first_ts, Some(1_500));
    assert!(cleared.group.is_empty());
}

#[test]
fn priority_filter_and_rule_filter_are_honoured() {
    let events = vec![logs_cleared("1", 1_000)];
    let high = findings::evaluate(&events, None, Some(Priority::High));
    assert!(high.iter().any(|f| f.rule_id == "audit_log_cleared"));

    let critical_only = findings::evaluate(&events, None, Some(Priority::Critical));
    assert_eq!(critical_only.len(), 1);
    assert_eq!(critical_only[0].rule_id, "audit_log_cleared");

    let only_time = findings::evaluate(&events, Some(&ids(&[0])), None);
    assert!(
        only_time.iter().all(|f| f.rule_id == "0"),
        "an unknown rule filter must match nothing"
    );

    let only_cleared = findings::evaluate(&events, Some(&ids(&[1102])), None);
    assert!(
        only_cleared.is_empty(),
        "the filter takes rule ids, not event ids"
    );
}

#[test]
fn findings_are_sorted_by_priority_then_size() {
    let mut events: Vec<Event> = (0..5)
        .map(|i| failed_logon(&format!("{}", i + 1), 1_000 + i * 10, "alice", "10.0.0.9"))
        .collect();
    events.push(logs_cleared("99", 2_000));

    let found = findings::evaluate(&events, None, None);
    assert!(!found.is_empty());
    assert_eq!(found[0].priority, Priority::Critical);
    assert_eq!(found[0].rule_id, "audit_log_cleared");
    assert!(found
        .windows(2)
        .all(|pair| pair[0].priority >= pair[1].priority));
}

#[test]
fn every_finding_names_its_group_and_reason() {
    let events: Vec<Event> = (0..5)
        .map(|i| failed_logon(&format!("{}", i + 1), 1_000 + i * 10, "alice", "10.0.0.9"))
        .collect();
    let found = findings::evaluate(&events, None, None);
    let burst = found
        .iter()
        .find(|f| f.rule_id == "failed_logon_burst")
        .expect("burst");
    let group: Vec<(&str, &str)> = burst
        .group
        .iter()
        .map(|(field, value)| (field.as_str(), value.as_str()))
        .collect();
    assert_eq!(
        group,
        [("TargetUserName", "alice"), ("IpAddress", "10.0.0.9")]
    );
    assert_eq!(burst.first_time, "1970-01-01 00:16:40");
    assert_eq!(burst.last_time, "1970-01-01 00:17:20");
}

#[test]
fn overrides_floor_the_count_and_ignore_unrelated_events() {
    let rules = vec!["failed_logon_burst".to_string()];
    let overrides = findings::Overrides {
        window_seconds: Some(300),
        min_count: Some(1),
    };

    // min_count 1 is floored to 2: a single failure is not a burst.
    let single = vec![failed_logon("1", 1_000, "alice", "10.0.0.9")];
    let found = findings::evaluate_with(&single, Some(&rules), None, overrides);
    assert!(found.is_empty());

    let mut events: Vec<Event> = (0..5)
        .map(|i| failed_logon(&format!("{}", i + 1), 1_000 + i * 10, "alice", "10.0.0.9"))
        .collect();
    events.push(event(
        "50",
        4624,
        Level::Information,
        1_010,
        "src",
        "Security",
        "DC01",
        "successful logon",
        &[("TargetUserName", "alice"), ("IpAddress", "10.0.0.9")],
    ));
    let found = findings::evaluate_with(&events, Some(&rules), None, overrides);
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].count, 5,
        "4624 is not part of a failed-logon burst"
    );
}

#[test]
fn a_burst_without_a_source_address_still_fires() {
    let events: Vec<Event> = (0..5)
        .map(|i| failed_logon(&format!("{}", i + 1), 1_000 + i * 10, "alice", ""))
        .collect();
    let found = findings::evaluate(&events, None, None);
    let burst = found
        .iter()
        .find(|f| f.rule_id == "failed_logon_burst")
        .expect("five failures in 40s must fire even without an IP");
    assert_eq!(
        burst.group,
        [
            ("TargetUserName".to_string(), "alice".to_string()),
            ("IpAddress".to_string(), String::new()),
        ]
    );
}

#[test]
fn separate_accounts_and_sources_become_separate_findings() {
    let mut events: Vec<Event> = (0..6)
        .map(|i| failed_logon(&format!("{}", i + 1), 1_000 + i * 10, "alice", "10.0.0.9"))
        .collect();
    events.extend(
        (0..6).map(|i| failed_logon(&format!("{}", i + 100), 1_000 + i * 10, "bob", "10.0.0.7")),
    );
    let found = findings::evaluate(&events, None, None);
    let bursts: Vec<_> = found
        .iter()
        .filter(|f| f.rule_id == "failed_logon_burst")
        .collect();
    assert_eq!(bursts.len(), 2);
    assert_eq!(bursts[0].count, 6);
    assert_eq!(bursts[0].evidence.len(), 6);
    let users: Vec<&str> = bursts
        .iter()
        .map(|f| {
            f.group
                .iter()
                .find(|(key, _)| key == "TargetUserName")
                .map(|(_, value)| value.as_str())
                .unwrap_or("")
        })
        .collect();
    assert!(users.contains(&"alice") && users.contains(&"bob"));
}
