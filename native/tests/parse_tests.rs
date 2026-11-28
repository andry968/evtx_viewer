//! Parsing the bundled .evtx fixtures. No network access, no downloads.

mod common;

use common::fixture;
use evtx_viewer::model::is_notable;
use evtx_viewer::parse;

const LOGON: &str = "CA_4624_4625_LogonType2_LogonProc_chrome.evtx";
const KERBEROS: &str = "kerberos_pwd_spray_4771.evtx";
const RDP: &str = "DE_RDP_Tunneling_4624.evtx";

fn parse_fixture(name: &str) -> parse::ParseOutcome {
    let path = fixture(name);
    assert!(path.exists(), "missing fixture {}", path.display());
    parse::parse_file(&path, |_, _, _| {}).expect("fixture parses")
}

#[test]
fn every_fixture_parses_cleanly() {
    for name in [LOGON, KERBEROS, RDP] {
        let out = parse_fixture(name);
        assert!(!out.events.is_empty(), "{name} produced no events");
        assert_eq!(out.stats.errors, 0, "{name} reported parse errors");
        assert_eq!(out.stats.chunks_failed, 0, "{name} lost a chunk");
        assert!(
            out.stats.issues.is_empty(),
            "{name} recorded parse issues: {:?}",
            out.stats.issues
        );
        assert!(out.stats.chunks_total >= 1);
    }
}

#[test]
fn logon_fixture_contains_logon_records() {
    let out = parse_fixture(LOGON);
    let ids: Vec<u32> = out.events.iter().map(|e| e.event_id).collect();
    assert!(ids.contains(&4624), "no successful logon in the fixture");
    assert!(
        out.events
            .iter()
            .any(|e| e.data_get("TargetUserName").is_some()),
        "logon records should carry TargetUserName"
    );
    assert!(out.events.iter().all(|e| !e.record_id.is_empty()));
    assert!(out.events.iter().all(|e| e.chunk == 0));
}

#[test]
fn kerberos_fixture_contains_preauth_failures() {
    let out = parse_fixture(KERBEROS);
    assert!(
        out.events.iter().any(|e| e.event_id == 4771),
        "expected 4771 Kerberos pre-authentication failures"
    );
}

#[test]
fn notable_flags_come_from_the_catalog() {
    let out = parse_fixture(LOGON);
    for event in &out.events {
        assert_eq!(
            event.notable,
            is_notable(event.event_id),
            "event {} disagrees with the catalog",
            event.event_id
        );
    }
    assert!(
        out.events.iter().any(|e| e.notable && e.event_id == 4624),
        "4624 is a high triage priority id"
    );
}

#[test]
fn raw_xml_can_be_re_rendered_from_the_chunk() {
    let path = fixture(RDP);
    let out = parse::parse_file(&path, |_, _, _| {}).expect("fixture parses");
    let event = out.events.first().expect("at least one event");

    let xml = parse::render_record(&path, event.chunk, event.rec_no).expect("record renders");
    assert!(xml.contains("<Event"), "raw XML should be an Event record");
    assert!(
        xml.contains(&event.record_id),
        "raw XML should carry record id {}",
        event.record_id
    );
}

#[test]
fn finalize_builds_the_indexes_and_lookups() {
    let out = parse_fixture(LOGON);
    let count = out.events.len();
    let first_id = out.events[0].record_id.clone();

    let data = parse::finalize(out.events, out.stats, &fixture(LOGON));

    assert_eq!(data.len(), count);
    assert_eq!(data.errors, 0);
    assert!(data.parse_issues.is_empty());
    assert!(!data.top_event_ids.is_empty());
    assert!(!data.top_sources.is_empty());
    assert_eq!(data.indexes.time_asc.len(), count);
    assert_eq!(data.indexes.ts_values.len(), count);
    assert!(!data.timeline.buckets.is_empty());

    let level_sum: u64 = data.level_counts.iter().map(|(_, n)| n).sum();
    assert_eq!(level_sum, count as u64);

    let found = data.find_record(&first_id).expect("record lookup works");
    assert_eq!(found.record_id, first_id);
    assert!(data.find_record("no-such-record").is_none());
}

#[test]
fn a_missing_file_is_an_error_not_a_panic() {
    let path = fixture("does-not-exist.evtx");
    assert!(parse::parse_file(&path, |_, _, _| {}).is_err());
}
