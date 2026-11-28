//! Filtering, free-text search, sorting and time ranges over a synthetic log.

mod common;

use common::{event, params, record_ids, session};
use evtx_viewer::model::Level;
use evtx_viewer::query;

fn log() -> evtx_viewer::model::SessionData {
    session(vec![
        event(
            "1",
            4624,
            Level::Information,
            1_000,
            "Microsoft-Windows-Security-Auditing",
            "Security",
            "DC01",
            "An account was successfully logged on",
            &[
                ("TargetUserName", "alice"),
                ("IpAddress", "10.0.0.5"),
                ("LogonType", "10"),
            ],
        ),
        event(
            "2",
            4625,
            Level::Information,
            1_060,
            "Microsoft-Windows-Security-Auditing",
            "Security",
            "DC01",
            "An account failed to log on",
            &[("TargetUserName", "bob"), ("IpAddress", "10.0.0.9")],
        ),
        event(
            "3",
            4688,
            Level::Information,
            1_120,
            "Microsoft-Windows-Security-Auditing",
            "Security",
            "WS01",
            "Process Created powershell.exe",
            &[
                ("TargetUserName", "alice"),
                ("NewProcessName", "powershell.exe"),
            ],
        ),
        event(
            "4",
            1102,
            Level::Warning,
            1_180,
            "Microsoft-Windows-Eventlog",
            "Security",
            "DC01",
            "The audit log was cleared",
            &[],
        ),
        event(
            "5",
            7045,
            Level::Information,
            1_240,
            "Service Control Manager",
            "System",
            "WS01",
            "A service was installed: helper_svc",
            &[("ServiceName", "helper_svc")],
        ),
        event(
            "6",
            4104,
            Level::Verbose,
            1_300,
            "Microsoft-Windows-PowerShell",
            "Microsoft-Windows-PowerShell/Operational",
            "WS01",
            "Script block logging: Invoke-Mimikatz",
            &[],
        ),
        event(
            "7",
            7036,
            Level::Information,
            1_360,
            "Service Control Manager",
            "System",
            "WS01",
            "A service entered the running state",
            &[],
        ),
    ])
}

#[test]
fn unfiltered_returns_record_order() {
    let data = log();
    let idxs = query::filter_events(&data, &params(&[]));
    assert_eq!(
        record_ids(&data, &idxs),
        ["1", "2", "3", "4", "5", "6", "7"]
    );
}

#[test]
fn filters_by_level_and_event_id() {
    let data = log();

    let idxs = query::filter_events(&data, &params(&[("level", "Warning")]));
    assert_eq!(record_ids(&data, &idxs), ["4"]);

    let idxs = query::filter_events(&data, &params(&[("level", "Error,Critical")]));
    assert!(idxs.is_empty());

    let idxs = query::filter_events(&data, &params(&[("event_id", "4625")]));
    assert_eq!(record_ids(&data, &idxs), ["2"]);

    let idxs = query::filter_events(&data, &params(&[("event_id", "4624,4625")]));
    assert_eq!(record_ids(&data, &idxs), ["1", "2"]);
}

#[test]
fn filters_by_user_ip_source_and_channel() {
    let data = log();

    let idxs = query::filter_events(&data, &params(&[("user", "alice")]));
    assert_eq!(record_ids(&data, &idxs), ["1", "3"]);

    let idxs = query::filter_events(&data, &params(&[("ip", "10.0.0.")]));
    assert_eq!(record_ids(&data, &idxs), ["1", "2"]);

    let idxs = query::filter_events(&data, &params(&[("source", "service control")]));
    assert_eq!(record_ids(&data, &idxs), ["5", "7"]);

    let idxs = query::filter_events(&data, &params(&[("channel", "Security")]));
    assert_eq!(record_ids(&data, &idxs), ["1", "2", "3", "4"]);
}

#[test]
fn different_filters_are_anded() {
    let data = log();
    let idxs = query::filter_events(
        &data,
        &params(&[("level", "Warning"), ("event_id", "4625")]),
    );
    assert!(idxs.is_empty(), "a warning 4625 must not exist");

    let idxs = query::filter_events(&data, &params(&[("notable", "1"), ("channel", "System")]));
    assert_eq!(record_ids(&data, &idxs), ["5"]);
}

#[test]
fn free_text_negation_and_regex() {
    let data = log();

    let idxs = query::filter_events(&data, &params(&[("search", "account failed")]));
    assert_eq!(record_ids(&data, &idxs), ["2"]);

    let idxs = query::filter_events(&data, &params(&[("search", "-service")]));
    assert_eq!(idxs.len(), 5, "both System service events are excluded");

    let idxs = query::filter_events(&data, &params(&[("search", "/462[45]/")]));
    assert_eq!(record_ids(&data, &idxs), ["1", "2"]);

    let idxs = query::filter_events(&data, &params(&[("search", "account -bob")]));
    assert_eq!(record_ids(&data, &idxs), ["1"]);
}

#[test]
fn search_covers_event_data_values() {
    let data = log();
    let idxs = query::filter_events(&data, &params(&[("search", "invoke-mimikatz")]));
    assert_eq!(record_ids(&data, &idxs), ["6"]);

    let idxs = query::filter_events(&data, &params(&[("search", "helper_svc")]));
    assert_eq!(record_ids(&data, &idxs), ["5"]);
}

#[test]
fn sorting_uses_the_precomputed_orders() {
    let data = log();

    let idxs = query::filter_events(&data, &params(&[("sort", "time"), ("dir", "desc")]));
    assert_eq!(record_ids(&data, &idxs).first(), Some(&"7"));

    let idxs = query::filter_events(&data, &params(&[("sort", "time"), ("dir", "asc")]));
    assert_eq!(record_ids(&data, &idxs).first(), Some(&"1"));

    let idxs = query::filter_events(&data, &params(&[("sort", "level")]));
    assert_eq!(
        record_ids(&data, &idxs),
        ["4", "1", "2", "3", "5", "7", "6"]
    );
}

#[test]
fn time_range_is_inclusive() {
    let data = log();
    let idxs = query::filter_events(&data, &params(&[("from", "1100"), ("to", "1250")]));
    assert_eq!(record_ids(&data, &idxs), ["3", "4", "5"]);

    let idxs = query::filter_events(&data, &params(&[("from", "1300")]));
    assert_eq!(record_ids(&data, &idxs), ["6", "7"]);
}

#[test]
fn indexes_agree_with_the_events() {
    let data = log();
    assert_eq!(data.indexes.time_asc.len(), data.len());
    assert_eq!(data.indexes.ts_values.len(), data.len());
    assert_eq!(
        data.indexes.event_id_buckets.get(&4625).map(Vec::len),
        Some(1)
    );
    assert_eq!(
        data.indexes.level_buckets.get("Security").map(Vec::len),
        None,
        "levels are bucketed by severity, not by channel"
    );
    assert_eq!(data.by_record_id.get("5"), Some(&4));
}
