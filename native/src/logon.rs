//! Logon report: pairs 4624 logons with their 4634 logoff by logon ID.

use std::collections::{HashMap, VecDeque};

use crate::model::{Event, LogonReport, LogonSession};

fn data_get<'a>(ev: &'a Event, key: &str) -> &'a str {
    ev.data_get(key).unwrap_or("")
}

fn non_empty<'a>(ev: &'a Event, key: &str) -> Option<&'a str> {
    match ev.data_get(key) {
        Some(v) if !v.is_empty() => Some(v),
        _ => None,
    }
}

pub fn build_logon_sessions(events: &[Event], limit: usize) -> LogonReport {
    let mut ordered: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, e)| (e.event_id == 4624 || e.event_id == 4634) && e.ts.is_some())
        .map(|(i, _)| i)
        .collect();
    // Stable sort by timestamp, matching Python's sorted(key=ts).
    ordered.sort_by_key(|&i| events[i].ts);

    let mut open_logons: HashMap<(String, String), VecDeque<usize>> = HashMap::new();
    let mut paired: Vec<LogonSession> = Vec::new();

    for &idx in &ordered {
        let ev = &events[idx];
        let logon_id = data_get(ev, "TargetLogonId").to_string();
        if logon_id.is_empty() {
            continue;
        }
        let user = non_empty(ev, "TargetUserName")
            .or_else(|| non_empty(ev, "SubjectUserName"))
            .unwrap_or("")
            .to_string();
        let key = (logon_id.clone(), user.clone());

        if ev.event_id == 4624 {
            open_logons.entry(key).or_default().push_back(idx);
            continue;
        }

        let Some(queue) = open_logons.get_mut(&key) else {
            continue;
        };
        let Some(logon_idx) = queue.pop_front() else {
            continue;
        };
        let logon = &events[logon_idx];
        let start = logon.ts;
        let end = ev.ts;
        let duration = (end.unwrap_or(0) - start.unwrap_or(0)).max(0);

        let computer = if !logon.computer.is_empty() {
            logon.computer.to_string()
        } else {
            ev.computer.to_string()
        };
        let ip = non_empty(logon, "IpAddress")
            .or_else(|| non_empty(ev, "IpAddress"))
            .unwrap_or("")
            .to_string();

        paired.push(LogonSession {
            user,
            logon_id,
            logon_type: data_get(logon, "LogonType").to_string(),
            computer,
            ip,
            start,
            end,
            start_time: logon.time.clone(),
            end_time: ev.time.clone(),
            duration,
            record_id: logon.record_id.clone(),
        });
    }

    let open_count: usize = open_logons.values().map(|q| q.len()).sum();
    // `paired.sort(key=start or 0, reverse=True)` is stable.
    paired.sort_by(|a, b| {
        b.start
            .unwrap_or(0)
            .cmp(&a.start.unwrap_or(0))
    });

    let paired_count = paired.len();
    let truncated = paired_count > limit;
    paired.truncate(limit);

    LogonReport {
        sessions: paired,
        paired: paired_count,
        open: open_count,
        truncated,
    }
}
