//! Investigation helpers behind the MCP tools: what happened around a record,
//! which failed-logon bursts exist, and one user's logon timeline.
//!
//! Everything here is deterministic and returns facts (record ids, counts,
//! timestamps); the conclusions are left to the agent or analyst.

use std::collections::{HashMap, VecDeque};

use rmcp::schemars;
use schemars::JsonSchema;
use serde::Serialize;

use crate::findings::densest_window;
use crate::model::{Event, SessionData, Untrusted};
use crate::sanitize;

pub const MAX_NEIGHBORS: usize = 40;
pub const MAX_BURSTS: usize = 100;
pub const MAX_EVIDENCE: usize = 20;
pub const MAX_USER_LOGONS: usize = 200;
pub const MAX_BURST_WINDOW: i64 = 86_400;
pub const MIN_BURST_COUNT: usize = 2;
const MESSAGE_CAP: usize = 2000;

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct NeighborRow {
    pub record_id: String,
    pub event_id: u32,
    pub event_title: String,
    pub level: String,
    pub time: String,
    pub ts: Option<i64>,
    pub source: String,
    pub channel: String,
    pub computer: String,
    pub user: String,
    pub message: Untrusted<String>,
    /// Seconds relative to the anchor record (negative = before it).
    pub distance_seconds: i64,
    pub notable: bool,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct NeighborsData {
    pub record_id: String,
    pub window_seconds: i64,
    pub events: Vec<NeighborRow>,
    /// More events fell inside the window than the caps allowed through.
    pub truncated: bool,
}

/// Events around `record_id` inside `window_seconds`, chronological, at most
/// `MAX_NEIGHBORS` of them.
pub fn neighbors(
    data: &SessionData,
    record_id: &str,
    window_seconds: i64,
    before: usize,
    after: usize,
) -> Result<NeighborsData, String> {
    let Some(&target_index) = data.by_record_id.get(record_id) else {
        return Err(format!("record_id {record_id} not found in this session"));
    };
    let target = &data.events[target_index];
    let Some(target_ts) = target.ts else {
        return Err(format!(
            "record {record_id} has no timestamp to anchor a window"
        ));
    };
    let window = window_seconds.clamp(0, 86_400);
    let mut before = before.min(MAX_NEIGHBORS / 2);
    let mut after = after.min(MAX_NEIGHBORS / 2);
    while before + after + 1 > MAX_NEIGHBORS {
        if after >= before {
            after -= 1;
        } else {
            before -= 1;
        }
    }

    let mut candidates: Vec<u32> = Vec::new();
    for &i in &data.indexes.time_asc {
        if let Some(ts) = data.events[i as usize].ts {
            if ts >= target_ts - window && ts <= target_ts + window {
                candidates.push(i);
            }
        }
    }

    let position = candidates
        .iter()
        .position(|&i| i as usize == target_index)
        .ok_or_else(|| "anchor record is missing from the time index".to_string())?;
    let start = position.saturating_sub(before);
    let end = (position + after + 1).min(candidates.len());
    let truncated = start > 0 || end < candidates.len();

    let events = candidates[start..end]
        .iter()
        .map(|&i| {
            let event = &data.events[i as usize];
            NeighborRow {
                record_id: event.record_id.clone(),
                event_id: event.event_id,
                event_title: crate::model::security_label(event.event_id)
                    .unwrap_or("")
                    .to_string(),
                level: event.level.as_str().to_string(),
                time: event.time.clone(),
                ts: event.ts,
                source: sanitize::clean(&event.source),
                channel: sanitize::clean(&event.channel),
                computer: sanitize::clean(&event.computer),
                user: sanitize::clean(&user_of(event)),
                message: Untrusted::from_log(cap_chars(
                    &sanitize::clean(&event.message),
                    MESSAGE_CAP,
                )),
                distance_seconds: event.ts.unwrap_or(target_ts) - target_ts,
                notable: event.notable,
            }
        })
        .collect();

    Ok(NeighborsData {
        record_id: record_id.to_string(),
        window_seconds: window,
        events,
        truncated,
    })
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct BurstGroup {
    pub user: String,
    pub ip: String,
    pub count: usize,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
    pub first_time: String,
    pub last_time: String,
    pub record_ids: Vec<String>,
    pub evidence_truncated: bool,
}

/// Failed logons (4625) grouped by user + source address, keeping only groups
/// whose densest window reaches `min_count`.
pub fn failed_logon_bursts(
    events: &[Event],
    window_seconds: i64,
    min_count: usize,
) -> Vec<BurstGroup> {
    let window = window_seconds.clamp(1, MAX_BURST_WINDOW);
    let min_count = min_count.max(MIN_BURST_COUNT);

    let mut order: Vec<u32> = (0..events.len() as u32)
        .filter(|&i| events[i as usize].ts.is_some())
        .collect();
    order.sort_by_key(|&i| events[i as usize].ts.unwrap_or(0));

    let mut groups: HashMap<(String, String), Vec<u32>> = HashMap::new();
    for &i in &order {
        let event = &events[i as usize];
        if event.event_id != 4625 {
            continue;
        }
        let user = event.data_get("TargetUserName").unwrap_or("").to_string();
        let ip = event.data_get("IpAddress").unwrap_or("").to_string();
        groups.entry((user, ip)).or_default().push(i);
    }

    let mut bursts: Vec<BurstGroup> = Vec::new();
    for ((user, ip), idxs) in groups {
        let Some((window_idxs, count)) = densest_window(events, &idxs, window) else {
            continue;
        };
        if count < min_count {
            continue;
        }
        let first = &events[window_idxs[0] as usize];
        let last = &events[*window_idxs.last().expect("non-empty window") as usize];
        let record_ids: Vec<String> = window_idxs
            .iter()
            .take(MAX_EVIDENCE)
            .map(|&i| events[i as usize].record_id.clone())
            .collect();
        bursts.push(BurstGroup {
            user: sanitize::clean(&user),
            ip: sanitize::clean(&ip),
            count,
            first_ts: first.ts,
            last_ts: last.ts,
            first_time: first.time.clone(),
            last_time: last.time.clone(),
            evidence_truncated: window_idxs.len() > record_ids.len(),
            record_ids,
        });
    }

    bursts.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.first_ts.unwrap_or(0).cmp(&b.first_ts.unwrap_or(0)))
    });
    bursts.truncate(MAX_BURSTS);
    bursts
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct LogonActivity {
    pub record_id: String,
    pub event_id: u32,
    /// `logon` (4624) or `logoff` (4634).
    pub kind: String,
    pub time: String,
    pub ts: Option<i64>,
    pub logon_id: String,
    pub logon_type: String,
    pub computer: String,
    pub ip: String,
    /// `closed`, `still_open`, `matched` or `unmatched`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paired_record_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct UserLogons {
    pub user: String,
    /// Logons that found their 4634.
    pub paired: usize,
    /// Logons still open at the end of the log.
    pub still_open: usize,
    /// Logoffs that matched a logon.
    pub matched_logoffs: usize,
    /// Logoffs with no matching logon in this log.
    pub unmatched_logoffs: usize,
    /// Newest first, capped at `limit`.
    pub entries: Vec<LogonActivity>,
    pub truncated: bool,
}

/// One user's 4624/4634 timeline, paired by logon id.
pub fn logons_for_user(events: &[Event], user: &str, limit: usize) -> UserLogons {
    let needle = user.trim().to_lowercase();
    let limit = limit.clamp(1, MAX_USER_LOGONS);

    let mut ordered: Vec<u32> = events
        .iter()
        .enumerate()
        .filter(|(_, event)| event.event_id == 4624 || event.event_id == 4634)
        .filter(|(_, event)| user_of(event).to_lowercase().contains(needle.as_str()))
        .map(|(i, _)| i as u32)
        .collect();
    ordered.sort_by_key(|&i| events[i as usize].ts.unwrap_or(0));

    struct Entry {
        event_id: u32,
        paired: Option<usize>,
        duration: Option<i64>,
        ts: Option<i64>,
    }
    let mut entries: Vec<Entry> = ordered
        .iter()
        .map(|&i| Entry {
            event_id: events[i as usize].event_id,
            paired: None,
            duration: None,
            ts: events[i as usize].ts,
        })
        .collect();

    let mut pending: HashMap<String, VecDeque<usize>> = HashMap::new();
    for (position, &index) in ordered.iter().enumerate() {
        let event = &events[index as usize];
        let logon_id = event
            .data_get("TargetLogonId")
            .unwrap_or("")
            .trim()
            .to_string();
        if logon_id.is_empty() {
            continue;
        }
        if event.event_id == 4624 {
            pending.entry(logon_id).or_default().push_back(position);
            continue;
        }
        let Some(logon_position) = pending
            .get_mut(&logon_id)
            .and_then(|queue| queue.pop_front())
        else {
            continue;
        };
        let duration = match (entries[logon_position].ts, entries[position].ts) {
            (Some(start), Some(end)) => Some((end - start).max(0)),
            _ => None,
        };
        entries[logon_position].paired = Some(position);
        entries[logon_position].duration = duration;
        entries[position].paired = Some(logon_position);
        entries[position].duration = duration;
    }

    let mut paired = 0usize;
    let mut still_open = 0usize;
    let mut matched_logoffs = 0usize;
    let mut unmatched_logoffs = 0usize;
    for entry in &entries {
        if entry.event_id == 4624 {
            if entry.paired.is_some() {
                paired += 1;
            } else {
                still_open += 1;
            }
        } else if entry.paired.is_some() {
            matched_logoffs += 1;
        } else {
            unmatched_logoffs += 1;
        }
    }

    let activities: Vec<LogonActivity> = ordered
        .iter()
        .enumerate()
        .map(|(position, &index)| {
            let event = &events[index as usize];
            let entry = &entries[position];
            let (status, paired_record_id) = match (entry.event_id, entry.paired) {
                (4624, Some(other)) => (
                    "closed",
                    Some(events[ordered[other] as usize].record_id.clone()),
                ),
                (4624, None) => ("still_open", None),
                (_, Some(other)) => (
                    "matched",
                    Some(events[ordered[other] as usize].record_id.clone()),
                ),
                (_, None) => ("unmatched", None),
            };
            LogonActivity {
                record_id: event.record_id.clone(),
                event_id: entry.event_id,
                kind: if entry.event_id == 4624 {
                    "logon".to_string()
                } else {
                    "logoff".to_string()
                },
                time: event.time.clone(),
                ts: entry.ts,
                logon_id: sanitize::clean(event.data_get("TargetLogonId").unwrap_or("")),
                logon_type: sanitize::clean(event.data_get("LogonType").unwrap_or("")),
                computer: sanitize::clean(&event.computer),
                ip: sanitize::clean(
                    event
                        .data_get("IpAddress")
                        .filter(|v| !v.is_empty() && *v != "-")
                        .unwrap_or(""),
                ),
                status: status.to_string(),
                paired_record_id,
                duration_seconds: entry.duration,
            }
        })
        .collect();

    // Newest first, like the logon-session report.
    let mut activities = activities;
    activities.reverse();
    let truncated = activities.len() > limit;
    activities.truncate(limit);

    UserLogons {
        user: sanitize::clean(user),
        paired,
        still_open,
        matched_logoffs,
        unmatched_logoffs,
        entries: activities,
        truncated,
    }
}

fn user_of(event: &Event) -> String {
    event
        .data_get("TargetUserName")
        .filter(|v| !v.is_empty())
        .or_else(|| event.data_get("SubjectUserName"))
        .unwrap_or("")
        .to_string()
}

fn cap_chars(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_string();
    }
    value.chars().take(max).collect()
}
