//! Filtering, searching and ordering — a 1:1 port of the old Flask
//! `filter_events` so the UI sees the same rows in the same order.

use std::collections::HashMap;

use regex::{Regex, RegexBuilder};

use crate::model::{Event, SessionData};

pub enum Matcher {
    Literal(String),
    Regex(Regex),
}

pub struct SearchTerm {
    pub negate: bool,
    pub matcher: Matcher,
}

pub fn terms(value: Option<&String>) -> Vec<String> {
    match value {
        Some(v) => v
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        None => Vec::new(),
    }
}

pub fn int_arg(value: Option<&String>) -> Option<i64> {
    value.and_then(|v| v.parse::<i64>().ok())
}

/// Splits free text into (negated, matcher) pairs. `/re/` is a regex.
pub fn search_terms(value: Option<&String>) -> Vec<SearchTerm> {
    let Some(value) = value else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for raw in value.split_whitespace() {
        let mut raw = raw;
        let negate = raw.starts_with('-') && raw.len() > 1;
        if negate {
            raw = &raw[1..];
        }
        if raw.len() >= 3 && raw.starts_with('/') && raw.ends_with('/') {
            let pattern = &raw[1..raw.len() - 1];
            if pattern.len() <= 200 {
                if let Ok(re) = RegexBuilder::new(pattern).case_insensitive(true).build() {
                    out.push(SearchTerm {
                        negate,
                        matcher: Matcher::Regex(re),
                    });
                    continue;
                }
            }
        }
        out.push(SearchTerm {
            negate,
            matcher: Matcher::Literal(raw.to_lowercase()),
        });
    }
    out
}

fn data_matches(ev: &Event, needles: &[String], key_hints: &[&str]) -> bool {
    for (key, value) in ev.data.iter() {
        let lower_key = key.to_lowercase();
        if key_hints.iter().any(|hint| lower_key.contains(hint)) {
            let lower_val = value.to_lowercase();
            if needles.iter().any(|n| lower_val.contains(n)) {
                return true;
            }
        }
    }
    false
}

fn event_matches(ev: &Event, terms: &[SearchTerm]) -> bool {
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
    let hay = hay.to_lowercase();

    for term in terms {
        let hit = match &term.matcher {
            Matcher::Regex(re) => re.is_match(&hay),
            Matcher::Literal(lit) => hay.contains(lit),
        };
        if hit == term.negate {
            return false;
        }
    }
    true
}

pub struct SortSpec {
    pub key: Option<&'static str>,
    pub descending: bool,
}

pub fn sort_spec(params: &HashMap<String, String>) -> SortSpec {
    let key = match params.get("sort").map(|s| s.as_str()) {
        Some("level") => Some("level"),
        Some("time") => Some("time"),
        _ => None,
    };
    let descending = params
        .get("dir")
        .map(|v| v.to_lowercase() == "desc")
        .unwrap_or(false);
    SortSpec { key, descending }
}

fn time_key(ev: &Event) -> (bool, i64) {
    (ev.ts.is_none(), ev.ts.unwrap_or(0))
}

/// Returns event indices in the order the list view / CSV export expects.
pub fn filter_events(data: &SessionData, params: &HashMap<String, String>) -> Vec<u32> {
    let events = &data.events;
    let total = events.len();

    let levels = terms(params.get("level"));
    let event_ids: Vec<i64> = terms(params.get("event_id"))
        .iter()
        .filter_map(|v| v.parse::<i64>().ok())
        .collect();
    let sources: Vec<String> = terms(params.get("source"))
        .iter()
        .map(|v| v.to_lowercase())
        .collect();
    let computers: Vec<String> = terms(params.get("computer"))
        .iter()
        .map(|v| v.to_lowercase())
        .collect();
    let channels: Vec<String> = terms(params.get("channel"))
        .iter()
        .map(|v| v.to_lowercase())
        .collect();
    let users: Vec<String> = terms(params.get("user"))
        .iter()
        .map(|v| v.to_lowercase())
        .collect();
    let ips: Vec<String> = terms(params.get("ip"))
        .iter()
        .map(|v| v.to_lowercase())
        .collect();
    let notable_only = params.get("notable").map(|v| v == "1").unwrap_or(false);
    let search = search_terms(params.get("search"));
    let time_from = int_arg(params.get("from"));
    let time_to = int_arg(params.get("to"));
    let has_time = time_from.is_some() || time_to.is_some();
    let has_filters = !levels.is_empty()
        || !event_ids.is_empty()
        || !sources.is_empty()
        || !computers.is_empty()
        || !channels.is_empty()
        || !users.is_empty()
        || !ips.is_empty()
        || notable_only
        || !search.is_empty();

    let sort = sort_spec(params);

    // Unfiltered: hand back the stored list, or walk a precomputed order.
    if !has_time && !has_filters {
        let order = match sort.key {
            None => return (0..total as u32).collect(),
            Some("time") => {
                if sort.descending {
                    &data.indexes.time_desc
                } else {
                    &data.indexes.time_asc
                }
            }
            Some("level") => {
                if sort.descending {
                    &data.indexes.level_desc
                } else {
                    &data.indexes.level_asc
                }
            }
            Some(_) => return (0..total as u32).collect(),
        };
        return order.clone();
    }

    // Narrow the candidate set first: time slice, then the smallest bucket.
    let ts_slice: Option<Vec<u32>> = if has_time && !data.indexes.ts_values.is_empty() {
        let values = &data.indexes.ts_values;
        let lo = match time_from {
            Some(from) => values.partition_point(|&v| v < from),
            None => 0,
        };
        let hi = match time_to {
            Some(to) => values.partition_point(|&v| v <= to),
            None => values.len(),
        };
        let hi = hi.max(lo);
        if lo > 0 || hi < values.len() {
            Some(data.indexes.time_asc[lo..hi].to_vec())
        } else {
            None
        }
    } else {
        None
    };

    let union_buckets = |buckets: &HashMap<u32, Vec<u32>>, values: &[i64]| -> Vec<u32> {
        let mut parts: Vec<&Vec<u32>> = Vec::new();
        for v in values {
            if let Ok(key) = u32::try_from(*v) {
                if let Some(part) = buckets.get(&key) {
                    parts.push(part);
                }
            }
        }
        if parts.is_empty() {
            return Vec::new();
        }
        if parts.len() == 1 {
            return parts[0].clone();
        }
        let mut merged: Vec<u32> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        merged.sort_unstable();
        merged
    };

    let mut options: Vec<Vec<u32>> = Vec::new();
    if let Some(slice) = &ts_slice {
        options.push(slice.clone());
    }
    if !event_ids.is_empty() {
        options.push(union_buckets(&data.indexes.event_id_buckets, &event_ids));
    }
    if !levels.is_empty() {
        let mut parts: Vec<Vec<u32>> = Vec::new();
        for level in &levels {
            if let Some(bucket) = data.indexes.level_buckets.get(level.as_str()) {
                parts.push(bucket.clone());
            }
        }
        if parts.is_empty() {
            options.push(Vec::new());
        } else if parts.len() == 1 {
            options.push(parts.remove(0));
        } else {
            let mut merged: Vec<u32> = parts.into_iter().flatten().collect();
            merged.sort_unstable();
            options.push(merged);
        }
    }

    let candidates: Vec<u32> = match options.into_iter().min_by_key(|v| v.len()) {
        Some(c) => c,
        None => (0..total as u32).collect(),
    };
    let time_sliced = ts_slice.as_ref() == Some(&candidates);

    let level_set: Vec<&str> = levels.iter().map(|s| s.as_str()).collect();
    let mut idxs: Vec<u32> = Vec::new();
    for i in candidates {
        let e = &events[i as usize];
        if has_time {
            let Some(ts) = e.ts else { continue };
            if let Some(from) = time_from {
                if ts < from {
                    continue;
                }
            }
            if let Some(to) = time_to {
                if ts > to {
                    continue;
                }
            }
        }
        if !level_set.is_empty() && !level_set.contains(&e.level.as_str()) {
            continue;
        }
        if !event_ids.is_empty() && !event_ids.contains(&(e.event_id as i64)) {
            continue;
        }
        if !sources.is_empty() {
            let src = e.source.to_lowercase();
            if !sources.iter().any(|v| src.contains(v)) {
                continue;
            }
        }
        if !computers.is_empty() {
            let comp = e.computer.to_lowercase();
            if !computers.iter().any(|v| comp.contains(v)) {
                continue;
            }
        }
        if !channels.is_empty() {
            let chan = e.channel.to_lowercase();
            if !channels.iter().any(|v| chan.contains(v)) {
                continue;
            }
        }
        if !users.is_empty() && !data_matches(e, &users, &["username"]) {
            continue;
        }
        if !ips.is_empty()
            && !data_matches(
                e,
                &ips,
                &["ipaddress", "sourceip", "destinationip", "clientaddress"],
            )
        {
            continue;
        }
        if notable_only && !e.notable {
            continue;
        }
        if !search.is_empty() && !event_matches(e, &search) {
            continue;
        }
        idxs.push(i);
    }

    match sort.key {
        Some("time") => {
            if sort.descending {
                idxs.sort_by(|&a, &b| time_key(&events[b as usize]).cmp(&time_key(&events[a as usize])));
            } else {
                idxs.sort_by(|&a, &b| time_key(&events[a as usize]).cmp(&time_key(&events[b as usize])));
            }
        }
        Some("level") => {
            if sort.descending {
                idxs.sort_by(|&a, &b| {
                    events[b as usize]
                        .level
                        .order()
                        .cmp(&events[a as usize].level.order())
                });
            } else {
                idxs.sort_by(|&a, &b| {
                    events[a as usize]
                        .level
                        .order()
                        .cmp(&events[b as usize].level.order())
                });
            }
        }
        _ => {
            if time_sliced {
                idxs.sort_unstable(); // the time slice is time-ordered; restore record order
            }
        }
    }

    idxs
}
