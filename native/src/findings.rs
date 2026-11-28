//! Bundled, explainable findings rules.
//!
//! A rule is a small amount of data, not code: which event ids to look at, an
//! optional field condition, an optional grouping, and how many hits inside a
//! window make the rule fire. Every finding names the rule, the group, the time
//! window and the record ids behind it — no score is computed, so nothing has to
//! be taken on faith.
//!
//! The same evaluator feeds the MCP `find_findings` tool now and the Findings
//! tab later.

use std::collections::HashMap;
use std::sync::OnceLock;

use rmcp::schemars;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::catalog::Priority;
use crate::model::Event;
use crate::sanitize;

pub const BUNDLED_JSON: &str = include_str!("../data/findings.json");
pub const MAX_FINDINGS: usize = 100;
pub const MAX_EVIDENCE: usize = 20;
pub const MAX_WINDOW_SECONDS: i64 = 86_400;
/// A windowed rule only makes sense with at least two events inside the window.
pub const MIN_BURST_COUNT: usize = 2;

/// Per-call overrides for the windowed rules. `find_findings` exposes them so
/// the old `failed_logon_bursts` query is answerable by the one evaluator here,
/// instead of a second burst implementation that could drift.
#[derive(Debug, Clone, Copy, Default)]
pub struct Overrides {
    pub window_seconds: Option<i64>,
    pub min_count: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionOp {
    /// The field exists and is neither empty nor `-`.
    ExistsNonempty,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Condition {
    pub field: String,
    pub op: ConditionOp,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub priority: Priority,
    pub event_ids: Vec<u32>,
    #[serde(default)]
    pub conditions: Vec<Condition>,
    #[serde(default)]
    pub group_by: Vec<String>,
    /// `0` means "no time window": every group is reported as one finding.
    #[serde(default)]
    pub window_seconds: i64,
    #[serde(default = "one")]
    pub min_count: usize,
    #[serde(default)]
    pub mitre: Vec<String>,
    pub rationale: String,
}

fn one() -> usize {
    1
}

#[derive(Debug, Deserialize)]
struct FindingsFile {
    schema_version: u32,
    rules_version: String,
    #[serde(default)]
    #[allow(dead_code)]
    notes: String,
    rules: Vec<Rule>,
}

pub struct RuleSet {
    schema_version: u32,
    version: String,
    rules: Vec<Rule>,
}

impl RuleSet {
    /// Panics on malformed data: the rules are a compile-time asset.
    pub fn from_json(json: &str) -> RuleSet {
        let file: FindingsFile =
            serde_json::from_str(json).expect("bundled findings.json must be valid");
        for rule in &file.rules {
            assert!(!rule.id.is_empty(), "a rule has no id");
            assert!(
                !rule.event_ids.is_empty(),
                "rule {} must name at least one event id",
                rule.id
            );
            assert!(rule.min_count >= 1, "rule {} has min_count 0", rule.id);
            assert!(
                rule.window_seconds >= 0,
                "rule {} has a negative window",
                rule.id
            );
        }
        RuleSet {
            schema_version: file.schema_version,
            version: file.rules_version,
            rules: file.rules,
        }
    }

    pub fn bundled() -> &'static RuleSet {
        static RULES: OnceLock<RuleSet> = OnceLock::new();
        RULES.get_or_init(|| RuleSet::from_json(BUNDLED_JSON))
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn rule(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|rule| rule.id == id)
    }

    pub fn rule_ids(&self) -> Vec<&str> {
        self.rules.iter().map(|rule| rule.id.as_str()).collect()
    }
}

/// One rule hit, with everything needed to check it by hand.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub priority: Priority,
    pub mitre: Vec<String>,
    pub rationale: String,
    /// The grouped field values, in the rule's `group_by` order.
    pub group: Vec<(String, String)>,
    /// Events inside the reported window.
    pub count: usize,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
    pub first_time: String,
    pub last_time: String,
    /// Record ids inside the window, capped at `MAX_EVIDENCE`.
    pub evidence: Vec<String>,
    pub evidence_truncated: bool,
    pub summary: String,
}

/// Runs the bundled rules (or a subset) over `events`.
///
/// Events never need to be pre-sorted; the evaluator orders them by timestamp
/// and keeps record order for ties, so a burst window is chronological.
pub fn evaluate(
    events: &[Event],
    only_rules: Option<&[String]>,
    min_priority: Option<Priority>,
) -> Vec<Finding> {
    evaluate_with(events, only_rules, min_priority, Overrides::default())
}

/// `evaluate` plus per-call window/count overrides. The overrides apply only to
/// rules that already have a window (`window_seconds > 0`); single-event rules
/// are unaffected.
pub fn evaluate_with(
    events: &[Event],
    only_rules: Option<&[String]>,
    min_priority: Option<Priority>,
    overrides: Overrides,
) -> Vec<Finding> {
    let mut order: Vec<u32> = (0..events.len() as u32).collect();
    order.sort_by_key(|&i| {
        let event = &events[i as usize];
        (event.ts.is_none(), event.ts.unwrap_or(0))
    });

    let mut findings: Vec<Finding> = Vec::new();
    for rule in RuleSet::bundled().rules() {
        if let Some(only) = only_rules {
            if !only.is_empty() && !only.iter().any(|id| id == &rule.id) {
                continue;
            }
        }
        if let Some(min) = min_priority {
            if rule.priority < min {
                continue;
            }
        }

        let window_seconds = match overrides.window_seconds {
            Some(window) if rule.window_seconds > 0 => window.clamp(1, MAX_WINDOW_SECONDS),
            _ => rule.window_seconds,
        };
        let min_count = match overrides.min_count {
            Some(count) if rule.window_seconds > 0 => count.max(MIN_BURST_COUNT),
            _ => rule.min_count,
        };

        let mut groups: HashMap<String, Vec<u32>> = HashMap::new();
        for &idx in &order {
            let event = &events[idx as usize];
            if !rule.event_ids.contains(&event.event_id) {
                continue;
            }
            if !conditions_ok(event, &rule.conditions) {
                continue;
            }
            let key = if rule.group_by.is_empty() {
                format!("#{idx}")
            } else {
                rule.group_by
                    .iter()
                    .map(|field| field_value(event, field))
                    .collect::<Vec<_>>()
                    .join("\u{1f}")
            };
            groups.entry(key).or_default().push(idx);
        }

        for idxs in groups.into_values() {
            let (window, count) = if window_seconds > 0 && min_count > 1 {
                match densest_window(events, &idxs, window_seconds) {
                    Some(found) => found,
                    None => continue,
                }
            } else {
                (idxs.clone(), idxs.len())
            };
            if count < min_count {
                continue;
            }

            let window_events: Vec<&Event> = window.iter().map(|&i| &events[i as usize]).collect();
            let first_ts = window_events.iter().find_map(|event| event.ts);
            let last_ts = window_events.iter().rev().find_map(|event| event.ts);
            let group: Vec<(String, String)> = rule
                .group_by
                .iter()
                .map(|field| {
                    let value = window_events
                        .first()
                        .map(|event| field_value(event, field))
                        .unwrap_or_default();
                    (field.clone(), sanitize::clean(&value))
                })
                .collect();

            let evidence: Vec<String> = window_events
                .iter()
                .take(MAX_EVIDENCE)
                .map(|event| event.record_id.clone())
                .collect();
            let evidence_truncated = window_events.len() > evidence.len();

            let summary = summarise(rule, count, &group, first_ts, last_ts, window_seconds);
            findings.push(Finding {
                rule_id: rule.id.clone(),
                title: rule.title.clone(),
                priority: rule.priority,
                mitre: rule.mitre.clone(),
                rationale: rule.rationale.clone(),
                summary,
                group,
                count,
                first_ts,
                last_ts,
                first_time: first_ts.map(fmt_ts).unwrap_or_default(),
                last_time: last_ts.map(fmt_ts).unwrap_or_default(),
                evidence,
                evidence_truncated,
            });
        }
    }

    // Highest priority first, then the biggest group, then chronologically.
    findings.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.first_ts.unwrap_or(0).cmp(&b.first_ts.unwrap_or(0)))
    });
    findings.truncate(MAX_FINDINGS);
    findings
}

fn conditions_ok(event: &Event, conditions: &[Condition]) -> bool {
    conditions.iter().all(|condition| {
        let value = field_value(event, &condition.field);
        match condition.op {
            ConditionOp::ExistsNonempty => !value.is_empty() && value != "-",
        }
    })
}

fn field_value(event: &Event, field: &str) -> String {
    event.data_get(field).unwrap_or("").to_string()
}

/// The densest window of `idxs` (chronological) that fits in `window_seconds`.
/// Returns the slice and its length; events without a timestamp are ignored.
pub fn densest_window(
    events: &[Event],
    idxs: &[u32],
    window_seconds: i64,
) -> Option<(Vec<u32>, usize)> {
    let timed: Vec<u32> = idxs
        .iter()
        .copied()
        .filter(|&i| events[i as usize].ts.is_some())
        .collect();
    if timed.is_empty() {
        return None;
    }
    let ts = |i: u32| events[i as usize].ts.unwrap_or(0);

    let mut best_start = 0usize;
    let mut best_len = 1usize;
    let mut end = 0usize;
    for start in 0..timed.len() {
        if end < start {
            end = start;
        }
        while end + 1 < timed.len() && ts(timed[end + 1]) - ts(timed[start]) <= window_seconds {
            end += 1;
        }
        let len = end - start + 1;
        if len > best_len {
            best_start = start;
            best_len = len;
        }
    }
    Some((timed[best_start..best_start + best_len].to_vec(), best_len))
}

fn summarise(
    rule: &Rule,
    count: usize,
    group: &[(String, String)],
    first_ts: Option<i64>,
    last_ts: Option<i64>,
    window_seconds: i64,
) -> String {
    let mut out = format!(
        "{count} matching event{} for rule {}",
        if count == 1 { "" } else { "s" },
        rule.id
    );
    if !group.is_empty() {
        let pairs: Vec<String> = group
            .iter()
            .map(|(field, value)| format!("{field}={value}"))
            .collect();
        out.push_str(&format!(" ({})", pairs.join(", ")));
    }
    match (first_ts, last_ts) {
        (Some(first), Some(last)) if first != last => {
            out.push_str(&format!(
                " between {} and {} UTC",
                fmt_ts(first),
                fmt_ts(last)
            ));
        }
        (Some(first), _) => out.push_str(&format!(" at {} UTC", fmt_ts(first))),
        _ => {}
    }
    if window_seconds > 0 {
        out.push_str(&format!(" inside a {}s window", window_seconds));
    }
    out
}

fn fmt_ts(ts: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_rules_parse_and_are_explainable() {
        let rules = RuleSet::bundled();
        assert_eq!(rules.schema_version(), 1);
        assert!(!rules.version().is_empty());
        assert!(rules.rules().len() >= 8);
        for rule in rules.rules() {
            assert!(!rule.title.is_empty());
            assert!(!rule.rationale.is_empty());
            assert!(!rule.event_ids.is_empty());
            assert!(!rule.priority.as_str().is_empty());
        }
    }

    #[test]
    fn every_rule_is_reachable_by_id() {
        let rules = RuleSet::bundled();
        for id in rules.rule_ids() {
            assert!(rules.rule(id).is_some(), "rule {id} is not reachable");
        }
        assert!(rules.rule("no_such_rule").is_none());
    }
}
