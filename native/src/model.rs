//! Shared data model: events, sessions, and the JSON shapes the UI expects.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use rmcp::schemars;
use schemars::JsonSchema;
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};

use crate::catalog;

/// Short catalog title for an event id; `None` when the id is not catalogued.
///
/// There is no second, hardcoded list: every label and the `notable` flag come
/// from `native/data/event_ids.json`.
pub fn security_label(event_id: u32) -> Option<&'static str> {
    catalog::Catalog::bundled().label(event_id)
}

pub fn is_notable(event_id: u32) -> bool {
    catalog::Catalog::bundled().is_notable(event_id)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Level {
    Critical,
    Error,
    Warning,
    Information,
    Verbose,
}

impl Level {
    /// Windows Level values map onto the five buckets the viewer shows.
    pub fn from_num(n: u32) -> Level {
        match n {
            1 => Level::Critical,
            2 => Level::Error,
            3 => Level::Warning,
            5 => Level::Verbose,
            _ => Level::Information,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Level::Critical => "Critical",
            Level::Error => "Error",
            Level::Warning => "Warning",
            Level::Information => "Information",
            Level::Verbose => "Verbose",
        }
    }

    /// Sort rank used by the `sort=level` order.
    pub fn order(self) -> u8 {
        match self {
            Level::Critical => 0,
            Level::Error => 1,
            Level::Warning => 2,
            Level::Information => 3,
            Level::Verbose => 4,
        }
    }
}

/// Strings repeat constantly (provider names, computers, EventData keys), so the
/// parser interns them and every event holds cheap refcounted handles.
#[derive(Default)]
pub struct Interner {
    map: HashMap<Box<str>, Arc<str>>,
}

impl Interner {
    pub fn intern(&mut self, s: &str) -> Arc<str> {
        if let Some(hit) = self.map.get(s) {
            return Arc::clone(hit);
        }
        let arc: Arc<str> = Arc::from(s);
        self.map.insert(Box::from(s), Arc::clone(&arc));
        arc
    }
}

pub struct Event {
    pub record_id: String,
    pub event_id: u32,
    pub level: Level,
    pub time: String,
    pub ts: Option<i64>,
    pub source: Arc<str>,
    pub channel: Arc<str>,
    pub computer: Arc<str>,
    pub task: Arc<str>,
    pub message: String,
    pub data: Box<[(Arc<str>, String)]>,
    pub notable: bool,
    /// Lowercased message + ids + data values, built once by `parse::finalize`
    /// so a free-text query does not rebuild it for every event.
    pub search_hay: Box<str>,
    /// Lowercased values of the `*UserName` fields, joined with NUL.
    pub user_hay: Box<str>,
    /// Lowercased values of the IP-address fields, joined with NUL.
    pub ip_hay: Box<str>,
    /// Physical chunk in the .evtx file, used to re-render the raw XML on demand.
    pub chunk: u32,
    /// Record id from the chunk header, used to find the record again.
    pub rec_no: u64,
}

impl Event {
    pub fn data_get(&self, key: &str) -> Option<&str> {
        self.data
            .iter()
            .find(|(k, _)| &**k == key)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Default, Serialize, Clone, JsonSchema)]
pub struct Bucket {
    pub t: i64,
    pub total: u64,
    pub crit: u64,
    pub err: u64,
    pub warn: u64,
    pub info: u64,
    pub verb: u64,
}

#[derive(Debug, Default, Serialize, Clone, JsonSchema)]
pub struct Timeline {
    pub bucket: i64,
    pub start: i64,
    pub end: i64,
    pub buckets: Vec<Bucket>,
}

/// Per-file lookup tables and sort orders, built once after parsing.
#[derive(Default)]
pub struct Indexes {
    pub time_asc: Vec<u32>,
    pub time_desc: Vec<u32>,
    pub level_asc: Vec<u32>,
    pub level_desc: Vec<u32>,
    /// Timestamps of the events that have one, ascending.
    pub ts_values: Vec<i64>,
    pub level_buckets: HashMap<&'static str, Vec<u32>>,
    pub event_id_buckets: HashMap<u32, Vec<u32>>,
}

/// One problem hit while parsing. Capped in `parse::finalize` so a badly
/// truncated file cannot grow this without bound.
pub const MAX_PARSE_ISSUES: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct ParseIssue {
    /// Physical chunk number, when the parser got that far.
    pub chunk: u32,
    /// Record id, when the record header was readable.
    pub record_id: Option<u64>,
    /// Short machine-readable kind: `chunk_read`, `chunk_parse`, `record`,
    /// `record_xml`, `extract`.
    pub kind: &'static str,
    pub message: String,
}

pub struct SessionData {
    pub events: Vec<Event>,
    pub errors: u64,
    pub parse_issues: Vec<ParseIssue>,
    /// Physical chunks the file should contain, and how many failed outright.
    pub chunks_total: u64,
    pub chunks_failed: u64,
    pub level_counts: Vec<(String, u64)>,
    pub top_sources: Vec<(String, u64)>,
    pub top_event_ids: Vec<(u32, u64)>,
    pub timeline: Timeline,
    pub by_record_id: HashMap<String, usize>,
    pub filepath: PathBuf,
    pub indexes: Indexes,
}

impl SessionData {
    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn find_record(&self, record_id: &str) -> Option<&Event> {
        self.by_record_id.get(record_id).map(|&i| &self.events[i])
    }
}

/// A block of text that came out of the log, tagged so a consumer cannot mistake
/// it for part of the tool contract. `untrusted` is always true.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Untrusted<T> {
    pub value: T,
    pub untrusted: bool,
}

impl<T> Untrusted<T> {
    pub fn from_log(value: T) -> Self {
        Self {
            value,
            untrusted: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Parsing,
    Done,
    Error,
}

pub struct State {
    pub status: Status,
    pub phase: &'static str,
    pub percent: Option<u8>,
    pub parsed: u64,
    pub error: String,
    pub data: Option<Arc<SessionData>>,
}

pub struct Session {
    pub path: PathBuf,
    /// Original upload file name, shown by `get_current_session` over MCP.
    pub label: String,
    pub created_at: std::time::SystemTime,
    pub state: RwLock<State>,
    pub logon: RwLock<Option<Arc<LogonReport>>>,
}

impl Session {
    pub fn new(path: PathBuf, label: String) -> Session {
        Session {
            path,
            label,
            created_at: std::time::SystemTime::now(),
            state: RwLock::new(State {
                status: Status::Parsing,
                phase: "queue",
                percent: None,
                parsed: 0,
                error: String::new(),
                data: None,
            }),
            logon: RwLock::new(None),
        }
    }

    pub fn ready(&self) -> Option<Arc<SessionData>> {
        self.state.read().ok().and_then(|s| s.data.clone())
    }
}

// ---------------------------------------------------------------------------
// JSON output shapes (kept identical to the previous API)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct RowOut<'a> {
    pub record_id: &'a str,
    pub event_id: u32,
    pub level: &'a str,
    pub time: &'a str,
    pub ts: Option<i64>,
    pub source: &'a str,
    pub channel: &'a str,
    pub computer: &'a str,
    pub task: &'a str,
    pub message: &'a str,
    pub notable: bool,
}

impl<'a> RowOut<'a> {
    pub fn new(ev: &'a Event) -> RowOut<'a> {
        RowOut {
            record_id: &ev.record_id,
            event_id: ev.event_id,
            level: ev.level.as_str(),
            time: &ev.time,
            ts: ev.ts,
            source: &ev.source,
            channel: &ev.channel,
            computer: &ev.computer,
            task: &ev.task,
            message: &ev.message,
            notable: ev.notable,
        }
    }
}

/// A JSON object built from ordered pairs (EventData keeps document order).
pub struct OrderedMap<'a, K: Serialize, V: Serialize>(pub &'a [(K, V)]);

impl<K: Serialize, V: Serialize> Serialize for OrderedMap<'_, K, V> {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        let mut map = ser.serialize_map(Some(self.0.len()))?;
        for (k, v) in self.0.iter() {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

/// A JSON array of `[name, count]` pairs.
pub struct PairList<'a>(pub &'a [(String, u64)]);

impl Serialize for PairList<'_> {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        let mut seq = ser.serialize_seq(Some(self.0.len()))?;
        for (name, count) in self.0.iter() {
            seq.serialize_element(&(name, count))?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
pub struct DetailOut<'a> {
    pub record_id: &'a str,
    pub event_id: u32,
    pub level: &'a str,
    pub time: &'a str,
    pub ts: Option<i64>,
    pub source: &'a str,
    pub channel: &'a str,
    pub computer: &'a str,
    pub task: &'a str,
    pub message: &'a str,
    pub data: OrderedMap<'a, Arc<str>, String>,
    pub notable: bool,
    pub raw_xml: String,
    /// Set when the raw XML could not be re-rendered, instead of silently
    /// returning an empty string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_xml_error: Option<String>,
}

#[derive(Serialize)]
pub struct TopEventId {
    pub id: u32,
    pub count: u64,
    pub label: &'static str,
    pub category: &'static str,
    pub triage_priority: &'static str,
}

#[derive(Serialize)]
pub struct SummaryOut<'a> {
    pub total: usize,
    pub errors: u64,
    pub level_counts: OrderedMap<'a, String, u64>,
    pub top_sources: PairList<'a>,
    pub top_event_ids: Vec<TopEventId>,
    pub timeline: &'a Timeline,
}

#[derive(Serialize)]
pub struct EventsOut<'a> {
    pub total: usize,
    pub page: usize,
    pub per_page: usize,
    pub pages: usize,
    pub events: Vec<RowOut<'a>>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct LogonSession {
    pub user: String,
    pub logon_id: String,
    pub logon_type: String,
    pub computer: String,
    pub ip: String,
    pub start: Option<i64>,
    pub end: Option<i64>,
    pub start_time: String,
    pub end_time: String,
    pub duration: i64,
    pub record_id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct LogonReport {
    pub sessions: Vec<LogonSession>,
    pub paired: usize,
    pub open: usize,
    pub truncated: bool,
}
