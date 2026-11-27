//! Shared data model: events, sessions, and the JSON shapes the UI expects.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};

pub const SECURITY_EVENTS: [(u32, &str); 15] = [
    (4624, "Successful Logon"),
    (4625, "Failed Logon"),
    (4634, "Logoff"),
    (4648, "Logon with Explicit Credentials"),
    (4672, "Special Privileges Assigned"),
    (4688, "Process Created"),
    (4698, "Scheduled Task Created"),
    (4720, "User Account Created"),
    (4722, "User Account Enabled"),
    (4724, "Password Reset Attempt"),
    (4726, "User Account Deleted"),
    (4732, "Member Added to Security Group"),
    (4756, "Member Added to Universal Group"),
    (1102, "Audit Log Cleared"),
    (7045, "New Service Installed"),
];

pub fn security_label(event_id: u32) -> Option<&'static str> {
    SECURITY_EVENTS
        .iter()
        .find(|(id, _)| *id == event_id)
        .map(|(_, label)| *label)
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

#[derive(Default, Serialize, Clone)]
pub struct Bucket {
    pub t: i64,
    pub total: u64,
    pub crit: u64,
    pub err: u64,
    pub warn: u64,
    pub info: u64,
    pub verb: u64,
}

#[derive(Default, Serialize, Clone)]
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

pub struct SessionData {
    pub events: Vec<Event>,
    pub errors: u64,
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

    pub fn find_record(&self, record_id: &str) -> Option<&Event> {
        self.by_record_id.get(record_id).map(|&i| &self.events[i])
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
    /// Original upload file name, shown by `list_sessions` over MCP.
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
}

#[derive(Serialize)]
pub struct TopEventId {
    pub id: u32,
    pub count: u64,
    pub label: &'static str,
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

#[derive(Serialize)]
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

#[derive(Serialize)]
pub struct LogonReport {
    pub sessions: Vec<LogonSession>,
    pub paired: usize,
    pub open: usize,
    pub truncated: bool,
}
