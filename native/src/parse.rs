//! EVTX -> normalized events.
//!
//! One pass over the file: every chunk is parsed and rendered to XML once, the
//! fields the viewer needs are extracted with a streaming XML reader, and the
//! record's physical location is remembered so the Details tab can re-render
//! just that record later (no XML side file).

use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, NaiveDateTime, Utc};
use evtx::{EvtxParser, ParserSettings};
use quick_xml::events::Event as XmlEvent;
use quick_xml::Reader;

use crate::model::{security_label, Event, Indexes, Interner, Level, SessionData};
use crate::timeline::build_timeline;

const KEY_FIELDS: [&str; 6] = [
    "SubjectUserName",
    "TargetUserName",
    "ProcessName",
    "IpAddress",
    "WorkstationName",
    "ServiceName",
];

pub struct ParseOutcome {
    pub events: Vec<Event>,
    pub errors: u64,
}

/// Parses a whole file. `progress` receives (chunks_done, total_chunks, records).
pub fn parse_file<F>(path: &Path, mut progress: F) -> Result<ParseOutcome, String>
where
    F: FnMut(u64, u64, u64),
{
    let settings = Arc::new(ParserSettings::new());
    let mut parser = EvtxParser::from_path(path).map_err(|e| format!("{e}"))?;

    let total_chunks = chunk_total(path);
    let mut interner = Interner::default();
    let mut events = Vec::new();
    let mut errors: u64 = 0;
    let mut chunks_done: u64 = 0;
    let mut chunk_seq: u32 = 0;

    for chunk in parser.chunks() {
        let mut chunk_data = match chunk {
            Ok(c) => c,
            Err(_) => {
                errors += 1;
                chunks_done += 1;
                chunk_seq += 1;
                continue;
            }
        };
        let chunk_no = chunk_data.number.unwrap_or(chunk_seq as u64) as u32;
        chunk_seq += 1;

        let mut parsed_chunk = match chunk_data.parse(Arc::clone(&settings)) {
            Ok(c) => c,
            Err(_) => {
                errors += 1;
                chunks_done += 1;
                progress(chunks_done, total_chunks, events.len() as u64);
                continue;
            }
        };

        for record in parsed_chunk.iter() {
            let record = match record {
                Ok(r) => r,
                Err(_) => {
                    errors += 1;
                    continue;
                }
            };
            let rec_no = record.event_record_id;
            let xml = match record.into_xml() {
                Ok(x) => x.data,
                Err(_) => {
                    errors += 1;
                    continue;
                }
            };
            match extract(&xml, &mut interner) {
                Some(mut ev) => {
                    ev.chunk = chunk_no;
                    ev.rec_no = rec_no;
                    events.push(ev);
                }
                None => errors += 1,
            }
        }

        chunks_done += 1;
        progress(chunks_done, total_chunks, events.len() as u64);
    }

    Ok(ParseOutcome { events, errors })
}

fn chunk_total(path: &Path) -> u64 {
    // 4 KiB file header, then fixed 64 KiB chunks.
    let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if len <= 0x1000 {
        return 1;
    }
    (len - 0x1000).div_ceil(0x10000).max(1)
}

/// Re-renders one record's XML straight from its chunk on disk.
pub fn render_record(
    path: &Path,
    chunk_no: u32,
    rec_no: u64,
) -> Result<String, String> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    file.seek(SeekFrom::Start(0x1000 + chunk_no as u64 * 0x10000))
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 0x10000];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..]).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    if buf.len() < 0x1000 {
        return Err("chunk truncated".into());
    }

    let mut chunk_data = evtx::EvtxChunkData::new(buf, false).map_err(|e| format!("{e}"))?;
    let settings = Arc::new(ParserSettings::new());
    let mut chunk = chunk_data
        .parse(settings)
        .map_err(|e| format!("{e}"))?;

    for record in chunk.iter() {
        let record = match record {
            Ok(r) => r,
            Err(_) => continue,
        };
        if record.event_record_id == rec_no {
            return record
                .into_xml()
                .map(|x| x.data)
                .map_err(|e| format!("{e}"));
        }
    }
    Err("record not found".into())
}

/// Moves the parsed events into the session index structures.
pub fn finalize(events: Vec<Event>, errors: u64, filepath: &Path) -> SessionData {
    let mut level_counts: Vec<(String, u64)> = Vec::new();
    let mut source_counts: Vec<(String, u64)> = Vec::new();
    let mut event_id_counts: Vec<(u32, u64)> = Vec::new();
    let mut by_record_id = std::collections::HashMap::new();

    for (i, ev) in events.iter().enumerate() {
        bump(&mut level_counts, ev.level.as_str().to_string());
        bump(&mut source_counts, ev.source.to_string());
        bump_u32(&mut event_id_counts, ev.event_id);
        by_record_id.insert(ev.record_id.clone(), i);
    }

    // `sorted(..., key=-count)` is stable: ties keep first-appearance order.
    source_counts.sort_by(|a, b| b.1.cmp(&a.1));
    event_id_counts.sort_by(|a, b| b.1.cmp(&a.1));
    source_counts.truncate(20);
    event_id_counts.truncate(20);

    let timeline = build_timeline(&events);
    let indexes = build_indexes(&events);

    SessionData {
        events,
        errors,
        level_counts,
        top_sources: source_counts,
        top_event_ids: event_id_counts,
        timeline,
        by_record_id,
        filepath: filepath.to_path_buf(),
        indexes,
    }
}

/// Precomputes the orders and buckets `/events` and `/export` walk.
fn build_indexes(events: &[Event]) -> Indexes {
    let n = events.len();
    let mut time_asc: Vec<u32> = (0..n as u32).collect();
    // `(ts is None, ts)` — events without a timestamp sort before the rest.
    time_asc.sort_by(|&a, &b| {
        let ea = &events[a as usize];
        let eb = &events[b as usize];
        (ea.ts.is_none(), ea.ts.unwrap_or(0)).cmp(&(eb.ts.is_none(), eb.ts.unwrap_or(0)))
    });

    let mut time_desc = time_asc.clone();
    time_desc.sort_by(|&a, &b| {
        let ea = &events[a as usize];
        let eb = &events[b as usize];
        (eb.ts.is_none(), eb.ts.unwrap_or(0)).cmp(&(ea.ts.is_none(), ea.ts.unwrap_or(0)))
    });

    let mut level_asc: Vec<u32> = (0..n as u32).collect();
    level_asc.sort_by(|&a, &b| {
        events[a as usize]
            .level
            .order()
            .cmp(&events[b as usize].level.order())
    });
    let mut level_desc = level_asc.clone();
    level_desc.sort_by(|&a, &b| {
        events[b as usize]
            .level
            .order()
            .cmp(&events[a as usize].level.order())
    });

    let ts_values: Vec<i64> = time_asc
        .iter()
        .filter_map(|&i| events[i as usize].ts)
        .collect();

    let mut level_buckets: std::collections::HashMap<&'static str, Vec<u32>> =
        std::collections::HashMap::new();
    let mut event_id_buckets: std::collections::HashMap<u32, Vec<u32>> =
        std::collections::HashMap::new();
    for (i, ev) in events.iter().enumerate() {
        level_buckets
            .entry(ev.level.as_str())
            .or_default()
            .push(i as u32);
        event_id_buckets.entry(ev.event_id).or_default().push(i as u32);
    }

    Indexes {
        time_asc,
        time_desc,
        level_asc,
        level_desc,
        ts_values,
        level_buckets,
        event_id_buckets,
    }
}

fn bump(list: &mut Vec<(String, u64)>, key: String) {
    if let Some(slot) = list.iter_mut().find(|(k, _)| *k == key) {
        slot.1 += 1;
    } else {
        list.push((key, 1));
    }
}

fn bump_u32(list: &mut Vec<(u32, u64)>, key: u32) {
    if let Some(slot) = list.iter_mut().find(|(k, _)| *k == key) {
        slot.1 += 1;
    } else {
        list.push((key, 1));
    }
}

// ---------------------------------------------------------------------------
// XML extraction
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Field {
    None,
    EventId,
    Level,
    Task,
    RecordId,
    Computer,
    Channel,
    DataValue,
    Message,
}

fn attr_value(e: &quick_xml::events::BytesStart<'_>, name: &[u8]) -> Option<String> {
    for a in e.attributes().flatten() {
        if a.key.as_ref() == name {
            if let Ok(v) = a.unescape_value() {
                return Some(v.into_owned());
            }
        }
    }
    None
}

fn text_of(t: &quick_xml::events::BytesText<'_>) -> String {
    let raw = match t.unescape() {
        Ok(v) => v.into_owned(),
        Err(_) => String::from_utf8_lossy(t.as_ref()).into_owned(),
    };
    normalize_eol(raw)
}

/// XML parsers normalize literal line endings; keep that so values match the
/// XML semantics Windows tools show.
fn normalize_eol(s: String) -> String {
    if !s.contains('\r') {
        return s;
    }
    s.replace("\r\n", "\n").replace('\r', "\n")
}

fn extract(xml: &str, interner: &mut Interner) -> Option<Event> {
    let mut event_id: u32 = 0;
    let mut level_num: u32 = 0;
    let mut time_created = String::new();
    let mut provider = String::new();
    let mut computer = String::new();
    let mut task = String::new();
    let mut channel = String::new();
    let mut record_id = String::new();
    let mut data: Vec<(String, String)> = Vec::new();
    let mut rendered_message = String::new();

    let mut reader = Reader::from_str(xml);
    let mut depth: usize = 0;
    let mut in_system = false;
    let mut in_event_data = false;
    let mut in_rendering = false;
    let mut target = Field::None;
    let mut target_depth: usize = 0;
    let mut current_key: Option<String> = None;
    let mut current_value = String::new();
    let mut saw_event = false;
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(XmlEvent::Start(e)) => {
                depth += 1;
                match e.name().as_ref() {
                    b"Event" => saw_event = true,
                    b"System" => in_system = true,
                    b"EventData" => in_event_data = true,
                    b"RenderingInfo" => in_rendering = true,
                    b"Provider" if in_system => {
                        if let Some(v) = attr_value(&e, b"Name") {
                            provider = v;
                        }
                    }
                    b"TimeCreated" if in_system => {
                        if let Some(v) = attr_value(&e, b"SystemTime") {
                            time_created = v;
                        }
                    }
                    b"EventID" if in_system => {
                        target = Field::EventId;
                        target_depth = depth;
                    }
                    b"Level" if in_system => {
                        target = Field::Level;
                        target_depth = depth;
                    }
                    b"Task" if in_system => {
                        target = Field::Task;
                        target_depth = depth;
                    }
                    b"EventRecordID" if in_system => {
                        target = Field::RecordId;
                        target_depth = depth;
                    }
                    b"Computer" if in_system => {
                        target = Field::Computer;
                        target_depth = depth;
                    }
                    b"Channel" if in_system => {
                        target = Field::Channel;
                        target_depth = depth;
                    }
                    b"Data" if in_event_data => {
                        current_key = attr_value(&e, b"Name").filter(|v| !v.is_empty());
                        current_value.clear();
                        target = Field::DataValue;
                        target_depth = depth;
                    }
                    b"Message" if in_rendering => {
                        target = Field::Message;
                        target_depth = depth;
                    }
                    _ => {}
                }
            }
            Ok(XmlEvent::Empty(e)) => match e.name().as_ref() {
                b"Provider" if in_system => {
                    if let Some(v) = attr_value(&e, b"Name") {
                        provider = v;
                    }
                }
                b"TimeCreated" if in_system => {
                    if let Some(v) = attr_value(&e, b"SystemTime") {
                        time_created = v;
                    }
                }
                b"Data" if in_event_data => {
                    if let Some(name) = attr_value(&e, b"Name") {
                        if !name.is_empty() {
                            insert_pair(&mut data, name, String::new());
                        }
                    }
                }
                _ => {}
            },
            Ok(XmlEvent::Text(t)) => {
                if target != Field::None && depth == target_depth {
                    let text = text_of(&t);
                    match target {
                        Field::EventId => event_id = text.trim().parse().unwrap_or(0),
                        Field::Level => level_num = text.trim().parse().unwrap_or(0),
                        Field::Task => task = text.trim().to_string(),
                        Field::RecordId => record_id = text.trim().to_string(),
                        Field::Computer => computer.push_str(&text),
                        Field::Channel => channel.push_str(&text),
                        Field::DataValue => current_value.push_str(&text),
                        Field::Message => rendered_message.push_str(&text),
                        Field::None => {}
                    }
                }
            }
            Ok(XmlEvent::CData(t)) => {
                if target != Field::None && depth == target_depth {
                    let text = String::from_utf8_lossy(t.as_ref()).into_owned();
                    let text = normalize_eol(text);
                    match target {
                        Field::DataValue => current_value.push_str(&text),
                        Field::Message => rendered_message.push_str(&text),
                        Field::Computer => computer.push_str(&text),
                        Field::Channel => channel.push_str(&text),
                        _ => {}
                    }
                }
            }
            Ok(XmlEvent::End(e)) => {
                if target != Field::None && depth == target_depth {
                    match target {
                        Field::DataValue => {
                            if let Some(key) = current_key.take() {
                                let value = std::mem::take(&mut current_value);
                                insert_pair(&mut data, key, value);
                            }
                        }
                        Field::Message => {
                            rendered_message = rendered_message
                                .split_whitespace()
                                .collect::<Vec<_>>()
                                .join(" ");
                        }
                        _ => {}
                    }
                    target = Field::None;
                }
                match e.name().as_ref() {
                    b"System" => in_system = false,
                    b"EventData" => in_event_data = false,
                    b"RenderingInfo" => in_rendering = false,
                    _ => {}
                }
                depth = depth.saturating_sub(1);
            }
            Ok(XmlEvent::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
        buf.clear();
    }

    if !saw_event {
        return None;
    }

    let level = Level::from_num(level_num);

    let parsed = DateTime::parse_from_rfc3339(&time_created)
        .map(|dt| dt.with_timezone(&Utc))
        .or_else(|_| {
            // Some tools write a timestamp without an offset; Python's
            // fromisoformat treats that as UTC, so keep that behavior.
            NaiveDateTime::parse_from_str(&time_created, "%Y-%m-%dT%H:%M:%S%.f")
                .map(|naive| naive.and_utc())
        });
    let (time, ts) = match parsed {
        Ok(utc) => (
            utc.format("%Y-%m-%d %H:%M:%S").to_string(),
            Some(utc.timestamp()),
        ),
        Err(_) => (time_created.clone(), None),
    };

    let base_msg = if let Some(label) = security_label(event_id) {
        label
    } else if provider.is_empty() {
        "Event"
    } else {
        provider.rsplit('-').next().unwrap_or("Event")
    };

    let mut message = base_msg.to_string();
    if !data.is_empty() {
        let mut pairs = Vec::new();
        for key in KEY_FIELDS.iter() {
            if let Some((_, v)) = data.iter().find(|(k, _)| k == key) {
                if !v.is_empty() && v != "-" {
                    pairs.push(format!("{key}={v}"));
                    if pairs.len() == 3 {
                        break;
                    }
                }
            }
        }
        if !pairs.is_empty() {
            message.push_str(" | ");
            message.push_str(&pairs.join(", "));
        }
    }
    let trimmed = rendered_message.trim();
    if !trimmed.is_empty() {
        message = trimmed.to_string();
    }

    let notable = security_label(event_id).is_some();

    // Intern the repeated strings; keep EventData values as owned strings.
    let source = interner.intern(&provider);
    let channel_a = interner.intern(&channel);
    let computer_a = interner.intern(&computer);
    let task_a = interner.intern(&task);
    let data: Vec<(Arc<str>, String)> = data
        .into_iter()
        .map(|(k, v)| (interner.intern(&k), v))
        .collect();

    Some(Event {
        record_id,
        event_id,
        level,
        time,
        ts,
        source,
        channel: channel_a,
        computer: computer_a,
        task: task_a,
        message,
        data: data.into_boxed_slice(),
        notable,
        chunk: 0,
        rec_no: 0,
    })
}

/// EventData semantics match a Python dict: a repeated name updates the value
/// in place, keeping the original position.
fn insert_pair(data: &mut Vec<(String, String)>, key: String, value: String) {
    if let Some(slot) = data.iter_mut().find(|(k, _)| *k == key) {
        slot.1 = value;
    } else {
        data.push((key, value));
    }
}

