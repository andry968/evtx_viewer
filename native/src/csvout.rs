//! CSV export with the same columns and quoting as Python's csv.writer.

use crate::model::SessionData;

pub const CSV_COLUMNS: [&str; 9] = [
    "event_id",
    "level",
    "time",
    "source",
    "channel",
    "computer",
    "task",
    "record_id",
    "message",
];

fn field(out: &mut String, value: &str) {
    let needs_quotes = value.contains(',')
        || value.contains('"')
        || value.contains('\n')
        || value.contains('\r');
    if !needs_quotes {
        out.push_str(value);
        return;
    }
    out.push('"');
    for ch in value.chars() {
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    out.push('"');
}

pub fn render_csv(data: &SessionData, indices: &[u32]) -> String {
    let mut out = String::with_capacity(indices.len() * 160 + 64);
    out.push('\u{feff}');
    for (i, col) in CSV_COLUMNS.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(col);
    }
    out.push('\n');

    for &idx in indices {
        let ev = &data.events[idx as usize];
        let values: [&str; 9] = [
            "", // event_id is numeric; filled below
            ev.level.as_str(),
            &ev.time,
            &ev.source,
            &ev.channel,
            &ev.computer,
            &ev.task,
            &ev.record_id,
            &ev.message,
        ];
        let event_id = ev.event_id.to_string();
        for (i, value) in values.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            if i == 0 {
                out.push_str(&event_id);
            } else {
                field(&mut out, value);
            }
        }
        out.push('\n');
    }
    out
}
