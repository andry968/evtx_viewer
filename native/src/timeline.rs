//! Volume histogram: the same bucket selection the viewer has always used.

use crate::model::{Bucket, Event, Level, Timeline};

pub const BUCKET_STEPS: [i64; 20] = [
    1, 5, 10, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200,
    86400, 172800, 604800, 2592000, 7776000,
];

pub fn build_timeline(events: &[Event]) -> Timeline {
    build_timeline_for(events.iter())
}

/// Same histogram, but over an arbitrary (repeatable) event iterator — used by
/// the MCP `get_timeline` tool when it narrows to a time range.
pub fn build_timeline_for<'a, I>(events: I) -> Timeline
where
    I: IntoIterator<Item = &'a Event> + Clone,
{
    let mut start = i64::MAX;
    let mut end = i64::MIN;
    let mut any = false;
    for ev in events.clone() {
        if let Some(ts) = ev.ts {
            any = true;
            start = start.min(ts);
            end = end.max(ts);
        }
    }
    if !any {
        return Timeline::default();
    }

    let span = (end - start).max(1);
    let bucket = BUCKET_STEPS
        .iter()
        .copied()
        .find(|&s| span / s <= 120)
        .unwrap_or(*BUCKET_STEPS.last().unwrap());

    let origin = start.div_euclid(bucket) * bucket;
    let count = ((end - origin) / bucket + 1) as usize;
    let mut buckets: Vec<Bucket> = (0..count)
        .map(|i| Bucket {
            t: origin + i as i64 * bucket,
            ..Bucket::default()
        })
        .collect();

    for ev in events {
        let Some(ts) = ev.ts else { continue };
        let idx = ((ts - origin) / bucket) as usize;
        if let Some(b) = buckets.get_mut(idx) {
            b.total += 1;
            match ev.level {
                Level::Critical => b.crit += 1,
                Level::Error => b.err += 1,
                Level::Warning => b.warn += 1,
                Level::Information => b.info += 1,
                Level::Verbose => b.verb += 1,
            }
        }
    }

    Timeline {
        bucket,
        start: origin,
        end: origin + count as i64 * bucket,
        buckets,
    }
}
