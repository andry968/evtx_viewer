//! Bundled Windows event ID catalog.
//!
//! The JSON is embedded at compile time so the viewer stays offline and cannot
//! lose its data files. Entries are keyed by `(channel, provider, id)`, because
//! the same numeric id means different things in different channels, with a
//! first-match `lookup_any` fallback for an id-only question.
//!
//! `baseline_level` is the level Windows records — it is **not** a severity
//! verdict. `triage_priority` is only a suggestion for reading order.

use std::collections::HashMap;
use std::sync::OnceLock;

use rmcp::schemars;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const BUNDLED_JSON: &str = include_str!("../data/event_ids.json");

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    Low,
    Medium,
    High,
    Critical,
}

impl Priority {
    pub fn as_str(self) -> &'static str {
        match self {
            Priority::Low => "low",
            Priority::Medium => "medium",
            Priority::High => "high",
            Priority::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
    None,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
            Confidence::None => "none",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Source {
    pub name: String,
    pub url: String,
    pub license_note: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Entry {
    pub id: u32,
    pub channel: String,
    pub provider: String,
    pub title: String,
    pub category: String,
    pub baseline_level: String,
    pub triage_priority: Priority,
    pub key_fields: Vec<String>,
    pub attack_techniques: Vec<String>,
    pub notes: String,
    pub confidence: Confidence,
}

#[derive(Debug, Deserialize)]
struct CatalogFile {
    schema_version: u32,
    catalog_version: String,
    sources: Vec<Source>,
    entries: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    channel: String,
    provider: String,
    id: u32,
}

pub struct Catalog {
    schema_version: u32,
    version: String,
    sources: Vec<Source>,
    entries: Vec<Entry>,
    by_key: HashMap<Key, usize>,
    by_id: HashMap<u32, usize>,
}

impl Catalog {
    /// Parses the embedded JSON. Panics on malformed data: the catalog is a
    /// compile-time asset, so an invalid file is a build defect, not a runtime
    /// condition an analyst can recover from.
    pub fn from_json(json: &str) -> Catalog {
        let file: CatalogFile =
            serde_json::from_str(json).expect("bundled event_ids.json must be valid");
        assert!(
            !file.entries.is_empty(),
            "bundled event_ids.json must contain entries"
        );

        let mut by_key = HashMap::with_capacity(file.entries.len());
        let mut by_id = HashMap::with_capacity(file.entries.len());
        for (i, entry) in file.entries.iter().enumerate() {
            let key = Key {
                channel: entry.channel.to_ascii_lowercase(),
                provider: entry.provider.to_ascii_lowercase(),
                id: entry.id,
            };
            assert!(
                by_key.insert(key, i).is_none(),
                "duplicate catalog key for event id {}",
                entry.id
            );
            by_id.entry(entry.id).or_insert(i);
        }

        Catalog {
            schema_version: file.schema_version,
            version: file.catalog_version,
            sources: file.sources,
            entries: file.entries,
            by_key,
            by_id,
        }
    }

    /// The process-wide catalog, parsed on first use.
    pub fn bundled() -> &'static Catalog {
        static CATALOG: OnceLock<Catalog> = OnceLock::new();
        CATALOG.get_or_init(|| Catalog::from_json(BUNDLED_JSON))
    }

    pub fn lookup(&self, channel: &str, provider: &str, id: u32) -> Option<&Entry> {
        let key = Key {
            channel: channel.to_ascii_lowercase(),
            provider: provider.to_ascii_lowercase(),
            id,
        };
        self.by_key.get(&key).map(|&i| &self.entries[i])
    }

    /// First entry for an id, ignoring channel/provider.
    pub fn lookup_any(&self, id: u32) -> Option<&Entry> {
        self.by_id.get(&id).map(|&i| &self.entries[i])
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub fn sources(&self) -> &[Source] {
        &self.sources
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// A short label for an event id, or `None` when the id is not catalogued.
    pub fn label(&self, id: u32) -> Option<&str> {
        self.lookup_any(id).map(|entry| entry.title.as_str())
    }

    /// "Notable" means the catalog suggests looking at it early — it is not a
    /// severity claim.
    pub fn is_notable(&self, id: u32) -> bool {
        self.lookup_any(id)
            .map(|entry| entry.triage_priority >= Priority::High)
            .unwrap_or(false)
    }

    /// Distinct categories, in first-appearance order.
    pub fn categories(&self) -> Vec<&str> {
        let mut seen: Vec<&str> = Vec::new();
        for entry in &self.entries {
            if !seen.contains(&entry.category.as_str()) {
                seen.push(&entry.category);
            }
        }
        seen
    }
}

/// Fails the build if the embedded catalog cannot be parsed.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_catalog_parses() {
        let catalog = Catalog::bundled();
        assert!(catalog.entries().len() >= 60);
        assert_eq!(catalog.schema_version(), 1);
        assert!(!catalog.version().is_empty());
        assert!(!catalog.sources().is_empty());
    }

    #[test]
    fn known_event_resolves_with_channel() {
        let catalog = Catalog::bundled();
        let entry = catalog
            .lookup("Security", "Microsoft-Windows-Security-Auditing", 4625)
            .expect("4625 is catalogued");
        assert_eq!(entry.title, "An account failed to log on");
        assert_eq!(entry.category, "Logon");
        assert_eq!(entry.confidence, Confidence::High);
    }

    #[test]
    fn unknown_event_falls_back_without_error() {
        let catalog = Catalog::bundled();
        assert!(catalog.lookup("Security", "anything", 999_999).is_none());
        assert!(catalog.lookup_any(999_999).is_none());
        assert!(!catalog.is_notable(999_999));
        assert_eq!(catalog.label(999_999), None);
    }

    #[test]
    fn notable_follows_triage_priority() {
        let catalog = Catalog::bundled();
        assert!(catalog.is_notable(4625));
        assert!(catalog.is_notable(1102));
        assert!(!catalog.is_notable(4634));
    }

    #[test]
    fn every_entry_has_a_key_field_or_a_note() {
        for entry in Catalog::bundled().entries() {
            assert!(
                !entry.key_fields.is_empty() || !entry.notes.is_empty(),
                "entry {} has neither key fields nor notes",
                entry.id
            );
            assert!(!entry.title.is_empty());
            assert!(!entry.channel.is_empty());
            assert!(!entry.provider.is_empty());
        }
    }
}
