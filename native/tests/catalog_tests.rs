//! The bundled catalog is the only source of event-id labels and `notable`.

use std::collections::HashSet;

use evtx_viewer::catalog::{Catalog, Confidence, Priority};

#[test]
fn catalog_is_versioned_and_populated() {
    let catalog = Catalog::bundled();
    assert_eq!(catalog.schema_version(), 1);
    assert_eq!(catalog.version(), "2026-11");
    assert!(
        catalog.entries().len() >= 60,
        "expected a useful priority catalog, got {} entries",
        catalog.entries().len()
    );
    assert!(!catalog.sources().is_empty());
    assert!(catalog.sources().iter().all(|s| !s.license_note.is_empty()));
}

#[test]
fn lookups_are_keyed_by_channel_and_provider() {
    let catalog = Catalog::bundled();
    let failed = catalog
        .lookup("Security", "Microsoft-Windows-Security-Auditing", 4625)
        .expect("4625 in Security is catalogued");
    assert_eq!(failed.title, "An account failed to log on");
    assert_eq!(failed.category, "Logon");
    assert_eq!(failed.confidence, Confidence::High);
    assert!(failed.key_fields.iter().any(|f| f == "IpAddress"));
    assert!(failed.attack_techniques.iter().any(|t| t == "T1110"));

    // The same id on the wrong channel must not resolve.
    assert!(catalog
        .lookup("System", "Service Control Manager", 4625)
        .is_none());

    let service = catalog
        .lookup("System", "Service Control Manager", 7045)
        .expect("7045 lives in the System channel");
    assert_eq!(service.category, "Service");
}

#[test]
fn ids_are_unique_and_categories_are_consistent() {
    let catalog = Catalog::bundled();
    let mut keys = HashSet::new();
    for entry in catalog.entries() {
        assert!(
            keys.insert((entry.channel.clone(), entry.provider.clone(), entry.id)),
            "duplicate catalog key {} / {} / {}",
            entry.channel,
            entry.provider,
            entry.id
        );
        assert!(!entry.notes.is_empty(), "entry {} needs notes", entry.id);
        assert!(!entry.baseline_level.is_empty());
        assert!(!catalog.categories().is_empty());
    }
    assert_eq!(keys.len(), catalog.entries().len());
}

#[test]
fn unknown_ids_fall_back_without_error() {
    let catalog = Catalog::bundled();
    assert!(catalog.lookup_any(999_999).is_none());
    assert_eq!(catalog.label(999_999), None);
    assert!(!catalog.is_notable(999_999));
}

#[test]
fn notable_is_a_reading_order_hint_not_a_severity_claim() {
    let catalog = Catalog::bundled();
    assert!(catalog.is_notable(4625));
    assert!(catalog.is_notable(1102));

    let logoff = catalog.lookup_any(4634).expect("4634 is catalogued");
    assert_eq!(logoff.triage_priority, Priority::Low);
    assert!(!catalog.is_notable(4634));

    // Windows' own level is preserved and is not rewritten into a severity.
    assert_eq!(logoff.baseline_level, "Information");
}

#[test]
fn every_entry_declares_a_valid_priority() {
    for entry in Catalog::bundled().entries() {
        assert!(matches!(
            entry.triage_priority,
            Priority::Low | Priority::Medium | Priority::High | Priority::Critical
        ));
        assert!(matches!(
            entry.confidence,
            Confidence::High | Confidence::Medium | Confidence::Low | Confidence::None
        ));
    }
}
