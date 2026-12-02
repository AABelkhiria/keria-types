//! Invariants of the request records.

use keria_types::api::request::{
    CreateIdentifier, EventAction, IdentifierEvent, Keeper, KeeperParams, ListRange, OpenObject, RawEvent,
    ReEncryptedKeys, ReEncryptedKind, SaltyParams,
};
use keria_types::api::{SaltyState, from_json_slice, to_json_string};
use proptest::prelude::*;
use proptest::test_runner::TestCaseError;
use serde_json::{Value, json};

fn fail<T, E: core::fmt::Display>(result: Result<T, E>) -> Result<T, TestCaseError> {
    result.map_err(|error| TestCaseError::fail(error.to_string()))
}

/// JSON text of an object with arbitrary spacing and key order, as a client might write it.
fn event_text() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(("[a-z]{1,3}", "[A-Za-z0-9_-]{0,12}"), 0..6),
        prop::sample::select(vec!["", " ", "\n", "\t "]),
    )
        .prop_map(|(fields, space)| {
            let body: Vec<String> = fields
                .iter()
                .map(|(label, value)| format!("{space}\"{label}\":{space}\"{value}\""))
                .collect();
            format!("{{{}{space}}}", body.join(","))
        })
}

fn salty_block() -> Value {
    json!({"sxlt": "1AAH", "pidx": 0, "kidx": 0, "stem": "signify:aid", "tier": "low", "icodes": ["A"],
        "ncodes": ["A"], "dcode": "E", "transferable": true})
}

/// A block that repeats a field takes the last occurrence, and reads the same after a round trip.
#[test]
fn a_repeated_block_field_takes_its_last_occurrence() -> Result<(), Box<dyn std::error::Error>> {
    let body = r#"{"salty":{"sxlt":"1AAH","icodes":["A"],"ncodes":["A"],"ncodes":["B"]}}"#;
    let blocks: KeeperParams = from_json_slice(body.as_bytes())?;
    let Some(Keeper::Salty(salty)) = blocks.chosen() else {
        return Err("the block was not read".into());
    };
    assert_eq!(salty.next_codes, ["B"]);
    let again: KeeperParams = from_json_slice(to_json_string(&blocks)?.as_bytes())?;
    assert_eq!(again, blocks);
    Ok(())
}

proptest! {
    /// An event comes back out as the bytes that went in, whatever its spacing or key order.
    #[test]
    fn an_event_keeps_its_bytes(event in event_text(), name in "[a-z]{1,8}") {
        let body = format!(r#"{{"name":"{name}","icp":{event},"sigs":[],"salty":{}}}"#, salty_block());
        let record: CreateIdentifier = fail(from_json_slice(body.as_bytes()))?;
        prop_assert_eq!(record.icp.as_str(), event.as_str());
        let written = fail(to_json_string(&record))?;
        prop_assert!(written.contains(event.as_str()));
        let again: CreateIdentifier = fail(from_json_slice(written.as_bytes()))?;
        prop_assert_eq!(again, record);
    }

    /// Only a JSON object is an event.
    #[test]
    fn an_event_is_an_object(text in prop::sample::select(vec!["null", "1", "\"a\"", "[]", "true", "{} x", ""])) {
        prop_assert!(RawEvent::parse(text).is_err());
        let body = format!(r#"{{"ixn":{text},"sigs":[]}}"#);
        if let Ok(record) = from_json_slice::<IdentifierEvent>(body.as_bytes()) {
            // `null` is an absent field; nothing else gets in.
            prop_assert_eq!(record.ixn, None);
        }
    }

    /// The block acted on follows KERIA's order, whichever blocks a body carries.
    #[test]
    fn the_chosen_block_follows_one_order(salty: bool, randy: bool, group: bool, external: bool) {
        let mut body = serde_json::Map::new();
        if salty {
            body.insert("salty".into(), salty_block());
        }
        if randy {
            body.insert("randy".into(), json!({"nxts": [], "prxs": [], "transferable": true}));
        }
        if group {
            body.insert("group".into(), json!({"mhab": {"prefix": "E", "name": "m"}, "keys": [], "ndigs": []}));
        }
        if external {
            body.insert("extern".into(), json!({"anything": 1}));
        }
        let sent = Value::Object(body);
        let blocks: KeeperParams = fail(serde_json::from_value(sent.clone()))?;
        let expected = if group { "group" } else if salty { "salty" } else if randy { "randy" } else if external { "extern" } else { "" };
        let chosen = match blocks.chosen() {
            Some(Keeper::Group(_)) => "group",
            Some(Keeper::Salty(_)) => "salty",
            Some(Keeper::Randy(_)) => "randy",
            Some(Keeper::Extern(_)) => "extern",
            Some(Keeper::Unread(_)) => "unread",
            None => "",
        };
        prop_assert_eq!(chosen, expected);
        prop_assert_eq!(fail(serde_json::to_value(&blocks))?, sent);
    }

    /// A salty or randy block with a field KERIA does not name is kept as sent, not read.
    #[test]
    fn a_strict_block_does_not_read_an_unknown_field(label in "[a-z]{1,6}", randy: bool) {
        let mut block = if randy { json!({"nxts": [], "prxs": [], "transferable": true}) } else { salty_block() };
        prop_assume!(block.get(&label).is_none());
        if let Some(fields) = block.as_object_mut() {
            fields.insert(label, json!(1));
        }
        let body = json!({ if randy { "randy" } else { "salty" }: block });
        let blocks: KeeperParams = fail(serde_json::from_value(body.clone()))?;
        let unread = Keeper::Unread(if randy { "randy" } else { "salty" });
        prop_assert_eq!(blocks.chosen(), Some(unread));
        prop_assert_eq!(fail(serde_json::to_value(&blocks))?, body);
    }

    /// The action follows KERIA's order: a rotation, then an interaction, then a resubmission.
    #[test]
    fn the_action_follows_one_order(rot: bool, ixn: bool, submit: bool) {
        let mut body = serde_json::Map::new();
        if rot {
            body.insert("rot".into(), json!({"t": "rot"}));
        }
        if ixn {
            body.insert("ixn".into(), json!({"t": "ixn"}));
        }
        if submit {
            body.insert("submit".into(), json!(true));
        }
        let record: IdentifierEvent = fail(serde_json::from_str(&Value::Object(body).to_string()))?;
        let action = match record.action() {
            Some(EventAction::Rotate(_)) => 1,
            Some(EventAction::Interact(_)) => 2,
            Some(EventAction::Submit) => 3,
            None => 0,
        };
        prop_assert_eq!(action, if rot { 1 } else if ixn { 2 } else if submit { 3 } else { 0 });
    }

    /// A salt wins over keys, and keys alone are a randy entry.
    #[test]
    fn re_encrypted_keys_pick_one_kind(salt: bool, signing: bool, next: bool) {
        let keys = ReEncryptedKeys {
            encrypted_salt: salt.then(|| "s".to_owned()),
            encrypted_signing_keys: signing.then(|| vec!["p".to_owned()]),
            encrypted_next_keys: next.then(|| vec!["n".to_owned()]),
        };
        match keys.kind() {
            Some(ReEncryptedKind::Salty(_)) => prop_assert!(salt),
            Some(ReEncryptedKind::Randy { next: found, .. }) => {
                prop_assert!(!salt && signing);
                prop_assert_eq!(found.is_some(), next);
            }
            None => prop_assert!(!salt && !signing),
        }
    }

    /// A stored salty state writes the request block with every field, `sxlt` first.
    #[test]
    fn a_stored_state_writes_the_request_block(pidx: u32, kidx: u32, stem in "[a-z:]{0,12}", transferable: bool) {
        let state: SaltyState = fail(serde_json::from_value(json!({"tier": "med", "sxlt": "1AAH", "pidx": pidx,
            "kidx": kidx, "stem": stem, "dcode": "E", "icodes": ["A"], "ncodes": ["B"], "transferable": transferable})))?;
        let written = fail(to_json_string(&SaltyParams::from(&state)))?;
        prop_assert_eq!(written, format!(
            r#"{{"sxlt":"1AAH","pidx":{pidx},"kidx":{kidx},"stem":"{stem}","tier":"med","icodes":["A"],"ncodes":["B"],"dcode":"E","transferable":{transferable}}}"#
        ));
    }

    /// Well-formed bounds are read as written.
    #[test]
    fn a_range_reads_its_bounds(start in 0_i64..1_000_000, end in 0_i64..1_000_000, notes: bool) {
        let unit = if notes { "notes" } else { "aids" };
        prop_assert_eq!(ListRange::parse(&format!("{unit}={start}-{end}"), unit), ListRange { start, end });
        prop_assert_eq!(ListRange::parse(&format!("{unit}={start}-"), unit), ListRange { start, end: 9 });
        prop_assert_eq!(ListRange::parse(&format!("{unit}=-{end}"), unit), ListRange { start: 0, end });
        let other = if notes { "aids" } else { "notes" };
        prop_assert_eq!(ListRange::parse(&format!("{unit}={start}-{end}"), other), ListRange::default());
    }

    /// Any header gives a range without panicking.
    #[test]
    fn any_header_gives_a_range(header in "\\PC{0,24}") {
        let _ = ListRange::parse(&header, "aids");
        let _ = ListRange::parse(&format!("aids={header}"), "aids");
    }

    /// A contact body loses `id` and nothing else.
    #[test]
    fn a_contact_body_loses_only_its_id(labels in prop::collection::btree_set("[a-z]{1,4}", 0..6), id: bool) {
        let mut body = serde_json::Map::new();
        for label in &labels {
            body.insert(label.clone(), json!(label));
        }
        if id {
            body.insert("id".into(), json!("E"));
        }
        let record: OpenObject = fail(serde_json::from_value(Value::Object(body)))?;
        let stored = record.without_id();
        prop_assert!(!stored.contains_key("id"));
        prop_assert_eq!(stored.len(), labels.iter().filter(|label| label.as_str() != "id").count());
    }
}
