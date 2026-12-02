#![no_main]
#![forbid(unsafe_code)]

//! Fuzzes every request record over hostile bytes.
//!
//! A request body is the first thing an agent reads from a caller, so the property is the one a
//! parser of untrusted bytes owes: it terminates, never panics, refuses with a typed error, and
//! whatever it accepts it writes back as something it reads to the same record, with every event
//! still the text that arrived.

use keria_types::api::request::{
    AcceptChallenge, AgentInteraction, ApproveDelegation, Boot, CreateIdentifier, CreateRegistry, IdentifierEvent,
    IpexMessage, IssueCredential, JoinGroup, ListRange, MultisigRequest, OpenObject, Query, QueryKeyState, Rename,
    ResolveOobi, RespondToChallenge, RevokeCredential, RotatePasscode, SendExchange, SignedReply, VerifyChallenge,
    VerifyCredential,
};
use keria_types::api::{ApiError, from_json_slice, to_json_string};
use libfuzzer_sys::fuzz_target;

/// Reads, and if that succeeds checks the record survives its own encoding.
macro_rules! round_trip {
    ($record:ty, $body:expr) => {{
        match from_json_slice::<$record>($body) {
            Ok(record) => {
                let Ok(encoded) = to_json_string(&record) else {
                    panic!("a decoded record did not encode");
                };
                let Ok(again) = from_json_slice::<$record>(encoded.as_bytes()) else {
                    panic!("an encoded record did not decode");
                };
                // A captured number that is not an integer may reparse a unit in the last place
                // away, so only a record without one is held to equality.
                if !holds_float(&encoded) {
                    assert_eq!(again, record, "encoding a record changed it");
                }
                Some(record)
            }
            Err(error) => {
                assert!(
                    matches!(error, ApiError::Json { .. } | ApiError::DocumentTooLarge { .. }),
                    "unexpected error variant: {error:?}"
                );
                None
            }
        }
    }};
}

/// Whether the JSON text holds a number that is not an integer.
fn holds_float(text: &str) -> bool {
    fn walk(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Number(number) => number.is_f64(),
            serde_json::Value::Array(items) => items.iter().any(walk),
            serde_json::Value::Object(fields) => fields.values().any(walk),
            _ => false,
        }
    }
    serde_json::from_str(text).is_ok_and(|value| walk(&value))
}

/// An event a record holds is a JSON object found verbatim in the body.
fn verbatim(body: &[u8], events: &[Option<&keria_types::api::request::RawEvent>]) {
    for event in events.iter().flatten() {
        let text = event.as_bytes();
        assert!(text.starts_with(b"{"));
        assert!(body.windows(text.len()).any(|window| window == text));
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    match selector % 25 {
        0 => {
            if let Some(record) = round_trip!(Boot, body) {
                verbatim(body, &[Some(&record.icp)]);
            }
        }
        1 => {
            if let Some(record) = round_trip!(RotatePasscode, body) {
                verbatim(body, &[Some(&record.rot)]);
            }
        }
        2 => {
            if let Some(record) = round_trip!(AgentInteraction, body) {
                verbatim(body, &[Some(&record.ixn)]);
            }
        }
        3 => {
            if let Some(record) = round_trip!(CreateIdentifier, body) {
                verbatim(body, &[Some(&record.icp)]);
                let blocks = &record.keeper;
                let present = blocks.salty.is_some()
                    || blocks.randy.is_some()
                    || blocks.group.is_some()
                    || blocks.external.is_some();
                assert_eq!(blocks.chosen().is_some(), present);
            }
        }
        4 => {
            if let Some(record) = round_trip!(IdentifierEvent, body) {
                verbatim(body, &[record.rot.as_ref(), record.ixn.as_ref()]);
                let asked = record.rot.is_some() || record.ixn.is_some() || record.submit.is_some();
                assert_eq!(record.action().is_some(), asked);
            }
        }
        5 => {
            round_trip!(Rename, body);
        }
        6 => {
            if let Some(record) = round_trip!(SignedReply, body) {
                verbatim(body, &[Some(&record.rpy)]);
            }
        }
        7 => {
            if let Some(record) = round_trip!(ResolveOobi, body) {
                verbatim(body, &[record.rpy.as_ref()]);
            }
        }
        8 => {
            round_trip!(QueryKeyState, body);
        }
        9 => {
            if let Some(record) = round_trip!(CreateRegistry, body) {
                verbatim(body, &[Some(&record.vcp), Some(&record.ixn), record.rot.as_ref()]);
            }
        }
        10 => {
            if let Some(record) = round_trip!(IssueCredential, body) {
                verbatim(
                    body,
                    &[
                        Some(&record.acdc),
                        Some(&record.iss),
                        record.ixn.as_ref(),
                        record.rot.as_ref(),
                    ],
                );
            }
        }
        11 => {
            if let Some(record) = round_trip!(RevokeCredential, body) {
                verbatim(body, &[Some(&record.rev), record.ixn.as_ref(), record.rot.as_ref()]);
            }
        }
        12 => {
            if let Some(record) = round_trip!(VerifyCredential, body) {
                verbatim(body, &[Some(&record.acdc), Some(&record.iss)]);
            }
        }
        13 => {
            round_trip!(Query, body);
        }
        14 => {
            if let Some(record) = round_trip!(SendExchange, body) {
                verbatim(body, &[Some(&record.exn)]);
            }
        }
        15 => {
            if let Some(record) = round_trip!(IpexMessage, body) {
                verbatim(body, &[Some(&record.exn)]);
            }
        }
        16 => {
            if let Some(record) = round_trip!(MultisigRequest, body) {
                verbatim(body, &[Some(&record.exn)]);
            }
        }
        17 => {
            if let Some(record) = round_trip!(JoinGroup, body) {
                verbatim(body, &[Some(&record.rot)]);
            }
        }
        18 => {
            if let Some(record) = round_trip!(ApproveDelegation, body) {
                verbatim(body, &[Some(&record.ixn)]);
            }
        }
        19 => {
            if let Some(record) = round_trip!(RespondToChallenge, body) {
                verbatim(body, &[Some(&record.exn)]);
            }
        }
        20 => {
            round_trip!(VerifyChallenge, body);
        }
        21 => {
            round_trip!(AcceptChallenge, body);
        }
        22 => {
            if let Some(record) = round_trip!(OpenObject, body) {
                assert!(!record.without_id().contains_key("id"));
            }
        }
        _ => {
            // Any header gives a range, and one that is not for the unit gives the default.
            if let Ok(header) = core::str::from_utf8(body) {
                let unit = if selector & 0x80 == 0 { "aids" } else { "notes" };
                let range = ListRange::parse(header, unit);
                if !header.starts_with(unit) {
                    assert_eq!(range, ListRange::default());
                }
            }
        }
    }
});
