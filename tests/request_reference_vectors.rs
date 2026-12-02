//! The request records against what signify-ts sends and what the pinned KERIA requires.
//!
//! - `fixtures/requests-signify-ts`: every body reads into its record and writes back as the same
//!   JSON.
//! - `fixtures/requests-keria`: a body KERIA accepts is read, a body KERIA refuses for a missing
//!   field is refused, and the `Range` parser gives KERIA's bounds. The exceptions are listed here
//!   and asserted exactly.

use keria_types::api::from_json_slice;
use keria_types::api::request::{
    AcceptChallenge, AgentInteraction, ApproveDelegation, Boot, CreateIdentifier, CreateRegistry, IdentifierEvent,
    IpexMessage, IssueCredential, JoinGroup, ListRange, MultisigRequest, OpenObject, Query, QueryKeyState, Rename,
    ResolveOobi, RespondToChallenge, RevokeCredential, RotatePasscode, SendExchange, SignedReply, VerifyChallenge,
    VerifyCredential,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const FIXTURE: &str = include_str!("../fixtures/requests-signify-ts/v1.json");
const KERIA: &str = include_str!("../fixtures/requests-keria/v1.json");

#[derive(Deserialize)]
struct KeriaFixture {
    reference_sha: String,
    reference_version: String,
    sets: Vec<ProbeSet>,
    ranges: Vec<RangeCase>,
}

#[derive(Deserialize)]
struct ProbeSet {
    label: String,
    route: String,
    probes: Vec<Probe>,
}

#[derive(Deserialize)]
struct Probe {
    kind: String,
    block: Option<String>,
    field: Option<String>,
    body: String,
    verdict: String,
}

#[derive(Deserialize)]
struct RangeCase {
    header: String,
    unit: String,
    start: serde_json::Number,
    end: serde_json::Number,
}

/// Fields KERIA requires that a record leaves optional: `(route, field)`.
///
/// Each is required on one path through a handler and unread on another, so the record holds an
/// option and the handler decides.
const LENIENT: &[(&str, &str)] = &[
    ("POST /identifiers/{name}/credentials", "ixn"),
    ("POST /identifiers/{name}/delegation", "sigs"),
    ("POST /identifiers/{name}/events", "ixn"),
    ("POST /identifiers/{name}/events", "rmids"),
    ("POST /identifiers/{name}/events", "rot"),
    ("POST /identifiers/{name}/events", "sigs"),
    ("POST /identifiers/{name}/events", "smids"),
    ("POST /identifiers/{name}/ipex/admit", "atc"),
    ("POST /identifiers/{name}/ipex/grant", "atc"),
    ("POST /identifiers/{name}/ipex/offer", "atc"),
    ("POST /oobis", "rpy"),
    ("POST /oobis", "url"),
];

/// Bodies KERIA accepts that a record refuses: `(set, kind, field)`.
///
/// KERIA queues a challenge response for no recipient and never sends it.
const STRICTER: &[(&str, &str, &str)] = &[("challenge response", "null", "recipient")];

#[derive(Deserialize)]
struct SignifyFixture {
    routes: Vec<String>,
    cases: Vec<SignifyCase>,
}

#[derive(Deserialize)]
struct SignifyCase {
    route: String,
    family: String,
    pointer: String,
    body: String,
}

/// Bodies a record refuses, as KERIA does: `(route, field that is missing or not an object)`.
const REFUSED: &[(&str, &str)] = &[
    ("POST /identifiers", "icp"),
    ("POST /queries", "anchor"),
    ("POST /identifiers/{name}/multisig/join", "rot"),
];

/// Reads a body into `T` and returns what `T` writes back.
fn through<T: DeserializeOwned + Serialize>(body: &str) -> Result<Value, String> {
    let record: T = from_json_slice(body.as_bytes()).map_err(|error| error.to_string())?;
    serde_json::to_value(&record).map_err(|error| error.to_string())
}

fn round_trip(route: &str, body: &str) -> Option<Result<Value, String>> {
    Some(match route {
        "POST /boot" => through::<Boot>(body),
        "PUT /agent/{caid}" => through::<RotatePasscode>(body),
        "PUT /agent/{caid}?type=ixn" => through::<AgentInteraction>(body),
        "POST /credentials/verify" => through::<VerifyCredential>(body),
        "POST /challenges/{name}" => through::<RespondToChallenge>(body),
        "POST /identifiers" => through::<CreateIdentifier>(body),
        "POST /identifiers/{name}/events" => through::<IdentifierEvent>(body),
        "PUT /identifiers/{name}" | "PUT /identifiers/{name}/registries/{registry}" => through::<Rename>(body),
        "POST /identifiers/{name}/endroles" | "POST /identifiers/{name}/locschemes" => through::<SignedReply>(body),
        "POST /identifiers/{name}/registries" => through::<CreateRegistry>(body),
        "POST /identifiers/{name}/credentials" => through::<IssueCredential>(body),
        "DELETE /identifiers/{name}/credentials/{said}" => through::<RevokeCredential>(body),
        "POST /identifiers/{name}/delegation" => through::<ApproveDelegation>(body),
        "POST /identifiers/{name}/exchanges" => through::<SendExchange>(body),
        route if route.starts_with("POST /identifiers/{name}/ipex/") => through::<IpexMessage>(body),
        "POST /identifiers/{name}/multisig/request" => through::<MultisigRequest>(body),
        "POST /identifiers/{name}/multisig/join" => through::<JoinGroup>(body),
        "POST /oobis" => through::<ResolveOobi>(body),
        "POST /queries" => through::<QueryKeyState>(body),
        "POST /credentials/query" | "POST /exchanges/query" => through::<Query>(body),
        "POST /challenges_verify/{source}" => through::<VerifyChallenge>(body),
        "PUT /challenges_verify/{source}" => through::<AcceptChallenge>(body),
        "POST /contacts/{prefix}" | "PUT /contacts/{prefix}" => through::<OpenObject>(body),
        _ => return None,
    })
}

#[test]
fn every_recorded_body_round_trips() -> Result<(), Box<dyn std::error::Error>> {
    let fixture: SignifyFixture = serde_json::from_str(FIXTURE)?;
    assert_eq!(fixture.cases.len(), 143);
    let mut refused = Vec::new();
    for case in &fixture.cases {
        let place = format!("{} ({} {})", case.route, case.family, case.pointer);
        let sent: Value = serde_json::from_str(&case.body)?;
        match round_trip(&case.route, &case.body).ok_or_else(|| format!("no record for {}", case.route))? {
            Ok(written) => assert_eq!(written, sent, "{place}"),
            Err(error) => {
                let expected = REFUSED
                    .iter()
                    .any(|(route, field)| *route == case.route && !sent.get(field).is_some_and(Value::is_object));
                assert!(expected, "{place}: {error}");
                refused.push(place);
            }
        }
    }
    assert_eq!(refused.len(), 3, "{refused:?}");
    Ok(())
}

#[test]
fn every_route_has_a_record() -> Result<(), Box<dyn std::error::Error>> {
    let fixture: SignifyFixture = serde_json::from_str(FIXTURE)?;
    for route in &fixture.routes {
        assert!(round_trip(route, "{}").is_some(), "{route}");
    }
    Ok(())
}

#[test]
fn records_follow_what_keria_requires() -> Result<(), Box<dyn std::error::Error>> {
    let fixture: KeriaFixture = serde_json::from_str(KERIA)?;
    assert_eq!(fixture.reference_sha, "928ce26a4dfcb802c0efa9b2810c53edd7920f59");
    assert_eq!(fixture.reference_version, "0.4.1");
    assert_eq!(fixture.sets.len(), 53);
    let mut lenient = std::collections::BTreeSet::new();
    let mut stricter = std::collections::BTreeSet::new();
    let (mut accepted, mut missing) = (0, 0);
    for set in &fixture.sets {
        for probe in &set.probes {
            let field = probe.field.as_deref().unwrap_or("");
            let place = format!("{}: {} {:?} {field}", set.label, probe.kind, probe.block);
            let read = round_trip(&set.route, &probe.body).ok_or_else(|| format!("no record for {}", set.route))?;
            match (probe.verdict.as_str(), read) {
                ("accepted", Ok(written)) => {
                    accepted += 1;
                    if probe.kind == "baseline" {
                        assert_eq!(written, serde_json::from_str::<Value>(&probe.body)?, "{place}");
                    }
                }
                ("accepted", Err(_)) => {
                    stricter.insert((set.label.clone(), probe.kind.clone(), field.to_owned()));
                }
                ("missing", Err(_)) => missing += 1,
                ("missing", Ok(_)) => {
                    assert!(probe.block.is_none(), "{place}");
                    lenient.insert((set.route.clone(), field.to_owned()));
                }
                _ => {}
            }
        }
    }
    let lenient: Vec<(&str, &str)> = lenient
        .iter()
        .map(|(route, field)| (route.as_str(), field.as_str()))
        .collect();
    let stricter: Vec<(&str, &str, &str)> = stricter
        .iter()
        .map(|(set, kind, field)| (set.as_str(), kind.as_str(), field.as_str()))
        .collect();
    assert_eq!(lenient, LENIENT);
    assert_eq!(stricter, STRICTER);
    assert_eq!((accepted, missing), (115, 139));
    Ok(())
}

#[test]
fn a_range_header_gives_what_keria_reads() -> Result<(), Box<dyn std::error::Error>> {
    let fixture: KeriaFixture = serde_json::from_str(KERIA)?;
    assert_eq!(fixture.ranges.len(), 74);
    let mut differing = Vec::new();
    for case in &fixture.ranges {
        let read = ListRange::parse(&case.header, &case.unit);
        if case.start.as_i64() == Some(read.start) && case.end.as_i64() == Some(read.end) {
            continue;
        }
        // Outside what this parser reads, the answer is the default.
        assert_eq!(read, ListRange::default(), "{:?}", case.header);
        differing.push(case.header.as_str());
    }
    // A bound past `i64`, and digits outside ASCII.
    assert_eq!(differing, ["aids=99999999999999999999-1", "aids=\u{661}-\u{662}"]);
    Ok(())
}
