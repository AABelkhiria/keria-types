//! Microbenchmarks for reading and writing request bodies.
//!
//! An agent reads one of these on every call that changes something, before any signature is
//! checked. The inputs are bodies signify-ts sends, taken from `fixtures/requests-signify-ts`.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use keria_types::api::request::{CreateIdentifier, IssueCredential, SendExchange};
use keria_types::api::{from_json_slice, to_json_string};
use serde::Deserialize;

const FIXTURE: &str = include_str!("../fixtures/requests-signify-ts/v1.json");

#[derive(Deserialize)]
struct Fixture {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    family: String,
    pointer: String,
    body: String,
}

/// Measures reading and writing one body with one record type.
macro_rules! measure {
    ($criterion:expr, $label:literal, $record:ty, $cases:expr, $family:literal, $pointer:literal) => {
        if let Some(case) = $cases
            .iter()
            .find(|case| case.family == $family && case.pointer == $pointer)
        {
            let bytes = case.body.as_bytes();
            $criterion.bench_function(concat!("decode_", $label), |bencher| {
                bencher.iter(|| from_json_slice::<$record>(black_box(bytes)).is_ok());
            });
            if let Ok(record) = from_json_slice::<$record>(bytes) {
                $criterion.bench_function(concat!("encode_", $label), |bencher| {
                    bencher.iter(|| to_json_string(black_box(&record)).is_ok());
                });
            }
        }
    };
}

fn benchmark_requests(criterion: &mut Criterion) {
    let Ok(fixture) = serde_json::from_str::<Fixture>(FIXTURE) else {
        return;
    };
    let cases = fixture.cases;
    // 947 bytes: one event and a salty block.
    measure!(
        criterion,
        "create_salty",
        CreateIdentifier,
        cases,
        "client-identifiers",
        "/calls/11/request"
    );
    // 2,523 bytes: a group block carrying the member's whole identifier record.
    measure!(
        criterion,
        "create_group",
        CreateIdentifier,
        cases,
        "client-multisig-inception",
        "/calls/5/requests/6"
    );
    // 1,366 bytes: three events.
    measure!(
        criterion,
        "issue_credential",
        IssueCredential,
        cases,
        "client-ipex-presentation",
        "/calls/0/requests/1"
    );
    // 2,595 bytes: an exchange message embedding a credential.
    measure!(
        criterion,
        "send_exchange",
        SendExchange,
        cases,
        "client-ipex-presentation",
        "/calls/10/requests/2"
    );
}

criterion_group!(benches, benchmark_requests);
criterion_main!(benches);
