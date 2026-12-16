//! Integration tests: the answers of the real binary at the HTTP boundary, for every case of
//! `tests/testfiles` (see `kca_cases::case` for the format; the kind suite in `tests/e2e` runs the same files).
//!
//! For each case file the server starts with the policies `<name>.cedar` and the schema beside them or the
//! generated one, once for each value of `AUTHORIZATION_RESPONSE_TYPE` (`cedar` is the default). The
//! SubjectAccessReview of each case (its `sar`, or the one derived from its `request`) is posted, and the
//! answer must be the case's `answer`: the kind, the reason, and for a conditional answer the exact
//! `conditionsChain` of that response type.
//!
//! Not covered: a request with the verb `*` that is conditional for one action and allowed for the others
//! (the fixture policies have no such case).

use std::path::{Path, PathBuf};

use crate::support::server;
use kca_cases::case::{case_files, load_files, Case, PolicySet};
use kca_cases::sar::{self, Answer};
use kubernetes_cedar_authorizer::cvc5;

const TESTFILES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testfiles");

/// The number of cases that run in the files: `simple` 36, `conditional` 10, `demo` 15, `rbac` 14,
/// `subresource` 4 (no case is pending now; a pending case would run in no suite). A dropped case fails the tests.
const RUNNING_CASES: usize = 79;

/// The value of `AUTHORIZATION_RESPONSE_TYPE`.
#[derive(Clone, Copy)]
enum ResponseType {
    Cedar,
    Cel,
}

impl ResponseType {
    fn env(self) -> &'static str {
        match self {
            ResponseType::Cedar => "cedar",
            ResponseType::Cel => "cel",
        }
    }
}

fn sets() -> Vec<PolicySet> {
    let paths = case_files(Path::new(TESTFILES)).unwrap();
    load_files(&paths).unwrap_or_else(|e| panic!("{e}"))
}

/// Posts the SubjectAccessReview of the case and decodes the answer.
fn ask(server: &server::Server, case: &Case) -> Result<Answer, String> {
    let review = sar::request(case.spec());
    let (code, body) = server.post("/authorize", &serde_json::to_string(&review).unwrap());
    if code != 200 {
        return Err(format!("HTTP {code}: {body}"));
    }
    let (_, answer) = Answer::decode_review(&body)?;
    answer.check_shape()?;
    Ok(answer)
}

/// Compares the answer with what the case expects for the response type. Returns the problems.
fn check(case: &Case, answer: &Answer, response_type: ResponseType) -> Vec<String> {
    let want = case.answer.as_ref().expect("validated");
    let mut problems = vec![];
    if answer.kind() != want.kind {
        problems.push(format!("expected {:?}, got {:?}", want.kind, answer.kind()));
    }
    if let Some(text) = &want.reason_contains {
        if !answer.reason().contains(text.as_str()) {
            problems.push(format!("reason {:?} lacks {text:?}", answer.reason()));
        }
    }
    let want_chain = match response_type {
        ResponseType::Cedar => &want.cedar,
        ResponseType::Cel => &want.cel,
    };
    if sar::normalized(&answer.conditions_chain) != sar::normalized(want_chain) {
        problems.push(format!(
            "conditionsChain: expected {want_chain:?}, got {:?}",
            answer.conditions_chain
        ));
    }
    problems
}

/// Runs every case of every file and returns how many ran.
fn run(response_type: ResponseType) -> usize {
    let mut failures = vec![];
    let mut ran = 0;
    for set in sets() {
        let schema = set
            .schema_file
            .clone()
            .unwrap_or_else(|| PathBuf::from(server::SCHEMA));
        let server = server::Server::start_with(
            &schema,
            &set.policy_file,
            &[("AUTHORIZATION_RESPONSE_TYPE", response_type.env())],
        );
        for case in set.runnable() {
            ran += 1;
            let problems = match ask(&server, case) {
                Ok(answer) => check(case, &answer, response_type),
                Err(e) => vec![e],
            };
            for p in problems {
                failures.push(format!("{}/{}: {p}", set.name, case.id));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "failed cases:\n{}",
        failures.join("\n")
    );
    ran
}

#[test]
fn cases_with_the_default_response_type() {
    cvc5::require_cvc5();
    let ran = run(ResponseType::Cedar);
    println!("cases run (cedar): {ran}");
    assert_eq!(ran, RUNNING_CASES);
}

#[test]
fn cases_with_the_cel_response_type() {
    cvc5::require_cvc5();
    let ran = run(ResponseType::Cel);
    println!("cases run (cel): {ran}");
    assert_eq!(ran, RUNNING_CASES);
}
