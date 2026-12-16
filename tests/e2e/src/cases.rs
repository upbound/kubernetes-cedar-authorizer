//! How a case of `tests/testfiles` runs on kind (the format is described in `kca_cases::case`).
//!
//! For each case:
//! 1. The admin runs the `setup` steps.
//! 2. The SubjectAccessReview of the case goes to the API server (create `subjectaccessreviews` as the admin).
//!    Its answer must be the `answer` of the case, or the `on_kind` kind, where an authorizer behind the webhook
//!    (RBAC) decides. A conditional answer does not show in a SubjectAccessReview (the API server of
//!    `conditional_authz_4` fills `conditionsChain` only in a SelfSubjectAccessReview), so a conditional case also
//!    sends a SelfSubjectAccessReview as the user, and its `conditionsChain` must be the `cel` one of the case
//!    (the webhook runs with `AUTHORIZATION_RESPONSE_TYPE=cel` on kind).
//! 3. A case with a `request` sends it as the user, and the real outcome (and message and items) must be the
//!    expected one, which shows that the SubjectAccessReview agrees with the request.
//! 4. The admin runs the `cleanup` steps, always.

use anyhow::{bail, Result};
use kca_cases::case::{Case, Step};
use kca_cases::sar::{self, ConditionSet, Kind};

use crate::api::{send, Api};

async fn admin_step(a: &Api, step: &Step) -> Result<()> {
    let r = send(a.admin(), step).await?;
    if r.status >= 300
        && r.status != 409
        && !(step.verb == kca_cases::case::Verb::Delete && r.status == 404)
    {
        bail!(
            "admin step failed ({}): {step:?} -> {}",
            r.status,
            r.message
        );
    }
    Ok(())
}

fn head(s: &str) -> String {
    s.chars().take(300).collect()
}

/// Runs the case. Returns None when it passed, else the problems. An error means the setup, the
/// SubjectAccessReview or the request could not be sent at all.
pub async fn run_case(a: &Api, c: &Case) -> Result<Option<String>> {
    let mut problems = vec![];
    let result = steps(a, c, &mut problems).await;
    for s in &c.cleanup {
        if let Err(e) = admin_step(a, s).await {
            // a failed cleanup must not hide the result
            problems.push(format!("cleanup failed: {e}"));
        }
    }
    result?;
    Ok(if problems.is_empty() {
        None
    } else {
        Some(problems.join("; "))
    })
}

async fn steps(a: &Api, c: &Case, problems: &mut Vec<String>) -> Result<()> {
    for s in &c.setup {
        admin_step(a, s).await?;
    }
    let spec = c.spec();
    let want = c.answer.as_ref().expect("validated");

    let answer = a.review(&spec).await?;
    answer.check_shape().map_err(anyhow::Error::msg)?;
    let want_kind = c.on_kind.unwrap_or(want.kind);
    // observed on conditional_authz_4: a conditional decision of the webhook shows in a SubjectAccessReview as neither
    // allowed nor denied, the same as no opinion
    let seen = match answer.kind() {
        Kind::NoOpinion if want_kind == Kind::Conditional => Kind::Conditional,
        k => k,
    };
    if seen != want_kind {
        problems.push(format!(
            "SubjectAccessReview: expected {want_kind:?}, got {:?}: {}",
            answer.kind(),
            head(answer.reason())
        ));
    }
    if want.kind == Kind::Conditional {
        // An authorizer after the webhook that allows adds its own set, which is unconditionally allowed.
        let mut want_chain = want.cel.clone().expect("validated");
        if c.on_kind == Some(Kind::Allow) {
            want_chain.push(ConditionSet {
                allowed: true,
                denied: false,
                failure_mode: None,
                conditions: None,
            });
        }
        let own = a.self_review(&spec).await?;
        if sar::normalized(&own.conditions_chain) != sar::normalized(&Some(want_chain.clone())) {
            problems.push(format!(
                "SelfSubjectAccessReview: expected conditions {want_chain:?}, got {:?}",
                own.conditions_chain
            ));
        }
    }

    let Some(step) = &c.request else {
        return Ok(());
    };
    let user = c.user.as_deref().expect("validated");
    let client = a.impersonating(user, &c.groups)?;
    let r = send(&client, step).await?;
    let expect = format!("{:?}", c.outcome.expect("validated")).to_lowercase();
    if r.outcome() != expect {
        problems.push(format!(
            "request ({} {}): expected {expect}, got {}: {}",
            step.verb.as_str(),
            step.resource,
            r.outcome(),
            head(&r.message)
        ));
    } else if let Some(want) = c
        .message_contains
        .as_deref()
        .filter(|w| !r.message.contains(w))
    {
        problems.push(format!(
            "request: message does not contain {want:?}: {}",
            head(&r.message)
        ));
    } else if let Some(want) = &c.expect_items {
        let mut names = r.names.clone();
        names.sort();
        let mut want = want.clone();
        want.sort();
        if names != want {
            problems.push(format!("request: expected items {want:?}, got {names:?}"));
        }
    }
    Ok(())
}
