//! The SubjectAccessReview of the tests: the official type of `k8s-openapi`, plus the one field it lacks.
//!
//! Checked against `k8s-openapi` 0.25.0 with the feature `v1_33` (the version `kube` 1.1.0 is built for):
//! `api::authorization::v1::SubjectAccessReviewStatus` has `allowed`, `denied`, `evaluationError` and `reason`.
//! It lacks the proposed conditional-authorization field `status.conditionsChain` (a list of condition sets, each
//! with `allowed`, `denied`, `failureMode` and `conditions` of `id`, `effect`, `type`, `condition`,
//! `description`). Only that field and the types below it are hand-written (`ConditionSet`, `Condition`,
//! `ConditionEffect`). `SubjectAccessReview`, its spec, its status and the `SelfSubjectAccessReview` are
//! `k8s-openapi`'s.
//!
//! The decode is strict on the wire so that a renamed or dropped field fails a test (the server's own type and
//! a decode into it share the same serde code, so a round trip alone would not notice): the body is checked as
//! raw JSON for the keys of `status` and for `allowed`, `k8s-openapi` requires the `apiVersion` and `kind`, and the
//! extension rejects unknown fields.

use k8s_openapi::api::authorization::v1::{
    SubjectAccessReview, SubjectAccessReviewSpec, SubjectAccessReviewStatus,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConditionSet {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub denied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conditions: Option<Vec<Condition>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Condition {
    pub id: String,
    pub effect: ConditionEffect,
    pub r#type: String,
    pub condition: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum ConditionEffect {
    Allow,
    DenyRequest,
    DenyNoOpinion,
}

impl ConditionSet {
    /// The set as the tests compare it. The server does not fix two things, and a case cannot state them:
    /// the order of the conditions (the API says they are an unordered set keyed by `id`), and the uuid that
    /// the Cedar translation puts in the name of an entity (`meta::V1ObjectMeta::"<uuid>"`) in each answer.
    /// The conditions are sorted by `id` and the uuids are numbered by their first appearance in a condition.
    pub fn normalized(&self) -> ConditionSet {
        let mut set = self.clone();
        if let Some(conditions) = &mut set.conditions {
            conditions.sort_by(|a, b| a.id.cmp(&b.id));
            for c in conditions {
                c.condition = number_uuids(&c.condition);
            }
        }
        set
    }
}

/// The chain as the tests compare it: see `ConditionSet::normalized`.
pub fn normalized(chain: &Option<Vec<ConditionSet>>) -> Option<Vec<ConditionSet>> {
    chain
        .as_ref()
        .map(|sets| sets.iter().map(ConditionSet::normalized).collect())
}

/// Replaces each uuid (8-4-4-4-12 hex digits) with `<uuid1>`, `<uuid2>`, ... by first appearance.
fn number_uuids(text: &str) -> String {
    const GROUPS: [usize; 5] = [8, 4, 4, 4, 12];
    let bytes = text.as_bytes();
    let (mut out, mut seen, mut i) = (String::new(), Vec::<&str>::new(), 0);
    'scan: while i < bytes.len() {
        let mut end = i;
        for (n, len) in GROUPS.iter().enumerate() {
            let group = bytes.get(end..end + len);
            if !group.is_some_and(|g| g.iter().all(u8::is_ascii_hexdigit)) {
                out.push(text[i..].chars().next().unwrap());
                i += text[i..].chars().next().unwrap().len_utf8();
                continue 'scan;
            }
            end += len;
            if n < 4 {
                if bytes.get(end) != Some(&b'-') {
                    out.push(text[i..].chars().next().unwrap());
                    i += text[i..].chars().next().unwrap().len_utf8();
                    continue 'scan;
                }
                end += 1;
            }
        }
        let uuid = &text[i..end];
        let n = seen.iter().position(|u| *u == uuid).unwrap_or_else(|| {
            seen.push(uuid);
            seen.len() - 1
        });
        out.push_str(&format!("<uuid{}>", n + 1));
        i = end;
    }
    out
}

/// The keys `status` may have: the four of `k8s-openapi` and `conditionsChain`.
const STATUS_KEYS: [&str; 5] = [
    "allowed",
    "denied",
    "reason",
    "evaluationError",
    "conditionsChain",
];

/// The kind of an answer, as the tests state it.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Allow,
    Deny,
    Conditional,
    NoOpinion,
}

/// A decoded answer: the official status and the conditions chain, which the official status lacks.
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: SubjectAccessReviewStatus,
    pub conditions_chain: Option<Vec<ConditionSet>>,
}

/// A request body: the spec in an official `SubjectAccessReview`, which serializes `apiVersion` and `kind`.
pub fn request(spec: SubjectAccessReviewSpec) -> SubjectAccessReview {
    SubjectAccessReview {
        metadata: ObjectMeta::default(),
        spec,
        status: None,
    }
}

impl Answer {
    /// Decodes the `status` of the body of any review (a SubjectAccessReview or a SelfSubjectAccessReview). Fails on
    /// a missing `status` or `status.allowed`, an unknown key of `status` and an unknown field of a condition.
    pub fn decode(body: &str) -> Result<Answer, String> {
        let raw: Value = serde_json::from_str(body).map_err(|e| format!("{e}: {body}"))?;
        let status = raw
            .get("status")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("no status in {body}"))?;
        if let Some(key) = status.keys().find(|k| !STATUS_KEYS.contains(&k.as_str())) {
            return Err(format!("unknown key {key:?} in status: {body}"));
        }
        // `k8s-openapi` reads a missing `allowed` as false, so an answer that omits `allowed: false` is caught here
        if !status.contains_key("allowed") {
            return Err(format!("status has no allowed: {body}"));
        }
        let conditions_chain = match status.get("conditionsChain") {
            Some(chain) => {
                Some(serde_json::from_value(chain.clone()).map_err(|e| format!("{e}: {body}"))?)
            }
            None => None,
        };
        let status = serde_json::from_value(Value::Object(status.clone()))
            .map_err(|e| format!("{e}: {body}"))?;
        Ok(Answer {
            status,
            conditions_chain,
        })
    }

    /// Decodes the body of the answer to a SubjectAccessReview: `k8s-openapi`'s type, which needs the right
    /// `apiVersion` and `kind`, and the answer in it.
    pub fn decode_review(body: &str) -> Result<(SubjectAccessReview, Answer), String> {
        let review: SubjectAccessReview =
            serde_json::from_str(body).map_err(|e| format!("{e}: {body}"))?;
        Ok((review, Answer::decode(body)?))
    }

    pub fn kind(&self) -> Kind {
        let status = &self.status;
        if self
            .conditions_chain
            .as_ref()
            .is_some_and(|c| !c.is_empty())
        {
            Kind::Conditional
        } else if status.allowed {
            Kind::Allow
        } else if status.denied == Some(true) {
            Kind::Deny
        } else {
            Kind::NoOpinion
        }
    }

    pub fn reason(&self) -> &str {
        self.status.reason.as_deref().unwrap_or_default()
    }

    /// Checks the shape of the answer: a conditional answer neither allows nor denies at the top, and
    /// `allowed` and `denied` are not both true.
    pub fn check_shape(&self) -> Result<(), String> {
        let status = &self.status;
        if status.allowed && status.denied == Some(true) {
            return Err("allowed and denied at once".into());
        }
        if self.kind() == Kind::Conditional && (status.allowed || status.denied == Some(true)) {
            return Err("a conditional answer must have allowed false and denied unset".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALLOW: &str = r#"{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{},"status":{"allowed":true}}"#;

    #[test]
    fn an_allow_decodes() {
        let a = Answer::decode(ALLOW).unwrap();
        assert_eq!(a.kind(), Kind::Allow);
        a.check_shape().unwrap();
    }

    #[test]
    fn a_missing_allowed_fails() {
        let body = ALLOW.replace(r#""allowed":true"#, r#""reason":"x""#);
        assert!(Answer::decode(&body).is_err());
    }

    #[test]
    fn a_renamed_chain_fails() {
        let body = ALLOW.replace(
            r#""allowed":true"#,
            r#""allowed":false,"conditionChain":[]"#,
        );
        assert!(Answer::decode(&body).unwrap_err().contains("unknown key"));
    }

    #[test]
    fn uuids_are_numbered_and_conditions_sorted() {
        let u1 = "1f89ea9d-aa78-4b45-a9d4-9655eae67013";
        let u2 = "2f89ea9d-aa78-4b45-a9d4-9655eae67013";
        assert_eq!(
            number_uuids(&format!("a\"{u1}\" b\"{u2}\" c\"{u1}\" é 12-34")),
            "a\"<uuid1>\" b\"<uuid2>\" c\"<uuid1>\" é 12-34"
        );
        let c = |id: &str| Condition {
            id: id.into(),
            effect: ConditionEffect::Allow,
            r#type: "t".into(),
            condition: "c".into(),
            description: None,
        };
        let set = ConditionSet {
            allowed: false,
            denied: false,
            failure_mode: None,
            conditions: Some(vec![c("policy4"), c("policy3")]),
        };
        let ids: Vec<_> = set
            .normalized()
            .conditions
            .unwrap()
            .iter()
            .map(|c| c.id.clone())
            .collect();
        assert_eq!(ids, ["policy3", "policy4"]);
    }

    #[test]
    fn a_chain_is_conditional() {
        let chain = r#""allowed":false,"conditionsChain":[{"conditions":[{"id":"a","effect":"DenyNoOpinion","type":"t","condition":"c"}]}]"#;
        let a = Answer::decode(&ALLOW.replace(r#""allowed":true"#, chain)).unwrap();
        assert_eq!(a.kind(), Kind::Conditional);
        assert_eq!(
            a.conditions_chain.unwrap()[0].conditions.as_ref().unwrap()[0].effect,
            ConditionEffect::DenyNoOpinion
        );
    }
}
