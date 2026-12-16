//! The case files in `tests/testfiles`, read by both test suites.
//!
//! A file `<name>.yaml` lists cases and runs against the policy set `<name>.cedar` beside it, with the schema
//! `<name>.cedarschema` when that exists beside it, else the generated `localdev/mount/e2e.cedarschema`.
//!
//! A case has one of two variants:
//! - `request`: a real request of `user` (with `groups`) to the API server, with its real `outcome`. The
//!   SubjectAccessReview of the request is derived from it and must give the `answer`.
//! - `sar`: just a SubjectAccessReview spec, which must give the `answer`.
//!
//! The integration suite posts the SubjectAccessReview of every case to the webhook, once for each response
//! type. The kind suite runs every case of a file with the default schema: it posts the SubjectAccessReview to
//! the API server, and for the variant `request` sends the request itself.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use k8s_openapi::api::authorization::v1::{
    FieldSelectorAttributes, LabelSelectorAttributes, ResourceAttributes, SubjectAccessReviewSpec,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
    FieldSelectorRequirement, LabelSelectorRequirement,
};
use serde::Deserialize;
use serde_json::Value;

use crate::sar::{ConditionSet, Kind};

/// The namespace of the requests that name none.
pub const NAMESPACE: &str = "e2e-ns";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseFile {
    cases: Vec<Case>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    #[default]
    Run,
    Pending,
}

/// The real outcome of a request: 2xx or 403.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Allowed,
    Forbidden,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Verb {
    Create,
    Get,
    List,
    Watch,
    Update,
    Patch,
    Delete,
}

impl Verb {
    pub fn as_str(self) -> String {
        format!("{self:?}").to_lowercase()
    }
}

fn default_version() -> String {
    "v1".into()
}

/// A request to the API server.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub verb: Verb,
    pub resource: String,
    #[serde(default)]
    pub group: String,
    #[serde(default = "default_version")]
    pub version: String,
    /// Absent: the namespace `e2e-ns`. Empty: none.
    pub namespace: Option<String>,
    #[serde(default)]
    pub cluster_scoped: bool,
    pub name: Option<String>,
    pub subresource: Option<String>,
    pub body: Option<Value>,
    /// Only `key=value`.
    pub label_selector: Option<String>,
    /// Only `key=value`.
    pub field_selector: Option<String>,
}

/// What a case expects of the answer.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub kind: Kind,
    /// The exact `status.conditionsChain` for `AUTHORIZATION_RESPONSE_TYPE=cel`, when the kind is `conditional`.
    pub cel: Option<Vec<ConditionSet>>,
    /// The same for `cedar`, the default.
    pub cedar: Option<Vec<ConditionSet>>,
    /// A text the `reason` must contain.
    pub reason_contains: Option<String>,
}

/// `answer: allow` or `answer: {kind: conditional, cel: ..., cedar: ...}`.
#[derive(Deserialize)]
#[serde(untagged)]
enum AnswerRepr {
    Kind(Kind),
    Full(Answer),
}

fn answer<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Answer>, D::Error> {
    Ok(Option::<AnswerRepr>::deserialize(d)?.map(|a| match a {
        AnswerRepr::Kind(kind) => Answer {
            kind,
            cel: None,
            cedar: None,
            reason_contains: None,
        },
        AnswerRepr::Full(a) => a,
    }))
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub id: String,
    #[allow(dead_code)] // describes the case in the file
    pub title: String,
    #[serde(default)]
    pub status: Status,
    pub reason: Option<String>,
    /// Variant `request`: the user (impersonated by the admin on kind) and its groups.
    pub user: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    /// Kind only: steps of the admin before the case and after it (always).
    #[serde(default)]
    pub setup: Vec<Step>,
    #[serde(default)]
    pub cleanup: Vec<Step>,
    /// Variant `request`: the request, and what it really gets.
    pub request: Option<Step>,
    pub outcome: Option<Outcome>,
    pub message_contains: Option<String>,
    pub expect_items: Option<Vec<String>>,
    /// Variant `sar`: the spec, with its own user and groups.
    pub sar: Option<SubjectAccessReviewSpec>,
    /// The answer of the webhook for the SubjectAccessReview of the case.
    #[serde(default, deserialize_with = "answer")]
    pub answer: Option<Answer>,
    /// Kind only, a deviation: the kind the API server gives when it differs from the webhook's, because an
    /// authorizer behind the webhook (RBAC) decides.
    pub on_kind: Option<Kind>,
}

/// The cases of one file, in file order, and the files beside it.
pub struct PolicySet {
    pub name: String,
    pub policy_file: PathBuf,
    /// The schema beside the cases, if there is one: the file is for the integration tests only.
    pub schema_file: Option<PathBuf>,
    pub cases: Vec<Case>,
}

impl PolicySet {
    pub fn runnable(&self) -> impl Iterator<Item = &Case> {
        self.cases.iter().filter(|c| c.status == Status::Run)
    }
}

/// The case files of a directory, sorted by path.
pub fn case_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "yaml"))
        .collect();
    paths.sort();
    Ok(paths)
}

/// Reads the cases of a file without validating them.
pub fn parse(text: &str) -> Result<Vec<Case>, String> {
    let file: CaseFile = serde_yaml::from_str(text).map_err(|e| e.to_string())?;
    Ok(file.cases)
}

/// Loads the files. Fails on a malformed case, a missing policy file and a repeated id.
pub fn load_files(paths: &[PathBuf]) -> Result<Vec<PolicySet>, String> {
    let mut sets: Vec<PolicySet> = vec![];
    for path in paths {
        let p = path.display();
        let text = std::fs::read_to_string(path).map_err(|e| format!("{p}: {e}"))?;
        let cases = parse(&text).map_err(|e| format!("{p}: {e}"))?;
        for c in &cases {
            validate_case(c).map_err(|e| format!("{p}: {e}"))?;
        }
        let policy_file = path.with_extension("cedar");
        if !policy_file.is_file() {
            return Err(format!(
                "{p}: no policy file {} beside it",
                policy_file.display()
            ));
        }
        let schema_file = Some(path.with_extension("cedarschema")).filter(|f| f.is_file());
        sets.push(PolicySet {
            name: path.file_stem().unwrap().to_string_lossy().into_owned(),
            policy_file,
            schema_file,
            cases,
        });
    }
    let mut seen = HashSet::new();
    let mut dup: Vec<&str> = vec![];
    for c in sets.iter().flat_map(|s| &s.cases) {
        if !seen.insert(c.id.as_str()) {
            dup.push(&c.id);
        }
    }
    if !dup.is_empty() {
        dup.sort();
        return Err(format!("duplicate case ids: {dup:?}"));
    }
    Ok(sets)
}

pub fn validate_case(c: &Case) -> Result<(), String> {
    let id = &c.id;
    if c.status == Status::Pending && c.reason.as_deref().unwrap_or("").is_empty() {
        return Err(format!("pending case {id} needs a reason"));
    }
    match (&c.request, &c.sar) {
        (Some(_), None) => {
            if c.user.is_none() {
                return Err(format!("case {id}: a request needs a user"));
            }
            if c.outcome.is_none() {
                return Err(format!("case {id}: a request needs an outcome"));
            }
        }
        (None, Some(_)) => {
            if c.user.is_some() || !c.groups.is_empty() || c.outcome.is_some() {
                return Err(format!(
                    "case {id}: a sar has its own user and groups and no outcome"
                ));
            }
        }
        _ => return Err(format!("case {id}: needs exactly one of request and sar")),
    }
    if c.status == Status::Run {
        let Some(a) = &c.answer else {
            return Err(format!("case {id}: needs an answer"));
        };
        let chains = (&a.cel, &a.cedar);
        match (a.kind, chains) {
            (Kind::Conditional, (Some(cel), Some(cedar)))
                if !cel.is_empty() && !cedar.is_empty() => {}
            (Kind::Conditional, _) => {
                return Err(format!(
                    "case {id}: a conditional answer needs both cel and cedar conditions"
                ))
            }
            (_, (None, None)) => {}
            _ => {
                return Err(format!(
                    "case {id}: only a conditional answer has conditions"
                ))
            }
        }
    }
    Ok(())
}

/// A `key=value` selector as the requirement the API server derives.
fn requirement(selector: &str) -> (String, Vec<String>) {
    let (key, value) = selector.split_once('=').unwrap_or_else(|| {
        // shortcut: only key=value selectors, which is all the cases use; add the other forms when a case needs one
        panic!("selector {selector:?} is not key=value")
    });
    (key.to_string(), vec![value.to_string()])
}

impl Case {
    /// The SubjectAccessReview spec of the case: `sar`, or the spec of the request of the variant `request`.
    pub fn spec(&self) -> SubjectAccessReviewSpec {
        if let Some(sar) = &self.sar {
            return sar.clone();
        }
        let s = self.request.as_ref().expect("validated");
        let namespace = if s.cluster_scoped {
            None
        } else {
            Some(s.namespace.clone().unwrap_or_else(|| NAMESPACE.into()))
        };
        let label_selector = s.label_selector.as_deref().map(|sel| {
            let (key, values) = requirement(sel);
            LabelSelectorAttributes {
                raw_selector: None,
                requirements: Some(vec![LabelSelectorRequirement {
                    key,
                    operator: "In".into(),
                    values: Some(values),
                }]),
            }
        });
        let field_selector = s.field_selector.as_deref().map(|sel| {
            let (key, values) = requirement(sel);
            FieldSelectorAttributes {
                raw_selector: None,
                requirements: Some(vec![FieldSelectorRequirement {
                    key,
                    operator: "In".into(),
                    values: Some(values),
                }]),
            }
        });
        SubjectAccessReviewSpec {
            user: self.user.clone(),
            groups: Some(self.groups.clone()).filter(|g| !g.is_empty()),
            resource_attributes: Some(ResourceAttributes {
                group: Some(s.group.clone()),
                name: s.name.clone(),
                namespace: namespace.filter(|n| !n.is_empty()),
                resource: Some(s.resource.clone()),
                subresource: s.subresource.clone(),
                verb: Some(s.verb.as_str()),
                version: Some(s.version.clone()),
                label_selector,
                field_selector,
            }),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(yaml: &str) -> Case {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn the_case_files_are_valid() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testfiles");
        let sets = load_files(&case_files(&dir).unwrap()).unwrap();
        let count = |name: &str| {
            let set = sets.iter().find(|s| s.name == name).unwrap();
            (
                set.cases.len(),
                set.runnable().count(),
                set.schema_file.is_some(),
            )
        };
        // (cases, cases that run, has a schema of its own)
        assert_eq!(count("simple"), (36, 36, true));
        assert_eq!(count("conditional"), (10, 10, false));
        assert_eq!(count("demo"), (15, 15, false));
        assert_eq!(count("rbac"), (14, 14, false));
        assert_eq!(count("subresource"), (4, 4, false));
        assert_eq!(sets.len(), 5);
    }

    #[test]
    fn a_request_derives_its_spec() {
        let c = case(
            "{id: a, title: t, user: u, groups: [g], outcome: allowed, answer: allow, \
             request: {verb: list, resource: secrets, field_selector: 'type=Opaque'}}",
        );
        validate_case(&c).unwrap();
        let spec = c.spec();
        let attrs = spec.resource_attributes.unwrap();
        assert_eq!(spec.user.as_deref(), Some("u"));
        assert_eq!(spec.groups, Some(vec!["g".to_string()]));
        assert_eq!(attrs.namespace.as_deref(), Some(NAMESPACE));
        assert_eq!(attrs.verb.as_deref(), Some("list"));
        let req = attrs.field_selector.unwrap().requirements.unwrap();
        assert_eq!(
            (req[0].key.as_str(), req[0].operator.as_str()),
            ("type", "In")
        );
    }

    #[test]
    fn a_pending_case_needs_a_reason() {
        let c = case("{id: a, title: t, status: pending, sar: {user: u}}");
        assert!(validate_case(&c).is_err());
    }

    #[test]
    fn a_case_needs_one_variant_and_an_answer() {
        assert!(validate_case(&case("{id: a, title: t, answer: allow}")).is_err());
        assert!(validate_case(&case("{id: a, title: t, sar: {user: u}}")).is_err());
        assert!(validate_case(&case("{id: a, title: t, sar: {user: u}, answer: allow}")).is_ok());
    }

    #[test]
    fn a_conditional_answer_needs_both_chains() {
        let c = case("{id: a, title: t, sar: {user: u}, answer: conditional}");
        assert!(validate_case(&c).is_err());
    }

    #[test]
    fn a_request_needs_a_user_and_an_outcome() {
        let c =
            case("{id: a, title: t, answer: allow, request: {verb: get, resource: pods}, user: u}");
        assert!(validate_case(&c).is_err());
    }
}
