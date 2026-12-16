/*
    Rewrites of the AST to support partially-unknown attributes of simple values, when Cedar TPE only supports that through entity references.

    The attributes that can be partially unknown of resources are:
    Of k8s::Resource:
    - (simple) resource.apiGroup                (during SubjectAccessReviews for *)
    - (simple) resource.resourceCombined        (during SubjectAccessReviews for *)
    - (simple) resource.name                    (during SubjectAccessReviews for *, or list/watch/deletecollection without fieldSelector .metadata.name)
    - (entityref) resource.namespace            (during SubjectAccessReviews for *, or cluster-wide list/watch/deletecollection for a namespaced resource)

    Of typed resources, e.g. core::secrets:
    - (simple) resource.name                    (during list/watch/deletecollection (without fieldSelector .metadata.name), and creates)
    - (entityref) resource.namespace            (during cluster-wide list/watch/deletecollection (without fieldSelector .metadata.namespace) for a namespaced resource)
      Note: Kubernetes disallows POST /api/v1/pods, i.e. a cluster-wide create request for a namespaced resource, so we always have the
      namespace available for creates if applicable.
    - (entityref) resource.request              (during create/update/patch requests)
    - (entityref) resource.stored               (during update/patch/delete/deletecollection requests)

    We will thus:
    - For each entity that is a resource accessible from some action in the Cedar k8s namespace, which also has the
      attribute resource.apiGroup, resource.resourceCombined, and resource.name, we will create a new entityref




    For the general case, if we have a policy which:
    - is relevant both in a request environment which this code cares about (i.e. has a resource type which is rewritten)
        and in a request environment which is not rewritten, and
    - actually references the rewritten value, e.g. resource.apiGroup
    - then we need to guard the change with an "if" statement as follows:
        resource.apiGroup => if (resource is k8s::Resource || resource is core::secrets) { resource.apiGroup.value } else { resource.apiGroup }
        (or the other way, depending on which set of resource types is bigger)
    - This means that the policy will typecheck afterwards in our rewritten policies, as well as all other ones.

    If a policy does not match any request environments that are NOT rewritten, then we can remove the if statement and just substitute
      resource.apiGroup => resource.apiGroup.value

    In our case, we will rewrite the same fields for all resource types, and we can enforce the invariant that policies cannot apply to
      any non-rewritten resource types for now.
*/

mod err;
mod policyset;
mod residual;
mod schema;

pub use err::*;
pub use policyset::PolicySet;
pub use residual::{DetailedDecision, PartialResponseNew};
pub use schema::ActionCapability;
pub use schema::Schema;

use crate::k8s_authorizer::{SubjectAccessReviewCondition, SubjectAccessReviewConditionEffect};
use cedar_policy_core::ast;
use serde::{Deserialize, Serialize};

/// Condition type for Cedar policies
pub const CEDAR_CONDITION_TYPE: &str = "cedarpolicy.com/authorization-cedar";

/// Convert a policy set to a conditions chain without converting to CEL expressions.
/// Returns serialized Cedar policies as conditions.
pub fn residual_policy_set_to_conditions_chain(
    policy_set: &super::kube_invariants::PolicySet,
) -> Option<Vec<SubjectAccessReviewCondition>> {
    if policy_set.is_empty() {
        return None;
    }
    // Convert each policy to a SubjectAccessReviewCondition
    let conditions: Vec<SubjectAccessReviewCondition> = policy_set
        .as_ref()
        .policies()
        .map(|policy| {
            // Serialize the entire policy as a Cedar policy string
            let policy_string = policy.to_string();

            // Map Cedar effect to Kubernetes condition effect
            let effect = match policy.effect() {
                ast::Effect::Permit => SubjectAccessReviewConditionEffect::Allow,
                // A forbid that is residual is NoOpinion when it matches, not Deny (like a forbid that matches outright):
                // the authorizers after this one decide.
                ast::Effect::Forbid => SubjectAccessReviewConditionEffect::DenyNoOpinion,
            };

            SubjectAccessReviewCondition {
                id: policy.id().to_string(),
                effect,
                r#type: CEDAR_CONDITION_TYPE.to_string(),
                condition: policy_string,
                description: None,
            }
        })
        .collect();
    Some(conditions)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuthorizationConditions(pub Vec<AuthorizationCELCondition>);

pub const CONDITIONAL_AUTHORIZATION_CONDITIONS_ANNOTATION: &str =
    "kubernetes.io/SubjectAccessReviewConditions";

impl AuthorizationConditions {
    pub fn from_policy_set<M: super::cel::EntityToCelVariableMapper>(
        policy_set: &super::kube_invariants::PolicySet,
        entity_uid_mapper: &mut M,
    ) -> Result<Self, super::cel::CedarToCelError> {
        let cel_conditions = policy_set
            .as_ref()
            .policies()
            .map(|p| AuthorizationCELCondition::new_from_policy(p, entity_uid_mapper))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self(cel_conditions))
    }

    pub fn to_conditions_chain(&self) -> Vec<SubjectAccessReviewCondition> {
        self.0
            .iter()
            .map(|c| SubjectAccessReviewCondition {
                id: c.id.to_string(),
                effect: match c.effect {
                    AuthorizationCELConditionEffect::Allow => {
                        SubjectAccessReviewConditionEffect::Allow
                    }
                    AuthorizationCELConditionEffect::Deny => {
                        SubjectAccessReviewConditionEffect::DenyNoOpinion
                    }
                },
                r#type: "k8s.io/authorization-cel".to_string(),
                condition: c.condition.to_string(),
                description: None,
            })
            .collect()
    }

    pub fn map_cel_exprs<F: Fn(&super::cel::CELExpression) -> super::cel::CELExpression>(
        &self,
        f: F,
    ) -> Self {
        Self(self.0.iter().map(|c| c.map_cel_expr(&f)).collect())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationCELCondition {
    pub id: ast::PolicyID,
    pub condition: super::cel::CELExpression,
    pub effect: AuthorizationCELConditionEffect,
}

impl AuthorizationCELCondition {
    pub fn new(
        id: ast::PolicyID,
        condition: super::cel::CELExpression,
        effect: ast::Effect,
    ) -> Self {
        Self {
            id,
            condition,
            effect: match effect {
                ast::Effect::Permit => AuthorizationCELConditionEffect::Allow,
                ast::Effect::Forbid => AuthorizationCELConditionEffect::Deny,
            },
        }
    }
    pub fn new_from_policy<M: super::cel::EntityToCelVariableMapper>(
        policy: &ast::Policy,
        entity_uid_mapper: &mut M,
    ) -> Result<Self, super::cel::CedarToCelError> {
        Ok(Self::new(
            policy.id().clone(),
            super::cel::cedar_to_cel(&policy.condition(), entity_uid_mapper)?,
            policy.effect(),
        ))
    }
    pub fn map_cel_expr<F: Fn(&super::cel::CELExpression) -> super::cel::CELExpression>(
        &self,
        f: F,
    ) -> Self {
        Self {
            id: self.id.clone(),
            condition: f(&self.condition),
            effect: self.effect.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthorizationCELConditionEffect {
    Allow,
    Deny,
}

#[cfg(test)]
mod effect_tests {
    use super::*;
    use crate::cedar_authorizer::cel::DefaultEntityToCelVariableMapper;
    use cedar_policy_core::parser::parse_policy;

    #[test]
    fn a_residual_forbid_is_a_deny_no_opinion_condition() {
        let condition = |id: &str, text: &str| {
            let policy: ast::Policy = parse_policy(Some(ast::PolicyID::from_string(id)), text)
                .unwrap()
                .into();
            let mut mapper = DefaultEntityToCelVariableMapper::new([]);
            AuthorizationCELCondition::new_from_policy(&policy, &mut mapper).unwrap()
        };
        let conditions = AuthorizationConditions(vec![
            condition("permit0", "permit(principal, action, resource);"),
            condition("forbid0", "forbid(principal, action, resource);"),
        ]);
        let effects: Vec<_> = conditions
            .to_conditions_chain()
            .into_iter()
            .map(|c| c.effect)
            .collect();
        assert_eq!(
            effects,
            [
                SubjectAccessReviewConditionEffect::Allow,
                SubjectAccessReviewConditionEffect::DenyNoOpinion
            ]
        );
    }
}
