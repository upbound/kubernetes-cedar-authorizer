//! The requests of the harness to the API server, with `kube`: the admin, and users that the admin impersonates.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use futures::TryStreamExt;
use kube::api::{
    Api as KubeApi, DeleteParams, ListParams, Patch, PatchParams, PostParams, WatchParams,
};
use kube::config::{KubeConfigOptions, Kubeconfig};
use kube::core::{ApiResource, DynamicObject};
use kube::{Client, Config, Error};

use k8s_openapi::api::authorization::v1::{
    SelfSubjectAccessReview, SelfSubjectAccessReviewSpec, SubjectAccessReviewSpec,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kca_cases::case::{Step, Verb, NAMESPACE};
use kca_cases::sar::{self, Answer};

/// What a request got: the HTTP status, the message of an error and, for a list, the names of the items.
pub struct Reply {
    pub status: u16,
    pub message: String,
    pub names: Vec<String>,
}

impl Reply {
    /// `allowed` for 2xx, `forbidden` for 403, else `status-<code>`.
    pub fn outcome(&self) -> String {
        match self.status {
            200..=299 => "allowed".into(),
            403 => "forbidden".into(),
            s => format!("status-{s}"),
        }
    }
}

pub struct Api {
    config: Config,
    admin: Client,
    /// The SubjectAccessReviews sent, so that a run can check that every case sent one.
    reviews: AtomicUsize,
}

impl Api {
    /// Reads the credentials of the admin from the kubeconfig that kind wrote.
    pub async fn new(kubeconfig: &Path) -> Result<Api> {
        let kc = Kubeconfig::read_from(kubeconfig).context("reading the kind kubeconfig")?;
        let config = Config::from_custom_kubeconfig(kc, &KubeConfigOptions::default()).await?;
        let host = config.cluster_url.host().unwrap_or_default().to_string();
        if host != "127.0.0.1" && host != "localhost" {
            bail!("refusing a non-loopback API server {host}");
        }
        Ok(Api {
            admin: Client::try_from(config.clone())?,
            config,
            reviews: AtomicUsize::new(0),
        })
    }

    pub fn reviews_sent(&self) -> usize {
        self.reviews.load(Ordering::SeqCst)
    }

    pub fn admin(&self) -> &Client {
        &self.admin
    }

    /// Creates the SubjectAccessReview of the spec (the admin asks the API server) and returns its answer.
    pub async fn review(&self, spec: &SubjectAccessReviewSpec) -> Result<Answer> {
        self.reviews.fetch_add(1, Ordering::SeqCst);
        let body = serde_json::to_vec(&sar::request(spec.clone()))?;
        post_review(
            &self.admin,
            "/apis/authorization.k8s.io/v1/subjectaccessreviews",
            body,
        )
        .await
    }

    /// Creates a SelfSubjectAccessReview as the user and the groups of the spec. It is the only review of the API
    /// server that shows `conditionsChain`.
    pub async fn self_review(&self, spec: &SubjectAccessReviewSpec) -> Result<Answer> {
        let review = SelfSubjectAccessReview {
            metadata: ObjectMeta::default(),
            spec: SelfSubjectAccessReviewSpec {
                resource_attributes: spec.resource_attributes.clone(),
                non_resource_attributes: spec.non_resource_attributes.clone(),
            },
            status: None,
        };
        let user = spec
            .user
            .as_deref()
            .context("a SelfSubjectAccessReview needs the user of the spec")?;
        let client = self.impersonating(user, spec.groups.as_deref().unwrap_or_default())?;
        post_review(
            &client,
            "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
            serde_json::to_vec(&review)?,
        )
        .await
    }

    /// A client of the admin that impersonates `user` with `groups`.
    pub fn impersonating(&self, user: &str, groups: &[String]) -> Result<Client> {
        let mut config = self.config.clone();
        config.auth_info.impersonate = Some(user.to_string());
        config.auth_info.impersonate_groups = Some(groups.to_vec());
        Ok(Client::try_from(config)?)
    }
}

/// Posts a review and decodes the status of the answer as text: the types of `kube` and `k8s-openapi` would drop
/// `conditionsChain`.
async fn post_review(client: &Client, path: &str, body: Vec<u8>) -> Result<Answer> {
    let request = kube::core::Request::new(path).create(&PostParams::default(), body)?;
    let text = tokio::time::timeout(Duration::from_secs(60), client.request_text(request))
        .await
        .context("the API server did not answer in 60s")??;
    Answer::decode(&text).map_err(anyhow::Error::msg)
}

/// Sends the step with `client`. An answer of the API server with an error status is a `Reply`, not an error.
pub async fn send(client: &Client, step: &Step) -> Result<Reply> {
    tokio::time::timeout(Duration::from_secs(60), send_step(client.clone(), step))
        .await
        .context("the API server did not answer in 60s")?
}

async fn send_step(client: Client, step: &Step) -> Result<Reply> {
    let resource = ApiResource {
        group: step.group.clone(),
        version: step.version.clone(),
        api_version: if step.group.is_empty() {
            step.version.clone()
        } else {
            format!("{}/{}", step.group, step.version)
        },
        kind: String::new(), // the bodies carry their kind
        plural: step.resource.clone(),
    };
    let api: KubeApi<DynamicObject> = if step.cluster_scoped {
        KubeApi::all_with(client, &resource)
    } else {
        let ns = step.namespace.as_deref().unwrap_or(NAMESPACE);
        KubeApi::namespaced_with(client, ns, &resource)
    };
    let name = step.name.as_deref().unwrap_or_default();
    let body = || step.body.clone().context("the step needs a body");
    let object = || anyhow::Ok(serde_json::from_value::<DynamicObject>(body()?)?);
    let mut names = vec![];
    let result = match (step.verb, step.subresource.as_deref()) {
        (Verb::Create, Some(sub)) => api
            .create_subresource::<DynamicObject>(
                sub,
                name,
                &PostParams::default(),
                serde_json::to_vec(&body()?)?,
            )
            .await
            .map(drop),
        (Verb::Create, None) => api
            .create(&PostParams::default(), &object()?)
            .await
            .map(drop),
        (Verb::Get, None) => api.get(name).await.map(drop),
        (Verb::List, None) => api.list(&list_params(step)).await.map(|list| {
            names = list
                .items
                .iter()
                .filter_map(|o| o.metadata.name.clone())
                .collect();
        }),
        (Verb::Watch, None) => match api.watch(&watch_params(step), "0").await {
            // an error status of the API server comes as the first item of the stream
            Ok(events) => {
                futures::pin_mut!(events);
                events.try_next().await.map(drop)
            }
            Err(e) => Err(e),
        },
        (Verb::Update, None) => api
            .replace(name, &PostParams::default(), &object()?)
            .await
            .map(drop),
        (Verb::Patch, None) => api
            .patch(name, &PatchParams::default(), &Patch::Merge(body()?))
            .await
            .map(drop),
        (Verb::Delete, None) => api.delete(name, &DeleteParams::default()).await.map(drop),
        (verb, Some(sub)) => bail!("the harness sends no {verb:?} to the subresource {sub}"),
    };
    match result {
        Ok(()) => Ok(Reply {
            status: 200,
            message: String::new(),
            names,
        }),
        Err(Error::Api(e)) => Ok(Reply {
            status: e.code,
            message: e.message,
            names,
        }),
        Err(e) => Err(e.into()),
    }
}

fn list_params(step: &Step) -> ListParams {
    let mut p = ListParams::default();
    p.label_selector = step.label_selector.clone().filter(|s| !s.is_empty());
    p.field_selector = step.field_selector.clone().filter(|s| !s.is_empty());
    p
}

/// A watch of one second: the harness only needs to know whether the API server accepts it.
fn watch_params(step: &Step) -> WatchParams {
    let mut p = WatchParams::default().timeout(1);
    p.label_selector = step.label_selector.clone().filter(|s| !s.is_empty());
    p.field_selector = step.field_selector.clone().filter(|s| !s.is_empty());
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcomes() {
        let r = |status| Reply {
            status,
            message: String::new(),
            names: vec![],
        };
        assert_eq!(r(201).outcome(), "allowed");
        assert_eq!(r(403).outcome(), "forbidden");
        assert_eq!(r(404).outcome(), "status-404");
    }
}
