//! Cluster lifecycle for the kind end-to-end harness: certificates, configuration, kind, webhook.
//!
//! The cluster runs a Kubernetes node image built from the conditional_authz_4 branch of
//! https://github.com/luxas/kubernetes (make node-image). The webhook runs as a static pod and answers
//! the API server's SubjectAccessReviews on https://127.0.0.1:8443/authorize.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use tokio::process::Command;

/// Mounted into the node at /kca (host directory); the webhook finds its files here.
const NODE_DIR: &str = "/kca";
const MANIFEST: &str = "/etc/kubernetes/manifests/cedar-authorizer-webhook.json";
const PARKED: &str = "/root/cedar-authorizer-webhook.json";

pub struct Output {
    pub ok: bool,
    pub stdout: String,
}

/// Runs a command to the end (killed after `timeout`). Fails when `check` is set and the exit code is not 0.
async fn sh(cmd: &[&str], check: bool, timeout: u64, envs: &[(&str, &Path)]) -> Result<Output> {
    let mut c = Command::new(cmd[0]);
    c.args(&cmd[1..]).stdin(Stdio::null()).kill_on_drop(true);
    for (k, v) in envs {
        c.env(k, v);
    }
    let out = tokio::time::timeout(Duration::from_secs(timeout), c.output())
        .await
        .with_context(|| format!("{} timed out after {timeout}s", cmd.join(" ")))?
        .with_context(|| format!("starting {}", cmd[0]))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if check && !out.status.success() {
        bail!(
            "{} failed ({}):\n{stdout}\n{}",
            cmd.join(" "),
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(Output {
        ok: out.status.success(),
        stdout,
    })
}

pub fn cgroup_v1() -> bool {
    !Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
}

/// Throwaway certificates, made at every run: a CA and a server certificate for 127.0.0.1.
async fn gen_certs(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
    let (ca_key, ca_crt, key, csr, crt, san, srl) = (
        p("ca.key"),
        p("ca.crt"),
        p("server.key"),
        p("server.csr"),
        p("server.crt"),
        p("san.cnf"),
        p("ca.srl"),
    );
    sh(
        &[
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=e2e-ca",
            "-keyout",
            &ca_key,
            "-out",
            &ca_crt,
        ],
        true,
        600,
        &[],
    )
    .await?;
    sh(
        &[
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=e2e-webhook",
            "-keyout",
            &key,
            "-out",
            &csr,
        ],
        true,
        600,
        &[],
    )
    .await?;
    std::fs::write(&san, "subjectAltName=IP:127.0.0.1,DNS:localhost\n")?;
    sh(
        &[
            "openssl",
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            &ca_crt,
            "-CAkey",
            &ca_key,
            "-CAcreateserial",
            "-CAserial",
            &srl,
            "-days",
            "2",
            "-extfile",
            &san,
            "-out",
            &crt,
        ],
        true,
        600,
        &[],
    )
    .await?;
    // read inside the node by another user; the key is a throwaway
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644))?;
    Ok(())
}

fn webhook_kubeconfig() -> Value {
    json!({
        "apiVersion": "v1", "kind": "Config",
        "clusters": [{"name": "cedar", "cluster": {"server": "https://127.0.0.1:8443/authorize",
                                                   "certificate-authority": format!("{NODE_DIR}/certs/ca.crt")}}],
        "users": [{"name": "apiserver", "user": {}}],
        "contexts": [{"name": "default", "context": {"cluster": "cedar", "user": "apiserver"}}],
        "current-context": "default",
    })
}

/// The Cedar webhook sits between Node and RBAC.
///
/// Only users named e2e-* (and the service accounts of namespace e2e-ns) are sent to the webhook, so the
/// control plane never depends on it. failurePolicy Deny makes an unreachable webhook fail closed for them.
fn authorization_configuration() -> Value {
    json!({
        "apiVersion": "apiserver.config.k8s.io/v1", "kind": "AuthorizationConfiguration",
        "authorizers": [
            {"type": "Node", "name": "node"},
            {"type": "Webhook", "name": "cedar", "webhook": {
                "timeout": "10s", "subjectAccessReviewVersion": "v1", "matchConditionSubjectAccessReviewVersion": "v1",
                "failurePolicy": "Deny", "authorizedTTL": "1ms", "unauthorizedTTL": "1ms",
                "connectionInfo": {"type": "KubeConfigFile", "kubeConfigFile": format!("{NODE_DIR}/webhook-kubeconfig.json")},
                "matchConditions": [{"expression":
                    "request.user.startsWith('e2e-') || request.user.startsWith('system:serviceaccount:e2e-ns:')"}],
            }},
            {"type": "RBAC", "name": "rbac"},
        ],
    })
}

fn kind_config(name: &str, node_image: &str, hostdir: &Path, cgroup_v1: bool) -> Value {
    let patch = json!({
        "kind": "ClusterConfiguration",
        "apiServer": {
            "extraArgs": {"authorization-config": format!("{NODE_DIR}/authorization-config.json"),
                          "enable-admission-plugins": "AuthorizationConditionsEnforcer"},
            "extraVolumes": [{"name": "kca", "hostPath": NODE_DIR, "mountPath": NODE_DIR, "readOnly": true}],
        },
    });
    let mut kubelet = json!({"kind": "KubeletConfiguration"});
    let mut containerd: Vec<&str> = vec![];
    if cgroup_v1 {
        // A cgroup v1 host: the kubelet of this Kubernetes version refuses to start unless failCgroupV1 is
        // false, and the systemd cgroup driver cannot create its slices inside the kind node, so the kubelet
        // and containerd both use cgroupfs. cgroup v2 hosts keep kind's defaults.
        kubelet["failCgroupV1"] = json!(false);
        kubelet["cgroupDriver"] = json!("cgroupfs");
        containerd = vec!["[plugins.\"io.containerd.grpc.v1.cri\".containerd.runtimes.runc.options]\n  SystemdCgroup = false"];
    }
    json!({
        "kind": "Cluster", "apiVersion": "kind.x-k8s.io/v1alpha4", "name": name,
        "featureGates": {"AuthorizeNodeWithSelectors": true, "AuthorizeWithSelectors": true,
                         "ConditionalAuthorization": true},
        // The API server port is published on the loopback interface only.
        "networking": {"apiServerAddress": "127.0.0.1", "apiServerPort": 0},
        "nodes": [{"role": "control-plane", "image": node_image,
                   "extraMounts": [{"hostPath": hostdir, "containerPath": NODE_DIR}],
                   "kubeadmConfigPatches": [patch.to_string(), kubelet.to_string()]}],
        "containerdConfigPatches": containerd,
    })
}

fn webhook_pod(image: &str, env: &BTreeMap<&str, String>) -> Value {
    let env: Vec<Value> = env
        .iter()
        .map(|(k, v)| json!({"name": k, "value": v}))
        .collect();
    json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "cedar-authorizer-webhook", "namespace": "kube-system"},
        "spec": {
            "hostNetwork": true, "priorityClassName": "system-node-critical",
            "containers": [{
                "name": "webhook", "image": image, "imagePullPolicy": "IfNotPresent",
                "env": env,
                "readinessProbe": {"tcpSocket": {"host": "127.0.0.1", "port": 8443}, "periodSeconds": 1},
                "volumeMounts": [{"name": "kca", "mountPath": NODE_DIR, "readOnly": true}],
            }],
            "volumes": [{"name": "kca", "hostPath": {"path": NODE_DIR, "type": "Directory"}}],
        },
    })
}

pub struct Cluster {
    workdir: PathBuf,
    name: String,
    node_image: String,
    node: String,
    webhook_image: String,
    schema_file: PathBuf,
    response_type: String,
    hostdir: PathBuf,
    /// kind writes the credentials of the cluster to this file, never to ~/.kube/config
    pub kubeconfig: PathBuf,
    pub restarts: u32,
}

impl Cluster {
    pub fn new(
        workdir: &Path,
        name: &str,
        node_image: &str,
        webhook_image: &str,
        schema_file: &Path,
        response_type: &str,
    ) -> Cluster {
        Cluster {
            workdir: workdir.to_path_buf(),
            name: name.into(),
            node_image: node_image.into(),
            node: format!("{name}-control-plane"),
            webhook_image: webhook_image.into(),
            schema_file: schema_file.to_path_buf(),
            response_type: response_type.into(),
            hostdir: workdir.join("kca"),
            kubeconfig: workdir.join("kind.kubeconfig"),
            restarts: 0,
        }
    }

    fn write_json(&self, rel: &str, v: &Value) -> Result<()> {
        Ok(std::fs::write(
            self.hostdir.join(rel),
            serde_json::to_string_pretty(v)?,
        )?)
    }

    fn kind_env(&self) -> [(&'static str, &Path); 1] {
        [("KUBECONFIG", self.kubeconfig.as_path())]
    }

    pub async fn up(&mut self) -> Result<()> {
        let _ = std::fs::remove_dir_all(&self.workdir);
        std::fs::create_dir_all(&self.hostdir)?;
        std::fs::set_permissions(&self.workdir, std::fs::Permissions::from_mode(0o700))?;
        gen_certs(&self.hostdir.join("certs")).await?;
        self.write_json("webhook-kubeconfig.json", &webhook_kubeconfig())?;
        self.write_json("authorization-config.json", &authorization_configuration())?;
        std::fs::copy(&self.schema_file, self.hostdir.join("schema.cedarschema"))?;
        std::fs::write(self.hostdir.join("policy.cedar"), "")?;
        let cfg = kind_config(&self.name, &self.node_image, &self.hostdir, cgroup_v1());
        let cfg_path = self.workdir.join("kind-config.json");
        std::fs::write(&cfg_path, serde_json::to_string(&cfg)?)?;
        let cfg_path = cfg_path.to_string_lossy().into_owned();
        let kind_env = self.kind_env();
        sh(
            &["kind", "delete", "cluster", "--name", &self.name],
            false,
            600,
            &kind_env,
        )
        .await?;
        sh(
            &[
                "kind", "create", "cluster", "--config", &cfg_path, "--wait", "300s",
            ],
            true,
            900,
            &kind_env,
        )
        .await?;
        sh(
            &[
                "kind",
                "load",
                "docker-image",
                &self.webhook_image,
                "--name",
                &self.name,
            ],
            true,
            600,
            &kind_env,
        )
        .await?;
        let env = BTreeMap::from([
            ("TLS_CERT_PATH", format!("{NODE_DIR}/certs/server.crt")),
            ("TLS_KEY_PATH", format!("{NODE_DIR}/certs/server.key")),
            (
                "CEDAR_SCHEMA_FILE",
                format!("{NODE_DIR}/schema.cedarschema"),
            ),
            ("CEDAR_POLICY_FILE", format!("{NODE_DIR}/policy.cedar")),
            ("AUTHORIZATION_RESPONSE_TYPE", self.response_type.clone()),
            ("PORT", "8443".to_string()),
        ]);
        let manifest = self.workdir.join("webhook-pod.json");
        std::fs::write(
            &manifest,
            serde_json::to_string(&webhook_pod(&self.webhook_image, &env))?,
        )?;
        let dest = format!("{}:{MANIFEST}", self.node);
        sh(
            &["docker", "cp", &manifest.to_string_lossy(), &dest],
            true,
            600,
            &[],
        )
        .await?;
        self.wait_webhook(240).await
    }

    /// The body of the answer to a request that the node makes to the webhook, None when it did not answer.
    async fn node_curl(&self, path: &str, timeout: u64) -> Option<String> {
        let (t, ca, url) = (
            timeout.to_string(),
            format!("{NODE_DIR}/certs/ca.crt"),
            format!("https://127.0.0.1:8443{path}"),
        );
        let r = sh(
            &[
                "docker",
                "exec",
                &self.node,
                "curl",
                "-s",
                "--max-time",
                &t,
                "--cacert",
                &ca,
                &url,
            ],
            false,
            600,
            &[],
        )
        .await
        .ok()?;
        r.ok.then_some(r.stdout)
    }

    async fn wait_webhook(&self, timeout: u64) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(timeout);
        while Instant::now() < end {
            if self.node_curl("/readyz", 5).await.is_some() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        bail!("the webhook did not become ready on https://127.0.0.1:8443/readyz inside the node")
    }

    /// Loads another policy set: the webhook reads its policies once at start, so it is restarted.
    pub async fn set_policies(&mut self, policy_file: &Path) -> Result<()> {
        std::fs::copy(policy_file, self.hostdir.join("policy.cedar"))?;
        sh(
            &["docker", "exec", &self.node, "mv", MANIFEST, PARKED],
            true,
            600,
            &[],
        )
        .await?;
        let end = Instant::now() + Duration::from_secs(120);
        while Instant::now() < end && self.node_curl("/readyz", 2).await.is_some() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        sh(
            &["docker", "exec", &self.node, "mv", PARKED, MANIFEST],
            true,
            600,
            &[],
        )
        .await?;
        self.wait_webhook(240).await?;
        self.restarts += 1;
        Ok(())
    }

    pub async fn down(&self) {
        let _ = sh(
            &["kind", "delete", "cluster", "--name", &self.name],
            false,
            600,
            &self.kind_env(),
        )
        .await;
    }
}
