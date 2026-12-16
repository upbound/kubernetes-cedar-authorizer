//! Runs the end-to-end cases against a kind cluster whose API server asks the Cedar webhook.
//!
//! The case files are tests/testfiles/<name>.yaml, shared with the integration tests (see `kca_cases::case`; how a
//! case runs on kind is in `cases.rs`). A file runs against the policy set <name>.cedar beside it, and the webhook is
//! restarted once per policy set. A case with `status: pending` is not run and needs a `reason`; it is listed in the
//! summary and never counted as passed.
//!
//! Exit codes: 0 every live case passed, 1 a live case failed, 2 setup error.

mod api;
mod cases;
mod cluster;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use anyhow::Result;
use clap::Parser;
use k8s_openapi::api::core::v1::Namespace;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::PostParams;

use cases::run_case;
use kca_cases::case::{case_files, load_files, PolicySet, Status, NAMESPACE};

const E2E: &str = env!("CARGO_MANIFEST_DIR");

#[derive(Parser)]
#[command(
    about = "Runs the end-to-end cases against a kind cluster whose API server asks the Cedar webhook."
)]
struct Args {
    /// docker image of the webhook, already built
    #[arg(long)]
    webhook_image: String,
    #[arg(
        long,
        env = "NODE_IMAGE",
        default_value = "kindest/node:luxas_conditional_authz_4_latest"
    )]
    node_image: String,
    /// glob of case files (default: tests/testfiles/*.yaml)
    #[arg(long)]
    cases: Vec<String>,
    /// run every live case this many times; all must pass
    #[arg(long, default_value_t = 1)]
    repeat: u32,
    /// AUTHORIZATION_RESPONSE_TYPE of the webhook (cel or cedar)
    #[arg(long, default_value = "cel")]
    response_type: String,
    /// leave the cluster running
    #[arg(long)]
    keep: bool,
    /// use the cluster a --keep run left behind (for development)
    #[arg(long)]
    reuse: bool,
    /// only validate the case files and print the counts
    #[arg(long)]
    list: bool,
    #[arg(long, env = "E2E_WORKDIR", default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/.work"))]
    workdir: PathBuf,
    #[arg(long, env = "CLUSTER_NAME", default_value = "kca-e2e")]
    cluster_name: String,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

async fn run(args: Args) -> Result<u8> {
    let paths = if args.cases.is_empty() {
        case_files(&Path::new(E2E).join("../testfiles"))?
    } else {
        let mut paths = vec![];
        for pattern in &args.cases {
            for path in glob::glob(pattern)? {
                paths.push(path?);
            }
        }
        paths.sort();
        paths
    };
    let all = load_files(&paths).map_err(anyhow::Error::msg)?;
    // A file with a schema of its own (the fixture `simple`) cannot run against the generated schema of the cluster.
    let (sets, own_schema): (Vec<_>, Vec<_>) =
        all.into_iter().partition(|s| s.schema_file.is_none());
    let cases: Vec<_> = sets.iter().flat_map(|s| &s.cases).collect();
    let live = cases.iter().filter(|c| c.status == Status::Run).count();
    let pending: Vec<_> = cases
        .iter()
        .filter(|c| c.status == Status::Pending)
        .collect();
    println!(
        "{} cases in {} policy sets: {live} live, {} pending; not run on kind (a schema of their own): {}",
        cases.len(),
        sets.len(),
        pending.len(),
        own_schema
            .iter()
            .map(|s| format!("{} ({} cases)", s.name, s.cases.len()))
            .collect::<Vec<_>>()
            .join(", ")
    );
    for c in &pending {
        println!("  pending {}: {}", c.id, c.reason.as_deref().unwrap_or(""));
    }
    if args.list {
        return Ok(0);
    }

    let schema = Path::new(E2E)
        .join("../..")
        .join("localdev/mount/e2e.cedarschema");
    let mut cl = cluster::Cluster::new(
        &args.workdir,
        &args.cluster_name,
        &args.node_image,
        &args.webhook_image,
        &schema,
        &args.response_type,
    );
    let mut results: BTreeMap<String, Vec<Option<String>>> = BTreeMap::new(); // case id -> one entry per repetition, None = pass
    let mut reviews = 0; // SubjectAccessReviews sent to the API server
    let outcome = execute(&args, &sets, &mut cl, &mut results, &mut reviews).await;
    if !(args.keep || args.reuse) {
        cl.down().await;
    }
    if let Err(e) = outcome {
        eprintln!("setup error: {e:#}");
        return Ok(2);
    }

    let failed = results
        .values()
        .filter(|ms| ms.iter().any(Option::is_some))
        .count();
    let passed = results.len() - failed;
    println!(
        "summary: live {live}, run {}, passed {passed}, failed {failed}, pending {}, repetitions {}, webhook restarts {}, SubjectAccessReviews {reviews}",
        results.len(),
        pending.len(),
        args.repeat,
        cl.restarts
    );
    // every run of a case sends one, so a case that skipped its SubjectAccessReview check is not a pass
    if reviews != live * args.repeat as usize {
        eprintln!("not every case checked its SubjectAccessReview");
        return Ok(2);
    }
    if results.len() != live {
        eprintln!("not every live case ran");
        return Ok(2);
    }
    Ok(if failed > 0 { 1 } else { 0 })
}

async fn execute(
    args: &Args,
    sets: &[PolicySet],
    cl: &mut cluster::Cluster,
    results: &mut BTreeMap<String, Vec<Option<String>>>,
    reviews: &mut usize,
) -> Result<()> {
    let t0 = Instant::now();
    if !args.reuse {
        cl.up().await?;
    }
    println!("cluster up in {:.0}s", t0.elapsed().as_secs_f64());
    let a = api::Api::new(&cl.kubeconfig).await?;
    let ns = Namespace {
        metadata: ObjectMeta {
            name: Some(NAMESPACE.into()),
            ..Default::default()
        },
        ..Default::default()
    };
    // an error here (409: the namespace exists, with --reuse) is not one: the first case fails if the namespace is missing
    let _ = kube::Api::<Namespace>::all(a.admin().clone())
        .create(&PostParams::default(), &ns)
        .await;
    for set in sets {
        if set.runnable().next().is_none() {
            continue;
        }
        cl.set_policies(&set.policy_file).await?;
        for _ in 0..args.repeat {
            for c in set.runnable() {
                let msg = run_case(&a, c).await?;
                println!(
                    "{} {}{}",
                    if msg.is_none() { "PASS" } else { "FAIL" },
                    c.id,
                    msg.as_ref().map(|m| format!(": {m}")).unwrap_or_default()
                );
                results.entry(c.id.clone()).or_default().push(msg);
            }
        }
    }
    *reviews = a.reviews_sent();
    Ok(())
}
