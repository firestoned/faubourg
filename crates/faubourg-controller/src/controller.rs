// Copyright (c) 2026 Erick Bourgeois, faubourg
// SPDX-License-Identifier: Apache-2.0

//! The Host reconciler's I/O (ADR-0009): read what [`plan`] needs, carry out what it returns.
//! Every decision is in [`plan`]; nothing here decides anything.
//!
//! Logs carry Host, zone and Job names, phases and reasons, never a spec value beyond a name
//! (ADR-0009 decision 14).

use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use banlieue_api::banlieue::{Provider, ProviderClass, VirtualMachine, VirtualMachineMove};
use faubourg_api::LABEL_HOST;
use faubourg_api::host::{Host, HostPhase, Maintenance};
use faubourg_api::policy::{PROVIDER_CA_SOURCE_KEY, Policy, SCRIPT_SOURCES_KEY, parse_policy};
use faubourg_api::validation::is_dns_subdomain;
use faubourg_api::zone::AvailabilityZone;
use futures_core::Stream;
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{ConfigMap, Pod};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::Timestamp;
use kube::api::{DeleteParams, ListParams, Patch, PatchParams, PostParams};
use kube::runtime::controller::Action;
use kube::runtime::reflector::{ObjectRef, Store};
use kube::runtime::{Controller, watcher};
use kube::{Api, Client, ResourceExt};
use tracing::{debug, info, warn};

use crate::backend::{Backend, class_name};
use crate::config::Config;
use crate::drain::{self, DrainInput};
use crate::job::{CONTAINER, LABEL_COMPONENT, LABEL_MANAGED_BY, LABEL_REBOOTSTRAP};
use crate::plan::{CONDITION_READY, NotPersisted, REASON_DUPLICATE_ADDRESS, World, plan};
use crate::provider;
use crate::zone;

/// The field manager for everything the Host controller writes (ADR-0003, ADR-0009) but a
/// bootstrapped Host's Provider spec, which has its own (ADR-0011, amended).
pub const FIELD_MANAGER: &str = provider::LABELS_MANAGER;
/// Re-read every Host this often even with no event, as a safety net.
pub const RESYNC: Duration = Duration::from_secs(600);
/// Retry a failed reconcile after this long.
pub const RETRY: Duration = Duration::from_secs(30);
/// Re-read a draining Host this often: its VMs and moves are banlieue's, and nothing watches
/// them, so a cluster without the move API never has a watch failing in a loop (ADR-0017).
pub const DRAIN_RESYNC: Duration = Duration::from_secs(20);

/// Why a reconcile failed. Carries names and API errors, never a spec value.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A call to the API server failed.
    #[error("kube API: {0}")]
    Kube(#[from] kube::Error),
    /// The Host was not read from an API server.
    #[error(transparent)]
    NotPersisted(#[from] NotPersisted),
    /// The name of the Host's next Job is taken by a Job that is not its current one.
    #[error("a Job named {0} already exists in the credentials namespace")]
    JobNameTaken(String),
}

struct Ctx {
    hosts: Api<Host>,
    classes: Api<ProviderClass>,
    zones: Api<AvailabilityZone>,
    jobs: Api<Job>,
    pods: Api<Pod>,
    providers: Api<Provider>,
    /// banlieue VMs, every namespace: read only, to find a draining host's (ADR-0017).
    vms: Api<VirtualMachine>,
    /// banlieue moves, every namespace: the ones faubourg labelled with a Host (ADR-0017).
    moves: Api<VirtualMachineMove>,
    /// For the namespaced move calls.
    client: Client,
    /// The bootstrap policy's parameters' namespace: read for the one `ConfigMap` (ADR-0013).
    policy: Api<ConfigMap>,
    cfg: Config,
}

/// Runs the Host controller until SIGTERM or SIGINT.
pub async fn run(client: Client, cfg: Config) {
    let ns = cfg.bootstrap.namespace.clone();
    let ctx = Arc::new(Ctx {
        hosts: Api::all(client.clone()),
        classes: Api::all(client.clone()),
        zones: Api::all(client.clone()),
        jobs: Api::namespaced(client.clone(), &ns),
        pods: Api::namespaced(client.clone(), &ns),
        providers: Api::namespaced(client.clone(), &cfg.bootstrap.provider.namespace),
        vms: Api::all(client.clone()),
        moves: Api::all(client.clone()),
        client: client.clone(),
        policy: Api::namespaced(client.clone(), &cfg.policy.namespace),
        cfg,
    });
    // One reconcile at a time: the rollout counts re-bootstrap Jobs across Hosts, and two
    // concurrent reconciles could each see the last free slot (ADR-0013 decision 5).
    let host_controller = Controller::new(ctx.hosts.clone(), watcher::Config::default())
        .with_config(kube::runtime::controller::Config::default().concurrency(1));
    let hosts = host_controller.store();
    let every_host = hosts.clone();
    let rollout_hosts = hosts.clone();
    let class_hosts = hosts.clone();
    let address_hosts = hosts.clone();
    let policy_name = format!("metadata.name={}", ctx.cfg.policy.name);
    let bootstrap_jobs = bootstrap_jobs();
    let host_loop = host_controller
        // Not `owns`: it maps a Job to its owner in the Job's namespace, and a Host is
        // cluster-scoped, so every Job event would miss.
        .watches(
            ctx.jobs.clone(),
            watcher::Config::default().labels(&bootstrap_jobs),
            // A re-bootstrap taking, freeing or failing a slot concerns every Host waiting
            // for one, not only its own (ADR-0013 decision 5).
            move |job: Job| {
                let mut refs: Vec<ObjectRef<Host>> = owner_host(&job)
                    .map(|h| ObjectRef::new(&h))
                    .into_iter()
                    .collect();
                if wakes_every_host(&job) {
                    refs.extend(
                        rollout_hosts
                            .state()
                            .into_iter()
                            .map(|h| ObjectRef::from_obj(&*h)),
                    );
                }
                refs
            },
        )
        .watches(
            ctx.zones.clone(),
            watcher::Config::default(),
            move |zone: AvailabilityZone| {
                let name = zone.name_any();
                hosts
                    .state()
                    .into_iter()
                    .filter(|h| h.spec.zone_ref == name)
                    .map(|h| ObjectRef::from_obj(&*h))
                    .collect::<Vec<_>>()
            },
        )
        // A re-pin is a new bootstrap input for every Host using that script (ADR-0013).
        .watches(
            ctx.policy.clone(),
            watcher::Config::default().fields(&policy_name),
            move |_: ConfigMap| {
                every_host
                    .state()
                    .into_iter()
                    .map(|h| ObjectRef::from_obj(&*h))
                    .collect::<Vec<_>>()
            },
        )
        .watches(
            ctx.providers.clone(),
            watcher::Config::default().labels(LABEL_HOST),
            |p: Provider| p.labels().get(LABEL_HOST).map(|h| ObjectRef::new(h)),
        )
        // A class's backend or mode decides every Host of its zones (ADR-0018 decision 2).
        .watches(
            ctx.classes.clone(),
            watcher::Config::default(),
            move |_: ProviderClass| every(&class_hosts),
        )
        // A Host taking or leaving an address decides the others at it (ADR-0018 decision 10):
        // every Host now at the same address, and every Host refused as a duplicate, which a
        // Host leaving the address may have freed.
        .watches(
            ctx.hosts.clone(),
            watcher::Config::default(),
            move |changed: Host| sharing_an_address(&address_hosts, &changed),
        )
        .shutdown_on_signal()
        .run(reconcile, error_policy, ctx.clone());
    let host_loop = each(host_loop, |r| match r {
        // A deleted Host's Jobs and Provider still send events, for a Host that is gone.
        Err(kube::runtime::controller::Error::ObjectNotFound(o)) => {
            debug!(host = %o.name, "event for a Host that no longer exists");
        }
        Err(e) => warn!(error = %e, "reconcile failed"),
        Ok(_) => {}
    });

    tokio::join!(host_loop, run_zones(ctx));
}

/// Calls `f` on every item of `stream`, in order, until the stream ends. Written on `std` in
/// place of `futures::StreamExt::for_each` (ADR-0023): the trait is all faubourg needs of
/// `futures`, and it has to be the one kube's streams implement.
async fn each<S: Stream>(stream: S, mut f: impl FnMut(S::Item)) {
    let mut stream = pin!(stream);
    while let Some(item) = poll_fn(|cx| stream.as_mut().poll_next(cx)).await {
        f(item);
    }
}

/// The zone controller (ADR-0015), until SIGTERM or SIGINT.
async fn run_zones(ctx: Arc<Ctx>) {
    // Status only. Any Host event re-reconciles every zone: a Host moving from one zone to
    // another changes both, and its event names only the new one.
    // A member's Provider changing its VMM or CPU model changes HostsMatch (ADR-0017).
    let zone_controller = Controller::new(ctx.zones.clone(), watcher::Config::default());
    let zones = zone_controller.store();
    let all_zones = move || {
        zones
            .state()
            .into_iter()
            .map(|z| ObjectRef::from_obj(&*z))
            .collect::<Vec<_>>()
    };
    let on_provider = all_zones.clone();
    let on_class = all_zones.clone();
    let zone_loop = zone_controller
        .watches(
            ctx.hosts.clone(),
            watcher::Config::default(),
            move |_: Host| all_zones(),
        )
        .watches(
            ctx.providers.clone(),
            watcher::Config::default().labels(LABEL_HOST),
            move |_: Provider| on_provider(),
        )
        .watches(
            ctx.classes.clone(),
            watcher::Config::default(),
            move |_: ProviderClass| on_class(),
        )
        .shutdown_on_signal()
        .run(reconcile_zone, error_policy_zone, ctx);
    each(zone_loop, |r| match r {
        Err(kube::runtime::controller::Error::ObjectNotFound(o)) => {
            debug!(zone = %o.name, "event for a zone that no longer exists");
        }
        Err(e) => warn!(error = %e, "zone reconcile failed"),
        Ok(_) => {}
    })
    .await;
}

/// Writes a zone's status from its Hosts, when it changed (ADR-0015).
async fn reconcile_zone(az: Arc<AvailabilityZone>, ctx: Arc<Ctx>) -> Result<Action, Error> {
    let hosts = ctx.hosts.list(&ListParams::default()).await?.items;
    // The members' Providers, for HostsMatch (ADR-0017 decision 9).
    let providers = ctx
        .providers
        .list(&ListParams::default().labels(LABEL_HOST))
        .await?
        .items;
    let backend = zone_backend(&ctx, Some(&az)).await?;
    let status = zone::status(&az, &hosts, &providers, &backend, &Time(Timestamp::now()));
    if az.status.as_ref() != Some(&status) {
        let name = az.name_any();
        let patch = serde_json::json!({
            "apiVersion": format!("{}/{}", faubourg_api::GROUP, faubourg_api::VERSION),
            "kind": "AvailabilityZone",
            "status": status,
        });
        ctx.zones
            .patch_status(
                &name,
                &PatchParams::apply(zone::FIELD_MANAGER).force(),
                &Patch::Apply(&patch),
            )
            .await?;
        let c = &status.conditions[0];
        info!(
            zone = %name,
            hosts = status.hosts,
            ready_hosts = status.ready_hosts,
            cordoned_hosts = status.cordoned_hosts,
            ready = %c.status,
            reason = %c.reason,
            "zone status"
        );
    }
    Ok(Action::requeue(RESYNC))
}

#[allow(clippy::needless_pass_by_value)] // the signature Controller::run requires
fn error_policy_zone(az: Arc<AvailabilityZone>, e: &Error, _ctx: Arc<Ctx>) -> Action {
    warn!(zone = %az.name_any(), error = %e, "zone reconcile failed; retrying");
    Action::requeue(RETRY)
}

/// The zone's class (or the configured default), read and resolved to a backend (ADR-0018). A
/// class name that is not an object name is never sent to the API server: it resolves to no
/// class, which fails closed (the zone's own validation also reports it).
async fn read_class(
    ctx: &Ctx,
    zone: Option<&AvailabilityZone>,
) -> Result<(String, Option<ProviderClass>), Error> {
    let name = class_name(zone, &ctx.cfg.bootstrap.provider.class).to_string();
    let class = if is_dns_subdomain(&name) {
        ctx.classes.get_opt(&name).await?
    } else {
        None
    };
    Ok((name, class))
}

async fn zone_backend(
    ctx: &Ctx,
    zone: Option<&AvailabilityZone>,
) -> Result<Result<Backend, String>, Error> {
    let (name, class) = read_class(ctx, zone).await?;
    Ok(Backend::of(&name, class.as_ref()))
}

/// Every Host in the store.
fn every(hosts: &Store<Host>) -> Vec<ObjectRef<Host>> {
    hosts
        .state()
        .into_iter()
        .map(|h| ObjectRef::from_obj(&*h))
        .collect()
}

/// The Hosts a change to `changed` may refuse or free (ADR-0018 decision 10): every other Host at
/// its address, and every other Host refused as a duplicate, which `changed` leaving an address
/// may have freed.
fn sharing_an_address(hosts: &Store<Host>, changed: &Host) -> Vec<ObjectRef<Host>> {
    hosts
        .state()
        .into_iter()
        .filter(|h| h.name_any() != changed.name_any())
        .filter(|h| {
            h.spec.address.eq_ignore_ascii_case(&changed.spec.address) || refused_as_duplicate(h)
        })
        .map(|h| ObjectRef::from_obj(&*h))
        .collect()
}

/// True for a Host the reconciler last refused as a duplicate address.
fn refused_as_duplicate(h: &Host) -> bool {
    h.status
        .as_ref()
        .and_then(|s| s.conditions.iter().find(|c| c.type_ == CONDITION_READY))
        .is_some_and(|c| c.reason == REASON_DUPLICATE_ADDRESS)
}

/// True for a re-bootstrap Job, whose every change can hold or release another Host.
fn wakes_every_host(job: &Job) -> bool {
    job.metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(LABEL_REBOOTSTRAP))
        .is_some_and(|v| v == "true")
}

/// The label selector of every Job the controller makes.
fn bootstrap_jobs() -> String {
    format!(
        "{LABEL_MANAGED_BY}={},{LABEL_COMPONENT}={CONTAINER}",
        faubourg_api::PROJECT
    )
}

/// What the bootstrap policy's parameters pin; `None` when they are missing or malformed,
/// which fails every bootstrapped Host closed (ADR-0013 decision 2, ADR-0016).
fn pins(params: Option<ConfigMap>) -> Option<Policy> {
    let mut data = params.and_then(|cm| cm.data).unwrap_or_default();
    let Some(sources) = data.remove(SCRIPT_SOURCES_KEY) else {
        warn!("the bootstrap policy's parameters have no scriptSources");
        return None;
    };
    let provider_ca = data.remove(PROVIDER_CA_SOURCE_KEY);
    match parse_policy(&sources, provider_ca.as_deref()) {
        Ok(p) => Some(p),
        Err(e) => {
            warn!(error = %e, "the bootstrap policy's parameters are refused");
            None
        }
    }
}

/// The Host controlling a Job, by name: a Host has no namespace.
fn owner_host(job: &Job) -> Option<String> {
    job.metadata
        .owner_references
        .iter()
        .flatten()
        .find(|r| {
            r.controller == Some(true)
                && r.kind == "Host"
                && r.api_version == format!("{}/{}", faubourg_api::GROUP, faubourg_api::VERSION)
        })
        .map(|r| r.name.clone())
}

async fn reconcile(host: Arc<Host>, ctx: Arc<Ctx>) -> Result<Action, Error> {
    let name = host.name_any();
    let by_host = ListParams::default().labels(&format!("{LABEL_HOST}={name}"));
    // An invalid zoneRef is reported by validation; never send it to the API server.
    let zone = if is_dns_subdomain(&host.spec.zone_ref) {
        ctx.zones.get_opt(&host.spec.zone_ref).await?
    } else {
        None
    };
    let jobs = ctx.jobs.list(&by_host).await?.items;
    // Every bootstrap Job, for the rollout: how many re-bootstraps run, and whether one failed.
    let fleet = ctx
        .jobs
        .list(&ListParams::default().labels(&bootstrap_jobs()))
        .await?
        .items;
    let pods = ctx.pods.list(&by_host).await?.items;
    let providers = ctx.providers.list(&by_host).await?.items;
    let own_provider = ctx.providers.get_opt(&name).await?;
    let (_, class) = read_class(&ctx, zone.as_ref()).await?;
    // Every Host, for DuplicateAddress (ADR-0018 decision 10).
    let peers = ctx.hosts.list(&ListParams::default()).await?.items;
    let pins = pins(ctx.policy.get_opt(&ctx.cfg.policy.name).await?);
    let now = Time(Timestamp::now());

    let world = World {
        host: &host,
        zone: zone.as_ref(),
        jobs: &jobs,
        pods: &pods,
        providers: &providers,
        own_provider: own_provider.as_ref(),
        class: class.as_ref(),
        cfg: &ctx.cfg.bootstrap,
        pins: pins.as_ref(),
        fleet: &fleet,
        peers: &peers,
        now: &now,
        drained: None,
        provider_refused: None,
    };
    let p = plan(&world)?;

    // The drain (ADR-0017) is planned from the Host's phase this pass, then its condition is
    // folded into the same status write.
    let draining = host.spec.maintenance == Maintenance::Drain;
    let (drain_plan, moves_left) = plan_drain(&ctx, &host, &by_host, &p).await?;
    let p = if drain_plan.drained.is_some() {
        plan(&World {
            drained: drain_plan.drained.as_ref(),
            ..world
        })?
    } else {
        p
    };

    // The Provider first: banlieue gives it its identity, and only then is a Job created. Its
    // spec before its labels, so the labels' apply never leaves a field without a manager.
    // A write the API server refuses (banlieue's admission, faubourg's own, or RBAC) fails the
    // Host with the API server's reason: planned again with it, nothing else is done this pass,
    // and the write is tried again after RETRY.
    if let Err(refusal) = apply_provider(&ctx, &name, &p, own_provider.is_some()).await {
        let Some(why) = refused_message(&refusal) else {
            return Err(refusal);
        };
        warn!(host = %name, error = %refusal, "the API server refused the host's Provider");
        let p = plan(&World {
            provider_refused: Some(why),
            ..world
        })?;
        if p.status_changed {
            write_status(&ctx, &name, &host, &p).await?;
        }
        return Ok(Action::requeue(RETRY));
    }
    for job in &p.delete {
        match ctx.jobs.delete(job, &DeleteParams::background()).await {
            Ok(_) => info!(host = %name, job = %job, "deleted stale bootstrap Job"),
            Err(kube::Error::Api(s)) if s.code == 404 => {}
            Err(e) => return Err(e.into()),
        }
    }
    if let Some(job) = &p.create {
        let job_name = job.name_any();
        match ctx.jobs.create(&PostParams::default(), job).await {
            Ok(_) => info!(host = %name, job = %job_name, "created bootstrap Job"),
            Err(kube::Error::Api(s)) if s.code == 409 => {
                return Err(Error::JobNameTaken(job_name));
            }
            Err(e) => return Err(e.into()),
        }
    }
    // After the Provider's labels: a drain cordons the host before any VM is asked to leave.
    apply_drain(&ctx, &name, &drain_plan).await?;
    if p.status_changed {
        write_status(&ctx, &name, &host, &p).await?;
    }
    if draining || moves_left {
        return Ok(Action::requeue(DRAIN_RESYNC));
    }
    Ok(Action::requeue(RESYNC))
}

/// Writes the Host's status by server-side apply, and logs the phase.
async fn write_status(
    ctx: &Ctx,
    name: &str,
    host: &Host,
    p: &crate::plan::Plan,
) -> Result<(), Error> {
    let patch = serde_json::json!({
        "apiVersion": format!("{}/{}", faubourg_api::GROUP, faubourg_api::VERSION),
        "kind": "Host",
        "status": p.status,
    });
    ctx.hosts
        .patch_status(
            name,
            &PatchParams::apply(FIELD_MANAGER).force(),
            &Patch::Apply(&patch),
        )
        .await?;
    info!(
        host = %name,
        zone = %host.spec.zone_ref,
        phase = ?p.decision.phase,
        reason = p.decision.reason,
        "phase"
    );
    Ok(())
}

/// The API server's message when it refused a write outright: forbidden (RBAC, or an admission
/// policy whose reason is `Forbidden`) or invalid (an admission policy's default reason, or the
/// schema). `None` for anything a retry could cure.
fn refused_message(e: &Error) -> Option<&str> {
    match e {
        Error::Kube(kube::Error::Api(s)) if matches!(s.code, 403 | 422) => Some(s.message.as_str()),
        _ => None,
    }
}

/// Applies the host's Provider: its spec before its labels, so the labels' apply never leaves a
/// field without a manager (ADR-0011, amended).
async fn apply_provider(
    ctx: &Ctx,
    name: &str,
    p: &crate::plan::Plan,
    existed: bool,
) -> Result<(), Error> {
    if let Some(body) = &p.apply_provider_spec {
        ctx.providers
            .patch(
                name,
                &PatchParams::apply(provider::SPEC_MANAGER).force(),
                &Patch::Apply(body),
            )
            .await?;
        if !existed {
            info!(host = %name, provider = %name, "created the host's Provider");
        }
    }
    if let Some(body) = &p.apply_provider {
        ctx.providers
            .patch(
                name,
                &PatchParams::apply(FIELD_MANAGER).force(),
                &Patch::Apply(body),
            )
            .await?;
    }
    Ok(())
}

/// Reads a Host's VMs (only while draining) and its moves, and plans the drain. Also says
/// whether any of its moves exist, so a Host with moves to cancel is re-read soon.
async fn plan_drain(
    ctx: &Ctx,
    host: &Host,
    by_host: &ListParams,
    p: &crate::plan::Plan,
) -> Result<(drain::DrainPlan, bool), Error> {
    let (moves, moves_served) = list_or_unserved(&ctx.moves, by_host).await?;
    // A backend banlieue cannot move needs no VM list: its drain moves nothing (ADR-0018).
    let movable = p.backend.is_none_or(Backend::moves_vms);
    let (vms, vms_served) = if host.spec.maintenance == Maintenance::Drain && movable {
        list_or_unserved(&ctx.vms, &ListParams::default()).await?
    } else {
        (Vec::new(), true)
    };
    let plan = drain::plan(&DrainInput {
        host,
        host_ready: p.decision.phase == HostPhase::Ready,
        provider: p.status.provider_ref.as_deref(),
        moves_served: moves_served && vms_served,
        backend: p.backend,
        vms: &vms,
        moves: &moves,
    });
    Ok((plan, !moves.is_empty()))
}

/// Creates and deletes what the drain planned. A move that already exists (409) or is already
/// gone (404) is what was wanted.
async fn apply_drain(ctx: &Ctx, host: &str, plan: &drain::DrainPlan) -> Result<(), Error> {
    for m in &plan.create {
        let ns = m.namespace().unwrap_or_default();
        let api: Api<VirtualMachineMove> = Api::namespaced(ctx.client.clone(), &ns);
        match api.create(&PostParams::default(), m).await {
            Ok(_) => info!(
                host = %host,
                namespace = %ns,
                vm = %m.spec.vm_ref.name,
                r#move = %m.name_any(),
                "asked banlieue to move a VM"
            ),
            Err(kube::Error::Api(s)) if s.code == 409 => {}
            Err(e) => return Err(e.into()),
        }
    }
    for (ns, mv) in &plan.delete {
        let api: Api<VirtualMachineMove> = Api::namespaced(ctx.client.clone(), ns);
        match api.delete(mv, &DeleteParams::default()).await {
            Ok(_) => info!(host = %host, namespace = %ns, r#move = %mv, "cancelled a move"),
            Err(kube::Error::Api(s)) if s.code == 404 => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Lists, or reports the kind as not served: a 404 means the CRD is not installed, which the
/// drain treats as no move API (fail closed, ADR-0017), never as an empty list that is done.
async fn list_or_unserved<K>(api: &Api<K>, lp: &ListParams) -> Result<(Vec<K>, bool), Error>
where
    K: Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    match api.list(lp).await {
        Ok(list) => Ok((list.items, true)),
        Err(kube::Error::Api(s)) if s.code == 404 => Ok((Vec::new(), false)),
        Err(e) => Err(e.into()),
    }
}

#[allow(clippy::needless_pass_by_value)] // the signature Controller::run requires
fn error_policy(host: Arc<Host>, e: &Error, _ctx: Arc<Ctx>) -> Action {
    warn!(host = %host.name_any(), error = %e, "reconcile failed; retrying");
    Action::requeue(RETRY)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// Counts down to zero, and is not ready the first time it is asked for each item.
    struct Countdown {
        left: u8,
        asked: bool,
    }

    impl Stream for Countdown {
        type Item = u8;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<u8>> {
            if !self.asked {
                self.asked = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.asked = false;
            if self.left == 0 {
                return Poll::Ready(None);
            }
            self.left -= 1;
            Poll::Ready(Some(self.left))
        }
    }

    /// ADR-0023: the loop that stands in for `futures::StreamExt::for_each` sees every item, in
    /// order, waits for one that is not ready, and returns when the stream ends.
    #[test]
    fn each_visits_every_item_in_order_and_stops_at_the_end() {
        let mut seen = Vec::new();
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(each(
                Countdown {
                    left: 3,
                    asked: false,
                },
                |n| seen.push(n),
            ));
        assert_eq!(seen, [2, 1, 0]);
    }

    fn job(owners: &serde_json::Value) -> Job {
        serde_json::from_value(json!({
            "metadata": { "name": "bootstrap-hv01-g1", "namespace": "faubourg-credentials",
                          "ownerReferences": owners }
        }))
        .unwrap()
    }

    fn api_error(code: u16) -> Error {
        Error::Kube(kube::Error::Api(
            serde_json::from_value(json!({
                "status": "Failure", "message": "denied request", "reason": "Forbidden",
                "code": code }))
            .unwrap(),
        ))
    }

    #[test]
    fn only_a_refusal_a_retry_cannot_cure_becomes_the_hosts_status() {
        assert_eq!(refused_message(&api_error(403)), Some("denied request"));
        assert_eq!(refused_message(&api_error(422)), Some("denied request"));
        for code in [404, 409, 429, 500, 503] {
            assert_eq!(refused_message(&api_error(code)), None, "{code}");
        }
    }

    #[test]
    fn a_job_maps_to_its_cluster_scoped_host() {
        let j = job(
            &json!([{ "apiVersion": "faubourg.firestoned.io/v1alpha1", "kind": "Host",
                              "name": "hv01", "uid": "u", "controller": true }]),
        );
        assert_eq!(owner_host(&j).as_deref(), Some("hv01"));
        let r: ObjectRef<Host> = ObjectRef::new("hv01");
        assert_eq!(r.namespace, None, "a Host has no namespace");
    }

    #[test]
    fn only_a_rebootstrap_job_wakes_every_host() {
        let mut j = job(&json!([]));
        assert!(
            !wakes_every_host(&j),
            "a first bootstrap concerns its own Host"
        );
        j.metadata.labels = Some(
            [(LABEL_REBOOTSTRAP.to_string(), "true".to_string())]
                .into_iter()
                .collect(),
        );
        assert!(
            wakes_every_host(&j),
            "a re-bootstrap starting, finishing, failing or going frees or takes a slot"
        );
        j.metadata.labels = Some(
            [(LABEL_REBOOTSTRAP.to_string(), "false".to_string())]
                .into_iter()
                .collect(),
        );
        assert!(!wakes_every_host(&j));
    }

    #[test]
    fn a_job_with_another_owner_maps_to_nothing() {
        for owners in [
            json!([]),
            json!([{ "apiVersion": "batch/v1", "kind": "CronJob", "name": "x", "uid": "u",
                     "controller": true }]),
            json!([{ "apiVersion": "faubourg.firestoned.io/v1alpha1", "kind": "Host",
                     "name": "hv01", "uid": "u" }]),
        ] {
            assert_eq!(owner_host(&job(&owners)), None, "{owners}");
        }
    }
}
