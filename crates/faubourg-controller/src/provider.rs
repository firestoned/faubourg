// Copyright (c) 2026 Erick Bourgeois, faubourg
// SPDX-License-Identifier: Apache-2.0

//! The host's banlieue Provider, as faubourg applies it (ADR-0011, ADR-0003 decision 4).
//!
//! - A bootstrapped Host gets a Provider named after it: class, endpoint and labels.
//! - An adopted Host's existing Provider gets the labels only.
//! - faubourg never deletes one.
//!
//! Pure functions: the apply bodies are built here and sent by `controller.rs`. The spec and
//! the labels have separate field managers (ADR-0011, amended), so a Host switched from
//! `Script` to `None` stops writing the spec without server-side apply removing it.

use std::collections::BTreeMap;

use banlieue_api::banlieue::{Provider, WorkloadMode};
use faubourg_api::host::{BootstrapMethod, Host, Maintenance};
use faubourg_api::validation::is_dns_subdomain;
use faubourg_api::zone::AvailabilityZone;
use faubourg_api::{
    LABEL_BANLIEUE_UNSCHEDULABLE, LABEL_BANLIEUE_ZONE, LABEL_CORDONED, LABEL_HOST, LABEL_ZONE,
};
use serde_json::{Value, json};

use crate::backend::Backend;

/// The field manager for the labels faubourg owns on a Provider, and for everything else the
/// Host controller writes.
pub const LABELS_MANAGER: &str = "faubourg.firestoned.io/host-controller";
/// The field manager for a bootstrapped Host's Provider spec: `providerClassRef` and
/// `connection.endpoint`.
pub const SPEC_MANAGER: &str = "faubourg.firestoned.io/host-provider-spec";

/// Reason: waiting for banlieue's operator to give the Provider its identity.
pub const REASON_AWAITING_IDENTITY: &str = "AwaitingProviderIdentity";

/// The labels faubourg owns on a host's Provider: the zone's `providerLabels`, then the zone
/// (faubourg's key, and banlieue's `banlieue.io/zone` while the zone exists and is valid), the
/// host and, while cordoned, faubourg's cordon label and banlieue's (`banlieue.io/unschedulable`,
/// which banlieue's scheduler enforces). `providerLabels` cannot set a key under
/// `faubourg.firestoned.io/` (the zone's validation refuses it), and faubourg's own are
/// written last regardless.
pub fn labels(host: &Host, zone: Option<&AvailabilityZone>) -> BTreeMap<String, String> {
    let mut l: BTreeMap<String, String> = zone
        .filter(|z| z.spec.validate().is_ok())
        .map(|z| z.spec.provider_labels.clone())
        .unwrap_or_default();
    l.insert(LABEL_ZONE.into(), host.spec.zone_ref.clone());
    // banlieue moves VMs between Providers sharing this key (ADR-0017 decision 1), so it is
    // stated only for the zone the Host names, and only while that zone exists and is valid.
    if zone.is_some_and(|z| {
        z.metadata.name.as_deref() == Some(host.spec.zone_ref.as_str()) && z.spec.validate().is_ok()
    }) {
        l.insert(LABEL_BANLIEUE_ZONE.into(), host.spec.zone_ref.clone());
    }
    if let Some(name) = host.metadata.name.as_deref() {
        l.insert(LABEL_HOST.into(), name.into());
    }
    // A drain implies the cordon (ADR-0017 decision 2).
    if host.spec.cordoned || host.spec.maintenance == Maintenance::Drain {
        l.insert(LABEL_CORDONED.into(), "true".into());
        // banlieue's scheduler keeps every new VM off it (banlieue ADR-0124).
        l.insert(LABEL_BANLIEUE_UNSCHEDULABLE.into(), "true".into());
    }
    l
}

/// The labels' apply body, under [`LABELS_MANAGER`], for every Host (ADR-0011 decisions 2
/// and 3): the labels and nothing in `spec`. `None` for a Host with no name.
pub fn labels_body(host: &Host, zone: Option<&AvailabilityZone>, namespace: &str) -> Option<Value> {
    let name = host.metadata.name.as_deref()?;
    Some(json!({
        "apiVersion": "banlieue.io/v1alpha1",
        "kind": "Provider",
        "metadata": { "name": name, "namespace": namespace, "labels": labels(host, zone) },
    }))
}

/// The spec's apply body, under [`SPEC_MANAGER`], for a bootstrapped Host (ADR-0011 decision
/// 2): its zone's class and the backend's connection for its address, which for libvirt names
/// the zone's client credential and CA (ADR-0018). `None` for an adopted Host, whose spec
/// faubourg never sets, and for a Host with no name.
pub fn spec_body(
    host: &Host,
    backend: Backend,
    class: &str,
    zone: Option<&AvailabilityZone>,
    namespace: &str,
) -> Option<Value> {
    if host.spec.bootstrap.method != BootstrapMethod::Script {
        return None;
    }
    let name = host.metadata.name.as_deref()?;
    Some(spec_apply(
        name,
        namespace,
        class,
        &backend.connection(&host.spec.address, zone),
    ))
}

/// For a Provider whose spec the labels' manager still owns, as a v0.1 controller left it:
/// its current class and endpoint, unchanged, for [`SPEC_MANAGER`] to take over before the
/// labels' apply would remove them (ADR-0011, amended). `None` otherwise.
pub fn migrated_spec_body(provider: &Provider) -> Option<Value> {
    let owned = provider
        .metadata
        .managed_fields
        .iter()
        .flatten()
        .filter(|m| {
            m.manager.as_deref() == Some(LABELS_MANAGER)
                && m.operation.as_deref() == Some("Apply")
                && m.subresource.as_deref().is_none_or(str::is_empty)
        })
        .filter_map(|m| m.fields_v1.as_ref())
        .any(|f| {
            let spec = &f.0["f:spec"];
            spec.get("f:providerClassRef").is_some()
                || spec["f:connection"].get("f:endpoint").is_some()
        });
    if !owned {
        return None;
    }
    Some(spec_apply(
        provider.metadata.name.as_deref()?,
        provider.metadata.namespace.as_deref()?,
        &provider.spec.provider_class_ref.name,
        &json!({ "endpoint": provider.spec.connection.endpoint }),
    ))
}

fn spec_apply(name: &str, namespace: &str, class: &str, connection: &Value) -> Value {
    json!({
        "apiVersion": "banlieue.io/v1alpha1",
        "kind": "Provider",
        "metadata": { "name": name, "namespace": namespace },
        "spec": {
            "providerClassRef": { "name": class },
            "connection": connection,
        },
    })
}

/// True once banlieue's operator has given the Provider its identity: `status.workload.mode:
/// External`, and the `ServiceAccount`'s name published (banlieue ADR-0126).
pub fn identity_ready(provider: Option<&Provider>) -> bool {
    provider_service_account(provider).is_some()
}

/// The name of the `ServiceAccount` banlieue created for an External Provider, as its operator
/// publishes it in `status.workload.serviceAccountName` (banlieue ADR-0126). faubourg never
/// derives it; a name that is not a valid object name is no name.
pub fn provider_service_account(provider: Option<&Provider>) -> Option<&str> {
    provider
        .and_then(|p| p.status.as_ref())
        .and_then(|s| s.workload.as_ref())
        .filter(|w| w.mode == WorkloadMode::External)
        .and_then(|w| w.service_account_name.as_deref())
        .filter(|n| is_dns_subdomain(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use faubourg_api::host::{BootstrapSpec, HostSpec, SecretName, SshSpec};

    fn host(method: BootstrapMethod) -> Host {
        Host::new(
            "hv01",
            HostSpec {
                zone_ref: "az1".into(),
                address: "hv01.home.example".into(),
                ssh: (method == BootstrapMethod::Script).then(|| SshSpec {
                    port: 22,
                    secret_ref: SecretName {
                        name: "hv01-ssh".into(),
                    },
                    ..SshSpec::default()
                }),
                bootstrap: BootstrapSpec {
                    method,
                    script_ref: None,
                    move_listen: None,
                },
                cordoned: false,
                maintenance: Maintenance::None,
            },
        )
    }

    fn zone(labels: &Value, mode: &str) -> AvailabilityZone {
        serde_json::from_value(json!({
            "apiVersion": "faubourg.firestoned.io/v1alpha1", "kind": "AvailabilityZone",
            "metadata": { "name": "az1" },
            "spec": { "storage": { "mode": mode }, "providerLabels": labels }
        }))
        .unwrap()
    }

    #[test]
    fn a_bootstrapped_host_gets_class_and_endpoint_under_the_spec_manager() {
        let b = spec_body(
            &host(BootstrapMethod::Script),
            Backend::CloudHypervisor,
            "cloud-hypervisor",
            None,
            "banlieue-system",
        )
        .unwrap();
        assert_eq!(b["metadata"]["name"], "hv01");
        assert_eq!(b["metadata"]["namespace"], "banlieue-system");
        assert!(
            b["metadata"].get("labels").is_none(),
            "labels are the other manager's"
        );
        assert_eq!(b["spec"]["providerClassRef"]["name"], "cloud-hypervisor");
        assert_eq!(
            b["spec"]["connection"]["endpoint"],
            "ch://hv01.home.example"
        );
        // The body parses as a Provider: what the API server will validate.
        let _: Provider = serde_json::from_value(b).unwrap();
        assert_eq!(
            spec_body(
                &host(BootstrapMethod::None),
                Backend::CloudHypervisor,
                "cloud-hypervisor",
                None,
                "ns"
            ),
            None,
            "never an adopted Provider's spec"
        );
    }

    #[test]
    fn a_bootstrapped_libvirt_host_gets_the_zones_connection_and_parses_as_a_provider() {
        let mut z = zone(&json!({}), "Local");
        z.spec.libvirt = serde_json::from_value(json!({
            "credentialsRef": { "name": "faubourg-kvm-client" },
            "caBundleRef": { "name": "faubourg-kvm-ca" } }))
        .unwrap();
        let b = spec_body(
            &host(BootstrapMethod::Script),
            Backend::Libvirt,
            "libvirt",
            Some(&z),
            "banlieue-system",
        )
        .unwrap();
        let p: Provider = serde_json::from_value(b).unwrap();
        let c = &p.spec.connection;
        assert_eq!(c.endpoint, "qemu+tls://hv01.home.example/system");
        assert_eq!(
            c.credentials_ref.as_ref().map(|r| r.name.as_str()),
            Some("faubourg-kvm-client")
        );
        let ca = c.ca_bundle.as_ref().unwrap();
        assert_eq!(ca.source_count(), 1);
        let cm = ca.config_map_ref.as_ref().unwrap();
        assert_eq!(cm.name, "faubourg-kvm-ca");
        assert!(!c.insecure_skip_tls_verify);
    }

    #[test]
    fn every_host_gets_labels_and_nothing_else_under_the_labels_manager() {
        let z = zone(&json!({ "topology.home.example/rack": "r1" }), "Local");
        for method in [BootstrapMethod::Script, BootstrapMethod::None] {
            let b = labels_body(&host(method), Some(&z), "banlieue-system").unwrap();
            assert!(b.get("spec").is_none(), "{method:?}: no spec");
            assert_eq!(b["metadata"]["namespace"], "banlieue-system");
            let l = &b["metadata"]["labels"];
            assert_eq!(l[LABEL_ZONE], "az1");
            assert_eq!(l[LABEL_HOST], "hv01");
            assert_eq!(l["topology.home.example/rack"], "r1");
            assert!(l.get(LABEL_CORDONED).is_none());
        }
        assert_ne!(SPEC_MANAGER, LABELS_MANAGER);
    }

    fn managed(entries: &Value) -> Provider {
        let mut p = provider(&json!({}));
        p.metadata.managed_fields = Some(serde_json::from_value(entries.clone()).unwrap());
        p
    }

    fn spec_fields() -> Value {
        json!({ "f:spec": { "f:providerClassRef": { "f:name": {} },
                            "f:connection": { "f:endpoint": {} } } })
    }

    #[test]
    fn a_spec_the_labels_manager_still_owns_is_moved_unchanged() {
        let p = managed(&json!([
            { "manager": LABELS_MANAGER, "operation": "Apply", "fieldsV1": spec_fields() }
        ]));
        let b = migrated_spec_body(&p).expect("moved to the spec manager");
        assert_eq!(b["metadata"]["name"], "hv01");
        assert_eq!(b["metadata"]["namespace"], "banlieue-system");
        assert_eq!(b["spec"]["providerClassRef"]["name"], "cloud-hypervisor");
        assert_eq!(
            b["spec"]["connection"]["endpoint"],
            "ch://hv01.home.example"
        );
        assert!(b["metadata"].get("labels").is_none());
    }

    #[test]
    fn nothing_moves_unless_the_labels_manager_owns_the_spec() {
        for entries in [
            json!([]),
            json!([{ "manager": LABELS_MANAGER, "operation": "Apply",
                     "fieldsV1": { "f:metadata": { "f:labels": {} } } }]),
            json!([{ "manager": SPEC_MANAGER, "operation": "Apply", "fieldsV1": spec_fields() }]),
            json!([{ "manager": "kubectl", "operation": "Apply", "fieldsV1": spec_fields() }]),
            json!([{ "manager": LABELS_MANAGER, "operation": "Update", "fieldsV1": spec_fields() }]),
            json!([{ "manager": LABELS_MANAGER, "operation": "Apply", "subresource": "status",
                     "fieldsV1": spec_fields() }]),
        ] {
            assert_eq!(migrated_spec_body(&managed(&entries)), None, "{entries}");
        }
        assert_eq!(
            migrated_spec_body(&provider(&json!({}))),
            None,
            "no managedFields"
        );
    }

    #[test]
    fn a_cordoned_host_is_labelled_and_the_label_goes_with_the_cordon() {
        for method in [BootstrapMethod::Script, BootstrapMethod::None] {
            let mut h = host(method);
            h.spec.cordoned = true;
            for key in [LABEL_CORDONED, LABEL_BANLIEUE_UNSCHEDULABLE] {
                assert_eq!(
                    labels(&h, None).get(key).map(String::as_str),
                    Some("true"),
                    "{method:?} {key}"
                );
            }
            h.spec.cordoned = false;
            for key in [LABEL_CORDONED, LABEL_BANLIEUE_UNSCHEDULABLE] {
                assert!(!labels(&h, None).contains_key(key), "{method:?} {key}");
            }
        }
    }

    /// ADR-0017 decision 2: a drain implies the cordon, so nothing new lands on the host while
    /// its VMs leave, whatever `cordoned` says; ending the drain leaves the cordon to `cordoned`.
    #[test]
    fn a_draining_host_is_cordoned() {
        let mut h = host(BootstrapMethod::Script);
        h.spec.maintenance = Maintenance::Drain;
        for key in [LABEL_CORDONED, LABEL_BANLIEUE_UNSCHEDULABLE] {
            assert_eq!(
                labels(&h, None).get(key).map(String::as_str),
                Some("true"),
                "{key}"
            );
        }
        h.spec.maintenance = Maintenance::None;
        assert!(!labels(&h, None).contains_key(LABEL_BANLIEUE_UNSCHEDULABLE));
    }

    #[test]
    fn faubourgs_copy_of_banlieues_cordon_label_matches_banlieue() {
        assert_eq!(
            LABEL_BANLIEUE_UNSCHEDULABLE,
            banlieue_api::banlieue::LABEL_UNSCHEDULABLE
        );
    }

    #[test]
    fn faubourgs_copy_of_banlieues_zone_label_matches_banlieue() {
        assert_eq!(LABEL_BANLIEUE_ZONE, banlieue_api::banlieue::LABEL_ZONE);
    }

    /// ADR-0017 decision 1: a member host's Provider carries banlieue's zone key, which is what
    /// lets banlieue move a VM between it and the zone's other hosts (banlieue ADR-0127).
    #[test]
    fn a_member_host_carries_banlieues_zone_label() {
        let z = zone(&json!({}), "Local");
        for method in [BootstrapMethod::Script, BootstrapMethod::None] {
            let l = labels(&host(method), Some(&z));
            assert_eq!(
                l.get(LABEL_BANLIEUE_ZONE).map(String::as_str),
                Some("az1"),
                "{method:?}"
            );
        }
    }

    /// The label is faubourg's statement that the hosts share their L2 segments, so it is made
    /// only for a zone that exists and is valid. A missing or refused zone states nothing, and
    /// the label's removal follows from server-side apply.
    #[test]
    fn banlieues_zone_label_needs_a_zone_that_exists_and_is_valid() {
        let h = host(BootstrapMethod::Script);
        assert!(
            !labels(&h, None).contains_key(LABEL_BANLIEUE_ZONE),
            "no zone"
        );
        let shared = zone(&json!({}), "Shared");
        assert!(
            !labels(&h, Some(&shared)).contains_key(LABEL_BANLIEUE_ZONE),
            "a refused zone"
        );
        let mut other = zone(&json!({}), "Local");
        other.metadata.name = Some("az2".into());
        assert!(
            !labels(&h, Some(&other)).contains_key(LABEL_BANLIEUE_ZONE),
            "a zone the Host does not name"
        );
    }

    #[test]
    fn faubourgs_labels_win_and_an_unsupported_zone_adds_none() {
        let mut z = zone(&json!({ "extra": "x" }), "Local");
        z.spec
            .provider_labels
            .insert(LABEL_HOST.into(), "someone-else".into());
        assert_eq!(
            labels(&host(BootstrapMethod::Script), Some(&z))[LABEL_HOST],
            "hv01"
        );
        let shared = zone(&json!({ "extra": "x" }), "Shared");
        assert!(!labels(&host(BootstrapMethod::Script), Some(&shared)).contains_key("extra"));
    }

    fn provider(status: &Value) -> Provider {
        serde_json::from_value(json!({
            "apiVersion": "banlieue.io/v1alpha1", "kind": "Provider",
            "metadata": { "name": "hv01", "namespace": "banlieue-system" },
            "spec": { "providerClassRef": { "name": "cloud-hypervisor" },
                      "connection": { "endpoint": "ch://hv01.home.example" } },
            "status": status
        }))
        .unwrap()
    }

    #[test]
    fn the_identity_is_ready_once_banlieue_reports_external_and_names_it() {
        let sa = "banlieue-provider-cloud-hypervisor-hv01";
        assert!(!identity_ready(None));
        assert!(!identity_ready(Some(&provider(&json!({})))));
        assert!(!identity_ready(Some(&provider(&json!({ "workload": {
            "mode": "Managed", "namespace": "banlieue-system", "serviceAccountName": sa } })))));
        assert!(
            !identity_ready(Some(&provider(&json!({ "workload": {
                "mode": "External", "namespace": "banlieue-system" } })))),
            "an operator older than banlieue ADR-0126 names nothing: wait, never guess"
        );
        let p = provider(&json!({ "workload": {
            "mode": "External", "namespace": "banlieue-system", "serviceAccountName": sa } }));
        assert!(identity_ready(Some(&p)));
        assert_eq!(provider_service_account(Some(&p)), Some(sa));
        let bad = provider(&json!({ "workload": {
            "mode": "External", "namespace": "banlieue-system", "serviceAccountName": "-x y" } }));
        assert_eq!(
            provider_service_account(Some(&bad)),
            None,
            "a malformed name is no name"
        );
    }
}
