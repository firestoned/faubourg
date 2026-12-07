// Copyright (c) 2026 Erick Bourgeois, faubourg
// SPDX-License-Identifier: Apache-2.0

//! `Host`: one bare-metal machine running Cloud Hypervisor under banlieue's host-resident
//! provider (ADR-0002, ADR-0003), bootstrapped by a per-host Job running one root-owned install script (ADR-0005) with an SSH
//! credential it references but never embeds (ADR-0006).

use std::net::IpAddr;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
use kube::{CustomResource, KubeSchema};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::validation::{Errors, Invalid, is_dns_subdomain};

/// Condition reason for a field that is not a valid object name.
pub const REASON_INVALID_NAME: &str = "InvalidName";
/// Condition reason for an address that is neither an IP nor a lowercase DNS name.
pub const REASON_INVALID_ADDRESS: &str = "InvalidAddress";
/// Condition reason for a bootstrap that needs SSH settings and has none.
pub const REASON_SSH_REQUIRED: &str = "SshRequired";
/// Condition reason for port 0.
pub const REASON_INVALID_PORT: &str = "InvalidPort";
/// Condition reason for a script key that is not a plain file name.
pub const REASON_INVALID_KEY: &str = "InvalidKey";
/// Condition reason when the placement and run credentials are the same Secret.
pub const REASON_SHARED_CREDENTIAL: &str = "SharedCredential";
/// Condition reason for a `bootstrap.moveListen` that is not an IP address and a port of 1024
/// or above (ADR-0021).
pub const REASON_INVALID_MOVE_LISTEN: &str = "InvalidMoveListen";

/// The lowest port a move listener may use: banlieue's host provider holds no
/// `CAP_NET_BIND_SERVICE` (banlieue ADR-0127 Decision 10).
pub const MOVE_LISTEN_MIN_PORT: u16 = 1024;

/// Default key of the install script in its `ConfigMap` or `Secret`.
pub const DEFAULT_SCRIPT_KEY: &str = "install.sh";
/// Where the script lives on the host, root-owned (ADR-0005 decision 3).
pub const HOST_SCRIPT_PATH: &str = "/opt/faubourg/install.sh";

/// Desired state of a host.
///
/// A Host name is a label value on its bootstrap Job, its pods and its `Provider`, so the CRD
/// refuses one longer than 63 characters (ADR-0009 decision 10).
#[derive(CustomResource, Clone, Debug, Default, PartialEq, Serialize, Deserialize, KubeSchema)]
#[kube(
    group = "faubourg.firestoned.io",
    version = "v1alpha1",
    kind = "Host",
    plural = "hosts",
    status = "HostStatus",
    validation = Rule::new("self.metadata.name.size() <= 63")
        .message("a Host name is at most 63 characters: it is a label value"),
    printcolumn = r#"{"name":"Zone","type":"string","jsonPath":".spec.zoneRef"}"#,
    printcolumn = r#"{"name":"Address","type":"string","jsonPath":".spec.address"}"#,
    printcolumn = r#"{"name":"Phase","type":"string","jsonPath":".status.phase"}"#,
    printcolumn = r#"{"name":"Cordoned","type":"boolean","jsonPath":".spec.cordoned"}"#,
    printcolumn = r#"{"name":"Maintenance","type":"string","jsonPath":".spec.maintenance"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct HostSpec {
    /// Name of the `AvailabilityZone` this host belongs to.
    pub zone_ref: String,
    /// IP address or DNS name the bootstrap Job reaches over SSH.
    pub address: String,
    /// SSH settings. Required unless `bootstrap.method` is `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshSpec>,
    /// How the host is prepared (ADR-0005).
    #[serde(default)]
    pub bootstrap: BootstrapSpec,
    /// Mark the host's `Provider` cordoned (ADR-0003 decision 5).
    #[serde(default)]
    pub cordoned: bool,
    /// `Drain` asks for the host to be emptied (ADR-0017 decision 2): faubourg cordons its
    /// `Provider` and asks banlieue to move each of its VMs to another host of the zone. `None`,
    /// the default, cancels the moves that have not started handing over (decision 5).
    #[serde(default, skip_serializing_if = "Maintenance::is_none")]
    pub maintenance: Maintenance,
}

/// Maintenance asked of a host (ADR-0017 decision 2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum Maintenance {
    /// No maintenance.
    #[default]
    None,
    /// Empty the host: cordon it and move its VMs elsewhere in the zone, through banlieue.
    Drain,
}

impl Maintenance {
    /// True for [`Maintenance::None`]; it is not written, so a Host from before ADR-0017 keeps
    /// its exact shape.
    #[must_use]
    pub fn is_none(&self) -> bool {
        *self == Self::None
    }
}

/// How the bootstrap Job reaches the host (ADR-0006).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SshSpec {
    /// SSH port.
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    /// The scoped run credential, in the controller's credentials namespace. Its account's
    /// only sudo rule runs the install script (ADR-0005 decision 2).
    pub secret_ref: SecretName,
    /// Optional privileged credential, used only to place or update the script and its
    /// sudoers rule (ADR-0005 decision 4). Omit when hosts are prepared out of band.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement_secret_ref: Option<SecretName>,
    /// How an unknown host key is treated.
    #[serde(default)]
    pub host_key_policy: HostKeyPolicy,
    /// Remove the placement key from the host once placement succeeds.
    #[serde(default)]
    pub revoke_after_bootstrap: bool,
    /// The key exchange the bootstrap accepts from the host (ADR-0020 decision 4).
    /// `PostQuantum`, the default, refuses a host that cannot do the hybrid ML-KEM exchange.
    #[serde(default, skip_serializing_if = "KeyExchange::is_post_quantum")]
    pub key_exchange: KeyExchange,
    /// The signatures the bootstrap accepts: the host's key and the credentials' keys
    /// (ADR-0022 decision 3). `Classical`, the default, accepts Ed25519, ECDSA and the hybrid
    /// `ssh-mldsa44-ed25519`. `PostQuantum` refuses a host or a credential without the hybrid.
    #[serde(default, skip_serializing_if = "Signatures::is_classical")]
    pub signatures: Signatures,
}

fn default_ssh_port() -> u16 {
    22
}

/// A Secret name. The namespace is the controller's, never the Host's.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretName {
    /// Secret name.
    pub name: String,
}

/// Host key verification policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum HostKeyPolicy {
    /// Refuse a host whose key is not in the Secret's `knownHosts`.
    #[default]
    Strict,
    /// Accept the first key seen, record its fingerprint in status, and pin it.
    TrustOnFirstUse,
}

/// The SSH key exchange a bootstrap accepts (ADR-0020).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum KeyExchange {
    /// Only the hybrid `mlkem768x25519-sha256`. A host that cannot do it (OpenSSH before 9.9)
    /// is refused with `KeyExchangeRefused`.
    #[default]
    PostQuantum,
    /// Also `curve25519-sha256`, for a host that cannot do the hybrid exchange yet. A recorded
    /// session can be decrypted later by a quantum computer; the Host carries a
    /// `WeakKeyExchange` condition while this is set.
    Classical,
}

impl KeyExchange {
    /// True for [`KeyExchange::PostQuantum`]; it is not written, so a Host from before
    /// ADR-0020 keeps its exact shape and its bootstrap inputs.
    #[must_use]
    pub fn is_post_quantum(&self) -> bool {
        *self == Self::PostQuantum
    }
}

/// The SSH signatures a bootstrap accepts (ADR-0022).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum Signatures {
    /// Ed25519 and ECDSA keys, and the hybrid `ssh-mldsa44-ed25519`, which is preferred where
    /// no pin forbids it. The default while supported distributions ship an OpenSSH before
    /// 10.6: a recorded exception (ADR-0022 decision 4).
    #[default]
    Classical,
    /// Only the hybrid `ssh-mldsa44-ed25519`, for the host's key and for the run and placement
    /// credentials. A host without a hybrid host key (OpenSSH before 10.6), a password, a
    /// classical key or a certificate signed by a classical authority is refused with
    /// `SignatureRefused`.
    PostQuantum,
}

impl Signatures {
    /// True for [`Signatures::Classical`]; it is not written, so a Host from before ADR-0022
    /// keeps its exact shape and its bootstrap inputs.
    #[must_use]
    pub fn is_classical(&self) -> bool {
        *self == Self::Classical
    }
}

/// How the host is prepared.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapSpec {
    /// The bootstrap method.
    #[serde(default)]
    pub method: BootstrapMethod,
    /// Where the install script comes from. Omitted: the controller's configured default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_ref: Option<ScriptRef>,
    /// Take part in moving guests between hosts of the zone (ADR-0021): `<address>:<port>` the
    /// host listens on for a move, on the zone network. An IP address, not a name, and a port
    /// of 1024 or above. The install script passes it to banlieue's installer as
    /// `--move-listen`. Omitted: the host takes no part in moves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_listen: Option<String>,
}

/// Whether `text` is a move listener's address: an IP address and a port of 1024 or above, in
/// the form `std::net::SocketAddr` parses (`192.0.2.12:7443`, `[2001:db8::12]:7443`).
#[must_use]
pub fn is_move_listen(text: &str) -> bool {
    text.parse::<std::net::SocketAddr>()
        .is_ok_and(|a| a.port() >= MOVE_LISTEN_MIN_PORT)
}

/// A `ConfigMap` or `Secret` key, in the credentials namespace where the bootstrap Job runs
/// (ADR-0005 decision 1), holding the install script.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScriptRef {
    /// `ConfigMap` or `Secret`.
    pub kind: ScriptSourceKind,
    /// Object name.
    pub name: String,
    /// Key holding the script.
    #[serde(default = "default_script_key")]
    pub key: String,
}

fn default_script_key() -> String {
    DEFAULT_SCRIPT_KEY.to_string()
}

/// Kind of object holding the install script.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum ScriptSourceKind {
    /// A `ConfigMap`. The script is not secret.
    ConfigMap,
    /// A Secret, when the script embeds something that is.
    Secret,
}

/// Bootstrap method.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum BootstrapMethod {
    /// A per-host Job places `/opt/faubourg/install.sh` if needed and runs it under the
    /// scoped account's one sudo rule (ADR-0005).
    #[default]
    Script,
    /// Adopt a host that already runs banlieue's provider. No Job, no SSH.
    None,
}

/// Lifecycle phase (ADR-0007).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum HostPhase {
    /// Accepted, nothing started.
    Pending,
    /// The bootstrap Job is running.
    Bootstrapping,
    /// The host's `Provider` is `Ready=True` with a live heartbeat.
    Ready,
    /// Was ready; the `Provider` is no longer ready or its heartbeat is stale.
    Degraded,
    /// The bootstrap Job failed, or the spec was refused.
    Failed,
}

/// Observed state of a host.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HostStatus {
    /// Lifecycle phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<HostPhase>,
    /// Name of the banlieue `Provider` faubourg created for this host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_ref: Option<String>,
    /// Fingerprint of the host key accepted under `TrustOnFirstUse`, pinned afterwards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_host_key: Option<String>,
    /// The bootstrap inputs (the Job annotation's sha256) of the last bootstrap that
    /// succeeded. A Host that has one is re-bootstrapped through the rollout (ADR-0013
    /// decision 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrapped_inputs: Option<String>,
    /// Conditions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<Condition>,
    /// The generation this status describes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// Last human-readable message. Never contains secret material or command lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl HostSpec {
    /// Validates the spec, failing closed. Every refused field is reported.
    pub fn validate(&self) -> Result<(), Invalid> {
        let mut errs = Errors::default();
        if !is_dns_subdomain(&self.zone_ref) {
            errs.push(
                "spec.zoneRef",
                REASON_INVALID_NAME,
                "not a valid object name",
            );
        }
        if !is_address(&self.address) {
            errs.push(
                "spec.address",
                REASON_INVALID_ADDRESS,
                "must be an IP address or a lowercase DNS name",
            );
        }
        if let Some(listen) = &self.bootstrap.move_listen
            && !is_move_listen(listen)
        {
            errs.push(
                "spec.bootstrap.moveListen",
                REASON_INVALID_MOVE_LISTEN,
                "must be an IP address and a port of 1024 or above",
            );
        }
        match (&self.bootstrap.method, &self.ssh) {
            (BootstrapMethod::Script, None) => errs.push(
                "spec.ssh",
                REASON_SSH_REQUIRED,
                "bootstrap method Script needs ssh",
            ),
            (_, Some(ssh)) => {
                if ssh.port == 0 {
                    errs.push("spec.ssh.port", REASON_INVALID_PORT, "port 0");
                }
                if !is_dns_subdomain(&ssh.secret_ref.name) {
                    errs.push(
                        "spec.ssh.secretRef.name",
                        REASON_INVALID_NAME,
                        "not a valid object name",
                    );
                }
                if let Some(p) = &ssh.placement_secret_ref {
                    if !is_dns_subdomain(&p.name) {
                        errs.push(
                            "spec.ssh.placementSecretRef.name",
                            REASON_INVALID_NAME,
                            "not a valid object name",
                        );
                    } else if p.name == ssh.secret_ref.name {
                        errs.push(
                            "spec.ssh.placementSecretRef.name",
                            REASON_SHARED_CREDENTIAL,
                            "the placement credential must differ from the scoped run credential",
                        );
                    }
                }
            }
            (BootstrapMethod::None, None) => {}
        }
        if let Some(r) = &self.bootstrap.script_ref {
            if !is_dns_subdomain(&r.name) {
                errs.push(
                    "spec.bootstrap.scriptRef.name",
                    REASON_INVALID_NAME,
                    "not a valid object name",
                );
            }
            if !is_config_key(&r.key) {
                errs.push(
                    "spec.bootstrap.scriptRef.key",
                    REASON_INVALID_KEY,
                    "must be a ConfigMap or Secret key of [A-Za-z0-9._-]",
                );
            }
        }
        errs.finish()
    }
}

/// An IP address, or a lowercase DNS name. A DNS label cannot start with `-`, so an address
/// can never be read as an SSH option.
fn is_address(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok() || is_dns_subdomain(s)
}

/// A `ConfigMap` or `Secret` data key: `[A-Za-z0-9._-]`, at most 253, not `.` or `..`.
pub(crate) fn is_config_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> HostSpec {
        HostSpec {
            zone_ref: "az1".to_string(),
            address: "192.0.2.10".to_string(),
            ssh: Some(SshSpec {
                port: 22,
                secret_ref: SecretName {
                    name: "hv01-ssh".to_string(),
                },
                placement_secret_ref: None,
                host_key_policy: HostKeyPolicy::Strict,
                revoke_after_bootstrap: false,
                key_exchange: KeyExchange::PostQuantum,
                signatures: Signatures::Classical,
            }),
            bootstrap: BootstrapSpec::default(),
            cordoned: false,
            maintenance: Maintenance::None,
        }
    }

    /// ADR-0017 decision 2: no maintenance unless asked, and a Host without the field keeps
    /// its shape on the wire.
    #[test]
    fn maintenance_defaults_to_none_and_is_not_written() {
        let s: HostSpec =
            serde_json::from_str(r#"{"zoneRef":"az1","address":"hv01.home.example"}"#).unwrap();
        assert_eq!(s.maintenance, Maintenance::None);
        let json = serde_json::to_value(&s).unwrap();
        assert!(json.get("maintenance").is_none(), "{json}");
        let d: HostSpec = serde_json::from_str(
            r#"{"zoneRef":"az1","address":"hv01.home.example","maintenance":"Drain"}"#,
        )
        .unwrap();
        assert_eq!(d.maintenance, Maintenance::Drain);
        assert_eq!(serde_json::to_value(&d).unwrap()["maintenance"], "Drain");
        assert!(
            serde_json::from_str::<HostSpec>(
                r#"{"zoneRef":"az1","address":"hv01.home.example","maintenance":"Evacuate"}"#
            )
            .is_err(),
            "an unknown maintenance is refused"
        );
    }

    #[test]
    fn a_complete_host_is_valid() {
        assert_eq!(valid().validate(), Ok(()));
    }

    #[test]
    fn defaults_are_the_safe_ones() {
        let s: HostSpec = serde_json::from_str(
            r#"{"zoneRef":"az1","address":"hv01.home.example","ssh":{"secretRef":{"name":"k"}}}"#,
        )
        .unwrap();
        let ssh = s.ssh.unwrap();
        assert_eq!(ssh.port, 22);
        assert_eq!(ssh.host_key_policy, HostKeyPolicy::Strict);
        assert!(!ssh.revoke_after_bootstrap);
        assert_eq!(ssh.key_exchange, KeyExchange::PostQuantum);
        assert_eq!(s.bootstrap.method, BootstrapMethod::Script);
        assert_eq!(s.bootstrap.script_ref, None);
        assert_eq!(ssh.placement_secret_ref, None);
        assert!(!s.cordoned);
    }

    /// ADR-0020 decision 4: the default is not written, so an existing Host's bootstrap inputs
    /// do not change; the opt-out is, and reads back.
    #[test]
    fn move_listen_is_optional_and_not_written_when_absent() {
        let s = valid();
        assert_eq!(s.bootstrap.move_listen, None);
        let json = serde_json::to_value(&s).unwrap();
        assert!(json["bootstrap"].get("moveListen").is_none(), "{json}");
    }

    /// ADR-0021 decision 1: an IP address and a port of 1024 or above, as banlieue requires;
    /// never a name, never a privileged port.
    #[test]
    fn move_listen_must_be_an_address_and_an_unprivileged_port() {
        for good in [
            "192.0.2.12:7443",
            "[2001:db8::12]:7443",
            "198.51.100.7:1024",
        ] {
            let mut s = valid();
            s.bootstrap.move_listen = Some(good.to_string());
            assert!(s.validate().is_ok(), "{good}");
        }
        for bad in [
            "hv02.home.example:7443",
            "192.0.2.12",
            "192.0.2.12:443",
            "192.0.2.12:0",
            "192.0.2.12:7443 --force",
            "",
        ] {
            let mut s = valid();
            s.bootstrap.move_listen = Some(bad.to_string());
            let errs = s.validate().unwrap_err();
            assert!(
                errs.reasons().contains(&REASON_INVALID_MOVE_LISTEN),
                "{bad:?}: {errs:?}"
            );
        }
    }

    #[test]
    fn signatures_are_written_only_when_post_quantum() {
        // Absent for every Host from before ADR-0022, so its bootstrap inputs do not change.
        let mut s = valid();
        let json = serde_json::to_value(&s).unwrap();
        assert!(json["ssh"].get("signatures").is_none(), "{json}");
        assert_eq!(s.ssh.as_ref().unwrap().signatures, Signatures::Classical);
        s.ssh.as_mut().unwrap().signatures = Signatures::PostQuantum;
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["ssh"]["signatures"], "PostQuantum");
        let back: HostSpec = serde_json::from_value(json).unwrap();
        assert_eq!(back.ssh.unwrap().signatures, Signatures::PostQuantum);
        assert!(
            serde_json::from_str::<SshSpec>(r#"{"secretRef":{"name":"k"},"signatures":"None"}"#)
                .is_err()
        );
    }

    #[test]
    fn the_key_exchange_is_written_only_when_classical() {
        let mut s = valid();
        let json = serde_json::to_value(&s).unwrap();
        assert!(json["ssh"].get("keyExchange").is_none(), "{json}");
        s.ssh.as_mut().unwrap().key_exchange = KeyExchange::Classical;
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["ssh"]["keyExchange"], "Classical");
        let back: HostSpec = serde_json::from_value(json).unwrap();
        assert_eq!(back.ssh.unwrap().key_exchange, KeyExchange::Classical);
        assert!(
            serde_json::from_str::<SshSpec>(r#"{"secretRef":{"name":"k"},"keyExchange":"None"}"#)
                .is_err(),
            "an unknown value is refused, not defaulted"
        );
    }

    #[test]
    fn install_without_ssh_is_refused() {
        let mut s = valid();
        s.ssh = None;
        assert_eq!(
            s.validate().unwrap_err().reasons(),
            vec![REASON_SSH_REQUIRED]
        );
    }

    #[test]
    fn adopting_needs_no_ssh() {
        let mut s = valid();
        s.ssh = None;
        s.bootstrap.method = BootstrapMethod::None;
        assert_eq!(s.validate(), Ok(()));
    }

    #[test]
    fn addresses_that_could_be_ssh_options_or_shell_are_refused() {
        for a in [
            "",
            "-oProxyCommand=sh",
            "hv01;reboot",
            "hv 01",
            "HV01",
            "hv01$(id)",
        ] {
            let mut s = valid();
            s.address = a.to_string();
            assert_eq!(
                s.validate().unwrap_err().reasons(),
                vec![REASON_INVALID_ADDRESS],
                "{a:?}"
            );
        }
        for a in ["2001:db8::10", "hv01.home.example", "198.51.100.7"] {
            let mut s = valid();
            s.address = a.to_string();
            assert_eq!(s.validate(), Ok(()), "{a:?}");
        }
    }

    #[test]
    fn names_and_port_are_checked() {
        let mut s = valid();
        s.zone_ref = "AZ_1".to_string();
        let ssh = s.ssh.as_mut().unwrap();
        ssh.port = 0;
        ssh.secret_ref.name = "../etc".to_string();
        assert_eq!(
            s.validate().unwrap_err().reasons(),
            vec![
                REASON_INVALID_NAME,
                REASON_INVALID_PORT,
                REASON_INVALID_NAME
            ]
        );
    }

    #[test]
    fn script_ref_defaults_its_key() {
        let r: ScriptRef =
            serde_json::from_str(r#"{"kind":"ConfigMap","name":"faubourg-install"}"#).unwrap();
        assert_eq!(r.key, DEFAULT_SCRIPT_KEY);
    }

    #[test]
    fn script_ref_is_checked() {
        for (name, key) in [
            ("Bad Name", "install.sh"),
            ("ok", "../install.sh"),
            ("ok", ".."),
        ] {
            let mut s = valid();
            s.bootstrap.script_ref = Some(ScriptRef {
                kind: ScriptSourceKind::Secret,
                name: name.to_string(),
                key: key.to_string(),
            });
            assert!(s.validate().is_err(), "{name}/{key}");
        }
        let mut s = valid();
        s.bootstrap.script_ref = Some(ScriptRef {
            kind: ScriptSourceKind::ConfigMap,
            name: "faubourg-install".to_string(),
            key: "install-v2.sh".to_string(),
        });
        assert_eq!(s.validate(), Ok(()));
    }

    #[test]
    fn placement_credential_must_differ_from_the_scoped_one() {
        let mut s = valid();
        let ssh = s.ssh.as_mut().unwrap();
        ssh.placement_secret_ref = Some(ssh.secret_ref.clone());
        assert_eq!(
            s.validate().unwrap_err().reasons(),
            vec![REASON_SHARED_CREDENTIAL]
        );
        let ssh = s.ssh.as_mut().unwrap();
        ssh.placement_secret_ref = Some(SecretName {
            name: "hv01-ssh-placement".to_string(),
        });
        assert_eq!(s.validate(), Ok(()));
    }

    #[test]
    fn the_host_script_path_is_under_opt_faubourg() {
        assert!(HOST_SCRIPT_PATH.starts_with("/opt/faubourg/"));
    }
}
