// Copyright (c) 2026 Erick Bourgeois, faubourg
// SPDX-License-Identifier: Apache-2.0

//! `faubourg-bootstrap`: the program in the bootstrap image (ADR-0010).
//!
//! Exit codes: 0 success, 64 `ScriptDrift`, 65 host key refused, 66 the mounted script is not
//! the pinned one, 67 the mounted provider CA is not, 68 the placement credential refused, 69
//! no acceptable key exchange (ADR-0020), 70 a signature that is not the hybrid post-quantum
//! one the Host requires (ADR-0022), 1 anything else. On success and on drift, the accepted
//! host key's fingerprint and algorithm and the negotiated key exchange are written to the
//! termination message.

use std::path::Path;
use std::process::ExitCode;

use faubourg_api::bootstrap::{
    EXIT_FAILED, EXIT_PROVIDER_CA_UNPINNED, EXIT_SCRIPT_UNPINNED, EXIT_SIGNATURE_REFUSED, Report,
};
use faubourg_api::credentials::Auth;
use faubourg_bootstrap::config::{Config, ConfigError};
use faubourg_bootstrap::hostkey::Verifier;
use faubourg_bootstrap::ssh::{self, Ssh, SshError};
use faubourg_bootstrap::steps::{self, Outcome, Placement, Plan};
use faubourg_bootstrap::{exit_code, provider, remote, sha256_hex};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

/// Where the pod's termination message goes (the kubelet's default `terminationMessagePath`).
const TERMINATION_LOG: &str = "/dev/termination-log";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let code = run().await;
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

async fn run() -> i32 {
    // Before any client: TLS to the API server offers only the hybrid ML-KEM exchange
    // (ADR-0020 decision 6). A server without it fails the handshake, so no token is minted.
    if let Err(e) = faubourg_api::tls::install() {
        error!(error = %e, "refusing to start");
        return EXIT_FAILED;
    }
    let cfg = match Config::load(&|k| std::env::var(k).ok(), Path::new("/")) {
        Ok(c) => c,
        // Before any connection, to the API server or to the host (ADR-0013 decision 4).
        Err(e @ ConfigError::ScriptUnpinned) => {
            error!(error = %e, "refusing to start");
            return EXIT_SCRIPT_UNPINNED;
        }
        Err(e @ ConfigError::ProviderCaUnpinned) => {
            error!(error = %e, "refusing to start");
            return EXIT_PROVIDER_CA_UNPINNED;
        }
        Err(e) => {
            error!(error = %e, "refusing to start");
            return EXIT_FAILED;
        }
    };
    let span = tracing::info_span!("bootstrap", host = %cfg.host);
    let _guard = span.enter();

    let verifier = Verifier::new(
        cfg.policy,
        cfg.accepted_host_key.as_deref(),
        cfg.run.known_hosts.as_deref(),
        &cfg.address,
        cfg.port,
        cfg.signatures,
    );
    if let Some(code) = refused_credentials(&cfg) {
        return code;
    }
    let placement = match cfg.placement.as_ref().map(placement_of).transpose() {
        Ok(p) => p.map(|mut p| {
            if !cfg.revoke_placement {
                p.revoke_blob = None;
            }
            p
        }),
        Err(e) => {
            error!(error = e, "refusing the placement credential");
            return EXIT_FAILED;
        }
    };
    let Some(run_stdin) = provider_bundle(&cfg).await else {
        return EXIT_FAILED;
    };
    let plan = Plan {
        script_sha256: sha256_hex(&cfg.script),
        script: cfg.script.clone(),
        run_user: cfg.run.username.clone(),
        run_public_key: public_key(&cfg.run),
        placement,
        run_stdin,
    };
    let mut ssh = Ssh::new(
        cfg.address.clone(),
        cfg.port,
        cfg.run.clone(),
        cfg.placement.clone(),
        verifier,
        cfg.key_exchange,
    );
    let outcome = steps::bootstrap(&mut ssh, &plan).await;
    let fingerprint = ssh.accepted_host_key();
    let key_exchange = ssh.key_exchange();
    let host_key_algorithm = ssh.host_key_algorithm();
    ssh.close().await;
    if let Some(fp) = &fingerprint {
        // What authenticated the host (ADR-0022 decision 5): a name, never the key.
        info!(
            fingerprint = %fp,
            host_key_algorithm = host_key_algorithm.as_deref().unwrap_or("unknown"),
            "host key accepted"
        );
    }
    let outcome = match outcome {
        Ok(o) => o,
        Err(e) => {
            error!(error = %e, "bootstrap failed");
            return EXIT_FAILED;
        }
    };
    log_outcome(outcome);
    if matches!(outcome, Outcome::Succeeded | Outcome::ScriptDrift) {
        report(fingerprint, key_exchange, host_key_algorithm);
    }
    exit_code(outcome)
}

/// The exit code when a credential is not what the Host requires of signatures. Checked
/// before anything is connected to, the API server included (ADR-0022 decision 3): a Host that
/// requires hybrid signatures is not served by a password or a classical key.
fn refused_credentials(cfg: &Config) -> Option<i32> {
    match ssh::require_signatures(cfg.signatures, &cfg.run, cfg.placement.as_ref()) {
        Ok(()) => None,
        Err(e @ SshError::SignatureRefused(..)) => {
            error!(error = %e, "refusing the credential; nothing was connected to");
            log_outcome(Outcome::SignatureRefused);
            Some(EXIT_SIGNATURE_REFUSED)
        }
        Err(e) => {
            error!(error = %e, "refusing the credential");
            Some(EXIT_FAILED)
        }
    }
}

/// The install script's standard input: the host's provider credential bundle, or nothing when
/// the Job names no Provider. The token is minted before any connection to the host: no
/// token (`None`, already logged), nothing touches the host.
async fn provider_bundle(cfg: &Config) -> Option<Vec<u8>> {
    let Some(p) = &cfg.provider else {
        return Some(Vec::new());
    };
    match provider::mint(&p.access, &p.target).await {
        Ok(m) => {
            info!(
                service_account = %p.target.service_account,
                expires = m.expires.as_deref().unwrap_or("unknown"),
                "minted the host's provider token"
            );
            let kubeconfig =
                provider::host_kubeconfig(&p.target.api_server, &p.ca_pem, &p.target.namespace);
            Some(provider::bundle(&p.target, &m.token, &kubeconfig))
        }
        Err(e) => {
            error!(error = %e, "cannot mint the host's provider token");
            None
        }
    }
}

/// Says how the run ended. Never a credential, never a command line.
fn log_outcome(outcome: Outcome) {
    match outcome {
        Outcome::Succeeded => info!("bootstrap succeeded"),
        Outcome::ScriptDrift => {
            warn!("ScriptDrift: the install script is not in place; nothing ran");
        }
        Outcome::HostKeyRefused => warn!("the host key was refused; nothing was authenticated"),
        Outcome::KeyExchangeRefused => warn!(
            "the host offers no key exchange, cipher or MAC this bootstrap accepts; nothing \
             was authenticated. It needs OpenSSH 9.9 or later (mlkem768x25519-sha256), or the \
             Host's ssh.keyExchange set to Classical"
        ),
        Outcome::SignatureRefused => warn!(
            "SignatureRefused: the Host requires hybrid post-quantum signatures \
             (ssh-mldsa44-ed25519) and the host's key or a credential is not one; nothing was \
             authenticated. The host needs OpenSSH 10.6 or later and the credentials hybrid \
             keys, or the Host's ssh.signatures set to Classical"
        ),
        Outcome::PlacementRefused => {
            warn!("the host refused the placement credential; nothing was placed and nothing ran");
        }
        Outcome::Failed(step, status) => warn!(step = ?step, status, "a step failed"),
    }
}

/// What the steps need of the placement credential: whether it is root, and its public key
/// blob for revoking. A password credential cannot be revoked by key.
fn placement_of(c: &faubourg_api::credentials::SshCredentials) -> Result<Placement, &'static str> {
    let blob = match &c.auth {
        Auth::Key {
            private_key,
            passphrase,
            ..
        } => {
            let text = std::str::from_utf8(private_key.expose()).map_err(|_| "not text")?;
            let pass = passphrase
                .as_ref()
                .map(|p| std::str::from_utf8(p.expose()))
                .transpose()
                .map_err(|_| "passphrase not UTF-8")?;
            let key = russh::keys::decode_secret_key(text, pass).map_err(|_| "unreadable key")?;
            let public = key
                .public_key()
                .to_openssh()
                .map_err(|_| "unreadable key")?;
            remote::key_blob(&public).map(str::to_string)
        }
        Auth::Password(_) => None,
    };
    Ok(Placement {
        as_root: c.username == "root",
        revoke_blob: blob,
    })
}

/// A key credential's public half, `<type> <blob>`, for placement to authorize; `None` for a
/// password or a key that cannot be read (which the run connection then reports).
fn public_key(c: &faubourg_api::credentials::SshCredentials) -> Option<String> {
    let Auth::Key {
        private_key,
        passphrase,
        ..
    } = &c.auth
    else {
        return None;
    };
    let text = std::str::from_utf8(private_key.expose()).ok()?;
    let pass = match passphrase {
        Some(p) => Some(std::str::from_utf8(p.expose()).ok()?),
        None => None,
    };
    let key = russh::keys::decode_secret_key(text, pass).ok()?;
    let line = key.public_key().to_openssh().ok()?;
    let mut fields = line.split_whitespace();
    Some(format!("{} {}", fields.next()?, fields.next()?))
}

fn report(
    fingerprint: Option<String>,
    key_exchange: Option<String>,
    host_key_algorithm: Option<String>,
) {
    let body = serde_json::to_string(&Report {
        host_key: fingerprint,
        key_exchange,
        host_key_algorithm,
    })
    .unwrap_or_else(|_| "{}".into());
    if let Err(e) = std::fs::write(TERMINATION_LOG, body) {
        warn!(error = %e, "cannot write the termination message");
    }
}
