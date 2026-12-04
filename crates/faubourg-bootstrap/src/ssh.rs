// Copyright (c) 2026 Erick Bourgeois, faubourg
// SPDX-License-Identifier: Apache-2.0

//! [`Remote`] over SSH, on russh (ADR-0010 decision 1).
//!
//! The host key is judged in [`Handler::check_server_key`], which russh calls after verifying
//! the key exchange signature and before any authentication is sent. One [`Verifier`] is
//! shared by every connection of the run, so the placement and run connections must see the
//! same key. One connection per credential, opened on first use.
//!
//! What the client offers is written out in [`preferred`], not inherited from russh's
//! defaults (ADR-0020 decision 2): the hybrid ML-KEM key exchange and 256-bit ciphers. A host
//! that shares none of it is refused as [`SshError::KeyExchangeRefused`], before its key is
//! judged or anything is authenticated.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use faubourg_api::credentials::{Auth, SshCredentials};
use faubourg_api::host::KeyExchange;
use russh::client::{self, Handle, Handler};
use russh::keys::{
    Algorithm, Certificate, EcdsaCurve, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate,
};
use russh::{AlgorithmKind, ChannelMsg, Disconnect, Preferred, cipher, kex, mac};
use tokio::io::AsyncWriteExt;

use crate::hostkey::Verifier;
use crate::steps::{Output, Remote, Who};

/// Time to connect, check the host key and authenticate, per connection (ADR-0010 decision 9).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// The most of a command's output kept when it is not streamed.
const MAX_OUTPUT: usize = 64 * 1024;

/// Why a command could not run. Never carries a credential or a command line.
#[derive(Debug, thiserror::Error)]
pub enum SshError {
    /// The host key was refused; nothing was authenticated.
    #[error("the host key was refused")]
    HostKeyRefused,
    /// The host offers no key exchange, cipher or MAC in [`preferred`]; nothing was
    /// authenticated (ADR-0020 decision 3).
    #[error("the host offers no key exchange, cipher or MAC this bootstrap accepts")]
    KeyExchangeRefused,
    /// The credential could not be used: unreadable, wrong passphrase, or an RSA key.
    #[error("the {0} credential cannot be used: {1}")]
    Credential(&'static str, &'static str),
    /// The server refused the credential.
    #[error("the host refused the {0} credential")]
    AuthRefused(&'static str),
    /// No connection within [`CONNECT_TIMEOUT`].
    #[error("timed out connecting as the {0} credential")]
    Timeout(&'static str),
    /// The command has no credential to run as.
    #[error("no {0} credential is mounted")]
    NoCredential(&'static str),
    /// The SSH transport failed.
    #[error("ssh: {0}")]
    Transport(#[from] russh::Error),
    /// Writing the streamed output failed.
    #[error("writing output: {0}")]
    Io(#[from] std::io::Error),
}

/// The hybrid exchange: ML-KEM-768 with X25519 (ADR-0020 decision 1). The extension markers
/// are not exchanges: they ask for `ext-info` and for strict key exchange.
const KEX_POST_QUANTUM: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];
/// With the opt-out (ADR-0020 decision 4): the hybrid exchange still first, then Curve25519
/// under both its names. No finite-field group.
const KEX_CLASSICAL: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];
/// 256-bit keys only, in both modes.
const CIPHERS: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_256_GCM,
    cipher::AES_256_CTR,
];
const MACS: &[mac::Name] = &[
    mac::HMAC_SHA512_ETM,
    mac::HMAC_SHA256_ETM,
    mac::HMAC_SHA512,
    mac::HMAC_SHA256,
];
/// The host key algorithms ADR-0010 decision 2 accepts. No RSA.
const HOST_KEYS: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
];

/// Everything the client offers a host (ADR-0020 decision 2). Written out here so that a russh
/// bump cannot widen it.
#[must_use]
pub fn preferred(key_exchange: KeyExchange) -> Preferred {
    Preferred {
        kex: Cow::Borrowed(match key_exchange {
            KeyExchange::PostQuantum => KEX_POST_QUANTUM,
            KeyExchange::Classical => KEX_CLASSICAL,
        }),
        key: Cow::Borrowed(HOST_KEYS),
        // Host certificates are refused until there is a CA to trust (ADR-0010 decision 2).
        host_key_certificates: Cow::Borrowed(&[]),
        cipher: Cow::Borrowed(CIPHERS),
        mac: Cow::Borrowed(MACS),
        compression: Preferred::DEFAULT.compression,
    }
}

/// True when negotiation failed for want of a common key exchange, cipher or MAC. A host with
/// no host key algorithm in common is not this: that is ADR-0010's refusal of RSA.
fn no_common_exchange(e: &russh::Error) -> bool {
    matches!(
        e,
        russh::Error::NoCommonAlgo {
            kind: AlgorithmKind::Kex | AlgorithmKind::Cipher | AlgorithmKind::Mac,
            ..
        }
    )
}

struct Client {
    verifier: Arc<Mutex<Verifier>>,
    refused: Arc<Mutex<bool>>,
    negotiated: Arc<Mutex<Option<String>>>,
}

impl Handler for Client {
    type Error = SshError;

    #[allow(clippy::unused_async_trait_impl)] // the Handler trait's signature
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, SshError> {
        // Host certificates are refused until there is a CA to trust (ADR-0010 decision 2).
        let ok = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                self.verifier.lock().is_ok_and(|mut v| v.check(key))
            }
            PublicKeyOrCertificate::Certificate(_) => false,
        };
        if !ok && let Ok(mut r) = self.refused.lock() {
            *r = true;
        }
        Ok(ok)
    }

    /// Says what was negotiated (ADR-0020 decision 5). The shared secret is not touched.
    #[allow(clippy::unused_async_trait_impl)] // the Handler trait's signature
    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<(), SshError> {
        let kex: &str = names.kex.as_ref();
        let cipher: &str = names.cipher.as_ref();
        tracing::info!(key_exchange = kex, cipher, "key exchange negotiated");
        if let Ok(mut n) = self.negotiated.lock() {
            *n = Some(kex.to_string());
        }
        Ok(())
    }
}

/// A host, reached over SSH with the run and, optionally, placement credentials.
pub struct Ssh {
    address: String,
    port: u16,
    run: SshCredentials,
    placement: Option<SshCredentials>,
    verifier: Arc<Mutex<Verifier>>,
    refused: Arc<Mutex<bool>>,
    key_exchange: KeyExchange,
    negotiated: Arc<Mutex<Option<String>>>,
    sessions: [Option<Handle<Client>>; 2],
}

impl Ssh {
    /// A host to reach at `address:port`, judging its key with `verifier` and accepting the
    /// key exchange `key_exchange` allows.
    pub fn new(
        address: String,
        port: u16,
        run: SshCredentials,
        placement: Option<SshCredentials>,
        verifier: Verifier,
        key_exchange: KeyExchange,
    ) -> Self {
        Self {
            address,
            port,
            run,
            placement,
            verifier: Arc::new(Mutex::new(verifier)),
            refused: Arc::new(Mutex::new(false)),
            key_exchange,
            negotiated: Arc::new(Mutex::new(None)),
            sessions: [None, None],
        }
    }

    /// The key exchange the last connection negotiated, as SSH names it, once one did.
    pub fn key_exchange(&self) -> Option<String> {
        self.negotiated.lock().ok().and_then(|n| n.clone())
    }

    /// The fingerprint of the host key the run accepted, once one was.
    pub fn accepted_host_key(&self) -> Option<String> {
        self.verifier.lock().ok().and_then(|v| v.accepted())
    }

    /// Closes every connection.
    pub async fn close(&mut self) {
        for s in self.sessions.iter_mut().filter_map(Option::take) {
            let _ = s.disconnect(Disconnect::ByApplication, "", "en").await;
        }
    }

    fn was_refused(&self) -> bool {
        self.refused.lock().map_or(true, |r| *r)
    }

    async fn session(&mut self, who: Who) -> Result<&mut Handle<Client>, SshError> {
        let (slot, name) = match who {
            Who::Run => (0, "run"),
            Who::Placement => (1, "placement"),
        };
        if self.sessions[slot].is_none() {
            let cred = match who {
                Who::Run => &self.run,
                Who::Placement => self
                    .placement
                    .as_ref()
                    .ok_or(SshError::NoCredential(name))?,
            };
            let auth = credential(cred, name)?;
            let handler = Client {
                verifier: self.verifier.clone(),
                refused: self.refused.clone(),
                negotiated: self.negotiated.clone(),
            };
            let config = Arc::new(client::Config {
                inactivity_timeout: Some(Duration::from_secs(600)),
                preferred: preferred(self.key_exchange),
                ..client::Config::default()
            });
            let addr = (self.address.as_str(), self.port);
            let connect = async {
                let mut handle = client::connect(config, addr, handler).await?;
                let user = cred.username.clone();
                let result = match auth {
                    Material::Key(key, None) => {
                        handle
                            .authenticate_publickey(
                                user,
                                PrivateKeyWithHashAlg::new(Arc::new(*key), None),
                            )
                            .await?
                    }
                    Material::Key(key, Some(cert)) => {
                        handle
                            .authenticate_openssh_cert(user, Arc::new(*key), *cert)
                            .await?
                    }
                    Material::Password(p) => handle.authenticate_password(user, p).await?,
                };
                if result.success() {
                    Ok(handle)
                } else {
                    Err(SshError::AuthRefused(name))
                }
            };
            let handle = match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
                Err(_) => return Err(SshError::Timeout(name)),
                Ok(Err(SshError::Transport(e))) if no_common_exchange(&e) => {
                    // The host's own offer is not secret, and says what to fix.
                    if let russh::Error::NoCommonAlgo { kind, theirs, .. } = &e {
                        tracing::warn!(kind = ?kind, host_offers = ?theirs, "nothing in common");
                    }
                    return Err(SshError::KeyExchangeRefused);
                }
                Ok(Err(_)) if self.was_refused() => return Err(SshError::HostKeyRefused),
                Ok(Err(e)) => return Err(e),
                Ok(Ok(h)) => h,
            };
            self.sessions[slot] = Some(handle);
        }
        self.sessions[slot]
            .as_mut()
            .ok_or(SshError::NoCredential(name))
    }
}

enum Material {
    Key(Box<PrivateKey>, Option<Box<Certificate>>),
    Password(String),
}

fn credential(c: &SshCredentials, name: &'static str) -> Result<Material, SshError> {
    match &c.auth {
        Auth::Key {
            private_key,
            passphrase,
            certificate,
        } => {
            let text = std::str::from_utf8(private_key.expose())
                .map_err(|_| SshError::Credential(name, "the private key is not text"))?;
            let pass = passphrase
                .as_ref()
                .map(|p| std::str::from_utf8(p.expose()))
                .transpose()
                .map_err(|_| SshError::Credential(name, "the passphrase is not UTF-8"))?;
            let key = russh::keys::decode_secret_key(text, pass).map_err(|_| {
                SshError::Credential(name, "the private key cannot be read or decrypted")
            })?;
            if key.algorithm().is_rsa() {
                return Err(SshError::Credential(
                    name,
                    "RSA keys are refused (ADR-0010)",
                ));
            }
            let cert = certificate
                .as_ref()
                .map(|c| {
                    std::str::from_utf8(c)
                        .ok()
                        .and_then(|t| Certificate::from_openssh(t.trim()).ok())
                        .map(Box::new)
                        .ok_or(SshError::Credential(name, "the certificate cannot be read"))
                })
                .transpose()?;
            Ok(Material::Key(Box::new(key), cert))
        }
        Auth::Password(p) => std::str::from_utf8(p.expose())
            .map(|s| Material::Password(s.to_string()))
            .map_err(|_| SshError::Credential(name, "the password is not UTF-8")),
    }
}

impl Remote for Ssh {
    type Error = SshError;

    async fn exec(
        &mut self,
        who: Who,
        command: &str,
        stdin: &[u8],
        stream: bool,
    ) -> Result<Output, SshError> {
        let session = self.session(who).await?;
        let mut channel = session.channel_open_session().await?;
        channel.exec(true, command).await?;
        if !stdin.is_empty() {
            channel.data(stdin).await?;
        }
        channel.eof().await?;
        let mut out = Output {
            // A command that reports no status (killed by a signal) has failed.
            status: 255,
            stdout: Vec::new(),
        };
        let mut log = tokio::io::stderr();
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    if stream {
                        log.write_all(&data).await?;
                    } else if out.stdout.len() < MAX_OUTPUT {
                        out.stdout.extend_from_slice(&data);
                    }
                }
                ChannelMsg::ExtendedData { data, .. } if stream => log.write_all(&data).await?,
                ChannelMsg::ExitStatus { exit_status } => out.status = exit_status,
                _ => {}
            }
        }
        log.flush().await?;
        Ok(out)
    }

    fn refused(&self, e: &SshError) -> bool {
        matches!(e, SshError::HostKeyRefused)
    }

    fn exchange_refused(&self, e: &SshError) -> bool {
        matches!(e, SshError::KeyExchangeRefused)
    }

    fn auth_refused(&self, e: &SshError) -> bool {
        matches!(e, SshError::AuthRefused(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names<N: AsRef<str>>(list: &[N]) -> Vec<&str> {
        list.iter().map(AsRef::as_ref).collect()
    }

    /// ADR-0020 decision 2: by default the only exchange offered is the hybrid one. The other
    /// two names are extension markers, not exchanges.
    #[test]
    fn only_the_hybrid_exchange_is_offered_by_default() {
        let p = preferred(KeyExchange::PostQuantum);
        assert_eq!(
            names(&p.kex),
            [
                "mlkem768x25519-sha256",
                "ext-info-c",
                "kex-strict-c-v00@openssh.com"
            ]
        );
    }

    /// ADR-0020 decision 4: the opt-out adds Curve25519 after the hybrid exchange, and no
    /// finite-field or NIST-curve exchange.
    #[test]
    fn classical_adds_curve25519_after_the_hybrid_exchange() {
        let p = preferred(KeyExchange::Classical);
        assert_eq!(
            names(&p.kex),
            [
                "mlkem768x25519-sha256",
                "curve25519-sha256",
                "curve25519-sha256@libssh.org",
                "ext-info-c",
                "kex-strict-c-v00@openssh.com"
            ]
        );
        assert!(
            names(&p.kex)
                .iter()
                .all(|n| !n.starts_with("diffie-hellman") && !n.starts_with("ecdh-"))
        );
    }

    #[test]
    fn ciphers_are_256_bit_and_macs_sha2_in_both_modes() {
        for k in [KeyExchange::PostQuantum, KeyExchange::Classical] {
            let p = preferred(k);
            assert_eq!(
                names(&p.cipher),
                [
                    "chacha20-poly1305@openssh.com",
                    "aes256-gcm@openssh.com",
                    "aes256-ctr"
                ]
            );
            assert!(
                names(&p.mac).iter().all(|m| m.starts_with("hmac-sha2-")),
                "{:?}",
                names(&p.mac)
            );
        }
    }

    /// ADR-0010 decision 2 stands: no RSA host key is asked for, and no host certificate.
    #[test]
    fn host_keys_are_ed25519_and_ecdsa_without_certificates() {
        let p = preferred(KeyExchange::PostQuantum);
        assert_eq!(p.key.len(), 4);
        assert!(p.key.iter().all(|a| !a.clone().is_rsa()));
        assert!(p.host_key_certificates.is_empty());
    }

    fn no_common(kind: AlgorithmKind) -> russh::Error {
        russh::Error::NoCommonAlgo {
            kind,
            ours: Vec::new(),
            theirs: Vec::new(),
        }
    }

    #[test]
    fn no_common_exchange_cipher_or_mac_is_a_refused_exchange() {
        assert!(no_common_exchange(&no_common(AlgorithmKind::Kex)));
        assert!(no_common_exchange(&no_common(AlgorithmKind::Cipher)));
        assert!(no_common_exchange(&no_common(AlgorithmKind::Mac)));
        assert!(
            !no_common_exchange(&no_common(AlgorithmKind::Key)),
            "an RSA-only host is ADR-0010's refusal, not this one"
        );
        assert!(!no_common_exchange(&russh::Error::Disconnect));
    }
}
