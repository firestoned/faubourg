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
//!
//! The host key algorithms are written out here too ([`HOST_KEYS`]); which of them one
//! connection offers is the [`Verifier`]'s decision, because it follows the pin (ADR-0022
//! decision 2). A Host that requires hybrid post-quantum signatures (decision 3) gets only
//! `ssh-mldsa44-ed25519` offered, and its credentials are checked by [`require_signatures`]
//! before anything is connected to: either failing is [`SshError::SignatureRefused`].

use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use faubourg_api::credentials::{Auth, SshCredentials};
use faubourg_api::host::{KeyExchange, Signatures};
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
    /// The Host requires hybrid post-quantum signatures (ADR-0022 decision 3) and the host
    /// has no hybrid host key, or a credential is not a hybrid key. Nothing was authenticated.
    /// Says who (`the host`, `the run credential`, `the placement credential`) and why.
    #[error("hybrid post-quantum signatures are required: {0} {1}")]
    SignatureRefused(&'static str, &'static str),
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
/// Every host key algorithm accepted, and every credential key type (ADR-0010 decision 2,
/// ADR-0022 decision 1): the hybrid ML-DSA-44 with Ed25519 first, then Ed25519 and ECDSA. No
/// RSA, and not `ssh-mldsa87-p384`, which russh implements and no OpenSSH release has.
pub const HOST_KEYS: &[Algorithm] = &[
    Algorithm::MlDsa44Ed25519,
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
/// The classical ones alone: what a pinned fingerprint is asked for first (ADR-0022
/// decision 2).
pub const HOST_KEYS_CLASSICAL: &[Algorithm] = &[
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

/// The hybrid alone: all a Host with `signatures: PostQuantum` is offered (ADR-0022 decision
/// 3), and the second thing a pinned fingerprint is asked for.
pub const HOST_KEY_HYBRID: &[Algorithm] = &[Algorithm::MlDsa44Ed25519];

/// Everything the client offers a host (ADR-0020 decision 2). Written out here so that a russh
/// bump cannot widen it. `host_keys` is the [`Verifier`]'s offer for this connection, in its
/// order; anything in it that is not in [`HOST_KEYS`] is dropped.
#[must_use]
pub fn preferred(key_exchange: KeyExchange, host_keys: &[Algorithm]) -> Preferred {
    Preferred {
        kex: Cow::Borrowed(match key_exchange {
            KeyExchange::PostQuantum => KEX_POST_QUANTUM,
            KeyExchange::Classical => KEX_CLASSICAL,
        }),
        key: Cow::Owned(
            host_keys
                .iter()
                .filter(|a| HOST_KEYS.contains(a))
                .cloned()
                .collect(),
        ),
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

/// What a failed connection is reported as. `refused` is whether this connection's host key
/// was refused. The order matters: an exchange that could not be agreed on comes before any
/// host key was seen.
fn classify(signatures: Signatures, refused: bool, e: SshError) -> SshError {
    match e {
        SshError::Transport(e) if no_common_exchange(&e) => {
            // The host's own offer is not secret, and says what to fix.
            if let russh::Error::NoCommonAlgo { kind, theirs, .. } = &e {
                tracing::warn!(kind = ?kind, host_offers = ?theirs, "nothing in common");
            }
            SshError::KeyExchangeRefused
        }
        SshError::Transport(russh::Error::NoCommonAlgo {
            kind: AlgorithmKind::Key,
            ours,
            theirs,
        }) => {
            if signatures == Signatures::PostQuantum {
                tracing::warn!(
                    host_offers = ?theirs,
                    "the host has no hybrid post-quantum host key"
                );
                SshError::SignatureRefused("the host", "has no ssh-mldsa44-ed25519 host key")
            } else if HOST_KEYS
                .iter()
                .any(|a| theirs.iter().any(|t| t == a.as_str()))
            {
                // The host has a key of an accepted type, only not of a type the pin allows
                // (ADR-0022 decision 2): it cannot present the pinned key.
                tracing::warn!(
                    offered = ?ours,
                    host_offers = ?theirs,
                    "the host has no host key of a pinned type"
                );
                SshError::HostKeyRefused
            } else {
                // No key of any accepted type (an RSA-only host): the error it always was.
                SshError::Transport(russh::Error::NoCommonAlgo {
                    kind: AlgorithmKind::Key,
                    ours,
                    theirs,
                })
            }
        }
        _ if refused => SshError::HostKeyRefused,
        e => e,
    }
}

/// What the second connection of a pinned fingerprint is reported as (ADR-0022 decision 2).
/// When the first one presented a key that was not the pin, the host key refusal stands
/// unless the second one's key is accepted: a second connection that times out, is reset or
/// finds no hybrid key does not turn a refused host key into another error. Once the hybrid
/// key is accepted, what follows (a refused login) is that connection's own result.
fn second_attempt<T>(
    first_refused_a_key: bool,
    accepted: bool,
    second: Result<T, SshError>,
) -> Result<T, SshError> {
    match second {
        Err(e) if first_refused_a_key && !accepted => {
            if !matches!(e, SshError::HostKeyRefused) {
                tracing::warn!(
                    error = %e,
                    "asking for the hybrid key failed; the host key refusal stands"
                );
            }
            Err(SshError::HostKeyRefused)
        }
        other => other,
    }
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

    /// Says what was negotiated (ADR-0020 decision 5, ADR-0022 decision 5). russh calls this
    /// after `check_server_key` accepted the host's key, so a connection whose key is refused
    /// never logs this line. The shared secret is not touched.
    #[allow(clippy::unused_async_trait_impl)] // the Handler trait's signature
    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<(), SshError> {
        let kex: &str = names.kex.as_ref();
        // One cipher per direction from russh 0.66, each chosen from the same offered list:
        // `cipher` is client to server, `server_cipher` is server to client.
        let cipher: &str = names.client_cipher.as_ref();
        let server_cipher: &str = names.server_cipher.as_ref();
        // The algorithm of the key that signed the exchange and was just accepted.
        let host_key_algorithm = names.key.as_str();
        tracing::info!(
            key_exchange = kex,
            cipher,
            server_cipher,
            host_key_algorithm,
            "key exchange negotiated"
        );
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
    signatures: Signatures,
    negotiated: Arc<Mutex<Option<String>>>,
    sessions: [Option<Handle<Client>>; 2],
}

impl Ssh {
    /// A host to reach at `address:port`, judging its key with `verifier` and accepting the
    /// key exchange `key_exchange` allows. The signatures required of the host and of the
    /// credentials are the `verifier`'s (ADR-0022 decision 3).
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
            signatures: verifier.signatures(),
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

    /// The algorithm of the host key the run accepted, as SSH names it, once one was
    /// (ADR-0022 decision 5).
    pub fn host_key_algorithm(&self) -> Option<String> {
        self.verifier
            .lock()
            .ok()
            .and_then(|v| v.accepted_algorithm())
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

    /// The host key algorithms the next connection offers. A poisoned lock offers nothing,
    /// which no host can meet.
    fn offer(&self) -> Vec<Algorithm> {
        self.verifier.lock().map(|v| v.offer()).unwrap_or_default()
    }

    fn second_offer(&self) -> Option<Vec<Algorithm>> {
        self.verifier.lock().ok().and_then(|v| v.second_offer())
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
            // Already checked before anything was connected to (`require_signatures`); again
            // here, so that no caller can skip it. Under `PostQuantum` the key's type is not
            // judged first: a key of a refused type is a classical key like any other, and a
            // hybrid key is of an accepted type.
            let auth = if self.signatures == Signatures::PostQuantum {
                let auth = read(cred, name)?;
                hybrid_only(&auth, who)?;
                auth
            } else {
                credential(cred, name)?
            };
            let first = self.connect(cred, name, &auth, self.offer()).await;
            let handle = match (first, self.second_offer()) {
                // A pinned fingerprint that no classical key of the host matches may be the
                // host's hybrid key: one more connection asks for that alone (ADR-0022
                // decision 2). The pin decides again, and that answer is final.
                (Err(SshError::HostKeyRefused), Some(hybrid)) => {
                    // True when the host presented a key and it was not the pin; false when
                    // it had no classical key to present.
                    let refused_a_key = self.was_refused();
                    tracing::info!(
                        "no classical host key is the pinned one; asking for the hybrid key"
                    );
                    let second = self.connect(cred, name, &auth, hybrid).await;
                    let accepted = self.accepted_host_key().is_some();
                    second_attempt(refused_a_key, accepted, second)?
                }
                (other, _) => other?,
            };
            self.sessions[slot] = Some(handle);
        }
        self.sessions[slot]
            .as_mut()
            .ok_or(SshError::NoCredential(name))
    }

    /// One connection: key exchange offering `host_keys`, the host key judged, then `auth`.
    async fn connect(
        &self,
        cred: &SshCredentials,
        name: &'static str,
        auth: &Material,
        host_keys: Vec<Algorithm>,
    ) -> Result<Handle<Client>, SshError> {
        // Whether *this* connection's key was refused: an earlier one's refusal is not its.
        if let Ok(mut r) = self.refused.lock() {
            *r = false;
        }
        let handler = Client {
            verifier: self.verifier.clone(),
            refused: self.refused.clone(),
            negotiated: self.negotiated.clone(),
        };
        let config = Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(600)),
            preferred: preferred(self.key_exchange, &host_keys),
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
                            PrivateKeyWithHashAlg::new(Arc::new((**key).clone()), None),
                        )
                        .await?
                }
                Material::Key(key, Some(cert)) => {
                    handle
                        .authenticate_openssh_cert(
                            user,
                            PrivateKeyWithHashAlg::new(Arc::new((**key).clone()), None),
                            (**cert).clone(),
                        )
                        .await?
                }
                Material::Password(p) => handle.authenticate_password(user, p.as_str()).await?,
            };
            if result.success() {
                Ok(handle)
            } else {
                Err(SshError::AuthRefused(name))
            }
        };
        match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
            Err(_) => Err(SshError::Timeout(name)),
            Ok(Err(e)) => Err(classify(self.signatures, self.was_refused(), e)),
            Ok(Ok(h)) => Ok(h),
        }
    }
}

enum Material {
    Key(Box<PrivateKey>, Option<Box<Certificate>>),
    Password(String),
}

/// The credential, read and of an accepted type.
fn credential(c: &SshCredentials, name: &'static str) -> Result<Material, SshError> {
    let auth = read(c, name)?;
    accepted_type(&auth, name)?;
    Ok(auth)
}

/// Refuses a key of a type outside the written-out list (ADR-0010 decision 2, ADR-0022
/// decision 1).
fn accepted_type(auth: &Material, name: &'static str) -> Result<(), SshError> {
    let Material::Key(key, _) = auth else {
        return Ok(());
    };
    if key.algorithm().is_rsa() {
        return Err(SshError::Credential(
            name,
            "RSA keys are refused (ADR-0010)",
        ));
    }
    // The same written-out list as for host keys: Ed25519, ECDSA and the one hybrid.
    if !HOST_KEYS.contains(&key.algorithm()) {
        return Err(SshError::Credential(
            name,
            "only Ed25519, ECDSA and ssh-mldsa44-ed25519 keys are accepted (ADR-0022)",
        ));
    }
    Ok(())
}

/// Reads the credential, whatever its key type: [`accepted_type`] judges that.
fn read(c: &SshCredentials, name: &'static str) -> Result<Material, SshError> {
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

/// Why `auth` is not a hybrid post-quantum credential, if it is not (ADR-0022 decision 3).
/// Looks at algorithm names only.
fn hybrid_only(auth: &Material, who: Who) -> Result<(), SshError> {
    let what = match who {
        Who::Run => "the run credential",
        Who::Placement => "the placement credential",
    };
    let why = match auth {
        Material::Password(_) => Some("is a password"),
        Material::Key(key, _) if !key.algorithm().is_mldsa44_ed25519() => {
            Some("is not an ssh-mldsa44-ed25519 key")
        }
        Material::Key(_, Some(cert)) if !cert.public_key().algorithm().is_mldsa44_ed25519() => {
            Some("has a certificate for a key that is not ssh-mldsa44-ed25519")
        }
        Material::Key(_, Some(cert)) if !cert.signature_key().algorithm().is_mldsa44_ed25519() => {
            Some("has a certificate signed by a classical authority")
        }
        Material::Key(..) => None,
    };
    why.map_or(Ok(()), |why| Err(SshError::SignatureRefused(what, why)))
}

/// Holds the credentials to what the Host requires of signatures, before anything is connected
/// to (ADR-0022 decision 3). With `PostQuantum`, the run credential, and the placement
/// credential when there is one, must each be an `ssh-mldsa44-ed25519` key: a password, a
/// key of any other type (Ed25519, ECDSA, and the types refused everywhere, such as RSA), or
/// a certificate signed by a classical authority is [`SshError::SignatureRefused`]. A key
/// that cannot be read or decrypted is the credential error it always was: its type is not
/// known. With `Classical` nothing is read here: every accepted key type, the hybrid
/// included, is used as it always was.
pub fn require_signatures(
    signatures: Signatures,
    run: &SshCredentials,
    placement: Option<&SshCredentials>,
) -> Result<(), SshError> {
    if signatures == Signatures::Classical {
        return Ok(());
    }
    hybrid_only(&read(run, "run")?, Who::Run)?;
    if let Some(p) = placement {
        hybrid_only(&read(p, "placement")?, Who::Placement)?;
    }
    Ok(())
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

    fn signature_refused(&self, e: &SshError) -> bool {
        matches!(e, SshError::SignatureRefused(..))
    }

    fn auth_refused(&self, e: &SshError) -> bool {
        matches!(e, SshError::AuthRefused(_))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use faubourg_api::credentials::{
        KEY_CERTIFICATE, KEY_PASSPHRASE, KEY_PASSWORD, KEY_PRIVATE_KEY, KEY_USERNAME,
    };
    use faubourg_api::host::HostKeyPolicy;
    use russh::keys::ssh_key::LineEnding;
    use russh::keys::ssh_key::certificate::Builder;
    use russh::server;

    use super::*;
    use crate::hostkey::fingerprint;

    // The name the controller checks a report against, for a Host that requires the hybrid.
    const HYBRID: &str = faubourg_api::bootstrap::HYBRID_HOST_KEY_ALGORITHM;
    const P256: Algorithm = Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    };

    fn names<N: AsRef<str>>(list: &[N]) -> Vec<&str> {
        list.iter().map(AsRef::as_ref).collect()
    }

    /// ADR-0020 decision 2: by default the only exchange offered is the hybrid one. The other
    /// two names are extension markers, not exchanges.
    #[test]
    fn only_the_hybrid_exchange_is_offered_by_default() {
        let p = preferred(KeyExchange::PostQuantum, HOST_KEYS);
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
        let p = preferred(KeyExchange::Classical, HOST_KEYS);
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
            let p = preferred(k, HOST_KEYS);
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

    /// ADR-0010 decision 2 and ADR-0022 decision 1: the hybrid, Ed25519 and ECDSA, written
    /// out. No RSA, no `ssh-mldsa87-p384`, no host certificate.
    #[test]
    fn host_keys_are_the_hybrid_ed25519_and_ecdsa_without_certificates() {
        assert_eq!(
            names(HOST_KEYS),
            [
                HYBRID,
                "ssh-ed25519",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521"
            ]
        );
        assert_eq!(names(HOST_KEYS_CLASSICAL), &names(HOST_KEYS)[1..]);
        assert_eq!(names(HOST_KEY_HYBRID), [HYBRID]);
        let p = preferred(KeyExchange::PostQuantum, HOST_KEYS);
        assert_eq!(names(&p.key), names(HOST_KEYS));
        assert!(p.key.iter().all(|a| !a.clone().is_rsa()));
        assert!(p.host_key_certificates.is_empty());
    }

    /// The offer is the verifier's, in its order, and can only narrow the written-out list.
    #[test]
    fn the_offer_is_kept_in_order_and_never_widens_the_list() {
        let p = preferred(KeyExchange::PostQuantum, &[P256, Algorithm::Ed25519]);
        assert_eq!(names(&p.key), ["ecdsa-sha2-nistp256", "ssh-ed25519"]);
        let p = preferred(
            KeyExchange::PostQuantum,
            &[
                Algorithm::MlDsa87P384,
                Algorithm::Rsa { hash: None },
                Algorithm::SkEd25519,
                Algorithm::MlDsa44Ed25519,
            ],
        );
        assert_eq!(names(&p.key), [HYBRID]);
        assert!(preferred(KeyExchange::Classical, &[]).key.is_empty());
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

    fn no_host_key(theirs: &[&str]) -> SshError {
        SshError::Transport(russh::Error::NoCommonAlgo {
            kind: AlgorithmKind::Key,
            ours: vec![HYBRID.to_string()],
            theirs: theirs.iter().map(ToString::to_string).collect(),
        })
    }

    /// Every refusal from before ADR-0022 is what it was.
    #[test]
    fn earlier_refusals_are_unchanged() {
        for s in [Signatures::Classical, Signatures::PostQuantum] {
            for kind in [
                AlgorithmKind::Kex,
                AlgorithmKind::Cipher,
                AlgorithmKind::Mac,
            ] {
                assert!(matches!(
                    classify(s, true, SshError::Transport(no_common(kind))),
                    SshError::KeyExchangeRefused
                ));
            }
            assert!(matches!(
                classify(s, true, SshError::Transport(russh::Error::UnknownKey)),
                SshError::HostKeyRefused
            ));
            assert!(matches!(
                classify(s, false, SshError::Transport(russh::Error::Disconnect)),
                SshError::Transport(russh::Error::Disconnect)
            ));
            assert!(matches!(
                classify(s, false, SshError::AuthRefused("run")),
                SshError::AuthRefused("run")
            ));
        }
        // An RSA-only host: no key of any accepted type, the transport error it always was.
        assert!(matches!(
            classify(
                Signatures::Classical,
                false,
                no_host_key(&["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"])
            ),
            SshError::Transport(russh::Error::NoCommonAlgo {
                kind: AlgorithmKind::Key,
                ..
            })
        ));
    }

    /// ADR-0022 decision 3: with `PostQuantum`, a host with no hybrid key is refused for
    /// that, whatever else it has.
    #[test]
    fn no_hybrid_host_key_is_a_refused_signature_when_required() {
        for theirs in [&["ssh-ed25519", "rsa-sha2-512"][..], &["rsa-sha2-512"], &[]] {
            let e = classify(Signatures::PostQuantum, false, no_host_key(theirs));
            assert!(
                matches!(e, SshError::SignatureRefused("the host", _)),
                "{e}"
            );
            assert_eq!(
                e.to_string(),
                "hybrid post-quantum signatures are required: the host has no \
                 ssh-mldsa44-ed25519 host key"
            );
        }
    }

    /// ADR-0022 decision 2: a narrowed offer the host cannot meet with a key of an accepted
    /// type means the host cannot present the pinned key: the host key refusal.
    #[test]
    fn no_host_key_of_a_pinned_type_is_a_refused_host_key() {
        for theirs in [&["ssh-ed25519", "rsa-sha2-512"][..], &[HYBRID]] {
            assert!(matches!(
                classify(Signatures::Classical, false, no_host_key(theirs)),
                SshError::HostKeyRefused
            ));
        }
    }

    fn rng() -> impl russh::keys::ssh_key::rand_core::CryptoRng {
        russh::keys::key::safe_rng()
    }

    /// A key made for the test: nothing private is committed.
    fn key(algorithm: Algorithm) -> PrivateKey {
        PrivateKey::random(&mut rng(), algorithm).unwrap()
    }

    fn certificate(subject: &PrivateKey, authority: &PrivateKey) -> Certificate {
        let mut b = Builder::new_with_random_nonce(
            &mut rng(),
            subject.public_key().key_data().clone(),
            0,
            u64::from(u32::MAX),
        )
        .unwrap();
        b.valid_principal("faubourg").unwrap();
        b.key_id("test").unwrap();
        b.sign(authority).unwrap()
    }

    fn secret(entries: &[(&str, Vec<u8>)]) -> SshCredentials {
        let mut data: BTreeMap<String, Vec<u8>> = entries
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect();
        data.insert(KEY_USERNAME.to_string(), b"faubourg".to_vec());
        SshCredentials::from_secret_data(&data).unwrap()
    }

    fn with_key(k: &PrivateKey) -> SshCredentials {
        let text = k.to_openssh(LineEnding::LF).unwrap();
        secret(&[(KEY_PRIVATE_KEY, text.as_bytes().to_vec())])
    }

    fn with_certificate(k: &PrivateKey, authority: &PrivateKey) -> SshCredentials {
        let text = k.to_openssh(LineEnding::LF).unwrap();
        let cert = certificate(k, authority).to_openssh().unwrap();
        secret(&[
            (KEY_PRIVATE_KEY, text.as_bytes().to_vec()),
            (KEY_CERTIFICATE, cert.into_bytes()),
        ])
    }

    fn with_password() -> SshCredentials {
        secret(&[(KEY_PASSWORD, b"not-a-real-password".to_vec())])
    }

    /// ADR-0022 decision 1: the hybrid is a credential key like Ed25519 and ECDSA, plain or
    /// passphrase-encrypted, with or without a certificate.
    #[test]
    fn a_hybrid_key_is_a_credential_plain_encrypted_or_certified() {
        let k = key(Algorithm::MlDsa44Ed25519);
        assert!(matches!(
            credential(&with_key(&k), "run"),
            Ok(Material::Key(_, None))
        ));
        let encrypted = k.encrypt(&mut rng(), "not-a-real-passphrase").unwrap();
        let text = encrypted.to_openssh(LineEnding::LF).unwrap();
        let c = secret(&[
            (KEY_PRIVATE_KEY, text.as_bytes().to_vec()),
            (KEY_PASSPHRASE, b"not-a-real-passphrase".to_vec()),
        ]);
        let Ok(Material::Key(read, None)) = credential(&c, "placement") else {
            panic!("the encrypted hybrid key is not read");
        };
        assert!(read.algorithm().is_mldsa44_ed25519());
        let c = secret(&[(KEY_PRIVATE_KEY, text.as_bytes().to_vec())]);
        assert!(matches!(
            credential(&c, "placement"),
            Err(SshError::Credential("placement", _))
        ));
        for authority in [Algorithm::MlDsa44Ed25519, Algorithm::Ed25519] {
            assert!(matches!(
                credential(&with_certificate(&k, &key(authority)), "run"),
                Ok(Material::Key(_, Some(_)))
            ));
        }
        for classical in [Algorithm::Ed25519, P256] {
            assert!(credential(&with_key(&key(classical)), "run").is_ok());
        }
    }

    /// ADR-0022 decision 1: the hybrid no OpenSSH has is not a credential either.
    #[test]
    fn the_other_hybrid_is_not_a_credential() {
        let e = credential(&with_key(&key(Algorithm::MlDsa87P384)), "run")
            .err()
            .expect("refused");
        assert_eq!(
            e.to_string(),
            "the run credential cannot be used: only Ed25519, ECDSA and ssh-mldsa44-ed25519 \
             keys are accepted (ADR-0022)"
        );
    }

    /// ADR-0022 decision 3: without the requirement nothing is asked of the credentials here.
    #[test]
    fn classical_signatures_ask_nothing_of_the_credentials() {
        let hybrid = key(Algorithm::MlDsa44Ed25519);
        let ed = key(Algorithm::Ed25519);
        for run in [
            with_password(),
            with_key(&ed),
            with_key(&hybrid),
            with_certificate(&hybrid, &ed),
            with_certificate(&hybrid, &hybrid),
            with_certificate(&ed, &hybrid),
        ] {
            assert!(
                require_signatures(Signatures::Classical, &run, Some(&with_password())).is_ok()
            );
        }
    }

    /// ADR-0022 decision 3: with the requirement, each credential is a hybrid key, and a
    /// certificate is one a hybrid authority signed.
    #[test]
    fn post_quantum_signatures_need_hybrid_credentials() {
        let pq = Signatures::PostQuantum;
        let hybrid = key(Algorithm::MlDsa44Ed25519);
        let ed = key(Algorithm::Ed25519);
        let good = with_key(&hybrid);
        assert!(require_signatures(pq, &good, None).is_ok());
        assert!(require_signatures(pq, &good, Some(&good)).is_ok());
        let certified = with_certificate(&hybrid, &key(Algorithm::MlDsa44Ed25519));
        assert!(require_signatures(pq, &certified, Some(&certified)).is_ok());

        for (bad, why) in [
            (with_password(), "is a password"),
            (with_key(&ed), "is not an ssh-mldsa44-ed25519 key"),
            (with_key(&key(P256)), "is not an ssh-mldsa44-ed25519 key"),
            (
                with_certificate(&ed, &hybrid),
                "is not an ssh-mldsa44-ed25519 key",
            ),
            (
                with_certificate(&hybrid, &ed),
                "has a certificate signed by a classical authority",
            ),
            (
                with_certificate(&hybrid, &key(P256)),
                "has a certificate signed by a classical authority",
            ),
        ] {
            let e = require_signatures(pq, &bad, None).expect_err(why);
            assert!(
                matches!(e, SshError::SignatureRefused("the run credential", w) if w == why),
                "{e}"
            );
            let e = require_signatures(pq, &good, Some(&bad)).expect_err(why);
            assert!(
                matches!(e, SshError::SignatureRefused("the placement credential", w) if w == why),
                "{e}"
            );
        }
        assert_eq!(
            require_signatures(pq, &with_password(), None)
                .expect_err("refused")
                .to_string(),
            "hybrid post-quantum signatures are required: the run credential is a password"
        );
        // A certificate for another key than the one beside it.
        let text = hybrid.to_openssh(LineEnding::LF).unwrap();
        let other = certificate(&ed, &hybrid).to_openssh().unwrap();
        let mixed = secret(&[
            (KEY_PRIVATE_KEY, text.as_bytes().to_vec()),
            (KEY_CERTIFICATE, other.into_bytes()),
        ]);
        assert!(matches!(
            require_signatures(pq, &mixed, None),
            Err(SshError::SignatureRefused("the run credential", _))
        ));
    }

    /// An RSA-shaped private key: the numbers are made up, so nothing here is a key, but it
    /// reads back as one of type `ssh-rsa`, which is all the refusal looks at.
    fn rsa() -> SshCredentials {
        use russh::keys::ssh_key::Mpint;
        use russh::keys::ssh_key::private::{KeypairData, RsaKeypair, RsaPrivateKey};
        use russh::keys::ssh_key::public::RsaPublicKey;
        let n = |len: usize| Mpint::from_bytes(&vec![0x5a; len]).unwrap();
        let public = RsaPublicKey::new(Mpint::from_bytes(&[1, 0, 1]).unwrap(), n(256));
        let private = RsaPrivateKey::new(n(256), n(128), n(128), n(128));
        let pair = RsaKeypair::new(public.unwrap(), private.unwrap()).unwrap();
        let k = PrivateKey::new(KeypairData::Rsa(pair), "").unwrap();
        assert!(k.algorithm().is_rsa());
        with_key(&k)
    }

    /// ADR-0010 decision 2 stands without the requirement: an RSA key, and the hybrid no
    /// OpenSSH has, are the credential errors they were, before anything is connected to.
    #[test]
    fn a_key_of_a_refused_type_is_a_credential_error_without_the_requirement() {
        let other = with_key(&key(Algorithm::MlDsa87P384));
        assert!(require_signatures(Signatures::Classical, &rsa(), Some(&other)).is_ok());
        let e = credential(&rsa(), "run").err().expect("refused");
        assert_eq!(
            e.to_string(),
            "the run credential cannot be used: RSA keys are refused (ADR-0010)"
        );
        block_on(async {
            let (port, taken) = host(&[&key(Algorithm::Ed25519)]).await;
            for bad in [rsa(), other] {
                let mut s = Ssh::new(
                    "127.0.0.1".into(),
                    port,
                    bad,
                    None,
                    tofu(None, Signatures::Classical),
                    KeyExchange::PostQuantum,
                );
                let e = s.exec(Who::Run, "true", &[], false).await.unwrap_err();
                assert!(matches!(e, SshError::Credential("run", _)), "{e}");
            }
            assert_eq!(taken.load(Ordering::SeqCst), 0, "nothing was connected to");
        });
    }

    /// ADR-0022 decision 3: with the requirement, a key of a refused type is a classical key
    /// like any other: the signature refusal, not a credential error the Job would retry.
    #[test]
    fn a_key_of_a_refused_type_is_a_refused_signature_with_the_requirement() {
        let pq = Signatures::PostQuantum;
        let good = with_key(&key(Algorithm::MlDsa44Ed25519));
        let why = "is not an ssh-mldsa44-ed25519 key";
        for bad in [rsa(), with_key(&key(Algorithm::MlDsa87P384))] {
            let e = require_signatures(pq, &bad, None).expect_err(why);
            assert!(
                matches!(e, SshError::SignatureRefused("the run credential", w) if w == why),
                "{e}"
            );
            let e = require_signatures(pq, &good, Some(&bad)).expect_err(why);
            assert!(
                matches!(e, SshError::SignatureRefused("the placement credential", w) if w == why),
                "{e}"
            );
        }
        assert_eq!(
            require_signatures(pq, &rsa(), None)
                .expect_err("refused")
                .to_string(),
            "hybrid post-quantum signatures are required: the run credential is not an \
             ssh-mldsa44-ed25519 key"
        );
        block_on(async {
            let (port, taken) = host(&[&key(Algorithm::MlDsa44Ed25519)]).await;
            let mut s = Ssh::new(
                "127.0.0.1".into(),
                port,
                rsa(),
                None,
                tofu(None, pq),
                KeyExchange::PostQuantum,
            );
            let e = s.exec(Who::Run, "true", &[], false).await.unwrap_err();
            assert!(s.signature_refused(&e), "{e}");
            assert_eq!(taken.load(Ordering::SeqCst), 0, "nothing was connected to");
        });
    }

    /// A key that cannot be read is the credential error it always was, not this refusal.
    #[test]
    fn an_unreadable_key_is_not_a_refused_signature() {
        let c = secret(&[(KEY_PRIVATE_KEY, b"not-a-real-key".to_vec())]);
        assert!(matches!(
            require_signatures(Signatures::PostQuantum, &c, None),
            Err(SshError::Credential("run", _))
        ));
        assert!(require_signatures(Signatures::Classical, &c, None).is_ok());
    }

    // A loopback host: russh's own server, with the host keys a test gives it. It accepts any
    // public key or certificate, no password, and answers every command with status 0.

    #[derive(Clone)]
    struct Host;

    impl server::Handler for Host {
        type Error = russh::Error;

        #[allow(clippy::unused_async_trait_impl)] // the Handler trait's signature
        async fn auth_publickey(
            &mut self,
            _: &str,
            _: server::VerifiedPublicKey<'_>,
        ) -> Result<server::Auth, russh::Error> {
            Ok(server::Auth::Accept)
        }

        #[allow(clippy::unused_async_trait_impl)] // the Handler trait's signature
        async fn auth_openssh_certificate(
            &mut self,
            _: &str,
            _: &Certificate,
        ) -> Result<server::Auth, russh::Error> {
            Ok(server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _: russh::Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _: &mut server::Session,
        ) -> Result<(), russh::Error> {
            reply.accept().await;
            Ok(())
        }

        #[allow(clippy::unused_async_trait_impl)] // the Handler trait's signature
        async fn exec_request(
            &mut self,
            channel: russh::ChannelId,
            _: &[u8],
            session: &mut server::Session,
        ) -> Result<(), russh::Error> {
            session.channel_success(channel)?;
            session.data(channel, b"ok\n".to_vec())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)
        }
    }

    /// Starts a host with `keys`; returns its port and how many connections it has taken.
    async fn host(keys: &[&PrivateKey]) -> (u16, Arc<AtomicUsize>) {
        host_serving(keys, usize::MAX).await
    }

    /// A host that serves its first `serve` connections and drops every later one at once.
    async fn host_serving(keys: &[&PrivateKey], serve: usize) -> (u16, Arc<AtomicUsize>) {
        let config = Arc::new(server::Config {
            auth_rejection_time: Duration::ZERO,
            auth_rejection_time_initial: Some(Duration::ZERO),
            keys: keys.iter().map(|k| (*k).clone()).collect(),
            ..server::Config::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let taken = Arc::new(AtomicUsize::new(0));
        let count = taken.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                if count.fetch_add(1, Ordering::SeqCst) >= serve {
                    drop(socket);
                    continue;
                }
                let config = config.clone();
                tokio::spawn(async move {
                    if let Ok(running) = server::run_stream(config, socket, Host).await {
                        let _ = running.await;
                    }
                });
            }
        });
        (port, taken)
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn tofu(pinned: Option<&str>, signatures: Signatures) -> Verifier {
        Verifier::new(
            HostKeyPolicy::TrustOnFirstUse,
            pinned,
            None,
            "127.0.0.1",
            22,
            signatures,
        )
    }

    fn ssh(port: u16, run: &PrivateKey, placement: Option<&PrivateKey>, v: Verifier) -> Ssh {
        Ssh::new(
            "127.0.0.1".into(),
            port,
            with_key(run),
            placement.map(with_key),
            v,
            KeyExchange::PostQuantum,
        )
    }

    fn fp(k: &PrivateKey) -> String {
        fingerprint(k.public_key())
    }

    /// ADR-0022 decisions 1, 2 and 5, end to end: a first-use run on a host with both kinds of
    /// key is authenticated by the hybrid, logs in with a hybrid key, and the placement
    /// connection asks for the same algorithm.
    #[test]
    fn first_use_takes_the_hybrid_key_and_hybrid_credentials_log_in() {
        block_on(async {
            let (ed, hybrid) = (key(Algorithm::Ed25519), key(Algorithm::MlDsa44Ed25519));
            let (port, taken) = host(&[&ed, &hybrid]).await;
            let run = key(Algorithm::MlDsa44Ed25519);
            let mut s = ssh(
                port,
                &run,
                Some(&key(Algorithm::Ed25519)),
                tofu(None, Signatures::Classical),
            );
            assert_eq!(s.host_key_algorithm(), None);
            let out = s.exec(Who::Run, "true", &[], false).await.unwrap();
            assert_eq!((out.status, out.stdout.as_slice()), (0, &b"ok\n"[..]));
            assert_eq!(s.host_key_algorithm().as_deref(), Some(HYBRID));
            assert_eq!(s.accepted_host_key(), Some(fp(&hybrid)));
            assert_eq!(s.key_exchange().as_deref(), Some("mlkem768x25519-sha256"));
            assert_eq!(names(&s.offer()), [HYBRID]);
            s.exec(Who::Placement, "true", &[], false).await.unwrap();
            assert_eq!(
                taken.load(Ordering::SeqCst),
                2,
                "one connection per credential"
            );
            s.close().await;
        });
    }

    /// ADR-0022 decision 2: a pin from before the ADR keeps working when the host gains a
    /// hybrid key, in one connection.
    #[test]
    fn a_classical_pin_survives_the_host_gaining_a_hybrid_key() {
        block_on(async {
            let (ed, hybrid) = (key(Algorithm::Ed25519), key(Algorithm::MlDsa44Ed25519));
            let (port, taken) = host(&[&ed, &hybrid]).await;
            let v = tofu(Some(&fp(&ed)), Signatures::Classical);
            let mut s = ssh(port, &key(Algorithm::Ed25519), None, v);
            s.exec(Who::Run, "true", &[], false).await.unwrap();
            assert_eq!(s.host_key_algorithm().as_deref(), Some("ssh-ed25519"));
            assert_eq!(taken.load(Ordering::SeqCst), 1);
            s.close().await;
        });
    }

    /// ADR-0022 decision 2: a pin that is the hybrid key is found by one more connection, on
    /// a host that also has classical keys and on one that has only the hybrid.
    #[test]
    fn a_hybrid_pin_is_found_by_the_second_connection() {
        block_on(async {
            let (ed, hybrid) = (key(Algorithm::Ed25519), key(Algorithm::MlDsa44Ed25519));
            for keys in [&[&ed, &hybrid][..], &[&hybrid]] {
                let (port, taken) = host(keys).await;
                let v = tofu(Some(&fp(&hybrid)), Signatures::Classical);
                let mut s = ssh(port, &key(Algorithm::Ed25519), Some(&ed), v);
                s.exec(Who::Run, "true", &[], false).await.unwrap();
                assert_eq!(s.host_key_algorithm().as_deref(), Some(HYBRID));
                assert_eq!(s.accepted_host_key(), Some(fp(&hybrid)));
                assert_eq!(taken.load(Ordering::SeqCst), 2);
                // The placement connection asks for the hybrid at once.
                s.exec(Who::Placement, "true", &[], false).await.unwrap();
                assert_eq!(taken.load(Ordering::SeqCst), 3);
                s.close().await;
            }
        });
    }

    /// The pin decides both times: a host none of whose keys is the pinned one is the host
    /// key refusal it always was, whether or not it has a hybrid key.
    #[test]
    fn a_pin_that_matches_no_key_is_a_refused_host_key() {
        block_on(async {
            let (ed, hybrid) = (key(Algorithm::Ed25519), key(Algorithm::MlDsa44Ed25519));
            let other = fp(&key(Algorithm::Ed25519));
            for keys in [&[&ed, &hybrid][..], &[&ed], &[&hybrid]] {
                let (port, taken) = host(keys).await;
                let v = tofu(Some(&other), Signatures::Classical);
                let mut s = ssh(port, &key(Algorithm::Ed25519), None, v);
                let e = s.exec(Who::Run, "true", &[], false).await.unwrap_err();
                assert!(matches!(e, SshError::HostKeyRefused), "{e}");
                assert!(s.refused(&e) && !s.signature_refused(&e));
                assert_eq!(s.accepted_host_key(), None);
                assert_eq!(s.host_key_algorithm(), None);
                assert_eq!(
                    taken.load(Ordering::SeqCst),
                    2,
                    "the hybrid was asked for once"
                );
            }
        });
    }

    /// A second connection that fails after the first presented a key that was not the pin
    /// leaves the host key refusal standing: never another error, which the Job would retry.
    #[test]
    fn a_failed_second_connection_does_not_undo_a_refused_host_key() {
        block_on(async {
            let (ed, hybrid) = (key(Algorithm::Ed25519), key(Algorithm::MlDsa44Ed25519));
            let (port, taken) = host_serving(&[&ed, &hybrid], 1).await;
            let v = tofu(Some(&fp(&hybrid)), Signatures::Classical);
            let mut s = ssh(port, &key(Algorithm::Ed25519), None, v);
            let e = s.exec(Who::Run, "true", &[], false).await.unwrap_err();
            assert!(matches!(e, SshError::HostKeyRefused), "{e}");
            assert_eq!(taken.load(Ordering::SeqCst), 2);

            // The first connection found no classical key at all (nothing was refused): the
            // second one's own error is the result, as before.
            let (port, taken) = host_serving(&[&hybrid], 1).await;
            let v = tofu(Some(&fp(&hybrid)), Signatures::Classical);
            let mut s = ssh(port, &key(Algorithm::Ed25519), None, v);
            let e = s.exec(Who::Run, "true", &[], false).await.unwrap_err();
            assert!(!s.refused(&e), "{e}");
            assert!(matches!(e, SshError::Transport(_)), "{e}");
            assert_eq!(taken.load(Ordering::SeqCst), 2);
        });
    }

    /// Once the second connection's hybrid key is accepted, a refused login is a refused
    /// login: on a fresh host that is what sends the run to placement.
    #[test]
    fn a_refused_login_after_the_hybrid_pin_matched_is_not_a_refused_host_key() {
        block_on(async {
            let (ed, hybrid) = (key(Algorithm::Ed25519), key(Algorithm::MlDsa44Ed25519));
            let (port, taken) = host(&[&ed, &hybrid]).await;
            let mut s = Ssh::new(
                "127.0.0.1".into(),
                port,
                with_password(),
                None,
                tofu(Some(&fp(&hybrid)), Signatures::Classical),
                KeyExchange::PostQuantum,
            );
            let e = s.exec(Who::Run, "true", &[], false).await.unwrap_err();
            assert!(s.auth_refused(&e) && !s.refused(&e), "{e}");
            assert_eq!(s.host_key_algorithm().as_deref(), Some(HYBRID));
            assert_eq!(taken.load(Ordering::SeqCst), 2);
        });
    }

    /// The decision itself, for the errors a loopback host cannot be made to produce.
    #[test]
    fn the_second_attempt_keeps_a_refusal_unless_its_key_is_accepted() {
        let errors = || {
            [
                SshError::Timeout("run"),
                SshError::Transport(russh::Error::Disconnect),
                SshError::Transport(no_common(AlgorithmKind::Key)),
                SshError::KeyExchangeRefused,
                SshError::HostKeyRefused,
                SshError::AuthRefused("run"),
            ]
        };
        for e in errors() {
            assert!(matches!(
                second_attempt::<()>(true, false, Err(e)),
                Err(SshError::HostKeyRefused)
            ));
        }
        assert!(matches!(
            second_attempt::<()>(true, true, Err(SshError::AuthRefused("run"))),
            Err(SshError::AuthRefused("run"))
        ));
        assert!(matches!(
            second_attempt::<()>(false, false, Err(SshError::Timeout("run"))),
            Err(SshError::Timeout("run"))
        ));
        assert!(matches!(
            second_attempt::<()>(false, false, Err(SshError::HostKeyRefused)),
            Err(SshError::HostKeyRefused)
        ));
        for (refused, accepted) in [(true, true), (true, false), (false, true)] {
            assert!(second_attempt(refused, accepted, Ok(())).is_ok());
        }
    }

    /// ADR-0022 decision 2: `knownHosts` asks only for the algorithms of its keys, so a
    /// known Ed25519 key is presented by a host that also has a hybrid one; a host that can
    /// present no known key is a refused host key.
    #[test]
    fn known_hosts_asks_for_the_algorithms_it_knows() {
        block_on(async {
            let (ed, hybrid) = (key(Algorithm::Ed25519), key(Algorithm::MlDsa44Ed25519));
            let strict = |known: &PrivateKey, port: u16| {
                let kh = format!(
                    "[127.0.0.1]:{port} {}\n",
                    known.public_key().to_openssh().unwrap()
                );
                Verifier::new(
                    HostKeyPolicy::Strict,
                    None,
                    Some(&kh),
                    "127.0.0.1",
                    port,
                    Signatures::Classical,
                )
            };
            let (port, taken) = host(&[&ed, &hybrid]).await;
            let mut s = ssh(port, &key(P256), None, strict(&ed, port));
            s.exec(Who::Run, "true", &[], false).await.unwrap();
            assert_eq!(s.host_key_algorithm().as_deref(), Some("ssh-ed25519"));
            let mut s = ssh(port, &key(P256), None, strict(&hybrid, port));
            s.exec(Who::Run, "true", &[], false).await.unwrap();
            assert_eq!(s.host_key_algorithm().as_deref(), Some(HYBRID));
            assert_eq!(taken.load(Ordering::SeqCst), 2);

            let (port, taken) = host(&[&hybrid]).await;
            let mut s = ssh(port, &key(P256), None, strict(&ed, port));
            let e = s.exec(Who::Run, "true", &[], false).await.unwrap_err();
            assert!(matches!(e, SshError::HostKeyRefused), "{e}");
            assert_eq!(taken.load(Ordering::SeqCst), 1, "no second connection");
        });
    }

    /// ADR-0022 decision 3, the host's side: only the hybrid is asked for. A host without one
    /// is a refused signature; a pin that names another key is a refused host key.
    #[test]
    fn post_quantum_signatures_need_a_hybrid_host_key() {
        block_on(async {
            let pq = Signatures::PostQuantum;
            let (ed, hybrid) = (key(Algorithm::Ed25519), key(Algorithm::MlDsa44Ed25519));
            let run = key(Algorithm::MlDsa44Ed25519);

            let (port, taken) = host(&[&ed]).await;
            for v in [tofu(None, pq), tofu(Some(&fp(&ed)), pq)] {
                let mut s = ssh(port, &run, None, v);
                let e = s.exec(Who::Run, "true", &[], false).await.unwrap_err();
                assert!(
                    matches!(e, SshError::SignatureRefused("the host", _)),
                    "{e}"
                );
                assert!(s.signature_refused(&e) && !s.refused(&e));
            }
            assert_eq!(taken.load(Ordering::SeqCst), 2, "one connection each");

            let (port, taken) = host(&[&ed, &hybrid]).await;
            let mut s = ssh(port, &run, Some(&run), tofu(None, pq));
            s.exec(Who::Run, "true", &[], false).await.unwrap();
            s.exec(Who::Placement, "true", &[], false).await.unwrap();
            assert_eq!(s.host_key_algorithm().as_deref(), Some(HYBRID));
            s.close().await;
            let mut s = ssh(port, &run, None, tofu(Some(&fp(&hybrid)), pq));
            s.exec(Who::Run, "true", &[], false).await.unwrap();
            assert_eq!(
                taken.load(Ordering::SeqCst),
                3,
                "a hybrid pin needs one connection"
            );
            s.close().await;

            let mut s = ssh(port, &run, None, tofu(Some(&fp(&ed)), pq));
            let e = s.exec(Who::Run, "true", &[], false).await.unwrap_err();
            assert!(matches!(e, SshError::HostKeyRefused), "{e}");
            assert_eq!(taken.load(Ordering::SeqCst), 4, "no second connection");
        });
    }

    /// ADR-0022 decision 3, the credentials' side: refused before anything is connected to,
    /// even by a caller that skipped `require_signatures`.
    #[test]
    fn post_quantum_signatures_refuse_a_classical_credential_before_connecting() {
        block_on(async {
            let pq = Signatures::PostQuantum;
            let hybrid = key(Algorithm::MlDsa44Ed25519);
            let (port, taken) = host(&[&hybrid]).await;
            let ed = key(Algorithm::Ed25519);
            let mut s = ssh(port, &ed, Some(&ed), tofu(None, pq));
            for (who, what) in [
                (Who::Run, "the run credential"),
                (Who::Placement, "the placement credential"),
            ] {
                let e = s.exec(who, "true", &[], false).await.unwrap_err();
                assert!(
                    matches!(e, SshError::SignatureRefused(w, _) if w == what),
                    "{e}"
                );
            }
            let mut s = Ssh::new(
                "127.0.0.1".into(),
                port,
                with_password(),
                None,
                tofu(None, pq),
                KeyExchange::PostQuantum,
            );
            let e = s.exec(Who::Run, "true", &[], false).await.unwrap_err();
            assert!(s.signature_refused(&e), "{e}");
            assert_eq!(taken.load(Ordering::SeqCst), 0, "nothing was connected to");
        });
    }

    /// A classical run key and a certificate still log in, and a password is still refused
    /// by a host that takes none: nothing ADR-0022 touched.
    #[test]
    fn classical_credentials_and_certificates_still_log_in() {
        block_on(async {
            let (ed, hybrid) = (key(Algorithm::Ed25519), key(Algorithm::MlDsa44Ed25519));
            let (port, _) = host(&[&ed]).await;
            let v = || tofu(None, Signatures::Classical);
            for run in [
                with_key(&key(P256)),
                with_certificate(&ed, &key(Algorithm::Ed25519)),
                with_certificate(&hybrid, &hybrid),
            ] {
                let mut s = Ssh::new(
                    "127.0.0.1".into(),
                    port,
                    run,
                    None,
                    v(),
                    KeyExchange::PostQuantum,
                );
                s.exec(Who::Run, "true", &[], false).await.unwrap();
                assert_eq!(s.host_key_algorithm().as_deref(), Some("ssh-ed25519"));
                s.close().await;
            }
            let mut s = Ssh::new(
                "127.0.0.1".into(),
                port,
                with_password(),
                None,
                v(),
                KeyExchange::PostQuantum,
            );
            let e = s.exec(Who::Run, "true", &[], false).await.unwrap_err();
            assert!(s.auth_refused(&e), "{e}");
        });
    }
}
