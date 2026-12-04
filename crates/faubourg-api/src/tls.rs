// Copyright (c) 2026 Erick Bourgeois, faubourg
// SPDX-License-Identifier: Apache-2.0

//! What faubourg offers the Kubernetes API server in a TLS handshake (ADR-0020 decision 6):
//! the hybrid `X25519MLKEM768` key exchange and nothing else, with 256-bit TLS 1.3 cipher
//! suites. The controller and the bootstrap both install it before they build a client, so
//! the two cannot disagree and a kube or rustls bump cannot widen it.
//!
//! The key exchange is a hybrid: ML-KEM-768 with X25519. The server's certificate chain is
//! still classical (ADR-0020 decision 8).

use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{NamedGroup, SupportedCipherSuite};

/// The one key exchange group offered.
pub const KEY_EXCHANGE: NamedGroup = NamedGroup::X25519MLKEM768;

/// The groups offered, written out and not inherited from rustls.
static KX_GROUPS: &[&dyn SupportedKxGroup] = &[kx_group::X25519MLKEM768];

/// The cipher suites offered: TLS 1.3 only, 256-bit only.
static CIPHER_SUITES: &[SupportedCipherSuite] = &[
    cipher_suite::TLS13_AES_256_GCM_SHA384,
    cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// Another rustls provider was installed in this process before faubourg's.
#[derive(Debug, thiserror::Error)]
#[error("a TLS provider is already installed; refusing to run with one faubourg did not choose")]
pub struct AlreadyInstalled;

/// The rustls provider faubourg uses: aws-lc-rs, offering only [`KEY_EXCHANGE`] and the
/// 256-bit TLS 1.3 suites. A server that shares neither fails the handshake.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: KX_GROUPS.to_vec(),
        cipher_suites: CIPHER_SUITES.to_vec(),
        ..default_provider()
    }
}

/// Makes [`provider`] the process default, which is what kube builds its client from. Call it
/// once, before any client is built. Fails closed when something else got there first.
pub fn install() -> Result<(), AlreadyInstalled> {
    provider().install_default().map_err(|_| AlreadyInstalled)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

    use super::*;

    #[test]
    fn only_the_hybrid_exchange_is_offered() {
        let names: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, [NamedGroup::X25519MLKEM768]);
        assert_eq!(names, [KEY_EXCHANGE]);
    }

    #[test]
    fn only_256_bit_tls13_suites_are_offered() {
        let p = provider();
        assert_eq!(p.cipher_suites.len(), 2);
        for s in &p.cipher_suites {
            assert!(s.tls13().is_some(), "{:?} is not TLS 1.3", s.suite());
            let name = format!("{:?}", s.suite());
            assert!(
                name.contains("AES_256") || name.contains("CHACHA20"),
                "{name} is not a 256-bit suite"
            );
        }
    }

    /// A self-signed certificate for `localhost`, and its key.
    fn identity() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let id = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(id.signing_key.serialize_der());
        (id.cert.der().clone(), PrivateKeyDer::Pkcs8(key))
    }

    /// The client kube would build: faubourg's provider, the default protocol versions.
    fn client(root: &CertificateDer<'static>) -> ClientConnection {
        let mut roots = RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        let cfg = ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap()
    }

    /// Runs a handshake in memory against a server built from `server_provider`. On success,
    /// the group the client negotiated.
    fn handshake(server_provider: CryptoProvider) -> Result<NamedGroup, rustls::Error> {
        let (cert, key) = identity();
        let cfg = ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let mut server = ServerConnection::new(Arc::new(cfg)).unwrap();
        let mut client = client(&cert);
        for _ in 0..16 {
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            if !wire.is_empty() {
                server.read_tls(&mut wire.as_slice()).unwrap();
                server.process_new_packets()?;
            }
            let mut wire = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
            if !wire.is_empty() {
                client.read_tls(&mut wire.as_slice()).unwrap();
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(client.negotiated_key_exchange_group().unwrap().name());
            }
        }
        panic!("the handshake did not finish");
    }

    #[test]
    fn a_server_with_the_hybrid_exchange_negotiates_it() {
        assert_eq!(handshake(default_provider()).unwrap(), KEY_EXCHANGE);
    }

    #[test]
    fn a_server_with_only_classical_exchanges_is_refused() {
        let classical = CryptoProvider {
            kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
            ..default_provider()
        };
        assert!(handshake(classical).is_err());
    }

    #[test]
    fn a_server_with_only_aes_128_is_refused() {
        let weak = CryptoProvider {
            cipher_suites: vec![cipher_suite::TLS13_AES_128_GCM_SHA256],
            ..default_provider()
        };
        assert!(handshake(weak).is_err());
    }

    #[test]
    fn a_tls12_server_is_refused() {
        let cfg_provider = Arc::new(default_provider());
        let (cert, key) = identity();
        let cfg = ServerConfig::builder_with_provider(cfg_provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let mut server = ServerConnection::new(Arc::new(cfg)).unwrap();
        let mut client = client(&cert);
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        server.read_tls(&mut wire.as_slice()).unwrap();
        assert!(server.process_new_packets().is_err());
    }
}
