// Copyright (c) 2026 Erick Bourgeois, faubourg
// SPDX-License-Identifier: Apache-2.0

//! Which host keys a run accepts (ADR-0010 decision 4). Called from russh's
//! `check_server_key`, which runs before any authentication is sent.
//!
//! - A run credential with `knownHosts` is `Strict`, whatever the Host's policy says
//!   (ADR-0008 decision 5): the key must be on a line naming the address.
//! - `Strict` with no `knownHosts` accepts nothing.
//! - `TrustOnFirstUse` with a pinned fingerprint accepts only that key; with none, the first.
//! - Every connection of one run must see the key the first one saw.
//! - RSA keys are refused (ADR-0010 decision 2), and so is every type outside
//!   [`HOST_KEYS`](crate::ssh::HOST_KEYS).
//!
//! The same pin decides which host key algorithms a connection offers (ADR-0022 decision 2),
//! in [`Verifier::offer`] and [`Verifier::second_offer`]: the hybrid `ssh-mldsa44-ed25519`
//! wherever no pin forbids it, and nothing else when the Host requires it (decision 3).

use faubourg_api::host::{HostKeyPolicy, Signatures};
use russh::keys::{Algorithm, HashAlg, PublicKey, ssh_key::public::KeyData};

use crate::ssh::{HOST_KEY_HYBRID, HOST_KEYS, HOST_KEYS_CLASSICAL};

/// How keys are judged.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Mode {
    /// Only these keys, from `knownHosts`. Empty accepts nothing.
    Strict(Vec<KeyData>),
    /// Only the key with this fingerprint.
    Pinned(String),
    /// The first key seen.
    FirstUse,
}

/// The host-key decision for one run.
#[derive(Clone, Debug)]
pub struct Verifier {
    mode: Mode,
    signatures: Signatures,
    seen: Option<KeyData>,
}

impl Verifier {
    /// The verifier for a run: `known_hosts` is the run credential's, if it has one, and
    /// `signatures` is what the Host requires of the host's key (ADR-0022 decision 3).
    pub fn new(
        policy: HostKeyPolicy,
        accepted: Option<&str>,
        known_hosts: Option<&str>,
        address: &str,
        port: u16,
        signatures: Signatures,
    ) -> Self {
        let mode = match (known_hosts, policy, accepted) {
            (Some(kh), _, _) => Mode::Strict(keys_for(kh, address, port)),
            (None, HostKeyPolicy::Strict, _) => Mode::Strict(Vec::new()),
            (None, HostKeyPolicy::TrustOnFirstUse, Some(fp)) => Mode::Pinned(fp.to_string()),
            (None, HostKeyPolicy::TrustOnFirstUse, None) => Mode::FirstUse,
        };
        Self {
            mode,
            signatures,
            seen: None,
        }
    }

    /// What the Host requires of signatures; the credentials are held to the same.
    pub fn signatures(&self) -> Signatures {
        self.signatures
    }

    /// The host key algorithms the next connection offers, in order (ADR-0022 decision 2).
    ///
    /// - Once a key is accepted: only its algorithm.
    /// - `PostQuantum`: only the hybrid, whatever is pinned.
    /// - `knownHosts`: the algorithms of the keys known for the host, the hybrid first; all of
    ///   [`HOST_KEYS`] when none is usable, so the refusal is the one it always was.
    /// - First use: all of [`HOST_KEYS`], the hybrid first.
    /// - A pinned fingerprint: the classical ones. The fingerprint does not say which
    ///   algorithm it is, and every pin from before ADR-0022 is classical; see
    ///   [`Verifier::second_offer`].
    pub fn offer(&self) -> Vec<Algorithm> {
        if let Some(seen) = &self.seen {
            return vec![seen.algorithm()];
        }
        if self.signatures == Signatures::PostQuantum {
            return HOST_KEY_HYBRID.to_vec();
        }
        match &self.mode {
            Mode::Strict(allowed) => {
                let known: Vec<Algorithm> = HOST_KEYS
                    .iter()
                    .filter(|a| allowed.iter().any(|k| k.algorithm() == **a))
                    .cloned()
                    .collect();
                if known.is_empty() {
                    HOST_KEYS.to_vec()
                } else {
                    known
                }
            }
            Mode::Pinned(_) => HOST_KEYS_CLASSICAL.to_vec(),
            Mode::FirstUse => HOST_KEYS.to_vec(),
        }
    }

    /// What one more connection offers after [`Verifier::offer`] found no key the pin accepts:
    /// only the hybrid, and only for a pinned fingerprint, which may be the host's hybrid key.
    /// `None` everywhere else: the first offer was already everything the pin allows.
    pub fn second_offer(&self) -> Option<Vec<Algorithm>> {
        match (&self.mode, self.signatures, &self.seen) {
            (Mode::Pinned(_), Signatures::Classical, None) => Some(HOST_KEY_HYBRID.to_vec()),
            _ => None,
        }
    }

    /// True when the run may authenticate to a server presenting `key`. The first accepted
    /// key is remembered, and every later connection must present the same one.
    pub fn check(&mut self, key: &PublicKey) -> bool {
        let algorithm = key.algorithm();
        // Nothing outside the written-out list, whatever was negotiated: no RSA, and not the
        // hybrid russh also implements but no OpenSSH has (ADR-0022 decision 1).
        if !HOST_KEYS.contains(&algorithm) {
            return false;
        }
        if self.signatures == Signatures::PostQuantum && algorithm != Algorithm::MlDsa44Ed25519 {
            return false;
        }
        let data = key.key_data();
        if let Some(seen) = &self.seen {
            return seen == data;
        }
        let ok = match &self.mode {
            Mode::Strict(allowed) => allowed.iter().any(|k| k == data),
            Mode::Pinned(fp) => fingerprint(key) == *fp,
            Mode::FirstUse => true,
        };
        if ok {
            self.seen = Some(data.clone());
        }
        ok
    }

    /// The accepted key's algorithm, as SSH names it (`ssh-mldsa44-ed25519`), once one was
    /// accepted (ADR-0022 decision 5).
    pub fn accepted_algorithm(&self) -> Option<String> {
        self.seen
            .as_ref()
            .map(|d| d.algorithm().as_str().to_string())
    }

    /// The accepted key's fingerprint, once one was accepted.
    pub fn accepted(&self) -> Option<String> {
        self.seen.as_ref().map(|d| {
            PublicKey::from(d.clone())
                .fingerprint(HashAlg::Sha256)
                .to_string()
        })
    }
}

/// A key's OpenSSH SHA256 fingerprint, `SHA256:<base64>`.
pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// The keys `known_hosts` lists for `address` on `port`, minus any marked `@revoked`.
///
/// A line applies when one of its comma-separated host patterns is exactly `address` (port 22
/// only, as OpenSSH writes it) or `[address]:port`, and no negated pattern (`!p`) names it.
/// Hashed (`|1|`) and wildcard patterns are not read, so they never match: fail closed.
/// `@cert-authority` lines are ignored: host certificates are refused (ADR-0010 decision 2).
pub fn keys_for(known_hosts: &str, address: &str, port: u16) -> Vec<KeyData> {
    let wanted = if port == 22 {
        vec![address.to_string(), format!("[{address}]:22")]
    } else {
        vec![format!("[{address}]:{port}")]
    };
    let mut keys = Vec::new();
    let mut revoked = Vec::new();
    for line in known_hosts.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(mut first) = fields.next() else {
            continue;
        };
        let marker = first.strip_prefix('@').map(str::to_string);
        if marker.is_some() {
            let Some(next) = fields.next() else { continue };
            first = next;
        }
        let (Some(kind), Some(blob)) = (fields.next(), fields.next()) else {
            continue;
        };
        let mut named = false;
        let mut negated = false;
        for pattern in first.split(',') {
            if let Some(p) = pattern.strip_prefix('!') {
                negated |= wanted.iter().any(|n| n == p);
            } else {
                named |= wanted.iter().any(|n| n == pattern);
            }
        }
        if !named || negated {
            continue;
        }
        let Ok(key) = PublicKey::from_openssh(&format!("{kind} {blob}")) else {
            continue;
        };
        match marker.as_deref() {
            None => keys.push(key.key_data().clone()),
            Some("revoked") => revoked.push(key.key_data().clone()),
            Some(_) => {}
        }
    }
    keys.retain(|k| !revoked.contains(k));
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    const K1: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBF5qrTV0h+/FpWXMyEC6c4zU3AMcBQ729sJC+0QsZkq";
    const K1_FP: &str = "SHA256:w/MKP5qmOhlfmXHftrq9Q2lgVxsxOdNJo9vPBW8Li+E";
    const K2: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFs1C9ubBvNhN5ZFJcAG4eBv3U0FoXYZVovlLJGNfjFj";
    const K3: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBOjQIUEfNSIydd9FWGwZLJ9tpvGdWJ+n0IMV+atDxYvLhIeoiJQtfixga9I/fASJcYzUbRUIeoShg0enf8AQRDk=";
    const RSA: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDWhcks5MwdZlWU7uKDC59ljn0by6rVa/RucMFtdqWD0kg0Wci5T48khxZv0wH2eaBeTkBEKA9NGcd3eTmCni1pdFh/cu1dk3KSyPxRLPm3+YBhz0/Ho/4waVYRBZZb3nIWGa1CSGXT63d2Q9txkxAfuHq3IEroxa257rQGKhrjoSR65IKqRQrdUvxbUOfHMq5cYOpGLwf7LmXr56ZtXLAe8lx4fXnrWCYJzfkvzfl6fwpXDRqD1W63gVPkmG/jzlfoiIHkMzl/Tou/dovOnsrn9qi+9fzxn4Zjpp+cfQmT34Cq62dSxXO1RViYOhR1rCVAver/hARlcSCWuiTqmRLZ";
    const HOST: &str = "hv01.home.example";

    fn key(s: &str) -> PublicKey {
        PublicKey::from_openssh(s).unwrap()
    }

    fn tofu(pinned: Option<&str>, kh: Option<&str>, signatures: Signatures) -> Verifier {
        Verifier::new(
            HostKeyPolicy::TrustOnFirstUse,
            pinned,
            kh,
            HOST,
            22,
            signatures,
        )
    }

    /// A hybrid key made for this test: nothing private is committed.
    fn hybrid() -> PublicKey {
        hybrid_like(Algorithm::MlDsa44Ed25519)
    }

    fn hybrid_like(algorithm: Algorithm) -> PublicKey {
        russh::keys::PrivateKey::random(&mut russh::keys::key::safe_rng(), algorithm)
            .unwrap()
            .public_key()
            .clone()
    }

    fn line(key: &PublicKey) -> String {
        key.to_openssh().unwrap()
    }

    fn names(list: &[Algorithm]) -> Vec<&str> {
        list.iter().map(Algorithm::as_str).collect()
    }

    const ALL: [&str; 5] = [
        "ssh-mldsa44-ed25519",
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
    ];

    /// ADR-0022 decision 1: the hybrid is a host key like the others, in every mode.
    #[test]
    fn a_hybrid_host_key_is_accepted_and_named() {
        let h = hybrid();
        let kh = format!("{HOST} {}\n", line(&h));
        let mut v = strict(&kh, 22);
        assert!(!v.check(&key(K1)));
        assert!(v.check(&h));
        assert_eq!(
            v.accepted_algorithm().as_deref(),
            Some("ssh-mldsa44-ed25519")
        );
        assert_eq!(v.accepted(), Some(fingerprint(&h)));

        let mut v = tofu(None, None, Signatures::Classical);
        assert_eq!(v.accepted_algorithm(), None);
        assert!(v.check(&h));
        let mut v = tofu(Some(&fingerprint(&h)), None, Signatures::Classical);
        assert!(!v.check(&key(K1)), "the pin decides");
        assert!(v.check(&h));
        let mut v = tofu(None, None, Signatures::Classical);
        assert!(v.check(&key(K3)));
        assert_eq!(
            v.accepted_algorithm().as_deref(),
            Some("ecdsa-sha2-nistp256")
        );
    }

    /// ADR-0022 decision 1: russh implements `ssh-mldsa87-p384` too; no OpenSSH has it, so it
    /// is refused even on first use.
    #[test]
    fn the_other_hybrid_is_refused() {
        let other = hybrid_like(Algorithm::MlDsa87P384);
        assert!(!tofu(None, None, Signatures::Classical).check(&other));
        let kh = format!("{HOST} {}\n", line(&other));
        assert!(!strict(&kh, 22).check(&other));
        assert_eq!(
            names(&strict(&kh, 22).offer()),
            ALL,
            "not a usable known key"
        );
    }

    /// ADR-0022 decision 2: with `knownHosts`, only the algorithms of the known keys.
    #[test]
    fn known_hosts_offers_the_algorithms_of_its_keys_hybrid_first() {
        let h = hybrid();
        let kh = format!("{HOST} {K1}\n{HOST} {K3}\nhv02.home.example {}\n", line(&h));
        assert_eq!(
            names(&strict(&kh, 22).offer()),
            ["ssh-ed25519", "ecdsa-sha2-nistp256"],
            "another host's hybrid key does not count"
        );
        let kh = format!("{HOST} {K1}\n{HOST} {}\n", line(&h));
        assert_eq!(
            names(&strict(&kh, 22).offer()),
            ["ssh-mldsa44-ed25519", "ssh-ed25519"]
        );
        assert_eq!(strict(&kh, 22).second_offer(), None);
        // knownHosts wins over the policy and over a pinned fingerprint.
        let v = tofu(Some(K1_FP), Some(&kh), Signatures::Classical);
        assert_eq!(names(&v.offer()), ["ssh-mldsa44-ed25519", "ssh-ed25519"]);
        assert_eq!(v.second_offer(), None);
    }

    /// With no usable known key the whole list is offered, so the host presents a key and the
    /// refusal is the host key refusal it was before ADR-0022.
    #[test]
    fn strict_with_no_usable_key_offers_everything() {
        for kh in [
            String::new(),
            format!("hv02.home.example {K1}\n"),
            format!("{HOST} {RSA}\n"),
        ] {
            assert_eq!(names(&strict(&kh, 22).offer()), ALL, "{kh}");
        }
        let v = Verifier::new(
            HostKeyPolicy::Strict,
            None,
            None,
            HOST,
            22,
            Signatures::Classical,
        );
        assert_eq!(names(&v.offer()), ALL);
        assert_eq!(v.second_offer(), None);
    }

    /// ADR-0022 decision 2: a first-use Host on a host with a hybrid key is pinned by it.
    #[test]
    fn first_use_offers_the_hybrid_first() {
        let v = tofu(None, None, Signatures::Classical);
        assert_eq!(names(&v.offer()), ALL);
        assert_eq!(v.second_offer(), None);
    }

    /// ADR-0022 decision 2: a pin from before the ADR is classical and must keep working the
    /// day the host gains a hybrid key; a pin that is the hybrid key gets one more connection.
    #[test]
    fn a_pinned_fingerprint_offers_classical_then_only_the_hybrid() {
        let h = hybrid();
        let mut v = tofu(Some(&fingerprint(&h)), None, Signatures::Classical);
        assert_eq!(names(&v.offer()), &ALL[1..]);
        assert_eq!(
            v.second_offer().as_deref().map(names),
            Some(vec!["ssh-mldsa44-ed25519"])
        );
        // First connection: the host presents its Ed25519 key, which is not the pin.
        assert!(!v.check(&key(K1)));
        assert_eq!(v.accepted(), None, "a refused key is not remembered");
        assert!(v.second_offer().is_some());
        // Second connection: the hybrid key is the pin.
        assert!(v.check(&h));
        assert_eq!(v.accepted(), Some(fingerprint(&h)));
        assert_eq!(
            v.second_offer(),
            None,
            "nothing more once a key is accepted"
        );
        // Neither key is the pin: refused both times.
        let mut v = tofu(Some(K1_FP), None, Signatures::Classical);
        assert!(!v.check(&key(K2)));
        assert!(!v.check(&h));
        assert_eq!(v.accepted(), None);
    }

    /// ADR-0022 decision 2: the placement connection asks for the key the run connection saw.
    #[test]
    fn once_a_key_is_accepted_only_its_algorithm_is_offered() {
        let h = hybrid();
        let mut v = tofu(None, None, Signatures::Classical);
        assert!(v.check(&h));
        assert_eq!(names(&v.offer()), ["ssh-mldsa44-ed25519"]);
        let mut v = tofu(Some(K1_FP), None, Signatures::Classical);
        assert!(v.check(&key(K1)));
        assert_eq!(names(&v.offer()), ["ssh-ed25519"]);
        assert_eq!(v.second_offer(), None);
        let kh = format!("{HOST} {K1}\n{HOST} {K3}\n");
        let mut v = strict(&kh, 22);
        assert!(v.check(&key(K3)));
        assert_eq!(names(&v.offer()), ["ecdsa-sha2-nistp256"]);
    }

    /// ADR-0022 decision 3: with `PostQuantum` only the hybrid is offered, in every mode, and
    /// there is no second connection.
    #[test]
    fn post_quantum_offers_only_the_hybrid_in_every_mode() {
        let h = hybrid();
        let kh = format!("{HOST} {K1}\n");
        let pq = Signatures::PostQuantum;
        for v in [
            tofu(None, None, pq),
            tofu(Some(K1_FP), None, pq),
            tofu(Some(&fingerprint(&h)), None, pq),
            tofu(None, Some(&kh), pq),
            Verifier::new(HostKeyPolicy::Strict, None, None, HOST, 22, pq),
        ] {
            assert_eq!(v.signatures(), pq);
            assert_eq!(names(&v.offer()), ["ssh-mldsa44-ed25519"]);
            assert_eq!(v.second_offer(), None);
        }
    }

    /// ADR-0022 decision 3: a pin still decides, and a classical key is never accepted.
    #[test]
    fn post_quantum_refuses_a_classical_key_and_a_hybrid_key_that_is_not_the_pin() {
        let h = hybrid();
        let pq = Signatures::PostQuantum;
        assert!(!tofu(None, None, pq).check(&key(K1)));
        assert!(!tofu(Some(K1_FP), None, pq).check(&key(K1)), "even pinned");
        assert!(
            !tofu(Some(K1_FP), None, pq).check(&h),
            "the pin names another key"
        );
        let kh = format!("{HOST} {K1}\n");
        assert!(!tofu(None, Some(&kh), pq).check(&h));
        assert!(!tofu(None, Some(&kh), pq).check(&key(K1)));
        assert!(tofu(None, None, pq).check(&h));
        assert!(tofu(Some(&fingerprint(&h)), None, pq).check(&h));
        let kh = format!("{HOST} {}\n", line(&h));
        assert!(tofu(None, Some(&kh), pq).check(&h));
    }

    fn strict(kh: &str, port: u16) -> Verifier {
        Verifier::new(
            HostKeyPolicy::Strict,
            None,
            Some(kh),
            HOST,
            port,
            Signatures::Classical,
        )
    }

    #[test]
    fn known_hosts_pins_the_host() {
        let kh = format!("{HOST} {K1}\nhv02.home.example {K2}\n");
        let mut v = strict(&kh, 22);
        assert!(!strict(&kh, 22).check(&key(K2)), "another host's key");
        assert!(v.check(&key(K1)));
        assert_eq!(v.accepted().as_deref(), Some(K1_FP));
    }

    #[test]
    fn known_hosts_overrides_trust_on_first_use() {
        let kh = format!("{HOST} {K1}\n");
        let mut v = tofu(None, Some(&kh), Signatures::Classical);
        assert!(!v.check(&key(K2)));
    }

    #[test]
    fn strict_without_known_hosts_accepts_nothing() {
        let mut v = Verifier::new(
            HostKeyPolicy::Strict,
            None,
            None,
            HOST,
            22,
            Signatures::Classical,
        );
        assert!(!v.check(&key(K1)));
        assert_eq!(v.accepted(), None);
    }

    #[test]
    fn first_use_accepts_the_first_key_then_only_it() {
        let mut v = tofu(None, None, Signatures::Classical);
        assert!(v.check(&key(K3)));
        assert!(v.check(&key(K3)));
        assert!(
            !v.check(&key(K1)),
            "the placement connection saw another key"
        );
    }

    #[test]
    fn a_pinned_fingerprint_accepts_only_its_key() {
        let mut v = tofu(Some(K1_FP), None, Signatures::Classical);
        assert!(!v.clone().check(&key(K2)));
        assert!(v.check(&key(K1)));
    }

    #[test]
    fn rsa_is_refused_even_when_pinned() {
        let kh = format!("{HOST} {RSA}\n");
        assert!(!strict(&kh, 22).check(&key(RSA)));
        let mut v = tofu(None, None, Signatures::Classical);
        assert!(!v.check(&key(RSA)));
    }

    #[test]
    fn a_non_default_port_needs_the_bracketed_form() {
        let plain = format!("{HOST} {K1}\n");
        assert!(!strict(&plain, 2222).check(&key(K1)));
        let bracketed = format!("[{HOST}]:2222 {K1}\n");
        assert!(strict(&bracketed, 2222).check(&key(K1)));
        assert!(!strict(&bracketed, 22).check(&key(K1)));
    }

    #[test]
    fn hashed_wildcard_and_negated_patterns_never_match() {
        for kh in [
            format!("|1|aGFzaA==|aGFzaA== {K1}"),
            format!("*.home.example {K1}"),
            format!("hv0?.home.example {K1}"),
            format!("{HOST},!{HOST} {K1}"),
        ] {
            assert!(!strict(&kh, 22).check(&key(K1)), "{kh}");
        }
    }

    #[test]
    fn a_revoked_key_is_refused_and_markers_are_read() {
        let kh = format!("{HOST} {K1}\n@revoked {HOST} {K1}\n@cert-authority {HOST} {K2}\n");
        assert_eq!(keys_for(&kh, HOST, 22), Vec::new());
        assert!(!strict(&kh, 22).check(&key(K2)));
    }

    #[test]
    fn several_keys_for_one_host_and_comments_are_read() {
        let kh = format!("# rotated in 2026\n{HOST},192.0.2.10 {K1} old\n\n{HOST} {K3} new\n");
        assert_eq!(keys_for(&kh, HOST, 22).len(), 2);
        assert!(strict(&kh, 22).check(&key(K3)));
    }

    #[test]
    fn garbage_lines_are_skipped() {
        let kh = format!("{HOST}\n{HOST} ssh-ed25519\n{HOST} ssh-ed25519 !!!\n{HOST} {K1}\n");
        assert_eq!(keys_for(&kh, HOST, 22).len(), 1);
    }
}
