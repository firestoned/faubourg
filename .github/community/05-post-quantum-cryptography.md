<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 05: Post-quantum cryptography

Brings faubourg in line with `.claude/rules/post-quantum-cryptography.md`: post-quantum key
establishment on every channel faubourg opens, refused instead of downgraded; post-quantum
signatures where the protocol has them; a recorded exception everywhere else. ADD cycle per
item.

**Status: not started.** Audit done 2026-12-03 against v0.1.8 (ADR-0001 … ADR-0019); the rule
is written; no ADR yet.

## Audit: where faubourg stands (2026-12-03)

faubourg is not post-quantum today. One channel can negotiate a hybrid exchange but does not
require it, one cannot, and every signature is classical.

| # | Surface | Today | Post-quantum? | Who can change it |
| --- | --- | --- | --- | --- |
| 1 | SSH key exchange, bootstrap Job to host sshd (TB-3) | russh 0.65.2 defaults (`client::Config::default()` in `crates/faubourg-bootstrap/src/ssh.rs`): offers `mlkem768x25519-sha256` first, then `curve25519-sha256` and finite-field Diffie-Hellman | **Partly.** Hybrid when the host's OpenSSH offers it (9.9 and later); an older or reconfigured sshd gets a classical exchange, with no refusal and no log line saying which was negotiated | faubourg (phase B) |
| 2 | SSH ciphers and MACs (TB-3) | russh defaults: ChaCha20-Poly1305, AES-256-GCM, AES-256-CTR, then AES-192-CTR and AES-128-CTR; HMAC-SHA-2 only | **Partly.** AES-128 and AES-192 are still offered | faubourg (phase B) |
| 3 | SSH client authentication (TB-3) | Ed25519 or ECDSA keys and certificates, or a password; RSA refused (ADR-0010 decision 2) | **No.** Classical signatures | Blocked: OpenSSH has no post-quantum signature key type (10.0 lists none) |
| 4 | SSH host keys (TB-3) | Ed25519 or ECDSA, pinned by `knownHosts` or a first-use fingerprint (SHA-256) | **No.** Classical signatures | Blocked: as row 3 |
| 5 | TLS key exchange, controller and bootstrap pod to the Kubernetes API (TB-1, TB-6) | kube 5.2 on rustls 0.23 with the `ring` provider | **No.** rustls offers `X25519MLKEM768` only with the `aws-lc-rs` provider; with `ring` every exchange is X25519 or ECDHE | faubourg (phase C); the API server must offer it too (Go 1.24 and later does by default) |
| 6 | TLS authentication to the Kubernetes API (TB-1, TB-6) | the cluster CA's X.509 chain; ServiceAccount tokens signed by the API server | **No.** Classical signatures | Blocked: Kubernetes issues no ML-DSA certificates or tokens |
| 7 | The CA a host trusts for the API server (ADR-0016) | an operator-supplied PEM bundle, pinned by SHA-256 | Pin: yes. The certificates in it: **no** | The operator; blocked as row 6 |
| 8 | The host provider's connection to the API server, from the kubeconfig the bootstrap writes (ADR-0011) | banlieue's client | **Unknown**: to verify | banlieue (phase E) |
| 9 | banlieue's libvirt provider to libvirtd on 16514 (TB-8) | mutual TLS; `examples/host/install-libvirt.sh` sets no `tls_priority` | **Unknown**: depends on both ends' GnuTLS; to verify | banlieue, and faubourg's example script (phase E) |
| 10 | Install script to the artifact repository (TB-4) | `curl --proto '=https' --tlsv1.2` in `examples/host/install.sh` | **Unknown**: depends on the host's curl and TLS library, and the repository | faubourg's example script (phase E) |
| 11 | Image and release signing (TB-7, ADR-0012) | Cosign keyless: ECDSA P-256, Fulcio certificates, Rekor; GitHub build attestations | **No.** Classical signatures | Blocked: Sigstore and GitHub |
| 12 | Content pins: image digests, script and CA pins, the bootstrap-inputs hash (ADR-0009, ADR-0012, ADR-0013, ADR-0016) | SHA-256 | **Yes.** | none needed |
| 13 | Encrypted private keys in a credential Secret | OpenSSH format: bcrypt-pbkdf and AES-256-CTR | **Yes** (symmetric) | none needed |

What a recorded session exposes today, on a classical exchange: a `password` credential (long
lived), the provider's ServiceAccount token on the script's stdin (at most 24 hours,
ADR-0011), the install script, and everything the controller reads and writes through the API.
That is why key exchange (rows 1 and 5) is first. A forged signature (rows 3, 4, 6, 7, 11)
needs a quantum computer at the time of the connection, not after it, and has no fix faubourg
can ship today.

## Open questions

- [ ] **Hosts without `mlkem768x25519-sha256`.** OpenSSH before 9.9 (Debian 12 ships 9.2) has
      only `sntrup761x25519-sha512`, which russh does not implement. Refuse them outright, or
      allow an explicit per-Host classical exchange that sets a condition, the way a password
      sets `WeakCredential`? Proposed: an explicit opt-out with a condition, decided in the ADR.
- [ ] **`ring` or `aws-lc-rs`.** ADR-0010 and the threat model (§7) chose `ring` and say
      `aws-lc-rs` is not in the tree. Row 5 needs `aws-lc-rs` for kube's rustls. That brings a C
      and assembly library into two static `scratch` images: build toolchain, licences against
      the `cargo deny` allowlist, and the musl build all need checking. Does russh move to it
      too, so the tree has one backend, or stay on `ring`?
- [ ] **Require or prefer on TLS.** Preferring `X25519MLKEM768` is a feature flag. Refusing a
      classical group means building the rustls `ClientConfig` ourselves and handing it to
      kube, and it sets a minimum Kubernetes version. Is that minimum acceptable, and what is it?
- [ ] **Pure ML-KEM or hybrid only.** The rule allows both; the ADR picks what faubourg offers.
      Proposed: hybrid only, until a pure exchange is standard in both OpenSSH and TLS.

## Work

### A. Architecture

- [ ] ADR-0020: faubourg's post-quantum policy. Hybrid ML-KEM key exchange required on SSH and
      on TLS to the API server; the downgrade answer; the crypto backend; the exception
      register for signatures; amendment notes on ADR-0006, ADR-0010 and ADR-0012
- [ ] CALM: the key exchange each relationship requires, on the bootstrap-to-host and the
      controller-to-API relationships; `make calm-validate`, `make calm-diagrams`
- [ ] `CONTRIBUTING.md` and `docs/development.md` point at the rule

### B. SSH: require the hybrid exchange (rows 1 and 2)

- [ ] Failing tests first: a unit test that the client's `Preferred` lists only
      `mlkem768x25519-sha256` (and the extension markers) for key exchange, and only 256-bit
      ciphers; `bootstrap-test` cases against an sshd restricted to `curve25519-sha256`
      (refused, nothing authenticated) and to `aes128-ctr` (refused)
- [ ] An explicit `Preferred` in `ssh.rs` instead of russh's default, so a russh bump cannot
      widen what is offered
- [ ] A refused exchange is its own outcome: an exit code and a Host reason (as 65 is
      `HostKeyRefused`), failing the Job at once; logged with the Host name, never a command line
- [ ] The opt-out, if ADR-0020 allows one: a field on `spec.ssh`, a condition, an admission
      rule, `make crds`, `vap-test`
- [ ] The negotiated key exchange in the bootstrap's log line and termination message, so a
      run says what it got
- [ ] Docs: `docs/guides/preparing-a-host.md` and `docs/guides/ssh-credentials.md` state the
      minimum OpenSSH; `test/sshd/Containerfile` on a base that has it
- [ ] Live: one host bootstrapped with the exchange required

### C. TLS to the Kubernetes API (row 5)

- [ ] Spike on the build host: both images built static with the chosen backend, `cargo deny
      check` green, image size and build time noted
- [ ] Failing test first: the client's TLS configuration offers `X25519MLKEM768` first (and,
      if ADR-0020 requires it, nothing classical)
- [ ] kube's feature moved off `ring`; `deny.toml` and the comment on the russh pin in
      `Cargo.toml` updated; the single-backend question applied to russh
- [ ] `controller-test` and `e2e-test` on a kind node image whose API server offers the group;
      a check that the handshake used it
- [ ] Docs: the minimum Kubernetes version in `docs/guides/installing.md`

### D. Signatures: the exception register (rows 3, 4, 6, 7, 11)

Nothing to implement until an upstream ships. Each row becomes an accepted risk in
`docs/security/threat-model.md` §8 with its *Revisit when*:

| Row | Classical mechanism | Upstream blocker | Revisit when |
| --- | --- | --- | --- |
| 3, 4 | Ed25519 and ECDSA SSH user and host keys, SSH certificates | OpenSSH has no post-quantum signature key type; russh follows OpenSSH | an OpenSSH release ships one and russh implements it |
| 6, 7 | X.509 chains for the API server and the provider CA; ServiceAccount token signatures | Kubernetes issues no ML-DSA certificates or tokens | a Kubernetes release issues them and the rustls backend in use verifies them |
| 11 | Cosign keyless signatures, Fulcio, Rekor, GitHub attestations | Sigstore's public instance and GitHub sign with ECDSA | Sigstore's public instance offers a post-quantum or hybrid signature |

- [ ] The three accepted risks written, in the pass that closes ADR-0020
- [ ] A recheck of this table at every release: a line in the release checklist

### E. What faubourg configures or depends on (rows 8, 9, 10)

- [ ] Verify row 8 (banlieue's host provider to the API server) and raise it with banlieue if
      classical
- [ ] Verify row 9 on a live libvirt host; if both ends can do a hybrid group, set
      `tls_priority` in `examples/host/install-libvirt.sh`, with `host-scripts-test` covering it
- [ ] Verify row 10; if the supported hosts' curl can require a hybrid group, the example
      script does (`--curves`), and `--tlsv1.3` replaces `--tlsv1.2`

### F. Keeping it true

- [ ] A check in `make check` that fails when a classical-only algorithm name appears in the
      offered lists (the unit tests of B and C are that check; no separate grep unless they
      prove not enough)
- [ ] Dependabot: russh, rustls and the crypto backend in one reviewed group, with this
      roadmap's inventory rechecked in the same pull request
- [ ] Threat-model full pass for ADR-0020: TB-1, TB-3, TB-6, §7 hardening (the `ring` line),
      §8 accepted risks, the stamp bumped
- [ ] README status table row; this board row to done

## Out of scope

- Encryption of Secrets at rest in etcd, and the API server's own certificates: the cluster
  operator's.
- A post-quantum signature scheme of faubourg's own for images or scripts, beside Sigstore:
  the rule forbids hand-rolled schemes, and content is already pinned by SHA-256 digest.
