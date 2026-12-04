<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 05: Post-quantum cryptography

Brings faubourg in line with `.claude/rules/post-quantum-cryptography.md`: post-quantum key
establishment on every channel faubourg opens, refused instead of downgraded; post-quantum
signatures where the protocol has them; a recorded exception everywhere else. ADD cycle per
item.

**Status: in progress.** Audit done 2026-12-03 against v0.1.8 (ADR-0001 … ADR-0019). ADR-0020
Accepted 2026-12-03; phase A done, phase B (SSH) done but for its live run, phase C (TLS to the
Kubernetes API) done 2026-12-04, phase D's accepted risks written. Phase E (what faubourg only
configures or depends on) is next. The audit table below is the state before ADR-0020: rows 1
and 2 are closed by phase B, row 5 by phase C.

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

- [x] **Hosts without `mlkem768x25519-sha256`.** OpenSSH before 9.9 (Debian 12 ships 9.2) has
      only `sntrup761x25519-sha512`, which russh does not implement. **An explicit per-Host
      opt-out**, `spec.ssh.keyExchange: Classical`, flagged by `WeakKeyExchange` (ADR-0020
      decision 4).
- [x] **`ring` or `aws-lc-rs`.** **`aws-lc-rs` for TLS only; russh stays on `ring`** (ADR-0020
      decision 7). Spiked on the build host: both binaries build static in the release Alpine
      image with no extra package, and `cargo deny check` stays green.
- [x] **Require or prefer on TLS.** **Require** (ADR-0020 decision 6): a rustls provider whose
      only group is `X25519MLKEM768`, installed before kube builds a client. Minimum Kubernetes
      1.33 (an API server built with Go 1.24 or later).
- [x] **Pure ML-KEM or hybrid only.** **Hybrid only** (ADR-0020 decision 1).

## Work

### A. Architecture

- [x] ADR-0020: faubourg's post-quantum policy. Hybrid ML-KEM key exchange required on SSH and
      on TLS to the API server; the downgrade answer; the crypto backend; the exception
      register for signatures; amendment notes on ADR-0006, ADR-0010 and ADR-0012
- [x] CALM: the key exchange the bootstrap-to-host relationship requires; `make
      calm-validate`, `make calm-diagrams`
- [x] CALM: the same on the controller-to-API and Job-to-API relationships
- [x] `CONTRIBUTING.md` and `docs/development.md` point at the rule

### B. SSH: require the hybrid exchange (rows 1 and 2)

- [x] Tests first: unit tests that the client's `Preferred` lists only
      `mlkem768x25519-sha256` (and the extension markers) for key exchange, and only 256-bit
      ciphers; `bootstrap-test` cases against an sshd restricted to `curve25519-sha256`, to a
      finite-field group and to `aes128-ctr` (each refused, nothing authenticated)
- [x] An explicit `Preferred` in `ssh.rs` instead of russh's default, so a russh bump cannot
      widen what is offered
- [x] A refused exchange is its own outcome: exit 69 and the Host reason `KeyExchangeRefused`,
      failing the Job at once; the log lists what the host offered, never a command line
- [x] The opt-out: `spec.ssh.keyExchange: Classical`, the `WeakKeyExchange` condition, `make
      crds`. No admission rule was needed: the bootstrap policy already admits only literal
      environment values, and an absent or unknown `FAUBOURG_KEY_EXCHANGE` is the strict one or
      refused
- [x] The negotiated key exchange in the bootstrap's log and termination message
- [x] Docs: `docs/guides/preparing-a-host.md` and `docs/guides/ssh-credentials.md` state the
      minimum OpenSSH; `test/sshd/Containerfile`'s Alpine base already has it
- [ ] Live: one host bootstrapped with the exchange required
- [ ] `controller-test` or `e2e-test`: a Host with `keyExchange: Classical` on kind, its Job's
      environment and its condition (unit-tested today)

### C. TLS to the Kubernetes API (row 5)

- [x] Spike on the build host: both images built static with `aws-lc-rs` in the release
      Alpine image with no extra package, `cargo deny check` green
- [x] Tests first: the provider offers `X25519MLKEM768` and nothing else, and only 256-bit
      TLS 1.3 suites; in-memory handshakes against a server limited to classical groups, to
      AES-128 and to TLS 1.2 (each refused), and against one with the group (negotiated)
- [x] kube's feature moved off `ring`; one provider in `faubourg-api`'s `tls` module,
      installed by both binaries before any client; the comment on the russh pin in
      `Cargo.toml` updated. `deny.toml` needed no change. russh stays on `ring` (ADR-0020
      decision 7; threat model R-24)
- [x] `make integration` on kind's current node image: every API call of the controller and
      of the bootstrap image goes through the provider, which has no other group to use, so a
      passing run is the check that the handshake used it
- [x] Docs: the minimum Kubernetes version in `docs/guides/installing.md`

### D. Signatures: the exception register (rows 3, 4, 6, 7, 11)

Nothing to implement until an upstream ships. Each row becomes an accepted risk in
`docs/security/threat-model.md` §8 with its *Revisit when*:

| Row | Classical mechanism | Upstream blocker | Revisit when |
| --- | --- | --- | --- |
| 3, 4 | Ed25519 and ECDSA SSH user and host keys, SSH certificates | OpenSSH has no post-quantum signature key type; russh follows OpenSSH | an OpenSSH release ships one and russh implements it |
| 6, 7 | X.509 chains for the API server and the provider CA; ServiceAccount token signatures | Kubernetes issues no ML-DSA certificates or tokens | a Kubernetes release issues them and the rustls backend in use verifies them |
| 11 | Cosign keyless signatures, Fulcio, Rekor, GitHub attestations | Sigstore's public instance and GitHub sign with ECDSA | Sigstore's public instance offers a post-quantum or hybrid signature |

- [x] The accepted risks written (threat model R-21 and R-23), with R-20 for the opt-out and
      R-22 for TLS until phase C
- [ ] A recheck of this table at every release: a line in the release checklist

### E. What faubourg configures or depends on (rows 8, 9, 10)

- [ ] Verify row 8 (banlieue's host provider to the API server) and raise it with banlieue if
      classical
- [ ] Verify row 9 on a live libvirt host; if both ends can do a hybrid group, set
      `tls_priority` in `examples/host/install-libvirt.sh`, with `host-scripts-test` covering it
- [ ] Verify row 10; if the supported hosts' curl can require a hybrid group, the example
      script does (`--curves`), and `--tlsv1.3` replaces `--tlsv1.2`

### F. Keeping it true

- [x] A check in `make check` that fails when a classical-only algorithm name appears in the
      offered lists: the unit tests of B and C are that check
- [ ] Dependabot: russh, rustls and the crypto backend in one reviewed group, with this
      roadmap's inventory rechecked in the same pull request
- [x] Threat-model full pass for ADR-0020 decisions 1 to 5 and 8 (twenty-third pass,
      2026-12-03)
- [x] Threat-model full pass for decisions 6 and 7 (twenty-fourth pass, 2026-12-04): TB-1,
      TB-7, §7 hardening, R-22 closed, R-24 added
- [x] README status table row
- [ ] This board row to done, once phase E and the live run are

## Out of scope

- Encryption of Secrets at rest in etcd, and the API server's own certificates: the cluster
  operator's.
- A post-quantum signature scheme of faubourg's own for images or scripts, beside Sigstore:
  the rule forbids hand-rolled schemes, and content is already pinned by SHA-256 digest.
