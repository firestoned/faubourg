<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 05: Post-quantum cryptography

Brings faubourg in line with `.claude/rules/post-quantum-cryptography.md`: post-quantum key
establishment on every channel faubourg opens, refused instead of downgraded; post-quantum
signatures where the protocol has them; a recorded exception everywhere else. ADD cycle per
item.

**Status: in progress.** Phases A to F are done, released in v0.1.9 and run live 2026-12-06.
Phase G (ADR-0022, Accepted 2026-12-06) is implemented and released in v0.1.10, not yet run
live: the
bootstrap accepts the hybrid SSH key type `ssh-mldsa44-ed25519` for host and credential keys,
prefers it wherever no pin names a classical key, and requires it only for a Host that sets
`spec.ssh.signatures: PostQuantum`. The default is still classical, a recorded exception,
because supported stable distributions ship an OpenSSH before 10.6. What is open: phase G's
live run, and the default, which waits on those distributions.

Audit done 2026-12-03 against
v0.1.8 (ADR-0001 … ADR-0019). ADR-0020 Accepted 2026-12-03; phase A done, phase B (SSH) done
and run live, phase C (TLS to the Kubernetes API) done 2026-12-04 and run live, phase D's
accepted risks written, phase E measured 2026-12-04 and recorded (ADR-0020 decision 9), the
release recheck written and first run 2026-12-05. What else stays open waits on an upstream
and is rechecked at every release: rows 3 and 4 on the distributions' OpenSSH, row 9 on GnuTLS,
row 10 on `github.com`, row 15 on an audit of `ml-dsa`.
The audit table below is the state before ADR-0020: rows 1 and 2 are closed by phase B, row 5
by phase C, rows 8 to 10 are answered under phase E, and rows 3 and 4 are narrowed by phase G
to Hosts that do not set `signatures: PostQuantum`.

## Update, 2026-12-07: what is left

One item can be done now. Everything else waits on an upstream and is looked at again at each
release (step 3 of *Releasing* in `docs/development.md`).

**To do**

- Phase G's live run: one real host with a hybrid host key and hybrid credentials, and
  `signatures: PostQuantum` on its Host. The host needs OpenSSH 10.6, which on Debian 13 comes
  from backports. This is the only item that keeps this roadmap in progress.

**Waiting on an upstream**

| Item | Waiting for |
| --- | --- |
| `PostQuantum` as the default for SSH signatures (rows 3, 4) | Debian stable and an Ubuntu LTS ship OpenSSH 10.6; then a new ADR |
| The hybrid group required to libvirtd (row 9) | a supported distribution's GnuTLS has an ML-KEM group |
| The hybrid group required for the install script's download (row 10) | `github.com` accepts `X25519MLKEM768` |
| Kubernetes API certificates and ServiceAccount tokens (rows 6, 7) | Kubernetes issues ML-DSA certificates or tokens |
| Image and release signing (row 11) | Sigstore's public instance and GitHub offer a post-quantum or hybrid signature |
| The certificates of a move link (row 14) | banlieue's TLS stack can sign with ML-DSA |
| The host provider's link to the API server (row 8) | banlieue can require the group, or the supported banlieue floor reaches v0.7.1 |
| The hybrid signature's own caveats (row 15) | an independent audit of `ml-dsa`, a russh release on the stable `ssh-key`, a settled composite draft |

Done, and not in this list: key exchange. Every connection faubourg opens (SSH to a host, TLS
to the Kubernetes API) requires hybrid ML-KEM, released in v0.1.9 and run live 2026-12-06. Their
authentication is still classical, except SSH to a Host that sets `signatures: PostQuantum`.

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
| 14 | banlieue's move link between two hosts' providers, at the address `Host.spec.bootstrap.moveListen` configures (TB-9, ADR-0021) | TLS 1.3, `X25519MLKEM768` as the only group offered and accepted; peers pinned to per-move Ed25519 certificates (banlieue ADR-0127 Decision 10) | Key exchange: **yes**, required, measured on the wire 2026-12-05 (ClientHello offers only `0x11ec`, ServerHello selects it, TLS 1.3). Authentication: **no**, classical Ed25519 | banlieue; faubourg configures the address and does not open the link |
| 15 | The code behind the hybrid SSH key type `ssh-mldsa44-ed25519` (TB-3, ADR-0022; added 2026-12-06) | russh 0.66.1 (`key-mldsa`), through `ssh-key` (a release candidate, pinned exactly by russh) and RustCrypto's `ml-dsa`; the scheme is `draft-ietf-sshm-composite-sigs`, an Internet-Draft | **Hybrid**, when a hybrid key is used: ML-DSA-44 (NIST category 2) with Ed25519, both halves verified, so never weaker than Ed25519. `ml-dsa` has never been independently audited | RustCrypto and russh; faubourg pins russh exactly and writes the offered list out |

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
- [x] Live: one host bootstrapped with the exchange required. Run 2026-12-06 with v0.1.9 on a
      Kubernetes 1.36 cluster: two Cloud Hypervisor hosts on Debian 13 (OpenSSH 10.0) re-ran
      their install after a new script pin, one at a time; each run's log and termination
      message name `mlkem768x25519-sha256` with ChaCha20-Poly1305, and both Hosts returned
      to `Ready`. The same upgrade is phase C's live run: the controller logged
      `X25519MLKEM768` as required, took its Lease and reconciled, and each bootstrap pod
      minted its host's token through the same provider
- [x] `controller-test`: a Host with `keyExchange: Classical` on kind, its admitted Job's
      environment and its condition; an unknown value refused by the CRD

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

### D. The exception register (signatures: rows 3, 4, 6, 7, 11, 14; links faubourg does not open: rows 8, 9, 10)

Nothing to implement until an upstream ships. Each row becomes an accepted risk in
`docs/security/threat-model.md` §8 with its *Revisit when*:

| Row | Classical mechanism | Upstream blocker | Revisit when |
| --- | --- | --- | --- |
| 3, 4 | Ed25519 and ECDSA SSH user and host keys, SSH certificates and passwords, unless the Host sets `signatures: PostQuantum` (ADR-0022): the hybrid `ssh-mldsa44-ed25519` is accepted and preferred, not required by default | supported stable distributions ship an OpenSSH before 10.6 (Debian 13 has 10.0, with 10.6 in backports; Ubuntu 24.04 and 26.04 are older than 10.6) | Debian stable and an Ubuntu LTS ship OpenSSH 10.6; the default then flips by a new ADR |
| 6, 7 | X.509 chains for the API server and the provider CA; ServiceAccount token signatures | Kubernetes issues no ML-DSA certificates or tokens | a Kubernetes release issues them and the rustls backend in use verifies them |
| 11 | Cosign keyless signatures, Fulcio, Rekor, GitHub attestations | Sigstore's public instance and GitHub sign with ECDSA | Sigstore's public instance offers a post-quantum or hybrid signature |
| 8 | Key exchange of the host provider's connection to the API server: hybrid preferred, classical fallback | banlieue decides; before v0.7.1 it is classical | banlieue can require the group, or faubourg's supported banlieue floor reaches v0.7.1 |
| 9 | Classical key exchange to libvirtd | Debian 13's GnuTLS has no ML-KEM group | a supported distribution ships a GnuTLS with it |
| 10 | Key exchange of the install script's download: hybrid offered, not required | `github.com` refuses a hybrid-only offer | `github.com` accepts `X25519MLKEM768` |
| 14 | Ed25519 certificates authenticating the two ends of a move link (per move, pinned, never a CA) | rustls and aws-lc-rs offer no ML-DSA certificate for TLS; banlieue generates them | banlieue's TLS stack can sign with ML-DSA; a move's keys live only for that move, so a later break does not let a recording be decrypted |
| 15 | Not a classical mechanism: the unaudited ML-DSA half of the hybrid SSH key type, on a release-candidate `ssh-key` and an Internet-Draft scheme (ADR-0022 decision 7). The Ed25519 half is verified as well, so the floor is the classical one of rows 3 and 4 | `ml-dsa` has no independent audit; russh 0.66.1 pins `ssh-key` at a release candidate (a stable 0.7.0 with the key type exists since 2026-12-05); the draft is not an RFC, and OpenSSH renamed the type once between 10.4 and 10.6 | an audit of `ml-dsa` is published; a russh release pins a stable `ssh-key`; or the draft or OpenSSH's name for the type changes, which `bootstrap-test` against a current OpenSSH would show |

- [x] The accepted risks written (threat model R-21 and R-23), with R-20 for the opt-out and
      R-22 for TLS until phase C
- [x] A recheck of this table at every release: step 3 of *Releasing* in
      `docs/development.md`, with what to look at for each row
- [x] Rechecked 2026-12-05, for v0.1.9. Rows 3 and 4 changed: OpenSSH 10.6 enables a hybrid
      signature key type, `ssh-mldsa44-ed25519` (its release notes), so the blocker is now
      russh alone; the register row and threat model R-21 say so. Rows 9 and 10 measured
      again on a Debian 13 host, unchanged. Rows 6, 7 and 11: no Kubernetes release issues
      ML-DSA certificates or tokens, and Sigstore's public instance has no post-quantum
      signature, as far as their published notes say. Rows 8 and 14 unchanged
- [x] Rows 3 and 4 when russh implements `ssh-mldsa44-ed25519`: an ADR for accepting it as a
      host key and a credential key (hosts need OpenSSH 10.6; Debian 13 ships 10.0), then
      `Preferred` in `ssh.rs`, the key checks in `faubourg-api`, and the guides. russh 0.66
      has it: ADR-0022 (2026-12-06) accepts the hybrid for host and credential keys, prefers
      it where no pin names a classical key, and lets a Host require it. Built under phase G.
      The rows stay in the register for Hosts that do not require it
- [x] Rechecked 2026-12-08, for v0.1.10. Row 15 changed: `ssh-key` 0.7.0, a stable release
      with the key type, was published 2026-12-05, and russh 0.66.1, the latest, still pins
      the release candidate exactly, so the blocker is a russh release; the register row,
      threat model R-27 and the release table say so, and phase G has the item. `ml-dsa` is
      still 0.1.2, unaudited by its README. Rows 3 and 4: Debian 13 still ships OpenSSH 10.0.
      Rows 9 and 10 measured again on a Debian 13 host (GnuTLS 3.8.9, OpenSSL 3.5.7),
      unchanged. Rows 6, 7, 8, 11 and 14 unchanged

### E. What faubourg configures or depends on (rows 8, 9, 10)

- [x] Row 8 (banlieue's host provider to the API server): **hybrid preferred, from banlieue
      v0.7.1.** Its one rustls provider is `aws-lc-rs` with `X25519MLKEM768` first and a
      classical fallback (banlieue ADR-0170; read in its source, not measured on a host).
      Against an API server faubourg accepts, that is the hybrid. Nothing to raise
- [x] Row 9 (libvirtd on 16514): **classical, blocked by the host's GnuTLS.** Measured on a
      Debian 13 host: GnuTLS 3.8.9 lists no ML-KEM group, and libvirtd closes a handshake that
      offers only `X25519MLKEM768`. No `tls_priority` would change that, so the example script
      is unchanged
- [x] Row 10 (the install script's curl): **hybrid when the server has it, not required.**
      Debian 13's curl (8.14 on OpenSSL 3.5) offers it by default. Measured: GitHub's release
      asset hosts negotiate it, and `github.com` itself refuses a hybrid-only offer, so
      `--curves X25519MLKEM768` would break the documented download. The binary is public and
      pinned by SHA-256. The script is unchanged
- [x] The three recorded: ADR-0020 decision 9, threat model R-25
- [ ] Row 9 again when a supported distribution's GnuTLS has the group: then `tls_priority`
      in `examples/host/install-libvirt.sh`, with `host-scripts-test` covering it
- [ ] Row 10 again when `github.com` accepts the hybrid: then `--curves` and `--tlsv1.3` in
      the example script

### F. Keeping it true

- [x] A check in `make check` that fails when a classical-only algorithm name appears in the
      offered lists: the unit tests of B and C are that check
- [x] Dependabot: russh, rustls and both crypto backends in one reviewed group
      (`.github/dependabot.yml`), with this roadmap's inventory rechecked in the same pull
      request
- [x] Threat-model full pass for ADR-0020 decisions 1 to 5 and 8 (twenty-third pass,
      2026-12-03)
- [x] Threat-model full pass for decisions 6 and 7 (twenty-fourth pass, 2026-12-04): TB-1,
      TB-7, §7 hardening, R-22 closed, R-24 added
- [x] README status table row
- [x] This board row to done, once the live run is (2026-12-06)
- [x] The board row back to in progress with ADR-0022 (2026-12-06), until phase G's live run
- [x] Dependabot: `ml-dsa` in the reviewed crypto group of `.github/dependabot.yml`, beside
      `ml-kem` and `ssh-key`

### G. SSH: hybrid ML-DSA signatures (rows 3, 4 and 15)

Measured before deciding, 2026-12-06: OpenSSH 10.6's `ssh-keygen -A` creates a hybrid host key
beside the classical ones and sshd lists it last, so which key a host presents is the
client's choice; Debian 13 ships OpenSSH 10.0 (10.6 in backports), Ubuntu 24.04 and 26.04 ship
older ones than 10.6, Alpine 3.25 and Fedora 45 ship 10.6; russh 0.66.1 builds in this
workspace with one new crate, `ml-dsa`, `ring` still its only backend, and no RSA or DSA crate.

- [x] ADR-0022: the hybrid `ssh-mldsa44-ed25519` accepted as a host key and a credential key;
      what the client offers follows what is pinned; `spec.ssh.signatures: PostQuantum` to
      require it; the default stays `Classical` as a recorded exception; amendment notes on
      ADR-0006, ADR-0010 and ADR-0020
- [x] russh 0.66.1, pinned exactly, with its features written out (`ring`, `kex-mlkem`,
      `cipher-aes-ctr`, `cipher-aes-gcm`, `key-ecdsa`, `key-encryption`, `key-mldsa`), so
      the feature list is all the client can negotiate: no RSA, DSA, finite-field or
      NIST-curve exchange, SHA-1 or CBC. `ssh-mldsa87-p384` is not offered: no OpenSSH release
      has it
- [x] Accept: the hybrid as a host key and as the run and placement credentials' key, plain
      or passphrase-encrypted; the placement step authorizes a hybrid run key. RSA still
      refused
- [x] Prefer, without breaking a pin: with `knownHosts`, only the algorithms of the keys
      listed for the host, the hybrid first; on first use the hybrid first; with a pinned
      fingerprint the classical algorithms first and the hybrid on a mismatch
- [x] Require: `spec.ssh.signatures: PostQuantum`, `make crds`. A host without a hybrid host
      key, a password, a classical key or a certificate signed by a classical authority is
      its own outcome: exit 70 and the Host reason `SignatureRefused`, failing the Job at
      once. The default is not written, so no existing Host's inputs change. No condition
      flags a Host that accepts classical signatures (ADR-0022 decision 4)
- [x] The accepted host key algorithm in the bootstrap's log and termination message
      (`hostKeyAlgorithm`)
- [x] The requirement does not depend on the image's version: for a Host that requires the
      hybrid, the controller counts a run as succeeded only when it reports the hybrid host
      key algorithm, so a bootstrap image from before ADR-0022 fails the Host with
      `SignatureRefused` instead of bootstrapping it over classical keys
- [x] `bootstrap-test` against OpenSSH 10.6: the test host moves to Alpine 3.25, which has
      both kinds of host key; hybrid keys are generated in that image, since no runner's own
      `ssh-keygen` has the type. `e2e-test`'s host is hybrid end to end, with `signatures:
      PostQuantum`; `controller-test` covers the Job's environment and the CRD's refusal of
      an unknown value
- [x] Docs: `docs/guides/ssh-credentials.md` (key types, a hybrid credential, pinning the
      hybrid host key, `signatures`, `SignatureRefused`), `docs/guides/preparing-a-host.md`
      (which distributions have OpenSSH 10.6), the upgrade notes in
      `docs/guides/installing.md`, `docs/reference/api.md`, the README status table
- [ ] Live: one host with a hybrid host key and hybrid credentials, `signatures: PostQuantum`
- [ ] russh on a stable `ssh-key` (row 15): when a russh release pins `ssh-key` 0.7.0 or
      later, the exact pin in `Cargo.toml` moves to it through the reviewed crypto group, and
      R-27 drops the release candidate
- [ ] The default flips to `PostQuantum` when Debian stable and an Ubuntu LTS ship OpenSSH
      10.6: a new ADR, and an upgrade note for every Host that then needs a hybrid key or an
      explicit `signatures: Classical`

Rechecked at each release (step 3 of *Releasing* in `docs/development.md`):

- rows 3 and 4: whether Debian stable and an Ubuntu LTS ship OpenSSH 10.6 or later;
- row 15: whether `ml-dsa` has been independently audited, whether a russh release pins a
  stable `ssh-key`, and whether the composite-signature draft, or OpenSSH's name for the key type,
  changed.

## Out of scope

- Encryption of Secrets at rest in etcd, and the API server's own certificates: the cluster
  operator's.
- A post-quantum signature scheme of faubourg's own for images or scripts, beside Sigstore:
  the rule forbids hand-rolled schemes, and content is already pinned by SHA-256 digest.
