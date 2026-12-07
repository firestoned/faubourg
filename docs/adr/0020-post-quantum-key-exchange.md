<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0020: Key exchange is post-quantum, refused instead of downgraded

**Status:** Accepted · **Date:** 2026-12-03

## Context

faubourg opens two kinds of channel itself: SSH from the bootstrap Job to a host (ADR-0010),
and TLS from the controller and the bootstrap pod to the Kubernetes API. The audit in
[roadmap 05](https://github.com/firestoned/faubourg/blob/main/.github/community/05-post-quantum-cryptography.md) found that neither
requires a post-quantum key exchange:

- russh offers `mlkem768x25519-sha256` first, then `curve25519-sha256` and finite-field
  Diffie-Hellman. A host whose sshd does not offer the hybrid exchange gets a classical one,
  with no refusal and no log line saying which was negotiated. AES-128 and AES-192 are offered
  beside the 256-bit ciphers.
- kube's rustls runs on the `ring` provider (ADR-0010 decision 1 chose `ring`, and the threat
  model cites the absence of `aws-lc-rs`). rustls has `X25519MLKEM768` only on `aws-lc-rs`, so
  every exchange with the API server is classical.

A classical exchange can be recorded today and decrypted later. What crosses these channels: a
`password` credential, the host's provider token and kubeconfig on the install script's stdin
(ADR-0011), the script, and everything the controller reads and writes. Signatures are another
matter: forging one needs the quantum computer at the time of the connection, and neither
OpenSSH, Kubernetes nor Sigstore has a post-quantum signature to move to.

`.claude/rules/post-quantum-cryptography.md` states the policy for new work. This ADR decides
how the existing channels meet it.

## Decision

1. **Hybrid ML-KEM, and only hybrid.** faubourg offers `mlkem768x25519-sha256` on SSH and
   `X25519MLKEM768` on TLS 1.3: ML-KEM-768 (FIPS 203) combined with X25519, as OpenSSH and the
   IETF specify them. No pure ML-KEM exchange is offered until one is standard in both
   protocols, and no other post-quantum exchange (`sntrup761x25519-sha512` is not in russh).
2. **SSH: the offer is written out, not inherited.** `faubourg-bootstrap` sets russh's
   `Preferred` itself, so a russh bump cannot widen it:
   - key exchange: `mlkem768x25519-sha256`, and nothing else;
   - ciphers: `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `aes256-ctr`;
   - MACs: HMAC-SHA-2 only, as before;
   - host key algorithms: Ed25519 and ECDSA, which is what ADR-0010 decision 2 already accepts.
3. **A host that cannot do it is refused, with its own outcome.** When the host and the
   bootstrap share no key exchange, cipher or MAC, the bootstrap exits 69
   (`KeyExchangeRefused`) before any host key is judged or credential sent. The Job fails at
   once, like 64 to 68, and the Host is `Failed` with reason `KeyExchangeRefused`. This needs
   OpenSSH 9.9 or later on the host.
4. **An explicit classical opt-out, per Host, that is flagged.** `spec.ssh.keyExchange` is
   `PostQuantum` (the default) or `Classical`. `Classical` adds `curve25519-sha256` (and its
   `@libssh.org` name) after the hybrid exchange, so a host that can do the hybrid still gets
   it; it adds no finite-field group and no weaker cipher. While it is set, the Host carries a
   `WeakKeyExchange` condition (`True`, reason `ClassicalAllowed`). It is for a host whose
   OpenSSH predates 9.9 and cannot be upgraded yet, and whoever may write the Host decides it,
   as they decide `hostKeyPolicy`.
   - The controller passes it as the literal `FAUBOURG_KEY_EXCHANGE=Classical`. Absent means
     `PostQuantum`; any other value is refused before connecting.
   - It is a bootstrap input (ADR-0009 decision 6): setting or clearing it re-bootstraps the
     host. The field is not written when it is the default, so the inputs of every existing
     Host are unchanged and nothing re-runs on upgrade.
5. **A run says what it negotiated.** The bootstrap logs the key exchange and cipher of each
   connection, and its termination message carries `keyExchange` beside `hostKey`.
6. **TLS to the Kubernetes API moves to `aws-lc-rs`, and requires `X25519MLKEM768`.** kube's
   rustls takes the `aws-lc-rs` feature in place of `ring`. Both binaries install, before any
   client is built, a rustls provider whose only key exchange group is `X25519MLKEM768`. An API
   server that does not offer it (one built with Go before 1.24, so Kubernetes before 1.33)
   fails the handshake: the controller cannot read the leader Lease, so it never leads and does nothing, and a
   bootstrap Job fails before it mints a token. There is no opt-out: faubourg and its API
   server are installed together.
   - The provider is one function, `faubourg_api::tls::provider`, used by both binaries, with
     its lists written out as the SSH offer is.
   - Its cipher suites are the 256-bit TLS 1.3 ones only (`TLS13_AES_256_GCM_SHA384`,
     `TLS13_CHACHA20_POLY1305_SHA256`). The group exists only in TLS 1.3, so a TLS 1.2 server
     is refused as well.
   - A provider installed by anything else first is refused at startup.
7. **Two backends, for now.** russh keeps `ring` and its exact pin: it has the hybrid exchange
   already, and changing the SSH client's backend is a separate decision with its own tests.
   `aws-lc-rs` (C and assembly, built by `cc` in the release image, licences within the
   allowlist) enters the tree for TLS only. This amends ADR-0010 decision 1's "`ring`, not
   `aws-lc-rs`", which now holds for russh alone.
8. **Classical signatures stay, as recorded exceptions.** SSH user and host keys, the X.509
   chains and ServiceAccount tokens Kubernetes issues, and Cosign's keyless signatures have no
   post-quantum replacement faubourg can adopt. Each is an accepted risk in the threat model
   with its upstream blocker and a *Revisit when*, and roadmap 05's register is rechecked at
   every release.

## Alternatives considered

- **Prefer the hybrid exchange and fall back.** Works with every host and cluster, and is what
  the defaults did. A downgrade is then silent, which is what the rule's fail-closed
  requirement exists to prevent.
- **Refuse old hosts with no opt-out.** Strictest, and no API change. It would make a fleet
  with one host on an older distribution unable to adopt this release at all; an explicit,
  visible opt-out lets it move host by host.
- **`aws-lc-rs` for russh too.** One backend in the tree. Not spiked, and it changes the
  crypto under the pinned SSH client in the same change that restricts its algorithms.
- **Stay on `ring` and record TLS as an exception.** No C library. The largest volume of
  faubourg's traffic would stay on a classical exchange with no date to revisit.

## Consequences

- A host needs OpenSSH 9.9 or later, or `keyExchange: Classical`. Debian 13 and current
  Alpine qualify; Debian 12 (9.2) does not. A Host that was bootstrapped before this change is
  not re-run by it, but its next bootstrap is held to the new offer.
- An sshd configured with only AES-128 or AES-192 ciphers, or only finite-field key exchange,
  is refused in both modes.
- Decisions 2 to 5 were implemented with this ADR; decisions 6 and 7 on 2026-12-04 (roadmap 05
  phase C).
- The minimum Kubernetes is 1.33, and both images carry `aws-lc`.
- The controller's and the bootstrap pod's TLS key exchange is a hybrid. The API server's
  certificate chain and the tokens are still classical (decision 8).
- `make bootstrap-test` covers a host limited to a classical exchange (refused, then accepted
  with the opt-out), a host limited to AES-128 (refused), and the negotiated exchange in the
  report.
- ADR-0006, ADR-0010 and ADR-0012 gain amendment notes.

---

*Amended 2026-12-04, after roadmap 05 phase E measured the links faubourg configures or
depends on but does not open:*

9. **Links faubourg does not open are recorded, not required.** Decisions 1 to 7 bind the
   connections faubourg's own binaries make. Three others carry faubourg's work, and none can
   be held to a hybrid exchange today:
   - **The host provider to the Kubernetes API**, from the kubeconfig the bootstrap writes
     (ADR-0011). banlieue's client decides. From banlieue v0.7.1 it offers `X25519MLKEM768`
     first and falls back to a classical group (banlieue ADR-0170, read in its source, not
     measured on a host); against the API server decision 6 already requires, that negotiates
     the hybrid. An older banlieue is classical. faubourg does not choose the banlieue a host
     runs: the install script's pin does.
   - **banlieue's libvirt provider to libvirtd** (ADR-0018). The example script configures
     the server and sets no `tls_priority`, because there is nothing to set: on Debian 13,
     libvirtd's GnuTLS (3.8.9) has no ML-KEM group and closes a hybrid-only handshake
     (measured). The exchange is classical until the host's GnuTLS has the group.
   - **The install script's download** (`examples/host/install.sh`). Debian 13's curl offers
     the hybrid by default and gets it where the server has it. The script does not require
     it: `github.com`, where a release download starts, refuses a hybrid-only offer
     (measured), and what crosses is a public binary whose integrity is its SHA-256 pin, not
     the channel.

   Each is an accepted risk in the threat model with its *Revisit when*. None is a fallback
   faubourg chose inside its own client, so decision 3 and the rule's fail-closed requirement
   are unchanged.

*Noted 2026-12-05, at the release recheck for v0.1.9:* OpenSSH 10.6 enables a hybrid
post-quantum signature key type, `ssh-mldsa44-ed25519`. russh does not implement it, so
decision 8 stands for SSH keys with russh as the only blocker; accepting such a key is a new
decision, for when russh has it (roadmap 05, phase D).

*Amended 2026-12-06 by [ADR-0022](0022-hybrid-post-quantum-ssh-signatures.md):* russh 0.66
implements `ssh-mldsa44-ed25519`, so the note of 2026-12-05 above is superseded. The bootstrap
accepts the hybrid key type as a host key and as a credential key, and a Host can require it
with `spec.ssh.signatures: PostQuantum`. Decision 2's host key algorithms gain it. Decision 8
holds unchanged for the Kubernetes and Sigstore signatures; for SSH it now holds only for Hosts
that do not set `signatures: PostQuantum`, which is the default while supported stable
distributions ship an OpenSSH before 10.6.
