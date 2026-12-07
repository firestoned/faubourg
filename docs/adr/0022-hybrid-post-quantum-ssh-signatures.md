<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0022: Hybrid post-quantum SSH keys are accepted, and a Host can require them

**Status:** Accepted · **Date:** 2026-12-06

## Context

ADR-0020 made the SSH key exchange post-quantum and required. It left SSH authentication
classical, as a recorded exception (decision 8, threat model R-21): host keys, credential keys
and certificates are Ed25519 or ECDSA, because neither OpenSSH nor russh had a post-quantum
signature key type.

Both have one now. OpenSSH 10.6 enables `ssh-mldsa44-ed25519`, a composite of ML-DSA-44
(FIPS 204) and Ed25519 in which a signature is valid only if both halves verify
(`draft-ietf-sshm-composite-sigs`, an Internet-Draft). russh 0.66 implements it behind its
`key-mldsa` feature, through the `ssh-key` crate and RustCrypto's `ml-dsa`. The release recheck
for v0.1.9 found the OpenSSH half; this ADR is the decision the roadmap said that would need.

What was measured before deciding (roadmap 05, 2026-12-06):

- **OpenSSH 10.6 generates a hybrid host key by default** (`ssh-keygen -A`), beside its
  Ed25519, ECDSA and RSA keys, and puts the hybrid **last** in its default host key order. A
  host upgraded to 10.6 therefore has both keys, and which one it presents is the client's
  choice.
- **Supported distributions are not there yet.** Debian 13 ships OpenSSH 10.0 (10.6 is in
  backports); Ubuntu 24.04 and 26.04 ship older ones. Alpine 3.25 and Fedora 45 ship 10.6.
- **russh 0.66.1 builds in this workspace** with two small source changes, adds one crate
  (`ml-dsa`), keeps `ring` as russh's only backend and brings in no RSA or DSA crate.
- **`ml-dsa` has never been independently audited**, by its own README. `ssh-key` is a release
  candidate that russh pins exactly.

Three things follow. A requirement cannot be the default, or no Debian 13 host bootstraps. A
preference must not break a pin: a Host pinned to a host's Ed25519 key must keep working on the
day that host gains a hybrid key. And the unaudited half must not be able to make anything
weaker than it is today.

## Decision

1. **`ssh-mldsa44-ed25519` is accepted** as a host key and as a credential key, for the run
   credential and the placement credential, plain or passphrase-encrypted, alongside Ed25519
   and ECDSA. The run key's public line of that type is accepted by the placement step that
   authorizes it on the host. RSA stays refused (ADR-0010 decision 2). `ssh-mldsa87-p384`,
   which russh also implements, is **not** offered or accepted: no OpenSSH release has it, so
   nothing could present it and nothing could test it. The offered list stays written out in
   `ssh.rs`, so a russh bump cannot widen it.

2. **What the client offers follows what is pinned**, so a pin never breaks and the hybrid is
   used wherever nothing forbids it:
   - **`knownHosts` given:** only the algorithms of the keys known for that host, the hybrid
     first among them. This is what OpenSSH's own client does. With no usable known key the
     whole list is offered, so the refusal is the one it is today.
   - **First use** (`TrustOnFirstUse`, nothing pinned yet): the hybrid first, then Ed25519 and
     ECDSA. A host that has a hybrid key is pinned by it.
   - **A pinned fingerprint** (`TrustOnFirstUse`, after the first run): the fingerprint does
     not say which algorithm it is. The classical algorithms are offered first, since every
     pin made before this ADR is classical; if the key presented is not the pinned one, one
     more connection offers only the hybrid. The pin decides both times: a key that is not the
     pinned one is refused exactly as before.
   - **Within one run**, once a key is accepted, later connections offer only its algorithm.

3. **A Host can require the hybrid: `spec.ssh.signatures: PostQuantum`.** The default,
   `Classical`, accepts classical and hybrid keys as decision 2 describes. With `PostQuantum`:
   - only `ssh-mldsa44-ed25519` is offered as a host key algorithm, so a host without a hybrid
     host key is refused;
   - the run credential, and the placement credential when there is one, must be a hybrid key.
     A password, an Ed25519 or ECDSA key, or a certificate for a classical key or signed by a
     classical authority is refused before anything is connected to;
   - either refusal is its own outcome: exit code 70, the Job fails at once without retries,
     and the Host is `Failed` with reason `SignatureRefused`. Never a quiet fallback.

   A pin still decides: on a host that has a hybrid key, a Host with `PostQuantum` whose
   `knownHosts` or pinned fingerprint names the host's Ed25519 key is refused as a changed
   host key (`HostKeyRefused`), until the pin names the hybrid key. On a host with no hybrid
   key the missing key is found first, and the refusal is `SignatureRefused` whatever is
   pinned. An RSA credential is a classical key here: `SignatureRefused`, not the retried
   failure it is under the default. The default value is not written into the Host, so no existing Host's bootstrap
   inputs change and nothing re-runs on an upgrade. Setting it re-runs that host's install.

4. **The default is not `PostQuantum`, and this is a recorded exception** (the rule's
   requirement 2). No supported stable distribution ships OpenSSH 10.6, so a default
   requirement would refuse every host. Unlike the key exchange, there is no condition on a
   Host that accepts classical signatures: it would be on every Host. The exception stays in
   roadmap 05's register and the threat model (R-21, narrowed to Hosts that do not require the
   hybrid), revisited when Debian stable and an Ubuntu LTS ship OpenSSH 10.6: flipping the
   default is then a new decision.

5. **Each run says what authenticated the host.** The host key algorithm joins the key
   exchange in the bootstrap's log line and in the termination message (`hostKeyAlgorithm`),
   for a person reading the pod. The controller acts on it in one case only: for a Host with
   `signatures: PostQuantum`, a bootstrap that succeeded counts only if it reports the hybrid
   algorithm; otherwise the Host is `Failed` with `SignatureRefused`. A bootstrap image from
   before this ADR does not know the option and would otherwise bootstrap such a Host over
   classical keys and report success: the requirement must not depend on the image's version.

6. **russh moves to 0.66.1, with its features written out**: `ring`, `kex-mlkem`,
   `cipher-aes-ctr`, `cipher-aes-gcm`, `key-ecdsa`, `key-encryption`, `key-mldsa`. russh 0.66
   put most algorithms behind features, and with default features off the list is what
   faubourg can negotiate at all: no RSA, no DSA, no finite-field or NIST-curve exchange, no
   SHA-1, no CBC on the wire. (`key-encryption` still builds MD5, CBC and SHA-1 into the
   binary for reading older private key file formats, as it did before.) `ring` stays russh's backend (ADR-0020 decision 7). `ml-dsa` enters the tree
   for the bootstrap image only.

7. **The hybrid is never weaker than Ed25519 is today, and that is the whole claim made for
   it.** The composite verifies both halves, so a flaw in the ML-DSA implementation that
   accepted a forged ML-DSA half would still leave the Ed25519 half to forge. What the
   unaudited half adds is protection against a quantum computer at the time of a connection,
   on the assumption that it is implemented correctly. ML-DSA-44 is NIST security category 2,
   below the category 3 of ML-KEM-768 that ADR-0020 requires for the key exchange: it is the
   only parameter set OpenSSH ships. Docs call this a hybrid post-quantum signature and say
   both things.

## Alternatives considered

- **Require the hybrid by default**, as ADR-0020 does for the key exchange. Refused: it
  refuses every Debian 13 and Ubuntu LTS host today. The key exchange could be required
  because OpenSSH 9.9 was already in those distributions.
- **Always offer the hybrid first.** Simplest, and wrong for a pinned Host: the day a host is
  upgraded to OpenSSH 10.6 it would present its new hybrid key, the pin would not match, and a
  healthy host would be refused as if its key had been swapped.
- **Record the pinned key's algorithm in the Host's status** instead of a second connection.
  It needs a new status field, a new environment variable and a migration for every existing
  pin, to save one connection on the rare host that has both keys and a hybrid pin.
- **Offer `ssh-mldsa87-p384` too** (category 5). Nothing can present it; an algorithm that
  cannot be tested against a real peer is not offered.
- **Wait for an audit of `ml-dsa`.** Decision 7 is why not: accepting the hybrid cannot weaken
  a Host, and a Host that requires it is one whose operator chose to.
- **A condition for a Host that accepts classical signatures**, like `WeakKeyExchange`. It
  would be true of every Host until distributions catch up, which teaches people to ignore it.

## Consequences

- An operator can make one host's SSH authentication resist a quantum computer end to end: a
  hybrid host key pinned in `knownHosts`, hybrid credentials, `signatures: PostQuantum`, on
  top of the key exchange that is already required. Such a host needs OpenSSH 10.6.
- A first-use Host on an OpenSSH 10.6 host is pinned by the hybrid key without anyone asking.
- A pinned Host pays one extra connection per run when its pin is a hybrid key on a host that
  also has classical keys; each attempt has its own connection timeout. The first of the two
  hangs up without authenticating, which OpenSSH 10.6 counts against the source address
  (`PerSourcePenalties`): harmless for a run, and avoided altogether by pinning the hybrid
  key in `knownHosts`, which the guide recommends for such a host.
- `ml-dsa` is unaudited, `ssh-key` is a release candidate, and the composite scheme is an
  Internet-Draft that OpenSSH already renamed once between 10.4 and 10.6. A change to the
  draft could break interoperability until both sides follow; the integration test against a
  real OpenSSH 10.6 is what would show it. Recorded in the threat model.
- The test host moves to Alpine 3.25 (OpenSSH 10.6), which has both kinds of host key.
- ADR-0010 decision 2's list of accepted key types gains the hybrid; ADR-0020 decision 8 holds
  for every other signature and, for SSH, for Hosts that do not set `PostQuantum`.
