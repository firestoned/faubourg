<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# SSH credentials

The contract is [ADR-0006](../adr/0006-ssh-credentials.md), and its parser is
[`credentials.rs`](https://github.com/firestoned/faubourg/blob/main/crates/faubourg-api/src/credentials.rs).

## Where the Secrets live

Every Host credential is a Secret in one **credentials namespace**, set in the controller's
configuration (default `faubourg-credentials`). A Host names its Secrets but never their
namespace, so a Host cannot point at a Secret anywhere else.

| Host field | Credential | Can do |
| --- | --- | --- |
| `ssh.secretRef.name` | the scoped **run** credential | run `/opt/faubourg/install.sh`, nothing else |
| `ssh.placementSecretRef.name` | the optional privileged **placement** credential | write the script and its sudo rule |

The two must be different Secrets: validation refuses a Host where they are the same
(`SharedCredential`), because then the scoped credential would be the privileged one.

Only the bootstrap Job mounts these Secrets, and only its own Host's. The controller holds no
access to Secrets, and an admission policy limits every Job in the namespace to the pinned
bootstrap image, so a compromised controller cannot have a Job print a key
([ADR-0008](../adr/0008-bootstrap-jobs-constrained-by-admission-policy.md)).

When a Secret has `knownHosts`, the bootstrap image always verifies the host key strictly,
whatever the Host's `hostKeyPolicy` says. A key can then only be used against the hosts its own
Secret pins.

## Secret keys

| Key | Required | Notes |
| --- | --- | --- |
| `username` | yes | A plain login name: lowercase, digits, `_` and `-`, at most 32, not starting with `-`. |
| `privateKey` | one of these two | An OpenSSH private key: Ed25519, ECDSA, or the hybrid `ssh-mldsa44-ed25519` ([Signatures](#signatures)). Preferred. RSA keys are refused ([ADR-0010](../adr/0010-bootstrap-image.md) decision 2). |
| `password` | one of these two | Supported, discouraged. The Host gets a `WeakCredential` condition. |
| `passphrase` | no | For an encrypted `privateKey`. Refused with `password`. |
| `certificate` | no | An SSH certificate for `privateKey`, from an SSH CA. Preferred over a bare key. Refused with `password`. |
| `knownHosts` | recommended | `known_hosts` lines pinning the host key. Required under `Strict`. Name the host plainly: `<address>` on port 22, `[<address>]:<port>` otherwise. Hashed and wildcard patterns are not read. |

Setting both `privateKey` and `password` is refused: the choice must be explicit.

Generate the key and pin the host's Ed25519 or ECDSA key (without `-H`, which hashes the name):

```sh
ssh-keygen -t ed25519 -N "" -C "" -f ./hv01_ed25519
ssh-keyscan -t ed25519 hv01.home.example > ./hv01_known_hosts
```

```sh
kubectl -n faubourg-credentials create secret generic hv01-ssh \
  --from-literal=username=faubourg \
  --from-file=privateKey=./hv01_ed25519 \
  --from-file=knownHosts=./hv01_known_hosts
```

## Host key policy

`ssh.hostKeyPolicy` decides what happens when the host's key is not in `knownHosts`:

`Strict` (default)
:   Refuse the connection. Pin the key in `knownHosts` before the first run.

`TrustOnFirstUse`
:   Must be set explicitly. The first key seen is accepted, its fingerprint is recorded in the
    Host's `status.acceptedHostKey` once that Job succeeds, and every later run is pinned to
    it. The first connection is open to interception, so prefer `Strict` on any network you
    do not control.

A Secret with `knownHosts` is always checked strictly, whatever the policy says. The key is
checked before anything is authenticated, and every connection of one run, placement and run
alike, must see the same key. A refused key fails the Job at once, with reason
`HostKeyRefused`. RSA host keys and host certificates are refused.

## Key exchange

The bootstrap accepts one key exchange from a host: `mlkem768x25519-sha256`, the hybrid of
ML-KEM-768 and X25519, so that a session recorded today cannot be decrypted later by a quantum
computer ([ADR-0020](../adr/0020-post-quantum-key-exchange.md)). It also needs a 256-bit
cipher: `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com` or `aes256-ctr`. OpenSSH 9.9
and later offer all of it by default. Check a host with:

```sh
ssh -Q kex | grep mlkem768x25519-sha256
```

A host that cannot do it fails the Job at once, before its key is judged or anything is
authenticated, and the Host is `Failed` with reason `KeyExchangeRefused`. The Job's log lists
what the host offered.

For a host whose OpenSSH is older and cannot be upgraded yet, set `ssh.keyExchange: Classical`
on its Host. The bootstrap then also accepts `curve25519-sha256`, still preferring the hybrid
exchange when the host has it, and the Host carries a `WeakKeyExchange` condition for as long
as the field is set. Nothing else is relaxed: finite-field exchanges and 128-bit ciphers are
refused either way. Remove the field once the host is upgraded; changing it re-bootstraps the
host.

Each run logs the exchange and cipher it negotiated, and the bootstrap pod's termination
message carries `keyExchange` beside `hostKey`. The exchange protects what a session carries.
What authenticates the two ends, the host's key and the credential's, is the next section.

## Signatures

The bootstrap accepts three key types, for the host's key and for a credential's `privateKey`:
Ed25519, ECDSA, and `ssh-mldsa44-ed25519`
([ADR-0022](../adr/0022-hybrid-post-quantum-ssh-signatures.md)). The last is a hybrid
post-quantum signature: ML-DSA-44 (FIPS 204) combined with Ed25519, valid only when both halves
verify. It needs OpenSSH 10.6 or later, on the host for a host key and wherever you generate a
credential key ([which distributions have it](preparing-a-host.md#what-the-host-needs-first)).
RSA is refused, as before.

By default a Host accepts all three, so **a Host that does not set `signatures: PostQuantum`
may be authenticated by classical signatures only**, and nothing on it says otherwise. The
default is classical because no supported stable release of Debian or Ubuntu ships OpenSSH
10.6 yet; it is a recorded exception (accepted risk R-21 in the
[threat model](../security/threat-model.md)).

What to expect of the hybrid:

- It is never weaker than Ed25519: a forger has to break both halves.
- Its ML-DSA half is ML-DSA-44, NIST security category 2, below the category 3 of the
  ML-KEM-768 key exchange. It is the only parameter set OpenSSH ships.
- The ML-DSA implementation in the bootstrap image (RustCrypto's `ml-dsa`) has never been
  independently audited. What it adds over Ed25519, resistance to a quantum computer at the
  time of a connection, rests on that implementation being correct.
- The scheme is an Internet-Draft (`draft-ietf-sshm-composite-sigs`), and may still change.

### Which host key is used

A host on OpenSSH 10.6 has a hybrid host key beside its classical ones, and the client chooses
which one the host presents. The bootstrap chooses by what is pinned, so a pin never breaks on
the day a host gains a hybrid key:

| The Host has | The bootstrap asks for |
| --- | --- |
| `knownHosts` in its Secret | only the key types listed there for the host, the hybrid first |
| `TrustOnFirstUse`, nothing accepted yet | the hybrid first, then Ed25519 and ECDSA: a host that has a hybrid key is pinned by it |
| `TrustOnFirstUse`, a fingerprint in `status.acceptedHostKey` | the classical types first; if the key presented is not the pinned one, one more connection asks for the hybrid only |

In every case the pin decides: a key that is not the pinned one is refused with
`HostKeyRefused`.

Each run logs the algorithm of the host key it accepted, and the bootstrap pod's termination
message carries it as `hostKeyAlgorithm`, beside `hostKey` and `keyExchange`:
`ssh-mldsa44-ed25519` for the hybrid, `ssh-ed25519` or an `ecdsa-sha2-` name for a classical
key. It is there for you to read. The controller acts on it only for a Host that
[requires the hybrid](#requiring-the-hybrid), where a run counts only if it reports the hybrid.

```sh
kubectl -n faubourg-credentials get pod -l job-name=<job> \
  -o jsonpath='{.items[0].status.containerStatuses[0].state.terminated.message}'
```

### A hybrid credential

Generate the key with OpenSSH 10.6 or later, and use it as `privateKey` like any other:

```sh
ssh-keygen -t mldsa44-ed25519 -N "" -C "" -f ./hv01_mldsa44_ed25519
```

The host's sshd must be 10.6 or later to accept it. When faubourg places the script, it
authorizes a hybrid run key on the host as it does a classical one.

### Pinning the hybrid host key

On OpenSSH 10.6, `ssh-keygen -A` creates `/etc/ssh/ssh_host_mldsa44_ed25519_key` with the other
host keys. Build the `knownHosts` line from its public half, read on the host itself:

```sh
awk '{print "hv01.home.example", $1, $2}' /etc/ssh/ssh_host_mldsa44_ed25519_key.pub
```

Name the host as the Host's `address` does (`[<address>]:<port>` for a port other than 22), and
put the line in the Secret's `knownHosts`.

To move a Host that is already pinned to the hybrid key, pin the hybrid key:

- **Pinned by `knownHosts`:** add the hybrid line, or replace the classical line with it. With
  both lines the hybrid is asked for first, but the classical key is still accepted, so the
  pin protects no better than the classical key does: keep only the hybrid line once the
  host has it. With only the classical line the bootstrap keeps asking for the classical
  key, however new the host's OpenSSH is.
- **Pinned by a first-use fingerprint:** give the Secret a `knownHosts` with the hybrid line.
  `knownHosts` is always checked strictly and takes the place of the recorded fingerprint.
  This is also worth doing for a Host whose first-use fingerprint already is the hybrid key:
  with only a fingerprint the bootstrap cannot tell which kind of key is pinned, so each run
  first asks for a classical key, hangs up, and connects again for the hybrid one.

The new pin is used from the Host's next bootstrap; changing a Secret runs nothing by itself.

### Requiring the hybrid

Set `ssh.signatures: PostQuantum` on a Host to refuse everything else:

```yaml
spec:
  ssh:
    signatures: PostQuantum
```

- Only a hybrid host key is accepted. A host without one (an OpenSSH before 10.6) is refused.
- The run credential, and the placement credential when the Host names one, must be hybrid
  keys. A password, an Ed25519 or ECDSA key, or a certificate signed by a classical authority
  is refused before anything is connected to.

Either refusal fails the Job at once, without retries (exit code 70), and the Host is `Failed`
with reason `SignatureRefused`. There is no fallback. Setting or clearing the field re-runs
that host's install. `Classical`, the default, is the behaviour described above and is not
written into the Host.

With `PostQuantum`, a hybrid host key pinned in `knownHosts`, hybrid credentials and the
required key exchange, both the secrecy and the authentication of faubourg's SSH sessions to
that host are hybrid post-quantum. That is true of that Host only, and of faubourg's own
sessions: any classical key the host's accounts still authorize for someone else is the
host administrator's to remove.

The bootstrap image must be from the same release as the controller. A Host that requires the
hybrid counts as bootstrapped only when the run reports that a hybrid host key was accepted,
so an older image, which does not know the option, fails the Host with `SignatureRefused`
instead of quietly using classical keys.

To fix a `SignatureRefused` (the Job's log says which side was refused):

| Cause | Fix |
| --- | --- |
| The host has no hybrid host key | Upgrade its OpenSSH to 10.6 or later, run `ssh-keygen -A`, restart sshd, and pin the new key |
| A credential is a password or a classical key (Ed25519, ECDSA or RSA) | Replace it with a hybrid key ([above](#a-hybrid-credential)) and authorize that key on the host |
| A credential has a certificate from a classical authority | Remove the `certificate`, or have it signed by an authority whose key is a hybrid |
| The message says the Job succeeded without confirming a hybrid host key | The bootstrap image is older than the controller and does not know the option: install the image of the controller's release |
| The host cannot be upgraded yet | Remove `signatures` from the Host |

Then delete the failed Job, unless the fix changed the Host's `ssh`, which starts a new one by
itself. A `PostQuantum` Host whose pin still names the Ed25519 or ECDSA key of a host that
now has a hybrid key fails differently, with `HostKeyRefused`: the hybrid key it is shown is
not the pinned one. Pin the hybrid key as above.

## Revoking the placement key

`ssh.revokeAfterBootstrap: true` makes the Job remove the placement key from the host once the
install script has run successfully; a failed run keeps it, so a fixed script can still be
placed ([ADR-0019](../adr/0019-placement-key-revocation-and-script-updates.md)). What remains is
the scoped key, whose only sudo rule runs a script that root owns. Compromising that key gains a
re-run of the install, nothing more.

The cost: a revoked host cannot take a new script. A later re-pin fails that host's Job with
`PlacementRefused` and halts the rollout there, until you authorize the placement key on the host
again ([Changing the script](preparing-a-host.md#changing-the-script)).

## Logging

Nothing in faubourg logs a Secret value or a command line. Types that hold credential bytes
redact themselves in `Debug` output. Logs carry Host names, zone names, host key fingerprints
and Job names.
