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
| `privateKey` | one of these two | An OpenSSH private key, Ed25519 or ECDSA. Preferred. RSA keys are refused ([ADR-0010](../adr/0010-bootstrap-image.md) decision 2). |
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
message carries `keyExchange` beside `hostKey`. The keys themselves (the host's and the
credential's) are still Ed25519 or ECDSA. OpenSSH 10.6 added a hybrid post-quantum key type
(`ssh-mldsa44-ed25519`), but the bootstrap's SSH library does not implement it yet, so such a
key is not accepted.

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
