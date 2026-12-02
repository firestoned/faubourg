<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0019: When the placement key is revoked, and how a revoked host gets a new script

**Status:** Accepted · **Date:** 2026-12-01

## Context

`ssh.revokeAfterBootstrap: true` makes the bootstrap Job remove the placement key from the
host (ADR-0006 decision 4). The Job does it inside placement, right after the second check and
before the script runs (ADR-0010 decision 6, `crates/faubourg-bootstrap/src/steps.rs`). The
live libvirt run (2026-11-30, roadmap 04) showed what that order costs:

1. **A failed first run cannot be fixed by faubourg.** The script failed after the key was
   gone. The fixed script differed from the host's copy, so it needed placement, and the host
   refused the placement key: "the host refused the placement credential". The operator had to
   authorize the key again by hand.
2. **A revoked host can never take a new script.** Even after a successful run, the next
   re-pin (ADR-0013) differs from the host's copy and needs placement, which the host refuses.
   A rollout halts at the first such host. Upgrading banlieue on a fleet through the install
   script, the routine operation for Cloud Hypervisor hosts, therefore needs a person on every
   host.

The run account cannot replace the script itself, by design: it may run the root-owned script
and nothing else (ADR-0005), so a stolen run credential runs only what is already pinned on the
host. Any fix for (2) gives some party a way to put new root code on a host without the
placement key. Who holds that way is the decision.

## Decision

1. **Revoke after the run succeeds, not before it.** The Job places, checks, runs, and only
   then, if the run exited 0 and placement ran in this Job, removes the placement key. A failed
   run leaves the key, so a fixed script and a new Job (deleting the failed one, ADR-0009)
   place and run without anyone on the host. The key stays authorized only while the Host is
   `Failed` with a bootstrap of its own making. A failed revoke after a successful run fails the
   Job with `Revoke`, as today, and the next Job retries it.
2. **A placement the host refuses says so.** The Job exits 68 (the next free code after 67, `ProviderCAUnpinned`) when the placement credential is
   refused, and the Host fails with reason `PlacementRefused` and a message telling the operator
   to authorize the placement key again. Today it is a generic Job failure. A rollout halts on
   it like any failure (ADR-0013).
3. **Script updates on revoked hosts: (a) now, (c) later.** A rollout that reaches a revoked
   host halts there with `PlacementRefused` (decision 2), and the operator authorizes the
   placement key again on that host. Short-lived placement certificates, option (c), are the
   path to unattended rollouts and get their own ADR, with the SSH CA. (d) stays available as
   `revokeAfterBootstrap: false`, an operator's choice the threat model already covers (A-1).
   (b) is not taken: it adds a second root-owned program and a second pinning mechanism.

### Options considered for decision 3

| Option | How a revoked host takes a new script | Who can put new root code on a host | Cost |
| --- | --- | --- | --- |
| **(a) Re-authorize by hand** | The operator authorizes the placement key again on each host the rollout reaches; decision 2 names the host and the step. | Whoever holds the placement Secret, only while a person has re-authorized it. Unchanged from today. | A person per host per re-pin. |
| **(b) Signed updates** | Placement also installs a root-owned updater and the platform administrator's public key. The sudo rule allows `/opt/faubourg/update` too, which takes a new script on stdin and installs it only with a valid signature from that key. | The holder of the signing key, which can live offline. The run credential alone still cannot. | A signing key and its custody; a second root-owned program on every host; the pin moves from the cluster (A-8) to a signature the host checks. |
| **(c) Short-lived placement certificates** | ADR-0006's open question: the host trusts an SSH CA for the placement account, and each Job gets a certificate valid for minutes. Nothing to revoke, because nothing lasts. | Whoever can make the CA sign: the issuer, in or beside the cluster. | An SSH CA and an issuer; the bootstrap image already accepts a `certificate` key (ADR-0006 decision 2). |
| **(d) Do not revoke** | `revokeAfterBootstrap: false`, available today: the placement key stays authorized. | Whoever holds the placement Secret, at any time. | Nothing to build; A-1 stays live on every host. |

(a) keeps today's guarantee and only makes the cost legible. (c) is the one that lets a fleet
roll out a new script unattended without leaving a standing root credential, and needs its own
ADR for the CA. (b) bounds root to an offline key but adds a second root-owned program and a
second pinning mechanism. (d) is what an operator gets today by choosing it, and stays possible.

## Consequences

- Decision 1 changes the order ADR-0010 decision 6 sets (place, check, revoke, run becomes
  place, check, run, revoke) and amends ADR-0006 decision 4 ("once placement succeeds" becomes
  "once the run succeeds"). The placement key lives on the host for the length of one script
  run longer than today, and across a failed run until the next Job.
- Decision 2 adds an exit code and a Host reason; `bootstrap-test` covers both against OpenSSH.
- The threat model's A-1 row and its TB-3 rows change with decision 1, and with whichever option
  decision 3 takes.
- (c) needs its own ADR: who issues the certificates, where the CA key lives, and how long a
  certificate lasts.
