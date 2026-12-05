<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0021: A Host opts in to moves through its bootstrap

**Status:** Accepted · **Date:** 2026-12-05

## Context

ADR-0017 drains a host by asking banlieue to move each of its VMs to another host of the zone.
banlieue moves a Cloud Hypervisor guest only between hosts that advertise `move` (banlieue
ADR-0127 Decision 3), and a host advertises it only once its host config has a `[move]` section
naming the address and port it listens on for a move's link, on the zone network (Decision 10).
banlieue's installer writes that section from `banlieue host cloud-hypervisor install
--move-listen <address:port>` (banlieue v0.7.2 and later), and keeps it on every later run.

faubourg runs that installer through the operator's install script (ADR-0005), one script per
cluster, pinned by digest (ADR-0013). The script's flags are the same for every host, while the
move address is each host's own. Nothing per host reaches the script today but the provider
credential bundle on its standard input (ADR-0011).

The live drain on two nested hosts (roadmap 03) needed the section written by hand.

## Decision

1. **`Host.spec.bootstrap.moveListen`**, optional: `<IPv4 or IPv6 address>:<port>`, port 1024
   or above, the address the host listens on for a move on the zone network. An IP address,
   never a name, as banlieue requires: the peer is pinned by certificate and a name would add a
   resolver to the path. `validate()` refuses anything else (`InvalidMoveListen`), so a Host
   with a malformed value is never bootstrapped.

2. **It reaches the script in the credential bundle, version 2**, which carries one more line,
   `move-listen <address:port>`, before `kubeconfig`. The bootstrap sends version 2 only for a
   Host that sets `moveListen`; every other Host gets exactly the version 1 bundle it gets
   today, so an operator's existing script keeps working unchanged. A Host that sets it with a
   script that knows only version 1 fails closed: the script refuses the bundle, the Job fails,
   and the Host reports it.

3. **The example `install.sh` accepts both versions** and, when the bundle names an address,
   exports it as `BANLIEUE_HOST_MOVE_LISTEN`, which banlieue's installer reads as
   `--move-listen` for every verb the script runs (`preflight`, `install`, `selftest`), as it
   already exports the Provider's name. The value never becomes part of a command line, and the
   script checks its shape first (hex digits, dots, colons and brackets, with a port), refusing
   the bundle otherwise.

4. **A change re-runs the install.** `moveListen` is part of the bootstrap inputs (ADR-0013
   decision 1), added to their encoding only when set, so no existing Host's inputs change.
   Setting or changing it re-bootstraps the host through the rollout. Clearing it does **not**
   remove `[move]` from the host: banlieue's installer keeps a section it wrote. Taking a host
   out of moves is the operator's edit of its host config, and the Host's `moveListen` is then
   cleared to match.

5. **faubourg configures the link and does not open it** (ADR-0020 decision 9). The move link
   is banlieue's, between two host providers: TLS 1.3 with `X25519MLKEM768` as the only key
   exchange, both sides pinned to the other's per-move Ed25519 certificate (banlieue ADR-0127
   Decision 10). Its key exchange is post-quantum, and required; its authentication is
   classical (Ed25519), and recorded in the exception register with the other classical
   signatures. The group was read from the wire during the live drain, not inferred.

## Alternatives considered

- **The address in the script's `HOST_FLAGS`.** One script per cluster: every host would get
  the same address.
- **Derive the address from `spec.address`.** That is where the bootstrap Job reaches SSH, may
  be a DNS name, and is not necessarily on the zone network.
- **An environment variable over SSH.** `sudo` drops the environment, and the sudo rule allows
  exactly `/opt/faubourg/install.sh` with no arguments (ADR-0005), which this keeps.
- **Always send version 2.** Every operator's script would have to be updated before faubourg
  could be, for a field most hosts do not use.

## Consequences

- A drain works without a hand edit on each host; a zone's hosts opt in one by one.
- The bootstrap contract gains a bundle version and its line; the example script and its test
  learn it. A script that does not is refused loudly, not silently given no `[move]`.
- The threat model gains the field: it chooses where a host listens for a moved guest's memory
  and disk. Who may write it is who may write a Host, unchanged.
