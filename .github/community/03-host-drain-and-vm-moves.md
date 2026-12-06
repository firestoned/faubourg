<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 03: Host drain through banlieue VM moves

Implements ADR-0017: `Host.spec.maintenance: Drain` empties a host by asking banlieue to move
each of its VMs to another host of the same zone. faubourg decides when and which host; banlieue
decides where and performs the move (banlieue ADR-0127, its roadmap 14). ADD cycle per item.

**Status: done (2026-12-05).** ADR-0017 and ADR-0021 Accepted; banlieue moves Cloud Hypervisor
guests without a vTPM from v0.7.2 (banlieue ADR-0127 Stage 1). A drain on two nested hosts moved
a VM live with its boot id, MAC and address unchanged. Moving a vTPM guest is banlieue's Stage 2.

## What a drain can move, by banlieue stage

banlieue ADR-0127 is built in stages, and a drain is only as useful as the stage banlieue has
released. faubourg's side is the same from Stage 1 on; what changes is how many VMs banlieue
admits.

| banlieue stage | Moves | What a drain on a Cloud Hypervisor host does |
| --- | --- | --- |
| none (today) | no `VirtualMachineMove` CRD | `maintenance: Drain` is refused with a condition (fail closed, ADR-0017) |
| 1 | VMs without a vTPM; pause grows with RAM | moves those; every `tpmEnabled` VM (every sealed pool member) is reported `MovesBlocked` (`VTPMNotMovable`) |
| 2 | vTPM VMs too, sealed ones included | moves every VM whose policy allows it |
| 3, 4 | shorter pause, no banlieue disk copy | no faubourg change |

So until Stage 2, draining a host that runs mostly sealed pool members empties little of it.
That is acceptable: the cordon already stops new VMs, and the operator sees exactly which VMs
block the drain.

## Open questions

- [x] **Which machine a moved VM uses** (banlieue ADR-0127, a blocker for its Stage 1).
  Settled in banlieue ADR-0127 Decision 4 (2026-11-11): the VM finds its machine through
  `status.infrastructureRef`, switched with `status.scheduled` at commit.
  banlieue's VM reconciler addresses a VM's infrastructure machine by the VM's own name
  (`virtualmachine.rs`, `delete_existing_infra(.., &vm.name_any())`; the builders and the
  status mirror likewise), while ADR-0127 names the destination machine `<vm>-<move id>`.
  After commit, the next pass would find no machine of the VM's name on the destination and
  create a new one: the recreate a move exists to avoid. ADR-0127 needs to decide it, either
  by the VM recording its current machine, or by the destination keeping the VM's name. Not
  faubourg's to decide; tracked here because the drain depends on it.
- [x] **Pool members** (ADR-0017 decision 8). faubourg asks for a move of every VM,
  members included, and never deletes one; whether an unclaimed member is moved or replaced by
  its pool is banlieue's choice inside the move (raised for ADR-0127).
- [x] **A zone promises matching hosts** (ADR-0017 decision 9). The zone controller reports
  `HostsMatch` from its members' `raw.vmm` and `raw.cpuModel`, advisory; the L2 promise is
  stated in the zone docs. Buildable now: Cloud Hypervisor Providers already publish both.
- [x] **Where the zone key comes from** (ADR-0017 decision 10). From `banlieue-api`, with the
  `VirtualMachineMove` type; decision 1 waits for that release.

## Work

- [x] ADR-0017 accepted, with the answers above; ADR-0004 decision 3 and ADR-0015 marked amended
- [x] CALM for `HostsMatch`: the zone controller reads its members' Providers
- [x] CALM: faubourg's controller gains the relationship to banlieue `VirtualMachine`s (read)
  and `VirtualMachineMove`s (create, read, delete); `make calm-validate`
- [x] `banlieue-api` bumped to the release that exports `LABEL_ZONE` and the
  `VirtualMachineMove` type: `=0.5.7`; `zone.rs` takes `RAW_VMM` and `RAW_CPU_MODEL` from it
- [x] Decision 1: `banlieue.io/zone: <zone>` on each member host's Provider, by the existing
  field manager and server-side apply, only while the Host's zone exists and is valid, so it
  moves with the Host and goes when the zone is missing or refused; reserved in zones beside
  `banlieue.io/unschedulable` (`provider.rs`, `labels`; `faubourg-api` `zone.rs`);
  `make controller-test` checks set, follow and removal. A deleted Host's Provider keeps it
  (ADR-0011 decision 4; threat model)
- [x] Decision 9: zone condition `HostsMatch` from members' `raw.vmm` and `raw.cpuModel`
  (`HostsDiffer`, `HostsUnreported`), advisory, not part of `Ready`; the zone controller wakes on
  a member Provider's change (`zone.rs`; `controller-test`); docs in `docs/concepts.md`;
  threat-model fifteenth pass
- [x] Decision 2: `Host.spec.maintenance` (`None` | `Drain`), CRD regenerated (`make crds`);
  `Drain` implies the cordon labels (`provider.rs`, `a_draining_host_is_cordoned`)
- [x] Fail closed: with no `VirtualMachineMove` CRD served, `Drain` sets `Drained=False`,
  reason `MovesUnsupported`, and creates nothing; tested (`drain.rs`; a 404 on the list is
  "not served", never "empty"). Also `HostNotReady` and `ProviderUnknown`
- [x] Decision 3: the drain planner as a pure function (VMs on the host, moves in flight,
  limit) returning moves to create and delete; one in flight per host
  (`MAX_MOVES_PER_HOST = 1`); moves labelled with the Host's name; table tests (`drain.rs`);
  a draining Host is re-read every 20 s rather than watching banlieue's kinds
- [x] Decision 4: `Drained` condition, `True` when no VM is scheduled on the host, else
  `False` with `MovesBlocked` and the blocked VMs named (bounded); never retried in a loop,
  never deleting a VM
- [x] Decision 5: clearing `maintenance` deletes moves still `Pending`, `Preparing` or
  `Copying`, leaves the rest
- [x] Decision 7: RBAC (`get`/`list`/`watch` on `virtualmachines`; `create`/`get`/`list`/
  `watch`/`delete` on `virtualmachinemoves`), nothing more; `make controller-test` proves a
  `patch`, `update` or `delete` on a VM, and a `patch` on a move, is refused
- [x] kind: banlieue's `VirtualMachine` and `VirtualMachineMove` CRDs from banlieue-api, phases set by hand, so the planner,
  cancellation and the blocked report are tested without hosts (`make controller-test`)
- [x] Docs: `docs/concepts.md` (draining a host, the `Drained` reasons), README status table.
  A step-by-step maintenance guide waits for banlieue's mover, so it can show a real drain
- [x] Threat model: full pass for ADR-0017 (faubourg may now ask banlieue to move any VM on a
  host it manages; cluster-wide read of VMs; the zone label as a security statement), stamp
  bumped: sixteenth pass (zone key) and seventeenth (the drain: A-14, A-15, six TB-1 rows, R-15)
- [x] Live (2026-12-05, banlieue v0.7.2, two nested Cloud Hypervisor hosts in one zone):
  `Drain` on one host moved its non-vTPM VM to the other through one `VirtualMachineMove`; the
  guest kept its boot id, MAC and DHCP address, and the Host reported `Drained`. The move link
  negotiated `X25519MLKEM768`, read from the handshake on the wire.
- [x] A Host opts in to moves through its bootstrap (ADR-0021): `bootstrap.moveListen`, bundle
  version 2, the example `install.sh` passing it to banlieue's installer; the live run's two
  hosts had the section written by hand before this. Live (2026-12-06, faubourg v0.1.9, banlieue
  v0.7.2): setting `moveListen` on one of those Hosts re-ran its install through the rollout; the
  Job carried `FAUBOURG_MOVE_LISTEN`, the script took the version 2 bundle, and banlieue's
  installer accepted the address against the `[move]` it already kept.
- [x] A sealed (vTPM) VM is not moved in Stage 1: banlieue rejects it with `VTPMNotMovable`, which
  the drain reports as `MovesBlocked` (the planner's tests; not run live). Moving it is banlieue's
  Stage 2, gated on upstream Cloud Hypervisor and tracked in banlieue's roadmap 14; it needs
  nothing more from faubourg.
