<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Concepts

## Two objects

faubourg has two cluster-scoped custom resources in the group `faubourg.firestoned.io/v1alpha1`
([ADR-0003](adr/0003-availabilityzone-and-host-crds.md)). They are cluster-scoped like `Node`:
a hypervisor belongs to the platform, not to a tenant namespace.

`AvailabilityZone` (short name `az`)
:   A failure domain and a shared-fate boundary for storage and network: a rack, a room, a
    power feed. It sets the zone's storage model and, optionally, extra labels for every member
    host's banlieue `Provider`.

`Host`
:   One physical machine that runs Cloud Hypervisor. It names its zone, the address the
    bootstrap Job reaches over SSH, the Secrets that hold its credentials, and how it is
    bootstrapped.

The field-by-field reference is in [API](reference/api.md).

## How a zone reaches banlieue's scheduler

banlieue's scheduler already selects providers by label and spreads VMs across failure
domains. Each Cloud Hypervisor `Provider` publishes one failure domain, carrying the
`Provider`'s own labels. So faubourg needs no scheduler of its own. It puts the zone on each
host's `Provider` as a label:

```mermaid
flowchart LR
    az[AvailabilityZone az1] -.->|zoneRef| host[Host hv01]
    host -->|faubourg creates and labels| prov["Provider hv01<br/>faubourg.firestoned.io/zone: az1"]
    prov -->|publishes| fd[failure domain hv01]
    vm[VirtualMachine<br/>providerSelector zone=az1] -->|banlieue places| fd
```

faubourg owns exactly these labels on the `Provider`, under its own field manager:

| Label | Value |
| --- | --- |
| `faubourg.firestoned.io/zone` | the zone name |
| `faubourg.firestoned.io/host` | the Host name |
| `faubourg.firestoned.io/cordoned` | `"true"` while the host is cordoned |
| each key of the zone's `providerLabels` | its value |

A zone's `providerLabels` may not use the `faubourg.firestoned.io/` prefix, so a zone cannot
move a host into another zone by overwriting the zone label.

The labels are applied under `faubourg.firestoned.io/host-controller`. For a bootstrapped host,
faubourg also sets the Provider's class and endpoint, under a second field manager,
`faubourg.firestoned.io/host-provider-spec`. A host switched back to `bootstrap.method: None`
keeps that spec as faubourg last set it; faubourg only stops writing it.

## Lifecycle of a host

A `Host` moves through five phases ([ADR-0007](adr/0007-health-from-the-banlieue-provider.md)):

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Bootstrapping: Job created
    Bootstrapping --> Ready: Job succeeded, Provider Ready and Alive
    Bootstrapping --> Failed: Job failed, or ScriptDrift
    Ready --> Degraded: Provider not Ready, or heartbeat not Alive
    Degraded --> Ready: Provider recovers
    Pending --> Pending: zone missing or unsupported
    Failed --> Pending: changed bootstrap inputs, or the Job deleted
```

- **Pending:** accepted, nothing started. No Job is created while the Host's zone is missing
  or unsupported.
- **Bootstrapping:** the per-host Job is running.
- **Ready:** the Job succeeded *and* the host's `Provider` is `Ready=True` with a heartbeat of
  `Alive`. Success is the provider coming up, not an exit code. A libvirt host's provider runs
  in the cluster, so its heartbeat is a pod's: such a host is `Ready` when its `Provider` is
  `Ready=True` and `ProviderReachable=True` ([ADR-0018](adr/0018-a-zone-names-its-provider-class.md)
  decision 8), and `Degraded`, `ProviderUnreachable`, when the provider stops reaching it.
- **Degraded:** was ready, and the `Provider` stopped being ready or its heartbeat went
  `Stale` or `Absent`. faubourg never deletes a `Provider` because of this, since banlieue
  already stops placing on a stale provider.
- **Failed:** the Job failed, or the spec was refused by validation.

A host with `bootstrap.method: None` is adopted: it already runs banlieue's provider, so there
is no Job and no SSH, and it goes straight from Pending to whatever its `Provider` says.

## Zone health

The zone controller writes each `AvailabilityZone`'s status from its hosts, and nothing else
([ADR-0015](adr/0015-zone-controller.md)):

| Field | Meaning |
| --- | --- |
| `hosts` | Hosts whose `zoneRef` names the zone |
| `readyHosts` | of those, Hosts in phase `Ready` |
| `cordonedHosts` | of the ready ones, those cordoned |

`Ready` is the first row that applies:

| Reason | `Ready` | When |
| --- | --- | --- |
| `StorageModeUnsupported` | False | `storage.mode: Shared` |
| `InvalidSpec` | False | any other refused field |
| `ProviderBackendUnsupported` | False | the zone's class is missing, or faubourg does not drive its backend in that mode ([ADR-0018](adr/0018-a-zone-names-its-provider-class.md)) |
| `ProviderConnectionInvalid` | False | a `libvirt` zone without `spec.libvirt`, or another zone with one |
| `NoHosts` | False | no Host names the zone |
| `NoReadyHost` | False | no member Host is `Ready` |
| `AllReadyHostsCordoned` | False | every `Ready` member is cordoned |
| `HostsReady` | True | at least one member is `Ready` and not cordoned |

It is a report, not a gate: a zone with no ready host still bootstraps its first one.

A second condition, `HostsMatch`, says whether the zone's hosts could take each other's VMs
([ADR-0017](adr/0017-host-drain-moves-vms-through-banlieue.md) decision 9). banlieue moves a VM
only between hosts running the same VMM version on the same CPU model, and each host's
Provider publishes both (`raw.vmm` and `raw.cpuModel` on its failure domain):

| Reason | `HostsMatch` | When |
| --- | --- | --- |
| `HostsDiffer` | False | members report different pairs; the ones that differ from the most common are named |
| `HostsUnreported` | Unknown | a member's Provider lacks either value, or none reports |
| `HostsMatch` | True | every member that has a Provider reports the same pair |

A host whose Provider does not exist yet is not counted. `HostsMatch` never changes `Ready`.
A zone also promises something faubourg cannot check: its hosts share the L2 segments behind
their network classes, so a moved VM keeps its MAC and addresses. Do not put hosts on
different networks in one zone.

```sh
kubectl get availabilityzones
# NAME   STORAGE   HOSTS   READY   CORDONED
# az1    Local     3       3       1
```

## Storage: local only in v1

Every v1 zone is `storage.mode: Local` ([ADR-0004](adr/0004-v1-local-storage-only.md)). A VM's
disks live on its host, so:

- there is no fencing, and no shared disk to migrate through;
- losing a host loses the VMs on it, and recovery means recreating them from a pool or image
  on a healthy host, which banlieue already does for pool members;
- a VM can move to another host of its zone only by copy, while both hosts are up, done by
  banlieue when a host is drained (ADR-0017 and banlieue ADR-0127; see Draining a host).

`Shared` is in the schema so the API will not break when it arrives, but faubourg refuses it
today: the zone is `Ready=False` with reason `StorageModeUnsupported`.

## Cordon

`spec.cordoned: true` on a Host labels its `Provider` `faubourg.firestoned.io/cordoned: "true"`
and `banlieue.io/unschedulable: "true"`. banlieue's scheduler keeps every new VM off a Provider
with the second label (banlieue ADR-0124, banlieue v0.5.3 and later), and leaves the VMs already
there where they are. Uncordoning removes both labels.

## banlieue's zone key

Every member host's `Provider` also carries `banlieue.io/zone: <zone name>` (ADR-0017 decision 1),
set by the same field manager as faubourg's own zone label. It is faubourg's statement to banlieue
that the zone's hosts share the L2 segments behind their network classes, so banlieue may move a
running VM between them and its addresses stay valid (banlieue ADR-0127, banlieue v0.5.7 and later
for the key). faubourg sets it only while the Host's zone exists and is valid: a Host naming a
missing zone, or a `Shared` one, carries none, and moving a Host to another zone moves the key with
it. A zone's `providerLabels` may not set it.

Deleting a Host does not remove it: faubourg never deletes or rewrites a deleted Host's `Provider`
(ADR-0011 decision 4), which keeps this key, like the cordon labels, until the Provider is removed.

## Draining a host

`spec.maintenance: Drain` on a Host asks for it to be emptied (ADR-0017). faubourg cordons its
`Provider` first, so nothing new lands there, then asks banlieue to move each VM scheduled on it
to another host of the zone, by creating a `VirtualMachineMove` in the VM's namespace:

- **No target.** banlieue picks the destination: of the zone's hosts that can take the VM, the one
  with the most free memory left after the move.
- **One at a time** per host (`MAX_MOVES_PER_HOST`), in namespace and name order. Each move is
  labelled `faubourg.firestoned.io/host: <host>`.
- **Never forced.** A move banlieue rejects (a VM with `migrationPolicy: Never`, one with a vTPM
  until banlieue's Stage 2, no host that fits) or that fails is reported and not asked again;
  faubourg never deletes a VM. Deleting that move lets the drain ask once more.

A host takes part in moves only once banlieue's installer has given it a `[move]` section, the
address it listens on for a move on the zone network (banlieue v0.7.2 and later). Set it on the
Host and the bootstrap carries it to the install script (ADR-0021):

```yaml
spec:
  bootstrap:
    moveListen: "192.0.2.12:7443"   # an IP address and a port of 1024 or above
```

It travels in the provider credential bundle (version 2), so the cluster's install script must be
a version that knows it; an older one refuses the bundle and the Host reports the failure. Setting
or changing it re-runs the host's install. Clearing it leaves `[move]` on the host: banlieue's
installer keeps what it wrote. Open that port between the zone's hosts, and only between them.

The Host's `Drained` condition says where it stands:

| Status | Reason | Meaning |
| --- | --- | --- |
| `True` | `Drained` | no VM is scheduled on the host |
| `False` | `Draining` | moves are in flight, or waiting for the one slot |
| `False` | `MovesBlocked` | banlieue would not move the VMs named in the message, with its reason |
| `False` | `MovesUnsupported` | the cluster serves no `VirtualMachineMove` (banlieue older than v0.5.7), or the host is not a Cloud Hypervisor host: banlieue moves no libvirt VM. The cordon still applies |
| `False` | `HostNotReady` | the host's provider is not running; a move needs both hosts alive |
| `False` | `ProviderUnknown` | the host has no single Provider, so its VMs cannot be found |

Setting `maintenance` back to `None` deletes the drain's moves that are still `Pending`,
`Preparing` or `Copying` (banlieue cancels those), leaves the rest to finish, removes `Drained`,
and lifts the drain's cordon (a `cordoned: true` stays). A host that is down is not drained:
its VMs are lost as before, since there is no fencing (ADR-0004).

> banlieue v0.5.7 serves the `VirtualMachineMove` API, but its controller that performs moves
> ships with ADR-0127 Stage 1. Until then a drain creates the first move and waits on it.

## Placing VMs in a zone

A VM lands in a zone through its `providerSelector`, which banlieue's scheduler matches against
each host's `Provider` labels. Cordoned hosts are skipped without anything in the selector. With
a banlieue older than v0.5.3, which does not know the cordon label, add a `DoesNotExist`
expression to keep a VM off them:

```yaml
apiVersion: banlieue.io/v1alpha1
kind: VirtualMachine
metadata:
  name: web-01
spec:
  providerSelector:
    matchLabels:
      faubourg.firestoned.io/zone: az1
    matchExpressions:
      - key: faubourg.firestoned.io/cordoned
        operator: DoesNotExist
  # ...
```

A zone's `providerLabels` are on every member's `Provider` too, so a VM can select on them
(a rack, a power domain) the same way. Spreading VMs across hosts inside a zone is banlieue's:
each host's `Provider` is one failure domain.

## The vCenter analogy

| vCenter | Here |
| --- | --- |
| ESXi host agent (`hostd`) | banlieue's host-resident Cloud Hypervisor provider |
| DRS placement | banlieue's scheduler |
| Cluster | `AvailabilityZone` |
| "Add host" | `Host` and its bootstrap Job |
| Inventory | faubourg's `Host` list |

The analogy stops at storage: v1 has no vMotion and no HA restart, by design.
