<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Architecture Decision Records

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-banlieue-provider-is-the-host-agent.md) | banlieue's host-resident provider is the host agent | Accepted (amended by ADR-0018) |
| [0003](0003-availabilityzone-and-host-crds.md) | AvailabilityZone and Host CRDs; zone label on the Provider | Accepted (amended by ADR-0018) |
| [0004](0004-v1-local-storage-only.md) | v1 zones use local storage only | Accepted (decision 3 amended by ADR-0017) |
| [0005](0005-bootstrap-runs-one-scoped-install-script.md) | Bootstrap runs one install script under one scoped sudo rule | Accepted (amended by ADR-0018) |
| [0006](0006-ssh-credentials.md) | SSH credentials | Accepted (amended by ADR-0019, ADR-0020 and ADR-0022) |
| [0007](0007-health-from-the-banlieue-provider.md) | Health from the banlieue Provider | Accepted (amended by ADR-0018) |
| [0008](0008-bootstrap-jobs-constrained-by-admission-policy.md) | Bootstrap Jobs are constrained by a ValidatingAdmissionPolicy | Accepted |
| [0009](0009-host-reconciler.md) | The Host reconciler | Accepted |
| [0010](0010-bootstrap-image.md) | The bootstrap image | Accepted (amended by ADR-0019, ADR-0020 and ADR-0022) |
| [0011](0011-the-hosts-provider-and-its-identity.md) | The host's Provider and its identity | Accepted (amended by ADR-0018) |
| [0012](0012-images-signed-and-published-by-digest.md) | Images are signed, published and deployed by digest | Accepted (amended by ADR-0020) |
| [0013](0013-script-content-pinned-and-rolled-out.md) | The install script's content is pinned by digest, and a change rolls out one host at a time | Accepted |
| [0014](0014-controller-leader-election.md) | The controller elects a leader through a Lease | Accepted |
| [0015](0015-zone-controller.md) | The zone controller reports each zone's health from its hosts | Accepted (amended by ADR-0017) |
| [0016](0016-provider-api-ca.md) | The CA hosts trust for the API server can be set, pinned by digest | Accepted |
| [0017](0017-host-drain-moves-vms-through-banlieue.md) | Draining a host asks banlieue to move its VMs within the zone | Accepted (amended by ADR-0018) |
| [0018](0018-a-zone-names-its-provider-class.md) | A zone names its provider class; Cloud Hypervisor, Firecracker and libvirt hosts | Accepted (amended 2026-11-19, waits on banlieue ADR-0157 for libvirt) |
| [0019](0019-placement-key-revocation-and-script-updates.md) | When the placement key is revoked, and how a revoked host gets a new script | Accepted |
| [0020](0020-post-quantum-key-exchange.md) | Key exchange is post-quantum, refused instead of downgraded | Accepted (amended 2026-12-04: links faubourg does not open; decision 8 amended by ADR-0022) |
| [0021](0021-a-host-opts-in-to-moves.md) | A Host opts in to moves through its bootstrap | Accepted |
| [0022](0022-hybrid-post-quantum-ssh-signatures.md) | Hybrid post-quantum SSH keys are accepted, and a Host can require them | Accepted |
| [0023](0023-small-dependency-use-is-inlined.md) | Code used from a dependency is inlined when it is under 500 lines | Accepted |
