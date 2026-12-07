<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Roadmaps

High-level status board. One row per roadmap; task-level detail lives in the linked doc
under [`.github/community/`](.github/community/). Update the row in the same commit that
changes a roadmap item's state.

| # | Roadmap | Status | Detail |
| --- | --- | --- | --- |
| 00 | Architecture and API (ADR-0001 … ADR-0007) | ✅ done | [00-architecture-and-api.md](.github/community/00-architecture-and-api.md) |
| 01 | Host controller and bootstrap Job | ✅ done | [01-host-controller-and-bootstrap.md](.github/community/01-host-controller-and-bootstrap.md) |
| 02 | Zone health and cordon | ✅ done | [02-zone-health-and-cordon.md](.github/community/02-zone-health-and-cordon.md) |
| 03 | Host drain through banlieue VM moves (ADR-0017, ADR-0021, banlieue ADR-0127) | ✅ done | [03-host-drain-and-vm-moves.md](.github/community/03-host-drain-and-vm-moves.md) |
| 04 | Provider-agnostic zones: Cloud Hypervisor, Firecracker, libvirt (ADR-0018) | 🔶 in progress | [04-provider-agnostic-zones.md](.github/community/04-provider-agnostic-zones.md) |
| 05 | Post-quantum cryptography: hybrid ML-KEM key exchange required (ADR-0020); hybrid ML-DSA SSH keys accepted, required per Host (ADR-0022), live run to do; other signature exceptions recorded | 🔶 in progress | [05-post-quantum-cryptography.md](.github/community/05-post-quantum-cryptography.md) |

Statuses: ✅ done · 🔶 in progress · ⛔ not started · 📄 reference doc.
ADRs are separate and live in [`docs/adr/`](docs/adr/).
