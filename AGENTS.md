<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Working on faubourg

- Read `docs/adr` first. This project follows Architecture Driven Development (ADD), the
  same cycle as banlieue and mediatore: ADR, then CALM, then TDD, then implement, then
  docs, then the threat-model pass. A change to a trust boundary, credential handling, an
  API surface or the contract with banlieue starts with an ADR, not with code.
- Quality gate before any commit: `make check` (fmt, clippy pedantic `-D warnings`, test,
  `cargo deny check`).
- No em-dashes in prose or comments.
- Never log SSH private keys, passwords, passphrases, or bootstrap command lines. Log
  Host names, zone names, host key fingerprints and Job names.
- Fail closed: an unsupported or unimplemented path returns an error, never a permissive
  default.
- banlieue owns the per-host agent (its host-resident Cloud Hypervisor provider) and VM
  placement. faubourg does not reimplement either (ADR-0002).
- Post-quantum cryptography: new work never adds a classical-only key exchange, signature
  or sub-256-bit symmetric algorithm without a recorded exception. Key exchange on SSH and
  on TLS to the API server is hybrid ML-KEM, required (ADR-0020); signatures are recorded
  exceptions, and for SSH the hybrid `ssh-mldsa44-ed25519` is accepted and required only by a
  Host that sets `signatures: PostQuantum` (ADR-0022); roadmap 05 has the audit and what is
  left.
- Licenses: permissive or foundation-governed only; `cargo deny` enforces the allowlist.
- Dependencies: when faubourg would use under 500 lines of a crate, the crate is not declared;
  the code comes from `std`, a kept dependency, or is written or copied in. Never for
  cryptography, `unsafe`, an interface type or `banlieue-api` (ADR-0023).

Full rules, adapted from banlieue and mediatore, live in `.claude/rules/`:

- `rules/architecture-driven-development.md`: the ADD cycle and when it applies.
- `rules/testing.md`: TDD, the quality gate (`make check`), test placement.
- `rules/threat-modeling.md`: full pass over `docs/security/threat-model.md` after every
  implemented ADR; the header stamp is the deliverable.
- `rules/github-workflows.md`: Makefile-driven workflows, firestoned/github-actions
  composites, SHA pinning, `workflow_call`.
- `rules/no-real-infrastructure.md`: public repo; placeholders only, sweep the diff before
  finishing.
- `rules/post-quantum-cryptography.md`: ML-KEM key exchange (hybrid allowed), post-quantum
  signatures where the protocol has them, fail closed on downgrade, an ADR for every
  cryptographic choice.
- `rules/dependencies.md`: the 500-line threshold, how lines are counted, what is never
  inlined, how inlined code is marked.
- Roadmaps: status board in `ROADMAPS.md`, detail docs in `.github/community/NN-name.md`
  (lowercase-hyphen, contiguous from 00). Update the board row in the same commit that
  changes an item's state.
