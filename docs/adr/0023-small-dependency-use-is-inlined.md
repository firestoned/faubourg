<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0023: Code used from a dependency is inlined when it is under 500 lines

**Status:** Accepted · **Date:** 2026-12-07

## Context

faubourg declares 17 crates (16 dependencies and one dev-dependency) and `Cargo.lock` resolves
them to 365 packages. Every one of them is code that runs in a binary holding the bootstrap
credentials or the controller's grants, and every declared one is a crate to track for
advisories, to review at each Dependabot bump, and to keep inside the licence allowlist.

Nothing so far says when a dependency is worth that. The choices made were one-offs: ADR-0010
left out a russh feature to keep the `rsa` crate out of the tree, and `serde-saphyr` was chosen
over a YAML crate that pulls `unsafe-libyaml`. A dependency declared for one function costs the
same upkeep as one faubourg is built on.

The opposite cost is as real. Code copied into the repository is code faubourg owns: no
advisory names it, Dependabot never proposes a fix for it, and `cargo deny` does not see it. For
cryptography that cost is not acceptable at any size
(`.claude/rules/post-quantum-cryptography.md`, requirement 4: reviewed implementations only, nothing hand-rolled).

## Decision

1. **The threshold is 500 lines.** When what faubourg uses of a declared dependency is under 500
   lines, the dependency is not declared. In order of preference: use `std` or a dependency that
   is kept for a larger reason; write the code; copy the code from the crate. The code lives in
   the crate that uses it, with a test (`rules/testing.md`).

2. **How the lines are counted.** The non-blank, non-comment lines of the items faubourg calls
   and of everything those items need inside that crate, and inside crates only it brings, at
   the version in `Cargo.lock`. Tests, and code for targets faubourg does not build, are left
   out. A derive or other macro counts its implementation, not what it expands to: writing the
   expansion out by hand at every use is not owning the code, it is repeating it. The count is
   an estimate, and a number near the threshold is counted properly before it decides anything.

3. **Never inlined, whatever the size:**
   1. *Cryptography*: a key exchange, signature, cipher, digest, MAC, key derivation, random
      number source, or the parsing of a key or certificate.
   2. *Code that needs `unsafe`*: the workspace forbids it (`Cargo.toml`, `unsafe_code`).
   3. *An interface*: a type or trait that has to be the same item another dependency uses
      (`serde::Serialize`, `kube::Resource`, `Stream`). It cannot be copied. The dependency is
      then the smallest crate that defines it.
   4. *Another project's contract that an ADR pins*: `banlieue-api`, which exists so that a
      schema change in banlieue fails faubourg's build (ADR-0002 decision 4).
   5. *Code under a licence outside the allowlist* (`deny.toml`): it is not copied at all.

4. **It applies when the crate stays in the tree through another dependency.** Nothing leaves
   `Cargo.lock` in that case, and it is still worth doing: faubourg's own version requirement
   can hold a second copy of the crate in the tree after the other dependency moves on, and the
   declared list stays what it should be, the crates faubourg is built on.

5. **Copied code says where it came from.** A comment on the item: `Inlined from <crate>
   <version> (<licence>), <path>`, with the upstream copyright line, and ADR-0023. Before
   copying, the crate's RustSec advisories are read. Code written fresh names what it stands in
   for and ADR-0023, so `rg ADR-0023 crates/` lists everything this decision put in the tree.

6. **When it is checked.** When a dependency is added, the pull request states the count. When
   a change removes uses of a dependency, what is left is counted again. A count over 500 is not
   by itself a reason to add a crate: the reasons to prefer one already in the tree stand.

7. **Scope.** The Cargo dependencies of the three crates: normal, dev and build. Not the docs
   toolchain (`pyproject.toml`), not GitHub Actions (`rules/github-workflows.md` requires the
   shared composites), not container base images.

## The audit of 2026-12-07

Every declared dependency, read against its source at the version in `Cargo.lock`. Lines are
non-blank, non-comment, and rounded; "large" is thousands of lines on the path faubourg runs.

| Dependency | What faubourg uses | Lines used | Stays in the tree anyway | Outcome |
| --- | --- | --- | --- | --- |
| `banlieue-api` 0.6.1 | `Provider`, `ProviderClass`, `VirtualMachine`, `VirtualMachineMove` and their parts; label and condition constants | about 900 in those four modules, more in `common` | no | kept: over, and decision 3.4 |
| `kube` 5.2 | client, `Api`, the controller runtime, `CustomResource` | large | no | kept |
| `k8s-openapi` 0.29 | `Job`, `Pod`, `Lease`, `Condition`, `Time` and others | large | yes (kube) | kept: over, and decision 3.3 |
| `schemars` 1.2 | `JsonSchema` derive (2,700 in the derive alone) | large | yes (kube) | kept: over, and decision 3.3 |
| `serde` 1 | `Serialize`, `Deserialize` derives | large | yes | kept: over, and decision 3.3 |
| `serde_json` 1 | `Value`, `json!`, `to_*`, `from_*` in 15 files | large | yes | kept |
| `serde-saphyr` 2.2 | `to_string` for the CRD YAML (serializer 4,300), `from_str` in one test (deserializer 23,600) | large | yes (kube-client) | kept |
| `thiserror` 2 | `Error` derive on 11 types (implementation 2,400) | large | yes | kept |
| `clap` 4.6 | `Parser` derive with `env` on three structs (builder 15,900, derive 3,900) | large | no | kept |
| `tokio` 1 | runtime, timers, signals, `select!`, one listener | large | yes | kept |
| `futures` 0.3 | `StreamExt::for_each` twice, `join!` once | about 280 | yes (kube, russh) | **under: removed** |
| `tracing` 0.1 | event and span macros | large | yes | kept: over, and decision 3.3 |
| `tracing-subscriber` 0.3 | `fmt` (5,500), `EnvFilter` (1,900), the registry (1,100) | large | no | kept |
| `sha2` 0.11 | `Sha256` | about 600 on the portable path | bootstrap: yes (russh); controller: no | kept: decision 3.1 |
| `russh` 0.66.1 | the SSH client, keys, certificates | large (25,400 in the crate) | no | kept: decision 3.1 |
| `rustls` 0.23 | the provider both binaries install; handshakes in tests | large | yes (kube) | kept: decision 3.1 |
| `rcgen` 0.14 (dev) | `generate_simple_self_signed` (3,900 in the crate) | large | no | kept: decision 3.1 |

One dependency was under the threshold. `futures` was used for a loop over a stream and for
running two futures together. `tokio::join!` does the second; the first is a seven-line function
on `std` (`crates/faubourg-controller/src/controller.rs`, `each`). The `Stream` trait is an
interface (decision 3.3): kube's controllers return it, so the controller now declares
`futures-core`, which defines it, in place of the `futures` facade. `futures` is still in
`Cargo.lock`, because kube and russh depend on it.

No crate declared by a faubourg crate is unused by it.

## Alternatives considered

- **No rule, case by case.** That is what there was, and it leaves the question to whoever adds
  the next crate.
- **Count the size of the crate, not of what is used.** A small crate used whole and a large
  crate used for one function would be treated the wrong way round.
- **Count a macro by its expansion.** `thiserror` would then be replaced by hand-written
  `Display` and `Error` implementations on 11 types, growing with every new variant.
- **Exempt a crate that stays in the tree anyway.** Simpler, and it would have kept `futures`.
  Rejected for the reasons in decision 4.
- **`cargo vendor`.** It moves where the code is fetched from and removes nothing that has to be
  trusted.

## Consequences

- The controller declares one crate less of substance: `futures-core` (a trait) in place of
  `futures` (a facade over seven crates). `Cargo.lock` changes by that one line.
- Adding a dependency now carries a count and, under 500, a reason from decision 3.
- Inlined code is outside `cargo audit`, `cargo deny` and Dependabot. That is bounded by the
  threshold and by decision 3.1, and recorded in the threat model as R-30. Today nothing is
  copied: the one function this decision added is written on `std`.
- The CALM model does not change: no component, relationship or boundary is added or removed.
- The rule for day-to-day work is `.claude/rules/dependencies.md`.
