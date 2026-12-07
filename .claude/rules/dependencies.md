<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Dependencies

> When what faubourg uses of a dependency is under 500 lines, the dependency is not declared:
> the code comes from `std`, from a dependency already kept, or is written or copied into the
> crate that uses it. Decided in
> [ADR-0023](../../docs/adr/0023-small-dependency-use-is-inlined.md), which also holds the audit
> of every declared dependency.

## Requirements

1. **Count before adding.** A pull request that adds a crate to a `Cargo.toml` states how many
   lines of it faubourg will use. Under 500, it is not added.
2. **Count again when uses go away.** A change that removes calls into a dependency counts what
   is left; under 500, the dependency goes in the same change.
3. **Counting.** Non-blank, non-comment lines of the items faubourg calls and of everything they
   need inside that crate and inside crates only it brings, at the version in `Cargo.lock`. No
   tests, no code for targets faubourg does not build. A macro counts its implementation, not
   its expansion.
4. **Order of preference** for the replacement: `std`, then a dependency kept for a larger
   reason, then code written here, then code copied from the crate.
5. **Mark it.** Copied code carries `Inlined from <crate> <version> (<licence>), <path>`, the
   upstream copyright line and `ADR-0023`; read the crate's RustSec advisories before copying.
   Code written fresh names what it stands in for and `ADR-0023`. `rg ADR-0023 crates/` must
   list all of it.
6. **Test it.** Inlined code has a test in the same file (`rules/testing.md`).
7. **It applies to a crate that stays in the tree through another dependency**, and to dev and
   build dependencies.

## Never inlined, whatever the size

- **Cryptography**: key exchange, signature, cipher, digest, MAC, key derivation, random number
  source, key or certificate parsing (`rules/post-quantum-cryptography.md`, requirement 4).
- **Code that needs `unsafe`**: the workspace forbids it.
- **An interface**: a type or trait that must be the same item another dependency uses
  (`serde::Serialize`, `kube::Resource`, `Stream`). Depend on the smallest crate that defines
  it.
- **`banlieue-api`**: the contract with banlieue, pinned exactly (ADR-0002 decision 4).
- **Code under a licence outside `deny.toml`'s allowlist**: not copied at all.

## Trigger questions

Any **yes** means this rule applies to the change:

- Does it add a crate to `[dependencies]`, `[dev-dependencies]` or `[build-dependencies]`?
- Does it remove the last few uses of a crate, or replace a crate's feature with something else?
- Does it copy code from another project into `crates/`?

## What this rule does not cover

- The docs toolchain (`pyproject.toml`), GitHub Actions (`rules/github-workflows.md`) and
  container base images.
- A dependency over the threshold is not justified by its size alone: prefer what is already in
  the tree, and a cryptographic one still starts with an ADR.
