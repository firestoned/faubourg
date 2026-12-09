<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Development

## Architecture Driven Development

faubourg follows the same cycle as banlieue and mediatore, in a fixed order:

```text
ADR  ->  CALM  ->  TDD  ->  implement  ->  docs  ->  threat model
```

1. **ADR**: `docs/adr/NNNN-title.md`, one decision per record ([index](adr/README.md)). A
   change to a trust boundary, credential handling, an API surface or the contract with banlieue
   starts here, not with code.
2. **CALM**: update
   [`architecture.json`](https://github.com/firestoned/faubourg/blob/main/docs/architecture/calm/architecture.json)
   ([FINOS CALM](https://calm.finos.org/)); `make calm-validate` must pass and
   `make calm-diagrams` must render the [system](architecture/diagrams/system.md) and
   [flow](architecture/diagrams/flows.md) diagrams.
3. **TDD**: a failing test first, then the minimum implementation.
4. **Docs**: README, this site, ADR cross-links, examples.
5. **Threat model**: a full pass over the [threat model](security/threat-model.md), with its
   header stamp bumped. An ADR is not implemented until this pass is done.

The full rules are in
[`.claude/rules/`](https://github.com/firestoned/faubourg/tree/main/.claude/rules). One of them
decides every cryptographic choice: key exchange is post-quantum (hybrid ML-KEM), a classical
algorithm is a recorded exception, and a downgrade is refused, not silent
([`post-quantum-cryptography.md`](https://github.com/firestoned/faubourg/blob/main/.claude/rules/post-quantum-cryptography.md),
[ADR-0020](adr/0020-post-quantum-key-exchange.md)). SSH signatures are one such exception: the
hybrid `ssh-mldsa44-ed25519` is accepted everywhere and required only by a Host that sets
`ssh.signatures: PostQuantum` ([ADR-0022](adr/0022-hybrid-post-quantum-ssh-signatures.md)).

Another decides when a crate is worth declaring: one faubourg would use under 500 lines of is
not added, and the code comes from `std`, a dependency already kept, or is written or copied in.
Cryptography, code that needs `unsafe` and interface types are never inlined
([`dependencies.md`](https://github.com/firestoned/faubourg/blob/main/.claude/rules/dependencies.md),
[ADR-0023](adr/0023-small-dependency-use-is-inlined.md)).

## Make targets

Every CI job calls a Make target, so everything runs the same locally.

| Target | What it does |
| --- | --- |
| `make check` | The pre-commit gate: `fmt`, `lint` (clippy pedantic, `-D warnings`), `test`, `deny`. |
| `make crds` | Regenerate `deploy/crds/` from the Rust types. |
| `make crds-check` | Fail when `deploy/crds/` is stale. |
| `make calm-validate` | Validate the CALM model. Needs Node.js. |
| `make calm-diagrams` | Render the Mermaid diagrams from the model. |
| `make vap-test` | The bootstrap admission policy and controller RBAC against a throwaway kind cluster ([ADR-0008](adr/0008-bootstrap-jobs-constrained-by-admission-policy.md)). Needs kind, kubectl, jq; set `KIND_EXPERIMENTAL_PROVIDER=podman` for rootless podman. Runs in CI. |
| `make bootstrap-image` | Build the bootstrap image with podman: one static binary, no shell ([ADR-0010](adr/0010-bootstrap-image.md)). |
| `make controller-image` | Build the controller image with podman ([ADR-0012](adr/0012-images-signed-and-published-by-digest.md)). |
| `make release-manifests` | Render `deploy/` into one install file with `CONTROLLER_IMAGE` and `BOOTSTRAP_IMAGE` by digest (and optionally `PROVIDER_API_SERVER`), as a release does. Refuses an image not pinned by digest. |
| `make render-manifests-test` | Test the render: both digests where they belong, everything else refused. Runs in CI. |
| `make e2e-test` | A Host bootstrapped end to end in kind, installed as a release installs: both images pulled by digest from a local registry, the rendered install file applied, the controller running as its Deployment; an OpenSSH host as a pod; banlieue simulated with kubectl ([ADR-0011](adr/0011-the-hosts-provider-and-its-identity.md)). Needs kind, kubectl, jq, podman. Runs in CI. |
| `make bootstrap-test` | The bootstrap image against a throwaway OpenSSH host, run the way a Job runs it (read-only, UID 65532, no capabilities). Needs podman, ssh-keygen, jq. Runs in CI. |
| `make host-scripts-test` | `examples/host/install-libvirt.sh` in a fresh Debian container: its refusals, the package step from empty package lists, and a rerun that touches no repository. Needs podman and network access. Runs in CI. |
| `make controller-test` | The Host controller binary, with its own ServiceAccount's token, against a throwaway kind cluster ([ADR-0009](adr/0009-host-reconciler.md)). Same tools as `vap-test`. Runs in CI. |
| `make integration` | All four integration tests at once on one machine: `bootstrap-test` alongside, and `vap-test`, `controller-test` and `e2e-test` one after another on one shared kind cluster (they write the same cluster-wide objects, so they cannot share it at the same time). Each test's log is kept. CI runs them as separate parallel jobs instead. |
| `make docs` | Build this site with `mkdocs build --strict`. Needs Poetry. |
| `make docs-serve` | Serve this site with live reload on port 8000. |
| `make dco-check` | Every commit since `origin/main` is signed off by its author. |
| `make check-infra-identifiers` | No real host names or addresses in tracked files. |
| `make help` | Everything else. |

Image builds cache the cargo registry and `target/` (cache mounts), so a rebuild compiles only
what changed. The integration tests build their images with `--build-arg PROFILE=image-test`
(`Cargo.toml`): the release code without link-time optimization, which is most of a release
build's time. Shipped images always build with `release`; the Containerfiles refuse any other
profile.

## Continuous integration

| Workflow | Runs | Checks |
| --- | --- | --- |
| [`build.yaml`](https://github.com/firestoned/faubourg/blob/main/.github/workflows/build.yaml) | PR, push, release | SPDX headers, signed commits, DCO, no real infrastructure, fmt, clippy, tests, CRD drift, cargo-audit, cargo-deny; one aggregate `Required Checks` job |
| [`calm.yaml`](https://github.com/firestoned/faubourg/blob/main/.github/workflows/calm.yaml) | changes under `docs/architecture/` | CALM validates and the committed diagrams match the model |
| [`docs.yaml`](https://github.com/firestoned/faubourg/blob/main/.github/workflows/docs.yaml) | changes to the docs | Strict MkDocs build; deploys to GitHub Pages from `main` |
| [`codeql.yaml`](https://github.com/firestoned/faubourg/blob/main/.github/workflows/codeql.yaml) | PR, push, weekly | CodeQL for Rust and Actions |
| [`sast.yaml`](https://github.com/firestoned/faubourg/blob/main/.github/workflows/sast.yaml) | PR, push | Semgrep |
| [`scorecard.yaml`](https://github.com/firestoned/faubourg/blob/main/.github/workflows/scorecard.yaml) | push, weekly | [OpenSSF Scorecard](https://scorecard.dev/) |
| [`dependabot-auto-merge.yaml`](https://github.com/firestoned/faubourg/blob/main/.github/workflows/dependabot-auto-merge.yaml) | Dependabot PRs | Patch and minor merge themselves after the build gate; majors wait for a review |

Composite actions come from
[`firestoned/github-actions`](https://github.com/firestoned/github-actions), and every
third-party action is pinned by SHA.

## Releasing

A release is a GitHub release of a `v<version>` tag on `main`. `build.yaml` does the rest
([ADR-0012](adr/0012-images-signed-and-published-by-digest.md)): it builds both images, scans
them (a `CRITICAL` or `HIGH` finding fails the release), signs them, renders the install file
with both digests and attaches it with its signature. Before publishing one:

1. `main` is green: `make check` and `make integration`.
2. The workspace version in `Cargo.toml` is the tag, without the `v`.
3. **The post-quantum exception register is rechecked**
   ([ADR-0020](adr/0020-post-quantum-key-exchange.md) decision 8,
   [ADR-0022](adr/0022-hybrid-post-quantum-ssh-signatures.md) decision 4). Each row of the table in
   [roadmap 05, phase D](https://github.com/firestoned/faubourg/blob/main/.github/community/05-post-quantum-cryptography.md)
   is a classical mechanism kept only because an upstream offers nothing else. For each one,
   ask whether its *Revisit when* has happened:

    | Rows | Look at |
    | --- | --- |
    | 3, 4 | whether Debian stable and an Ubuntu LTS ship OpenSSH 10.6 or later: when both do, making `signatures: PostQuantum` the default is a new ADR |
    | 15 | whether RustCrypto's `ml-dsa` has been independently audited (its README says); whether a russh release has moved from the `ssh-key` release candidate to a stable one; whether `draft-ietf-sshm-composite-sigs` changed, and whether an OpenSSH release renamed or changed `ssh-mldsa44-ed25519` (`make bootstrap-test` against the current OpenSSH shows a break) |
    | 6, 7 | the Kubernetes release notes, for ML-DSA certificates or ServiceAccount tokens |
    | 11 | Sigstore's public instance and GitHub attestations, for a post-quantum or hybrid signature |
    | 8 | the lowest banlieue release faubourg supports, and whether banlieue can require the group |
    | 9 | on a supported distribution: `gnutls-cli --list \| grep -i mlkem` |
    | 10 | `openssl s_client -groups X25519MLKEM768 -connect github.com:443 </dev/null` (OpenSSL 3.5 or later): a completed handshake means the example script can require the group |
    | 14 | during a move, the ServerHello on the zone's move port still selects only `X25519MLKEM768` on TLS 1.3; and whether banlieue's TLS stack can sign with ML-DSA |

    A row whose answer changed becomes an item in roadmap 05 before the release, and its
    accepted risk in the [threat model](security/threat-model.md) (R-21, R-23, R-25, R-26, R-27) is
    updated in the same change. A row that did not change needs nothing written.

## Commits

Every commit is signed (`-S`) and signed off (`-s`) for the
[Developer Certificate of Origin](https://developercertificate.org/). See
[`CONTRIBUTING.md`](https://github.com/firestoned/faubourg/blob/main/CONTRIBUTING.md).

## Roadmaps

The status board is
[`ROADMAPS.md`](https://github.com/firestoned/faubourg/blob/main/ROADMAPS.md); each roadmap's
detail is under
[`.github/community/`](https://github.com/firestoned/faubourg/tree/main/.github/community).
