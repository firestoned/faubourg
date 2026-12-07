# Copyright (c) 2026 Erick Bourgeois, faubourg
# SPDX-License-Identifier: Apache-2.0
#
# All CI logic lives here (rules/github-workflows.md): workflows install tools
# and call these targets, and every target runs identically locally.

.PHONY: all help fmt fmt-check lint test deny check crds crds-check calm-validate calm-diagrams integration \
	ci-code-changed dco-check dco-check-test check-infra-identifiers check-infra-identifiers-test vap-test controller-test bootstrap-image bootstrap-test host-scripts-test e2e-test \
	controller-image release-manifests render-manifests-test \
	docs docs-serve docs-clean

CALM_CLI_VERSION  ?= 1.37.0
CALM_ARCH         := docs/architecture/calm/architecture.json
CALM_TEMPLATES    := docs/architecture/calm/templates/mermaid
CALM_DIAGRAMS_OUT := docs/architecture/diagrams
CRD_DIR           := deploy/crds

all: check

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_.-]+:.*## / {printf "  %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# ----- Quality gate ----------------------------------------------------------

fmt: ## Format the workspace
	cargo fmt --all

fmt-check: ## Check formatting without writing
	cargo fmt --all -- --check

lint: ## Clippy, warnings are errors (pedantic is on via workspace lints)
	cargo clippy --workspace --all-targets --all-features -- -D warnings

test: ## Run the whole test suite
	cargo test --workspace --all-features

deny: ## License / advisory / source checks
	@command -v cargo-deny >/dev/null 2>&1 || { echo "Error: cargo-deny not found (cargo install cargo-deny --locked)"; exit 1; }
	cargo deny check

check: fmt lint test deny ## The pre-commit gate: fmt + clippy + test + deny

# ----- CRDs ------------------------------------------------------------------

crds: ## Regenerate deploy/crds from the Rust types (ADR-0003)
	cargo run -q -p faubourg-api --bin crdgen -- --out-dir $(CRD_DIR)

crds-check: crds ## Fail when deploy/crds is stale against the Rust types
	@test -z "$$(git status --porcelain -- $(CRD_DIR))" || { git status --short -- $(CRD_DIR); echo "Error: $(CRD_DIR) is stale, run 'make crds' and commit the result"; exit 1; }

# ----- Architecture (ADD: ADR, then CALM, then TDD) ---------------------------

calm-validate: ## Validate the CALM architecture against the meta-schema
	@command -v npx >/dev/null 2>&1 || { echo "Error: npx not found. Install Node.js"; exit 1; }
	npx --yes @finos/calm-cli@$(CALM_CLI_VERSION) validate -a $(CALM_ARCH) -f pretty

calm-diagrams: ## Render CALM Mermaid diagrams into docs/architecture/diagrams
	@command -v npx >/dev/null 2>&1 || { echo "Error: npx not found. Install Node.js"; exit 1; }
	@mkdir -p $(CALM_DIAGRAMS_OUT)
	@rm -f $(CALM_DIAGRAMS_OUT)/system.md $(CALM_DIAGRAMS_OUT)/flows.md
	npx --yes @finos/calm-cli@$(CALM_CLI_VERSION) template -a $(CALM_ARCH) -d $(CALM_TEMPLATES) -o $(CALM_DIAGRAMS_OUT)
	@for f in $(CALM_DIAGRAMS_OUT)/*.hbs; do [ -e "$$f" ] || continue; mv "$$f" "$${f%.hbs}"; done
	@echo "CALM diagrams written to $(CALM_DIAGRAMS_OUT)/"

# ----- CI gating and repository hygiene --------------------------------------

# Paths whose change needs the Rust jobs in build.yaml. A workflow-level `paths:`
# filter cannot coexist with a required aggregator check (a workflow that never
# triggers reports no context, so the PR blocks forever), so the filter lives
# here and the `changes` job applies it per job. Keep in sync with build.yaml.
CI_CODE_PATHS_RE ?= ^(crates/|deploy/|scripts/vap-test\.sh$$|scripts/controller-test\.sh$$|scripts/bootstrap-test\.sh$$|scripts/host-scripts-test\.sh$$|scripts/e2e-test\.sh$$|scripts/render-manifests(-test)?\.sh$$|examples/host/|images/|test/sshd/|test/banlieue/|\.containerignore$$|\.dockerignore$$|Cargo\.toml$$|Cargo\.lock$$|deny\.toml$$|rust-toolchain\.toml$$|rustfmt\.toml$$|Makefile$$|\.github/workflows/build\.yaml$$)

ci-code-changed: ## Print true/false: does the diff against BASE_REF touch build-relevant paths?
	@base="$${BASE_REF:-origin/main}"; \
	if ! git rev-parse --verify --quiet "$$base" >/dev/null; then echo "true"; exit 0; fi; \
	if ! changed="$$(git diff --name-only "$$base...HEAD" 2>/dev/null)"; then echo "true"; exit 0; fi; \
	if printf '%s\n' "$$changed" | grep -Eq '$(CI_CODE_PATHS_RE)'; then echo "true"; else echo "false"; fi

DCO_RANGE ?= origin/main..HEAD

dco-check: ## Fail unless every commit in DCO_RANGE (default origin/main..HEAD) is signed off by its author
	@scripts/dco-check.sh $(DCO_RANGE)

dco-check-test: ## Test scripts/dco-check.sh against throwaway repositories
	@scripts/dco-check-test.sh

check-infra-identifiers: ## Fail if a tracked file names real infrastructure (plus ~/.config/faubourg/infra-denylist)
	@scripts/check-infra-identifiers.sh

check-infra-identifiers-test: ## Test scripts/check-infra-identifiers.sh against throwaway repositories
	@scripts/check-infra-identifiers-test.sh

# ----- Admission policy (ADR-0008) -------------------------------------------

vap-test: ## The bootstrap admission policy and controller RBAC against a real API server (kind)
	@scripts/vap-test.sh

# ----- Host controller (ADR-0009) --------------------------------------------

controller-test: ## The Host controller, with its own RBAC, against a real API server (kind)
	@scripts/controller-test.sh

# ----- Bootstrap image (ADR-0010) --------------------------------------------

BOOTSTRAP_IMAGE_TAG ?= localhost/faubourg-bootstrap:dev

bootstrap-image: ## Build the bootstrap image with podman (one static binary, no shell)
	podman build -f images/bootstrap/Containerfile -t $(BOOTSTRAP_IMAGE_TAG) .

CONTROLLER_IMAGE_TAG ?= localhost/faubourg-controller:dev

controller-image: ## Build the controller image with podman (one static binary, no shell)
	podman build -f images/controller/Containerfile -t $(CONTROLLER_IMAGE_TAG) .

# ----- Release (ADR-0012) ----------------------------------------------------

RELEASE_DIR ?= release

release-manifests: ## Render deploy/ into one install file: CONTROLLER_IMAGE and BOOTSTRAP_IMAGE by digest, VERSION
	@OUT="$(RELEASE_DIR)/faubourg-$(or $(VERSION),dev).yaml" scripts/render-manifests.sh

render-manifests-test: ## Test scripts/render-manifests.sh
	@scripts/render-manifests-test.sh

bootstrap-test: ## The bootstrap image against a real OpenSSH server (podman)
	@scripts/bootstrap-test.sh

host-scripts-test: ## examples/host/install-libvirt.sh in a fresh Debian container (podman)
	@scripts/host-scripts-test.sh

# ----- End to end (ADR-0009 … ADR-0011) --------------------------------------

e2e-test: ## A Host bootstrapped end to end in kind: real image, policies, controller; banlieue simulated
	@scripts/e2e-test.sh

# ----- Every integration test ------------------------------------------------

integration: ## All four integration tests: bootstrap-test alongside, the kind tests on one shared cluster
	@scripts/integration.sh

# ----- Documentation (MkDocs Material) ---------------------------------------

POETRY_HINT := Install: curl -sSL https://install.python-poetry.org | python3 -

docs: ## Build the MkDocs site into site/ (strict: a broken link fails the build)
	@command -v poetry >/dev/null 2>&1 || { echo "Error: Poetry not found. $(POETRY_HINT)"; exit 1; }
	@poetry install --no-interaction --quiet
	@poetry run mkdocs build --strict
	@echo "Documentation built at site/index.html"

docs-serve: ## Serve docs locally with live reload at http://127.0.0.1:8000
	@command -v poetry >/dev/null 2>&1 || { echo "Error: Poetry not found. $(POETRY_HINT)"; exit 1; }
	@poetry install --no-interaction --quiet
	@poetry run mkdocs serve --livereload

docs-clean: ## Remove docs build artefacts and the venv
	@rm -rf site/ .venv/

# ----- Secret scanning (gitleaks) ------------------------------------------------
#
# The same gate as bindy's: `make gitleaks` scans the whole git history (CI runs it on
# every pull request and push to main, .github/workflows/gitleaks.yaml), and
# `make install-git-hooks` makes every commit scan its staged changes first. gitleaks is
# pinned by version AND by the SHA-256 of each platform's download, installed into
# GITLEAKS_DIR: no sudo, nothing unverified. Bump the version and all four digests together
# (they are in the release's gitleaks_<version>_checksums.txt).
GITLEAKS_VERSION             ?= 8.30.1
GITLEAKS_SHA256_linux_x64    ?= 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
GITLEAKS_SHA256_linux_arm64  ?= e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
GITLEAKS_SHA256_darwin_x64   ?= dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709
GITLEAKS_SHA256_darwin_arm64 ?= b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5
GITLEAKS_DIR      ?= $(CURDIR)/target/tools
GITLEAKS_PLATFORM := $(shell uname -s | tr '[:upper:]' '[:lower:]')_$(patsubst x86_64,x64,$(patsubst aarch64,arm64,$(shell uname -m)))
GITLEAKS          ?= $(GITLEAKS_DIR)/gitleaks-$(GITLEAKS_VERSION)
GITLEAKS_FLAGS    ?= --no-banner --redact --verbose --config .gitleaks.toml --gitleaks-ignore-path .gitleaksignore

.PHONY: gitleaks gitleaks-install gitleaks-staged install-git-hooks

gitleaks-install: ## Install gitleaks GITLEAKS_VERSION into GITLEAKS_DIR, checked against its pinned SHA-256
	@[ -x "$(GITLEAKS)" ] || { \
	  sha="$(GITLEAKS_SHA256_$(GITLEAKS_PLATFORM))"; \
	  [ -n "$$sha" ] || { echo "gitleaks-install: no pinned digest for $(GITLEAKS_PLATFORM)" >&2; exit 1; }; \
	  tgz="gitleaks_$(GITLEAKS_VERSION)_$(GITLEAKS_PLATFORM).tar.gz"; \
	  tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  curl -sSLf --retry 3 --retry-all-errors --retry-delay 2 -o "$$tmp/$$tgz" \
	    "https://github.com/gitleaks/gitleaks/releases/download/v$(GITLEAKS_VERSION)/$$tgz" && \
	  { command -v sha256sum >/dev/null && sum="sha256sum" || sum="shasum -a 256"; \
	    echo "$$sha  $$tmp/$$tgz" | $$sum -c - >/dev/null; } && \
	  tar -xzf "$$tmp/$$tgz" -C "$$tmp" gitleaks && \
	  mkdir -p "$(GITLEAKS_DIR)" && install -m 0755 "$$tmp/gitleaks" "$(GITLEAKS)" && \
	  echo "gitleaks $(GITLEAKS_VERSION) installed in $(GITLEAKS_DIR)"; }

gitleaks: gitleaks-install ## Scan the whole git history for secrets (.gitleaks.toml, .gitleaksignore)
	@$(GITLEAKS) git $(GITLEAKS_FLAGS) .

gitleaks-staged: gitleaks-install ## Scan only the staged changes for secrets (what the pre-commit hook runs)
	@$(GITLEAKS) git $(GITLEAKS_FLAGS) --pre-commit --staged .

install-git-hooks: ## Install the pre-commit hook that runs gitleaks on the staged changes
	@hooks=$$(git rev-parse --git-path hooks); \
	  top=$$(cd "$$(git rev-parse --git-common-dir)/.." && pwd); \
	  hook="$$hooks/pre-commit"; target="$$top/scripts/pre-commit-gitleaks.sh"; \
	  if [ -e "$$hook" ] && [ "$$(readlink "$$hook")" != "$$target" ]; then \
	    echo "install-git-hooks: $$hook already exists and is not this hook; not replacing it" >&2; exit 1; \
	  fi; \
	  mkdir -p "$$hooks" && ln -sf "$$target" "$$hook" && \
	  echo "pre-commit hook installed: $$hook -> scripts/pre-commit-gitleaks.sh (bypass: git commit --no-verify)"
