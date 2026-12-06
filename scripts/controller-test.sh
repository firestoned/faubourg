#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, faubourg
# SPDX-License-Identifier: Apache-2.0
#
# controller-test.sh: the Host controller against a real API server (ADR-0009). Creates a
# throwaway kind cluster, installs the CRDs (faubourg's, and banlieue's Provider from the
# pinned banlieue-api), the RBAC and the admission policy, then runs the controller binary
# outside the cluster with its own ServiceAccount's token, so a missing permission fails here.
#
# What it checks: a Host gets its Job and the admission policy admits it; cordoning runs
# nothing; changed inputs replace the Job; a missing zone holds a Host; an adopted Host is
# Ready from a labelled, healthy Provider and refuses to pick between two; a long Host name
# is refused by the CRD; deleting a Host deletes its Job; the logs never carry an address.
#
# Needs: kind, kubectl, jq, cargo. With rootless podman, set KIND_EXPERIMENTAL_PROVIDER=podman.
#
#   CT_CLUSTER   kind cluster name (default faubourg-ctl); deleted on exit
#   CT_KEEP=1    keep the cluster afterwards
#   CT_IMAGE     a real digest-pinned image for the bootstrap pods
#   FAUBOURG_KIND_CLUSTER  use this existing kind cluster instead (`make integration`): it is
#                          reset first and left in place
#
# Usage: scripts/controller-test.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SHARED="${FAUBOURG_KIND_CLUSTER:-}"
CLUSTER="${SHARED:-${CT_CLUSTER:-faubourg-ctl}}"
# pause 3.10: runs forever, so a Job stays Running. Any digest-pinned image works.
IMAGE="${CT_IMAGE:-registry.k8s.io/pause@sha256:7c38f24774e3cbd906d2d33c38354ccf787635581c122965132c9bd309754d4a}"
CREDS=faubourg-credentials
BANLIEUE=banlieue-system
# Fixture addresses (RFC 2606). The controller must never log them.
ADDR1=hv01.home.example
ADDR1B=hv01b.home.example

for tool in kind kubectl jq cargo; do
  command -v "$tool" >/dev/null 2>&1 || { echo "controller-test: $tool not found" >&2; exit 1; }
done

WORK="$(mktemp -d)"
export KUBECONFIG="$WORK/admin.kubeconfig"
CTL_PID=""
STANDBY_PID=""
cleanup() {
  for pid in $CTL_PID $STANDBY_PID; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
  if [ -z "$SHARED" ] && [ "${CT_KEEP:-}" != 1 ]; then
    kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "controller-test: building"
(cd "$ROOT" && cargo build -q -p faubourg-controller --bin faubourg-controller --example provider-crd)
BIN="$ROOT/target/debug/faubourg-controller"

if [ -n "$SHARED" ]; then
  echo "controller-test: using kind cluster $CLUSTER"
  "$ROOT/scripts/kind-cluster.sh" reset "$CLUSTER" >/dev/null
  kind get kubeconfig --name "$CLUSTER" >"$KUBECONFIG"
else
  echo "controller-test: creating kind cluster $CLUSTER"
  kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" --wait 180s >/dev/null
fi
kubectl version -o json | jq -r '"controller-test: server " + .serverVersion.gitVersion'

kubectl apply -f "$ROOT/deploy/crds/" >/dev/null
"$ROOT/target/debug/examples/provider-crd" | kubectl apply -f - >/dev/null
kubectl wait --for=condition=Established crd --all --timeout=60s >/dev/null
kubectl create namespace "$BANLIEUE" >/dev/null
kubectl apply -f "$ROOT/deploy/rbac/controller.yaml" >/dev/null
# The fixture script, pinned as an administrator would (ADR-0013).
SCRIPT_SHA="$(printf '#!/bin/sh' | sha256sum | cut -d' ' -f1)"
SOURCES="ConfigMap/faubourg-install/install.sh@sha256:$SCRIPT_SHA"
kubectl create --dry-run=client -o json -f "$ROOT/deploy/admission/bootstrap-policy-params.yaml" \
  | jq -c --arg img "$IMAGE" --arg src "$SOURCES" '.data.image = $img | .data.scriptSources = $src' \
  | kubectl apply -f - >/dev/null
kubectl apply -f "$ROOT/deploy/admission/bootstrap-policy.yaml" >/dev/null
kubectl apply -f "$ROOT/deploy/admission/provider-connection-policy.yaml" >/dev/null
# banlieue's own admission of Provider writes, as a real banlieue installs it (test/banlieue/).
kubectl apply -f "$ROOT/test/banlieue/provider-credentialsref-authorization.yaml" >/dev/null
kubectl -n "$CREDS" create secret generic hv01-ssh --from-literal=username=faubourg >/dev/null
kubectl -n "$CREDS" create configmap faubourg-install --from-literal=install.sh='#!/bin/sh' >/dev/null
kubectl apply -f - >/dev/null <<'JSON'
{"apiVersion": "banlieue.io/v1alpha1", "kind": "ProviderClass", "metadata": {"name": "cloud-hypervisor"},
 "spec": {"backend": "cloud-hypervisor", "deployment": "External"}}
JSON

# The controller's own identity: a kubeconfig holding only its ServiceAccount token.
SERVER="$(kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.server}')"
kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' \
  | base64 -d >"$WORK/ca.crt"
TOKEN="$(kubectl -n faubourg-system create token faubourg-controller --duration=1h)"
CTL_KUBECONFIG="$WORK/controller.kubeconfig"
KUBECONFIG="$CTL_KUBECONFIG" kubectl config set-cluster kind --server="$SERVER" \
  --certificate-authority="$WORK/ca.crt" --embed-certs >/dev/null
KUBECONFIG="$CTL_KUBECONFIG" kubectl config set-credentials controller --token="$TOKEN" >/dev/null
KUBECONFIG="$CTL_KUBECONFIG" kubectl config set-context ctl --cluster=kind --user=controller >/dev/null
KUBECONFIG="$CTL_KUBECONFIG" kubectl config use-context ctl >/dev/null
unset TOKEN

failures=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1: $2"; failures=$((failures + 1)); }

echo "--- configuration fails closed"
if KUBECONFIG="$CTL_KUBECONFIG" FAUBOURG_BOOTSTRAP_IMAGE="$IMAGE" \
  FAUBOURG_PROVIDER_API_SERVER=https://kubernetes.default.svc \
  "$BIN" >"$WORK/refused-identity.log" 2>&1; then
  fail "no POD_NAME" "the controller started"
elif grep -qF "POD_NAME" "$WORK/refused-identity.log"; then
  pass "the controller refuses to start without an identity to elect with"
else
  fail "no POD_NAME" "refused for another reason: $(cat "$WORK/refused-identity.log")"
fi
if POD_NAME=ctl-refused KUBECONFIG="$CTL_KUBECONFIG" FAUBOURG_BOOTSTRAP_IMAGE=registry.k8s.io/pause:3.10 \
  FAUBOURG_PROVIDER_API_SERVER=https://kubernetes.default.svc \
  "$BIN" >"$WORK/refused.log" 2>&1; then
  fail "an image by tag" "the controller started"
elif grep -qF "pinned by digest" "$WORK/refused.log"; then
  pass "the controller refuses an image by tag"
else
  fail "an image by tag" "refused for another reason: $(cat "$WORK/refused.log")"
fi

# Two replicas, as the Deployment runs them (ADR-0014): A starts first and must lead; B must
# only wait, until A stops near the end.
controller() { # identity, log
  POD_NAME="$1" KUBECONFIG="$CTL_KUBECONFIG" FAUBOURG_BOOTSTRAP_IMAGE="$IMAGE" \
    FAUBOURG_DEFAULT_SCRIPT=ConfigMap/faubourg-install RUST_LOG=info,kube=warn \
    FAUBOURG_PROVIDER_API_SERVER=https://kubernetes.default.svc \
    "$BIN" >"$2" 2>&1 &
}
LOGS=("$WORK/controller.log" "$WORK/standby.log")
echo "controller-test: starting two controllers"
controller ctl-a "$WORK/controller.log"
CTL_PID=$!
for _ in $(seq 1 30); do grep -qF 'starting the Host controller' "$WORK/controller.log" && break; sleep 1; done
controller ctl-b "$WORK/standby.log"
STANDBY_PID=$!

# The admission binding takes a moment to take effect; the controller retries a refused Job.

eventually() { # description, seconds, command...
  local what=$1 secs=$2; shift 2
  for _ in $(seq 1 "$secs"); do
    if "$@" >/dev/null 2>&1; then pass "$what"; return 0; fi
    sleep 1
  done
  fail "$what" "not within ${secs}s"
  return 0
}
never() { # description, seconds, command...: the command must stay false for that long
  local what=$1 secs=$2; shift 2
  for _ in $(seq 1 "$secs"); do
    if "$@" >/dev/null 2>&1; then fail "$what" "it happened"; return 0; fi
    sleep 1
  done
  pass "$what"
}
not() { ! "$@"; }
phase_is() { # host, phase[, reason]
  local got
  got="$(kubectl get host "$1" -o json 2>/dev/null \
    | jq -r '[.status.phase, (.status.conditions // [] | map(select(.type == "Ready"))[0].reason)] | join(" ")')"
  [ "${got%% *}" = "$2" ] && { [ -z "${3:-}" ] || [ "${got#* }" = "$3" ]; }
}
job_exists() { kubectl -n "$CREDS" get job "$1" >/dev/null 2>&1; }
jobs_of() { kubectl -n "$CREDS" get jobs -l "faubourg.firestoned.io/host=$1" -o name 2>/dev/null | sort | tr '\n' ' '; }
jobs_are() { [ "$(jobs_of "$1")" = "$2" ]; }

host() { # name, zone, address, method
  local ssh='"ssh": {"port": 22, "secretRef": {"name": "hv01-ssh"}},'
  [ "$4" = None ] && ssh=''
  kubectl apply -f - >/dev/null <<EOF
{"apiVersion": "faubourg.firestoned.io/v1alpha1", "kind": "Host", "metadata": {"name": "$1"},
 "spec": {"zoneRef": "$2", "address": "$3", $ssh "bootstrap": {"method": "$4"}}}
EOF
}

kubectl apply -f - >/dev/null <<'EOF'
{"apiVersion": "faubourg.firestoned.io/v1alpha1", "kind": "AvailabilityZone",
 "metadata": {"name": "az1"}, "spec": {"storage": {"mode": "Local"}}}
EOF

holder() { kubectl -n faubourg-system get lease faubourg-controller -o jsonpath='{.spec.holderIdentity}'; }
holder_is() { [ "$(holder)" = "$1" ]; }
standby_acts() { grep -qE 'starting the Host controller|phase host=|created bootstrap Job' "$WORK/standby.log"; }

echo "--- one leader (ADR-0014)"
eventually "the first controller holds the Lease" 30 holder_is ctl-a
eventually "the second waits to lead" 30 grep -qF 'waiting to lead' "$WORK/standby.log"
never "and does nothing else" 5 standby_acts

echo "--- a Host gets its Provider, then its Job (ADR-0011)"
host hv01 az1 "$ADDR1" Script
eventually "faubourg creates the host's Provider" 60 kubectl -n "$BANLIEUE" get provider hv01
eventually "no Job before the Provider has an identity" 30 phase_is hv01 Pending AwaitingProviderIdentity
# banlieue's operator, simulated: it reports the Provider's identity.
identity() {
  kubectl -n "$BANLIEUE" patch provider "$1" --subresource=status --type=merge \
    -p "{\"status\": {\"workload\": {\"mode\": \"External\", \"namespace\": \"$BANLIEUE\",
      \"serviceAccountName\": \"banlieue-provider-cloud-hypervisor-$1\"}}}" >/dev/null
}
identity hv01
eventually "the Job is created and admitted" 90 job_exists bootstrap-hv01-g1
eventually "the Host is Bootstrapping" 30 phase_is hv01 Bootstrapping BootstrapJobRunning
eventually "the Job's pod runs the pinned image" 60 bash -c \
  "kubectl -n $CREDS get pods -l batch.kubernetes.io/job-name=bootstrap-hv01-g1 -o json \
   | jq -e '.items[0].spec.containers[0].image == \"$IMAGE\"'"

echo "--- cordoning runs nothing"
kubectl patch host hv01 --type=merge -p '{"spec": {"cordoned": true}}' >/dev/null
never "no new Job after a cordon" 10 job_exists bootstrap-hv01-g2
eventually "the Host still has only its first Job" 5 jobs_are hv01 "job.batch/bootstrap-hv01-g1 "

echo "--- changed inputs replace the Job"
kubectl patch host hv01 --type=merge -p "{\"spec\": {\"address\": \"$ADDR1B\"}}" >/dev/null
eventually "the stale Job goes and a new one comes" 60 jobs_are hv01 "job.batch/bootstrap-hv01-g3 "

echo "--- a classical key exchange is asked for only by the Host that allows it (ADR-0020)"
kex_is() { # job, value: FAUBOURG_KEY_EXCHANGE in the Job is that value ("" when absent)
  kubectl -n "$CREDS" get job "$1" -o json | jq -e --arg v "$2" '
    (.spec.template.spec.containers[0].env // [] | map(select(.name == "FAUBOURG_KEY_EXCHANGE"))[0].value // "") == $v' >/dev/null
}
weak_kex() { # host: it carries WeakKeyExchange=True, ClassicalAllowed
  kubectl get host "$1" -o json | jq -e '.status.conditions // []
    | any(.type == "WeakKeyExchange" and .status == "True" and .reason == "ClassicalAllowed")' >/dev/null
}
eventually "by default the Job does not name a key exchange" 5 kex_is bootstrap-hv01-g3 ""
never "and the Host is not flagged" 3 weak_kex hv01
if kubectl patch host hv01 --type=merge -p '{"spec": {"ssh": {"keyExchange": "Curve25519"}}}' >/dev/null 2>&1; then
  fail "the CRD refuses an unknown key exchange" "it was accepted"
else
  pass "the CRD refuses an unknown key exchange"
fi
kubectl patch host hv01 --type=merge -p '{"spec": {"ssh": {"keyExchange": "Classical"}}}' >/dev/null
eventually "allowing it is a changed input: a new Job" 60 jobs_are hv01 "job.batch/bootstrap-hv01-g4 "
eventually "which is admitted asking for Classical" 5 kex_is bootstrap-hv01-g4 Classical
eventually "and the Host says so: WeakKeyExchange" 30 weak_kex hv01

echo "--- hybrid signatures are required only by the Host that asks for them (ADR-0022)"
sigs_is() { # job, value: FAUBOURG_SIGNATURES in the Job is that value ("" when absent)
  kubectl -n "$CREDS" get job "$1" -o json | jq -e --arg v "$2" '
    (.spec.template.spec.containers[0].env // [] | map(select(.name == "FAUBOURG_SIGNATURES"))[0].value // "") == $v' >/dev/null
}
eventually "by default the Job does not name its signatures" 5 sigs_is bootstrap-hv01-g4 ""
if kubectl patch host hv01 --type=merge -p '{"spec": {"ssh": {"signatures": "Ed25519"}}}' >/dev/null 2>&1; then
  fail "the CRD refuses unknown signatures" "they were accepted"
else
  pass "the CRD refuses unknown signatures"
fi
kubectl patch host hv01 --type=merge -p '{"spec": {"ssh": {"signatures": "PostQuantum"}}}' >/dev/null
eventually "requiring them is a changed input: a new Job" 60 jobs_are hv01 "job.batch/bootstrap-hv01-g5 "
eventually "which is admitted asking for PostQuantum" 5 sigs_is bootstrap-hv01-g5 PostQuantum
eventually "and still asking for the Classical exchange" 5 kex_is bootstrap-hv01-g5 Classical

echo "--- a bootstrapped Host switched to None keeps a valid Provider (ADR-0011, amended)"
SPEC_MANAGER=faubourg.firestoned.io/host-provider-spec
LABEL_MANAGER=faubourg.firestoned.io/host-controller
owns_spec() { # provider, manager: that manager owns the class and the endpoint
  kubectl -n "$BANLIEUE" get provider "$1" -o json --show-managed-fields | jq -e --arg m "$2" '
    .metadata.managedFields | map(select(.manager == $m and .operation == "Apply"))
    | any((.fieldsV1."f:spec" // {}) as $s
          | ($s | has("f:providerClassRef")) and (($s."f:connection" // {}) | has("f:endpoint")))'
}
spec_kept() { # provider, endpoint
  kubectl -n "$BANLIEUE" get provider "$1" -o json | jq -e --arg e "$2" '
    .spec.providerClassRef.name == "cloud-hypervisor" and .spec.connection.endpoint == $e'
}
cordon_label() { # provider
  [ "$(kubectl -n "$BANLIEUE" get provider "$1" -o jsonpath='{.metadata.labels.faubourg\.firestoned\.io/cordoned}')" = true ] &&
    [ "$(kubectl -n "$BANLIEUE" get provider "$1" -o jsonpath='{.metadata.labels.banlieue\.io/unschedulable}')" = true ]
}
host hv06 az1 hv06.home.example Script
managers() { # provider: who owns what in its spec, for a failure's context
  kubectl -n "$BANLIEUE" get provider "$1" -o json --show-managed-fields \
    | jq -c '.metadata.managedFields[] | {manager, operation, subresource, spec: .fieldsV1."f:spec"}'
}
before=$failures
eventually "a bootstrapped Host's Provider spec has its own field manager" 60 owns_spec hv06 "$SPEC_MANAGER"
[ "$failures" -eq "$before" ] || managers hv06
eventually "and the labels' manager owns no spec" 5 not owns_spec hv06 "$LABEL_MANAGER"
kubectl patch host hv06 --type=merge -p '{"spec": {"bootstrap": {"method": "None"}, "cordoned": true}}' >/dev/null
eventually "switched to None, its Provider is still labelled" 30 cordon_label hv06
eventually "and keeps its class and endpoint" 5 spec_kept hv06 ch://hv06.home.example
# A Provider as a v0.1 controller left it: spec and labels under one manager.
host hv07 az1 hv07.home.example None
kubectl apply --server-side --field-manager="$LABEL_MANAGER" -f - >/dev/null <<EOF
{"apiVersion": "banlieue.io/v1alpha1", "kind": "Provider",
 "metadata": {"name": "hv07", "namespace": "$BANLIEUE", "labels": {"faubourg.firestoned.io/host": "hv07"}},
 "spec": {"providerClassRef": {"name": "cloud-hypervisor"}, "connection": {"endpoint": "ch://hv07.home.example"}}}
EOF
kubectl patch host hv07 --type=merge -p '{"spec": {"cordoned": true}}' >/dev/null
eventually "a v0.1-owned Provider of an adopted Host is still labelled" 30 cordon_label hv07
eventually "and keeps its class and endpoint" 5 spec_kept hv07 ch://hv07.home.example
before=$failures
eventually "its spec moved to the spec manager" 5 owns_spec hv07 "$SPEC_MANAGER"
[ "$failures" -eq "$before" ] || managers hv07
if grep -F 'reconcile failed' "$WORK/controller.log" | grep -q 'hv0[67]'; then
  fail "the switched Hosts" "$(grep -F 'reconcile failed' "$WORK/controller.log" | grep 'hv0[67]' | head -2)"
else pass "and neither reconcile failed"; fi
kubectl delete host hv06 hv07 >/dev/null

echo "--- an unpinned script gets no Job (ADR-0013)"
kubectl apply -f - >/dev/null <<JSON
{"apiVersion": "faubourg.firestoned.io/v1alpha1", "kind": "Host", "metadata": {"name": "hv10"},
 "spec": {"zoneRef": "az1", "address": "hv10.home.example",
  "ssh": {"port": 22, "secretRef": {"name": "hv01-ssh"}},
  "bootstrap": {"method": "Script", "scriptRef": {"kind": "ConfigMap", "name": "faubourg-install", "key": "other.sh"}}}}
JSON
eventually "a source and key the policy does not pin fails the Host" 30 phase_is hv10 Failed ScriptNotPinned
never "and gets no Provider" 5 kubectl -n "$BANLIEUE" get provider hv10
never "and no Job" 5 job_exists bootstrap-hv10-g1
kubectl delete host hv10 >/dev/null

echo "--- a re-pin rolls out one host at a time and halts at a failure (ADR-0013)"
bootstrapped() { # host: as if a bootstrap under other inputs had succeeded
  kubectl patch host "$1" --subresource=status --type=merge \
    -p "{\"status\": {\"bootstrappedInputs\": \"$(printf '0%.0s' $(seq 64))\"}}" >/dev/null
}
condition_is() { # host, type, status, reason
  kubectl get host "$1" -o json | jq -e --arg t "$2" --arg s "$3" --arg r "$4" \
    '.status.conditions // [] | any(.type == $t and .status == $s and .reason == $r)'
}
REBOOT=faubourg.firestoned.io/rebootstrap=true
rebootstraps_are() { # count
  [ "$(kubectl -n "$CREDS" get jobs -l "$REBOOT" -o name | wc -l)" -eq "$1" ]
}
more_than_one() { ! rebootstraps_are 0 && ! rebootstraps_are 1; }
for h in hv08 hv09; do
  host "$h" az1 "$h.home.example" Script
  eventually "$h waits for its Provider's identity" 60 phase_is "$h" Pending AwaitingProviderIdentity
  bootstrapped "$h"
done
identity hv08; identity hv09
eventually "one re-bootstrap starts" 60 rebootstraps_are 1
first="$(kubectl -n "$CREDS" get jobs -l "$REBOOT" -o jsonpath='{.items[0].metadata.labels.faubourg\.firestoned\.io/host}')"
other=hv08; [ "$first" = hv08 ] && other=hv09
eventually "the other waits for a slot" 30 condition_is "$other" BootstrapCurrent False RolloutWaiting
never "and only one runs" 5 more_than_one
# The bootstrap image here is pause, which never exits: fail the re-bootstrap by its deadline.
first_job="$(kubectl -n "$CREDS" get jobs -l "$REBOOT,faubourg.firestoned.io/host=$first" -o name)"
kubectl -n "$CREDS" patch "$first_job" --type=merge -p '{"spec": {"activeDeadlineSeconds": 1}}' >/dev/null
eventually "a failed re-bootstrap halts the rollout" 60 condition_is "$other" BootstrapCurrent False RolloutHalted
eventually "and the failed Host says so" 30 phase_is "$first" Failed
kubectl -n "$CREDS" delete jobs -l "$REBOOT,faubourg.firestoned.io/host=$first" >/dev/null
# Either Host may take the freed slot: the one whose Job was deleted is still due too.
not_halted() { rebootstraps_are 1 && ! condition_is "$other" BootstrapCurrent False RolloutHalted; }
eventually "deleting the failed Job lets the rollout go on" 60 not_halted
kubectl delete host hv08 hv09 >/dev/null

echo "--- the zone's class decides how its hosts are driven (ADR-0018)"
zone_reason() { # zone, Ready reason
  kubectl get availabilityzone "$1" -o json \
    | jq -e --arg r "$2" '.status.conditions // [] | any(.type == "Ready" and .reason == $r)'
}
kubectl patch providerclass cloud-hypervisor --type=merge -p '{"spec": {"deployment": "Managed"}}' >/dev/null
host hv05 az1 hv05.home.example Script
eventually "a Managed cloud-hypervisor class fails the Host" 30 phase_is hv05 Failed ProviderBackendUnsupported
never "and creates no Provider" 5 kubectl -n "$BANLIEUE" get provider hv05
eventually "and the zone says so" 30 zone_reason az1 ProviderBackendUnsupported
kubectl patch providerclass cloud-hypervisor --type=merge -p '{"spec": {"deployment": "External"}}' >/dev/null
eventually "a class put right lets the Host through" 30 phase_is hv05 Pending AwaitingProviderIdentity
kubectl delete host hv05 >/dev/null
kubectl apply -f - >/dev/null <<'JSON'
{"apiVersion": "banlieue.io/v1alpha1", "kind": "ProviderClass", "metadata": {"name": "firecracker"},
 "spec": {"backend": "firecracker", "deployment": "External"}}
JSON
kubectl apply -f - >/dev/null <<'JSON'
{"apiVersion": "faubourg.firestoned.io/v1alpha1", "kind": "AvailabilityZone",
 "metadata": {"name": "az-fc"}, "spec": {"providerClassRef": {"name": "firecracker"}}}
JSON
host hv14 az-fc hv14.home.example None
eventually "a host of a backend with no driver yet is refused" 30 phase_is hv14 Failed ProviderBackendUnsupported
eventually "and so is its zone" 30 zone_reason az-fc ProviderBackendUnsupported
if out="$(kubectl patch availabilityzone az-fc --type=merge \
  -p '{"spec": {"providerClassRef": {"name": "cloud-hypervisor"}}}' 2>&1)"; then
  fail "a zone's class is immutable" "changed"
elif grep -qF "cannot change" <<<"$out"; then pass "a zone's class cannot change"
else fail "a zone's class is immutable" "refused for another reason: $out"; fi
if out="$(kubectl patch availabilityzone az-fc --type=json \
  -p '[{"op": "remove", "path": "/spec/providerClassRef"}]' 2>&1)"; then
  fail "a zone's class cannot go" "removed"
elif grep -qF "cannot change" <<<"$out"; then pass "nor be removed"
else fail "a zone's class cannot go" "refused for another reason: $out"; fi
kubectl delete host hv14 >/dev/null
kubectl delete availabilityzone az-fc >/dev/null

echo "--- a libvirt zone (ADR-0018 decisions 6 to 9)"
kubectl apply -f - >/dev/null <<'JSON'
{"apiVersion": "banlieue.io/v1alpha1", "kind": "ProviderClass", "metadata": {"name": "libvirt"},
 "spec": {"backend": "libvirt", "image": {"repository": "registry.internal:5000/banlieue", "tag": "v0.0.0"}}}
JSON
kubectl apply -f - >/dev/null <<'JSON'
{"apiVersion": "faubourg.firestoned.io/v1alpha1", "kind": "AvailabilityZone",
 "metadata": {"name": "az-kvm"}, "spec": {"providerClassRef": {"name": "libvirt"}}}
JSON
host kvm01 az-kvm kvm01.home.example Script
eventually "a libvirt zone without its connection fails its hosts" 30 phase_is kvm01 Failed ProviderConnectionInvalid
eventually "and says so itself" 30 zone_reason az-kvm ProviderConnectionInvalid
never "and its host gets no Provider" 5 kubectl -n "$BANLIEUE" get provider kvm01
libvirt_provider() { # name, ProviderReachable status
  jq -nc --arg n "$1" --arg ns "$BANLIEUE" '{apiVersion: "banlieue.io/v1alpha1", kind: "Provider",
    metadata: {name: $n, namespace: $ns},
    spec: {providerClassRef: {name: "libvirt"},
           connection: {endpoint: ("qemu+tls://" + $n + ".home.example/system"),
                        credentialsRef: {name: "faubourg-kvm-client"}}}}' | kubectl apply -f - >/dev/null
  local gen
  gen="$(kubectl -n "$BANLIEUE" get provider "$1" -o jsonpath='{.metadata.generation}')"
  jq -nc --argjson g "$gen" --arg r "$2" --arg ns "$BANLIEUE" '{status: {
    conditions: [
      {type: "Ready", status: "True", reason: "Test", message: "", observedGeneration: $g,
       lastTransitionTime: "2026-11-07T00:00:00Z"},
      {type: "ProviderReachable", status: $r, reason: "Test", message: "", observedGeneration: $g,
       lastTransitionTime: "2026-11-07T00:00:00Z"}],
    workload: {mode: "Managed", namespace: $ns, heartbeat: "Alive"}}}' \
    | kubectl -n "$BANLIEUE" patch provider "$1" --subresource=status --type=merge --patch-file=/dev/stdin >/dev/null
}
label_is() { # provider, label key, value
  [ "$(kubectl -n "$BANLIEUE" get provider "$1" -o json | jq -r --arg k "$2" '.metadata.labels[$k] // ""')" = "$3" ]
}
# banlieue's own policy (v0.6.1, banlieue ADR-0157): whoever sets or changes a Provider's
# connection must be able to get or `reference` the Secret it names. faubourg's controller reads
# no Secret; it holds `reference` on Secrets in banlieue's namespace, and its own
# faubourg-provider-connection policy bounds what it names (ADR-0018, amended).
as_controller=system:serviceaccount:faubourg-system:faubourg-controller
if [ "$(kubectl auth can-i reference secrets -n "$BANLIEUE" --as="$as_controller" 2>/dev/null || true)" = yes ] \
  && [ "$(kubectl auth can-i get secrets -n "$BANLIEUE" --as="$as_controller" || true)" = no ]; then
  pass "the controller may reference Secrets in banlieue's namespace, and still read none"
else fail "the controller's Secret grant" "is not reference-only"; fi
# Without that grant, banlieue refuses the libvirt Provider, and the Host says why.
kubectl -n "$BANLIEUE" delete rolebinding faubourg-controller-provider-credentials >/dev/null
kubectl patch availabilityzone az-kvm --type=merge -p '{"spec": {"libvirt": {
  "credentialsRef": {"name": "faubourg-kvm-client"}, "caBundleRef": {"name": "faubourg-kvm-ca"}}}}' >/dev/null
eventually "without reference, banlieue refuses faubourg's libvirt Provider, and the Host says why" 60 \
  phase_is kvm01 Failed ProviderApplyRefused
never "and gets no Job" 5 job_exists bootstrap-kvm01-g1
libvirt_provider kvm02 False
host kvm02 az-kvm kvm02.home.example None
eventually "but labelling an adopted libvirt Provider moves no credential, and is admitted" 60 \
  label_is kvm02 faubourg.firestoned.io/host kvm02
kubectl apply -f "$ROOT/deploy/rbac/controller.yaml" >/dev/null
connection_is() { # provider, endpoint, credential
  kubectl -n "$BANLIEUE" get provider "$1" -o json | jq -e --arg e "$2" --arg c "$3" '
    .spec.connection.endpoint == $e and .spec.connection.credentialsRef.name == $c
    and .spec.connection.caBundle.configMapRef.name == "faubourg-kvm-ca"
    and (.spec.connection.insecureSkipTLSVerify // false) == false'
}
eventually "with reference, faubourg creates the libvirt Provider with the zone's connection, past both policies" 90 \
  connection_is kvm01 qemu+tls://kvm01.home.example/system faubourg-kvm-client
eventually "its Job is created without waiting for an identity" 60 job_exists bootstrap-kvm01-g1
libvirt_job_mints_nothing() {
  local j
  j="$(kubectl -n "$CREDS" get job bootstrap-kvm01-g1 -o json)"
  jq -e '[.spec.template.spec.volumes[].name] | (index("kube-api") == null and index("provider-ca") == null)' \
    <<<"$j" >/dev/null \
    && jq -e '.spec.template.spec.containers[0].env | all(.name | startswith("FAUBOURG_PROVIDER") | not)' \
      <<<"$j" >/dev/null
}
eventually "another Host's Job names no signatures (ADR-0022)" 5 sigs_is bootstrap-kvm01-g1 ""
if libvirt_job_mints_nothing; then pass "and it mints nothing: no API access, no provider variables"
else fail "the libvirt Job" "carries API access or provider variables"; fi
kubectl delete host kvm01 >/dev/null
never "and is not Ready on a pod's heartbeat while its provider cannot reach it" 5 phase_is kvm02 Ready
libvirt_provider kvm02 True
eventually "it is Ready once its provider reaches it" 30 phase_is kvm02 Ready ProviderHealthy
libvirt_provider kvm02 False
eventually "and Degraded when it no longer does" 30 phase_is kvm02 Degraded ProviderUnreachable
libvirt_provider kvm02 True
eventually "and Ready again" 30 phase_is kvm02 Ready ProviderHealthy
kubectl patch host kvm02 --type=merge -p '{"spec": {"maintenance": "Drain"}}' >/dev/null
eventually "a libvirt drain moves nothing and says so" 30 condition_is kvm02 Drained False MovesUnsupported
eventually "but cordons the host" 30 label_is kvm02 banlieue.io/unschedulable true
kubectl delete host kvm02 >/dev/null
kubectl delete availabilityzone az-kvm >/dev/null

echo "--- one machine, one Host (ADR-0018 decision 10)"
host hv15 az1 hv15.home.example None
host hv16 az1 hv15.home.example None
eventually "two Hosts at one address both fail" 30 phase_is hv15 Failed DuplicateAddress
eventually "the other too" 30 phase_is hv16 Failed DuplicateAddress
kubectl patch host hv16 --type=merge -p '{"spec": {"address": "hv16.home.example"}}' >/dev/null
eventually "moving one away frees the other" 30 phase_is hv15 Pending AwaitingProvider
eventually "and itself" 30 phase_is hv16 Pending AwaitingProvider
kubectl delete host hv15 hv16 >/dev/null

echo "--- the zone gates the bootstrap"
host hv02 az9 hv02.home.example Script
eventually "a Host in a missing zone is Pending" 30 phase_is hv02 Pending ZoneNotFound
never "and gets no Job" 5 job_exists bootstrap-hv02-g1

echo "--- an adopted Host follows its labelled Provider"
host hv03 az1 hv03.home.example None
eventually "an adopted Host waits for its Provider" 30 phase_is hv03 Pending AwaitingProvider
provider() { # name[, host it is labelled with (default hv03)]
  local h=${2:-hv03}
  kubectl apply -f - >/dev/null <<EOF
{"apiVersion": "banlieue.io/v1alpha1", "kind": "Provider",
 "metadata": {"name": "$1", "namespace": "$BANLIEUE", "labels": {"faubourg.firestoned.io/host": "$h"}},
 "spec": {"providerClassRef": {"name": "cloud-hypervisor"}, "connection": {"endpoint": "$h.home.example"}}}
EOF
  local gen
  gen="$(kubectl -n "$BANLIEUE" get provider "$1" -o jsonpath='{.metadata.generation}')"
  kubectl -n "$BANLIEUE" patch provider "$1" --subresource=status --type=merge -p "{\"status\": {
    \"conditions\": [{\"type\": \"Ready\", \"status\": \"True\", \"reason\": \"Test\", \"message\": \"\",
      \"observedGeneration\": $gen, \"lastTransitionTime\": \"2026-11-07T00:00:00Z\"}],
    \"workload\": {\"namespace\": \"$BANLIEUE\", \"heartbeat\": \"Alive\"}}}" >/dev/null
}
provider hv03
eventually "the Host is Ready from a healthy Provider" 30 phase_is hv03 Ready ProviderHealthy
eventually "faubourg labels the adopted Provider with its zone" 30 bash -c \
  "[ \"\$(kubectl -n $BANLIEUE get provider hv03 -o jsonpath='{.metadata.labels.faubourg\\.firestoned\\.io/zone}')\" = az1 ]"
if kubectl -n "$BANLIEUE" get provider hv03 -o json --show-managed-fields \
   | jq -e '.metadata.managedFields | map(select(.manager == "faubourg.firestoned.io/host-controller")) | any(.fieldsV1 | has("f:spec"))' >/dev/null; then
  fail "the adopted Provider" "faubourg owns spec fields"
else pass "and never writes its spec"; fi
eventually "status names the Provider" 5 bash -c \
  "[ \"\$(kubectl get host hv03 -o jsonpath='{.status.providerRef}')\" = hv03 ]"
provider hv03-copy
eventually "two labelled Providers: Degraded, none picked" 30 phase_is hv03 Degraded ProviderAmbiguous

echo "--- a zone reports its hosts (ADR-0015)"
zone() { # name, storage mode
  kubectl apply -f - >/dev/null <<EOF
{"apiVersion": "faubourg.firestoned.io/v1alpha1", "kind": "AvailabilityZone",
 "metadata": {"name": "$1"}, "spec": {"storage": {"mode": "$2"}}}
EOF
}
zone_is() { # zone, Ready status, reason, hosts, readyHosts, cordonedHosts
  kubectl get availabilityzone "$1" -o json | jq -e --arg s "$2" --arg r "$3" \
    --argjson h "$4" --argjson rh "$5" --argjson c "$6" '
    .status.hosts == $h and .status.readyHosts == $rh and .status.cordonedHosts == $c
    and (.status.conditions | any(.type == "Ready" and .status == $s and .reason == $r))'
}
zone zh-a Local
zone zh-shared Shared
zone zh-b Local
eventually "a zone with no hosts is not Ready" 30 zone_is zh-a False NoHosts 0 0 0
eventually "a Shared zone is refused (ADR-0004)" 30 zone_is zh-shared False StorageModeUnsupported 0 0 0
host hv13 zh-a hv13.home.example None
provider hv13 hv13
eventually "a zone whose host is Ready is Ready" 60 zone_is zh-a True HostsReady 1 1 0
banlieue_zone_is() { # provider, expected banlieue.io/zone value ("" for none)
  [ "$(kubectl -n "$BANLIEUE" get provider "$1" -o jsonpath='{.metadata.labels.banlieue\.io/zone}')" = "$2" ]
}
eventually "a member host's Provider carries banlieue's zone key (ADR-0017)" 30 banlieue_zone_is hv13 zh-a
match_is() { # zone, HostsMatch status, reason
  kubectl get availabilityzone "$1" -o json | jq -e --arg s "$2" --arg r "$3" \
    '.status.conditions | any(.type == "HostsMatch" and .status == $s and .reason == $r)' >/dev/null
}
eventually "a Provider reporting no VMM or CPU is HostsUnreported (ADR-0017)" 30 \
  match_is zh-a Unknown HostsUnreported
kubectl -n "$BANLIEUE" patch provider hv13 --subresource=status --type=merge -p '{"status": {
  "failureDomains": [{"name": "hv13", "attributes": {"raw": {"vmm": "cloud-hypervisor v53.0", "cpuModel": "test cpu"}}}]}}' >/dev/null
eventually "a Provider's report wakes the zone: HostsMatch" 30 match_is zh-a True HostsMatch
kubectl patch host hv13 --type=merge -p '{"spec": {"cordoned": true}}' >/dev/null
eventually "a zone whose only Ready host is cordoned is not" 30 zone_is zh-a False AllReadyHostsCordoned 1 1 1
kubectl patch host hv13 --type=merge -p '{"spec": {"zoneRef": "zh-b", "cordoned": false}}' >/dev/null
eventually "a host moving out empties its old zone" 30 zone_is zh-a False NoHosts 0 0 0
eventually "and counts in its new one" 30 zone_is zh-b True HostsReady 1 1 0
eventually "and banlieue's zone key follows it" 30 banlieue_zone_is hv13 zh-b
kubectl patch host hv13 --type=merge -p '{"spec": {"zoneRef": "zh-shared"}}' >/dev/null
eventually "a refused zone states no banlieue zone" 30 banlieue_zone_is hv13 ""
kubectl patch host hv13 --type=merge -p '{"spec": {"zoneRef": "zh-gone"}}' >/dev/null
eventually "nor does a zone that does not exist" 30 banlieue_zone_is hv13 ""
if kubectl get availabilityzone zh-a -o json --show-managed-fields | jq -e '
   .metadata.managedFields | map(select(.manager == "faubourg.firestoned.io/zone-controller"))
   | all(.subresource == "status")' >/dev/null; then
  pass "the zone controller writes status only"
else fail "the zone controller" "writes more than status"; fi
kubectl delete host hv13 >/dev/null
kubectl -n "$BANLIEUE" delete provider hv13 >/dev/null
kubectl delete availabilityzone zh-a zh-shared zh-b >/dev/null

echo "--- draining a host asks banlieue to move its VMs (ADR-0017)"
# banlieue is played by hand: VMs scheduled on the host, and each move's phase set directly.
kubectl create namespace apps >/dev/null
host hvd1 az1 hvd1.home.example None
provider hvd1 hvd1
eventually "the host to drain is Ready" 60 phase_is hvd1 Ready
vm() { # name, provider it is scheduled on
  kubectl apply -f - >/dev/null <<EOF
{"apiVersion": "banlieue.io/v1alpha1", "kind": "VirtualMachine", "metadata": {"name": "$1", "namespace": "apps"},
 "spec": {"classRef": {"name": "small"}, "imageRef": {"name": "img"}}}
EOF
  kubectl -n apps patch virtualmachine "$1" --subresource=status --type=merge -p "{\"status\": {
    \"scheduled\": {\"providerName\": \"$2\", \"providerClass\": \"cloud-hypervisor\", \"failureDomain\": \"$2\"}}}" >/dev/null
}
vm sealed-0 hvd1
vm web-0 hvd1
vm elsewhere-0 not-this-host
moves_of() {
  kubectl -n apps get virtualmachinemoves -l faubourg.firestoned.io/host=hvd1 -o json \
    | jq -r '[.items[].spec.vmRef.name] | sort | join(" ")'
}
moves_are() { [ "$(moves_of)" = "$1" ]; }
move_name() {
  kubectl -n apps get virtualmachinemoves -l faubourg.firestoned.io/host=hvd1 -o json \
    | jq -r --arg vm "$1" '.items[] | select(.spec.vmRef.name == $vm) | .metadata.name'
}
move_phase() { # vm, phase[, Admitted=False reason]
  local adm=""
  [ -n "${3:-}" ] && adm=", \"conditions\": [{\"type\": \"Admitted\", \"status\": \"False\", \"reason\": \"$3\", \"message\": \"\", \"lastTransitionTime\": \"2026-11-14T00:00:00Z\"}]"
  kubectl -n apps patch virtualmachinemove "$(move_name "$1")" --subresource=status --type=merge \
    -p "{\"status\": {\"phase\": \"$2\"$adm}}" >/dev/null
}
drained_is() { # host, status, reason[, text the message contains]
  kubectl get host "$1" -o json | jq -e --arg s "$2" --arg r "$3" --arg m "${4:-}" '
    .status.conditions | any(.type == "Drained" and .status == $s and .reason == $r and (.message | contains($m)))' >/dev/null
}
no_drained() { kubectl get host "$1" -o json | jq -e '.status.conditions | all(.type != "Drained")' >/dev/null; }
unschedulable_is() { # provider, expected value ("" for none)
  [ "$(kubectl -n "$BANLIEUE" get provider "$1" -o jsonpath='{.metadata.labels.banlieue\.io/unschedulable}')" = "$2" ]
}
move_count() { kubectl -n apps get virtualmachinemoves -o name | wc -l | tr -d ' '; }
more_than_two_moves() { [ "$(move_count)" -gt 2 ]; }
kubectl patch host hvd1 --type=merge -p '{"spec": {"maintenance": "Drain"}}' >/dev/null
eventually "a drain cordons the host" 30 unschedulable_is hvd1 true
eventually "one move, for the first VM" 30 moves_are sealed-0
if kubectl -n apps get virtualmachinemove "$(move_name sealed-0)" -o json | jq -e '.spec | has("target") | not' >/dev/null; then
  pass "the move leaves the destination to banlieue"
else fail "the move" "names a target"; fi
eventually "the host is Draining" 30 drained_is hvd1 False Draining
never "one move at a time" 5 moves_are "sealed-0 web-0"
move_phase sealed-0 Rejected VTPMNotMovable
eventually "a rejected move frees the slot for the next VM" 40 moves_are "sealed-0 web-0"
eventually "and the blocked VM is named with banlieue's reason" 30 \
  drained_is hvd1 False MovesBlocked "apps/sealed-0 (VTPMNotMovable)"
never "the rejected move is never asked again" 5 more_than_two_moves
move_phase web-0 Copying
kubectl patch host hvd1 --type=merge -p '{"spec": {"maintenance": "None"}}' >/dev/null
eventually "ending the drain cancels the move still copying" 40 moves_are sealed-0
eventually "and keeps the rejected one; Drained goes" 30 no_drained hvd1
eventually "the drain's cordon goes with it" 30 unschedulable_is hvd1 ""
if kubectl -n apps get virtualmachine sealed-0 web-0 elsewhere-0 >/dev/null 2>&1; then pass "no VM was deleted"
else fail "the VMs" "one was deleted"; fi
SA=system:serviceaccount:faubourg-system:faubourg-controller
for verb in patch update delete; do
  if [ "$(kubectl auth can-i "$verb" virtualmachines.banlieue.io -n apps --as="$SA")" = no ]; then
    pass "the controller cannot $verb a VirtualMachine"
  else fail "RBAC" "the controller can $verb a VirtualMachine"; fi
done
for verb in create delete list; do
  if [ "$(kubectl auth can-i "$verb" virtualmachinemoves.banlieue.io -n apps --as="$SA")" = yes ]; then
    pass "the controller can $verb a VirtualMachineMove"
  else fail "RBAC" "the controller cannot $verb a VirtualMachineMove"; fi
done
if [ "$(kubectl auth can-i patch virtualmachinemoves.banlieue.io -n apps --as="$SA")" = no ]; then
  pass "and cannot change one"
else fail "RBAC" "the controller can patch a VirtualMachineMove"; fi
kubectl delete host hvd1 >/dev/null
kubectl -n "$BANLIEUE" delete provider hvd1 >/dev/null
kubectl delete namespace apps --wait=false >/dev/null

echo "--- the CRD refuses a long Host name"
LONG="h$(printf 'a%.0s' $(seq 1 63))"
if out="$(host "$LONG" az1 hv04.home.example None 2>&1)"; then
  fail "a 64-character Host name" "admitted"
elif grep -qF "at most 63 characters" <<<"$out"; then
  pass "a 64-character Host name is refused"
else
  fail "a 64-character Host name" "refused for another reason: $out"
fi

echo "--- deleting a Host deletes its Job"
kubectl delete host hv01 --wait=true >/dev/null
eventually "the Job is garbage collected" 60 bash -c "! kubectl -n $CREDS get job bootstrap-hv01-g5"
if kubectl -n "$BANLIEUE" get provider hv01 >/dev/null 2>&1; then pass "the Provider is kept"
else fail "the Provider" "was deleted with its Host"; fi

echo "--- the standby takes over (ADR-0014)"
never "the standby never acted while the leader ran" 1 standby_acts
kill -TERM "$CTL_PID"; wait "$CTL_PID" 2>/dev/null || true; CTL_PID=""
if grep -qF 'released the leader Lease' "$WORK/controller.log"; then pass "a leader stopping releases the Lease"
else fail "the stopping leader" "did not release: $(tail -3 "$WORK/controller.log")"; fi
eventually "the standby takes over" 10 holder_is ctl-b
eventually "and starts the controller" 10 grep -qF 'starting the Host controller' "$WORK/standby.log"
host hv12 az1 hv12.home.example None
eventually "the new leader reconciles" 30 phase_is hv12 Pending AwaitingProvider
kubectl delete host hv12 >/dev/null

echo "--- logs"
if kill -0 "$STANDBY_PID" 2>/dev/null; then pass "the controller is still running"
else fail "the controller" "exited: $(tail -5 "$WORK/standby.log")"; fi
if grep -qE "$ADDR1|$ADDR1B|hv02\.home|hv03\.home" "${LOGS[@]}"; then
  fail "the logs" "carry a Host address"
else
  pass "the logs carry no Host address"
fi
if grep -qF 'not found in local store' "${LOGS[@]}"; then
  fail "the controller's watches" "$(grep -F 'not found in local store' "${LOGS[@]}" | head -2)"
else pass "every watch event maps to a Host"; fi
# An admission denial also reads "forbidden"; only an RBAC refusal counts here.
if grep -ih 'forbidden' "${LOGS[@]}" | grep -qv 'ValidatingAdmissionPolicy'; then
  fail "RBAC" "$(grep -ih 'forbidden' "${LOGS[@]}" | grep -v ValidatingAdmissionPolicy | head -3)"
else
  pass "the controller's RBAC was enough"
fi

if [ "$failures" -ne 0 ]; then
  echo "--- controller logs"
  tail -30 "$WORK/controller.log"
  echo "--- standby"
  tail -15 "$WORK/standby.log"
  echo "controller-test: $failures failure(s)"
  exit 1
fi
echo "controller-test: all passed"
