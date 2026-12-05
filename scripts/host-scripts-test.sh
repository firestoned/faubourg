#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, faubourg
# SPDX-License-Identifier: Apache-2.0
#
# host-scripts-test.sh: faubourg's example host scripts in a fresh Debian container.
#
# examples/host/install-libvirt.sh (ADR-0018 decision 7): a fresh cloud image ships with empty
# package lists, which the first live bootstrap of a libvirt host found (2026-11-30): the script
# must refresh them when a package is missing, and touch no repository when nothing is. The
# container has no /dev/kvm and no systemd, so a run that gets through the package step stops at
# the /dev/kvm check: that message is the proof it got there.
#
# examples/host/install.sh: each banlieue verb gets the flags it takes (found live, 2026-12-02:
# preflight ran without the host settings), checked against a fake banlieue that logs its
# arguments.
#
# Needs: podman, and network access for the container's apt.
#
# Usage: scripts/host-scripts-test.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${HOST_SCRIPTS_TEST_IMAGE:-docker.io/library/debian:trixie-slim}"
CTR=faubourg-host-scripts-test
DN="CN=faubourg-kvm-client,O=faubourg"

command -v podman >/dev/null 2>&1 || { echo "host-scripts-test: podman not found" >&2; exit 1; }

WORK="$(mktemp -d)"
cleanup() { podman rm -f "$CTR" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT

failures=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1: $2"; failures=$((failures + 1)); }

# The script as an operator pins it: CLIENT_DN set, nothing else changed.
sed "s|^CLIENT_DN=\"\"\$|CLIENT_DN=\"$DN\"|" "$ROOT/examples/host/install-libvirt.sh" >"$WORK/install.sh"
grep -q "^CLIENT_DN=\"$DN\"\$" "$WORK/install.sh" || { echo "host-scripts-test: CLIENT_DN not set" >&2; exit 1; }
cp "$ROOT/examples/host/install-libvirt.sh" "$WORK/install-unset.sh"
chmod 0755 "$WORK/install.sh" "$WORK/install-unset.sh"

podman rm -f "$CTR" >/dev/null 2>&1 || true
podman run -d --name "$CTR" -v "$WORK:/t:ro,Z" "$IMAGE" sleep infinity >/dev/null
run() { podman exec -i "$CTR" sh -c "$1" </dev/null 2>&1; }
expect() { # description, command, expected message
  local out
  out="$(run "$2" || true)"
  if grep -qF "$3" <<<"$out"; then pass "$1"; else fail "$1" "$(tail -3 <<<"$out")"; fi
}

echo "--- fails closed"
expect "an empty CLIENT_DN is refused" "/t/install-unset.sh" "set CLIENT_DN"
expect "an argument is refused" "/t/install.sh x" "takes no arguments"
expect "input on stdin is refused" "echo secret | /t/install.sh" "unexpected input on stdin"

echo "--- a fresh image: empty package lists (live finding, 2026-11-30)"
run "rm -rf /var/lib/apt/lists/* && mkdir -p /var/lib/apt/lists/partial" >/dev/null
expect "the packages are installed from empty lists" "/t/install.sh" "/dev/kvm is missing"
if run "dpkg-query -W -f='\${Status}' libvirt-daemon-system" | grep -q 'install ok installed'; then
  pass "and libvirt-daemon-system is installed"
else fail "libvirt-daemon-system" "not installed"; fi

# install.sh's case below needs curl; install it while the package sources still exist.
run 'DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl >/dev/null' >/dev/null

echo "--- a rerun touches no repository"
run "rm -rf /etc/apt/sources.list /etc/apt/sources.list.d/* /var/lib/apt/lists/*" >/dev/null
expect "with every package in place and no sources, it still gets past the package step" \
  "/t/install.sh" "/dev/kvm is missing"

echo "--- install.sh: each banlieue verb gets the flags it takes (live finding, 2026-12-02)"
# preflight and status take the host settings only; install and selftest also take the release
# (the VMM and firmware). A fake banlieue, pre-placed with its digest mark so nothing is
# downloaded, logs the arguments each verb gets.
sed -e 's|^HOST_FLAGS=""$|HOST_FLAGS="--allow-virtualized-host --network-class default=br-zone"|' \
    -e 's|^RELEASE_FLAGS=""$|RELEASE_FLAGS="--vmm-version v1.0 --vmm-url https://example.com/ch"|' \
    "$ROOT/examples/host/install.sh" >"$WORK/install-ch.sh"
chmod 0755 "$WORK/install-ch.sh"
if grep -q '^HOST_FLAGS="--allow' "$WORK/install-ch.sh" && grep -q '^RELEASE_FLAGS="--vmm' "$WORK/install-ch.sh"; then
  pass "install.sh has HOST_FLAGS and RELEASE_FLAGS"
else fail "install.sh's settings" "no HOST_FLAGS or RELEASE_FLAGS to set"; fi
run 'mkdir -p /opt/faubourg/bin && printf "%s\n" "#!/bin/sh" "echo \"\$* move=\${BANLIEUE_HOST_MOVE_LISTEN:-}\" >> /tmp/banlieue-calls" >/opt/faubourg/bin/banlieue-v0.0.0 \
  && chmod 0755 /opt/faubourg/bin/banlieue-v0.0.0 \
  && echo 0000000000000000000000000000000000000000000000000000000000000000 >/opt/faubourg/bin/banlieue-v0.0.0.source-sha256 \
  && rm -f /tmp/banlieue-calls' >/dev/null
out="$(run '/t/install-ch.sh && cat /tmp/banlieue-calls' || true)"
calls() { grep -E "^host cloud-hypervisor $1( |$)" <<<"$out" || true; }
if calls preflight | grep -q -- '--allow-virtualized-host --network-class default=br-zone' \
   && ! calls preflight | grep -q -- '--vmm'; then
  pass "preflight gets the host flags and no release flags"
else fail "preflight's flags" "$(calls preflight)"; fi
if calls install | grep -q -- '--provider-binary /opt/faubourg/bin/banlieue-v0.0.0 --allow-virtualized-host --network-class default=br-zone --vmm-version v1.0 --vmm-url https://example.com/ch'; then
  pass "install gets the host flags and the release flags"
else fail "install's flags" "$(calls install)"; fi
if calls selftest | grep -q -- '--allow-virtualized-host --network-class default=br-zone --vmm-version v1.0'; then
  pass "selftest gets the host flags and the release flags"
else fail "selftest's flags" "$(calls selftest)"; fi

echo "--- install.sh: a version 2 bundle names the host's move address (ADR-0021)"
# The credential is written as the banlieue user, which banlieue's installer creates on a host.
run 'id banlieue >/dev/null 2>&1 || useradd --system banlieue; mkdir -p /etc/banlieue/credentials' >/dev/null
v1='faubourg-provider-credential v1\nprovider hv01\nnamespace banlieue-system\ntoken abc.def\nkubeconfig\napiVersion: v1\n'
v2='faubourg-provider-credential v2\nprovider hv01\nnamespace banlieue-system\ntoken abc.def\nmove-listen 192.0.2.12:7443\nkubeconfig\napiVersion: v1\n'
out="$(run "rm -f /tmp/banlieue-calls; printf '$v2' | /t/install-ch.sh && cat /tmp/banlieue-calls" || true)"
for verb in preflight install selftest; do
  if calls "$verb" | grep -q 'move=192.0.2.12:7443$'; then pass "$verb gets the move address"
  else fail "$verb's move address" "$(calls "$verb")"; fi
done
out="$(run "rm -f /tmp/banlieue-calls; printf '$v1' | /t/install-ch.sh && cat /tmp/banlieue-calls" || true)"
if calls install | grep -q 'move=$' && ! calls install | grep -q 'move=[0-9]'; then
  pass "a version 1 bundle names no move address"
else fail "a version 1 bundle" "$(calls install)"; fi
for bad in '192.0.2.12:7443;reboot' 'hv02.home.example:7443' '$(id)'; do
  b2="$(printf '%s' "$v2" | sed "s|192.0.2.12:7443|$bad|")"
  expect "a move address $bad is refused" "printf '%b' '$b2' | /t/install-ch.sh" "malformed credential bundle"
done
no_line='faubourg-provider-credential v2\nprovider hv01\nnamespace banlieue-system\ntoken abc.def\nkubeconfig\napiVersion: v1\n'
expect "a version 2 bundle without its move-listen line is refused" \
  "printf '$no_line' | /t/install-ch.sh" "malformed credential bundle"

if [ "$failures" -ne 0 ]; then echo "host-scripts-test: $failures failed"; exit 1; fi
echo "host-scripts-test: all passed"
