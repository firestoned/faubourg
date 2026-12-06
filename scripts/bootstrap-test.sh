#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, faubourg
# SPDX-License-Identifier: Apache-2.0
#
# bootstrap-test.sh: the bootstrap image against a real OpenSSH server (ADR-0010 decision 10).
# Builds the image (images/bootstrap) and a throwaway sshd host (test/sshd), then runs the
# image the way a Job does: read-only root, UID 65532, no capabilities, the credentials and the
# script mounted read-only, the termination message in /dev/termination-log.
#
# Needs: podman, ssh-keygen, jq. Every key is generated here and deleted on exit. The hybrid
# ssh-mldsa44-ed25519 keys (ADR-0022) are made and fingerprinted by the test host's own OpenSSH
# 10.6, in a container: the runner's ssh-keygen may be older and not know the type.
#
#   BT_KEEP=1   keep the images, network and work directory afterwards
#   BT_ID       a suffix for the network, container and image names, for two runs on one machine
#
# Usage: scripts/bootstrap-test.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ID="${BT_ID:+-$BT_ID}"
NET="faubourg-bt$ID"
IMG="localhost/faubourg-bootstrap:test$ID"
SSHD_IMG="localhost/faubourg-test-sshd:test$ID"
SSHD="faubourg-bt-sshd$ID"

for tool in podman ssh-keygen jq; do
  command -v "$tool" >/dev/null 2>&1 || { echo "bootstrap-test: $tool not found" >&2; exit 1; }
done

WORK="$(mktemp -d)"
cleanup() {
  podman rm -f "$SSHD" >/dev/null 2>&1 || true
  if [ "${BT_KEEP:-}" != 1 ]; then
    podman network rm -f "$NET" >/dev/null 2>&1 || true
    podman rmi -f "$SSHD_IMG" >/dev/null 2>&1 || true
    rm -rf "$WORK"
  else
    echo "bootstrap-test: kept $WORK"
  fi
}
trap cleanup EXIT

echo "bootstrap-test: building the bootstrap image"
podman build -q --build-arg PROFILE=image-test -f "$ROOT/images/bootstrap/Containerfile" -t "$IMG" "$ROOT" >/dev/null

# Throwaway keys. The credential volumes are made readable by the image's UID, which rootless
# podman maps to a host UID other than ours.
keygen() { ssh-keygen -q -t "$1" -N "" -C "" -f "$WORK/$2"; }
keygen ed25519 run
keygen ed25519 placement
keygen ed25519 stranger
keygen rsa rsa
mkdir -p "$WORK/sshd-ctx"
cp "$WORK/run.pub" "$WORK/placement.pub" "$WORK/sshd-ctx/"
cp "$ROOT/test/sshd/Containerfile" "$WORK/sshd-ctx/"
echo "bootstrap-test: building the test sshd host"
podman build -q -t "$SSHD_IMG" "$WORK/sshd-ctx" >/dev/null
podman network create "$NET" >/dev/null 2>&1 || true

# The test host's OpenSSH, for what the runner's may not know (ADR-0022). $WORK is /work.
host_keygen() { podman run --rm -v "$WORK:/work" -w /work "$SSHD_IMG" ssh-keygen -q "$@"; }
fingerprint() { # a public key line -> SHA256:...; a test that cannot have one must not run
  local fp
  fp="$(podman run --rm -i "$SSHD_IMG" ssh-keygen -lf - <<<"$1" | awk '{print $2}')"
  if [[ ! "$fp" =~ ^SHA256:.{43}$ ]]; then echo "bootstrap-test: no fingerprint for a ${1%% *} key" >&2; exit 1; fi
  echo "$fp"
}
PQ=ssh-mldsa44-ed25519
PASSPHRASE="$(head -c 24 /dev/urandom | base64)"
pq_keygen() { host_keygen -t mldsa44-ed25519 -N "${2:-}" -C "" -f "$1"; }
pq_keygen pq-run
pq_keygen pq-enc "$PASSPHRASE"
pq_keygen pq-placement
pq_keygen pq-cert
pq_keygen pq-ca
# One key, certified twice: by a hybrid authority and by an Ed25519 one.
host_keygen -s pq-ca -I faubourg-bt-cert -n faubourg -V +1h pq-cert.pub
mv "$WORK/pq-cert-cert.pub" "$WORK/pq-cert-by-pq.pub"
host_keygen -s stranger -I faubourg-bt-cert -n faubourg -V +1h pq-cert.pub
mv "$WORK/pq-cert-cert.pub" "$WORK/pq-cert-by-ed25519.pub"
for key in pq-run pq-enc pq-placement pq-cert pq-ca; do
  [ "$(awk '{print $1}' "$WORK/$key.pub")" = "$PQ" ] || { echo "bootstrap-test: $key is not a $PQ key" >&2; exit 1; }
done

fresh_host() { # a host with nothing placed; [sshd option...], each as `Keyword=value`
  local cmd=() opt
  if [ "$#" -gt 0 ]; then
    cmd=(/usr/sbin/sshd -D -e)
    for opt in "$@"; do cmd+=(-o "$opt"); done
  fi
  podman rm -f "$SSHD" >/dev/null 2>&1 || true
  podman run -d --name "$SSHD" --network "$NET" --network-alias sshd "$SSHD_IMG" "${cmd[@]}" >/dev/null
  for _ in $(seq 1 30); do
    podman logs "$SSHD" 2>&1 | grep -q 'Server listening' && return 0
    sleep 0.5
  done
  echo "bootstrap-test: sshd did not start" >&2
  podman logs "$SSHD" >&2
  exit 1
}

# The host's keys are made when its image is built, so every fresh host has the same ones: an
# Ed25519 key and, from OpenSSH 10.6, a hybrid one (and ECDSA and RSA keys, which no test pins).
fresh_host
host_key() { podman exec "$SSHD" cat "/etc/ssh/ssh_host_$1_key.pub" | awk '{print $1, $2}'; }
HOST_KEY_LINE="$(host_key ed25519)"
HOST_FP="$(fingerprint "$HOST_KEY_LINE")"
PQ_HOST_KEY_LINE="$(host_key mldsa44_ed25519)"
PQ_HOST_FP="$(fingerprint "$PQ_HOST_KEY_LINE")"
[ "${PQ_HOST_KEY_LINE%% *}" = "$PQ" ] || { echo "bootstrap-test: the test host has no $PQ host key" >&2; exit 1; }
STRANGER_LINE="$(awk '{print $1, $2}' "$WORK/stranger.pub")"
STRANGER_FP="$(fingerprint "$STRANGER_LINE")"

cred() { # dir, user, private key file[, knownHosts line...]
  local dir=$1 line
  mkdir -p "$dir"
  printf '%s' "$2" >"$dir/username"
  cp "$3" "$dir/privateKey"
  shift 3
  for line in "$@"; do printf 'sshd %s\n' "$line" >>"$dir/knownHosts"; done
  chmod 0755 "$dir"; chmod 0644 "$dir"/*
}
also() { # dir, key, value: one more key of a credential
  printf '%s' "$3" >"$1/$2"
  chmod 0644 "$1/$2"
}
script() { # dir, body
  mkdir -p "$1"
  printf '#!/bin/sh\n%s\n' "$2" >"$1/install.sh"
  chmod 0755 "$1"; chmod 0644 "$1/install.sh"
}
GOOD_SCRIPT='echo "install ran as uid $(id -u)"; touch /var/tmp/faubourg-installed'
script "$WORK/script-a" "$GOOD_SCRIPT"
script "$WORK/script-b" "$GOOD_SCRIPT
# version b"
script "$WORK/script-fail" 'echo failing on purpose; exit 3'

cred "$WORK/run-kh" faubourg "$WORK/run" "$HOST_KEY_LINE"
cred "$WORK/run-wrong-kh" faubourg "$WORK/run" "$STRANGER_LINE"
cred "$WORK/run-nokh" faubourg "$WORK/run"
cred "$WORK/run-rsa" faubourg "$WORK/rsa" "$HOST_KEY_LINE"
cred "$WORK/place-admin" admin "$WORK/placement"
cred "$WORK/place-root" root "$WORK/placement"
# ADR-0022: the hybrid host key in knownHosts, and hybrid credentials.
cred "$WORK/run-khpq" faubourg "$WORK/run" "$PQ_HOST_KEY_LINE"
cred "$WORK/run-khboth" faubourg "$WORK/run" "$HOST_KEY_LINE" "$PQ_HOST_KEY_LINE"
cred "$WORK/pq-run-khpq" faubourg "$WORK/pq-run" "$PQ_HOST_KEY_LINE"
cred "$WORK/pq-run-kh" faubourg "$WORK/pq-run" "$HOST_KEY_LINE"
cred "$WORK/pq-run-nokh" faubourg "$WORK/pq-run"
cred "$WORK/pq-enc-khpq" faubourg "$WORK/pq-enc" "$PQ_HOST_KEY_LINE"
also "$WORK/pq-enc-khpq" passphrase "$PASSPHRASE"
cred "$WORK/pq-cert-khpq" faubourg "$WORK/pq-cert" "$PQ_HOST_KEY_LINE"
also "$WORK/pq-cert-khpq" certificate "$(cat "$WORK/pq-cert-by-pq.pub")"
cred "$WORK/pq-cert-ed25519-khpq" faubourg "$WORK/pq-cert" "$PQ_HOST_KEY_LINE"
also "$WORK/pq-cert-ed25519-khpq" certificate "$(cat "$WORK/pq-cert-by-ed25519.pub")"
cred "$WORK/pq-place-admin" admin "$WORK/pq-placement"
cred "$WORK/pq-place-root" root "$WORK/pq-placement"
# A password credential: no host here accepts one, and no test gets as far as offering it.
mkdir -p "$WORK/password-khpq"
printf 'faubourg' >"$WORK/password-khpq/username"
printf 'sshd %s\n' "$PQ_HOST_KEY_LINE" >"$WORK/password-khpq/knownHosts"
also "$WORK/password-khpq" password "$(head -c 24 /dev/urandom | base64)"
chmod 0755 "$WORK/password-khpq"; chmod 0644 "$WORK/password-khpq"/*

failures=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1: $2"; failures=$((failures + 1)); }

# bootstrap name, want-exit, run-cred, script, [placement-cred], [policy], [accepted], [revoke]
# The pinned digest is the mounted script's own, as the bootstrap policy would have it
# (ADR-0013), unless PIN overrides it. KEX, when set, is the Job's FAUBOURG_KEY_EXCHANGE
# (ADR-0020); unset, the Job says nothing, as for a Host that does not opt out. SIG, when set, is
# its FAUBOURG_SIGNATURES (ADR-0022), in the same way; set and empty, the Job says it empty.
LAST_LOG=""; LAST_REPORT=""
bootstrap() {
  local name=$1 want=$2 run=$3 scr=$4 place=${5:-} policy=${6:-Strict} accepted=${7:-} revoke=${8:-false}
  local term="$WORK/term-$RANDOM" log="$WORK/log-$RANDOM" got=0
  local pin=${PIN:-$(sha256sum "$WORK/$scr/install.sh" | cut -d' ' -f1)}
  : >"$term"; chmod 0666 "$term"
  local args=(--rm --network "$NET" --read-only --user 65532:65532 --cap-drop ALL
    --security-opt no-new-privileges
    -v "$WORK/$run:/var/run/faubourg/credentials:ro"
    -v "$WORK/$scr:/var/run/faubourg/script:ro"
    -v "$term:/dev/termination-log"
    -e FAUBOURG_HOST=hv01 -e FAUBOURG_ADDRESS=sshd -e FAUBOURG_PORT=22
    -e FAUBOURG_HOST_KEY_POLICY="$policy" -e FAUBOURG_REVOKE_PLACEMENT="$revoke"
    -e FAUBOURG_SCRIPT_SHA256="$pin")
  [ -n "$place" ] && args+=(-v "$WORK/$place:/var/run/faubourg/placement:ro")
  [ -n "$accepted" ] && args+=(-e FAUBOURG_ACCEPTED_HOST_KEY="$accepted")
  [ -n "${KEX:-}" ] && args+=(-e FAUBOURG_KEY_EXCHANGE="$KEX")
  [ -n "${SIG+set}" ] && args+=(-e FAUBOURG_SIGNATURES="$SIG")
  podman run "${args[@]}" "$IMG" >"$log" 2>&1 || got=$?
  LAST_LOG="$log"; LAST_REPORT="$(cat "$term")"
  if [ "$got" = "$want" ]; then pass "$name (exit $got)"
  else fail "$name" "exit $got, want $want: $(tail -5 "$log")"; fi
}
on_host() { podman exec "$SSHD" sh -c "$1"; }
# The host key the run reports: the Ed25519 one, or the fingerprint given.
reported() { [ "$(jq -r '.hostKey // empty' <<<"$LAST_REPORT")" = "${1:-$HOST_FP}" ]; }
signed_with() { [ "$(jq -r '.hostKeyAlgorithm // empty' <<<"$LAST_REPORT")" = "$1" ]; }
negotiated() { [ "$(jq -r '.keyExchange // empty' <<<"$LAST_REPORT")" = "$1" ]; }

echo "--- the image"
if podman image inspect "$IMG" --format '{{.Config.User}}' | grep -qx '65532:65532'; then
  pass "the image runs as 65532"
else fail "the image user" "$(podman image inspect "$IMG" --format '{{.Config.User}}')"; fi
if podman run --rm --entrypoint /bin/sh "$IMG" -c true >/dev/null 2>&1; then
  fail "the image" "has a shell"
else pass "the image has no shell"; fi

echo "--- the pinned script (ADR-0013)"
PIN="$(sha256sum "$WORK/script-a/install.sh" | cut -d' ' -f1)" \
  bootstrap "a script edited without a re-pin is refused" 66 run-kh script-b place-admin
if grep -qiE 'host key|connect' "$LAST_LOG"; then
  fail "the unpinned script" "the image reached the host: $(grep -iE 'host key|connect' "$LAST_LOG" | head -2)"
else pass "and nothing was connected to"; fi
if grep -qF 'not the one pinned' "$LAST_LOG"; then pass "and it says why"
else fail "the unpinned script" "no reason in the log: $(tail -3 "$LAST_LOG")"; fi
if on_host 'test -e /opt/faubourg/install.sh'; then
  fail "the unpinned script" "something was placed"
else pass "and nothing was placed"; fi

echo "--- host keys"
bootstrap "Strict without knownHosts refuses every key" 65 run-nokh script-a
if on_host 'test -e /opt/faubourg/install.sh'; then fail "a refused key" "placed something"; else pass "nothing was placed"; fi
bootstrap "knownHosts pinning another key is refused" 65 run-wrong-kh script-a place-admin
bootstrap "knownHosts overrides TrustOnFirstUse" 65 run-wrong-kh script-a "" TrustOnFirstUse
bootstrap "an RSA credential is refused before connecting" 1 run-rsa script-a
if grep -qF "RSA keys are refused" "$LAST_LOG"; then pass "and says so"; else fail "the RSA refusal" "$(tail -3 "$LAST_LOG")"; fi

echo "--- drift and placement"
bootstrap "no script and no placement credential is ScriptDrift" 64 run-kh script-a
if reported; then pass "drift reports the host key"; else fail "the drift report" "$LAST_REPORT"; fi
bootstrap "placement through sudo, then the run" 0 run-kh script-a place-admin
if reported; then pass "success reports the host key"; else fail "the report" "$LAST_REPORT"; fi
if [ "$(on_host 'stat -c "%u %g %a" /opt/faubourg /opt/faubourg/install.sh' | tr '\n' ' ')" = "0 0 755 0 0 755 " ]; then
  pass "the script is root:root 0755"
else fail "the script's owner and mode" "$(on_host 'ls -ld /opt/faubourg /opt/faubourg/install.sh')"; fi
if [ "$(on_host 'stat -c "%u %g %a" /etc/sudoers.d/faubourg')" = "0 0 440" ] \
   && on_host 'grep -qxF "faubourg ALL=(root) NOPASSWD: /opt/faubourg/install.sh \"\"" /etc/sudoers.d/faubourg'; then
  pass "the sudo rule is root:root 0440 and allows only the script"
else fail "the sudo rule" "$(on_host 'ls -l /etc/sudoers.d; cat /etc/sudoers.d/faubourg')"; fi
if on_host 'test -e /var/tmp/faubourg-installed' && grep -qF "install ran as uid 0" "$LAST_LOG"; then
  pass "the script ran as root and its output is in the log"
else fail "the run" "$(tail -5 "$LAST_LOG")"; fi
bootstrap "in place: the run needs no placement credential" 0 run-kh script-a
bootstrap "a changed script without placement is ScriptDrift" 64 run-kh script-b
on_host 'chmod 0777 /opt/faubourg/install.sh'
bootstrap "a script made writable is drift, not run" 64 run-kh script-a
on_host 'chmod 0755 /opt/faubourg/install.sh'
bootstrap "a failing script fails the Job" 1 run-kh script-fail place-admin
if grep -qF "failing on purpose" "$LAST_LOG"; then pass "with its output in the log"; else fail "the failing script's log" "$(tail -3 "$LAST_LOG")"; fi

echo "--- a fresh host: no run account yet (ADR-0010 decision 6, amended)"
fresh_host
on_host 'userdel -r faubourg'
bootstrap "without placement the run login is refused" 1 run-kh script-a
bootstrap "placement creates the run account, then runs" 0 run-kh script-a place-admin
RUN_BLOB="$(awk '{print $2}' "$WORK/run.pub")"
if [ "$(on_host 'stat -c "%U %a" /home/faubourg/.ssh /home/faubourg/.ssh/authorized_keys' | tr '\n' ' ')" = "faubourg 700 faubourg 600 " ] \
   && on_host "grep -qF '$RUN_BLOB' /home/faubourg/.ssh/authorized_keys"; then
  pass "the run key is authorized, 0700 and 0600, owned by the account"
else fail "the run account" "$(on_host 'ls -la /home/faubourg/.ssh 2>&1')"; fi
if [ "$(on_host 'awk -F: "\$1 == \"faubourg\" {print \$2}" /etc/shadow')" = "*" ]; then
  pass "the account has no password"
else fail "the account's password" "not *"; fi
bootstrap "the created account then runs without placement" 0 run-kh script-a

echo "--- placement as root, and revoke (ADR-0019)"
fresh_host
PLACEMENT_BLOB="$(awk '{print $2}' "$WORK/placement.pub")"
bootstrap "a failing run with revoke set fails the Job" 1 run-kh script-fail place-root "" "" true
if on_host "grep -qF '$PLACEMENT_BLOB' /root/.ssh/authorized_keys"; then
  pass "and keeps the placement key, so a fixed script can still be placed"
else fail "a failed run" "revoked the placement key"; fi
bootstrap "placement as root, then revoke" 0 run-kh script-a place-root "" "" true
if on_host "grep -qF '$PLACEMENT_BLOB' /root/.ssh/authorized_keys"; then
  fail "revoke" "the placement key is still in root's authorized_keys"
else pass "the placement key is gone from root's authorized_keys"; fi
if on_host "grep -qF '$PLACEMENT_BLOB' /home/admin/.ssh/authorized_keys"; then pass "and only from the account that placed"
else fail "revoke" "it removed another account's key"; fi
bootstrap "a revoked placement key is PlacementRefused" 68 run-kh script-b place-root

echo "--- trust on first use"
fresh_host
# With nothing pinned the hybrid is asked for first, so a host that has a hybrid key is pinned
# by it (ADR-0022 decision 2).
bootstrap "first use accepts and reports the key" 0 run-nokh script-a place-admin TrustOnFirstUse
if reported "$PQ_HOST_FP"; then pass "the reported key is the host's hybrid one"; else fail "the TOFU report" "$LAST_REPORT"; fi
bootstrap "the pinned key is accepted" 0 run-nokh script-a "" TrustOnFirstUse "$PQ_HOST_FP"
bootstrap "another pinned key is refused" 65 run-nokh script-a "" TrustOnFirstUse "$STRANGER_FP"

echo "--- key exchange (ADR-0020)"
# Pinned by its Ed25519 key here, as every Host pinned before ADR-0022 is.
HYBRID=mlkem768x25519-sha256
bootstrap "a current OpenSSH host bootstraps" 0 run-nokh script-a "" TrustOnFirstUse "$HOST_FP"
if negotiated "$HYBRID" && grep -qF "$HYBRID" "$LAST_LOG"; then
  pass "on the hybrid ML-KEM exchange, reported and logged"
else fail "the negotiated exchange" "$LAST_REPORT"; fi
KEX=Classical bootstrap "Classical still bootstraps it" 0 run-nokh script-a "" TrustOnFirstUse "$HOST_FP"
if negotiated "$HYBRID"; then pass "and still on the hybrid exchange: the opt-out is a fallback"
else fail "Classical against a current host" "$LAST_REPORT"; fi
KEX=classical bootstrap "an unknown FAUBOURG_KEY_EXCHANGE is refused" 1 run-kh script-a
if grep -qiF 'negotiated' "$LAST_LOG"; then fail "the unknown value" "the image reached the host"
else pass "before connecting"; fi

fresh_host KexAlgorithms=curve25519-sha256
bootstrap "a host without the hybrid exchange is KeyExchangeRefused" 69 run-kh script-a place-admin
if grep -qF 'OpenSSH 9.9' "$LAST_LOG"; then pass "and the log says what the host needs"
else fail "the refusal's log" "$(tail -3 "$LAST_LOG")"; fi
if grep -qiE 'host key accepted|placing' "$LAST_LOG" || on_host 'test -e /opt/faubourg/install.sh'; then
  fail "a refused exchange" "something was authenticated or placed"
else pass "nothing was authenticated and nothing was placed"; fi
KEX=PostQuantum bootstrap "and with PostQuantum said out loud" 69 run-kh script-a place-admin
KEX=Classical bootstrap "Classical bootstraps it" 0 run-kh script-a place-admin
if negotiated curve25519-sha256; then pass "on curve25519-sha256, reported"
else fail "the classical exchange" "$LAST_REPORT"; fi

fresh_host KexAlgorithms=diffie-hellman-group14-sha256
KEX=Classical bootstrap "a finite-field-only host is refused even with Classical" 69 run-kh script-a place-admin
fresh_host Ciphers=aes128-ctr
bootstrap "a host with only a 128-bit cipher is refused" 69 run-kh script-a place-admin
KEX=Classical bootstrap "even with Classical" 69 run-kh script-a place-admin

echo "--- hybrid post-quantum signatures (ADR-0022)"
# These hosts log every connection (VERBOSE) and every key they accept, which is how "before
# connecting" and "nothing was authenticated" are checked from the host's side.
authorize() { # account, public key file: one more key the account accepts
  local home="/home/$1"
  [ "$1" = root ] && home=/root
  podman exec -i "$SSHD" sh -c "cat >>$home/.ssh/authorized_keys" <"$WORK/$2"
}
pq_host() { # a fresh host that accepts the hybrid credentials too; [sshd option...]
  fresh_host LogLevel=VERBOSE TrustedUserCAKeys=/etc/ssh/user-ca.pub "$@"
  podman exec -i "$SSHD" sh -c 'cat >/etc/ssh/user-ca.pub' <"$WORK/pq-ca.pub"
  authorize faubourg pq-run.pub
  authorize faubourg pq-enc.pub
  authorize admin pq-placement.pub
  authorize root pq-placement.pub
}
host_log() { podman logs "$SSHD" 2>&1; }
connections() { host_log | grep -c 'Connection from' || true; }
logins() { host_log | grep -c 'Accepted ' || true; }
accepted() { # account, public key file: the host's last login for the account was by that key
  local fp
  fp="$(fingerprint "$(awk '{print $1, $2}' "$WORK/$2")")"
  [ -n "$(host_log | grep -F "Accepted publickey for $1 " | tail -1 | grep -F " $fp")" ]
}
pq_reported() { # the run reports the hybrid host key, and says it is one
  if reported "$PQ_HOST_FP" && signed_with "$PQ"; then pass "$1"; else fail "$1" "$LAST_REPORT"; fi
}
ed25519_reported() {
  if reported && signed_with ssh-ed25519; then pass "$1"; else fail "$1" "$LAST_REPORT"; fi
}
connected() { # description, connections before, connections wanted since
  local got=$(($(connections) - $2))
  if [ "$got" = "$3" ]; then pass "$1"; else fail "$1" "$got connection(s), want $3"; fi
}

# A host with both kinds of key, as OpenSSH 10.6 makes it.
pq_host
bootstrap "knownHosts naming the hybrid host key" 0 run-khpq script-a place-admin
pq_reported "the hybrid key is the one accepted and reported, with its algorithm"
if grep -qF "$PQ" "$LAST_LOG"; then pass "and the log names the algorithm"
else fail "the host key algorithm" "not in the log: $(tail -3 "$LAST_LOG")"; fi
bootstrap "knownHosts naming only the Ed25519 key of the same host" 0 run-kh script-a
ed25519_reported "the Ed25519 key is accepted: a pin never breaks"
bootstrap "knownHosts naming both" 0 run-khboth script-a
pq_reported "the hybrid is preferred among the known keys"

before="$(connections)"
bootstrap "first use on a host with both keys" 0 run-nokh script-a "" TrustOnFirstUse
pq_reported "pins the hybrid key"
connected "over one connection" "$before" 1
before="$(connections)"
bootstrap "that pinned fingerprint is accepted" 0 run-nokh script-a "" TrustOnFirstUse "$PQ_HOST_FP"
pq_reported "on the hybrid key"
connected "after one connection that offered the classical algorithms first" "$before" 2
before="$(connections)"
bootstrap "a pinned Ed25519 fingerprint is still accepted" 0 run-nokh script-a "" TrustOnFirstUse "$HOST_FP"
ed25519_reported "on the Ed25519 key"
connected "over one connection" "$before" 1
before="$(logins)"
bootstrap "a pinned wrong fingerprint is still refused" 65 run-nokh script-a "" TrustOnFirstUse "$STRANGER_FP"
if [ "$(logins)" = "$before" ]; then pass "by either key, and nothing was authenticated"
else fail "a refused pin" "the host accepted a login"; fi

bootstrap "a hybrid run credential authenticates" 0 pq-run-khpq script-a
if accepted faubourg pq-run.pub; then pass "the host accepted the hybrid key"
else fail "the hybrid run credential" "$(host_log | grep -F 'Accepted ' | tail -2)"; fi
bootstrap "a passphrase-encrypted hybrid run credential authenticates" 0 pq-enc-khpq script-a
if accepted faubourg pq-enc.pub; then pass "the host accepted that key"
else fail "the encrypted hybrid run credential" "$(host_log | grep -F 'Accepted ' | tail -2)"; fi
bootstrap "a hybrid certificate from a hybrid authority authenticates" 0 pq-cert-khpq script-a
if [ -n "$(host_log | grep -F 'Accepted publickey for faubourg ' | tail -1 | grep -F 'ID faubourg-bt-cert ' \
          | grep -F " $(fingerprint "$(awk '{print $1, $2}' "$WORK/pq-ca.pub")")")" ]; then
  pass "the host accepted the certificate, by its authority"
else fail "the hybrid certificate" "$(host_log | grep -F 'Accepted ' | tail -2)"; fi

SIG=PostQuantum bootstrap "PostQuantum: a hybrid host key pinned and hybrid credentials" 0 pq-run-khpq script-b pq-place-admin
pq_reported "on the hybrid host key"
if accepted admin pq-placement.pub && accepted faubourg pq-run.pub; then pass "both logins were by hybrid keys"
else fail "the PostQuantum logins" "$(host_log | grep -F 'Accepted ' | tail -3)"; fi
SIG=PostQuantum bootstrap "PostQuantum: a hybrid certificate from a hybrid authority" 0 pq-cert-khpq script-b
before="$(connections)"
SIG=PostQuantum bootstrap "PostQuantum: first use pins the hybrid key" 0 pq-run-nokh script-b "" TrustOnFirstUse
pq_reported "and reports it"
SIG=PostQuantum bootstrap "PostQuantum: that pinned fingerprint is accepted" 0 pq-run-nokh script-b "" TrustOnFirstUse "$PQ_HOST_FP"
connected "over one connection each: only the hybrid is offered" "$before" 2
SIG=Classical bootstrap "Classical said out loud is the default" 0 run-kh script-b
ed25519_reported "on the pinned Ed25519 key"

before="$(connections)"
SIG=PostQuantum bootstrap "PostQuantum refuses an Ed25519 run credential" 70 run-khpq script-b pq-place-admin
SIG=PostQuantum bootstrap "PostQuantum refuses an Ed25519 placement credential" 70 pq-run-khpq script-a place-admin
SIG=PostQuantum bootstrap "PostQuantum refuses a password" 70 password-khpq script-b pq-place-admin
SIG=PostQuantum bootstrap "PostQuantum refuses a certificate signed by an Ed25519 authority" 70 pq-cert-ed25519-khpq script-b pq-place-admin
if grep -qiE 'mldsa44|hybrid' "$LAST_LOG"; then pass "and the log says what the credential must be"
else fail "the refusal's log" "$(tail -3 "$LAST_LOG")"; fi
# An RSA key is refused in any mode (ADR-0010); with PostQuantum the refusal is this one.
SIG=PostQuantum bootstrap "PostQuantum refuses an RSA credential as SignatureRefused" 70 run-rsa script-b pq-place-admin
if grep -qF "is not an $PQ key" "$LAST_LOG"; then pass "for not being a hybrid key"
else fail "the RSA refusal under PostQuantum" "$(tail -3 "$LAST_LOG")"; fi
SIG=postquantum bootstrap "an unknown FAUBOURG_SIGNATURES is refused" 1 pq-run-khpq script-b pq-place-admin
if grep -qiF 'negotiated' "$LAST_LOG"; then fail "the unknown value" "the image reached the host"
else pass "before connecting"; fi
SIG="" bootstrap "an empty FAUBOURG_SIGNATURES is refused" 1 pq-run-khpq script-b pq-place-admin
if grep -qF 'FAUBOURG_SIGNATURES is not valid' "$LAST_LOG"; then pass "as not valid: empty is not absent"
else fail "the empty value" "$(tail -3 "$LAST_LOG")"; fi
connected "the host saw no connection from any of the seven" "$before" 0

before="$(logins)"
SIG=PostQuantum bootstrap "PostQuantum with knownHosts naming only the Ed25519 key is a host key refusal" 65 pq-run-kh script-a pq-place-admin
SIG=PostQuantum bootstrap "PostQuantum with the Ed25519 fingerprint pinned is one too" 65 pq-run-nokh script-a pq-place-admin TrustOnFirstUse "$HOST_FP"
if [ "$(logins)" = "$before" ] && [ "$(on_host 'sha256sum /opt/faubourg/install.sh' | cut -d' ' -f1)" = "$(sha256sum "$WORK/script-b/install.sh" | cut -d' ' -f1)" ]; then
  pass "nothing was authenticated and nothing was placed"
else fail "a refused pin under PostQuantum" "the host accepted a login or the script changed"; fi

# A fresh host: hybrid keys place the script and create the run account.
pq_host
on_host 'userdel -r faubourg'
bootstrap "a hybrid placement credential creates the run account, with a hybrid run key" 0 pq-run-khpq script-a pq-place-admin
PQ_RUN_BLOB="$(awk '{print $2}' "$WORK/pq-run.pub")"
if [ "$(on_host 'stat -c "%U %a" /home/faubourg/.ssh /home/faubourg/.ssh/authorized_keys' | tr '\n' ' ')" = "faubourg 700 faubourg 600 " ] \
   && on_host "grep -qF '$PQ $PQ_RUN_BLOB' /home/faubourg/.ssh/authorized_keys"; then
  pass "the hybrid run key is authorized, 0700 and 0600, owned by the account"
else fail "the run account" "$(on_host 'ls -la /home/faubourg/.ssh 2>&1')"; fi
if accepted admin pq-placement.pub && accepted faubourg pq-run.pub; then pass "placed by the hybrid placement key, run by the hybrid run key"
else fail "the hybrid logins" "$(host_log | grep -F 'Accepted ' | tail -3)"; fi
bootstrap "the created account then runs without placement" 0 pq-run-khpq script-a
PQ_PLACEMENT_BLOB="$(awk '{print $2}' "$WORK/pq-placement.pub")"
SIG=PostQuantum bootstrap "PostQuantum: placement as root with a hybrid key, then revoke" 0 pq-run-khpq script-b pq-place-root "" "" true
if on_host "grep -qF '$PQ_PLACEMENT_BLOB' /root/.ssh/authorized_keys"; then
  fail "revoke" "the hybrid placement key is still in root's authorized_keys"
else pass "the hybrid placement key is gone from root's authorized_keys"; fi
if on_host "grep -qF '$PQ_PLACEMENT_BLOB' /home/admin/.ssh/authorized_keys" \
   && on_host "grep -qF '$PLACEMENT_BLOB' /root/.ssh/authorized_keys"; then pass "and only that key, from that account"
else fail "revoke" "it removed another key"; fi

# A host before OpenSSH 10.6, as far as its host keys go: no hybrid one.
pq_host HostKey=/etc/ssh/ssh_host_ed25519_key HostKey=/etc/ssh/ssh_host_ecdsa_key
SIG=PostQuantum bootstrap "PostQuantum against a host without a hybrid host key is SignatureRefused" 70 pq-run-khpq script-a pq-place-admin
if grep -qiE 'mldsa44|hybrid' "$LAST_LOG"; then pass "and the log says what the host needs"
else fail "the refusal's log" "$(tail -3 "$LAST_LOG")"; fi
if [ "$(logins)" != 0 ] || grep -qiE 'host key accepted|placing' "$LAST_LOG" || on_host 'test -e /opt/faubourg/install.sh'; then
  fail "a refused host" "something was authenticated or placed"
else pass "nothing was authenticated and nothing was placed"; fi
SIG=PostQuantum bootstrap "and on first use" 70 pq-run-nokh script-a pq-place-admin TrustOnFirstUse
if [ "$(logins)" = 0 ] && [ -z "$LAST_REPORT" ]; then pass "nothing was authenticated and no key was reported to pin"
else fail "a refused first use" "a login, or a report: $LAST_REPORT"; fi
# Refusals that end on a connection offering only an algorithm the host has no key for.
bootstrap "a pinned wrong fingerprint is refused there too, the hybrid offer finding no key" 65 run-nokh script-a place-admin TrustOnFirstUse "$STRANGER_FP"
bootstrap "knownHosts naming a hybrid key the host does not have" 65 run-khpq script-a place-admin
SIG=PostQuantum bootstrap "PostQuantum with knownHosts naming that host's Ed25519 key is SignatureRefused" 70 pq-run-kh script-a pq-place-admin
if [ "$(logins)" = 0 ] && ! on_host 'test -e /opt/faubourg/install.sh'; then pass "nothing was authenticated and nothing was placed"
else fail "the three refusals" "a login, or the script was placed"; fi
bootstrap "by default that host bootstraps on first use" 0 run-nokh script-a place-admin TrustOnFirstUse
ed25519_reported "pinned by its Ed25519 key"

# And a host with nothing but a hybrid host key.
pq_host HostKey=/etc/ssh/ssh_host_mldsa44_ed25519_key
bootstrap "knownHosts naming only an Ed25519 key, which that host does not have" 65 run-kh script-a place-admin
if [ "$(logins)" = 0 ] && ! on_host 'test -e /opt/faubourg/install.sh'; then pass "nothing was authenticated and nothing was placed"
else fail "the refusal" "a login, or the script was placed"; fi
bootstrap "by default a host with only a hybrid host key bootstraps" 0 run-khpq script-a place-admin
pq_reported "on that key"
bootstrap "on first use" 0 run-nokh script-a "" TrustOnFirstUse
pq_reported "pinned by it"
bootstrap "and with its fingerprint pinned, though the classical offer finds no key" 0 run-nokh script-a "" TrustOnFirstUse "$PQ_HOST_FP"
pq_reported "on that key"
SIG=PostQuantum bootstrap "and with PostQuantum" 0 pq-run-khpq script-a
pq_reported "on that key"

echo "--- logs"
if cat "$WORK"/log-* | grep -qE 'PRIVATE KEY|faubourg-installed|version b'; then
  fail "the logs" "carry a key or the script's content"
else pass "the logs carry no key and no script content"; fi

if [ "$failures" -ne 0 ]; then echo "bootstrap-test: $failures failure(s)"; exit 1; fi
echo "bootstrap-test: all passed"
