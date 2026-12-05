#!/bin/sh
# Copyright (c) 2026 Erick Bourgeois, faubourg
# SPDX-License-Identifier: Apache-2.0
#
# faubourg's default host install script (ADR-0005). Placed root-owned at
# /opt/faubourg/install.sh and run as `sudo -n /opt/faubourg/install.sh` with no arguments,
# under the scoped account's one sudo rule (sudoers-faubourg).
#
# It fetches a pinned banlieue binary with curl from BANLIEUE_URL, which can be an internal
# artifact repository in an air-gapped site, verifies its sha256, and runs banlieue's own
# installer. Edit the settings below, publish the script in a ConfigMap, and faubourg
# places it on every host whose copy differs.
#
# The script takes no arguments and reads no environment: everything it does is in this
# file, which root owns. Its only input is stdin: faubourg's bootstrap writes the host's
# provider credential there (ADR-0011 decision 9). It installs that credential where
# banlieue's provider reads it, and keeps an existing one when stdin is empty.

set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

# ----- settings --------------------------------------------------------------------------
# BANLIEUE_URL serves either the binary or banlieue's release tarball, which holds one
# `banlieue` (on GitHub: .../releases/download/<version>/banlieue-linux-amd64.tar.gz).
# BANLIEUE_SHA256 is the sha256 of exactly what BANLIEUE_URL serves.
# banlieue's release binaries link glibc: the host is a glibc distribution (Debian, Ubuntu,
# Fedora), not Alpine.
BANLIEUE_VERSION="v0.0.0"
BANLIEUE_URL="https://registry.internal:5000/artifactory/banlieue/${BANLIEUE_VERSION}/banlieue-linux-amd64.tar.gz"
BANLIEUE_SHA256="0000000000000000000000000000000000000000000000000000000000000000"
# Extra CA for the internal repository; empty to use the system store.
CA_BUNDLE=""
# The host's settings, which every `banlieue host cloud-hypervisor` verb takes (preflight,
# install, selftest), e.g. a bridge that is not virbr0, a storage class, a guest budget:
#   --network-class default=br0 --storage-class default=/srv/banlieue/ch --guest-memory-max 26G
HOST_FLAGS=""
# The VMM and firmware release, which only install and selftest take (banlieue ADR-0084), e.g.
# from the same internal repository:
#   --vmm-url=https://registry.internal:5000/... --vmm-sha256=...
RELEASE_FLAGS=""
# -----------------------------------------------------------------------------------------

DEST_DIR=/opt/faubourg/bin
DEST="${DEST_DIR}/banlieue-${BANLIEUE_VERSION}"

[ "$(id -u)" -eq 0 ] || { echo "install.sh: must run as root (sudo -n /opt/faubourg/install.sh)" >&2; exit 1; }
[ "$#" -eq 0 ] || { echo "install.sh: takes no arguments" >&2; exit 2; }

# ----- the provider credential bundle on stdin (ADR-0011) ---------------------------------
# faubourg-provider-credential v1        (or v2, ADR-0021)
# provider <name>
# namespace <namespace>
# token <token>
# move-listen <address:port>             (v2 only: where this host listens for a move)
# kubeconfig
# <kubeconfig, to the end>
CRED_DIR=/etc/banlieue/credentials
PROVIDER_NAME=""
PROVIDER_NAMESPACE=""
TOKEN=""
MOVE_LISTEN=""
KUBECONFIG_TEXT=""
bad_bundle() { echo "install.sh: malformed credential bundle on stdin" >&2; exit 1; }
if IFS= read -r header; then
    case "$header" in
        "faubourg-provider-credential v1") version=1 ;;
        "faubourg-provider-credential v2") version=2 ;;
        *) bad_bundle ;;
    esac
    IFS=' ' read -r key PROVIDER_NAME && [ "$key" = provider ] || bad_bundle
    IFS=' ' read -r key PROVIDER_NAMESPACE && [ "$key" = namespace ] || bad_bundle
    IFS=' ' read -r key TOKEN && [ "$key" = token ] || bad_bundle
    if [ "$version" = 2 ]; then
        IFS=' ' read -r key MOVE_LISTEN && [ "$key" = move-listen ] || bad_bundle
        # An address and a port, IPv4 (192.0.2.12:7443) or IPv6 ([2001:db8::12]:7443); banlieue's
        # installer checks it again, this only keeps anything else off its environment.
        case "$MOVE_LISTEN" in
            ''|*[!0-9a-fA-F.:\[\]]*) bad_bundle ;;
            *[0-9]:[0-9]*) ;;
            *) bad_bundle ;;
        esac
    fi
    IFS= read -r key && [ "$key" = kubeconfig ] || bad_bundle
    KUBECONFIG_TEXT="$(cat)"
    case "$PROVIDER_NAME" in ''|*[!a-z0-9.-]*) bad_bundle ;; esac
    case "$PROVIDER_NAMESPACE" in ''|*[!a-z0-9-]*) bad_bundle ;; esac
    case "$TOKEN" in ''|*[!A-Za-z0-9._-]*) bad_bundle ;; esac
    [ -n "$KUBECONFIG_TEXT" ] || bad_bundle
fi

# Writes $2 to $1 as the banlieue user, mode 0600, through a temporary file in the same
# directory. The content is never echoed.
write_credential() {
    tmp_cred="$(umask 077; mktemp "${CRED_DIR}/.credential.XXXXXX")"
    printf '%s' "$2" >"$tmp_cred"
    chown banlieue: "$tmp_cred"
    chmod 0600 "$tmp_cred"
    mv -f "$tmp_cred" "$1"
}
command -v curl >/dev/null 2>&1 || { echo "install.sh: curl not found" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "install.sh: sha256sum not found" >&2; exit 1; }

install -d -o root -g root -m 0755 "$DEST_DIR"

# The verified source's sha256 is recorded beside the binary, so a rerun downloads nothing.
MARK="${DEST}.source-sha256"
if [ ! -x "$DEST" ] || [ "$(cat "$MARK" 2>/dev/null)" != "$BANLIEUE_SHA256" ]; then
    work="$(mktemp -d "${DEST_DIR}/.banlieue.XXXXXX")"
    trap 'rm -rf "$work"' EXIT
    set -- --fail --silent --show-error --location --proto '=https' --tlsv1.2
    [ -n "$CA_BUNDLE" ] && set -- "$@" --cacert "$CA_BUNDLE"
    curl "$@" --output "$work/download" "$BANLIEUE_URL"
    # Verified before anything is unpacked.
    echo "${BANLIEUE_SHA256}  ${work}/download" | sha256sum -c - >/dev/null || {
        echo "install.sh: sha256 mismatch for banlieue ${BANLIEUE_VERSION}" >&2
        exit 1
    }
    case "$BANLIEUE_URL" in
        *.tar.gz | *.tgz)
            mkdir "$work/x"
            tar -xzf "$work/download" -C "$work/x"
            src="$work/x/banlieue"
            ;;
        *) src="$work/download" ;;
    esac
    if [ ! -f "$src" ] || [ -L "$src" ]; then
        echo "install.sh: no banlieue binary in ${BANLIEUE_URL##*/}" >&2
        exit 1
    fi
    # Root owns what root runs: a tarball's owner (often a build user's UID) is never kept.
    chown 0:0 "$src"
    chmod 0755 "$src"
    mv -f "$src" "$DEST"
    printf '%s\n' "$BANLIEUE_SHA256" >"$MARK"
    rm -rf "$work"
    trap - EXIT
fi
ln -sfn "$DEST" "${DEST_DIR}/banlieue"

# banlieue's installer is idempotent by stage; preflight and selftest change nothing. Its
# provider unit runs /usr/local/bin/banlieue, which it writes only from --provider-binary
# (and leaves alone when the bytes already match). With a bundle, the Provider is named, and
# the installer runs again once the credential is in place, so it enables the provider it
# could not enable without one.
if [ -n "$PROVIDER_NAME" ]; then
    BANLIEUE_HOST_PROVIDER_NAME="$PROVIDER_NAME"
    BANLIEUE_HOST_PROVIDER_NAMESPACE="$PROVIDER_NAMESPACE"
    export BANLIEUE_HOST_PROVIDER_NAME BANLIEUE_HOST_PROVIDER_NAMESPACE
fi
# Where this host listens for a move (ADR-0021): banlieue's installer reads it as
# --move-listen (banlieue v0.7.2 and later) and keeps the [move] section it writes.
if [ -n "$MOVE_LISTEN" ]; then
    BANLIEUE_HOST_MOVE_LISTEN="$MOVE_LISTEN"
    export BANLIEUE_HOST_MOVE_LISTEN
fi
# shellcheck disable=SC2086 # the flags are word-split on purpose; root owns their values
"${DEST_DIR}/banlieue" host cloud-hypervisor preflight $HOST_FLAGS
# shellcheck disable=SC2086
"${DEST_DIR}/banlieue" host cloud-hypervisor install --provider-binary "$DEST" $HOST_FLAGS $RELEASE_FLAGS
if [ -n "$TOKEN" ]; then
    write_credential "${CRED_DIR}/token" "$TOKEN"
    write_credential "${CRED_DIR}/kubeconfig" "$KUBECONFIG_TEXT
"
    # shellcheck disable=SC2086
    "${DEST_DIR}/banlieue" host cloud-hypervisor install --provider-binary "$DEST" $HOST_FLAGS $RELEASE_FLAGS
fi
# shellcheck disable=SC2086
"${DEST_DIR}/banlieue" host cloud-hypervisor selftest $HOST_FLAGS $RELEASE_FLAGS
