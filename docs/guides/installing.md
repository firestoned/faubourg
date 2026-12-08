<!-- Copyright (c) 2026 Erick Bourgeois, faubourg -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Installing faubourg

!!! warning "Pre-1.0"
    faubourg has been run against one live Cloud Hypervisor host, adopted and then bootstrapped,
    and its API may still change. Read the accepted risks in the
    [threat model](../security/threat-model.md) before installing it on a fleet you depend on.

A release ships one install file, `faubourg-<version>.yaml`, and its Cosign signature bundle
([ADR-0012](../adr/0012-images-signed-and-published-by-digest.md)). The file holds the CRDs,
the RBAC, the admission policies and their parameters, and the controller Deployment, with both
images pinned by digest. The bootstrap image's digest is in two places, the admission policy's
parameters and the controller's environment, written by the same render.

## Before you start

- Kubernetes 1.33 or later, with kube-controller-manager running with
  `--use-service-account-credentials`
  ([ADR-0008](../adr/0008-bootstrap-jobs-constrained-by-admission-policy.md)). 1.33 is the
  first release whose API server offers the hybrid post-quantum key exchange
  `X25519MLKEM768` in TLS 1.3, and faubourg offers nothing else
  ([ADR-0020](../adr/0020-post-quantum-key-exchange.md)): against an older API server, one run
  with it switched off (`GODEBUG=tlsmlkem=0`), or a TLS-terminating proxy in front of
  `kubernetes.default.svc` that lacks it, the controller logs that it cannot read the leader
  Lease, retries, and never starts work.
- banlieue installed, with an `External` ProviderClass for Cloud Hypervisor
  ([ADR-0011](../adr/0011-the-hosts-provider-and-its-identity.md)).

faubourg needs banlieue v0.5.5 or later: it reads each host's provider ServiceAccount name
from the Provider's status, which older banlieue does not publish. With an older banlieue,
bootstrapped Hosts wait at `AwaitingProviderIdentity`; adopted ones are unaffected. libvirt
zones need banlieue v0.6.0 or later (banlieue ADR-0157); with an older banlieue a libvirt Host
fails with `ProviderApplyRefused`.

## 1. Verify the release

Check the install file's signature: it was signed by this repository's release workflow, for
that release tag.

```sh
VERSION=v0.1.10
gh release download "$VERSION" -R firestoned/faubourg -p "faubourg-$VERSION.yaml*"
cosign verify-blob "faubourg-$VERSION.yaml" \
  --bundle "faubourg-$VERSION.yaml.bundle" \
  --certificate-identity "https://github.com/firestoned/faubourg/.github/workflows/build.yaml@refs/tags/$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Then each image it names, by digest:

```sh
for image in $(grep -oE 'ghcr.io/firestoned/faubourg-(controller|bootstrap)@sha256:[0-9a-f]{64}' \
                 "faubourg-$VERSION.yaml" | sort -u); do
  cosign verify "$image" \
    --certificate-identity "https://github.com/firestoned/faubourg/.github/workflows/build.yaml@refs/tags/$VERSION" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null && echo "ok $image"
  gh attestation verify "oci://$image" -R firestoned/faubourg
done
```

A `main` build is signed too, but with `@refs/heads/main` in its certificate: the identity above
accepts release builds only.

## 2. Set what only you know

Edit the install file before applying it:

- `FAUBOURG_PROVIDER_API_SERVER` in the controller Deployment: the `https://` address your hosts
  use to reach the API server. The controller refuses to start without it.
- In `faubourg-bootstrap-policy` (namespace `faubourg-system`): `scriptSources`, the install
  scripts a Job may run, each pinned by digest, and `apiAudiences`, your API server's token
  audiences, and `providerServiceAccountPrefixes`, one `banlieue-provider-<class>-` entry per
  `External` class your zones use, comma-separated (the shipped value covers
  `cloud-hypervisor`; [ADR-0018](../adr/0018-a-zone-names-its-provider-class.md) decision 5).
  Leave `image` alone: it is the bootstrap digest the controller uses too.

  The shipped `scriptSources` is a placeholder that pins nothing, so no host bootstraps until
  you pin your script ([ADR-0013](../adr/0013-script-content-pinned-and-rolled-out.md)). Pin
  the sha256 of the exact file the script's ConfigMap is created from:

  ```sh
  echo "ConfigMap/faubourg-install/install.sh@sha256:$(sha256sum install.sh | cut -d' ' -f1)"
  ```

  Separate several sources with commas. A source and key appear once.

  If your hosts reach the API server through something that presents another certificate
  than the cluster's (a load balancer terminating TLS), also pin the CA they should trust,
  as `providerCASource` ([ADR-0016](../adr/0016-provider-api-ca.md)). Left empty, they trust
  the cluster CA:

  ```sh
  kubectl -n faubourg-credentials create configmap api-ca --from-file=ca.pem=lb-ca.pem
  echo "ConfigMap/api-ca/ca.pem@sha256:$(sha256sum lb-ca.pem | cut -d' ' -f1)"
  ```

  Changing it later re-bootstraps every host, one at a time, so each gets a kubeconfig that
  trusts the new CA.

  The shipped `apiAudiences` is kubeadm's and kind's. k0s, for one, issues
  `https://kubernetes.default.svc`. Read yours from a short-lived token; if it is wrong, every
  provider token is refused:

  ```sh
  kubectl -n default create token default --duration=10m \
    | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null | jq -c .aud
  ```
- `banlieue-system`, `faubourg-credentials` and `faubourg-system`, if yours differ, in every
  place the file names them.

## 3. Apply it

```sh
kubectl apply -f "faubourg-$VERSION.yaml"
kubectl -n faubourg-system rollout status deploy/faubourg-controller
```

Then create the install script's ConfigMap and the hosts' Secrets in `faubourg-credentials`
([SSH credentials](ssh-credentials.md), [Preparing a host](preparing-a-host.md)), an
`AvailabilityZone`, and your Hosts.

## Upgrading

Verify the new release as in step 1, set the same values as in step 2 (your `scriptSources` pins
stay as they are), and apply it. From v0.1.4 on, the controller runs two replicas and only the
holder of the Lease `faubourg-controller` acts
([ADR-0014](../adr/0014-controller-leader-election.md)), so a rolling update replaces one pod at
a time and a new pod waits for the Lease.

!!! warning "Upgrading from a release before v0.1.4"

    The running controller does not elect, so a new pod would take the Lease and act alongside
    it until the old pod is gone. Stop it first, so nothing overlaps:

    ```sh
    kubectl -n faubourg-system scale deploy/faubourg-controller --replicas=0
    kubectl -n faubourg-system wait --for=delete pod -l app.kubernetes.io/name=faubourg-controller
    kubectl apply -f "faubourg-$VERSION.yaml"
    ```

    The controller is down for those seconds; nothing on the hosts depends on it.

!!! warning "Upgrading from v0.1.7 or earlier"

    - **A parameter was renamed.** `providerServiceAccountPrefix` in `faubourg-bootstrap-policy`
      is now `providerServiceAccountPrefixes`, a comma-separated list
      ([ADR-0018](../adr/0018-a-zone-names-its-provider-class.md) decision 5). Carry your value
      over under the new name. With only the old key, the token policy refuses every provider
      token, so no Cloud Hypervisor host bootstraps; it fails closed, and adopted hosts are
      unaffected.
    - **New in the file:** the `AvailabilityZone` fields `providerClassRef` (immutable once set)
      and `libvirt`, the `Host` field `maintenance`, the `faubourg-provider-connection` admission
      policy, and the controller's read of ProviderClasses and VirtualMachines, its
      VirtualMachineMove writes, and `reference` on Secrets in banlieue's namespace. Applying the
      file installs all of them.
    - **Existing zones keep working unchanged:** a zone with no `providerClassRef` uses the
      controller's `--provider-class` (default `cloud-hypervisor`).
    - **Two Hosts with one `address` now both fail** with `DuplicateAddress`. Check before
      upgrading: `kubectl get hosts -o custom-columns=NAME:.metadata.name,ADDRESS:.spec.address`.
    - **banlieue versions:** draining a host needs banlieue v0.5.7 or later (older reports
      `MovesUnsupported` and only cordons), and libvirt zones need v0.6.0 or later.

!!! warning "Upgrading from v0.1.8 or earlier"

    - **Kubernetes 1.33 or later is now required.** The controller and the bootstrap pod offer
      the API server only the hybrid post-quantum key exchange `X25519MLKEM768`
      ([ADR-0020](../adr/0020-post-quantum-key-exchange.md)). Against an older API server the
      new controller cannot read its Lease and never starts work: it fails closed, and nothing
      on the hosts changes. Check before upgrading: `kubectl version`.
    - **A host's next bootstrap needs OpenSSH 9.9 or later** on the host. The bootstrap accepts
      only the hybrid exchange `mlkem768x25519-sha256`; an older sshd is refused before anything
      is authenticated, and the Host is `Failed` with reason `KeyExchangeRefused`. Check on a
      host: `ssh -Q kex | grep mlkem768x25519-sha256`. For a host that cannot be upgraded, set
      `spec.ssh.keyExchange: Classical`: it bootstraps over Curve25519 and carries a
      `WeakKeyExchange` condition ([SSH credentials](ssh-credentials.md)).
    - **Upgrading runs nothing on a host.** The image is not one of a Host's bootstrap inputs,
      so a bootstrapped host is first held to the new exchange the next time its install runs:
      a new script pin, or a changed `address` or `ssh`.
    - **New in the file:** the `Host` fields `ssh.keyExchange` and `bootstrap.moveListen`
      ([ADR-0021](../adr/0021-a-host-opts-in-to-moves.md)). Setting `moveListen` re-runs that
      host's install, and needs an install script that knows the version 2 credential bundle
      and banlieue v0.7.2 or later on the host ([concepts](../concepts.md)).

!!! warning "Upgrading from v0.1.9 or earlier"

    - **Upgrading runs nothing on a host.** No Host's bootstrap inputs change, and every Host
      keeps the keys and pins it has ([ADR-0022](../adr/0022-hybrid-post-quantum-ssh-signatures.md)).
    - **The hybrid post-quantum SSH key type `ssh-mldsa44-ed25519` is now accepted**, as a host
      key and as a credential key, beside Ed25519 and ECDSA. It needs OpenSSH 10.6 or later. A
      Host pinned to a classical host key keeps using that key, also after its host gains a
      hybrid one, until you pin the hybrid key
      ([SSH credentials](ssh-credentials.md#pinning-the-hybrid-host-key)).
    - **A first-use Host on an OpenSSH 10.6 host is now pinned by the hybrid key.** Under
      `hostKeyPolicy: TrustOnFirstUse` with nothing accepted yet, the bootstrap asks for the
      hybrid host key first, so `status.acceptedHostKey` is that key's fingerprint, not the
      Ed25519 one. A fingerprint already recorded is unchanged.
    - **New in the file:** the `Host` field `ssh.signatures`. The default, `Classical`, accepts
      classical and hybrid keys and is not written. `PostQuantum` accepts only hybrid keys from
      the host and in its credentials, and fails the Host with `SignatureRefused` otherwise.
      Setting it re-runs that host's install. Until a Host sets it, that host's SSH
      authentication may be classical.

Upgrading to a release with [ADR-0013](../adr/0013-script-content-pinned-and-rolled-out.md)
(v0.1.2) changes every Host's bootstrap inputs once, so each bootstrapped host re-runs its install
once, one at a time ([Changing the script](preparing-a-host.md#changing-the-script)).

## Building it yourself

`make controller-image bootstrap-image` builds both images with podman. Push them, then render
your own install file from their digests:

```sh
CONTROLLER_IMAGE=registry.internal:5000/faubourg-controller@sha256:<digest> \
BOOTSTRAP_IMAGE=registry.internal:5000/faubourg-bootstrap@sha256:<digest> \
VERSION=dev make release-manifests        # writes release/faubourg-dev.yaml
```

The render refuses an image that is not pinned by digest.
