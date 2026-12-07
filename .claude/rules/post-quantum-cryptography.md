# Post-Quantum Cryptography (PQC)

> Every cryptographic mechanism faubourg selects, configures or adds must resist an attacker
> with a quantum computer, or be a recorded exception with a named upstream blocker and a
> *Revisit when*. New work never adds a classical-only mechanism silently.
>
> faubourg is **not** all there yet. ADR-0020 decides how the existing channels meet this rule:
> SSH to hosts and TLS to the Kubernetes API require a hybrid ML-KEM exchange; signatures are
> recorded exceptions, and so are the three links faubourg configures or depends on but does
> not open (decision 9). ADR-0022 narrows the SSH one: the hybrid `ssh-mldsa44-ed25519` is
> accepted for host and credential keys, and required only by a Host that sets
> `signatures: PostQuantum`; the default stays classical while distributions lag. The
> inventory and the remaining work are
> [roadmap 05](../../.github/community/05-post-quantum-cryptography.md). This rule governs new
> work; it does not claim the existing code complies.

## Requirements

1. **Key establishment is post-quantum.** A channel faubourg opens (SSH to a host, TLS to the
   Kubernetes API, anything new) negotiates ML-KEM (FIPS 203), alone or as a standard hybrid
   with a classical exchange: `mlkem768x25519-sha256` for SSH, `X25519MLKEM768` for TLS 1.3.
   This comes first because a recorded session can be decrypted later: everything faubourg
   sends over a classical exchange today (passwords, provider tokens, install scripts) is
   exposed to that.
2. **Signatures and authentication are post-quantum where the protocol has one.** ML-DSA
   (FIPS 204) or SLH-DSA (FIPS 205), alone or hybrid. Where the protocol or the peer has none
   yet (SSH user and host keys on a host whose OpenSSH predates 10.6's hybrid, which a Host
   accepts unless it sets `signatures: PostQuantum`, ADR-0022; the X.509 chains Kubernetes
   issues; Sigstore), the classical algorithm stays only as a row in roadmap 05's exception
   register and an entry in the threat model's accepted risks, each with the upstream blocker and a *Revisit when*.
3. **Symmetric strength is 256-bit.** AES-256 or ChaCha20-Poly1305 for encryption; SHA-256 or
   larger for digests and MACs. No AES-128, no SHA-1, no MD5 in anything new.
4. **Standard algorithms from reviewed implementations only.** NIST FIPS 203, 204 and 205, and
   IETF-specified hybrids. No algorithm that is not standardized, no hand-rolled construction
   or combiner, no crate chosen only because it is the one that offers the algorithm. The
   licence allowlist (`cargo deny`) applies as always.
5. **Fail closed.** When the peer cannot do the post-quantum algorithm, the connection is
   refused with its own reason, never quietly downgraded to a classical one. A classical
   fallback exists only if an ADR decides it, it is set explicitly per object, and a condition
   flags it (the way `WeakCredential` flags a password). There is a test proving the refusal
   (`rules/testing.md`).
6. **A cryptographic choice is an architecture decision.** A new algorithm, key type, TLS or
   SSH library, crypto backend, signing scheme or exception starts with an ADR
   (`rules/architecture-driven-development.md`). The ADR states the post-quantum posture of
   what it adds: which requirement above it meets, or which exception it records.
7. **Say what is true.** Docs, ADRs, the threat model and commit messages call a hybrid a
   hybrid and a classical algorithm classical. Never write "post-quantum" or "quantum-safe" for
   a channel whose authentication is still classical without saying so.

## Trigger questions

Any **yes** means this rule applies to the change, and roadmap 05's inventory is updated in
the same commit:

- Does it add or bump a crate that does key exchange, signing, encryption or hashing (russh,
  rustls, a crypto backend, their features)?
- Does it open a new network connection, or change how an existing one is configured?
- Does it accept, generate, store or verify a new kind of key, certificate, token or
  signature?
- Does it add a digest or MAC, or change the length of one?
- Does it change an install script, example or guide that tells an operator which key type,
  TLS setting or signing command to use?
- Does it rely on another project (banlieue, Kubernetes, OpenSSH, Sigstore) for a
  cryptographic property faubourg's threat model cites?

## What this rule does not cover

- Cryptography faubourg neither selects nor configures (the API server's own certificates,
  etcd encryption, banlieue's connections) is out of faubourg's hands, but not out of the
  inventory: it is listed in roadmap 05 as a dependency, and raised with its owner.
- Existing code is not rewritten outside roadmap 05. Touching a classical mechanism for
  another reason does not oblige migrating it in the same change, but must not make it worse.
