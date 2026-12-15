# Neuralis Shield PQ Extension

This is an additive ESM package for the existing CommonJS Neuralis Shield project. It uses the pinned `@noble/post-quantum` implementation of ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204), plus Node.js AES-256-GCM and HKDF-SHA-256. It does not replace the core HMAC/Merkle integrity engine.

> **Classification boundary:** This software is not approved, accredited, or certified for classified information, including TOP SECRET. Do not process classified data with it.

## Install and test

Requires Node.js 20.19 or newer.

```powershell
npm install --prefix pq
npm run pq:test
npm run pq:demo
```

## What it provides

- ML-KEM-768 encapsulation for recipient key establishment.
- ML-DSA-65 signed identity bundles; callers must pin the peer's signing key through a separately trusted channel.
- AES-256-GCM encrypted envelopes with associated-data binding and HKDF-SHA-256 key derivation.
- ML-DSA-65 signatures for the existing HMAC/Merkle integrity manifests.
- Optional context-bound derivation of a separate 32-byte HMAC key from a KEM shared secret.

The demo creates an NIE manifest, signs it with ML-DSA-65, encrypts the signed manifest and records to the database service identity, verifies/decrypts the envelope, then runs the existing batch integrity check. It uses ephemeral demo keys and an in-memory replay store only; neither is suitable for production persistence.

Each envelope includes a signed random message ID and creation timestamp. `open()` is asynchronous and requires a `nonceStore.consume(messageId)` implementation that atomically records first use and rejects duplicates. Use a durable, shared store with a unique constraint across receiver instances; the demo's in-memory `Set` is for testing only. The default freshness window is five minutes with 30 seconds of future-clock tolerance; deployments must synchronize clocks and choose limits for their threat model.

## Trust and deployment boundaries

ML-KEM provides key encapsulation, not peer authentication. Verify each identity bundle against a pinned ML-DSA public key or an independently authenticated trust registry before using its KEM key. A self-signed bundle alone is not identity proof.

Every envelope includes a signed message ID and timestamp. `open()` is asynchronous and requires an atomic `nonceStore.consume(messageId)` operation; use a durable shared store with a unique constraint across receiver processes. Missing stores, store errors, and duplicate IDs fail closed. The default freshness window is five minutes with 30 seconds of future-clock tolerance; deployments must synchronize clocks and choose limits for their threat model.

This envelope extension is not TLS and does not provide forward secrecy against later compromise of a recipient's long-term KEM secret key. Continue using correctly configured TLS with certificate validation; use a reviewed hybrid TLS handshake if the deployment needs post-quantum transport key establishment. Do not invent a TLS replacement from this demo.

The algorithms are standardized, but this package and its JavaScript runtime are not FIPS 140-3 validated or independently audited. Clearing temporary JavaScript buffers is best-effort and does not guarantee removal of copies held by the runtime or crypto library. For regulated or high-assurance use, select an appropriately validated provider, obtain a security review, protect signing/KEM keys in an OS-backed KMS/HSM, and define key rotation, revocation, backup, and recovery procedures.

Algorithm standardization is not system accreditation. Classified deployments require approval by the responsible government security authority for the full system boundary, operating environment, cryptographic module, algorithm profile, key lifecycle, supply chain, audit, and operational procedures. This repository has not received that assessment; do not infer TOP SECRET suitability from FIPS algorithm names.

`@noble/post-quantum` is pinned to 0.8.0 and requires Node.js 20.19+. Review upstream changes and security advisories before changing the version.