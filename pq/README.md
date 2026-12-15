# Neuralis Shield PQ Extension

This is an additive ESM package for the existing CommonJS Neuralis Shield project. It uses the pinned `@noble/post-quantum` implementation of ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204), plus Node.js AES-256-GCM and HKDF-SHA-256. It does not replace the core HMAC/Merkle integrity engine.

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

The demo creates an NIE manifest, signs it with ML-DSA-65, encrypts the signed manifest and records to the database service identity, verifies/decrypts the envelope, then runs the existing batch integrity check. It uses ephemeral demo keys and does not persist credentials.

## Trust and deployment boundaries

ML-KEM provides key encapsulation, not peer authentication. Verify each identity bundle against a pinned ML-DSA public key or an independently authenticated trust registry before using its KEM key. A self-signed bundle alone is not identity proof.

This envelope extension is not TLS and does not provide forward secrecy against later compromise of a recipient's long-term KEM secret key. Continue using correctly configured TLS with certificate validation; use a reviewed hybrid TLS handshake if the deployment needs post-quantum transport key establishment. Do not invent a TLS replacement from this demo.

The algorithms are standardized, but this package and its JavaScript runtime are not FIPS 140-3 validated or independently audited. For regulated or high-assurance use, select an appropriately validated provider, obtain a security review, protect signing/KEM keys in an OS-backed KMS/HSM, and define key rotation, revocation, backup, and recovery procedures.

`@noble/post-quantum` is pinned to 0.8.0 and requires Node.js 20.19+. Review upstream changes and security advisories before changing the version.