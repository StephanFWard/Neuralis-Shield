# Neuralis Integrity Engine

Neuralis Integrity Engine (NIE) is a JavaScript library and local Windows dashboard for verifying whether a batch of database records still matches a previously sealed snapshot. The library produces an HMAC-authenticated manifest containing a SHA-256 Merkle root. Verification reports which integrity propositions passed or failed.

> NIE detects a mismatch when verification is integrated into an application's trusted data path. It does not prevent arbitrary database writes, replace database transactions, provide antivirus/EDR, or guarantee that a system is secure.

![Neuralis Shield dashboard overview](dashboard/assets/dashboard-overview.png)

*Dashboard capture from this Windows machine: Defender and all Firewall profiles were enabled; Docker Engine was unavailable. The dashboard reads current host state when run, so these values are only a point-in-time example.*

## Implemented

- HMAC-SHA-256 signatures over versioned manifests; the HMAC key is never written into the manifest.
- Deterministic canonical JSON for plain objects, including sorted keys and explicit rejection of unsupported values.
- SHA-256 record leaves and a domain-separated Merkle root for order-independent batch verification by unique record ID.
- Timing-safe signature comparison with `crypto.timingSafeEqual()`.
- Source ID matching, optional source allow-lists, optional manifest-age limits, and optional atomic replay-store integration.
- Batch record-count, per-record byte, and aggregate byte limits.
- Human-readable P/Q/R integrity results.
- A Windows Electron dashboard for read-only Microsoft Defender and Firewall status, Docker Engine reachability, and operator-approved Defender Quick Scan.

## Quick Start

Requirements: Node.js 20 or newer. The dashboard is Windows-specific; the integrity library uses Node.js built-ins.

```powershell
npm ci
npm test
```

Run the library from JavaScript with a secret key supplied by a secret manager or environment variable. Do not commit keys to source control.

```javascript
const crypto = require('node:crypto');
const { createIntegrityEngine } = require('./src');

const secretKey = process.env.NIE_HMAC_KEY
  ? Buffer.from(process.env.NIE_HMAC_KEY, 'base64')
  : crypto.randomBytes(32);

const engine = createIntegrityEngine({
  secretKey,
  getRecordId: (record) => record.id,
  authorizedSources: ['ledger-service'],
});

async function verifyLedgerBatch(records) {
  const { manifest } = await engine.sealBatch({
    batchId: 'ledger-2026-12-14',
    records,
    options: { sourceId: 'ledger-service' },
  });

  const result = await engine.verifyBatch({
    records,
    manifest,
    options: {
      sourceId: 'ledger-service',
      expectedBatchId: 'ledger-2026-12-14',
    },
  });

  if (!result.valid) {
    throw new Error(result.failures.map((item) => item.message).join('; '));
  }
  return { manifest, result };
}
```

For repeat-use transaction verification, supply a `nonceStore` whose `consume(nonce)` operation is atomic and returns `true` only for the first successful insertion. Back it with a unique database constraint or equivalent transaction. If the replay store is missing, errors, or reports a duplicate, verification fails closed. Replay protection is optional because some snapshot-verification workflows legitimately verify the same manifest more than once.

Generate a key outside source control and store it in an approved secret manager. For a local PowerShell session, Node can generate 32 random bytes encoded as Base64:

```powershell
node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('base64'))"
$env:NIE_HMAC_KEY = "<paste-the-generated-value>"
```

The example decodes the Base64 environment value and passes the resulting bytes explicitly. If you omit `secretKey` and use the engine's `NIE_HMAC_KEY` fallback, it treats the environment value as UTF-8 bytes; the generated Base64 text still has sufficient random entropy. When passing `secretKey` directly, use a `Buffer` or at least 32 bytes of key material.

## Verification Model

A manifest authenticates the batch identity, creation time, nonce, source ID, record count, and Merkle root. Each record is canonically encoded with its ID, hashed, then combined into a Merkle root. The root and metadata are signed using HMAC-SHA-256.

The symbolic rule is:

$$P \land Q \land R$$

- **P: Authentic manifest.** The manifest has the supported shape and its HMAC signature verifies.
- **Q: Unchanged records.** The caller's optional `expectedBatchId`, record count, and recomputed Merkle root match the signed manifest.
- **R: Accepted source policy.** The verification source matches the signed source ID and configured allow-list; configured expiration and replay checks must also pass.

All three must be true for `valid: true`. `symbolicLogic.explanation` gives a plain-language summary. This is a useful audit explanation, not a proof that the calling application, source identity, database snapshot, or HMAC key is trustworthy.

For database integrations, pass `options.expectedBatchId` from the trusted query or transaction context. This prevents a valid manifest for one batch from being accepted under another batch label. If omitted, the engine preserves legacy behavior and checks the signed manifest and records without an independent expected-ID comparison.

## MITM and Network Boundaries

NIE is not a network monitor, proxy, packet inspector, TLS terminator, or MITM detector. HMAC verification can reveal that a received batch or manifest was altered, provided the key remains secret and the verifier checks it before trusting the data. It does not stop someone from observing or forwarding traffic, and it cannot detect modifications made before data is sealed.

Use correctly configured TLS for transport, validate certificates, protect HMAC keys, and authenticate the source through a trusted channel such as an application identity or mutual TLS. A caller-provided `sourceId` string alone is not authentication. If an attacker obtains the HMAC key, they can create valid signatures. Keep manifests or a trusted reference to them separately protected from the records they attest.

## Matrices and Lattice Cryptography

This section describes the core integrity engine only. The optional `pq/` package below adds standards-based PQ algorithms without changing the core HMAC/Merkle manifest format.

Linear algebra and lattice cryptography are useful concepts in cryptography education. For example, Learning With Errors schemes reason about relations such as $b = A s + e \pmod q$. NIE does not implement that construction, matrix-based cryptography, post-quantum signatures, or key encapsulation. It uses standard SHA-256 and HMAC-SHA-256 from Node.js. Do not describe this implementation as post-quantum or lattice-secure; use a vetted, standards-based library if a deployment requires post-quantum algorithms.

## Optional PQ Extension

The separate [`pq/`](pq/README.md) ESM package targets ML-KEM-768 (NIST FIPS 203) and ML-DSA-65 (NIST FIPS 204), with HKDF-SHA-256 and AES-256-GCM. It can encrypt an authenticated application envelope and sign an existing NIE manifest. It is not enabled by the core engine and is not a TLS replacement.

The PQ subpackage requires Node.js 20.19 or newer. Install and exercise it with:

```powershell
npm install --prefix pq
npm run pq:test
npm run pq:demo
```

Pin peer signing keys through an independently trusted channel before accepting identity bundles; ML-KEM alone does not authenticate peers. `open()` requires an atomic `nonceStore.consume(messageId)` implementation and checks a signed timestamp with a five-minute default freshness window. Back the store with a durable uniqueness constraint shared across receiver processes; the demo's in-memory store is not production replay protection. The implementation uses standardized algorithms but is not FIPS 140-3 validated, independently audited, or certified. See [pq/README.md](pq/README.md) for deployment boundaries.

**This project is not approved for classified information, including TOP SECRET.** Algorithm standardization is not system accreditation. See [SECURITY-CLASSIFICATION.md](SECURITY-CLASSIFICATION.md); do not process classified material with this software.

## Database Integration

NIE accepts JavaScript record arrays and returns a manifest/result. It currently ships no PostgreSQL, MySQL, MongoDB, or other database driver, adapter, manifest repository, migration, or transaction hook. Integrators must:

1. Read a consistent database snapshot, preferably within the database's transaction/isolation model.
2. Call `sealBatch` when creating a trusted checkpoint and store the manifest in a separately protected location.
3. Call `verifyBatch` on the intended snapshot before accepting dependent operations.
4. Abort or quarantine the application operation when `valid` is false.
5. Test the adapter's transaction, concurrency, retries, and recovery semantics against the real database.

The engine processes bounded batches in memory; it is not a streaming database connector. Defaults are 100,000 records, 128 MiB total serialized batch data, 2 MiB per record, and 500 records per processing chunk. Configure lower limits for constrained services. These limits prevent unbounded work but do not make a batch transaction atomic.

## ARTEX and Endpoint Defense

[ARTEX](https://github.com/BaaRai/ARTEX) is an autonomous penetration-testing platform that can run real security tools. It is not malware by definition, and NIE does not detect, block, uninstall, or stop ARTEX. The dashboard's Defender Quick Scan is the only security action it offers; it requires explicit approval and does not automatically quarantine files or terminate processes.

For Windows endpoint protection, use Microsoft Defender or your organization's approved EDR and managed application controls. Do not run ARTEX against a production endpoint. For authorized testing, follow ARTEX's [security policy](https://github.com/BaaRai/ARTEX/blob/main/SECURITY.md), keep its required sandbox isolation enabled, restrict scope and egress, and use a disposable lab. Container isolation is defense-in-depth, not a guarantee against host compromise.

If you suspect an unauthorized agent or test tool is active, use your incident-response process: isolate the host through managed EDR/network policy, pause the relevant authorized task, preserve logs, and rotate exposed credentials. Do not rely on a filename match or this dashboard as a containment mechanism.

## Windows Dashboard

```powershell
npm run dashboard
```

The dashboard reads a limited set of local Defender and Firewall status fields and Docker Engine reachability. Status collection is read-only. Quick Scan requires an explicit confirmation. No background service, automatic startup, process termination, file quarantine, firewall changes, or ARTEX execution is installed.

Build a per-user Windows installer with the dashboard icon:

```powershell
npm run dashboard:dist
```

The installer is unsigned unless you sign it with your organization's trusted code-signing certificate. Treat an unsigned build as a development artifact, not an enterprise deployment package.

## Limitations

- No database drivers, persistence layer, automatic write blocking, or cross-database compatibility suite is included.
- No TLS/MITM detection, endpoint process monitoring, automated remediation, or ARTEX blocking is included.
- HMAC is symmetric: every verifier with the key can also create signatures.
- Integrity depends on correct record selection, stable IDs, consistent snapshots, protected keys, and a protected manifest reference.
- This project has not undergone independent cryptographic review, formal verification, or production certification.
- The simplified lattice discussion above is explanatory only; no custom cryptographic primitive is implemented.

## Development

```powershell
npm test
npm run dashboard:test
npm run dashboard
```

Run the core and dashboard suite with `npm test`; run the optional PQ suite separately with `npm run pq:test` after installing its subpackage dependency. The root suite covers canonicalization, HMAC manifests, content tampering, duplicate IDs, source checks, freshness and replay-store failures, batch limits, and dashboard telemetry parsing.
