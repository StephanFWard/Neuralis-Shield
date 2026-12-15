# Neuralis Integrity Engine

Neuralis Integrity Engine (NIE) is a JavaScript library for sealing database record batches into HMAC-authenticated Merkle manifests and checking those batches later. The repository also contains **Neuralis Shield**, a local Windows dashboard that reads a limited set of Microsoft Defender and Windows Firewall settings.

> NIE detects a mismatch against a trusted manifest. It is not antivirus, EDR, a network firewall, or a guarantee that a system or database is secure.

## Dashboard

![Neuralis Shield dashboard showing local Defender and Windows Firewall status](dashboard/assets/dashboard-overview.png)

The dashboard reports Defender antivirus and Firewall status locally. Its only system action is an explicitly approved Microsoft Defender Quick Scan. It does not terminate processes, quarantine files, change firewall rules, start automatically with Windows, or launch ARTEX.

## Requirements

- Node.js 20 or newer
- Windows 10/11 for the Electron dashboard and its Defender/Firewall status provider
- A securely managed HMAC key of at least 32 bytes

The integrity library itself is plain JavaScript and uses Node.js built-in cryptography. It has no database-driver dependency: your application reads records from its database, passes them to NIE, and stores the returned manifest in a separately protected location.

## Install and Test

```powershell
npm ci
npm test
```

Run the local Windows dashboard with `npm start`. Build an unsigned per-user Windows installer with `npm run dashboard:dist`; production distribution should be signed with a code-signing certificate users trust.

Generate a key outside the database and source control:

```powershell
$env:NIE_HMAC_KEY = (node -p "require('node:crypto').randomBytes(32).toString('base64')")
```

The key is never written to a manifest or returned by the engine. Keep it in a secrets manager or an OS-protected credential store, restrict access, and plan rotation. Anyone who obtains the key can create valid manifests.

## Use the Integrity Library

```javascript
const { createIntegrityEngine } = require('./src');

const engine = createIntegrityEngine({
  secretKey: process.env.NIE_HMAC_KEY,
  getRecordId: (record) => record.id,
  authorizedSources: ['finance-api', 'payments-api'],
  configOverride: {
    chunkSize: 500,
    maxRecords: 100000,
  },
});

async function checkDatabaseBatch() {
  const records = await database.readBatch('finance-batch-001');

  const { manifest, stats } = await engine.sealBatch({
    batchId: 'finance-batch-001',
    sourceId: 'finance-api',
    records,
  });

  // Store the manifest in a separately access-controlled or immutable location.
  await manifestStore.save(manifest);

  const laterRecords = await database.readBatch('finance-batch-001');
  const result = await engine.verifyBatch({
    batchId: 'finance-batch-001',
    records: laterRecords,
    manifest: await manifestStore.load('finance-batch-001'),
    sourceId: 'finance-api',
  });

  if (!result.valid) {
    console.error(result.failures);
    console.error(result.symbolicLogic.explanation);
  }
  console.log(stats);
}
```

`getRecordId` must return a unique non-empty string or finite number for every record in a batch. Records must contain JSON-compatible data, with no cycles, accessors, `undefined`, `BigInt`, non-finite numbers, or class instances. Object keys are serialized deterministically; records are ordered by canonical ID, so database result order does not affect the root.

`authorizedSources` must be a non-empty allow-list. The `sourceId` supplied to verification must match the signed manifest and that allow-list. Derive it from your authenticated application identity, not from an untrusted request field. A shared HMAC key does not independently authenticate each source; use separate keys or a stronger identity/signature design when sources must be cryptographically distinguished.

## Integrity Model

For each record, NIE hashes a domain-separated representation of its canonical ID and canonical JSON. It sorts these leaf hashes by ID, combines them into a SHA-256 Merkle root, and signs the manifest fields with HMAC-SHA-256. The manifest contains the batch ID, source ID, timestamp, random nonce, record count, root, algorithm/version, and signature. It never contains the HMAC key.

The Merkle root commits to the complete batch. A changed value, added or missing record, changed ID, or duplicate ID causes verification to fail. The batch is currently supplied as an in-memory array; chunking bounds the work loop and yields to the event loop, but it is not a streaming database adapter. `maxRecords` limits accepted batch size.

### Symbolic Logic, in Plain Language

Verification reports three propositions:

| Symbol | Proposition | How NIE evaluates it |
|---|---|---|
| `P` | Authentic | The manifest's HMAC matches the configured key. |
| `Q` | Unchanged | The record count and recomputed Merkle root match the signed manifest. |
| `R` | Authorized | The verifying source matches the signed source ID and configured allow-list. |

The acceptance rule is conjunction:

$$
P \land Q \land R
$$

Only `TRUE AND TRUE AND TRUE` is accepted. If any proposition is false, the result is false and the explanation identifies the failed condition. The logic makes the decision readable; it is not itself a cryptographic primitive.

### Linear Algebra and Lattice Cryptography

One can describe a batch's record digests as a vector $D = [d_1, d_2, ..., d_n]$. NIE commits to the canonical, ID-ordered vector through a Merkle tree. SHA-256 and HMAC are cryptographic hash constructions, not linear transformations; applying matrix multiplication to digest values would not make this implementation safer.

Lattice cryptography is **not implemented** in this project. For context, some lattice schemes use a relation such as $b = A s + e \pmod q$, where $A$ is public, $s$ is secret, and $e$ is bounded noise. That equation is not part of NIE's manifest format or security claim. Do not describe this project as post-quantum secure or lattice-based.

## Threat Model and Limits

An on-path attacker may try to read, alter, substitute, or replay data between a database and an application. TLS protects the connection when correctly configured. HMAC lets a receiving application detect changes to a batch when the signing key remains secret and the expected manifest is obtained from a trusted location. The Merkle root makes batch commitment and future inclusion-proof extensions efficient; the current API verifies a whole batch and does not expose inclusion proofs.

NIE does not establish a network connection, configure TLS, authenticate a remote peer, or block an attacker. Verification also requires the caller's expected `batchId`, preventing a valid manifest from being substituted under a different batch label. Its random manifest nonce is uniqueness metadata, **not replay prevention**: replay prevention requires a durable, atomic nonce/sequence store and application-specific transaction policy. It also cannot protect data if the HMAC key or the trusted manifest store is compromised, or if an attacker controls the application before it seals data.

The manifest should be stored outside the database or in an independently protected, append-only location. If an attacker can change both records and the expected reference, integrity checks may be defeated. Back up keys securely; losing the key makes old HMAC manifests unverifiable.

## ARTEX and Windows Prevention

[ARTEX](https://github.com/BaaRai/ARTEX) is an autonomous penetration-testing platform with real security-testing tools. It is dual-use software, not inherently malware. NIE does not detect or stop ARTEX, scan endpoints for intrusions, or retaliate against software or systems. The dashboard's ARTEX page provides lab-boundary guidance only.

To restrict unauthorized use of security-testing tools on managed Windows devices, administrators should use organization-managed controls such as Microsoft Defender for Endpoint, Windows Defender Application Control/App Control for Business, AppLocker where appropriate, and Docker policy. Configure those controls through approved IT policy, test them for operational impact, and monitor them centrally. This repository does not install or modify those policies.

Use ARTEX only in an isolated lab against systems you own or are explicitly authorized to test. Its own [security policy](https://github.com/BaaRai/ARTEX/blob/main/SECURITY.md), [sandbox documentation](https://github.com/BaaRai/ARTEX/blob/main/docs/SANDBOX.md), and [architecture notes](https://github.com/BaaRai/ARTEX/blob/main/docs/ARCHITECTURE.md) describe scope controls and residual isolation risks. A container boundary is defense in depth, not a proof of host containment.

## Windows Dashboard

```powershell
npm install
npm start
```

The dashboard reads selected Defender and Firewall properties through fixed, read-only PowerShell commands and checks whether the Docker Engine responds. Missing status is displayed as unavailable rather than treated as protected. A user must approve a Defender Quick Scan in the app; remediation remains in Windows Security. See [SECURITY-OPERATIONS.md](SECURITY-OPERATIONS.md) for deployment and lab guidance.

## Configuration

| Setting | Default | Description |
|---|---:|---|
| `NIE_CHUNK_SIZE` | `500` | Records processed before yielding to the event loop; maximum `10000`. |
| `NIE_MAX_RECORDS` | `100000` | Maximum records accepted in one batch; maximum `1000000`. |
| `NIE_HMAC_KEY` | unset | Example environment location for a secret key. Prefer a secrets manager; pass the value explicitly to `createIntegrityEngine`. |

Configuration overrides are available through `configOverride` when creating an engine. The HMAC key is not part of the engine's public config object.

## Tests and Project Layout

Run all unit tests with `npm test`. The suite covers HMAC manifest verification, content tampering, source authorization, canonical serialization, chunk limits, symbolic conjunction, and dashboard telemetry parsing.

```text
src/config.js                       Bounded library configuration
src/index.js                        HMAC/Merkle integrity engine
tests/integrity-engine.test.js      Integrity and symbolic-logic tests
dashboard/                          Windows dashboard and local status provider
dashboard/assets/dashboard-overview.png  Dashboard screenshot
SECURITY-OPERATIONS.md              Deployment and security boundaries
```

## Production Checklist

- Keep keys and manifests outside the database's ordinary write path; restrict and audit access.
- Obtain `sourceId` from a trusted authentication layer; use separate keys where source separation matters.
- Protect transport with current TLS and validate certificates in the application.
- Implement durable replay controls and database transaction handling in the integrating application.
- Set a batch size consistent with measured memory and latency; the API currently requires in-memory arrays.
- Test backup, manifest retention, key rotation, and recovery procedures.
- Sign Windows releases, review dependency advisories, and conduct an independent security review before enterprise deployment.

This project has not undergone an independent cryptographic audit. Passing its tests does not establish production security or guarantee that arbitrary databases cannot be changed.
