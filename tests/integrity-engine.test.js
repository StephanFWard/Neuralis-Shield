'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  createIntegrityEngine,
  canonicalSerialize,
  evaluateIntegrityProposition,
} = require('../src');

const key = Buffer.alloc(32, 7);
const records = [
  { id: 'account-2', balance: 12500.5, status: 'active' },
  { id: 'account-1', balance: 5000, status: 'active' },
];

function makeEngine(overrides = {}) {
  return createIntegrityEngine({
    secretKey: key,
    getRecordId: (record) => record.id,
    authorizedSources: ['finance-api', 'payments-api'],
    ...overrides,
  });
}

test('requires a strong key, record ID function, and explicit source allow-list', () => {
  assert.throws(() => makeEngine({ secretKey: 'short' }), /at least 32 bytes/);
  assert.throws(() => makeEngine({ getRecordId: null }), /getRecordId function/);
  assert.throws(() => makeEngine({ authorizedSources: [] }), /non-empty array/);
});

test('seals and verifies a batch with a signed Merkle manifest', async () => {
  const engine = makeEngine();
  const sealed = await engine.sealBatch({ batchId: 'batch-001', sourceId: 'finance-api', records });
  const verified = await engine.verifyBatch({ batchId: 'batch-001', records, manifest: sealed.manifest, sourceId: 'finance-api' });

  assert.equal(verified.valid, true);
  assert.deepEqual(verified.symbolicLogic, {
    authentic: true,
    unchanged: true,
    authorized: true,
    result: true,
    explanation: 'P (authentic) is true, Q (unchanged) is true, and R (authorized source) is true; therefore P ∧ Q ∧ R = TRUE.',
  });
  assert.equal(sealed.manifest.recordCount, records.length);
  assert.equal(Object.hasOwn(sealed.manifest, 'secretKey'), false);
  assert.match(sealed.manifest.rootHash, /^[a-f0-9]{64}$/);
  assert.equal(sealed.stats.chunkCount, 1);
});

test('verifies deterministically when a database returns records in a different order', async () => {
  const engine = makeEngine();
  const { manifest } = await engine.sealBatch({ batchId: 'batch-order', sourceId: 'finance-api', records });
  const verified = await engine.verifyBatch({ batchId: 'batch-order', records: [...records].reverse(), manifest, sourceId: 'finance-api' });
  assert.equal(verified.valid, true);
});

test('detects changed record contents while identifying which proposition failed', async () => {
  const engine = makeEngine();
  const { manifest } = await engine.sealBatch({ batchId: 'batch-tamper', sourceId: 'finance-api', records });
  const changed = records.map((record) => record.id === 'account-1' ? { ...record, balance: 1 } : record);
  const result = await engine.verifyBatch({ batchId: 'batch-tamper', records: changed, manifest, sourceId: 'finance-api' });

  assert.equal(result.valid, false);
  assert.equal(result.symbolicLogic.authentic, true);
  assert.equal(result.symbolicLogic.unchanged, false);
  assert.equal(result.symbolicLogic.authorized, true);
  assert.equal(result.failures[0].type, 'CONTENT_MISMATCH');
});

test('detects a changed manifest signature', async () => {
  const engine = makeEngine();
  const { manifest } = await engine.sealBatch({ batchId: 'batch-signature', sourceId: 'finance-api', records });
  const changedManifest = { ...manifest, rootHash: '0'.repeat(64) };
  const result = await engine.verifyBatch({ batchId: 'batch-signature', records, manifest: changedManifest, sourceId: 'finance-api' });

  assert.equal(result.valid, false);
  assert.equal(result.symbolicLogic.authentic, false);
  assert.equal(result.failures.some((failure) => failure.type === 'INVALID_SIGNATURE'), true);
});

test('rejects source spoofing even when the record content is unchanged', async () => {
  const engine = makeEngine();
  const { manifest } = await engine.sealBatch({ batchId: 'batch-source', sourceId: 'finance-api', records });
  const result = await engine.verifyBatch({ batchId: 'batch-source', records, manifest, sourceId: 'unknown-api' });

  assert.equal(result.symbolicLogic.authentic, true);
  assert.equal(result.symbolicLogic.unchanged, true);
  assert.equal(result.symbolicLogic.authorized, false);
  assert.equal(result.failures.at(-1).type, 'UNAUTHORIZED_SOURCE');
});

test('rejects a valid manifest supplied for a different expected batch ID', async () => {
  const engine = makeEngine();
  const { manifest } = await engine.sealBatch({ batchId: 'batch-original', sourceId: 'finance-api', records });
  const result = await engine.verifyBatch({ batchId: 'batch-substituted', records, manifest, sourceId: 'finance-api' });

  assert.equal(result.symbolicLogic.authentic, true);
  assert.equal(result.symbolicLogic.unchanged, false);
  assert.equal(result.symbolicLogic.authorized, true);
  assert.equal(result.failures[0].type, 'BATCH_ID_MISMATCH');
});

test('rejects duplicate IDs, empty batches, and unsupported record data', async () => {
  const engine = makeEngine();
  await assert.rejects(engine.sealBatch({ batchId: 'dupes', sourceId: 'finance-api', records: [{ id: 1 }, { id: 1 }] }), /Duplicate record ID/);
  await assert.rejects(engine.sealBatch({ batchId: 'empty', sourceId: 'finance-api', records: [] }), /non-empty array/);
  assert.throws(() => canonicalSerialize({ value: undefined }), /JSON-compatible/);
  assert.throws(() => canonicalSerialize({ value: 1n }), /JSON-compatible/);
});

test('processes bounded chunks and reports accurate counts', async () => {
  const engine = makeEngine({ configOverride: { chunkSize: 2, maxRecords: 5 } });
  const batch = Array.from({ length: 5 }, (_, id) => ({ id, value: id * 3 }));
  const { manifest, stats } = await engine.sealBatch({ batchId: 'batch-chunked', sourceId: 'payments-api', records: batch });

  assert.equal(manifest.recordCount, 5);
  assert.equal(stats.recordsProcessed, 5);
  assert.equal(stats.chunkCount, 3);
  await assert.rejects(engine.sealBatch({ batchId: 'too-large', sourceId: 'payments-api', records: [...batch, { id: 5 }] }), /maxRecords/);
});

test('implements P AND Q AND R as a strict conjunction', () => {
  for (let mask = 0; mask < 8; mask += 1) {
    const result = evaluateIntegrityProposition({
      authentic: Boolean(mask & 4),
      unchanged: Boolean(mask & 2),
      authorized: Boolean(mask & 1),
    });
    assert.equal(result.result, mask === 7);
  }
});

test('canonical serialization sorts plain object keys and rejects cycles/accessors', () => {
  assert.equal(canonicalSerialize({ z: 1, a: { y: true, x: null } }), '{"a":{"x":null,"y":true},"z":1}');
  const circular = {};
  circular.self = circular;
  assert.throws(() => canonicalSerialize(circular), /cycles/);
  const accessor = Object.defineProperty({}, 'value', { enumerable: true, get: () => 1 });
  assert.throws(() => canonicalSerialize(accessor), /accessor/);
});