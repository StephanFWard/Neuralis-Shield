'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createIntegrityEngine } = require('../src');

function createEngine(options = {}) {
  return createIntegrityEngine({
    secretKey: 'test-secret-key-material-32-bytes!',
    getRecordId: (record) => record.id,
    ...options,
  });
}

test('seals record content and rejects same-count tampering', async () => {
  const engine = createEngine();
  const records = [
    { id: 'acct-1', balance: 125.5, status: 'active' },
    { id: 'acct-2', balance: 80, status: 'active' },
  ];
  const { manifest } = await engine.sealBatch({ batchId: 'batch-1', records });

  const unchanged = await engine.verifyBatch({ records, manifest });
  const tampered = await engine.verifyBatch({
    records: [{ ...records[0], balance: 9999 }, records[1]],
    manifest,
  });

  assert.equal(unchanged.valid, true);
  assert.equal(tampered.valid, false);
  assert.equal(tampered.symbolicLogic.unchanged, false);
});

test('never includes the HMAC key in a manifest', async () => {
  const engine = createEngine();
  const { manifest } = await engine.sealBatch({
    batchId: 'batch-2',
    records: [{ id: 'record-1', value: 'private' }],
  });

  assert.equal(Object.hasOwn(manifest, 'secretKey'), false);
  assert.equal(JSON.stringify(manifest).includes('test-secret-key-material'), false);
});

test('rejects duplicate record identifiers', async () => {
  const engine = createEngine();
  await assert.rejects(engine.sealBatch({
    batchId: 'batch-3',
    records: [{ id: 'duplicate' }, { id: 'duplicate' }],
  }), /duplicate record id/i);
});

test('reports authenticity, unchanged-data, and authorization propositions', async () => {
  const engine = createEngine({ authorizedSources: ['ledger-a'] });
  const { manifest } = await engine.sealBatch({
    batchId: 'batch-4',
    records: [{ id: 'record-4', value: 4 }],
    options: { sourceId: 'ledger-a' },
  });

  const result = await engine.verifyBatch({
    records: [{ id: 'record-4', value: 4 }],
    manifest,
    options: { sourceId: 'untrusted-source' },
  });

  assert.equal(result.valid, false);
  assert.equal(result.symbolicLogic.authentic, true);
  assert.equal(result.symbolicLogic.unchanged, true);
  assert.equal(result.symbolicLogic.authorized, false);
});

test('rejects a modified signed manifest', async () => {
  const engine = createEngine();
  const { manifest } = await engine.sealBatch({ batchId: 'batch-5', records: [{ id: 'r5', value: 5 }] });
  const modifiedManifest = { ...manifest, batchId: 'changed-batch' };

  const result = await engine.verifyBatch({ records: [{ id: 'r5', value: 5 }], manifest: modifiedManifest });

  assert.equal(result.valid, false);
  assert.equal(result.symbolicLogic.authentic, false);
});

test('rejects a valid manifest substituted for a different expected batch ID', async () => {
  const engine = createEngine();
  const records = [{ id: 'record-expected', value: 42 }];
  const { manifest } = await engine.sealBatch({ batchId: 'batch-expected', records });

  const result = await engine.verifyBatch({
    records,
    manifest,
    options: { expectedBatchId: 'batch-other' },
  });

  assert.equal(result.symbolicLogic.authentic, true);
  assert.equal(result.symbolicLogic.unchanged, false);
  assert.equal(result.valid, false);
  assert.equal(result.failures.some((item) => item.type === 'BATCH_ID_MISMATCH'), true);
});

test('accepts record order changes because identifiers define canonical order', async () => {
  const engine = createEngine();
  const records = [{ id: 'b', value: 2 }, { id: 'a', value: 1 }];
  const { manifest } = await engine.sealBatch({ batchId: 'batch-6', records });

  const result = await engine.verifyBatch({ records: [...records].reverse(), manifest });

  assert.equal(result.valid, true);
});

test('supports an atomic replay store when transaction semantics require one-time use', async () => {
  const engine = createEngine();
  const { manifest } = await engine.sealBatch({ batchId: 'batch-7', records: [{ id: 'r7', value: 7 }] });
  const consumed = new Set();
  const nonceStore = {
    async consume(nonce) {
      if (consumed.has(nonce)) return false;
      consumed.add(nonce);
      return true;
    },
  };
  const input = { records: [{ id: 'r7', value: 7 }], manifest, options: { nonceStore } };

  assert.equal((await engine.verifyBatch(input)).valid, true);
  const replay = await engine.verifyBatch(input);
  assert.equal(replay.valid, false);
  assert.equal(replay.failures.some((item) => item.type === 'REPLAY_DETECTED'), true);
});

test('canonicalizes object keys deterministically and rejects unsupported values', () => {
  const { canonicalize } = require('../src');
  assert.equal(canonicalize({ z: 1, a: { y: 2, b: 3 } }), '{"a":{"b":3,"y":2},"z":1}');
  assert.throws(() => canonicalize({ value: undefined }), /does not support undefined/);
  assert.throws(() => canonicalize({ value: Number.NaN }), /non-finite/);
});

test('rejects expired manifests and fails closed if replay storage is unavailable', async () => {
  const engine = createEngine({ configOverride: { maxManifestAgeMs: 1 } });
  const { manifest } = await engine.sealBatch({ batchId: 'batch-8', records: [{ id: 'r8', value: 8 }] });
  await new Promise((resolve) => setTimeout(resolve, 5));

  const expired = await engine.verifyBatch({ records: [{ id: 'r8', value: 8 }], manifest });
  const replayEngine = createEngine();
  const replayRecords = [{ id: 'r8', value: 8 }];
  const replayManifest = (await replayEngine.sealBatch({ batchId: 'batch-8-replay', records: replayRecords })).manifest;
  const storageFailure = await replayEngine.verifyBatch({
    records: replayRecords,
    manifest: replayManifest,
    options: { nonceStore: { async consume() { throw new Error('database unavailable'); } } },
  });

  assert.equal(expired.valid, false);
  assert.equal(expired.symbolicLogic.result, false);
  assert.equal(storageFailure.valid, false);
  assert.equal(storageFailure.failures.some((item) => item.type === 'NONCE_STORE_UNAVAILABLE'), true);
});

test('does not expose secret material through exported configuration', () => {
  const { config } = require('../src');
  assert.equal(Object.hasOwn(config, 'secretKey'), false);
});

test('rejects a batch that exceeds its aggregate byte budget', async () => {
  const engine = createEngine({ configOverride: { maxBatchBytes: 40, maxRecordBytes: 40 } });
  await assert.rejects(engine.sealBatch({
    batchId: 'batch-9',
    records: [{ id: 'r9', value: 'large enough to exceed budget' }],
  }), /maxBatchBytes/);
});