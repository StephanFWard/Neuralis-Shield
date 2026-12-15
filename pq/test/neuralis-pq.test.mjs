import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import {
  generateIdentity,
  verifyIdentityBundle,
  seal,
  open,
  signIntegrityManifest,
  verifyIntegrityManifest,
  deriveSessionHmacKey,
} from '../src/neuralis-pq.mjs';

const require = createRequire(import.meta.url);
const { createIntegrityEngine } = require('../../src');

function createNonceStore() {
  const consumed = new Set();
  return {
    async consume(messageId) {
      if (consumed.has(messageId)) return false;
      consumed.add(messageId);
      return true;
    },
  };
}

test('identity bundle is accepted only with its pinned ML-DSA key', () => {
  const alice = generateIdentity({ identityId: 'alice' });
  const mallory = generateIdentity({ identityId: 'mallory' });
  assert.equal(verifyIdentityBundle(alice.publicKeyBundle, alice.signaturePublicKey), true);
  assert.equal(verifyIdentityBundle(alice.publicKeyBundle, mallory.signaturePublicKey), false);

  const extraAlgorithm = structuredClone(alice.publicKeyBundle);
  extraAlgorithm.algorithms.unreviewed = 'algorithm';
  assert.equal(verifyIdentityBundle(extraAlgorithm, alice.signaturePublicKey), false);
});

test('ML-KEM, HKDF, AES-GCM, and ML-DSA envelope round-trip', async () => {
  const alice = generateIdentity({ identityId: 'alice' });
  const bob = generateIdentity({ identityId: 'bob' });
  const payload = { batch: 7, records: [{ id: 'a', value: 42 }] };
  const envelope = seal({
    recipientBundle: bob.publicKeyBundle,
    recipientPinnedSignaturePublicKey: bob.signaturePublicKey,
    senderIdentity: alice,
    payload,
    associatedData: { purpose: 'integrity-check' },
  });

  assert.deepEqual(await open({
    envelope,
    recipientIdentity: bob,
    trustedSenderSignaturePublicKey: alice.signaturePublicKey,
    expectedRecipientId: 'bob',
    expectedSenderId: 'alice',
    nonceStore: createNonceStore(),
  }), payload);
});

test('rejects modified ciphertext, recipient metadata, and algorithm downgrade', async () => {
  const alice = generateIdentity({ identityId: 'alice' });
  const bob = generateIdentity({ identityId: 'bob' });
  const envelope = seal({
    recipientBundle: bob.publicKeyBundle,
    recipientPinnedSignaturePublicKey: bob.signaturePublicKey,
    senderIdentity: alice,
    payload: { ok: true },
  });
  const alteredCiphertext = structuredClone(envelope);
  alteredCiphertext.ciphertext = `${alteredCiphertext.ciphertext.slice(0, -4)}AAAA`;
  await assert.rejects(open({
    envelope: alteredCiphertext,
    recipientIdentity: bob,
    trustedSenderSignaturePublicKey: alice.signaturePublicKey,
    nonceStore: createNonceStore(),
  }));

  const alteredSuite = structuredClone(envelope);
  alteredSuite.algorithms.kem = 'unknown-kem';
  await assert.rejects(open({
    envelope: alteredSuite,
    recipientIdentity: bob,
    trustedSenderSignaturePublicKey: alice.signaturePublicKey,
    nonceStore: createNonceStore(),
  }), /structure or algorithm suite/);
});

test('requires atomic replay consumption and rejects duplicate messages and store failures', async () => {
  const alice = generateIdentity({ identityId: 'alice' });
  const bob = generateIdentity({ identityId: 'bob' });
  const envelope = seal({
    recipientBundle: bob.publicKeyBundle,
    recipientPinnedSignaturePublicKey: bob.signaturePublicKey,
    senderIdentity: alice,
    payload: { id: 1 },
  });
  const nonceStore = createNonceStore();
  const options = {
    envelope,
    recipientIdentity: bob,
    trustedSenderSignaturePublicKey: alice.signaturePublicKey,
    nonceStore,
  };

  await assert.rejects(open({ ...options, nonceStore: undefined }), /nonceStore.*required/);
  assert.deepEqual(await open(options), { id: 1 });
  await assert.rejects(open(options), /replay detected/);
  await assert.rejects(open({
    ...options,
    nonceStore: { async consume() { throw new Error('store offline'); } },
  }), /Replay store unavailable/);
});

test('rejects expired envelopes before consuming their replay identifier', async () => {
  const alice = generateIdentity({ identityId: 'alice' });
  const bob = generateIdentity({ identityId: 'bob' });
  const envelope = seal({
    recipientBundle: bob.publicKeyBundle,
    recipientPinnedSignaturePublicKey: bob.signaturePublicKey,
    senderIdentity: alice,
    payload: { id: 'freshness-check' },
  });
  const nonceStore = createNonceStore();
  const options = {
    envelope,
    recipientIdentity: bob,
    trustedSenderSignaturePublicKey: alice.signaturePublicKey,
    nonceStore,
  };

  await new Promise((resolve) => setTimeout(resolve, 15));
  await assert.rejects(open({ ...options, maxAgeMs: 1 }), /outside the configured validity window/);
  assert.deepEqual(await open(options), { id: 'freshness-check' });
});

test('signs and verifies an actual NIE manifest with ML-DSA-65', async () => {
  const signer = generateIdentity({ identityId: 'ledger-service' });
  const engine = createIntegrityEngine({
    secretKey: Buffer.alloc(32, 3),
    getRecordId: (record) => record.id,
    authorizedSources: ['ledger-service'],
  });
  const records = [{ id: 'account-1', balance: 42 }];
  const { manifest } = await engine.sealBatch({
    batchId: 'batch-1',
    records,
    options: { sourceId: 'ledger-service' },
  });
  const signedManifest = signIntegrityManifest(manifest, signer.signatureSecretKey);
  assert.equal(verifyIntegrityManifest(signedManifest, signer.signaturePublicKey), true);
  assert.equal((await engine.verifyBatch({
    records,
    manifest: signedManifest.statement.manifest,
    options: { sourceId: 'ledger-service', expectedBatchId: 'batch-1' },
  })).valid, true);

  const modified = structuredClone(signedManifest);
  modified.statement.manifest.batchId = 'changed';
  assert.equal(verifyIntegrityManifest(modified, signer.signaturePublicKey), false);
});

test('derives independent 32-byte HMAC keys with context binding', () => {
  const sharedSecret = Buffer.alloc(32, 9);
  const first = deriveSessionHmacKey(sharedSecret, 'service-a-to-service-b');
  const same = deriveSessionHmacKey(sharedSecret, 'service-a-to-service-b');
  const different = deriveSessionHmacKey(sharedSecret, 'service-b-to-service-a');
  assert.equal(first.length, 32);
  assert.deepEqual(first, same);
  assert.notDeepEqual(first, different);
});

test('rejects untrusted recipient bundles and non-JSON values', () => {
  const alice = generateIdentity({ identityId: 'alice' });
  const bob = generateIdentity({ identityId: 'bob' });
  assert.throws(() => seal({
    recipientBundle: bob.publicKeyBundle,
    recipientPinnedSignaturePublicKey: alice.signaturePublicKey,
    senderIdentity: alice,
    payload: { ok: true },
  }), /not trusted/);
  assert.throws(() => seal({
    recipientBundle: bob.publicKeyBundle,
    recipientPinnedSignaturePublicKey: bob.signaturePublicKey,
    senderIdentity: alice,
    payload: { notJson: undefined },
  }), /undefined/);
});

test('verification predicates fail closed on hostile proxy objects', async () => {
  const identity = generateIdentity({ identityId: 'proxy-test' });
  const hostile = new Proxy({}, {
    ownKeys() { throw new Error('hostile ownKeys trap'); },
  });

  assert.equal(verifyIdentityBundle(hostile, identity.signaturePublicKey), false);
  assert.equal(verifyIntegrityManifest(hostile, identity.signaturePublicKey), false);
  await assert.rejects(open({
    envelope: hostile,
    recipientIdentity: identity,
    trustedSenderSignaturePublicKey: identity.signaturePublicKey,
    nonceStore: createNonceStore(),
  }), /structure or algorithm suite/);
});

test('rejects a sender private signing key that does not match the advertised identity', () => {
  const alice = generateIdentity({ identityId: 'alice' });
  const bob = generateIdentity({ identityId: 'bob' });
  const mallory = generateIdentity({ identityId: 'mallory' });
  assert.throws(() => seal({
    recipientBundle: bob.publicKeyBundle,
    recipientPinnedSignaturePublicKey: bob.signaturePublicKey,
    senderIdentity: { ...alice, signatureSecretKey: mallory.signatureSecretKey },
    payload: { ok: true },
  }), /does not match its public key/);
});

test('rejects oversized associated data and signed manifests before signing', () => {
  const alice = generateIdentity({ identityId: 'alice' });
  const bob = generateIdentity({ identityId: 'bob' });
  assert.throws(() => seal({
    recipientBundle: bob.publicKeyBundle,
    recipientPinnedSignaturePublicKey: bob.signaturePublicKey,
    senderIdentity: alice,
    payload: { ok: true },
    associatedData: { label: 'x'.repeat(64 * 1024) },
  }), /65536-byte limit/);
  assert.throws(() => signIntegrityManifest({ content: 'x'.repeat(1024 * 1024) }, alice.signatureSecretKey), /1048576-byte limit/);
});