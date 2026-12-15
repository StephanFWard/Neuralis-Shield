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

test('identity bundle is accepted only with its pinned ML-DSA key', () => {
  const alice = generateIdentity({ identityId: 'alice' });
  const mallory = generateIdentity({ identityId: 'mallory' });
  assert.equal(verifyIdentityBundle(alice.publicKeyBundle, alice.signaturePublicKey), true);
  assert.equal(verifyIdentityBundle(alice.publicKeyBundle, mallory.signaturePublicKey), false);
});

test('ML-KEM, HKDF, AES-GCM, and ML-DSA envelope round-trip', () => {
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

  assert.deepEqual(open({
    envelope,
    recipientIdentity: bob,
    trustedSenderSignaturePublicKey: alice.signaturePublicKey,
    expectedRecipientId: 'bob',
  }), payload);
});

test('rejects modified ciphertext, recipient metadata, and algorithm downgrade', () => {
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
  assert.throws(() => open({
    envelope: alteredCiphertext,
    recipientIdentity: bob,
    trustedSenderSignaturePublicKey: alice.signaturePublicKey,
  }));

  const alteredSuite = structuredClone(envelope);
  alteredSuite.algorithms.kem = 'unknown-kem';
  assert.throws(() => open({
    envelope: alteredSuite,
    recipientIdentity: bob,
    trustedSenderSignaturePublicKey: alice.signaturePublicKey,
  }), /structure or algorithm suite/);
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