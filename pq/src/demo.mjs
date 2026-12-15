import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import {
  generateIdentity,
  open,
  seal,
  signIntegrityManifest,
  verifyIntegrityManifest,
} from './neuralis-pq.mjs';

const require = createRequire(import.meta.url);
const { createIntegrityEngine } = require('../../src');

const ledgerIdentity = generateIdentity({ identityId: 'ledger-service' });
const databaseIdentity = generateIdentity({ identityId: 'database-service' });
const engine = createIntegrityEngine({
  secretKey: randomBytes(32),
  getRecordId: (record) => record.id,
  authorizedSources: ['ledger-service'],
});
const records = [{ id: 'account-1', balance: 42, status: 'active' }];

const { manifest } = await engine.sealBatch({
  batchId: 'ledger-batch-001',
  records,
  options: { sourceId: 'ledger-service' },
});
const signedManifest = signIntegrityManifest(manifest, ledgerIdentity.signatureSecretKey);
const envelope = seal({
  recipientBundle: databaseIdentity.publicKeyBundle,
  recipientPinnedSignaturePublicKey: databaseIdentity.signaturePublicKey,
  senderIdentity: ledgerIdentity,
  payload: { manifest: signedManifest, records },
  associatedData: { purpose: 'ledger-integrity-transfer', batchId: manifest.batchId },
});
const consumedMessageIds = new Set();
const nonceStore = {
  async consume(messageId) {
    if (consumedMessageIds.has(messageId)) return false;
    consumedMessageIds.add(messageId);
    return true;
  },
};

const received = await open({
  envelope,
  recipientIdentity: databaseIdentity,
  trustedSenderSignaturePublicKey: ledgerIdentity.signaturePublicKey,
  expectedRecipientId: 'database-service',
  expectedSenderId: 'ledger-service',
  nonceStore,
});
if (!verifyIntegrityManifest(received.manifest, ledgerIdentity.signaturePublicKey)) {
  throw new Error('Post-quantum manifest signature verification failed');
}
const integrity = await engine.verifyBatch({
  records: received.records,
  manifest: received.manifest.statement.manifest,
  options: { sourceId: 'ledger-service', expectedBatchId: 'ledger-batch-001' },
});
if (!integrity.valid) throw new Error(integrity.failures.map((item) => item.message).join('; '));

console.log(JSON.stringify({
  envelopeDecrypted: true,
  manifestSignatureValid: true,
  databaseIntegrityValid: integrity.valid,
  algorithms: envelope.algorithms,
}, null, 2));