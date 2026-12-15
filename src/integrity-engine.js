'use strict';

const crypto = require('node:crypto');
const { canonicalize } = require('./canonical-json');
const { merkleRoot } = require('./merkle');
const { config: defaultSettings } = require('./config');
const { evaluateIntegrityProposition, explainSymbolicLogicModel } = require('./symbolic-logic');

const MANIFEST_ALGORITHM = 'HMAC-SHA256+MERKLE-SHA256-v1';
const MANIFEST_FIELDS = [
  'algorithm', 'batchId', 'createdAt', 'merkleRoot', 'nonce', 'recordCount', 'signature', 'sourceId', 'version',
].sort();

function normalizeSecretKey(value) {
  if (value === undefined || value === null || value === '') value = process.env.NIE_HMAC_KEY;
  if (typeof value !== 'string' && !Buffer.isBuffer(value) && !(value instanceof Uint8Array)) {
    throw new TypeError('secretKey must be a string, Buffer, or Uint8Array');
  }
  const key = Buffer.from(value);
  if (key.length < 32) throw new Error('secretKey must contain at least 32 bytes');
  return key;
}

function normalizeSourceId(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || value.length < 1 || value.length > 128) {
    throw new TypeError('sourceId must be a non-empty string of at most 128 characters');
  }
  return value;
}

function normalizeBatchId(value) {
  if (typeof value !== 'string' || value.length < 1 || value.length > 256) {
    throw new TypeError('batchId must be a non-empty string of at most 256 characters');
  }
  return value;
}

function validateSettings(settings) {
  const limits = {
    maxBatchRecords: [1, 1000000],
    maxRecordBytes: [1, 64 * 1024 * 1024],
    chunkSize: [1, 10000],
    maxManifestAgeMs: [0, Number.MAX_SAFE_INTEGER],
    futureTimestampToleranceMs: [0, 24 * 60 * 60 * 1000],
  };
  for (const [name, [minimum, maximum]] of Object.entries(limits)) {
    if (!Number.isSafeInteger(settings[name]) || settings[name] < minimum || settings[name] > maximum) {
      throw new Error(`${name} must be an integer between ${minimum} and ${maximum}`);
    }
  }
  if (settings.maxRecordBytes > settings.maxBatchBytes) {
    throw new Error('maxRecordBytes cannot exceed maxBatchBytes');
  }
}

function prepareRecords(records, getRecordId, settings) {
  if (!Array.isArray(records)) throw new TypeError('records must be an array');
  if (records.length > settings.maxBatchRecords) {
    throw new RangeError(`records exceeds maxBatchRecords (${settings.maxBatchRecords})`);
  }

  const ids = new Set();
  let totalBytes = 0;
  const prepared = records.map((record) => {
    const id = getRecordId(record);
    if ((typeof id !== 'string' && typeof id !== 'number') || (typeof id === 'number' && !Number.isFinite(id))) {
      throw new TypeError('getRecordId must return a finite number or string');
    }
    const idKey = canonicalize(id);
    if (ids.has(idKey)) throw new Error(`Duplicate record id: ${String(id)}`);
    ids.add(idKey);

    const serialized = canonicalize({ id, record });
    const byteLength = Buffer.byteLength(serialized, 'utf8');
    totalBytes += byteLength;
    if (totalBytes > settings.maxBatchBytes) {
      throw new RangeError(`records exceeds maxBatchBytes (${settings.maxBatchBytes})`);
    }
    if (byteLength > settings.maxRecordBytes) {
      throw new RangeError(`record ${String(id)} exceeds maxRecordBytes (${settings.maxRecordBytes})`);
    }
    return { idKey, serialized };
  });

  prepared.sort((left, right) => (left.idKey < right.idKey ? -1 : left.idKey > right.idKey ? 1 : 0));
  return prepared;
}

async function hashRecords(prepared, chunkSize) {
  const hashes = [];
  for (let start = 0; start < prepared.length; start += chunkSize) {
    const end = Math.min(start + chunkSize, prepared.length);
    for (let index = start; index < end; index += 1) {
      hashes.push(crypto.createHash('sha256')
        .update('NIE-RECORD-v1\0')
        .update(prepared[index].serialized, 'utf8')
        .digest());
    }
    if (end < prepared.length) await new Promise((resolve) => setImmediate(resolve));
  }
  return hashes;
}

function unsignedManifest(manifest) {
  return {
    version: manifest.version,
    algorithm: manifest.algorithm,
    batchId: manifest.batchId,
    createdAt: manifest.createdAt,
    nonce: manifest.nonce,
    sourceId: manifest.sourceId,
    recordCount: manifest.recordCount,
    merkleRoot: manifest.merkleRoot,
  };
}

function hasValidManifestShape(manifest) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) return false;
  const prototype = Object.getPrototypeOf(manifest);
  if (prototype !== Object.prototype && prototype !== null) return false;
  const keys = Reflect.ownKeys(manifest).sort();
  if (keys.length !== MANIFEST_FIELDS.length || keys.some((key, index) => key !== MANIFEST_FIELDS[index])) return false;
  return manifest.version === 1
    && manifest.algorithm === MANIFEST_ALGORITHM
    && typeof manifest.batchId === 'string'
    && manifest.batchId.length > 0
    && Number.isSafeInteger(manifest.createdAt)
    && /^[A-Za-z0-9_-]{32}$/.test(manifest.nonce)
    && (manifest.sourceId === null || (typeof manifest.sourceId === 'string' && manifest.sourceId.length > 0))
    && Number.isSafeInteger(manifest.recordCount)
    && manifest.recordCount >= 0
    && /^[a-f0-9]{64}$/.test(manifest.merkleRoot)
    && /^[a-f0-9]{64}$/.test(manifest.signature);
}

function authenticateManifest(manifest, key) {
  if (!hasValidManifestShape(manifest)) return false;
  const expected = crypto.createHmac('sha256', key)
    .update(canonicalize(unsignedManifest(manifest)), 'utf8')
    .digest();
  const actual = Buffer.from(manifest.signature, 'hex');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function failure(type, message) {
  return { type, message };
}

function createIntegrityEngine(options = {}) {
  const key = normalizeSecretKey(options.secretKey);
  if (typeof options.getRecordId !== 'function') throw new TypeError('getRecordId function is required');

  const settings = { ...defaultSettings, ...(options.configOverride || {}) };
  validateSettings(settings);

  if (options.authorizedSources !== undefined && !Array.isArray(options.authorizedSources)) {
    throw new TypeError('authorizedSources must be an array');
  }
  const authorizedSources = new Set((options.authorizedSources || []).map(normalizeSourceId));

  return {
    async sealBatch({ batchId, records, options: batchOptions = {} } = {}) {
      const startedAt = Date.now();
      const id = normalizeBatchId(batchId);
      const sourceId = normalizeSourceId(batchOptions.sourceId);
      if (authorizedSources.size > 0 && !authorizedSources.has(sourceId)) {
        throw new Error('Source is not authorized to seal batches');
      }

      const prepared = prepareRecords(records, options.getRecordId, settings);
      const leaves = await hashRecords(prepared, settings.chunkSize);
      const manifestPayload = {
        version: 1,
        algorithm: MANIFEST_ALGORITHM,
        batchId: id,
        createdAt: Date.now(),
        nonce: crypto.randomBytes(24).toString('base64url'),
        sourceId,
        recordCount: leaves.length,
        merkleRoot: merkleRoot(leaves),
      };
      const signature = crypto.createHmac('sha256', key)
        .update(canonicalize(manifestPayload), 'utf8')
        .digest('hex');
      const manifest = { ...manifestPayload, signature };
      const symbolicLogic = evaluateIntegrityProposition({ authentic: true, unchanged: true, authorized: true });
      symbolicLogic.explanation = explainSymbolicLogicModel(symbolicLogic);

      return {
        manifest,
        symbolicLogic,
        stats: {
          batchId: id,
          recordCount: leaves.length,
          chunkCount: leaves.length === 0 ? 0 : Math.ceil(leaves.length / settings.chunkSize),
          processingTimeMs: Date.now() - startedAt,
        },
      };
    },

    async verifyBatch({ records, manifest, options: verifyOptions = {} } = {}) {
      const failures = [];
      const authentic = authenticateManifest(manifest, key);
      if (!authentic) failures.push(failure('MANIFEST_AUTHENTICATION_FAILED', 'Manifest shape or HMAC signature is invalid'));

      let unchanged = false;
      let authorized = false;
      if (authentic) {
        try {
          const prepared = prepareRecords(records, options.getRecordId, settings);
          const leaves = await hashRecords(prepared, settings.chunkSize);
          const batchMatches = verifyOptions.expectedBatchId === undefined
            || verifyOptions.expectedBatchId === manifest.batchId;
          unchanged = batchMatches
            && leaves.length === manifest.recordCount
            && merkleRoot(leaves) === manifest.merkleRoot;
          if (!batchMatches) failures.push(failure('BATCH_ID_MISMATCH', 'Expected batch ID does not match the signed manifest'));
          if (!unchanged) failures.push(failure('RECORDS_MISMATCH', 'Record count or content does not match the signed Merkle root'));

          const sourceId = normalizeSourceId(verifyOptions.sourceId);
          const sourceMatches = sourceId === manifest.sourceId;
          const sourceAllowed = authorizedSources.size === 0 || authorizedSources.has(sourceId);
          authorized = sourceMatches && sourceAllowed;
          if (!authorized) failures.push(failure('UNAUTHORIZED_SOURCE', 'Verification source does not match the manifest policy'));

          if (settings.maxManifestAgeMs > 0) {
            const age = Date.now() - manifest.createdAt;
            if (age > settings.maxManifestAgeMs || age < -settings.futureTimestampToleranceMs) {
              failures.push(failure('MANIFEST_EXPIRED', 'Manifest timestamp is outside the configured validity window'));
              authorized = false;
            }
          }

          if (failures.some((item) => item.type === 'MANIFEST_EXPIRED')) {
            authorized = false;
          }

          if (failures.length === 0 && verifyOptions.nonceStore !== undefined) {
            if (!verifyOptions.nonceStore || typeof verifyOptions.nonceStore.consume !== 'function') {
              failures.push(failure('INVALID_NONCE_STORE', 'nonceStore must provide an atomic consume(nonce) function'));
              authorized = false;
            } else {
              try {
                if (await verifyOptions.nonceStore.consume(manifest.nonce) !== true) {
                  failures.push(failure('REPLAY_DETECTED', 'Manifest nonce has already been consumed'));
                  authorized = false;
                }
              } catch {
                failures.push(failure('NONCE_STORE_UNAVAILABLE', 'Replay store failed; verification was rejected'));
                authorized = false;
              }
            }
          }
        } catch (error) {
          unchanged = false;
          failures.push(failure('INVALID_RECORDS', error.message));
        }
      }

      const symbolicLogic = evaluateIntegrityProposition({ authentic, unchanged, authorized });
      symbolicLogic.explanation = explainSymbolicLogicModel(symbolicLogic);
      return { valid: symbolicLogic.result && failures.length === 0, failures, symbolicLogic, manifest: authentic ? manifest : undefined };
    },

    getConfig() {
      return { ...settings, hashAlgorithm: 'sha256', hmacAlgorithm: 'sha256' };
    },
  };
}

module.exports = { createIntegrityEngine, MANIFEST_ALGORITHM };