import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const VERSION = 'neuralis-pq-v1';
const KEM_ID = 'ML-KEM-768-FIPS203';
const SIGNATURE_ID = 'ML-DSA-65-FIPS204';
const AEAD_ID = 'AES-256-GCM';
const KDF_ID = 'HKDF-SHA-256';
const MAX_JSON_DEPTH = 64;
const MAX_AAD_BYTES = 64 * 1024;
const MAX_PLAINTEXT_BYTES = 16 * 1024 * 1024;
const KEY_BUNDLE_FIELDS = ['version', 'identityId', 'algorithms', 'kemPublicKey', 'signaturePublicKey', 'bundleSignature'].sort();
const BUNDLE_BODY_FIELDS = ['version', 'identityId', 'algorithms', 'kemPublicKey', 'signaturePublicKey'].sort();
const ENVELOPE_FIELDS = [
  'version', 'senderId', 'recipientId', 'recipientKeyId', 'algorithms', 'associatedData',
  'kemCiphertext', 'iv', 'ciphertext', 'tag', 'senderBundle', 'signature',
].sort();
const MANIFEST_FIELDS = ['version', 'purpose', 'manifest'].sort();

function requireBytes(value, name) {
  if (!(value instanceof Uint8Array)) throw new TypeError(`${name} must be a Uint8Array`);
  return value;
}

function requireIdentityId(value, name = 'identityId') {
  if (typeof value !== 'string' || value.length < 1 || value.length > 256) {
    throw new TypeError(`${name} must be a non-empty string of at most 256 characters`);
  }
  return value;
}

function ownKeysEqual(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const keys = Reflect.ownKeys(value);
  return keys.length === expected.length
    && keys.every((key) => typeof key === 'string')
    && keys.sort().every((key, index) => key === expected[index]);
}

function canonicalize(value) {
  const ancestors = new Set();

  function visit(current, depth) {
    if (depth > MAX_JSON_DEPTH) throw new TypeError('Canonical JSON exceeds maximum nesting depth');
    if (current === null) return 'null';
    if (typeof current === 'string' || typeof current === 'boolean') return JSON.stringify(current);
    if (typeof current === 'number') {
      if (!Number.isFinite(current)) throw new TypeError('Canonical JSON does not support non-finite numbers');
      return Object.is(current, -0) ? '0' : JSON.stringify(current);
    }
    if (typeof current !== 'object') throw new TypeError(`Canonical JSON does not support ${typeof current}`);
    if (ancestors.has(current)) throw new TypeError('Canonical JSON does not support circular values');
    ancestors.add(current);

    try {
      if (Array.isArray(current)) {
        const keys = Reflect.ownKeys(current).filter((key) => key !== 'length');
        if (keys.length !== current.length
          || keys.some((key) => typeof key !== 'string' || !/^(0|[1-9]\d*)$/.test(key) || Number(key) >= current.length)) {
          throw new TypeError('Canonical JSON arrays cannot contain holes, symbols, or extra properties');
        }
        const items = [];
        for (let index = 0; index < current.length; index += 1) {
          const descriptor = Object.getOwnPropertyDescriptor(current, String(index));
          if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) {
            throw new TypeError('Canonical JSON arrays cannot contain holes or accessors');
          }
          items.push(visit(descriptor.value, depth + 1));
        }
        return `[${items.join(',')}]`;
      }

      const prototype = Object.getPrototypeOf(current);
      if (prototype !== Object.prototype && prototype !== null) {
        throw new TypeError('Canonical JSON accepts only plain objects');
      }
      const keys = Reflect.ownKeys(current);
      if (keys.some((key) => typeof key !== 'string')) throw new TypeError('Canonical JSON does not support symbol keys');
      keys.sort();
      const entries = keys.map((key) => {
        const descriptor = Object.getOwnPropertyDescriptor(current, key);
        if (!descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) {
          throw new TypeError('Canonical JSON objects cannot contain non-enumerable properties or accessors');
        }
        return `${JSON.stringify(key)}:${visit(descriptor.value, depth + 1)}`;
      });
      return `{${entries.join(',')}}`;
    } finally {
      ancestors.delete(current);
    }
  }

  return visit(value, 0);
}

function canonicalBytes(value) {
  return encoder.encode(canonicalize(value));
}

function encodeBase64(value) {
  return Buffer.from(value).toString('base64');
}

function decodeBase64(value, name, expectedLength) {
  if (typeof value !== 'string' || value.length === 0 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new TypeError(`${name} must be canonical base64`);
  }
  const decoded = Buffer.from(value, 'base64');
  if (decoded.toString('base64') !== value) throw new TypeError(`${name} must be canonical base64`);
  if (expectedLength !== undefined && decoded.length !== expectedLength) {
    throw new TypeError(`${name} has an invalid length`);
  }
  return new Uint8Array(decoded);
}

function sha256(value) {
  return createHash('sha256').update(value).digest();
}

function equalBytes(left, right) {
  return left.length === right.length && timingSafeEqual(Buffer.from(left), Buffer.from(right));
}

function bundleBody(bundle) {
  return {
    version: bundle.version,
    identityId: bundle.identityId,
    algorithms: bundle.algorithms,
    kemPublicKey: bundle.kemPublicKey,
    signaturePublicKey: bundle.signaturePublicKey,
  };
}

function deriveAesKey(sharedSecret, kemCiphertext, aad) {
  const salt = sha256(Buffer.concat([Buffer.from(kemCiphertext), Buffer.from(aad)]));
  return Buffer.from(hkdfSync(
    'sha256',
    sharedSecret,
    salt,
    Buffer.from('Neuralis Shield PQ envelope v1'),
    32,
  ));
}

function envelopeAad(envelope) {
  return canonicalBytes({
    version: envelope.version,
    senderId: envelope.senderId,
    recipientId: envelope.recipientId,
    recipientKeyId: envelope.recipientKeyId,
    algorithms: envelope.algorithms,
    associatedData: envelope.associatedData,
  });
}

function signedEnvelopePayload(envelope) {
  return {
    version: envelope.version,
    senderId: envelope.senderId,
    recipientId: envelope.recipientId,
    recipientKeyId: envelope.recipientKeyId,
    algorithms: envelope.algorithms,
    associatedData: envelope.associatedData,
    kemCiphertext: envelope.kemCiphertext,
    iv: envelope.iv,
    ciphertext: envelope.ciphertext,
    tag: envelope.tag,
    senderBundle: envelope.senderBundle,
  };
}

function verifyEnvelopeShape(envelope) {
  if (!ownKeysEqual(envelope, ENVELOPE_FIELDS)) return false;
  if (envelope.version !== VERSION
    || typeof envelope.senderId !== 'string'
    || typeof envelope.recipientId !== 'string'
    || !/^[a-f0-9]{64}$/.test(envelope.recipientKeyId)
    || envelope.algorithms?.kem !== KEM_ID
    || envelope.algorithms?.signature !== SIGNATURE_ID
    || envelope.algorithms?.aead !== AEAD_ID
    || envelope.algorithms?.kdf !== KDF_ID
    || !/^[A-Za-z0-9+/]+={0,2}$/.test(envelope.kemCiphertext)
    || !/^[A-Za-z0-9+/]+={0,2}$/.test(envelope.iv)
    || !/^[A-Za-z0-9+/]+={0,2}$/.test(envelope.ciphertext)
    || !/^[A-Za-z0-9+/]+={0,2}$/.test(envelope.tag)
    || !/^[A-Za-z0-9+/]+={0,2}$/.test(envelope.signature)) return false;
  return true;
}

export const algorithms = Object.freeze({
  kem: KEM_ID,
  signature: SIGNATURE_ID,
  aead: AEAD_ID,
  kdf: KDF_ID,
});

export function generateIdentity({ identityId } = {}) {
  requireIdentityId(identityId);
  const kem = ml_kem768.keygen();
  const signer = ml_dsa65.keygen();
  const body = {
    version: VERSION,
    identityId,
    algorithms: { kem: KEM_ID, signature: SIGNATURE_ID },
    kemPublicKey: encodeBase64(kem.publicKey),
    signaturePublicKey: encodeBase64(signer.publicKey),
  };
  const publicKeyBundle = {
    ...body,
    bundleSignature: encodeBase64(ml_dsa65.sign(canonicalBytes(body), signer.secretKey)),
  };
  return {
    identityId,
    kemPublicKey: kem.publicKey,
    kemSecretKey: kem.secretKey,
    signaturePublicKey: signer.publicKey,
    signatureSecretKey: signer.secretKey,
    publicKeyBundle,
  };
}

export function verifyIdentityBundle(bundle, pinnedSignaturePublicKey) {
  if (!(pinnedSignaturePublicKey instanceof Uint8Array)
    || !ownKeysEqual(bundle, KEY_BUNDLE_FIELDS)
    || bundle.version !== VERSION
    || typeof bundle.identityId !== 'string'
    || bundle.identityId.length < 1
    || bundle.identityId.length > 256
    || bundle.algorithms?.kem !== KEM_ID
    || bundle.algorithms?.signature !== SIGNATURE_ID) return false;

  try {
    const kemPublicKey = decodeBase64(bundle.kemPublicKey, 'kemPublicKey', 1184);
    const signaturePublicKey = decodeBase64(bundle.signaturePublicKey, 'signaturePublicKey', 1952);
    const bundleSignature = decodeBase64(bundle.bundleSignature, 'bundleSignature', 3309);
    if (!equalBytes(signaturePublicKey, pinnedSignaturePublicKey)) return false;
    return ml_dsa65.verify(bundleSignature, canonicalBytes(bundleBody(bundle)), signaturePublicKey);
  } catch {
    return false;
  }
}

export function seal({ recipientBundle, recipientPinnedSignaturePublicKey, senderIdentity, payload, associatedData = {} } = {}) {
  if (!verifyIdentityBundle(recipientBundle, recipientPinnedSignaturePublicKey)) {
    throw new Error('Recipient identity bundle is not trusted');
  }
  if (!senderIdentity?.signatureSecretKey || !senderIdentity?.publicKeyBundle) {
    throw new TypeError('A sender identity with signing secret key is required');
  }
  requireIdentityId(senderIdentity.identityId, 'sender identityId');
  if (senderIdentity.publicKeyBundle.identityId !== senderIdentity.identityId) {
    throw new Error('Sender identity does not match its public key bundle');
  }

  const plaintext = canonicalBytes(payload);
  if (plaintext.length > MAX_PLAINTEXT_BYTES) throw new RangeError('Payload exceeds the 16 MiB limit');
  const aadObject = {
    version: VERSION,
    senderId: senderIdentity.identityId,
    recipientId: recipientBundle.identityId,
    recipientKeyId: sha256(decodeBase64(recipientBundle.kemPublicKey, 'recipient kemPublicKey')).toString('hex'),
    algorithms,
    associatedData,
  };
  const aad = canonicalBytes(aadObject);
  if (aad.length > MAX_AAD_BYTES) throw new RangeError('Associated data exceeds the 64 KiB limit');

  const { cipherText: kemCiphertext, sharedSecret } = ml_kem768.encapsulate(
    decodeBase64(recipientBundle.kemPublicKey, 'recipient kemPublicKey'),
  );
  const key = deriveAesKey(sharedSecret, kemCiphertext, aad);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  const unsignedEnvelope = {
    ...aadObject,
    kemCiphertext: encodeBase64(kemCiphertext),
    iv: encodeBase64(iv),
    ciphertext: encodeBase64(ciphertext),
    tag: encodeBase64(tag),
    senderBundle: senderIdentity.publicKeyBundle,
  };
  const signature = ml_dsa65.sign(canonicalBytes(unsignedEnvelope), senderIdentity.signatureSecretKey);
  return { ...unsignedEnvelope, signature: encodeBase64(signature) };
}

export function open({ envelope, recipientIdentity, trustedSenderSignaturePublicKey, expectedRecipientId } = {}) {
  requireBytes(trustedSenderSignaturePublicKey, 'trustedSenderSignaturePublicKey');
  if (!verifyEnvelopeShape(envelope)) throw new Error('Envelope structure or algorithm suite is invalid');
  if (!recipientIdentity || typeof recipientIdentity.identityId !== 'string') throw new TypeError('recipientIdentity is required');
  if (envelope.recipientId !== recipientIdentity.identityId) throw new Error('Recipient mismatch');
  if (expectedRecipientId !== undefined && envelope.recipientId !== expectedRecipientId) throw new Error('Expected recipient mismatch');
  if (envelope.senderBundle.identityId !== envelope.senderId
    || !verifyIdentityBundle(envelope.senderBundle, trustedSenderSignaturePublicKey)) {
    throw new Error('Sender identity is not trusted');
  }

  const unsignedEnvelope = signedEnvelopePayload(envelope);
  const signature = decodeBase64(envelope.signature, 'signature', 3309);
  if (!ml_dsa65.verify(signature, canonicalBytes(unsignedEnvelope), trustedSenderSignaturePublicKey)) {
    throw new Error('Envelope signature verification failed');
  }

  const kemCiphertext = decodeBase64(envelope.kemCiphertext, 'kemCiphertext', 1088);
  const iv = decodeBase64(envelope.iv, 'iv', 12);
  const tag = decodeBase64(envelope.tag, 'tag', 16);
  const ciphertext = decodeBase64(envelope.ciphertext, 'ciphertext');
  if (ciphertext.length > MAX_PLAINTEXT_BYTES) throw new RangeError('Ciphertext exceeds the 16 MiB limit');
  const aad = envelopeAad(envelope);
  if (aad.length > MAX_AAD_BYTES) throw new RangeError('Associated data exceeds the 64 KiB limit');

  const recipientKemPublicKey = requireBytes(recipientIdentity.kemPublicKey, 'recipientIdentity.kemPublicKey');
  const expectedKeyId = sha256(recipientKemPublicKey).toString('hex');
  if (envelope.recipientKeyId !== expectedKeyId) throw new Error('Recipient key ID mismatch');
  const sharedSecret = ml_kem768.decapsulate(kemCiphertext, requireBytes(recipientIdentity.kemSecretKey, 'recipientIdentity.kemSecretKey'));
  const key = deriveAesKey(sharedSecret, kemCiphertext, aad);
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(decoder.decode(plaintext));
}

export function signIntegrityManifest(manifest, signingSecretKey) {
  requireBytes(signingSecretKey, 'signingSecretKey');
  const statement = {
    version: VERSION,
    purpose: 'neuralis-integrity-manifest',
    manifest,
  };
  return {
    algorithm: SIGNATURE_ID,
    statement,
    signature: encodeBase64(ml_dsa65.sign(canonicalBytes(statement), signingSecretKey)),
  };
}

export function verifyIntegrityManifest(signedManifest, trustedPublicKey) {
  if (!(trustedPublicKey instanceof Uint8Array)
    || !ownKeysEqual(signedManifest, ['algorithm', 'statement', 'signature'].sort())
    || signedManifest.algorithm !== SIGNATURE_ID
    || !ownKeysEqual(signedManifest.statement, ['version', 'purpose', 'manifest'].sort())
    || signedManifest.statement.version !== VERSION
    || signedManifest.statement.purpose !== 'neuralis-integrity-manifest') return false;
  try {
    return ml_dsa65.verify(
      decodeBase64(signedManifest.signature, 'signature', 3309),
      canonicalBytes(signedManifest.statement),
      trustedPublicKey,
    );
  } catch {
    return false;
  }
}

export function deriveSessionHmacKey(sharedSecret, context = 'neuralis-hmac-v1') {
  requireBytes(sharedSecret, 'sharedSecret');
  if (typeof context !== 'string' || context.length === 0 || context.length > 256) {
    throw new TypeError('context must be a non-empty string of at most 256 characters');
  }
  return Buffer.from(hkdfSync(
    'sha256',
    sharedSecret,
    sha256(encoder.encode(context)),
    encoder.encode('Neuralis HMAC key'),
    32,
  ));
}