'use strict';

const { createHash } = require('node:crypto');

const EMPTY_ROOT = createHash('sha256').update('NIE-MERKLE-EMPTY-v1\0').digest('hex');

function sha256(data) {
  return createHash('sha256').update(data).digest();
}

function asDigest(value) {
  if (Buffer.isBuffer(value) && value.length === 32) return Buffer.from(value);
  if (typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value)) return Buffer.from(value, 'hex');
  throw new TypeError('Merkle leaves must be 32-byte digests or 64-character hexadecimal strings');
}

function merkleRoot(leaves) {
  if (!Array.isArray(leaves)) throw new TypeError('Merkle leaves must be an array');
  if (leaves.length === 0) return EMPTY_ROOT;

  let level = leaves.map(asDigest);
  while (level.length > 1) {
    const next = [];
    for (let index = 0; index < level.length; index += 2) {
      const left = level[index];
      const right = level[index + 1] || left;
      next.push(sha256(Buffer.concat([Buffer.from('NIE-MERKLE-NODE-v1\0'), left, right])));
    }
    level = next;
  }
  return level[0].toString('hex');
}

module.exports = { merkleRoot, EMPTY_ROOT };