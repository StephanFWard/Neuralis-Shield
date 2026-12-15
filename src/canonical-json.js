'use strict';

function serialize(value, seen, depth) {
  if (depth > 100) throw new TypeError('Canonical value exceeds maximum nesting depth');
  if (value === null) return 'null';

  if (typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('Canonical JSON does not support non-finite numbers');
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value !== 'object') throw new TypeError(`Canonical JSON does not support ${typeof value}`);
  if (seen.has(value)) throw new TypeError('Canonical JSON does not support circular values');

  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const keys = Reflect.ownKeys(value).filter((key) => key !== 'length');
      if (keys.some((key) => typeof key !== 'string' || !/^(0|[1-9]\d*)$/.test(key) || Number(key) >= value.length)) {
        throw new TypeError('Canonical JSON arrays cannot have extra or symbol properties');
      }

      const items = [];
      for (let index = 0; index < value.length; index += 1) {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
        if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) {
          throw new TypeError('Canonical JSON arrays cannot contain holes or accessors');
        }
        items.push(serialize(descriptor.value, seen, depth + 1));
      }
      return `[${items.join(',')}]`;
    }

    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError('Canonical JSON accepts only plain objects');
    }

    const keys = Reflect.ownKeys(value);
    if (keys.some((key) => typeof key !== 'string')) {
      throw new TypeError('Canonical JSON does not support symbol keys');
    }
    keys.sort();

    const entries = keys.map((key) => {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) {
        throw new TypeError('Canonical JSON objects cannot contain non-enumerable properties or accessors');
      }
      return `${JSON.stringify(key)}:${serialize(descriptor.value, seen, depth + 1)}`;
    });
    return `{${entries.join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

function canonicalize(value) {
  return serialize(value, new WeakSet(), 0);
}

module.exports = { canonicalize };