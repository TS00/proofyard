// RFC 8785 JSON Canonicalization Scheme.
//
// ECMAScript's JSON.stringify already produces the exact string and number forms RFC 8785
// requires (shortest round-trip numbers, minimal string escapes, lowercase \u00xx). The only
// work left is what JSON.stringify does not do: sort object members by UTF-16 code units,
// and refuse everything that is not I-JSON (NaN, Infinity, undefined, lone surrogates,
// non-plain objects) instead of silently coercing it.

const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const MAX_DEPTH = 128;

export class CanonicalizeError extends TypeError {
  constructor(message) {
    super(message);
    this.name = 'CanonicalizeError';
  }
}

function checkString(s, what) {
  if (LONE_SURROGATE.test(s)) {
    throw new CanonicalizeError(`${what} contains a lone surrogate (not I-JSON)`);
  }
}

function isPlainObject(v) {
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function serialize(value, depth) {
  if (depth > MAX_DEPTH) throw new CanonicalizeError('value is nested too deeply');
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) throw new CanonicalizeError('NaN and Infinity cannot be represented in JSON');
      return JSON.stringify(value);
    case 'string':
      checkString(value, 'string');
      return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) {
        const parts = new Array(value.length);
        for (let i = 0; i < value.length; i++) {
          if (!(i in value)) throw new CanonicalizeError('sparse arrays are not allowed');
          parts[i] = serialize(value[i], depth + 1);
        }
        return `[${parts.join(',')}]`;
      }
      if (!isPlainObject(value)) throw new CanonicalizeError('only plain objects and arrays can be canonicalized');
      const keys = Object.keys(value).sort();
      const parts = [];
      for (const key of keys) {
        checkString(key, 'object key');
        parts.push(`${JSON.stringify(key)}:${serialize(value[key], depth + 1)}`);
      }
      return `{${parts.join(',')}}`;
    }
    default:
      throw new CanonicalizeError(`${typeof value} values cannot be represented in JSON`);
  }
}

/** Returns the RFC 8785 canonical JSON text of `value`. Throws CanonicalizeError on non-I-JSON input. */
export function canonicalize(value) {
  return serialize(value, 0);
}

/** UTF-8 bytes of the canonical form. This is what gets hashed. */
export function canonicalBytes(value) {
  return new TextEncoder().encode(canonicalize(value));
}
