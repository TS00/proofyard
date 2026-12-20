import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import canonicalizeRef from 'canonicalize';
import { canonicalize, canonicalBytes, CanonicalizeError } from '../src/jcs.js';
import { prng } from './helpers.js';

const fx = (name) => readFileSync(new URL(`./fixtures/rfc8785/${name}`, import.meta.url));

// Official vectors from https://github.com/cyberphone/json-canonicalization/tree/master/testdata
for (const name of ['arrays', 'french', 'structures', 'unicode', 'values', 'weird']) {
  test(`RFC 8785 official vector: ${name}`, () => {
    const input = JSON.parse(fx(`${name}.input.json`).toString('utf8'));
    const expected = fx(`${name}.output.json`);
    assert.deepEqual(Buffer.from(canonicalBytes(input)), expected);
    assert.equal(canonicalize(input), expected.toString('utf8'));
  });
}

test('RFC 8785 section 3.2.3: keys sort by UTF-16 code units, not by code point', () => {
  const obj = {
    '\u20ac': 'Euro Sign',
    '\r': 'Carriage Return',
    '\ufb33': 'Hebrew Letter Dalet With Dagesh',
    '1': 'One',
    '\ud83d\ude00': 'Emoji: Grinning Face',
    '\u0080': 'Control',
    '\u00f6': 'Latin Small Letter O With Diaeresis',
  };
  const order = [...canonicalize(obj).matchAll(/"((?:[^"\\]|\\.)*)":/g)].map((m) => JSON.parse(`"${m[1]}"`));
  assert.deepEqual(order, ['\r', '1', '\u0080', '\u00f6', '\u20ac', '\ud83d\ude00', '\ufb33']);
});

test('keys that differ only by surrogate vs BMP high code unit sort by code unit', () => {
  assert.equal(canonicalize({ '\ufb33': 1, '\u{10000}': 2 }), '{"\u{10000}":2,"\ufb33":1}');
});

function doubleFromBits(hex) {
  const dv = new DataView(new ArrayBuffer(8));
  dv.setBigUint64(0, BigInt(`0x${hex}`));
  return dv.getFloat64(0);
}

// RFC 8785 Appendix B: ES6 number serialization samples.
const NUMBER_VECTORS = [
  ['0000000000000000', '0'],
  ['8000000000000000', '0'],
  ['0000000000000001', '5e-324'],
  ['8000000000000001', '-5e-324'],
  ['7fefffffffffffff', '1.7976931348623157e+308'],
  ['ffefffffffffffff', '-1.7976931348623157e+308'],
  ['4340000000000000', '9007199254740992'],
  ['c340000000000000', '-9007199254740992'],
  ['4430000000000000', '295147905179352830000'],
  ['44b52d02c7e14af5', '9.999999999999997e+22'],
  ['44b52d02c7e14af6', '1e+23'],
  ['44b52d02c7e14af7', '1.0000000000000001e+23'],
  ['444b1ae4d6e2ef4e', '999999999999999700000'],
  ['444b1ae4d6e2ef4f', '999999999999999900000'],
  ['444b1ae4d6e2ef50', '1e+21'],
  ['3eb0c6f7a0b5ed8c', '9.999999999999997e-7'],
  ['3eb0c6f7a0b5ed8d', '0.000001'],
  ['41b3de4355555553', '333333333.3333332'],
  ['41b3de4355555554', '333333333.33333325'],
  ['41b3de4355555555', '333333333.3333333'],
  ['41b3de4355555556', '333333333.3333334'],
  ['41b3de4355555557', '333333333.33333343'],
  ['becbf647612f3696', '-0.0000033333333333333333'],
  ['43143ff3c1cb0959', '1424953923781206.2'],
];
for (const [bits, text] of NUMBER_VECTORS) {
  test(`RFC 8785 Appendix B number ${bits} -> ${text}`, () => {
    assert.equal(canonicalize(doubleFromBits(bits)), text);
  });
}

test('RFC 8785 Appendix B: NaN and Infinity are errors', () => {
  for (const bits of ['7fffffffffffffff', '7ff0000000000000', 'fff0000000000000']) {
    assert.throws(() => canonicalize(doubleFromBits(bits)), CanonicalizeError);
  }
  assert.throws(() => canonicalize(Number.NaN), CanonicalizeError);
  assert.throws(() => canonicalize({ a: [Infinity] }), CanonicalizeError);
});

test('string escaping is minimal and lowercase', () => {
  assert.equal(canonicalize('\u0000\u0008\u0009\u000a\u000c\u000d\u001f'), '"\\u0000\\b\\t\\n\\f\\r\\u001f"');
  assert.equal(canonicalize('"\\/'), '"\\"\\\\/"');
  assert.equal(canonicalize('\u007f\u2028\u2029'), '"\u007f\u2028\u2029"');
});

test('lone surrogates are rejected in strings and keys', () => {
  assert.throws(() => canonicalize('\ud800'), CanonicalizeError);
  assert.throws(() => canonicalize('\udc00'), CanonicalizeError);
  assert.throws(() => canonicalize('a\ud83dz'), CanonicalizeError);
  assert.throws(() => canonicalize({ ['\ud800']: 1 }), CanonicalizeError);
  assert.equal(canonicalize('\ud83d\ude00'), '"\ud83d\ude00"');
});

test('non-JSON values are rejected, never coerced', () => {
  assert.throws(() => canonicalize(undefined), CanonicalizeError);
  assert.throws(() => canonicalize({ a: undefined }), CanonicalizeError);
  assert.throws(() => canonicalize([undefined]), CanonicalizeError);
  assert.throws(() => canonicalize(() => 1), CanonicalizeError);
  assert.throws(() => canonicalize(Symbol('x')), CanonicalizeError);
  assert.throws(() => canonicalize(10n), CanonicalizeError);
  assert.throws(() => canonicalize(new Date(0)), CanonicalizeError);
  assert.throws(() => canonicalize(new Map()), CanonicalizeError);
  assert.throws(() => canonicalize(Object.assign(Object.create({ inherited: 1 }), { own: 2 })), CanonicalizeError);
  // eslint-disable-next-line no-sparse-arrays
  assert.throws(() => canonicalize([1, , 3]), CanonicalizeError);
  const cyclic = {};
  cyclic.self = cyclic;
  assert.throws(() => canonicalize(cyclic), CanonicalizeError);
});

test('function-valued members (including toJSON) are rejected', () => {
  assert.throws(() => canonicalize({ toJSON: () => 1, a: () => 1 }), CanonicalizeError);
});

test('null-prototype objects and nested empties', () => {
  const o = Object.create(null);
  o.b = [];
  o.a = {};
  assert.equal(canonicalize(o), '{"a":{},"b":[]}');
});

test('key order of the input does not matter', () => {
  assert.equal(canonicalize({ b: 1, a: { d: 1, c: 2 } }), canonicalize({ a: { c: 2, d: 1 }, b: 1 }));
});

test('array order is preserved', () => {
  assert.equal(canonicalize([3, 1, 2]), '[3,1,2]');
});

test('canonicalBytes is the UTF-8 encoding of the canonical text', () => {
  const v = { k: '\u00f6\u20ac\ud83d\ude00' };
  assert.deepEqual(Buffer.from(canonicalBytes(v)), Buffer.from(canonicalize(v), 'utf8'));
  assert.equal(canonicalBytes({ k: '\u00f6' }).length, '{"k":"ö"}'.length + 1);
});

function randomString(rand) {
  const pool = ['a', 'Z', '0', ' ', '"', '\\', '/', '\n', '\u0001', '\u007f', '\u0080', '\u00f6', '\u20ac', '\ufb33', '\ud83d\ude00', '\u{10ffff}', '\u2028'];
  const n = Math.floor(rand() * 6);
  let s = '';
  for (let i = 0; i < n; i++) s += pool[Math.floor(rand() * pool.length)];
  return s;
}

function randomValue(rand, depth) {
  const r = rand();
  if (depth > 3 || r < 0.35) {
    const t = Math.floor(rand() * 6);
    if (t === 0) return null;
    if (t === 1) return rand() < 0.5;
    if (t === 2) return Math.floor((rand() - 0.5) * 2 ** 40);
    if (t === 3) return (rand() - 0.5) * 10 ** Math.floor((rand() - 0.5) * 60);
    if (t === 4) return randomString(rand);
    return Math.floor(rand() * 10);
  }
  if (r < 0.65) return Array.from({ length: Math.floor(rand() * 5) }, () => randomValue(rand, depth + 1));
  const o = {};
  for (let i = Math.floor(rand() * 6); i > 0; i--) o[randomString(rand)] = randomValue(rand, depth + 1);
  return o;
}

test('agrees with the independent `canonicalize` npm implementation on 5000 random documents', () => {
  const rand = prng(0xce001);
  for (let i = 0; i < 5000; i++) {
    const v = randomValue(rand, 0);
    assert.equal(canonicalize(v), canonicalizeRef(v), `document ${i}: ${JSON.stringify(v)}`);
  }
});

test('output is idempotent: canonicalizing the parsed canonical text gives the same text', () => {
  const rand = prng(42);
  for (let i = 0; i < 1000; i++) {
    const text = canonicalize(randomValue(rand, 0));
    assert.equal(canonicalize(JSON.parse(text)), text);
  }
});
