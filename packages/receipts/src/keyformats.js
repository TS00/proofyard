// Parsing of Ed25519 public keys shared by the Node and WebCrypto code paths.
// Accepted: 32 raw bytes, a 44-byte SPKI DER, an SPKI PEM string, or a 64-character hex string.

import { hexToBytes } from './hex.js';

const SPKI_PREFIX = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
const PEM_RE = /^-----BEGIN PUBLIC KEY-----([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----$/;

export class KeyFormatError extends TypeError {
  constructor(message) {
    super(message);
    this.name = 'KeyFormatError';
  }
}

function fromSpki(bytes) {
  if (bytes.length !== 44 || SPKI_PREFIX.some((b, i) => bytes[i] !== b)) {
    throw new KeyFormatError('not an Ed25519 SPKI public key');
  }
  return bytes.slice(12);
}

function base64ToBytes(b64) {
  const bin = atob(b64.replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** The DER prefix that turns 32 raw key bytes into an SPKI structure. */
export const ED25519_SPKI_PREFIX = Uint8Array.from(SPKI_PREFIX);

/** Normalizes any accepted public key encoding to its 32 raw bytes. */
export function publicKeyRawBytes(input) {
  if (input instanceof Uint8Array) {
    if (input.length === 32) return Uint8Array.from(input);
    return fromSpki(input);
  }
  if (typeof input === 'string') {
    const text = input.trim();
    const pem = PEM_RE.exec(text);
    if (pem) {
      try {
        return fromSpki(base64ToBytes(pem[1]));
      } catch (e) {
        if (e instanceof KeyFormatError) throw e;
        throw new KeyFormatError('malformed PEM public key');
      }
    }
    if (/^[0-9a-fA-F]{64}$/.test(text)) return hexToBytes(text);
  }
  throw new KeyFormatError('unrecognized public key format (expected SPKI PEM, 64 hex characters, or 32 raw bytes)');
}
