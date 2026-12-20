// Loads the runner's secrets from files that only the runner user can read.
// The Ed25519 private key and the HMAC secret must be regular files (not symlinks), owned by the
// current uid, with no group or other permission bits.

import { open } from 'node:fs/promises';
import { constants } from 'node:fs';
import { toPrivateKey, toPublicKey, publicKeyHex, keyId } from '@proofyard/receipts';
import { MIN_SECRET_LENGTH } from './hmac.js';

export class SecretFileError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SecretFileError';
  }
}

export async function readSecretFile(path, { maxBytes = 16 * 1024, uid = process.getuid?.() } = {}) {
  let fh;
  try {
    fh = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (e) {
    if (e.code === 'ELOOP') throw new SecretFileError(`${path} must not be a symlink`);
    throw new SecretFileError(`${path}: ${e.code ?? e.message}`);
  }
  try {
    const st = await fh.stat();
    if (!st.isFile()) throw new SecretFileError(`${path} must be a regular file`);
    if ((st.mode & 0o077) !== 0) throw new SecretFileError(`${path} has mode ${(st.mode & 0o777).toString(8)}; it must be 0600 or stricter`);
    if (uid !== undefined && st.uid !== uid) throw new SecretFileError(`${path} must be owned by uid ${uid}`);
    if (st.size > maxBytes) throw new SecretFileError(`${path} is larger than ${maxBytes} bytes`);
    return await fh.readFile('utf8');
  } finally {
    await fh.close();
  }
}

/** Returns {privateKey: KeyObject, publicKeyHex, keyId}. */
export async function loadSigningKey(path, opts) {
  const pem = await readSecretFile(path, opts);
  let privateKey;
  try {
    privateKey = toPrivateKey(pem);
  } catch (e) {
    throw new SecretFileError(`${path} is not a PKCS#8 PEM private key: ${e.message}`);
  }
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new SecretFileError(`${path} is not an Ed25519 key`);
  const pub = toPublicKey(privateKey);
  return { privateKey, publicKeyHex: publicKeyHex(pub), keyId: keyId(pub) };
}

export async function loadHmacSecret(path, opts) {
  const secret = (await readSecretFile(path, opts)).trim();
  if (Buffer.byteLength(secret, 'utf8') < MIN_SECRET_LENGTH) throw new SecretFileError(`${path} must hold at least ${MIN_SECRET_LENGTH} bytes`);
  if (/\s/.test(secret)) throw new SecretFileError(`${path} must be a single token without whitespace`);
  return secret;
}
