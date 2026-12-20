import { existsSync, readFileSync } from 'node:fs';
import { toPublicKey } from '@proofyard/receipts';

/** Loads the pinned runner public key (hex or SPKI PEM) from RUNNER_PUBKEY or the key file. */
export function loadRunnerKey(config) {
  if (config.runnerPubkey) return toPublicKey(config.runnerPubkey.trim());
  if (!existsSync(config.runnerPubkeyFile)) {
    throw new Error(`pinned runner public key not found at ${config.runnerPubkeyFile} (set RUNNER_PUBKEY or RUNNER_PUBKEY_FILE)`);
  }
  return toPublicKey(readFileSync(config.runnerPubkeyFile, 'utf8').trim());
}

export function publicKeyPem(key) {
  return key.export({ type: 'spki', format: 'pem' });
}
