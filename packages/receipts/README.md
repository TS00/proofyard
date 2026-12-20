# @proofyard/receipts

The one receipt implementation shared by the web app, the runner, and the CLI.
Node 22.13 or newer. No runtime dependencies.

## Format: `proofyard.receipt/v1`

```json
{
  "schema": "proofyard.receipt/v1",
  "core": {
    "challenge_id": "CE-001",
    "challenge_version": "1.0.0",
    "harness_sha256": "<64 hex>",
    "image_digest": "sha256:<64 hex>",
    "submission_sha256": "<64 hex>",
    "toolchain": { "kani": "0.68.0" },
    "checks": [{ "id": "gate", "ok": true }],
    "verdict": "PASS",
    "metric": { "unsafe_blocks": 3 },
    "arch": "aarch64",
    "reason": "optional, 1 to 256 characters"
  },
  "core_hash": "<64 hex>",
  "run": {
    "runner_id": "spark-1507/ce",
    "started_at": "2026-12-20T03:14:15.926Z",
    "wall_ms": 24817,
    "log_sha256": "<64 hex>",
    "prev_receipt_hash": "<64 hex> or null"
  },
  "receipt_hash": "<64 hex>",
  "sig": "<128 hex>"
}
```

- `core_hash = hex(sha256(UTF-8(JCS(core))))`
- `receipt_hash = hex(sha256(UTF-8(JCS({core, core_hash, run}))))`
- `sig = hex(Ed25519(receipt_hash as its 32 raw bytes))`
- JCS is RFC 8785. Hashes are lowercase hex with no prefix; `image_digest` keeps the `sha256:` prefix.
- `verdict` is `PASS`, `FAIL`, or `REJECTED`. `PASS` requires every check to be ok.
- `metric` values are integers from 0 to 2^53-1. `arch` is `aarch64` or `x86_64`.
- Unknown properties anywhere are rejected, so nothing can ride along unsigned.
- Rerunning the same submission against the same image digest yields the same `core_hash`.
  `receipt_hash` also covers `run`, so it changes every run. `run.prev_receipt_hash` chains receipts.

The machine-readable schema is `schema/receipt-v1.schema.json` (`@proofyard/receipts/schema.json`),
generated from `src/schema.js` by `npm run build`.

## CLI

```
proofyard-receipt verify <file-or-json|-> [--pubkey <path|hex>] [--json]
proofyard-receipt keygen <dir> [--force]
```

`verify` exit codes: 0 fully verified, 1 invalid or tampered, 2 usage or input error,
3 hashes verified but signature not checked (no `--pubkey`).

## Node API (`@proofyard/receipts`)

| Export | Purpose |
| --- | --- |
| `canonicalize(value)`, `canonicalBytes(value)`, `CanonicalizeError` | RFC 8785 JCS text and UTF-8 bytes |
| `SCHEMA_ID`, `receiptSchema` | schema id and JSON Schema object |
| `validateReceipt(r)`, `validateReceiptSchema(r)`, `validateCore(core)`, `validateRun(run)` | `{valid, errors: [{path, message}]}` |
| `corePreimage(core)`, `receiptPreimage(r)` | the exact bytes that are hashed |
| `sha256Hex(data)`, `computeCoreHash(core)`, `computeReceiptHash({core, core_hash, run})` | hashing |
| `generateKeyPair()` | `{privateKeyPem, publicKeyPem, publicKeyHex, keyId}` |
| `toPublicKey(x)`, `toPrivateKey(x)`, `publicKeyHex(k)`, `keyId(k)` | key helpers |
| `signReceiptHash(hashHex, privateKey)` | 128-hex Ed25519 signature |
| `buildReceipt({core, run}, privateKey)` | validated, hashed, signed receipt (throws `ReceiptError`) |
| `verifyReceipt(r, publicKey)` | `{ok, errors: [{code, message, path?}]}`, never throws |
| `verifyReceiptHashes(r)` | schema and hashes only, no signature |
| `verifyChain(receipts, publicKey, {genesis})` | verifies each receipt and the `prev_receipt_hash` links |
| `ReceiptError`, `KeyFormatError` | error classes |
| `bytesToHex`, `hexToBytes`, `publicKeyRawBytes` | encoding helpers |

Error codes: `SCHEMA`, `CANONICALIZATION`, `CORE_HASH_MISMATCH`, `RECEIPT_HASH_MISMATCH`, `BAD_PUBKEY`,
`SIG_INVALID`, and for chains `CHAIN_BROKEN`.

Public keys are accepted as an SPKI PEM string, 64 hex characters, 32 raw bytes, a `KeyObject`,
or a private key PEM (reduced to its public half).

## Browser API (`@proofyard/receipts/web`)

WebCrypto only, no `node:` imports. Needs Ed25519 in `crypto.subtle` (Chrome 137+, Firefox 129+, Safari 17+).

`verifyReceiptWeb(receipt, publicKey)` (async, same result shape and codes as `verifyReceipt`),
`importPublicKeyWeb`, `sha256HexWeb`, `computeCoreHashWeb`, `computeReceiptHashWeb`,
plus re-exports of `canonicalize`, `canonicalBytes`, `validateReceipt`, `validateReceiptSchema`,
`receiptSchema`, `SCHEMA_ID`.

## Tests

`npm test` runs the RFC 8785 official vectors (arrays, french, structures, unicode, values, weird,
section 3.2.3 ordering, Appendix B numbers), a 5000-document cross-check against the independent
`canonicalize` package, an Ajv cross-check of the validator, determinism checks, and tamper tests
(every hex position of `core_hash`, `receipt_hash`, and `sig`, every field of `core` and `run`,
wrong key, malformed schema, and single-bit flips across a whole serialized receipt).
