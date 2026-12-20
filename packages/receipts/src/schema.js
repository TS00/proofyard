// Source of truth for the proofyard.receipt/v1 JSON Schema (draft 2020-12).
// `npm run build` writes schema/receipt-v1.schema.json from this object, and a test keeps them in sync.

export const SCHEMA_ID = 'proofyard.receipt/v1';

const sha256Hex = { type: 'string', pattern: '^[0-9a-f]{64}$' };
const slug = '^[a-z0-9_.-]{1,64}$';
const safeInt = { type: 'integer', minimum: 0, maximum: 9007199254740991 };

export const receiptSchema = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  $id: 'https://proofyard.dev/schema/receipt-v1.schema.json',
  title: 'Proofyard receipt v1',
  type: 'object',
  additionalProperties: false,
  required: ['schema', 'core', 'core_hash', 'run', 'receipt_hash', 'sig'],
  properties: {
    schema: { const: SCHEMA_ID },
    core: {
      type: 'object',
      additionalProperties: false,
      required: [
        'challenge_id',
        'challenge_version',
        'harness_sha256',
        'image_digest',
        'submission_sha256',
        'toolchain',
        'checks',
        'verdict',
        'metric',
        'arch',
      ],
      properties: {
        challenge_id: { type: 'string', pattern: '^CE-[0-9]{3}$' },
        challenge_version: { type: 'string', pattern: '^[0-9]+\\.[0-9]+\\.[0-9]+$' },
        harness_sha256: sha256Hex,
        image_digest: { type: 'string', pattern: '^sha256:[0-9a-f]{64}$' },
        submission_sha256: sha256Hex,
        toolchain: {
          type: 'object',
          minProperties: 1,
          maxProperties: 16,
          propertyNames: { pattern: slug },
          additionalProperties: { type: 'string', minLength: 1, maxLength: 64 },
        },
        checks: {
          type: 'array',
          minItems: 1,
          maxItems: 64,
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['id', 'ok'],
            properties: {
              id: { type: 'string', pattern: slug },
              ok: { type: 'boolean' },
            },
          },
        },
        verdict: { enum: ['PASS', 'FAIL', 'REJECTED'] },
        metric: {
          type: 'object',
          maxProperties: 16,
          propertyNames: { pattern: slug },
          additionalProperties: safeInt,
        },
        arch: { enum: ['aarch64', 'x86_64'] },
        reason: { type: 'string', minLength: 1, maxLength: 256 },
      },
    },
    core_hash: sha256Hex,
    run: {
      type: 'object',
      additionalProperties: false,
      required: ['runner_id', 'started_at', 'wall_ms', 'log_sha256', 'prev_receipt_hash'],
      properties: {
        runner_id: { type: 'string', pattern: '^[A-Za-z0-9_./-]{1,64}$' },
        started_at: {
          type: 'string',
          pattern: '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,3})?Z$',
        },
        wall_ms: safeInt,
        log_sha256: sha256Hex,
        prev_receipt_hash: { oneOf: [sha256Hex, { type: 'null' }] },
      },
    },
    receipt_hash: sha256Hex,
    sig: { type: 'string', pattern: '^[0-9a-f]{128}$' },
  },
};
