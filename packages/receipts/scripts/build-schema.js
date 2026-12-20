import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { receiptSchema } from '../src/schema.js';

const out = fileURLToPath(new URL('../schema/receipt-v1.schema.json', import.meta.url));
writeFileSync(out, JSON.stringify(receiptSchema, null, 2) + '\n');
console.log(`wrote ${out}`);
