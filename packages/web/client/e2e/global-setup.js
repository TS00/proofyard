import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

// A failing `vite build` fails the whole run before any browser starts.
export default function globalSetup() {
  execFileSync('npx', ['vite', 'build'], { cwd: root, stdio: 'inherit' });
  if (!existsSync(join(root, 'dist', 'index.html'))) throw new Error('vite build did not produce dist/index.html');
}
