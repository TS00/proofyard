import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// base './' keeps every asset URL relative, so the build works at / and at /proofyard/.
const API = process.env.PROOFYARD_API ?? 'http://127.0.0.1:8790';

// theme-boot.js must run before first paint and as a classic external script (no inline JS,
// so a strict CSP works). Injecting it here keeps Vite from trying to bundle it.
const themeBoot = {
  name: 'proofyard-theme-boot',
  transformIndexHtml: () => [{ tag: 'script', attrs: { src: './theme-boot.js' }, injectTo: 'head-prepend' }],
};

export default defineConfig({
  base: './',
  plugins: [react(), themeBoot],
  build: { target: 'es2022', sourcemap: false },
  server: {
    proxy: {
      '/api': API,
      '/keys': API,
      '/healthz': API,
    },
  },
  // `vite preview` (used by the Playwright smoke) has no backend unless PROOFYARD_API is set explicitly.
  preview: {
    proxy: process.env.PROOFYARD_API ? { '/api': API, '/keys': API, '/healthz': API } : {},
  },
});
