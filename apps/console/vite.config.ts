import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// Same-origin proxy to the capture API of `hookloom listen` / `hookloom connect`, so the CLI never
// has to serve captured payloads to other origins.
const captureApi = process.env['HOOKLOOM_API'] ?? 'http://127.0.0.1:4242';
const proxy = { '/api': { target: captureApi } };

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { proxy },
  preview: { proxy },
});
