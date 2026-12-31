import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { cloudflare } from '@cloudflare/vite-plugin';

const projectRoot = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig(({ command }) => ({
  root: path.resolve(projectRoot, 'src/ui'),
  server: {
    fs: {
      allow: [projectRoot],
    },
  },
  plugins: [
    react(),
    tailwindcss(),
    ...(command === 'serve' ? [cloudflare({
      config: (loadedConfig) => ({
        ...loadedConfig,
        worker: {
          ...loadedConfig.worker,
          name: 'automataguard',
          compatibilityDate: '2026-12-31',
          compatibilityFlags: ['nodejs_compat'],
          entrypoint: path.resolve(projectRoot, 'packages/worker/src/index.ts'),
        },
      }),
    })] : []),
  ],
  resolve: {
    alias: {
      '@automataguard/core': path.resolve(projectRoot, 'packages/core/src/index.ts'),
    },
  },
  build: {
    outDir: path.resolve(projectRoot, 'dist'),
    emptyOutDir: true,
    target: 'es2022',
    sourcemap: false,
  },
}));
