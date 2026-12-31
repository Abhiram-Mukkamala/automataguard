import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    pool: 'threads',
    root: process.cwd(),
    include: ['tests/**/*.test.ts'],
  }
});
