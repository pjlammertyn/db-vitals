import { defineConfig } from 'vite';

export default defineConfig({
  root: 'loadsim',
  server: {
    host: '127.0.0.1',
    port: 5174,
    proxy: {
      '/api': {
        target: process.env.LOADSIM_API_ORIGIN || 'http://127.0.0.1:18080',
        changeOrigin: false,
      },
    },
  },
  build: {
    outDir: '../dist-loadsim',
    emptyOutDir: true,
    target: 'es2022',
    sourcemap: false,
  },
});
