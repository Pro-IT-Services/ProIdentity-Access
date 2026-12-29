import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'

/** Pages of a part that normal builds don't have: see src/remote-off.tsx. */
const remote = process.env.PROIDENTITY_REMOTE === '1' ? './src/remote/index.tsx' : './src/remote-off.tsx'

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@remote': path.resolve(__dirname, remote),
      '@': path.resolve(__dirname, './src'),
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://localhost:8080',
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
})
