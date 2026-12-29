import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import { fileURLToPath } from 'node:url'

/** What the page may load and run: only what comes with the app. Wails loads its two
 *  scripts from the app's own address too. Not in development, where vite needs more. */
const policy = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
  "font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'"

const contentPolicy: Plugin = {
  name: 'content-policy',
  apply: 'build',
  transformIndexHtml: () => [{ tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: policy }, injectTo: 'head-prepend' }],
}

/** Remote management isn't in normal builds: see src/remote-off.tsx. */
const isRemote = process.env.PROIDENTITY_REMOTE === '1'
const remote = isRemote ? './src/remote/index.tsx' : './src/remote-off.tsx'
/** VNC is a page of its own, for the window that client/internal/remote/browse opens. */
const pages = isRemote ? ['index.html', 'src/remote/vnc.html'] : ['index.html']

export default defineConfig({
  plugins: [react(), contentPolicy],
  resolve: { alias: { '@remote': fileURLToPath(new URL(remote, import.meta.url)) } },
  build: {
    outDir: 'dist',
    sourcemap: false,
    rollupOptions: { input: pages.map(p => fileURLToPath(new URL(p, import.meta.url))) },
  },
})
