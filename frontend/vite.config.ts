import { fileURLToPath, URL } from 'node:url'

import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import tailwindcss from '@tailwindcss/vite'
import vueDevTools from 'vite-plugin-vue-devtools'

export default defineConfig({
  plugins: [
    vue(),
    tailwindcss(),
    process.env.PHANTOM_DEVTOOLS === '0' ? undefined : vueDevTools(),
  ],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url))
    },
  },
  server: {
    // Forward API calls to the backend so the UI can use relative '/api/...'
    // URLs. run.py sets PHANTOM_API_URL to match --backend-port.
    proxy: {
      '/api': {
        target: process.env.PHANTOM_API_URL ?? 'http://127.0.0.1:8000',
        changeOrigin: true,
        ws: true,
      },
    },
  },
})
