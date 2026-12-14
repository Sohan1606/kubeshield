import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': { target: 'http://127.0.0.1:8090' },
      '/ws': { target: 'ws://127.0.0.1:8090', ws: true },
    },
  },
  build: {
    chunkSizeWarningLimit: 800,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('/recharts/')) return 'charts'
          if (id.includes('/@mui/')) return 'mui'
          if (id.includes('/react-dom/')) return 'react'
        },
      },
    },
  },
})
