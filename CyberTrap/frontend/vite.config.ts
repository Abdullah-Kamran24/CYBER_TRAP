import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// CyberTrap ADMINISTRATOR dashboard: private, on the administrator machine only.
// Both servers bind to 127.0.0.1 and proxy /api to the Flask API (also 127.0.0.1).
// The attacker laptop must only ever reach the honeypots through the ingress
// gateway (ports 2222/8080 on the LAN IP), never this dashboard.
//
// xfwd adds the real browser address to X-Forwarded-For, so the Flask API can
// refuse requests that did not come from the administrator machine.
const api = { '/api': { target: 'http://127.0.0.1:5000', changeOrigin: false, xfwd: true } }

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1'])

/**
 * Refuses to start the dashboard on a non-loopback address (for example
 * `npm run dev -- --host`), which would let other laptops on the Wi-Fi open it.
 * A separate administrator laptop can be allowed explicitly with
 * CYBERTRAP_DASHBOARD_HOST=<this machine's LAN IP> (and CYBERTRAP_ADMIN_ALLOWED_IPS on the backend).
 */
function loopbackOnly(): Plugin {
  return {
    name: 'cybertrap-loopback-only',
    configResolved(config) {
      if (config.command !== 'serve') return
      const extra = process.env.CYBERTRAP_DASHBOARD_HOST
      for (const [label, host] of [['dev server', config.server.host], ['preview', config.preview.host]] as const) {
        if (host === undefined || host === false) continue
        const value = host === true ? '0.0.0.0' : String(host)
        if (LOOPBACK.has(value) || (extra && value === extra)) continue
        throw new Error(
          `CyberTrap: refusing to start the administrator dashboard ${label} on ${value}. ` +
            'It must stay on 127.0.0.1 so the attacker laptop cannot open it. ' +
            'To allow a separate administrator laptop, set CYBERTRAP_DASHBOARD_HOST to this machine\'s LAN IP.',
        )
      }
    },
  }
}

export default defineConfig({
  plugins: [react(), tailwindcss(), loopbackOnly()],
  server: {
    host: process.env.CYBERTRAP_DASHBOARD_HOST || '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: api,
  },
  preview: {
    host: process.env.CYBERTRAP_DASHBOARD_HOST || '127.0.0.1',
    port: 4173,
    strictPort: true,
    proxy: api,
  },
  build: {
    sourcemap: false,
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      output: {
        manualChunks: {
          react: ['react', 'react-dom', 'react-router-dom'],
          charts: ['recharts'],
        },
      },
    },
  },
})
