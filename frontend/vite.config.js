import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

const __dirname = path.dirname(fileURLToPath(import.meta.url))

function hashFileContent(filePath) {
  try {
    const buf = fs.readFileSync(filePath)
    return crypto.createHash('sha256').update(buf).digest('hex')
  } catch {
    return null
  }
}

/**
 * Prevents macOS FileProvider / FSEvents xattr or ctime metadata updates from
 * restarting the Vite dev server when vite.config.js or .env content is unchanged.
 */
function guardMetadataOnlyConfigReload() {
  return {
    name: 'sentinel-guard-metadata-config-reload',
    apply: 'serve',
    configureServer(server) {
      const { config, watcher } = server
      const guardedFiles = new Set(
        [config.configFile, ...(config.configFileDependencies || [])]
          .filter(Boolean)
          .map((p) => path.resolve(p))
      )
      const baselines = new Map()
      for (const filePath of guardedFiles) {
        baselines.set(filePath, hashFileContent(filePath))
      }

      const originalEmit = watcher.emit.bind(watcher)
      watcher.emit = (event, targetPath, ...rest) => {
        if (event === 'change' && typeof targetPath === 'string') {
          const resolved = path.resolve(targetPath)
          if (guardedFiles.has(resolved)) {
            const nextHash = hashFileContent(resolved)
            const prevHash = baselines.get(resolved)
            if (nextHash && prevHash && nextHash === prevHash) {
              return false
            }
            baselines.set(resolved, nextHash)
          }
        }
        return originalEmit(event, targetPath, ...rest)
      }
    },
  }
}

// https://vite.dev/config/
export default defineConfig({
  cacheDir: path.resolve(__dirname, '.vite.nosync'),
  plugins: [
    guardMetadataOnlyConfigReload(),
    react(),
    tailwindcss(),
  ],
  optimizeDeps: {
    include: [
      'react',
      'react-dom',
      'react-dom/client',
      'react-router-dom',
      'axios',
      'lucide-react',
      'recharts',
    ],
    exclude: [
      '@fontsource-variable/geist',
      '@fontsource-variable/geist-mono',
    ],
  },
  server: {
    port: 5173,
    watch: {
      ignored: [
        '**/.git/**',
        '**/node_modules/**',
        '**/node_modules.nosync/**',
        '**/.vite/**',
        '**/.vite.nosync/**',
        '**/dist/**',
        '**/*.log',
      ],
    },
    proxy: {
      '/api': {
        target: 'http://localhost:8000',
        changeOrigin: true,
        ws: true,
      },
    },
  },
})
