/**
 * Vite build/dev configuration and vitest harness wiring for the Financial Report Generation SPA.
 *
 * Three jobs:
 *  - Code-split vendor boundaries by role-persona need (a Viewer's initial payload never carries
 *    the chart or virtualized-table bundles; feature-level laziness lives in `src/app/router.tsx`).
 *  - Same-origin `/api` proxying in dev and preview, honoring the cookie `SameSite=Strict` +
 *    Bearer dual-mode auth contract without CORS. Production `/api` routing is owned by
 *    `frontend/nginx.conf`; this proxy must never be relied upon in a deployment context.
 *  - jsdom test harness (MSW lifecycle + jest-axe matchers via `src/test/setup.tsx`).
 */

import react from '@vitejs/plugin-react';
import { fileURLToPath } from 'node:url';
import { defineConfig, loadEnv } from 'vitest/config';

/** Loopback http(s) or any https origin; anything else could exfiltrate Bearer tokens / Strict cookies. */
const LOOPBACK = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/;

export default defineConfig(({ mode }) => {
  // '' prefix loads unprefixed vars too, but only VITE_API_BASE_URL is consumed here; nothing in
  // this file reads import.meta.env — everything below is Node-side config, never shipped code.
  const env = loadEnv(mode, process.cwd(), '');

  const rawTarget = env.VITE_API_BASE_URL ?? 'http://localhost:8000';
  const isLoopback = LOOPBACK.test(rawTarget);
  const isPlainHttpLocal = isLoopback && rawTarget.startsWith('http://');

  if (!isLoopback && !rawTarget.startsWith('https://')) {
    throw new Error(
      `Refusing to proxy /api to "${rawTarget}": only loopback http:// or https:// targets are allowed. ` +
        'The dev proxy forwards Authorization headers and SameSite=Strict cookies.',
    );
  }

  const apiProxy = {
    '/api': {
      target: rawTarget,
      changeOrigin: true,
      // Certificate validation stays ON for every https target; relaxed only for local http dev.
      secure: !isPlainHttpLocal,
    },
  };

  return {
    plugins: [react()],

    resolve: {
      // Byte-identical semantics to tsconfig.json paths { "@/*": ["./src/*"] } — the two must
      // never diverge, or a security-module import could resolve in tsc and fail in the bundle.
      alias: {
        '@': fileURLToPath(new URL('./src', import.meta.url)),
      },
    },

    server: {
      // strictPort: a silent 5173->5174 shift breaks the SameSite=Strict cookie session contract.
      port: 5173,
      strictPort: true,
      proxy: apiProxy,
    },

    preview: {
      port: 4173,
      proxy: apiProxy,
    },

    build: {
      // 'hidden' emits .js.map files without the //# sourceMappingURL comment: error-reporting
      // gets stack traces, the public bundle discloses no source. Maps must be moved out of
      // dist/ by the deploy step and blocked at nginx (location ~* \.map$ { deny all; }).
      sourcemap: mode === 'development' ? true : 'hidden',
      target: 'es2022',
      cssCodeSplit: true,
      assetsInlineLimit: 4096,
      chunkSizeWarningLimit: 600,

      rollupOptions: {
        output: {
          // Order is load-bearing: recharts (+ its d3-* graph) is matched before the generic
          // react check so it can never land in the entry/vendor-react chunk; @tanstack before
          // it for the same reason (its paths contain "react-"). Everything else falls through
          // to default id-based splitting.
          manualChunks(id: string): string | undefined {
            if (!id.includes('node_modules')) return undefined;
            if (id.includes('recharts') || id.includes('d3-')) return 'vendor-charts';
            if (id.includes('oidc-client-ts')) return 'vendor-oidc';
            if (id.includes('@tanstack')) return 'vendor-query';
            if (id.includes('node_modules/react')) return 'vendor-react';
            return undefined;
          },
        },
      },
    },

    test: {
      environment: 'jsdom',
      globals: true,
      setupFiles: ['./src/test/setup.tsx'],
      css: false,
      restoreMocks: true,
      exclude: ['**/node_modules/**', 'dist/**'],
      coverage: {
        provider: 'v8',
        reporter: ['text', 'lcov'],
        include: ['src/**'],
        exclude: ['src/test/**', 'src/**/*.test.tsx', 'src/main.tsx'],
      },
    },
  };
});
