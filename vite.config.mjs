import { defineConfig } from "vite";

export default defineConfig({
  server: { host: "127.0.0.1", strictPort: true, hmr: false },
  preview: {
    host: "127.0.0.1",
    headers: {
      "Content-Security-Policy": "connect-src 'none'",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
    },
  },
  build: { modulePreload: { polyfill: false }, sourcemap: false },
});
