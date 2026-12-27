import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// `npm run build` writes the finished site into ../app/static, where Flask serves it.
// assetsInlineLimit: 0 keeps fonts as real files (our CSP forbids data: fonts).
export default defineConfig({
  plugins: [react()],
  base: "/",
  build: {
    outDir: "../app/static",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
  },
  server: { proxy: { "/api": "http://127.0.0.1:5000" } }, // `npm run dev` talks to the Flask API
});
