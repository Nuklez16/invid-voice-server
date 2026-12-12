import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

// The panel is a static bundle the daemon serves. In development the API is
// proxied to a daemon on its default panel port.
export default defineConfig({
  root: fileURLToPath(new URL(".", import.meta.url)),
  clearScreen: false,
  build: { outDir: "dist", emptyOutDir: true },
  server: { port: 1430, strictPort: true, proxy: { "/api": "http://127.0.0.1:9988" } },
});
