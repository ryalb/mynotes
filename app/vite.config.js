import { defineConfig } from "vite";

// Tauri expects a fixed port and relative asset paths.
export default defineConfig({
  base: "./",
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
  },
  build: {
    target: "es2021",
    sourcemap: false,
    chunkSizeWarningLimit: 4000,
  },
});
