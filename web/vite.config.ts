import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  // Keeps the placeholder that lets the Go code compile before a UI build.
  build: { emptyOutDir: false },
  server: { proxy: { "/api": "http://localhost:8080" } },
});
