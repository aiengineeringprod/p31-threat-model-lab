import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The API listens on 8000 inside Compose and on 8231 natively. changeOrigin keeps the Host header
// aligned with the API's allow-list when the dev server or preview proxies to it.
const target = process.env.P31_API_URL || "http://127.0.0.1:8231";
const proxy = Object.fromEntries(
  ["/api", "/health", "/openapi.json", "/docs", "/metrics"].map((path) => [path, { target, changeOrigin: true }]),
);

export default defineConfig({
  plugins: [react()],
  server: { proxy },
  preview: { proxy },
});
