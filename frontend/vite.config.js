import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// El frontend se comunica con el backend FastAPI. En desarrollo se hace proxy
// de /api hacia el servidor local en el puerto 8000.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:8000",
    },
  },
});
