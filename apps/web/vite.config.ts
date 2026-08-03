import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  base: "/app/",
  build: {
    outDir: "dist",
    emptyOutDir: true,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes("node_modules")) return undefined;
          if (/[\\/]node_modules[\\/](react|react-dom|react-router-dom)[\\/]/.test(id)) return "react";
          if (/[\\/]node_modules[\\/]@ant-design[\\/]icons[\\/]/.test(id)) return "antd-icons";
          if (/[\\/]node_modules[\\/]@ant-design[\\/]x[\\/]/.test(id)) return "antd-x";
          if (/[\\/]node_modules[\\/](@ant-design|antd|@rc-component|rc-)[\\/]/.test(id)) return "antd";
          if (/[\\/]node_modules[\\/]@tanstack[\\/]react-query[\\/]/.test(id)) return "query";
          if (/[\\/]node_modules[\\/](react-markdown|remark-gfm|remark-|rehype-|unified|micromark|mdast-|hast-)[\\/]/.test(id)) {
            return "markdown";
          }
          return "vendor";
        },
      },
    },
    chunkSizeWarningLimit: 1000,
  },
  server: {
    host: "127.0.0.1",
    port: 5173,
  },
  preview: {
    host: "127.0.0.1",
    port: 4173,
  },
});
