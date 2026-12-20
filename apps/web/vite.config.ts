import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  base: "/app/",
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // Rolldown groups are currently preloaded as a union even when a group is
    // referenced only from a lazy route (the Agent workspace @ant-design/x chunk was
    // fetched by every page).  Native ESM imports still load the true static
    // dependency graph; disabling the eager union avoids paying for route-only
    // chunks before the user opens that route.
    modulePreload: false,
    rolldownOptions: {
      output: {
        // Vite 8（Rolldown）：manualChunks 只是软分组兼容层，多组并存时会把 React
        // 拆散进 antd/vendor，造成生产环境 React 双实例（Minified React #321）。
        // 改用原生 codeSplitting.groups，用 priority 保证 React 单例 chunk。
        codeSplitting: {
          groups: [
            {
              name: "react",
              test: /[\\/]node_modules[\\/](react|react-dom|react-router-dom)[\\/]/,
              priority: 100,
            },
            {
              name: "antd-icons",
              test: /[\\/]node_modules[\\/]@ant-design[\\/]icons[\\/]/,
              priority: 90,
            },
            {
              name: "antd-x-conversation",
              test: /[\\/]node_modules[\\/]@ant-design[\\/]x[\\/]es[\\/](bubble|sender|file-card|thought-chain|conversations|sources|prompts|think|actions|attachments)[\\/]/,
              priority: 94,
            },
            {
              name: "antd-x-code",
              test: /[\\/]node_modules[\\/]@ant-design[\\/]x[\\/]es[\\/](code-highlighter|mermaid)[\\/]/,
              priority: 93,
            },
            {
              name: "antd-x-runtime",
              test: /[\\/]node_modules[\\/]@ant-design[\\/]x[\\/]es[\\/](x-provider|theme|version|_util|locale|style|folder|suggestion|welcome|notification)[\\/]/,
              priority: 92,
            },
            {
              name: "antd",
              test: /[\\/]node_modules[\\/](@ant-design|antd|@rc-component|rc-)[\\/]/,
              priority: 80,
            },
            {
              name: "query",
              test: /[\\/]node_modules[\\/]@tanstack[\\/]react-query[\\/]/,
              priority: 70,
            },
            {
              name: "markdown",
              test: /[\\/]node_modules[\\/](react-markdown|remark-gfm|remark-|rehype-|unified|micromark|mdast-|hast-)[\\/]/,
              priority: 60,
            },
            {
              name: "vendor",
              test: /[\\/]node_modules[\\/]/,
              priority: 10,
            },
          ],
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
