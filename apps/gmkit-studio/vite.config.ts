import { fileURLToPath, URL } from 'node:url';

import vue from '@vitejs/plugin-vue';
import { defineConfig, type Plugin } from 'vite';

const curlWebParserPath = fileURLToPath(new URL('./src/services/tools/curl-web-parser.ts', import.meta.url));

const curlWebParserPlugin: Plugin = {
  name: 'gmkit-studio-curl-web-parser',
  enforce: 'pre',
  resolveId(source, importer) {
    const normalizedImporter = importer?.replace(/\\/g, '/') ?? '';
    if (
      normalizedImporter.includes('/curlconverter/') &&
      (source === './Parser.js' ||
        source === './webParser.js' ||
        source.endsWith('/shell/Parser.js') ||
        source.endsWith('/shell/webParser.js'))
    ) {
      return curlWebParserPath;
    }
    return null;
  },
};

export default defineConfig({
  plugins: [curlWebParserPlugin, vue()],
  optimizeDeps: {
    exclude: ['curlconverter'],
    include: ['web-tree-sitter', 'jsesc', 'yamljs', 'lossless-json'],
  },
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
      'curlconverter/dist/src/shell/webParser.js': curlWebParserPath,
      'curlconverter/dist/src/shell/Parser.js': curlWebParserPath,
    },
  },
  build: {
    target: 'es2022',
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules') && !id.includes('packages/ts/dist')) {
            return undefined;
          }
          if (id.includes('packages/ts/dist') || id.includes('/gmkitx/')) return 'vendor-gmkitx';
          if (id.includes('node-forge')) return 'vendor-forge';
          if (id.includes('@faker-js/faker')) return 'vendor-faker';
          if (id.includes('curlconverter') || id.includes('web-tree-sitter')) return 'vendor-curl';
          if (id.includes('/ajv/') || id.includes('jsonpath-plus') || id.includes('jsonrepair') || id.includes('smol-toml') || id.includes('/yaml/')) {
            return 'vendor-data';
          }
          if (id.includes('/marked/') || id.includes('dompurify') || id.includes('/diff/')) return 'vendor-text';
          if (id.includes('/vue/') || id.includes('vue-router') || id.includes('@vue/')) return 'vendor-vue';
          return undefined;
        },
      },
    },
  },
  server: {
    port: 5174,
  },
});
