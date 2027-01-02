import { defineConfig } from 'tsup';

const sourcemap = process.env.BUILD_SOURCEMAP === '1';

const publicEntries = {
  index: 'src/index.ts',
  gm: 'src/subpaths/gm.ts',
  hash: 'src/crypto/hash/index.ts',
  aead: 'src/crypto/aead/index.ts',
  kdf: 'src/crypto/kdf/index.ts',
  pqc: 'src/crypto/pqc/index.ts',
  hybrid: 'src/crypto/hybrid/index.ts',
};

const nodeEntries = {
  'node-index': 'src/node-entries/index.ts',
  'node-gm': 'src/node-entries/gm.ts',
  'node-hash': 'src/node-entries/hash.ts',
  'node-aead': 'src/node-entries/aead.ts',
  'node-kdf': 'src/node-entries/kdf.ts',
  'node-pqc': 'src/node-entries/pqc.ts',
  'node-hybrid': 'src/node-entries/hybrid.ts',
};

export default defineConfig([
  {
    entry: {
      ...publicEntries,
      ...nodeEntries,
    },
    format: ['esm'],
    outDir: 'dist',
    dts: false,
    sourcemap,
    minify: true,
    clean: true,
    treeshake: true,
    splitting: true,
    external: ['node:module'],
    noExternal: [/^(?!node:).*/],
    shims: false,
  },
  {
    entry: publicEntries,
    format: ['cjs'],
    outDir: 'dist',
    dts: false,
    sourcemap,
    minify: true,
    clean: false,
    treeshake: true,
    // 同一份 CJS 包内复用随机源与后端配置，避免根入口和各子路径各持一份状态。
    splitting: true,
    noExternal: [/(.*)/],
    shims: false,
  },
  {
    entry: publicEntries,
    format: ['esm', 'cjs'],
    outDir: 'dist',
    dts: { only: true },
    clean: false,
  },
  {
    entry: {
      index: 'src/index.ts',
    },
    format: ['iife'],
    globalName: 'GMKit',
    outDir: 'dist',
    dts: false,
    sourcemap,
    minify: true,
    clean: false,
    treeshake: true,
    splitting: false,
    noExternal: [/(.*)/],
    shims: false,
    esbuildOptions(options) {
      options.outfile = undefined;
    },
  },
]);
