import { defineConfig } from 'tsup';

const sourcemap = process.env.BUILD_SOURCEMAP === '1';

export default defineConfig([
  {
    entry: {
      index: 'src/index.ts',
      gm: 'src/subpaths/gm.ts',
      hash: 'src/crypto/hash/index.ts',
      aead: 'src/crypto/aead/index.ts',
      kdf: 'src/crypto/kdf/index.ts',
      pqc: 'src/crypto/pqc/index.ts',
      hybrid: 'src/crypto/hybrid/index.ts',
    },
    format: ['esm', 'cjs'],
    outDir: 'dist',
    dts: true,
    sourcemap,
    minify: true,
    clean: true,
    treeshake: true,
    splitting: true,
    noExternal: [/(.*)/],
    shims: false,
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
