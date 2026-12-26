import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    schema: 'src/schema.ts',
    encoder: 'src/encoder.ts',
    carriage: 'src/carriage.ts',
    validator: 'src/validator.ts',
    'error-codes': 'src/error-codes.ts',
  },
  format: ['esm', 'cjs'],
  target: 'es2024',
  platform: 'neutral',
  clean: true,
  sourcemap: true,
  // One chunk graph for all entries: a class imported through two entries is
  // one object, so `instanceof` holds across them.
  splitting: true,
  treeshake: true,
  dts: {
    compilerOptions: {
      ignoreDeprecations: '6.0',
    },
  },
  shims: false,
  // Dependencies stay imports: a copy of crypto-core inside this bundle would
  // carry its own error classes, distinct from the ones the package exports.
  external: ['zod', '@cardanowall/crypto-core'],
});
