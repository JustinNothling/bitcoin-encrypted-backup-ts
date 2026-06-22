import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts"],
  format: ["esm", "cjs"],
  // Bundle the audited @noble/@scure crypto deps into dist so the shipped
  // output carries its own pinned, tested versions. This makes the package
  // self-contained: a consumer on @noble/@scure v2 (or with none installed at
  // all) cannot break this code, which is written against the v1 API.
  noExternal: [/^@noble\//, /^@scure\//],
  // Inline the @noble/@scure type declarations into index.d.ts too, so the
  // public types don't `import from '@noble/...'` (which the consumer no longer
  // has installed). Without this the re-exported bytesToHex/hexToBytes types
  // would dangle.
  dts: { resolve: [/^@noble\//, /^@scure\//] },
  sourcemap: true,
  clean: true,
  treeshake: true,
  target: "es2020",
  outExtension({ format }) {
    return { js: format === "esm" ? ".mjs" : ".cjs" };
  },
});
