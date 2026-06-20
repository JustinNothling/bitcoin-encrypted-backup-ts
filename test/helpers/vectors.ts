import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { hexToBytes, bytesToHex } from "../../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const vectorsDir = join(here, "..", "vectors");

export function loadVectors<T = unknown>(profile: "main" | "v002", file: string): T {
  const path = join(vectorsDir, profile, file);
  return JSON.parse(readFileSync(path, "utf8")) as T;
}

export { hexToBytes, bytesToHex };

/** A plaintext field in a vector may be hex or a raw (descriptor) string. */
export function decodePlaintext(s: string): Uint8Array {
  if (s.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(s)) return hexToBytes(s);
  return new TextEncoder().encode(s);
}
