/**
 * Derivation-path and individual-secret ENCODING is byte-identical across both
 * wire versions, so the upstream `main` vectors validate the shared encoders
 * regardless of profile.
 */
import { describe, it, expect } from "vitest";
import {
  encodeDerivationPaths,
  encodeIndividualSecrets,
  parseDerivationPaths,
  parseIndividualSecrets,
  parseDerivationPath,
} from "../src/index.js";
import { loadVectors, hexToBytes, bytesToHex } from "./helpers/vectors.js";

interface DerivVector {
  description: string;
  paths: string[];
  expected: string | null;
}
interface SecretsVector {
  description: string;
  secrets: string[];
  expected: string | null;
}

describe("derivation_path.json (shared encoder)", () => {
  const vectors = loadVectors<DerivVector[]>("main", "derivation_path.json");
  for (const v of vectors) {
    it(v.description, () => {
      const paths = v.paths.map(parseDerivationPath);
      if (v.expected === null) {
        expect(() => encodeDerivationPaths(paths)).toThrow();
        return;
      }
      const encoded = encodeDerivationPaths(paths);
      expect(bytesToHex(encoded)).toBe(v.expected);
      // round-trip parse (parse de-dups+sorts; only assert it succeeds)
      const [, parsed] = parseDerivationPaths(encoded);
      expect(parsed.length).toBeLessThanOrEqual(paths.length);
    });
  }
});

describe("individual_secrets.json (shared encoder)", () => {
  const vectors = loadVectors<SecretsVector[]>("main", "individual_secrets.json");
  for (const v of vectors) {
    it(v.description, () => {
      const secrets = v.secrets.map(hexToBytes);
      if (v.expected === null) {
        expect(() => encodeIndividualSecrets(secrets)).toThrow();
        return;
      }
      const encoded = encodeIndividualSecrets(secrets);
      expect(bytesToHex(encoded)).toBe(v.expected);
      const [, parsed] = parseIndividualSecrets(encoded);
      expect(parsed.length).toBe(encoded[0]);
    });
  }
});
