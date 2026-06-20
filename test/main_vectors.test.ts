/**
 * Upstream `main` (1.0.0, ChaCha20-Poly1305) conformance vectors — the flagged
 * profile. Every JSON vector from the crate's test_vectors/ is asserted against
 * exact hex output.
 */
import { describe, it, expect } from "vitest";
import { base64 } from "@scure/base";
import {
  PROFILE_MAIN,
  prepareRawKeys,
  decryptionSecret,
  individualSecretFor,
  encryptV1,
  decryptV1,
  decodeV1,
  extractDescriptorKeys,
  toXonly,
  parseDerivationPath,
  CHACHA20_POLY1305,
  encryptWithNonce,
} from "../src/index.js";
import { loadVectors, hexToBytes, bytesToHex } from "./helpers/vectors.js";

const hex = bytesToHex;

describe("encryption_secret.json (BIP340 + x-only key derivation)", () => {
  interface V {
    description: string;
    keys: string[];
    decryption_secret: string;
    individual_secrets: string[];
  }
  for (const v of loadVectors<V[]>("main", "encryption_secret.json")) {
    it(v.description, () => {
      const rawKeys = prepareRawKeys(PROFILE_MAIN, v.keys.map(hexToBytes));
      const secret = decryptionSecret(PROFILE_MAIN, rawKeys);
      expect(hex(secret)).toBe(v.decryption_secret);
      const inds = rawKeys.map((k) => individualSecretFor(PROFILE_MAIN, secret, k));
      expect(inds.map(hex)).toEqual(v.individual_secrets);
    });
  }
});

describe("chacha20poly1305_encryption.json", () => {
  interface V {
    description: string;
    nonce: string;
    plaintext: string;
    secret: string;
    ciphertext: string | null;
  }
  for (const v of loadVectors<V[]>("main", "chacha20poly1305_encryption.json")) {
    it(v.description, () => {
      const secret = hexToBytes(v.secret);
      const nonce = hexToBytes(v.nonce);
      const pt = hexToBytes(v.plaintext);
      if (v.ciphertext === null) {
        expect(() => encryptWithNonce(CHACHA20_POLY1305, secret, pt, nonce)).toThrow();
        return;
      }
      const ct = encryptWithNonce(CHACHA20_POLY1305, secret, pt, nonce);
      expect(hex(ct)).toBe(v.ciphertext);
      const back = CHACHA20_POLY1305.decrypt(secret, nonce, ct);
      expect(back).not.toBeNull();
      expect(hex(back as Uint8Array)).toBe(v.plaintext);
    });
  }
});

describe("content_type.json (type-byte scheme)", () => {
  interface V {
    description: string;
    valid: boolean;
    content: string;
  }
  for (const v of loadVectors<V[]>("main", "content_type.json")) {
    it(v.description, () => {
      const bytes = hexToBytes(v.content);
      if (v.valid) {
        const [consumed, content] = PROFILE_MAIN.parseContent(bytes);
        expect(consumed).toBeGreaterThan(0);
        expect(content).toBeTruthy();
      } else {
        expect(() => PROFILE_MAIN.parseContent(bytes)).toThrow();
      }
    });
  }
});

describe("keys_types.json (descriptor key -> x-only)", () => {
  interface V {
    description: string;
    key: string;
    expected: string;
  }
  for (const v of loadVectors<V[]>("main", "keys_types.json")) {
    it(v.description, () => {
      const { keys } = extractDescriptorKeys(v.key);
      expect(keys.length).toBe(1);
      expect(hex(toXonly(keys[0] as Uint8Array))).toBe(v.expected);
    });
  }
});

describe("encrypted_backup.json (full round-trip)", () => {
  interface V {
    description: string;
    version: number;
    encryption: number;
    content: string;
    keys: string[];
    derivation_paths: string[];
    plaintext: string;
    nonce: string;
    expected: string;
    trailing?: string;
    expected_base64?: string;
  }
  for (const v of loadVectors<V[]>("main", "encrypted_backup.json")) {
    it(v.description, () => {
      const keys = v.keys.map(hexToBytes);
      const paths = v.derivation_paths.map(parseDerivationPath);
      const [, content] = PROFILE_MAIN.parseContent(hexToBytes(v.content));
      // Upstream encrypted_backup.json `plaintext` is ALWAYS a UTF-8 string
      // (e.g. "00" means the two ASCII chars 0x30 0x30, not the byte 0x00).
      const pt = new TextEncoder().encode(v.plaintext);
      const nonce = hexToBytes(v.nonce);

      const out = encryptV1(PROFILE_MAIN, paths, content, keys, pt, nonce);
      expect(hex(out)).toBe(v.expected);

      if (v.expected_base64) {
        expect(base64.encode(out)).toBe(v.expected_base64);
      }

      // round-trip decrypt with the first key
      const decoded = decodeV1(out, PROFILE_MAIN);
      const [, data] = decryptV1(
        PROFILE_MAIN,
        keys[0] as Uint8Array,
        decoded.individualSecrets,
        decoded.ciphertext,
        decoded.nonce,
      );
      expect(hex(data)).toBe(hex(pt));

      // trailing bytes after the container must be tolerated on decode
      if (v.trailing) {
        const withTrailing = new Uint8Array([...out, ...hexToBytes(v.trailing)]);
        const decoded2 = decodeV1(withTrailing, PROFILE_MAIN);
        expect(hex(decoded2.ciphertext)).toBe(hex(decoded.ciphertext));
      }
    });
  }
});
