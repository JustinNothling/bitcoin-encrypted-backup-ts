/**
 * AEAD wrappers. Both ciphers use a 32-byte key (the decryption secret), a
 * 12-byte nonce, and no associated data; the 16-byte auth tag is appended to
 * the ciphertext (matching the Rust `aes-gcm` / `chacha20poly1305` crates).
 *
 * An all-zero nonce is rejected on encrypt (Error::ZeroedNonce) — the brief
 * mandates this on both wire versions. Decrypt is permissive about the nonce so
 * that any well-formed file can be read back.
 */
import { gcm } from "@noble/ciphers/aes";
import { chacha20poly1305 } from "@noble/ciphers/chacha";
import { isAllZero } from "./bytes.js";
import { err } from "./errors.js";

export type AeadName = "aes-256-gcm" | "chacha20-poly1305";

export interface Aead {
  readonly name: AeadName;
  encrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array): Uint8Array;
  /** Returns plaintext, or null on authentication failure (wrong key/nonce). */
  decrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array): Uint8Array | null;
}

function requireNonce(nonce: Uint8Array, rejectZero: boolean): void {
  if (nonce.length !== 12) throw err("Encrypt", "nonce must be 12 bytes");
  if (rejectZero && isAllZero(nonce)) throw err("ZeroedNonce");
}

function makeAead(
  name: AeadName,
  build: (key: Uint8Array, nonce: Uint8Array) => { encrypt(p: Uint8Array): Uint8Array; decrypt(c: Uint8Array): Uint8Array },
): Aead {
  return {
    name,
    encrypt(key, nonce, plaintext) {
      requireNonce(nonce, true);
      if (key.length !== 32) throw err("Encrypt", "key must be 32 bytes");
      try {
        return build(key, nonce).encrypt(plaintext);
      } catch {
        throw err("Encrypt");
      }
    },
    decrypt(key, nonce, ciphertext) {
      requireNonce(nonce, false);
      if (key.length !== 32) return null;
      try {
        return build(key, nonce).decrypt(ciphertext);
      } catch {
        return null;
      }
    },
  };
}

export const AES_256_GCM: Aead = makeAead("aes-256-gcm", (key, nonce) => gcm(key, nonce));
export const CHACHA20_POLY1305: Aead = makeAead("chacha20-poly1305", (key, nonce) =>
  chacha20poly1305(key, nonce),
);

/**
 * Mirrors the crate's `encrypt_with_nonce`: rejects a zeroed nonce (ZeroedNonce)
 * and empty data (EmptyBytes) before invoking the AEAD. Exposed for the cipher
 * conformance vectors.
 */
export function encryptWithNonce(
  cipher: Aead,
  secret: Uint8Array,
  data: Uint8Array,
  nonce: Uint8Array,
): Uint8Array {
  if (isAllZero(nonce)) throw err("ZeroedNonce");
  if (data.length === 0) throw err("EmptyBytes");
  return cipher.encrypt(secret, nonce, data);
}
