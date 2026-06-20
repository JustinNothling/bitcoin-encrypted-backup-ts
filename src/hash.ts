/**
 * Hashing. Two "tagged" schemes:
 *  - v0.0.2 uses a PLAIN sha256(tag_ascii || msg) — NOT BIP340.
 *  - main/1.0.0 uses the BIP340 tagged hash sha256(sha256(tag)||sha256(tag)||msg).
 */
import { sha256 as nobleSha256 } from "@noble/hashes/sha2";
import { concatBytes, utf8ToBytes } from "./bytes.js";

export function sha256(...parts: Uint8Array[]): Uint8Array {
  return nobleSha256(parts.length === 1 ? (parts[0] as Uint8Array) : concatBytes(...parts));
}

/** v0.0.2: SHA256(tag_ascii_bytes || msg). The tag is fed in as raw ASCII. */
export function plainTaggedHash(tag: string, msg: Uint8Array): Uint8Array {
  return sha256(utf8ToBytes(tag), msg);
}

/** BIP340 (main/1.0.0): SHA256(SHA256(tag) || SHA256(tag) || msg). */
export function bip340TaggedHash(tag: string, msg: Uint8Array): Uint8Array {
  const tagHash = sha256(utf8ToBytes(tag));
  return sha256(tagHash, tagHash, msg);
}
