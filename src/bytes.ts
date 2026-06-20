/**
 * Byte primitives shared across the library. Re-exports the audited @noble
 * helpers and adds the few extras we need (lexicographic comparison, a tiny
 * cursor for parsing). Everything here is pure JS — Node, browser, Tauri.
 */
import { bytesToHex, hexToBytes, concatBytes, utf8ToBytes } from "@noble/hashes/utils";

export { bytesToHex, hexToBytes, concatBytes, utf8ToBytes };

/** Constant-length byte equality (not constant-time; used for magic/NUMS). */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Lexicographic (unsigned) comparison of two byte slices: -1, 0, or 1. */
export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ai = a[i] as number;
    const bi = b[i] as number;
    if (ai !== bi) return ai < bi ? -1 : 1;
  }
  if (a.length === b.length) return 0;
  return a.length < b.length ? -1 : 1;
}

/** True if every byte is zero. Used to reject a zeroed AEAD nonce. */
export function isAllZero(a: Uint8Array): boolean {
  for (let i = 0; i < a.length; i++) if (a[i] !== 0) return false;
  return true;
}

/** Deduplicate + sort byte arrays ascending (BTreeSet<[u8; N]> semantics). */
export function sortDedupBytes(items: Uint8Array[]): Uint8Array[] {
  const sorted = [...items].sort(compareBytes);
  const out: Uint8Array[] = [];
  for (const item of sorted) {
    const last = out[out.length - 1];
    if (last === undefined || compareBytes(last, item) !== 0) out.push(item);
  }
  return out;
}

/** Coerce any accepted byte input into a Uint8Array (hex string or bytes). */
export function asBytes(input: Uint8Array | string): Uint8Array {
  return typeof input === "string" ? hexToBytes(input) : input;
}
