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

/**
 * Strict ("fatal") UTF-8 decode — pure JS, no host `TextDecoder` dependency.
 * Hermes / older React Native runtimes don't reliably ship `TextDecoder` (and
 * the `{ fatal: true }` option is spottier still), so we decode by hand and
 * throw on any malformed sequence — matching `new TextDecoder("utf-8", { fatal:
 * true })` so callers can surface a Utf8 error exactly as before.
 */
export function decodeUtf8Strict(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  const n = bytes.length;
  while (i < n) {
    const b0 = bytes[i++] as number;
    let cp: number;
    if (b0 < 0x80) {
      cp = b0;
    } else if ((b0 & 0xe0) === 0xc0) {
      const b1 = bytes[i++];
      if (b1 === undefined || (b1 & 0xc0) !== 0x80) throw new RangeError("invalid utf-8");
      cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
      if (cp < 0x80) throw new RangeError("invalid utf-8"); // overlong
    } else if ((b0 & 0xf0) === 0xe0) {
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      if (
        b1 === undefined ||
        b2 === undefined ||
        (b1 & 0xc0) !== 0x80 ||
        (b2 & 0xc0) !== 0x80
      )
        throw new RangeError("invalid utf-8");
      cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
      if (cp < 0x800) throw new RangeError("invalid utf-8"); // overlong
      if (cp >= 0xd800 && cp <= 0xdfff) throw new RangeError("invalid utf-8"); // surrogate
    } else if ((b0 & 0xf8) === 0xf0) {
      const b1 = bytes[i++];
      const b2 = bytes[i++];
      const b3 = bytes[i++];
      if (
        b1 === undefined ||
        b2 === undefined ||
        b3 === undefined ||
        (b1 & 0xc0) !== 0x80 ||
        (b2 & 0xc0) !== 0x80 ||
        (b3 & 0xc0) !== 0x80
      )
        throw new RangeError("invalid utf-8");
      cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      if (cp < 0x10000 || cp > 0x10ffff) throw new RangeError("invalid utf-8"); // overlong / out of range
    } else {
      throw new RangeError("invalid utf-8"); // invalid lead byte
    }
    if (cp <= 0xffff) {
      out += String.fromCharCode(cp);
    } else {
      cp -= 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    }
  }
  return out;
}
