/**
 * Bitcoin consensus VarInt (a.k.a. CompactSize) — NOT protobuf/LEB128.
 *   n < 0xFD            -> 1 byte
 *   n <= 0xFFFF         -> 0xFD + u16 LE
 *   n <= 0xFFFFFFFF     -> 0xFE + u32 LE
 *   else               -> 0xFF + u64 LE
 * Decoding enforces minimal (canonical) encoding, matching rust-bitcoin's
 * `Decodable for VarInt` (which errors with NonMinimalVarInt otherwise).
 */
import { err } from "./errors.js";

export function encodeVarInt(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0) {
    throw err("VarInt", "value must be a non-negative integer");
  }
  if (value < 0xfd) {
    return Uint8Array.of(value);
  }
  if (value <= 0xffff) {
    return Uint8Array.of(0xfd, value & 0xff, (value >>> 8) & 0xff);
  }
  if (value <= 0xffffffff) {
    return Uint8Array.of(
      0xfe,
      value & 0xff,
      (value >>> 8) & 0xff,
      (value >>> 16) & 0xff,
      (value >>> 24) & 0xff,
    );
  }
  // u64 LE via BigInt to stay exact above 2^32.
  const out = new Uint8Array(9);
  out[0] = 0xff;
  let v = BigInt(value);
  for (let i = 1; i <= 8; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export interface VarIntDecoded {
  value: number;
  size: number;
}

/** Decode a VarInt at `start`; returns the value and total bytes consumed. */
export function decodeVarInt(bytes: Uint8Array, start = 0): VarIntDecoded {
  if (start >= bytes.length) throw err("VarInt", "out of bounds");
  const first = bytes[start] as number;
  if (first < 0xfd) return { value: first, size: 1 };

  const need = first === 0xfd ? 2 : first === 0xfe ? 4 : 8;
  if (start + 1 + need > bytes.length) throw err("VarInt", "truncated");

  let v = 0n;
  for (let i = 0; i < need; i++) {
    v |= BigInt(bytes[start + 1 + i] as number) << BigInt(8 * i);
  }

  // Enforce minimal encoding (canonical).
  const min = first === 0xfd ? 0xfdn : first === 0xfe ? 0x10000n : 0x100000000n;
  if (v < min) throw err("VarInt", "non-minimal encoding");

  // Known, safe deviation from rust-bitcoin (which yields a full u64): we reject
  // values above 2^53-1 as VarInt rather than letting them flow to a Corrupted
  // bounds-check. Both reject the input; only the error code differs. Real
  // payloads never approach this (encrypt caps data at u32::MAX).
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw err("VarInt", "value exceeds MAX_SAFE_INTEGER");
  }
  return { value: Number(v), size: 1 + need };
}
