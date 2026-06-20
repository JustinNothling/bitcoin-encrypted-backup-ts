/**
 * secp256k1 public-key handling. All keys are normalised to 33-byte compressed
 * form on input (validating they are on-curve); per-profile we then either keep
 * the 33-byte compressed encoding (v0.0.2) or take the 32-byte x-only (main).
 */
import { secp256k1 } from "@noble/curves/secp256k1";
import { concatBytes, hexToBytes, compareBytes } from "./bytes.js";
import { err } from "./errors.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const Point: any = (secp256k1 as any).ProjectivePoint ?? (secp256k1 as any).Point;

/** BIP341 NUMS point (unspendable internal key), compressed encoding. */
export const NUMS_COMPRESSED = hexToBytes(
  "0250929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0",
);
/** NUMS x-only (the 32-byte x coordinate). */
export const NUMS_XONLY = NUMS_COMPRESSED.slice(1);

function pointToCompressed(p: { toRawBytes?: (c: boolean) => Uint8Array; toBytes?: (c: boolean) => Uint8Array }): Uint8Array {
  if (typeof p.toRawBytes === "function") return p.toRawBytes(true);
  if (typeof p.toBytes === "function") return p.toBytes(true);
  throw err("Descriptor", "unsupported @noble point API");
}

/** Parse a 33-byte compressed or 65-byte uncompressed key → 33-byte compressed. */
export function toCompressed(pub: Uint8Array): Uint8Array {
  try {
    return pointToCompressed(Point.fromHex(pub));
  } catch {
    throw err("Descriptor", "invalid secp256k1 public key");
  }
}

/** Lift a 32-byte x-only key with EVEN parity → 33-byte compressed (0x02 prefix). */
export function xonlyToCompressedEven(xonly: Uint8Array): Uint8Array {
  if (xonly.length !== 32) throw err("Descriptor", "x-only key must be 32 bytes");
  try {
    return pointToCompressed(Point.fromHex(concatBytes(Uint8Array.of(0x02), xonly)));
  } catch {
    throw err("Descriptor", "invalid x-only public key");
  }
}

/** 33-byte compressed → 32-byte x-only (drop the parity prefix byte). */
export function toXonly(compressed: Uint8Array): Uint8Array {
  if (compressed.length !== 33) throw err("Descriptor", "expected compressed key");
  return compressed.slice(1);
}

/** Deduplicate (by compressed bytes) and sort ascending — BTreeSet<PublicKey>. */
export function dedupSortCompressed(keys: Uint8Array[]): Uint8Array[] {
  const sorted = [...keys].sort(compareBytes);
  const out: Uint8Array[] = [];
  for (const k of sorted) {
    const last = out[out.length - 1];
    if (last === undefined || compareBytes(last, k) !== 0) out.push(k);
  }
  return out;
}
