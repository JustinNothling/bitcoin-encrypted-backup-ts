/**
 * BIP32 derivation paths. A path is a list of unsigned 32-bit child numbers
 * with the hardened bit (0x80000000) already set. Encoding is identical across
 * both wire versions: <count:u8> then per-path <depth:u8> + depth × u32-BE.
 * Ordering/dedup follows BTreeSet<DerivationPath> (lexicographic over children,
 * compared as unsigned u32; a shorter path sorts before a longer one that
 * extends it).
 */
import { err } from "./errors.js";

export const HARDENED_BIT = 0x80000000;

/** A derivation path: an array of u32 child numbers (hardened bit set in-band). */
export type DerivationPath = number[];

/** Accepted input forms for a path in the public API. */
export type DerivationPathLike = DerivationPath | string;

/** Parse "48'/1'/0'/2'" / "0/1h/2/3h" / "m/0" / "" → number[] of u32 children. */
export function parseDerivationPath(input: DerivationPathLike): DerivationPath {
  if (Array.isArray(input)) {
    return input.map((c) => {
      if (!Number.isInteger(c) || c < 0 || c > 0xffffffff) {
        throw err("DerivPathLength", `invalid child number ${c}`);
      }
      return c >>> 0;
    });
  }
  let s = input.trim();
  if (s === "" || s === "m" || s === "M") return [];
  if (s.startsWith("m/") || s.startsWith("M/")) s = s.slice(2);
  if (s === "") return [];
  return s.split("/").map((part) => {
    const m = /^(\d+)(['hH])?$/.exec(part);
    if (!m) throw err("DerivPathLength", `invalid path component "${part}"`);
    const idx = Number(m[1]);
    if (!Number.isInteger(idx) || idx >= HARDENED_BIT) {
      throw err("DerivPathLength", `child index out of range "${part}"`);
    }
    const hardened = m[2] !== undefined;
    return hardened ? (idx + HARDENED_BIT) >>> 0 : idx >>> 0;
  });
}

/** Lexicographic comparison over unsigned u32 children (BTreeSet ordering). */
export function compareDerivationPaths(a: DerivationPath, b: DerivationPath): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ai = (a[i] as number) >>> 0;
    const bi = (b[i] as number) >>> 0;
    if (ai !== bi) return ai < bi ? -1 : 1;
  }
  if (a.length === b.length) return 0;
  return a.length < b.length ? -1 : 1;
}

/** Dedup + sort a list of paths (BTreeSet<DerivationPath>). */
export function dedupSortPaths(paths: DerivationPath[]): DerivationPath[] {
  const sorted = [...paths].sort(compareDerivationPaths);
  const out: DerivationPath[] = [];
  for (const p of sorted) {
    const last = out[out.length - 1];
    if (last === undefined || compareDerivationPaths(last, p) !== 0) out.push(p);
  }
  return out;
}

/** Render a path back to the canonical "48'/1'/0'/2'" string (hardened => '). */
export function formatDerivationPath(path: DerivationPath): string {
  return path
    .map((c) => {
      const u = c >>> 0;
      return u >= HARDENED_BIT ? `${u - HARDENED_BIT}'` : `${u}`;
    })
    .join("/");
}
