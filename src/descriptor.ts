/**
 * Descriptor -> { keys, derivation_paths } extraction, ported from the crate's
 * `descriptor.rs`. Matches rust-miniscript's behaviour for the bits this format
 * relies on:
 *   - dpk_to_pk: the pubkey used is the one EMBEDDED in the key expression
 *     (an xpub's account-level pubkey — NO BIP32 child derivation; a single
 *     key as-is; an x-only key lifted with even parity). Always 33-byte
 *     compressed here; per-profile we later take x-only for the 1.0.0 path.
 *   - dpk_to_deriv_path: the ORIGIN path (the `[fp/a/b/c]` prefix), NOT the
 *     `/<0;1>/*` multipath suffix.
 *   - NUMS (BIP341 unspendable internal key) is filtered out.
 *   - keys and paths are de-duplicated and sorted (BTreeSet semantics).
 *
 * We extract manually rather than depend on a JS miniscript engine, because all
 * we need are the embedded pubkeys and origin paths — which is exactly what the
 * Rust does, and is easy to make byte-identical (verified against the crate's
 * keys_types.json vectors and the cross-impl harness).
 */
import { base58check } from "@scure/base";
import { sha256 } from "@noble/hashes/sha2";
import { hexToBytes, equalBytes } from "./bytes.js";
import { err } from "./errors.js";
import { NUMS_COMPRESSED, toCompressed, xonlyToCompressedEven, dedupSortCompressed } from "./secp.js";
import {
  type DerivationPath,
  parseDerivationPath,
  dedupSortPaths,
} from "./derivation.js";

const b58c = base58check(sha256);

const ORIGIN = String.raw`(?:\[[0-9a-fA-F]{8}(?:\/[0-9]+['hH]?)*\])`;
const XPUB = String.raw`(?:[xyztuvXYZTUV]pub[1-9A-HJ-NP-Za-km-z]{20,})`;
const UNCOMPRESSED = String.raw`(?:04[0-9a-fA-F]{128})`;
const COMPRESSED = String.raw`(?:0[23][0-9a-fA-F]{64})`;
const XONLY = String.raw`(?:[0-9a-fA-F]{64})`;
const SUFFIX = String.raw`(?:\/(?:<\d+(?:;\d+)*>|\*h?|\d+['hH]?))*`;
const KEYBODY = `(?:${XPUB}|${UNCOMPRESSED}|${COMPRESSED}|${XONLY})`;
const KEY_RE = new RegExp(`(${ORIGIN})?(${KEYBODY})(${SUFFIX})`, "g");

export interface DescriptorKeys {
  /** 33-byte compressed pubkeys, NUMS-filtered, de-duped + sorted. */
  keys: Uint8Array[];
  /** Origin derivation paths, de-duped + sorted. */
  paths: DerivationPath[];
}

function keyBodyToCompressed(body: string): Uint8Array {
  // base58 xpub/tpub: take the embedded 33-byte pubkey (bytes 45..78).
  if (/^[xyztuvXYZTUV]pub/.test(body)) {
    const decoded = b58c.decode(body);
    if (decoded.length !== 78) throw err("Descriptor", "invalid extended key length");
    return toCompressed(decoded.slice(45, 78));
  }
  // hex forms
  if (/^[0-9a-fA-F]+$/.test(body)) {
    if (body.length === 64) return xonlyToCompressedEven(hexToBytes(body)); // x-only, even parity
    return toCompressed(hexToBytes(body)); // 33B compressed or 65B uncompressed
  }
  throw err("Descriptor", `unrecognised key body: ${body}`);
}

function originToPath(origin: string | undefined): DerivationPath | undefined {
  if (!origin) return undefined;
  const inner = origin.slice(1, -1); // strip [ ]
  const slash = inner.indexOf("/");
  if (slash === -1) return []; // just a fingerprint -> empty origin path
  return parseDerivationPath(inner.slice(slash + 1));
}

/** True when a 64-hex key body is actually a hashlock preimage, not a key. */
function isHashlockContext(descriptor: string, matchIndex: number): boolean {
  const before = descriptor.slice(Math.max(0, matchIndex - 8), matchIndex);
  return /sha256\($/.test(before) || /hash256\($/.test(before);
}

/**
 * NUMS filter predicate over a 33-byte compressed key. The default matches
 * v0.0.2's `descr_to_dpks` (full-compressed comparison, even-parity only). The
 * 1.0.0 path compares x-only (drops both parities) — pass profile.isNums.
 */
export type NumsPredicate = (compressed: Uint8Array) => boolean;
const defaultIsNums: NumsPredicate = (c) => equalBytes(c, NUMS_COMPRESSED);

/**
 * Extract de-duplicated, sorted compressed keys and origin paths from a
 * descriptor string. Throws DescriptorHasNoKeys if nothing remains after the
 * NUMS filter (mirrors `descr_to_dpks`).
 */
export function extractDescriptorKeys(
  descriptor: string,
  isNums: NumsPredicate = defaultIsNums,
): DescriptorKeys {
  const rawKeys: Uint8Array[] = [];
  const rawPaths: DerivationPath[] = [];

  KEY_RE.lastIndex = 0;
  for (let m = KEY_RE.exec(descriptor); m !== null; m = KEY_RE.exec(descriptor)) {
    const origin = m[1];
    const body = m[2] as string;
    // Skip 64-hex that is a hashlock preimage rather than an x-only key.
    if (!origin && body.length === 64 && /^[0-9a-fA-F]+$/.test(body) && isHashlockContext(descriptor, m.index)) {
      continue;
    }
    const compressed = keyBodyToCompressed(body);
    if (isNums(compressed)) continue; // drop NUMS (profile-specific parity rule)
    rawKeys.push(compressed);
    const path = originToPath(origin);
    if (path !== undefined) rawPaths.push(path);
  }

  if (rawKeys.length === 0) throw err("DescriptorHasNoKeys");
  return {
    keys: dedupSortCompressed(rawKeys),
    paths: dedupSortPaths(rawPaths),
  };
}

/** Exposed for parity with the Rust API / tests. */
export function bip341Nums(): Uint8Array {
  return NUMS_COMPRESSED;
}
