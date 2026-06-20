/**
 * Profile-specific behaviours surfaced by the adversarial review and verified
 * against the real Rust source:
 *  - main rejects a zeroed nonce on DECODE; v0.0.2 does not.
 *  - main filters NUMS by x-only (drops both parities); v0.0.2 by full-compressed.
 *  - main parse_content maps varint failures to ContentMetadata.
 */
import { describe, it, expect } from "vitest";
import {
  decodeV1,
  PROFILE_V002,
  PROFILE_MAIN,
  extractDescriptorKeys,
  BebError,
  bytesToHex,
  NUMS_COMPRESSED,
} from "../src/index.js";

const ODD_NUMS = "03" + bytesToHex(NUMS_COMPRESSED).slice(2); // odd-parity NUMS (same x)
const REAL = "02e6642fd69bd211f93f7f1f36ca51a26a5290eb2dd1b0d8279a87bb0d480c8443";

function code(fn: () => unknown): string {
  try {
    fn();
    return "no-throw";
  } catch (e) {
    return e instanceof BebError ? e.code : `other:${(e as Error).message}`;
  }
}

// minimal container: <MAGIC><01><00 paths><01 + 32 zero secret><01 enc><12 zero nonce><01 len><1 ct>
function fileWithZeroNonce(magic: number[]): Uint8Array {
  return new Uint8Array([
    ...magic,
    0x01, // version
    0x00, // 0 derivation paths
    0x01, ...new Array(32).fill(0), // 1 individual secret
    0x01, // encryption
    ...new Array(12).fill(0), // zeroed nonce
    0x01, // varint length = 1
    0xaa, // 1 ciphertext byte
  ]);
}

describe("zeroed nonce on decode (profile-specific)", () => {
  it("main (BIPXXX) rejects with ZeroedNonce", () => {
    const f = fileWithZeroNonce([0x42, 0x49, 0x50, 0x58, 0x58, 0x58]);
    expect(code(() => decodeV1(f, PROFILE_MAIN))).toBe("ZeroedNonce");
  });
  it("v0.0.2 (BEB) accepts a zeroed nonce on decode", () => {
    const f = fileWithZeroNonce([0x42, 0x45, 0x42]);
    expect(code(() => decodeV1(f, PROFILE_V002))).toBe("no-throw");
  });
});

describe("NUMS parity filtering (profile-specific)", () => {
  const descr = `wsh(multi(1,${ODD_NUMS},${REAL}))`;
  it("main drops odd-parity NUMS (x-only match)", () => {
    const { keys } = extractDescriptorKeys(descr, PROFILE_MAIN.isNums);
    expect(keys.map(bytesToHex)).toEqual([REAL]);
  });
  it("v0.0.2 keeps odd-parity NUMS (full-compressed match only)", () => {
    const { keys } = extractDescriptorKeys(descr, PROFILE_V002.isNums);
    expect(keys.length).toBe(2);
    expect(keys.map(bytesToHex)).toContain(ODD_NUMS);
  });
});

describe("content varint error parity (main)", () => {
  it("proprietary type byte with no length => ContentMetadata", () => {
    expect(code(() => PROFILE_MAIN.parseContent(new Uint8Array([0x02])))).toBe("ContentMetadata");
  });
});
