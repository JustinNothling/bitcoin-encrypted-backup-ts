/**
 * Negative cases: wrong key, zeroed nonce, empty keys, truncation, and bad
 * version/encryption/magic bytes. Error codes mirror the Rust crate.
 */
import { describe, it, expect } from "vitest";
import {
  EncryptedBackup,
  Content,
  BebError,
  decodeV1,
  encodeIndividualSecrets,
  PROFILE_V002,
  PROFILE_MAIN,
  hexToBytes,
} from "../src/index.js";

const PK1 = "02e6642fd69bd211f93f7f1f36ca51a26a5290eb2dd1b0d8279a87bb0d480c8443";
const PK2 = "0384526253c27c7aef56c7b71a5cd25bebb66dddda437826defc5b2568bde81f07";
const NONCE = hexToBytes("0102030405060708090a0b0c");

function code(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    if (e instanceof BebError) return e.code;
    return `non-beb:${(e as Error).message}`;
  }
  return "no-throw";
}

function makeFile(): Uint8Array {
  return EncryptedBackup.new()
    .setKeys([PK1])
    .setContentType(Content.none())
    .setPayload(hexToBytes("00112233"))
    .encrypt(NONCE);
}

describe("negative cases", () => {
  it("wrong key => WrongKey", () => {
    const out = makeFile();
    expect(code(() => EncryptedBackup.new().setEncryptedPayload(out).setKeys([PK2]).decrypt())).toBe(
      "WrongKey",
    );
  });

  it("zeroed nonce on encrypt => ZeroedNonce", () => {
    expect(
      code(() =>
        EncryptedBackup.new()
          .setKeys([PK1])
          .setContentType(Content.none())
          .setPayload(hexToBytes("00"))
          .encrypt(new Uint8Array(12)),
      ),
    ).toBe("ZeroedNonce");
  });

  it("no keys on encrypt => KeyCount", () => {
    expect(
      code(() =>
        EncryptedBackup.new().setContentType(Content.none()).setPayload(hexToBytes("00")).encrypt(NONCE),
      ),
    ).toBe("KeyCount");
  });

  it("no keys on decrypt => NoKey", () => {
    const out = makeFile();
    expect(code(() => EncryptedBackup.new().setEncryptedPayload(out).decrypt())).toBe("NoKey");
  });

  it("empty payload => DataLength", () => {
    expect(
      code(() =>
        EncryptedBackup.new()
          .setKeys([PK1])
          .setContentType(Content.none())
          .setPayload(new Uint8Array(0))
          .encrypt(NONCE),
      ),
    ).toBe("DataLength");
  });

  it("unknown content => UnknownContent", () => {
    expect(
      code(() => EncryptedBackup.new().setKeys([PK1]).setPayload(hexToBytes("00")).encrypt(NONCE)),
    ).toBe("UnknownContent");
  });

  it("empty individual secrets => IndividualSecretsEmpty", () => {
    expect(code(() => encodeIndividualSecrets([]))).toBe("IndividualSecretsEmpty");
  });

  it("truncated buffer => throws", () => {
    const out = makeFile();
    const truncated = out.slice(0, out.length - 5);
    expect(() => decodeV1(truncated, PROFILE_V002)).toThrow();
  });

  it("bad magic => Magic", () => {
    const out = makeFile();
    const corrupt = out.slice();
    corrupt[0] = 0x58; // 'X' instead of 'B'
    expect(code(() => EncryptedBackup.new().setEncryptedPayload(corrupt).setKeys([PK1]).decrypt())).toBe(
      "Magic",
    );
  });

  it("unknown version byte => Version", () => {
    const out = makeFile(); // "BEB" + version
    const corrupt = out.slice();
    corrupt[3] = 0x02; // version 2 is rejected by v0.0.2 parse_version (> max)
    expect(() => decodeV1(corrupt, PROFILE_V002)).toThrow();
  });

  it("main rejects version 0x00", () => {
    // craft a minimal "BIPXXX" header with version 0
    const head = new Uint8Array([0x42, 0x49, 0x50, 0x58, 0x58, 0x58, 0x00, 0x00]);
    expect(code(() => decodeV1(head, PROFILE_MAIN))).toBe("Version");
  });

  it("main rejects reserved encryption byte 0x00", () => {
    // BIPXXX, version 1, 0 paths, 1 individual secret (32 zero bytes), enc=0x00
    const bytes = new Uint8Array([
      0x42, 0x49, 0x50, 0x58, 0x58, 0x58, // BIPXXX
      0x01, // version 1
      0x00, // 0 derivation paths
      0x01, ...new Array(32).fill(0), // 1 individual secret
      0x00, // ENCRYPTION reserved
      0xff, // at least one trailing byte so increment_offset passes
    ]);
    expect(code(() => decodeV1(bytes, PROFILE_MAIN))).toBe("EncryptionReserved");
  });
});
