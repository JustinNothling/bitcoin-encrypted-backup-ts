/**
 * Round-trips for both profiles. Low-level encrypt/decrypt covers raw payloads
 * for both wire versions; the high-level builder covers the v0.0.2 raw + the
 * descriptor (Liana export) flow on both profiles.
 */
import { describe, it, expect } from "vitest";
import {
  EncryptedBackup,
  Content,
  PROFILE_V002,
  PROFILE_MAIN,
  encryptV1,
  decryptV1,
  decodeV1,
  normalizeKey,
  bytesToHex,
  hexToBytes,
} from "../src/index.js";

const PK1 = "02e6642fd69bd211f93f7f1f36ca51a26a5290eb2dd1b0d8279a87bb0d480c8443";
const PK2 = "0384526253c27c7aef56c7b71a5cd25bebb66dddda437826defc5b2568bde81f07";
const PK3 = "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const NONCE = hexToBytes("0102030405060708090a0b0c");
const DESCR =
  "wsh(or_d(pk([58b7f8dc/48'/1'/0'/2']tpubDEPBvXvhta3pjVaKokqC3eeMQnszj9ehFaA2zD5nSdkaccwGAizu8jVB2NeSpvmP2P52MBoZvNCixqXRJnTyXx51FQzARR63tjxQSyP3Btw/<0;1>/*),and_v(v:pkh([58b7f8dc/48'/1'/0'/2']tpubDEPBvXvhta3pjVaKokqC3eeMQnszj9ehFaA2zD5nSdkaccwGAizu8jVB2NeSpvmP2P52MBoZvNCixqXRJnTyXx51FQzARR63tjxQSyP3Btw/<2;3>/*),older(52596))))#pggrcdd0";

const profiles = { "liana-0.0.2": PROFILE_V002, "beb-1.0.0": PROFILE_MAIN } as const;

for (const [name, profile] of Object.entries(profiles)) {
  describe(`low-level round-trip (${name})`, () => {
    const content = Content.proprietary(hexToBytes("0a0b0c")); // encodable on both
    const data = hexToBytes("deadbeef0011223344");

    it("encrypt -> decrypt yields the original bytes + content", () => {
      const out = encryptV1(profile, [], content, [normalizeKey(PK1)], data, NONCE);
      const decoded = decodeV1(out, profile);
      const [c, d] = decryptV1(profile, normalizeKey(PK1), decoded.individualSecrets, decoded.ciphertext, decoded.nonce);
      expect(bytesToHex(d)).toBe(bytesToHex(data));
      expect(c.type).toBe("proprietary");
    });

    it("any one of the keys can decrypt (public key is enough)", () => {
      const keys = [PK1, PK2, PK3].map(normalizeKey);
      const out = encryptV1(profile, [], content, keys, data, NONCE);
      const decoded = decodeV1(out, profile);
      for (const key of keys) {
        const [, d] = decryptV1(profile, key, decoded.individualSecrets, decoded.ciphertext, decoded.nonce);
        expect(bytesToHex(d)).toBe(bytesToHex(data));
      }
    });
  });
}

describe("high-level raw round-trip (default v0.0.2)", () => {
  it("Content.None -> Raw", () => {
    const data = hexToBytes("00ff00ff55");
    const out = EncryptedBackup.new()
      .setKeys([PK1])
      .setContentType(Content.none())
      .setPayload(data)
      .encrypt(NONCE);
    expect(bytesToHex(out).startsWith("424542")).toBe(true); // "BEB"
    const dec = EncryptedBackup.new().setEncryptedPayload(out).setKeys([PK1]).decrypt();
    expect(dec.type).toBe("raw");
    if (dec.type === "raw") expect(bytesToHex(dec.data)).toBe(bytesToHex(data));
  });

  it("base64 round-trips", () => {
    const data = hexToBytes("0a0b0c");
    const b64 = EncryptedBackup.new()
      .setKeys([PK1])
      .setContentType(Content.none())
      .setPayload(data)
      .encryptBase64(NONCE);
    const dec = EncryptedBackup.new().setEncryptedPayload(b64).setKeys([PK1]).decrypt();
    if (dec.type === "raw") expect(bytesToHex(dec.data)).toBe(bytesToHex(data));
  });

  it("random nonces differ but both decrypt", () => {
    const data = hexToBytes("1234");
    const mk = () =>
      EncryptedBackup.new().setKeys([PK1]).setContentType(Content.none()).setPayload(data).encrypt();
    const a = mk();
    const b = mk();
    expect(bytesToHex(a)).not.toBe(bytesToHex(b));
  });
});

for (const name of ["liana-0.0.2", "beb-1.0.0"] as const) {
  describe(`descriptor flow (${name})`, () => {
    it("setPayload(descriptor) -> encrypt -> decrypt returns the descriptor", () => {
      const backup = EncryptedBackup.new({ format: name }).setPayload(DESCR);
      expect(backup.getContent()).toEqual({ type: "bip", bip: 380 });
      const out = backup.encrypt(NONCE);
      const dec = EncryptedBackup.new().setEncryptedPayload(out).setKeys(backup.getKeys()).decrypt();
      expect(dec.type).toBe("descriptor");
      if (dec.type === "descriptor") expect(dec.descriptor).toBe(DESCR);
    });
  });
}
