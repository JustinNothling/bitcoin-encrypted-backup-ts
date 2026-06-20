/**
 * Descriptor key/path extraction (manual port of descr_to_dpks +
 * dpks_to_derivation_keys_paths). The keys_types.json vectors (main_vectors)
 * cover per-key-type dpk_to_pk; here we cover whole descriptors, NUMS filtering,
 * de-dup and origin-path extraction.
 */
import { describe, it, expect } from "vitest";
import {
  extractDescriptorKeys,
  bip341Nums,
  NUMS_COMPRESSED,
  formatDerivationPath,
  bytesToHex,
  BebError,
} from "../src/index.js";

const DESCR =
  "wsh(or_d(pk([58b7f8dc/48'/1'/0'/2']tpubDEPBvXvhta3pjVaKokqC3eeMQnszj9ehFaA2zD5nSdkaccwGAizu8jVB2NeSpvmP2P52MBoZvNCixqXRJnTyXx51FQzARR63tjxQSyP3Btw/<0;1>/*),and_v(v:pkh([58b7f8dc/48'/1'/0'/2']tpubDEPBvXvhta3pjVaKokqC3eeMQnszj9ehFaA2zD5nSdkaccwGAizu8jVB2NeSpvmP2P52MBoZvNCixqXRJnTyXx51FQzARR63tjxQSyP3Btw/<2;3>/*),older(52596))))#pggrcdd0";

describe("extractDescriptorKeys", () => {
  it("descr_1: single deduped key + single origin path", () => {
    const { keys, paths } = extractDescriptorKeys(DESCR);
    // both multipath occurrences share the same xpub pubkey -> deduped to one
    expect(keys.length).toBe(1);
    expect(bytesToHex(keys[0] as Uint8Array)).toBe(
      "03ebd252ca0877aae09b9d058219682775aa3cbcd049c12f07832f2cf6a3b51708",
    );
    expect(paths.map(formatDerivationPath)).toEqual(["48'/1'/0'/2'"]);
  });

  it("filters BIP341 NUMS internal key (x-only) in a tr() descriptor", () => {
    const numsXonly = bytesToHex(NUMS_COMPRESSED).slice(2); // drop 02 prefix
    const real = "02e6642fd69bd211f93f7f1f36ca51a26a5290eb2dd1b0d8279a87bb0d480c8443";
    const d = `tr(${numsXonly},pk(${real}))`;
    const { keys } = extractDescriptorKeys(d);
    expect(keys.length).toBe(1);
    expect(bytesToHex(keys[0] as Uint8Array)).toBe(real);
  });

  it("throws DescriptorHasNoKeys when only NUMS is present", () => {
    const numsXonly = bytesToHex(NUMS_COMPRESSED).slice(2);
    let codeSeen = "";
    try {
      extractDescriptorKeys(`tr(${numsXonly})`);
    } catch (e) {
      codeSeen = e instanceof BebError ? e.code : "other";
    }
    expect(codeSeen).toBe("DescriptorHasNoKeys");
  });

  it("bip341Nums() returns the canonical NUMS compressed key", () => {
    expect(bytesToHex(bip341Nums())).toBe(
      "0250929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0",
    );
  });
});
