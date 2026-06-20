/**
 * v0.0.2 content metadata (length-prefix scheme). Expected bytes mirror the
 * crate's own ll.rs tests `test_serialize_content` / `test_parse_content`.
 */
import { describe, it, expect } from "vitest";
import { PROFILE_V002, Content, bytesToHex, hexToBytes } from "../src/index.js";

const enc = (c: Content) => bytesToHex(PROFILE_V002.encodeContent(c));
const parse = (h: string) => PROFILE_V002.parseContent(hexToBytes(h));

describe("v0.0.2 content encode", () => {
  it("None => 00", () => expect(enc(Content.none())).toBe("00"));
  it("Bip380 => 02017c", () => expect(enc(Content.bip380)).toBe("02017c"));
  it("BIP(380) => 02017c", () => expect(enc(Content.bip(380))).toBe("02017c"));
  it("Bip388 => 020184", () => expect(enc(Content.bip388)).toBe("020184"));
  it("Bip329 => 020149", () => expect(enc(Content.bip329)).toBe("020149"));
  it("BIP(0) => 020000", () => expect(enc(Content.bip(0))).toBe("020000"));
  it("BIP(65535) => 02ffff", () => expect(enc(Content.bip(0xffff))).toBe("02ffff"));
  it("Proprietary([0,0,0]) => 03000000", () =>
    expect(enc(Content.proprietary(hexToBytes("000000")))).toBe("03000000"));
  it("Unknown cannot be encoded", () => expect(() => enc(Content.unknown())).toThrow());
});

describe("v0.0.2 content parse", () => {
  it("00 => None", () => {
    const [n, c] = parse("00");
    expect(n).toBe(1);
    expect(c).toEqual({ type: "none" });
  });
  it("len==1 is reserved/error", () => expect(() => parse("0100")).toThrow());
  it("02017c => Bip380", () => {
    const [n, c] = parse("02017c");
    expect(n).toBe(3);
    expect(c).toEqual({ type: "bip", bip: 380 });
  });
  it("020184 => Bip388", () => expect(parse("020184")[1]).toEqual({ type: "bip", bip: 388 }));
  it("020149 => Bip329", () => expect(parse("020149")[1]).toEqual({ type: "bip", bip: 329 }));
  it("02ffff => BIP(65535)", () => expect(parse("02ffff")[1]).toEqual({ type: "bip", bip: 0xffff }));
  it("020000 => BIP(0)", () => expect(parse("020000")[1]).toEqual({ type: "bip", bip: 0 }));
  it("03000000 => Proprietary([0,0,0])", () => {
    const [n, c] = parse("03000000");
    expect(n).toBe(4);
    expect(c.type).toBe("proprietary");
    if (c.type === "proprietary") expect(bytesToHex(c.data)).toBe("000000");
  });
  it("empty => error", () => expect(() => parse("")).toThrow());
  it("len==2 with insufficient bytes => error", () => expect(() => parse("0201")).toThrow());
});
