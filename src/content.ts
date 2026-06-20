/**
 * Content metadata that prefixes the plaintext: <CONTENT_METADATA><DATA>.
 *
 * The two wire versions encode this DIFFERENTLY:
 *  - v0.0.2 (length-prefix): first byte = LENGTH. 0=None, 1=reserved(error),
 *    2 => BIP (2-byte u16-BE number follows), N>2 => Proprietary (N bytes follow).
 *  - main/1.0.0 (type-byte): first byte = TYPE. 0x00 reserved(error),
 *    0x01 => BIP (NO length, exactly 2-byte u16-BE follows), 0x02 => Proprietary
 *    (VarInt length + data), 0x03..0x7F => unknown-but-skippable (VarInt+data),
 *    >=0x80 => stop parsing (error).
 */
import { concatBytes } from "./bytes.js";
import { err } from "./errors.js";
import { encodeVarInt, decodeVarInt } from "./varint.js";

export type Content =
  | { readonly type: "none" }
  | { readonly type: "bip"; readonly bip: number }
  | { readonly type: "proprietary"; readonly data: Uint8Array }
  | { readonly type: "unknown" };

export const Content = {
  none(): Content {
    return { type: "none" };
  },
  bip(n: number): Content {
    if (!Number.isInteger(n) || n < 0 || n > 0xffff) {
      throw err("ContentMetadata", "bip number must be a u16");
    }
    return { type: "bip", bip: n };
  },
  bip380: { type: "bip", bip: 380 } as Content,
  bip388: { type: "bip", bip: 388 } as Content,
  bip329: { type: "bip", bip: 329 } as Content,
  proprietary(data: Uint8Array): Content {
    return { type: "proprietary", data };
  },
  unknown(): Content {
    return { type: "unknown" };
  },
  /** Matches Rust `Content::is_known`: only BIP-typed content is "known". */
  isKnown(c: Content): boolean {
    return c.type === "bip";
  },
  eq(a: Content, b: Content): boolean {
    if (a.type !== b.type) return false;
    if (a.type === "bip" && b.type === "bip") return a.bip === b.bip;
    if (a.type === "proprietary" && b.type === "proprietary") {
      if (a.data.length !== b.data.length) return false;
      return a.data.every((x, i) => x === b.data[i]);
    }
    return true;
  },
};

function u16be(n: number): Uint8Array {
  return Uint8Array.of((n >>> 8) & 0xff, n & 0xff);
}

// ---------------------------------------------------------------------------
// v0.0.2 length-prefix scheme
// ---------------------------------------------------------------------------

export function encodeContentV002(c: Content): Uint8Array {
  switch (c.type) {
    case "none":
      return Uint8Array.of(0x00);
    case "bip":
      return concatBytes(Uint8Array.of(0x02), u16be(c.bip));
    case "proprietary": {
      const len = c.data.length;
      if (!(len > 2)) throw err("ContentMetadata", "proprietary data must be > 2 bytes");
      if (!(len < 0xff)) throw err("ContentMetadata", "proprietary data must be < 255 bytes");
      return concatBytes(Uint8Array.of(len), c.data);
    }
    case "unknown":
      throw err("ContentMetadata", "cannot encode Content::Unknown");
  }
}

export function parseContentV002(bytes: Uint8Array): [number, Content] {
  if (bytes.length === 0) throw err("ContentMetadataEmpty");
  const dataLen = bytes[0] as number;
  if (dataLen === 0) return [1, Content.none()];
  if (dataLen === 1) throw err("ContentMetadata");
  if (dataLen === 2) {
    if (bytes.length < 3) throw err("ContentMetadata");
    const bip = ((bytes[1] as number) << 8) | (bytes[2] as number);
    return [3, Content.bip(bip)];
  }
  // proprietary: clamp end to available bytes (matches Rust .min(bytes.len()))
  const end = Math.min(dataLen + 1, bytes.length);
  return [end, Content.proprietary(bytes.slice(1, end))];
}

// ---------------------------------------------------------------------------
// main/1.0.0 type-byte scheme
// ---------------------------------------------------------------------------

const CONTENT_RESERVED = 0x00;
const CONTENT_BIP = 0x01;
const CONTENT_PROPRIETARY = 0x02;
const CONTENT_UPGRADE = 0x80;

export function encodeContentMain(c: Content): Uint8Array {
  switch (c.type) {
    case "none":
      throw err("ContentMetadata", "cannot encode Content::None on the 1.0.0 path");
    case "unknown":
      throw err("ContentMetadata", "cannot encode Content::Unknown");
    case "bip":
      return concatBytes(Uint8Array.of(CONTENT_BIP), u16be(c.bip));
    case "proprietary":
      return concatBytes(
        Uint8Array.of(CONTENT_PROPRIETARY),
        encodeVarInt(c.data.length),
        c.data,
      );
  }
}

export function parseContentMain(bytes: Uint8Array): [number, Content] {
  if (bytes.length === 0) throw err("ContentMetadataEmpty");
  const t = bytes[0] as number;
  if (t === CONTENT_RESERVED) throw err("ContentReserved");
  if (t === CONTENT_BIP) {
    if (bytes.length < 3) throw err("ContentMetadata", "BIP content needs 2 bytes");
    const bip = ((bytes[1] as number) << 8) | (bytes[2] as number);
    return [3, Content.bip(bip)];
  }
  if (t < CONTENT_UPGRADE) {
    // Rust maps any varint failure here to ContentMetadata (`.ok_or(ContentMetadata)`).
    let dataLen: number;
    let size: number;
    try {
      ({ value: dataLen, size } = decodeVarInt(bytes, 1));
    } catch {
      throw err("ContentMetadata");
    }
    const start = 1 + size;
    const end = start + dataLen;
    if (end > bytes.length) throw err("ContentMetadata", "proprietary content truncated");
    if (t === CONTENT_PROPRIETARY) {
      return [end, Content.proprietary(bytes.slice(start, end))];
    }
    return [end, Content.unknown()];
  }
  // >= 0x80: upgrade signal, stop parsing.
  throw err("ContentMetadata", "unknown upgrade content type");
}
