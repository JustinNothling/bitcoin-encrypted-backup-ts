/**
 * A Profile captures everything that differs between the two wire formats:
 *  - "liana-0.0.2": AES-256-GCM, MAGIC "BEB", plain-sha256 tags, 33-byte keys,
 *    length-prefixed content. THE DEFAULT — interoperates with shipping Liana.
 *  - "beb-1.0.0":  ChaCha20-Poly1305, MAGIC "BIPXXX", BIP340 tags, 32-byte
 *    x-only keys, type-byte content. The unreleased upstream format (flagged).
 */
import { utf8ToBytes, equalBytes } from "./bytes.js";
import { err } from "./errors.js";
import { type Aead, AES_256_GCM, CHACHA20_POLY1305 } from "./aead.js";
import { plainTaggedHash, bip340TaggedHash } from "./hash.js";
import { NUMS_COMPRESSED, NUMS_XONLY, toXonly } from "./secp.js";
import {
  type Content,
  encodeContentV002,
  parseContentV002,
  encodeContentMain,
  parseContentMain,
} from "./content.js";

export type ProfileName = "liana-0.0.2" | "beb-1.0.0";

export interface Profile {
  readonly name: ProfileName;
  readonly magic: Uint8Array;
  readonly versionByte: number;
  readonly encryptionByte: number;
  readonly cipher: Aead;
  readonly decryptionTag: string;
  readonly individualTag: string;
  taggedHash(tag: string, msg: Uint8Array): Uint8Array;
  /** 33-byte compressed -> the bytes used for hashing & sorting keys. */
  keyBytes(compressed33: Uint8Array): Uint8Array;
  /** NUMS filter predicate over a 33-byte compressed key. */
  isNums(compressed33: Uint8Array): boolean;
  encodeContent(c: Content): Uint8Array;
  parseContent(bytes: Uint8Array): [number, Content];
  /** Whether a version byte is accepted by parse_version. */
  isValidVersionByte(b: number): boolean;
  /** Throws (EncryptionReserved) for a reserved encryption byte; else no-op. */
  validateEncryptionByte(b: number): void;
  /** Whether parse_encrypted_payload rejects an all-zero nonce on decode. */
  rejectZeroNonceOnDecode: boolean;
}

const MAGIC_BEB = utf8ToBytes("BEB");
const MAGIC_BIPXXX = utf8ToBytes("BIPXXX");

export const PROFILE_V002: Profile = {
  name: "liana-0.0.2",
  magic: MAGIC_BEB,
  versionByte: 0x01,
  encryptionByte: 0x01, // Encryption::AesGcm256
  cipher: AES_256_GCM,
  decryptionTag: "BEB_BACKUP_DECRYPTION_SECRET",
  individualTag: "BEB_BACKUP_INDIVIDUAL_SECRET",
  taggedHash: plainTaggedHash,
  keyBytes: (c) => c, // 33-byte compressed, used as-is
  isNums: (c) => equalBytes(c, NUMS_COMPRESSED),
  encodeContent: encodeContentV002,
  parseContent: parseContentV002,
  isValidVersionByte: (b) => b === 0x00 || b === 0x01, // parse rejects > V1
  validateEncryptionByte: () => {}, // v0.0.2 does not validate the byte
  rejectZeroNonceOnDecode: false, // v0.0.2 accepts a zeroed nonce on decode
};

export const PROFILE_MAIN: Profile = {
  name: "beb-1.0.0",
  magic: MAGIC_BIPXXX,
  versionByte: 0x01,
  encryptionByte: 0x01, // Encryption::ChaCha20Poly1305
  cipher: CHACHA20_POLY1305,
  decryptionTag: "BIPXXX_DECRYPTION_SECRET",
  individualTag: "BIPXXX_INDIVIDUAL_SECRET",
  taggedHash: bip340TaggedHash,
  keyBytes: (c) => toXonly(c), // 32-byte x-only
  isNums: (c) => equalBytes(toXonly(c), NUMS_XONLY),
  encodeContent: encodeContentMain,
  parseContent: parseContentMain,
  isValidVersionByte: (b) => b === 0x01, // parse rejects V0 and > V1
  validateEncryptionByte: (b) => {
    if (b === 0x00) throw err("EncryptionReserved");
  },
  rejectZeroNonceOnDecode: true, // main rejects a zeroed nonce in parse_encrypted_payload
};

export function profileByName(name: ProfileName): Profile {
  return name === "beb-1.0.0" ? PROFILE_MAIN : PROFILE_V002;
}
