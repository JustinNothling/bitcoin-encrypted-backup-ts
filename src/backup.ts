/**
 * High-level builder, a faithful port of the Rust `EncryptedBackup` in lib.rs.
 *
 * Profiles: the default is "liana-0.0.2" (AES-256-GCM, MAGIC "BEB") — the format
 * the shipping Liana reads and writes. Pass { format: "beb-1.0.0" } for the
 * unreleased ChaCha20-Poly1305 upstream format. On decrypt the profile is
 * auto-detected from the MAGIC so any .bed can be read regardless of config.
 */
import { base64 } from "@scure/base";
import { asBytes, utf8ToBytes, hexToBytes } from "./bytes.js";
import { err } from "./errors.js";
import { type Content } from "./content.js";
import {
  type Profile,
  type ProfileName,
  PROFILE_V002,
  PROFILE_MAIN,
  profileByName,
} from "./profile.js";
import {
  type DerivationPath,
  type DerivationPathLike,
  parseDerivationPath,
} from "./derivation.js";
import { toCompressed, xonlyToCompressedEven } from "./secp.js";
import { decodeV1, decryptV1, encryptV1 } from "./ll.js";
import { extractDescriptorKeys } from "./descriptor.js";

// --- enums mirroring the Rust ones (byte values are the wire encoding) -------
export const Version = { V0: 0x00, V1: 0x01, Unknown: 0xff } as const;
export type Version = (typeof Version)[keyof typeof Version];

/** Both AES-256-GCM (0.0.2) and ChaCha20-Poly1305 (1.0.0) use byte 0x01. */
export const Encryption = {
  Undefined: 0x00,
  AesGcm256: 0x01,
  ChaCha20Poly1305: 0x01,
  Unknown: 0xff,
} as const;
export type Encryption = number;

export function isEncryptionDefined(e: number): boolean {
  return e === 0x01;
}
export function isVersionValid(v: number): boolean {
  return v === Version.V0 || v === Version.V1;
}

export type PublicKeyLike = Uint8Array | string;

export type Decrypted =
  | { readonly type: "descriptor"; readonly descriptor: string }
  | { readonly type: "raw"; readonly data: Uint8Array };

interface PayloadNone {
  kind: "none";
}
interface PayloadEncrypt {
  kind: "encrypt";
  payload: Uint8Array;
}
interface PayloadDecrypt {
  kind: "decrypt";
  ciphertext: Uint8Array;
  individualSecrets: Uint8Array[];
  nonce: Uint8Array;
}
type Payload = PayloadNone | PayloadEncrypt | PayloadDecrypt;

export interface EncryptedBackupOptions {
  /** Wire format. Defaults to "liana-0.0.2" (what shipping Liana uses). */
  format?: ProfileName;
}

/** Normalise a public key input to 33-byte compressed. */
export function normalizeKey(input: PublicKeyLike): Uint8Array {
  const bytes = asBytes(input);
  if (bytes.length === 32) return xonlyToCompressedEven(bytes);
  return toCompressed(bytes);
}

export class EncryptedBackup {
  private profile: Profile;
  private version: number = Version.V0;
  private content: Content = { type: "unknown" };
  private encryption: number = Encryption.AesGcm256; // 0x01, "defined"
  private derivationPaths: DerivationPath[] = [];
  private keys: Uint8Array[] = [];
  private payload: Payload = { kind: "none" };

  private constructor(profile: Profile) {
    this.profile = profile;
  }

  static new(opts: EncryptedBackupOptions = {}): EncryptedBackup {
    return new EncryptedBackup(profileByName(opts.format ?? "liana-0.0.2"));
  }

  // --- setters (chainable) ---------------------------------------------------
  setKeys(keys: PublicKeyLike[]): this {
    this.keys = keys.map(normalizeKey);
    return this;
  }

  setDerivationPaths(paths: DerivationPathLike[]): this {
    this.derivationPaths = paths.map(parseDerivationPath);
    return this;
  }

  setContentType(content: Content): this {
    this.content = content;
    return this;
  }

  setVersion(version: number): this {
    this.version = version;
    return this;
  }

  setEncryption(encryption: number): this {
    this.encryption = encryption;
    return this;
  }

  /**
   * Set the payload. A string is treated as a descriptor (content => BIP380,
   * keys + origin paths are appended). A Uint8Array is treated as opaque bytes
   * (content stays Unknown unless explicitly set) — mirrors ToPayload.
   */
  setPayload(payload: Uint8Array | string): this {
    if (typeof payload === "string") {
      const { keys, paths } = extractDescriptorKeys(payload, this.profile.isNums);
      this.payload = { kind: "encrypt", payload: utf8ToBytes(payload) };
      this.content = { type: "bip", bip: 380 };
      this.derivationPaths = [...this.derivationPaths, ...paths];
      this.keys = [...this.keys, ...keys];
    } else {
      this.payload = { kind: "encrypt", payload };
      // content_type() is Unknown for raw bytes -> not "known" -> content unchanged
    }
    return this;
  }

  // --- getters ---------------------------------------------------------------
  getKeys(): Uint8Array[] {
    return this.keys.map((k) => k.slice());
  }
  getDerivationPaths(): DerivationPath[] {
    return this.derivationPaths.map((p) => [...p]);
  }
  getContent(): Content {
    return this.content;
  }
  getVersion(): number {
    return this.version;
  }
  getEncryption(): number {
    return this.encryption;
  }
  getFormat(): ProfileName {
    return this.profile.name;
  }

  // --- encrypt ---------------------------------------------------------------
  encrypt(nonce?: Uint8Array): Uint8Array {
    if (this.content.type === "unknown") throw err("UnknownContent");
    if (!isEncryptionDefined(this.encryption)) throw err("EncryptionUndefined");
    if (!isVersionValid(this.version)) throw err("InvalidVersion");
    if (this.payload.kind !== "encrypt") throw err("WrongPayload");
    return encryptV1(
      this.profile,
      this.derivationPaths,
      this.content,
      this.keys,
      this.payload.payload,
      nonce,
    );
  }

  encryptBase64(nonce?: Uint8Array): string {
    return base64.encode(this.encrypt(nonce));
  }

  // --- decrypt ---------------------------------------------------------------
  setEncryptedPayload(input: Uint8Array | string): this {
    const bytes = this.coerceEncryptedInput(input);
    this.profile = detectProfile(bytes);
    const decoded = decodeV1(bytes, this.profile);
    this.derivationPaths = decoded.derivationPaths;
    this.encryption = decoded.encryptionByte;
    this.payload = {
      kind: "decrypt",
      ciphertext: decoded.ciphertext,
      individualSecrets: decoded.individualSecrets,
      nonce: decoded.nonce,
    };
    return this;
  }

  private coerceEncryptedInput(input: Uint8Array | string): Uint8Array {
    if (input instanceof Uint8Array) return input;
    // A string may be raw hex or base64 (the 1.0.0 base64 feature). Try magic.
    try {
      const asHex = hexToBytes(input);
      if (startsWithMagic(asHex)) return asHex;
    } catch {
      /* not hex */
    }
    try {
      const asB64 = base64.decode(input);
      if (startsWithMagic(asB64)) return asB64;
    } catch {
      /* not base64 */
    }
    throw err("Magic", "could not decode encrypted payload");
  }

  decrypt(): Decrypted {
    if (this.keys.length === 0) throw err("NoKey");
    if (this.version === Version.Unknown) throw err("UnknownVersion");
    if (this.payload.kind !== "decrypt") throw err("WrongPayload");
    const { ciphertext, individualSecrets, nonce } = this.payload;
    for (const key of this.keys) {
      try {
        const [content, data] = decryptV1(this.profile, key, individualSecrets, ciphertext, nonce);
        return EncryptedBackup.extract(content, data);
      } catch (e) {
        if (e instanceof Error && (e as { code?: string }).code === "WrongKey") continue;
        throw e;
      }
    }
    throw err("WrongKey");
  }

  static extract(content: Content, bytes: Uint8Array): Decrypted {
    switch (content.type) {
      case "none":
      case "unknown":
        return { type: "raw", data: bytes };
      case "bip":
        if (content.bip === 380) {
          let descriptor: string;
          try {
            descriptor = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
          } catch {
            throw err("Utf8");
          }
          // NOTE: the Rust crate additionally parses the descriptor with
          // rust-miniscript and errors (Error::Descriptor) on malformed syntax.
          // This pure-JS port returns the raw descriptor string without a full
          // miniscript engine; real Liana .bed files always contain a valid
          // descriptor, so this only differs on deliberately-malformed payloads.
          return { type: "descriptor", descriptor };
        }
        throw err("NotImplemented");
      case "proprietary":
        throw err("NotImplemented");
    }
  }
}

function startsWithMagic(bytes: Uint8Array): boolean {
  return matchesMagic(bytes, PROFILE_MAIN) || matchesMagic(bytes, PROFILE_V002);
}

function matchesMagic(bytes: Uint8Array, profile: Profile): boolean {
  const m = profile.magic;
  if (bytes.length < m.length) return false;
  for (let i = 0; i < m.length; i++) if (bytes[i] !== m[i]) return false;
  return true;
}

/** Auto-detect the wire profile from the leading MAGIC bytes. */
export function detectProfile(bytes: Uint8Array): Profile {
  if (matchesMagic(bytes, PROFILE_MAIN)) return PROFILE_MAIN; // "BIPXXX" (check longer first)
  if (matchesMagic(bytes, PROFILE_V002)) return PROFILE_V002; // "BEB"
  throw err("Magic");
}
