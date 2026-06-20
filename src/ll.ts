/**
 * Low-level wire encoding/decoding — the byte-exact port of the crate's `ll.rs`.
 * Container layout (both versions):
 *   <MAGIC><VERSION><DERIVATION_PATHS><INDIVIDUAL_SECRETS><ENCRYPTION><ENCRYPTED_PAYLOAD>
 * Plaintext (before AEAD): <CONTENT_METADATA><DATA>
 *
 * The offset/bounds helpers replicate the Rust semantics exactly (including the
 * "must have a following byte" quirk of increment_offset) so that the set of
 * inputs we accept/reject matches the reference implementation.
 */
import { concatBytes, equalBytes } from "./bytes.js";
import { err } from "./errors.js";
import { encodeVarInt, decodeVarInt } from "./varint.js";
import { type Content } from "./content.js";
import { type Profile } from "./profile.js";
import { dedupSortCompressed } from "./secp.js";
import {
  type DerivationPath,
  dedupSortPaths,
} from "./derivation.js";

// ---------------------------------------------------------------------------
// CSPRNG nonce (browser / Node 19+ / Tauri all expose globalThis.crypto)
// ---------------------------------------------------------------------------
export function randomNonce(): Uint8Array {
  const g = globalThis as { crypto?: { getRandomValues?: (a: Uint8Array) => Uint8Array } };
  if (!g.crypto?.getRandomValues) {
    throw err("Encrypt", "no secure RNG available (globalThis.crypto missing)");
  }
  const out = new Uint8Array(12);
  g.crypto.getRandomValues(out);
  return out;
}

// ---------------------------------------------------------------------------
// Offset / bounds helpers (exact Rust semantics)
// ---------------------------------------------------------------------------
export function checkOffset(offset: number, bytes: Uint8Array): void {
  if (bytes.length <= offset) throw err("Corrupted");
}

export function checkOffsetLookahead(offset: number, bytes: Uint8Array, lookahead: number): void {
  // Rust: offset.checked_add(lookahead)?.checked_sub(1)? — underflow only when
  // offset + lookahead == 0.
  const sum = offset + lookahead;
  if (sum === 0) throw err("Increment");
  if (bytes.length <= sum - 1) throw err("Corrupted");
}

export function initOffset(bytes: Uint8Array, value: number): number {
  checkOffset(value, bytes);
  return value;
}

export function incrementOffset(bytes: Uint8Array, offset: number, incr: number): number {
  checkOffset(offset + incr, bytes);
  return offset + incr;
}

// ---------------------------------------------------------------------------
// xor / key derivation
// ---------------------------------------------------------------------------
export function xor32(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = (a[i] as number) ^ (b[i] as number);
  return out;
}

/** decryption_secret = taggedHash(tag, k1 || k2 || ... ) over the sorted keys. */
export function decryptionSecret(profile: Profile, rawKeys: Uint8Array[]): Uint8Array {
  return profile.taggedHash(profile.decryptionTag, concatBytes(...rawKeys));
}

/** individual_secret(k) = decryption_secret XOR taggedHash(indTag, k). */
export function individualSecretFor(
  profile: Profile,
  secret: Uint8Array,
  keyBytes: Uint8Array,
): Uint8Array {
  return xor32(secret, profile.taggedHash(profile.individualTag, keyBytes));
}

// ---------------------------------------------------------------------------
// Field encoders
// ---------------------------------------------------------------------------
/** <count:u8> then per path <depth:u8> + depth × u32-BE. No dedup/sort here. */
export function encodeDerivationPaths(paths: DerivationPath[]): Uint8Array {
  if (paths.length > 0xff) throw err("DerivPathLength");
  const parts: number[] = [paths.length];
  for (const path of paths) {
    if (path.length > 0xff) throw err("DerivPathLength");
    parts.push(path.length);
    for (const c of path) {
      const u = c >>> 0;
      parts.push((u >>> 24) & 0xff, (u >>> 16) & 0xff, (u >>> 8) & 0xff, u & 0xff);
    }
  }
  return Uint8Array.from(parts);
}

/** <count:u8> then count × 32 bytes; deduped + sorted (BTreeSet<[u8;32]>). */
export function encodeIndividualSecrets(secrets: Uint8Array[]): Uint8Array {
  const deduped = dedupSort32(secrets);
  if (deduped.length > 0xff) throw err("IndividualSecretsLength");
  if (deduped.length === 0) throw err("IndividualSecretsEmpty");
  return concatBytes(Uint8Array.of(deduped.length), ...deduped);
}

function dedupSort32(items: Uint8Array[]): Uint8Array[] {
  const sorted = [...items].sort(cmp);
  const out: Uint8Array[] = [];
  for (const s of sorted) {
    const last = out[out.length - 1];
    if (last === undefined || cmp(last, s) !== 0) out.push(s);
  }
  return out;
  function cmp(a: Uint8Array, b: Uint8Array): number {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) {
      const ai = a[i] as number;
      const bi = b[i] as number;
      if (ai !== bi) return ai < bi ? -1 : 1;
    }
    return a.length - b.length;
  }
}

/** <nonce:12><len:VarInt><ciphertext>. */
export function encodeEncryptedPayload(nonce: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  if (ciphertext.length === 0) throw err("CypherTextEmpty");
  return concatBytes(nonce, encodeVarInt(ciphertext.length), ciphertext);
}

export function encodeV1(
  profile: Profile,
  version: number,
  derivationPaths: Uint8Array,
  individualSecrets: Uint8Array,
  encryption: number,
  encryptedPayload: Uint8Array,
): Uint8Array {
  return concatBytes(
    profile.magic,
    Uint8Array.of(version),
    derivationPaths,
    individualSecrets,
    Uint8Array.of(encryption),
    encryptedPayload,
  );
}

// ---------------------------------------------------------------------------
// Field parsers (operate on a subslice, return [bytesConsumed, value])
// ---------------------------------------------------------------------------
export function parseMagic(bytes: Uint8Array, profile: Profile): number {
  const magic = profile.magic;
  if (bytes.length < magic.length || !equalBytes(bytes.subarray(0, magic.length), magic)) {
    throw err("Magic");
  }
  return magic.length;
}

export function parseVersion(bytes: Uint8Array, profile: Profile): [number, number] {
  if (bytes.length === 0) throw err("Version");
  const v = bytes[0] as number;
  if (!profile.isValidVersionByte(v)) throw err("Version");
  return [1, v];
}

export function parseEncryption(bytes: Uint8Array, profile: Profile): [number, number] {
  if (bytes.length === 0) throw err("Encryption");
  const e = bytes[0] as number;
  profile.validateEncryptionByte(e);
  return [1, e];
}

export function parseDerivationPaths(bytes: Uint8Array): [number, DerivationPath[]] {
  let offset: number;
  try {
    offset = initOffset(bytes, 0);
  } catch {
    throw err("DerivPathEmpty");
  }
  const collected: DerivationPath[] = [];
  const count = bytes[0] as number;
  if (count !== 0) {
    offset = incrementOffset(bytes, offset, 1);
    for (let i = 0; i < count; i++) {
      checkOffset(offset, bytes);
      const childCount = bytes[offset] as number;
      if (childCount === 0) throw err("DerivPathEmpty");
      const childs: number[] = [];
      offset += 1;
      for (let j = 0; j < childCount; j++) {
        checkOffsetLookahead(offset, bytes, 4);
        const child =
          ((bytes[offset] as number) << 24) |
          ((bytes[offset + 1] as number) << 16) |
          ((bytes[offset + 2] as number) << 8) |
          (bytes[offset + 3] as number);
        childs.push(child >>> 0);
        offset += 4;
      }
      collected.push(childs);
    }
  } else {
    offset += 1;
  }
  return [offset, dedupSortPaths(collected)];
}

export function parseIndividualSecrets(bytes: Uint8Array): [number, Uint8Array[]] {
  if (bytes.length === 0) throw err("EmptyBytes");
  const count = bytes[0] as number;
  if (count < 1) throw err("IndividualSecretsEmpty");
  let offset = initOffset(bytes, 1);
  const collected: Uint8Array[] = [];
  for (let i = 0; i < count; i++) {
    checkOffsetLookahead(offset, bytes, 32);
    collected.push(bytes.slice(offset, offset + 32));
    offset += 32;
  }
  return [offset, dedupSort32(collected)];
}

export function parseEncryptedPayload(
  bytes: Uint8Array,
  rejectZeroNonce = false,
): [Uint8Array, Uint8Array] {
  let offset = initOffset(bytes, 0);
  checkOffsetLookahead(offset, bytes, 12);
  const nonce = bytes.slice(offset, offset + 12);
  // main rejects a zeroed nonce here; v0.0.2 does not (profile-gated).
  if (rejectZeroNonce && nonce.every((b) => b === 0)) throw err("ZeroedNonce");
  offset = incrementOffset(bytes, offset, 12);
  const { value: dataLen, size } = decodeVarInt(bytes, offset);
  offset = incrementOffset(bytes, offset, size);
  checkOffsetLookahead(offset, bytes, dataLen);
  const ciphertext = bytes.slice(offset, offset + dataLen);
  return [nonce, ciphertext];
}

// ---------------------------------------------------------------------------
// Container decoders
// ---------------------------------------------------------------------------
export function decodeVersion(bytes: Uint8Array, profile: Profile): number {
  const offset = initOffset(bytes, parseMagic(bytes, profile));
  const [, version] = parseVersion(bytes.subarray(offset), profile);
  return version;
}

export function decodeDerivationPaths(bytes: Uint8Array, profile: Profile): DerivationPath[] {
  let offset = initOffset(bytes, parseMagic(bytes, profile));
  const [incr] = parseVersion(bytes.subarray(offset), profile);
  offset = incrementOffset(bytes, offset, incr);
  const [, paths] = parseDerivationPaths(bytes.subarray(offset));
  return paths;
}

export interface DecodedV1 {
  derivationPaths: DerivationPath[];
  individualSecrets: Uint8Array[];
  encryptionByte: number;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
}

export function decodeV1(bytes: Uint8Array, profile: Profile): DecodedV1 {
  let offset = initOffset(bytes, parseMagic(bytes, profile));
  const [vIncr] = parseVersion(bytes.subarray(offset), profile);
  offset = incrementOffset(bytes, offset, vIncr);
  const [dpIncr, derivationPaths] = parseDerivationPaths(bytes.subarray(offset));
  offset = incrementOffset(bytes, offset, dpIncr);
  const [isIncr, individualSecrets] = parseIndividualSecrets(bytes.subarray(offset));
  offset = incrementOffset(bytes, offset, isIncr);
  const [eIncr, encryptionByte] = parseEncryption(bytes.subarray(offset), profile);
  offset = incrementOffset(bytes, offset, eIncr);
  const [nonce, ciphertext] = parseEncryptedPayload(
    bytes.subarray(offset),
    profile.rejectZeroNonceOnDecode,
  );
  return { derivationPaths, individualSecrets, encryptionByte, nonce, ciphertext };
}

// ---------------------------------------------------------------------------
// High-level encrypt / decrypt
// ---------------------------------------------------------------------------
/**
 * Drop NUMS, dedup by compressed bytes, map to per-profile key bytes (33-byte
 * compressed for 0.0.2, 32-byte x-only for 1.0.0), then sort. This is the exact
 * order the decryption secret is hashed over. Shared by encryptV1 and the
 * encryption_secret conformance vectors. Returns [] for an empty/all-NUMS set.
 */
export function prepareRawKeys(profile: Profile, keysCompressed: Uint8Array[]): Uint8Array[] {
  const filtered = keysCompressed.filter((k) => !profile.isNums(k));
  const deduped = dedupSortCompressed(filtered);
  return deduped.map((k) => profile.keyBytes(k)).sort(cmpBytes);
}

export function encryptV1(
  profile: Profile,
  derivationPaths: DerivationPath[],
  content: Content,
  keysCompressed: Uint8Array[],
  data: Uint8Array,
  nonce?: Uint8Array,
): Uint8Array {
  const rawKeys = prepareRawKeys(profile, keysCompressed);
  if (rawKeys.length === 0 || rawKeys.length > 0xff) throw err("KeyCount");

  const paths = dedupSortPaths(derivationPaths);
  if (paths.length > 0xff) throw err("DerivPathCount");

  if (data.length > 0xffffffff) throw err("DataLength");
  if (data.length === 0) throw err("DataLength");

  const contentMeta = profile.encodeContent(content);
  if (contentMeta.length === 0) throw err("ContentMetadata");

  const secret = decryptionSecret(profile, rawKeys);
  const indSecrets = rawKeys.map((k) => individualSecretFor(profile, secret, k));

  const encodedSecrets = encodeIndividualSecrets(indSecrets);
  const encodedPaths = encodeDerivationPaths(paths);

  const payload = concatBytes(contentMeta, data);
  const usedNonce = nonce ?? randomNonce();
  const ciphertext = profile.cipher.encrypt(secret, usedNonce, payload);
  const encryptedPayload = encodeEncryptedPayload(usedNonce, ciphertext);

  return encodeV1(
    profile,
    profile.versionByte,
    encodedPaths,
    encodedSecrets,
    profile.encryptionByte,
    encryptedPayload,
  );
}

export function decryptV1(
  profile: Profile,
  keyCompressed: Uint8Array,
  individualSecrets: Uint8Array[],
  ciphertext: Uint8Array,
  nonce: Uint8Array,
): [Content, Uint8Array] {
  const kb = profile.keyBytes(keyCompressed);
  const si = profile.taggedHash(profile.individualTag, kb);
  for (const ci of individualSecrets) {
    const secret = xor32(si, ci);
    const out = profile.cipher.decrypt(secret, nonce, ciphertext);
    if (out !== null) {
      // Mirror init_offset(&out,0) + increment_offset(&out,0,incr): there must
      // be at least one data byte after the content metadata.
      checkOffset(0, out);
      const [incr, content] = profile.parseContent(out);
      checkOffset(incr, out);
      return [content, out.slice(incr)];
    }
  }
  throw err("WrongKey");
}

function cmpBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const ai = a[i] as number;
    const bi = b[i] as number;
    if (ai !== bi) return ai < bi ? -1 : 1;
  }
  return a.length - b.length;
}
