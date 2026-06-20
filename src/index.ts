/**
 * bitcoin-encrypted-backup — wire-compatible TypeScript port of the Liana .bed
 * format. Default profile "liana-0.0.2" (AES-256-GCM, MAGIC "BEB") interoperates
 * byte-for-byte with the shipping Liana; profile "beb-1.0.0" implements the
 * unreleased ChaCha20-Poly1305 upstream format behind a flag.
 *
 * See FORMAT.md for the exact bytes and the 0.0.2-vs-main pinning decision.
 */
export {
  EncryptedBackup,
  Version,
  Encryption,
  isEncryptionDefined,
  isVersionValid,
  normalizeKey,
  detectProfile,
  type Decrypted,
  type PublicKeyLike,
  type EncryptedBackupOptions,
} from "./backup.js";

export { Content } from "./content.js";
export type { ProfileName } from "./profile.js";
export { PROFILE_V002, PROFILE_MAIN, profileByName } from "./profile.js";

export {
  type DerivationPath,
  type DerivationPathLike,
  parseDerivationPath,
  formatDerivationPath,
  HARDENED_BIT,
} from "./derivation.js";

export { extractDescriptorKeys, bip341Nums } from "./descriptor.js";

export { BebError, type BebErrorCode } from "./errors.js";

export { bytesToHex, hexToBytes } from "./bytes.js";

// Low-level primitives, exposed for advanced use & conformance testing.
export {
  decryptionSecret,
  individualSecretFor,
  xor32,
  encodeDerivationPaths,
  encodeIndividualSecrets,
  encodeEncryptedPayload,
  encodeV1,
  decodeV1,
  decodeVersion,
  decodeDerivationPaths,
  parseDerivationPaths,
  parseIndividualSecrets,
  parseEncryptedPayload,
  encryptV1,
  decryptV1,
  prepareRawKeys,
  randomNonce,
} from "./ll.js";

export {
  type Aead,
  AES_256_GCM,
  CHACHA20_POLY1305,
  encryptWithNonce,
} from "./aead.js";

export { encodeVarInt, decodeVarInt } from "./varint.js";
export { plainTaggedHash, bip340TaggedHash, sha256 } from "./hash.js";
export {
  NUMS_COMPRESSED,
  NUMS_XONLY,
  toCompressed,
  toXonly,
  xonlyToCompressedEven,
} from "./secp.js";
