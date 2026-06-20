/**
 * Error codes mirror the Rust crate's `ll::Error` and `lib::Error` variants so
 * that callers (and the conformance tests) can assert the exact failure mode.
 * A few codes (ZeroedNonce, EncryptionReserved, ContentReserved) exist only on
 * the `main`/1.0.0 path; ZeroedNonce is additionally enforced on the 0.0.2 path
 * as a safety guard (the brief mandates rejecting an all-zero nonce on encrypt).
 */
export type BebErrorCode =
  // ll::Error
  | "KeyCount"
  | "DerivPathCount"
  | "DerivPathLength"
  | "DerivPathEmpty"
  | "DataLength"
  | "Encrypt"
  | "Decrypt"
  | "Corrupted"
  | "Version"
  | "Magic"
  | "VarInt"
  | "WrongKey"
  | "IndividualSecretsEmpty"
  | "IndividualSecretsLength"
  | "CypherTextEmpty"
  | "CypherTextLength"
  | "ContentMetadata"
  | "Encryption"
  | "OffsetOverflow"
  | "EmptyBytes"
  | "Increment"
  | "ContentMetadataEmpty"
  | "ZeroedNonce"
  | "EncryptionReserved"
  | "ContentReserved"
  // lib::Error
  | "Utf8"
  | "Descriptor"
  | "NotImplemented"
  | "UnknownContent"
  | "EncryptionUndefined"
  | "InvalidVersion"
  | "WrongPayload"
  | "UnknownVersion"
  | "NoKey"
  | "DescriptorHasNoKeys";

export class BebError extends Error {
  readonly code: BebErrorCode;
  constructor(code: BebErrorCode, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "BebError";
    this.code = code;
  }
}

export function err(code: BebErrorCode, message?: string): BebError {
  return new BebError(code, message);
}
