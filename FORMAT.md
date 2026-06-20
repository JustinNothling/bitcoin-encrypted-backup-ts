# `.bed` wire format

This document captures the exact bytes this library reads and writes, and the
decision about which upstream revision the format is pinned to.

## Which version ships? (the `0.0.2`-vs-`main` decision)

The Rust crate `bitcoin-encrypted-backup` has **two materially different wire
formats**, and the brief's description matched the *unreleased* one. We verified
what actually ships:

- Liana's `Cargo.toml` declares `encrypted_backup = { version = "=0.0.2", … }`.
- Liana's **`Cargo.lock`** resolves it from **crates.io**:
  `bitcoin-encrypted-backup 0.0.2`, checksum
  `f4e7cfd72b4e1eac651e2908660e90e65b729052bfd5d4004395a402c3e655cc`
  (git tag `v0.0.2` == commit `cd7ee382bf5ca0798d4f81697e2f9efb5e32fe40`).
- That release's dependency closure includes **`aes-gcm`** and **`num_enum`** —
  i.e. it encrypts with **AES-256-GCM**, not ChaCha20-Poly1305.
- Liana writes the raw `encrypt()` output straight to the `.bed` file
  (`file.write_all(&bytes)` in `liana-gui/src/export.rs`); there is no base64.

The crate's `main` branch (declaring `version = "1.0.0"`) is a different format:
ChaCha20-Poly1305, MAGIC `"BIPXXX"`, BIP340 tagged hashes, 32-byte x-only keys,
a type-byte content scheme. **A file written in that format does not decrypt in
the Liana shipping today.**

**Decision:** the **default profile is `liana-0.0.2`** (AES-256-GCM) so that
`.bed` files round-trip with the shipping Liana. The `main`/1.0.0 ChaCha20 format
is implemented behind the **`beb-1.0.0`** profile flag for forward-compatibility.
Both have full conformance suites; the 0.0.2 golden vectors are generated from
the exact crates.io artifact via the Rust harness (it ships no JSON vectors).

| | **`liana-0.0.2`** (default) | **`beb-1.0.0`** (flag) |
|---|---|---|
| Cipher | AES-256-GCM | ChaCha20-Poly1305 |
| MAGIC | `"BEB"` (3 bytes) | `"BIPXXX"` (6 bytes) |
| Tagged hash | plain `SHA256(tag‖msg)` | BIP340 `SHA256(SHA256(tag)‖SHA256(tag)‖msg)` |
| Decryption tag | `BEB_BACKUP_DECRYPTION_SECRET` | `BIPXXX_DECRYPTION_SECRET` |
| Individual tag | `BEB_BACKUP_INDIVIDUAL_SECRET` | `BIPXXX_INDIVIDUAL_SECRET` |
| Key bytes (hashed/sorted) | 33-byte compressed | 32-byte x-only |
| Content metadata | length-prefix | type-byte |
| `parse_version` accepts | `0x00`, `0x01` | `0x01` only (rejects V0) |
| `parse_encryption` | accepts any byte | rejects `0x00` |
| ENCRYPTION byte written | `0x01` (AesGcm256) | `0x01` (ChaCha20Poly1305) |

## Container (both versions)

```
<MAGIC><VERSION><DERIVATION_PATHS><INDIVIDUAL_SECRETS><ENCRYPTION><ENCRYPTED_PAYLOAD>
```

- **MAGIC** — ASCII, `"BEB"` (0.0.2) or `"BIPXXX"` (1.0.0).
- **VERSION** — 1 byte. Always `0x01` on the wire (V1).
- **DERIVATION_PATHS** — `<count:u8>` then, per path, `<depth:u8>` followed by
  `depth × u32` child numbers, **big-endian**, hardened bit (`0x80000000`)
  in-band. Encoded set is de-duplicated and sorted (BTreeSet<DerivationPath>,
  lexicographic over children compared as unsigned u32).
- **INDIVIDUAL_SECRETS** — `<count:u8>` then `count × 32` bytes,
  de-duplicated and sorted ascending (BTreeSet<[u8;32]>). Empty is an error;
  `> 255` is an error.
- **ENCRYPTION** — 1 byte (`0x01`).
- **ENCRYPTED_PAYLOAD** — `<nonce:12><len:VarInt><ciphertext>`. `len` is a Bitcoin
  **consensus VarInt** (CompactSize, minimal-encoded), not LEB128/protobuf. The
  ciphertext includes the 16-byte AEAD tag. Trailing bytes after the ciphertext
  are tolerated on decode.

## Plaintext (before AEAD)

```
<CONTENT_METADATA><DATA>
```

### Content metadata — `liana-0.0.2` (length-prefix)

First byte is a LENGTH:
- `0x00` → `None`
- `0x01` → reserved (parse error)
- `0x02` → BIP: a 2-byte big-endian u16 BIP number follows (`02 01 7c` = BIP380)
- `N > 2` → Proprietary: `N` opaque bytes follow

### Content metadata — `beb-1.0.0` (type-byte)

First byte is a TYPE:
- `0x00` → reserved (parse error)
- `0x01` → BIP: **no length**, exactly a 2-byte big-endian u16 follows
  (`01 01 7c` = BIP380)
- `0x02` → Proprietary: `<VarInt length><opaque data>`
- `0x03..0x7F` → unknown-but-skippable: `<VarInt length><data>` (parsed as Unknown)
- `>= 0x80` → upgrade signal: stop parsing (error)

## Key derivation

Keys are secp256k1 public keys. Before use the BIP341 NUMS point
(`0250929b…03ac0`) is dropped, the set is de-duplicated, then mapped to the
profile's key bytes (33-byte compressed for 0.0.2, 32-byte x-only for 1.0.0) and
**sorted ascending**.

```
decryption_secret   = tagged_hash(DECRYPTION_TAG, concat(sorted_key_bytes))      // 32 bytes
individual_secret(k)= decryption_secret XOR tagged_hash(INDIVIDUAL_TAG, key_bytes(k))
```

- `tagged_hash` is plain `SHA256(tag_ascii ‖ msg)` for 0.0.2 and the BIP340
  double-tagged hash for 1.0.0.
- The AEAD key is `decryption_secret` (32 bytes) used directly.
- The nonce is 12 random bytes from a CSPRNG. **An all-zero nonce is rejected on
  encrypt** (Error::ZeroedNonce) on both profiles (the 1.0.0 path also rejects
  empty data with Error::EmptyBytes).
- Any holder of one of the descriptor's public keys recovers `decryption_secret`
  as `tagged_hash(INDIVIDUAL_TAG, my_key) XOR stored_individual_secret_i`; no
  private keys or ECDH are involved.

## Descriptor → keys + paths

`dpk_to_pk` uses the pubkey **embedded** in each key expression (an xpub's
account-level pubkey — no BIP32 child derivation; a single key as-is; an x-only
key lifted with even parity). `dpk_to_deriv_path` uses the **origin** path (the
`[fingerprint/a/b/c]` prefix), not the `/<0;1>/*` multipath suffix. NUMS keys are
filtered; keys and paths are de-duplicated and sorted.

## Pinned revisions

- Default format: crates.io `bitcoin-encrypted-backup` **0.0.2**
  (git `cd7ee382bf5ca0798d4f81697e2f9efb5e32fe40`).
- Flagged format: upstream `main` at `17b69b7` (declares 1.0.0; unreleased).
