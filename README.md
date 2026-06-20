# bitcoin-encrypted-backup (TypeScript)

A wire-compatible TypeScript port of the Liana **`.bed`** encrypted-backup format
(`bitcoin-encrypted-backup`). A `.bed` produced by Liana decrypts with this
library, and a `.bed` produced by this library decrypts in Liana — verified
byte-for-byte against the exact Rust crate Liana links (see
[FORMAT.md](./FORMAT.md)).

- **Pure JS** — no native addons, no WASM. Runs in **Node, the browser, and the
  Tauri webview**. Dual ESM/CJS, fully typed.
- Crypto via the audited [`@noble`](https://github.com/paulmillr/noble-hashes)
  stack (`@noble/ciphers`, `@noble/hashes`, `@noble/curves`) and `@scure/base`.

## Pinned format

The default profile is **`liana-0.0.2`** — **AES-256-GCM**, MAGIC `"BEB"` — which
is what the **shipping Liana** actually reads and writes (crates.io
`bitcoin-encrypted-backup` **0.0.2**, checksum `f4e7…55cc`, git
`cd7ee382bf5ca0798d4f81697e2f9efb5e32fe40`). The crate's unreleased `main`
(ChaCha20-Poly1305, MAGIC `"BIPXXX"`, declared `1.0.0`) is implemented behind the
**`beb-1.0.0`** profile flag. See [FORMAT.md](./FORMAT.md) for the full decision
and byte layouts.

## Install

```sh
npm install bitcoin-encrypted-backup
```

## Usage

### Encrypt a descriptor (the Liana export flow)

```ts
import { EncryptedBackup } from "bitcoin-encrypted-backup";

const descriptor =
  "wsh(or_d(pk([58b7f8dc/48'/1'/0'/2']tpub.../<0;1>/*),and_v(v:pkh([58b7f8dc/48'/1'/0'/2']tpub.../<2;3>/*),older(52596))))#pggrcdd0";

// Keys + origin paths are extracted from the descriptor automatically.
const bed = EncryptedBackup.new()        // default profile: liana-0.0.2 (AES-256-GCM)
  .setPayload(descriptor)
  .encrypt();                            // random CSPRNG nonce

// `bed` is the exact bytes to write to a .bed file.
```

### Decrypt

Any holder of one of the descriptor's **public** keys can decrypt (no private
keys needed — the symmetry comes from a XOR-of-tagged-hashes scheme).

```ts
import { EncryptedBackup } from "bitcoin-encrypted-backup";

const result = EncryptedBackup.new()
  .setEncryptedPayload(bed)              // accepts bytes, hex, or base64
  .setKeys(["03ebd252ca0877aae09b9d058219682775aa3cbcd049c12f07832f2cf6a3b51708"])
  .decrypt();

if (result.type === "descriptor") console.log(result.descriptor);
else console.log(result.data);          // { type: "raw", data: Uint8Array }
```

The profile is auto-detected from the file's MAGIC, so you do not need to know
in advance whether a `.bed` is AES-GCM or ChaCha20.

### Raw bytes, explicit nonce, base64, and the 1.0.0 profile

```ts
import { EncryptedBackup, Content } from "bitcoin-encrypted-backup";

const bed = EncryptedBackup.new()
  .setKeys([pubkeyHexOrBytes])
  .setContentType(Content.none())
  .setPayload(new Uint8Array([1, 2, 3]))
  .encrypt(nonce12 /* optional fixed 12-byte nonce */);

const b64 = EncryptedBackup.new().setKeys([pk]).setContentType(Content.none())
  .setPayload(data).encryptBase64();

// Opt into the unreleased ChaCha20-Poly1305 / "BIPXXX" format:
const future = EncryptedBackup.new({ format: "beb-1.0.0" }).setPayload(descriptor).encrypt();
```

`PublicKeyLike` accepts a `Uint8Array` or hex `string` (33-byte compressed,
65-byte uncompressed, or 32-byte x-only — x-only is lifted with even parity).
A `DerivationPath` is a `number[]` of u32 child numbers (hardened bit in-band) or
a `string` like `"48'/1'/0'/2'"`.

## API

`EncryptedBackup` mirrors the Rust builder: `new`, `setKeys`,
`setDerivationPaths`, `setContentType`, `setVersion`, `setEncryption`,
`setPayload`, `encrypt`/`encryptBase64`, `setEncryptedPayload`, `decrypt`,
`extract`, and the `get*` accessors. Low-level primitives (`encryptV1`,
`decryptV1`, `decodeV1`, `encodeDerivationPaths`, `decryptionSecret`, …),
descriptor extraction (`extractDescriptorKeys`), and both `Profile`s are also
exported for advanced use and conformance testing.

## Development

```sh
npm install
npm run build          # dual ESM/CJS + .d.ts via tsup
npm test               # vitest: ported vector suites + round-trips + negatives

# Regenerate the 0.0.2 golden vectors from the EXACT pinned crate, and run the
# cross-impl (JS-encrypt -> Rust-decrypt) check. Requires a Rust toolchain.
( cd rust-harness/beb002 && cargo run -- gen )
node rust-harness/gen_js_cases.mjs
```

### Test coverage

- **Upstream `main` vectors** (`test_vectors/*.json`): `derivation_path`,
  `individual_secrets`, `encryption_secret`, `chacha20poly1305_encryption`,
  `content_type`, `keys_types`, `encrypted_backup` — asserted to exact hex.
- **0.0.2 golden vectors** generated from the pinned crates.io crate
  (AES-GCM derivation, cipher, full container, descriptor export flow).
- **Cross-impl**: JS-encrypted `.bed` decrypts in the real Rust crate, and the
  Rust-generated golden bytes decrypt in JS.
- **Negatives**: wrong key, zeroed nonce, empty keys/secrets, truncated buffer,
  bad MAGIC, unknown version byte, reserved encryption byte.

## Faithfulness notes / known limitations

The port is byte-exact for the wire format. A few intentional deviations, none of
which affect real Liana files:

- **Zero nonce** is rejected on **encrypt** for both profiles (the brief mandates
  it; the 0.0.2 crate does not, but a zero nonce only occurs if you pass one
  explicitly). On **decode**, the 1.0.0 profile rejects a zeroed nonce and 0.0.2
  does not — matching each upstream revision.
- **Descriptor validation on decrypt:** a BIP380 payload is returned as a raw
  descriptor string without re-parsing it through a miniscript engine (this is a
  pure-JS port). The Rust crate additionally validates the syntax. Real Liana
  `.bed` files always contain a valid descriptor, so this only differs on
  deliberately malformed payloads.
- **VarInt range:** decoding supports lengths up to `2^53 - 1` (a length above
  that is rejected as a `VarInt` error rather than flowing to a `Corrupted`
  bounds error). `encrypt` caps payloads at `u32::MAX`, so valid files never
  approach this.

## Credits

This is a TypeScript port. The original `bitcoin-encrypted-backup` design and
Rust implementation are the work of **pythcoiner**
([pythcoiner/bitcoin-encrypted-backup](https://github.com/pythcoiner/bitcoin-encrypted-backup)),
created for and used by **Liana**
([pythcoiner/liana](https://github.com/pythcoiner/liana)). All credit for the
original conceptualisation and implementation goes to them; this repository only
re-implements that format in TypeScript for wire compatibility.

## License

MIT — see [LICENSE](./LICENSE). The original crate is MIT © 2024 pythcoiner.
