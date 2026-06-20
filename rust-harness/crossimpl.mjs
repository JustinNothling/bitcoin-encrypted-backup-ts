/**
 * Cross-implementation harness: JS encrypts .bed bytes, the EXACT pinned Rust
 * crate (=0.0.2) decrypts them. Asserts both cases and exits non-zero on
 * failure so it can gate CI. Requires `dist/` (run `npm run build`) and a Rust
 * toolchain. The reverse direction (Rust-encrypt -> JS-decrypt) is covered by
 * the v002 golden-vector vitest suite.
 */
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { EncryptedBackup, Content, bytesToHex } from "../dist/index.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const harnessDir = join(here, "beb002");

const DESCR =
  "wsh(or_d(pk([58b7f8dc/48'/1'/0'/2']tpubDEPBvXvhta3pjVaKokqC3eeMQnszj9ehFaA2zD5nSdkaccwGAizu8jVB2NeSpvmP2P52MBoZvNCixqXRJnTyXx51FQzARR63tjxQSyP3Btw/<0;1>/*),and_v(v:pkh([58b7f8dc/48'/1'/0'/2']tpubDEPBvXvhta3pjVaKokqC3eeMQnszj9ehFaA2zD5nSdkaccwGAizu8jVB2NeSpvmP2P52MBoZvNCixqXRJnTyXx51FQzARR63tjxQSyP3Btw/<2;3>/*),older(52596))))#pggrcdd0";
const DESCR_KEY = "03ebd252ca0877aae09b9d058219682775aa3cbcd049c12f07832f2cf6a3b51708";
const PK1 = "02e6642fd69bd211f93f7f1f36ca51a26a5290eb2dd1b0d8279a87bb0d480c8443";

function rustDecrypt(hex, key) {
  const r = spawnSync("cargo", ["run", "--quiet", "--", "decrypt", hex, key], {
    cwd: harnessDir,
    encoding: "utf8",
  });
  if (r.status !== 0) throw new Error(`cargo failed: ${r.stderr || r.stdout}`);
  return r.stdout.trim();
}

const cases = [
  {
    name: "descriptor",
    bed: EncryptedBackup.new().setPayload(DESCR).encrypt(),
    key: DESCR_KEY,
    expect: `descriptor\t${DESCR}`,
  },
  {
    name: "raw bytes",
    bed: EncryptedBackup.new()
      .setKeys([PK1])
      .setContentType(Content.none())
      .setPayload(new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x42]))
      .encrypt(),
    key: PK1,
    expect: "raw\tdeadbeef42",
  },
];

let failed = 0;
for (const c of cases) {
  const got = rustDecrypt(bytesToHex(c.bed), c.key);
  if (got === c.expect) {
    console.log(`PASS  JS-encrypt -> Rust-decrypt [${c.name}]`);
  } else {
    failed++;
    console.error(`FAIL  [${c.name}]\n  expected: ${c.expect}\n  got:      ${got}`);
  }
}
process.exit(failed === 0 ? 0 : 1);
