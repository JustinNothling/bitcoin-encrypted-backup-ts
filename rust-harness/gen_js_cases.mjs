// Produce JS-encrypted .bed bytes (default v0.0.2 profile) for the Rust crate
// to decrypt — proves JS-encrypt -> Rust-decrypt interop. Random nonces.
import { EncryptedBackup, Content, bytesToHex } from "../dist/index.mjs";

const DESCR =
  "wsh(or_d(pk([58b7f8dc/48'/1'/0'/2']tpubDEPBvXvhta3pjVaKokqC3eeMQnszj9ehFaA2zD5nSdkaccwGAizu8jVB2NeSpvmP2P52MBoZvNCixqXRJnTyXx51FQzARR63tjxQSyP3Btw/<0;1>/*),and_v(v:pkh([58b7f8dc/48'/1'/0'/2']tpubDEPBvXvhta3pjVaKokqC3eeMQnszj9ehFaA2zD5nSdkaccwGAizu8jVB2NeSpvmP2P52MBoZvNCixqXRJnTyXx51FQzARR63tjxQSyP3Btw/<2;3>/*),older(52596))))#pggrcdd0";
const DESCR_KEY = "03ebd252ca0877aae09b9d058219682775aa3cbcd049c12f07832f2cf6a3b51708";
const PK1 = "02e6642fd69bd211f93f7f1f36ca51a26a5290eb2dd1b0d8279a87bb0d480c8443";

// case 1: descriptor flow
const descrBed = EncryptedBackup.new().setPayload(DESCR).encrypt();
console.log(`${bytesToHex(descrBed)}\t${DESCR_KEY}\tdescriptor\t${DESCR}`);

// case 2: raw bytes
const raw = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x42]);
const rawBed = EncryptedBackup.new().setKeys([PK1]).setContentType(Content.none()).setPayload(raw).encrypt();
console.log(`${bytesToHex(rawBed)}\t${PK1}\traw\tdeadbeef42`);
