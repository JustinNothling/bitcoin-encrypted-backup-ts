//! Golden-vector generator + cross-impl oracle for the v0.0.2 (AES-256-GCM)
//! format, using the EXACT crate the shipping Liana links. Run:
//!   cargo run -- gen                 # write JSON golden vectors for the JS tests
//!   cargo run -- decrypt <hex> <keyhex>   # decrypt bytes with a key (cross-impl)
use std::env;
use std::fs;
use std::str::FromStr;

use bitcoin_encrypted_backup::miniscript::bitcoin::bip32::DerivationPath;
use bitcoin_encrypted_backup::miniscript::bitcoin::hashes::{sha256, Hash};
use bitcoin_encrypted_backup::miniscript::bitcoin::secp256k1::PublicKey;
use bitcoin_encrypted_backup::miniscript::{Descriptor, DescriptorPublicKey};
use bitcoin_encrypted_backup::{ll, Content, Decrypted, EncryptedBackup};
use serde_json::{json, Value};

const PK1: &str = "02e6642fd69bd211f93f7f1f36ca51a26a5290eb2dd1b0d8279a87bb0d480c8443";
const PK2: &str = "0384526253c27c7aef56c7b71a5cd25bebb66dddda437826defc5b2568bde81f07";
const DESCR: &str = "wsh(or_d(pk([58b7f8dc/48'/1'/0'/2']tpubDEPBvXvhta3pjVaKokqC3eeMQnszj9ehFaA2zD5nSdkaccwGAizu8jVB2NeSpvmP2P52MBoZvNCixqXRJnTyXx51FQzARR63tjxQSyP3Btw/<0;1>/*),and_v(v:pkh([58b7f8dc/48'/1'/0'/2']tpubDEPBvXvhta3pjVaKokqC3eeMQnszj9ehFaA2zD5nSdkaccwGAizu8jVB2NeSpvmP2P52MBoZvNCixqXRJnTyXx51FQzARR63tjxQSyP3Btw/<2;3>/*),older(52596))))#pggrcdd0";

fn pk(s: &str) -> PublicKey {
    PublicKey::from_str(s).unwrap()
}

fn sorted_raw(keys: &[PublicKey]) -> Vec<[u8; 33]> {
    let mut raw: Vec<[u8; 33]> = keys.iter().map(|k| k.serialize()).collect();
    raw.sort();
    raw
}

fn content_hex(c: &Content) -> String {
    let v: Vec<u8> = c.clone().into();
    hex::encode(v)
}

fn gen_encryption_secret() -> Value {
    let cases: Vec<(&str, Vec<PublicKey>)> = vec![
        ("single key", vec![pk(PK1)]),
        ("two keys (given unsorted)", vec![pk(PK2), pk(PK1)]),
    ];
    let mut out = vec![];
    for (desc, keys) in cases {
        let raw = sorted_raw(&keys);
        let secret = ll::decryption_secret(&raw);
        let inds = ll::individual_secrets(&secret, &raw);
        out.push(json!({
            "description": desc,
            "keys": keys.iter().map(|k| hex::encode(k.serialize())).collect::<Vec<_>>(),
            "decryption_secret": hex::encode(secret.as_byte_array()),
            "individual_secrets": inds.iter().map(hex::encode).collect::<Vec<_>>(),
        }));
    }
    Value::Array(out)
}

fn gen_aesgcm() -> Value {
    // raw inner_encrypt(secret, plaintext, nonce) -> ciphertext (AES-256-GCM)
    let cases: Vec<(&str, [u8; 32], Vec<u8>, [u8; 12])> = vec![
        (
            "short plaintext, zero secret",
            [0u8; 32],
            b"Hello".to_vec(),
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        ),
        (
            "single byte plaintext",
            *sha256::Hash::hash(b"secret").as_byte_array(),
            vec![0x00],
            [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x08, 0x09, 0x10, 0xa1, 0xb2],
        ),
    ];
    let mut out = vec![];
    for (desc, secret_bytes, plaintext, nonce) in cases {
        let secret = sha256::Hash::from_byte_array(secret_bytes);
        let (n, ct) = ll::inner_encrypt(secret, plaintext.clone(), nonce).unwrap();
        assert_eq!(n, nonce);
        out.push(json!({
            "description": desc,
            "secret": hex::encode(secret_bytes),
            "plaintext": hex::encode(&plaintext),
            "nonce": hex::encode(nonce),
            "ciphertext": hex::encode(&ct),
        }));
    }
    Value::Array(out)
}

fn full_case(
    desc: &str,
    paths: Vec<&str>,
    content: Content,
    keys: Vec<PublicKey>,
    plaintext: Vec<u8>,
    nonce: [u8; 12],
) -> Value {
    let dpaths: Vec<DerivationPath> = paths.iter().map(|p| DerivationPath::from_str(p).unwrap()).collect();
    let bytes =
        ll::encrypt_aes_gcm_256_v1(dpaths, content.clone(), keys.clone(), &plaintext, nonce).unwrap();
    json!({
        "description": desc,
        "version": 1,
        "encryption": 1,
        "keys": keys.iter().map(|k| hex::encode(k.serialize())).collect::<Vec<_>>(),
        "derivation_paths": paths,
        "content": content_hex(&content),
        "plaintext": hex::encode(&plaintext),
        "nonce": hex::encode(nonce),
        "expected": hex::encode(&bytes),
    })
}

fn gen_encrypted_backup() -> Value {
    let n1 = [0x04u8; 12];
    let n2 = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x08, 0x09, 0x10, 0xa1, 0xb2];
    let n3 = [0x2au8; 12];
    let mut out = vec![
        full_case("single key, no paths, None", vec![], Content::None, vec![pk(PK1)], vec![0x00], n1),
        full_case(
            "two keys (unsorted), no paths, Bip380",
            vec![],
            Content::Bip380,
            vec![pk(PK2), pk(PK1)],
            b"test".to_vec(),
            n2,
        ),
        full_case(
            "single key, with derivation paths, Bip329",
            vec!["48'/1'/0'/2'", "0/1h/2/3h"],
            Content::Bip329,
            vec![pk(PK1)],
            b"labels-data".to_vec(),
            n3,
        ),
    ];

    // High-level descriptor flow (exactly how Liana exports a .bed).
    let descr = Descriptor::<DescriptorPublicKey>::from_str(DESCR).unwrap();
    let backup = EncryptedBackup::new().set_payload(&descr).unwrap();
    let keys = backup.get_keys();
    let paths = backup.get_derivation_paths();
    let nd = [0x07u8; 12];
    let bytes = backup.encrypt(nd).unwrap();
    out.push(json!({
        "description": "descriptor descr_1 via high-level API (Liana export flow)",
        "version": 1,
        "encryption": 1,
        "descriptor": descr.to_string(),
        "keys": keys.iter().map(|k| hex::encode(k.serialize())).collect::<Vec<_>>(),
        "derivation_paths": paths.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
        "content": content_hex(&Content::Bip380),
        "nonce": hex::encode(nd),
        "expected": hex::encode(&bytes),
    }));

    Value::Array(out)
}

fn gen() {
    let dir = "../../test/vectors/v002";
    fs::create_dir_all(dir).unwrap();
    let files = [
        ("encryption_secret.json", gen_encryption_secret()),
        ("aesgcm_encryption.json", gen_aesgcm()),
        ("encrypted_backup.json", gen_encrypted_backup()),
    ];
    for (name, value) in files {
        let path = format!("{dir}/{name}");
        fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
        eprintln!("wrote {path}");
    }
}

fn decrypt(hex_bytes: &str, key_hex: &str) {
    let bytes = hex::decode(hex_bytes).unwrap();
    let key = pk(key_hex);
    let res = EncryptedBackup::new()
        .set_encrypted_payload(&bytes)
        .unwrap()
        .set_keys(vec![key])
        .decrypt()
        .unwrap();
    match res {
        Decrypted::Descriptor(d) => println!("descriptor\t{}", d),
        Decrypted::Raw(b) => println!("raw\t{}", hex::encode(b)),
        other => println!("other\t{:?}", other),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("gen") => gen(),
        Some("decrypt") => decrypt(&args[2], &args[3]),
        _ => {
            eprintln!("usage: harness <gen|decrypt>");
            std::process::exit(1);
        }
    }
}
