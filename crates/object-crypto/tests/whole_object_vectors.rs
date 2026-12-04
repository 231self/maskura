//! Shared whole-object envelope vectors for Rust, Python, and TypeScript
//! parity. The committed fixture is regenerated deterministically from
//! `maskura-object-crypto`; the SDK test suites must decrypt (and re-encrypt)
//! exactly these byte strings. Byte payloads are base64 to keep the fixture
//! compact.
//!
//! Regenerate after intentional format changes:
//! `cargo test -p maskura-object-crypto --test whole_object_vectors -- --ignored`

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use maskura_object_crypto::envelope::{
    Decryptor, Encryptor, MIN_CHUNK_SIZE, decrypt_bytes, looks_like_object_envelope,
};
use maskura_object_crypto::hybrid::{HybridPrivateKey, HybridPublicKey, generate_keypair};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/whole-object-vectors.json"
);

fn recipient() -> (HybridPublicKey, HybridPrivateKey) {
    generate_keypair([0x0a; 32], [0x0b; 64])
}

fn case_seed(index: u8) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[0] = 0x5e;
    seed[31] = index;
    seed
}

fn plaintext_for(name: &str, chunk: usize) -> Vec<u8> {
    let len = match name {
        "empty" => 0,
        "one-byte" => 1,
        "chunk-minus-one" => chunk - 1,
        "exact-chunk" => chunk,
        "chunk-plus-one" => chunk + 1,
        "two-chunks-plus-three" => 2 * chunk + 3,
        _ => panic!("unknown vector case {name}"),
    };
    (0..len).map(|i| (i % 253) as u8 + 3).collect()
}

fn build_document() -> serde_json::Value {
    let (public, private) = recipient();
    let chunk = MIN_CHUNK_SIZE as usize;
    let cases: Vec<serde_json::Value> = [
        "empty",
        "one-byte",
        "chunk-minus-one",
        "exact-chunk",
        "chunk-plus-one",
        "two-chunks-plus-three",
    ]
    .into_iter()
    .enumerate()
    .map(|(index, name)| {
        let seed = case_seed(index as u8 + 1);
        let key_id = if name == "chunk-plus-one" {
            // Multibyte UTF-8 key ID exercises the exact header-length rule.
            "ключ-2026".to_string()
        } else {
            "team-2026-01".to_string()
        };
        let plaintext = plaintext_for(name, chunk);
        let mut encryptor =
            Encryptor::start(&public, &key_id, &seed, MIN_CHUNK_SIZE).expect("start");
        let mut envelope = encryptor.header().to_vec();
        envelope.extend(encryptor.push(&plaintext).expect("push"));
        envelope.extend(encryptor.finish().expect("finish"));
        serde_json::json!({
            "name": name,
            "key_id": key_id,
            "seed_b64": B64.encode(seed),
            "plaintext_b64": B64.encode(&plaintext),
            "ciphertext_b64": B64.encode(&envelope),
        })
    })
    .collect();
    serde_json::json!({
        "format": "maskura-whole-object-vectors-v1",
        "chunk_size": chunk,
        "recipient": {
            "public_pem": public.to_pem(),
            "private_pem": private.to_pem(),
            "fingerprint_b64": B64.encode(public.fingerprint()),
        },
        "cases": cases,
    })
}

fn unb64(value: &str) -> Vec<u8> {
    B64.decode(value.trim()).expect("valid base64 in fixture")
}

fn fixture_bytes() -> Vec<u8> {
    std::fs::read(Path::new(FIXTURE)).expect("committed fixture; run the ignored generation test")
}

#[test]
fn committed_vectors_encrypt_and_decrypt_exactly() {
    let document: serde_json::Value =
        serde_json::from_slice(&fixture_bytes()).expect("fixture JSON");
    assert_eq!(document["format"], "maskura-whole-object-vectors-v1");
    let (expected_public, _) = recipient();
    assert_eq!(
        document["recipient"]["public_pem"].as_str().unwrap().trim(),
        expected_public.to_pem().trim()
    );
    assert_eq!(
        document["recipient"]["fingerprint_b64"].as_str().unwrap(),
        B64.encode(expected_public.fingerprint())
    );
    let private =
        HybridPrivateKey::parse_pem(document["recipient"]["private_pem"].as_str().unwrap())
            .unwrap();
    assert_eq!(private.fingerprint(), expected_public.fingerprint());
    let cases = document["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let seed: [u8; 32] = unb64(case["seed_b64"].as_str().unwrap())
            .try_into()
            .expect("32-byte seed");
        let plaintext = unb64(case["plaintext_b64"].as_str().unwrap());
        let ciphertext = unb64(case["ciphertext_b64"].as_str().unwrap());
        assert!(looks_like_object_envelope(&ciphertext), "{name}");
        // Encryption reproduces the byte string exactly.
        let mut encryptor = Encryptor::start(
            &expected_public,
            case["key_id"].as_str().unwrap(),
            &seed,
            MIN_CHUNK_SIZE,
        )
        .unwrap();
        let mut rebuilt = encryptor.header().to_vec();
        rebuilt.extend(encryptor.push(&plaintext).unwrap());
        rebuilt.extend(encryptor.finish().unwrap());
        assert_eq!(rebuilt, ciphertext, "{name} ciphertext drift");
        // Decryption recovers the plaintext with matching metadata.
        let (decoded, summary) = decrypt_bytes(&private, &ciphertext).unwrap();
        assert_eq!(decoded, plaintext, "{name}");
        assert_eq!(summary.key_id, case["key_id"].as_str().unwrap());
        assert_eq!(summary.chunk_size, MIN_CHUNK_SIZE);
        let expected_chunks = plaintext.len() / MIN_CHUNK_SIZE as usize + 1;
        assert_eq!(summary.total_chunks, expected_chunks as u64, "{name}");
        // Streaming decryption in one-byte pushes matches too.
        let mut stream = Decryptor::new(private.clone());
        let mut streamed = Vec::new();
        for byte in &ciphertext {
            streamed.extend(stream.push(&[*byte]).unwrap());
        }
        let summary = stream.finish().unwrap();
        assert_eq!(streamed, plaintext, "{name} streamed");
        assert_eq!(summary.total_plaintext_bytes, plaintext.len() as u64);
    }
}

#[test]
fn mutations_of_committed_vectors_fail_closed() {
    let document: serde_json::Value =
        serde_json::from_slice(&fixture_bytes()).expect("fixture JSON");
    let private =
        HybridPrivateKey::parse_pem(document["recipient"]["private_pem"].as_str().unwrap())
            .unwrap();
    for case in document["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let ciphertext = unb64(case["ciphertext_b64"].as_str().unwrap());
        // Truncating any trailing byte must fail.
        assert!(
            decrypt_bytes(&private, &ciphertext[..ciphertext.len() - 1]).is_err(),
            "{name} truncated"
        );
        // Appending a byte after the final frame must fail.
        let mut extra = ciphertext.clone();
        extra.push(0);
        assert!(decrypt_bytes(&private, &extra).is_err(), "{name} trailing");
        // Flipping one ciphertext bit must fail.
        let mut flipped = ciphertext.clone();
        let position = flipped.len() - 2;
        flipped[position] ^= 0x80;
        assert!(decrypt_bytes(&private, &flipped).is_err(), "{name} flipped");
    }
}

#[test]
#[ignore = "regenerates tests/fixtures/whole-object-vectors.json"]
fn regenerate_fixture() {
    let document = build_document();
    let rendered = serde_json::to_string_pretty(&document).unwrap();
    let path = Path::new(FIXTURE);
    std::fs::create_dir_all(path.parent().expect("fixture parent")).unwrap();
    std::fs::write(path, format!("{rendered}\n")).unwrap();
}
