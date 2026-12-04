//! Whole-object encryption plugin (official).
//!
//! Encrypts the complete object byte stream into the `MSKURA01` envelope:
//! a per-object X25519+ML-KEM-768 wrapped DEK (AES-256-GCM frames) derived
//! from the explicit host entropy seed, so the shared test vectors and the
//! gateway multipart retry path reproduce byte-identical ciphertext.
//!
//! The recipient public key arrives only inside `config-json` (the signed
//! policy's canonical encryption config: `key_id`, `public_key` PEM, and
//! `chunk_size`). The host's per-API-key `public-key-pem` is deliberately
//! ignored: policy is the sole key authority for whole-object writes.
//! Randomness comes only from the host seed; there are no host imports.

#[cfg(target_arch = "wasm32")]
mod guest {
    use std::cell::RefCell;

    use maskura_object_crypto::{Encryptor, HybridPublicKey};
    use maskura_plugin_sdk::{ObjectContext, ObjectGuest, ObjectOperation, export_object_plugin};
    use serde_json::Value;

    /// The canonical encryption config carries exactly these keys.
    const CONFIG_KEYS: [&str; 3] = ["chunk_size", "key_id", "public_key"];

    thread_local! {
        static ENCRYPTOR: RefCell<Option<Encryptor>> = const { RefCell::new(None) };
    }

    fn parse_config(config_json: &str) -> Result<(String, String, u32), String> {
        let value: Value = serde_json::from_str(config_json)
            .map_err(|error| format!("invalid config JSON: {error}"))?;
        let object = value
            .as_object()
            .ok_or_else(|| "encryption config must be a JSON object".to_string())?;
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        if keys != CONFIG_KEYS {
            return Err(format!(
                "encryption config must carry exactly {CONFIG_KEYS:?}, got {keys:?}"
            ));
        }
        let key_id = object["key_id"]
            .as_str()
            .ok_or_else(|| "key_id must be a string".to_string())?
            .to_string();
        let public_key = object["public_key"]
            .as_str()
            .ok_or_else(|| "public_key must a string PEM".to_string())?
            .to_string();
        let chunk_size = object["chunk_size"]
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| "chunk_size must be a 32-bit unsigned integer".to_string())?;
        Ok((key_id, public_key, chunk_size))
    }

    fn take_encryptor() -> Result<Encryptor, String> {
        ENCRYPTOR
            .with(|slot| slot.borrow_mut().take())
            .ok_or_else(|| "object session not started".to_string())
    }

    struct WholeObjectEncrypt;

    impl ObjectGuest for WholeObjectEncrypt {
        fn begin(context: ObjectContext) -> Result<Vec<u8>, String> {
            if context.operation != ObjectOperation::Write {
                return Err("whole-object encryption supports write operations only".to_string());
            }
            let config_json = context
                .config_json
                .ok_or_else(|| "encryption config is required".to_string())?;
            let (key_id, public_key_pem, chunk_size) = parse_config(&config_json)?;
            // The policy-provided key is authoritative; never fall back to
            // `public-key-pem` from the API key binding.
            let recipient = HybridPublicKey::parse_pem(&public_key_pem)?;
            let seed_bytes = context
                .entropy_seed
                .ok_or_else(|| "host entropy seed is required".to_string())?;
            if seed_bytes.len() != maskura_object_crypto::OBJECT_SEED_LEN {
                return Err(format!(
                    "entropy seed must be {} bytes, got {}",
                    maskura_object_crypto::OBJECT_SEED_LEN,
                    seed_bytes.len()
                ));
            }
            let seed: [u8; maskura_object_crypto::OBJECT_SEED_LEN] = seed_bytes
                .as_slice()
                .try_into()
                .expect("seed length checked above");
            let encryptor = Encryptor::start(&recipient, &key_id, &seed, chunk_size)
                .map_err(|error| error.to_string())?;
            let header = encryptor.header().to_vec();
            ENCRYPTOR.with(|slot| *slot.borrow_mut() = Some(encryptor));
            Ok(header)
        }

        fn update(chunk: Vec<u8>) -> Result<Vec<u8>, String> {
            let mut encryptor = take_encryptor()?;
            let result = encryptor.push(&chunk).map_err(|error| error.to_string());
            // On failure the caller aborts the session; keep the state only
            // for success so a retried update cannot skip ahead.
            if result.is_ok() {
                ENCRYPTOR.with(|slot| *slot.borrow_mut() = Some(encryptor));
            }
            result
        }

        fn finish() -> Result<Vec<u8>, String> {
            let mut encryptor = take_encryptor()?;
            encryptor.finish().map_err(|error| error.to_string())
        }
    }

    export_object_plugin!(WholeObjectEncrypt);
}
