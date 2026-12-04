//! Host runtime for the streaming `object-transformer` world.
//!
//! Object sessions encrypt or transform complete byte streams: `begin`
//! returns the envelope header, `update` consumes a bounded plaintext slice
//! and emits complete non-final frames, and `finish` emits exactly one final
//! frame. The profile is `NoHostImports` — no WASI, no clocks, no files, no
//! host random — so the guest's only entropy is the explicit host seed.
//!
//! The host enforces the spec's per-call bounds:
//! - `begin` output: at most [`MAX_OBJECT_BEGIN_BYTES`] (4096);
//! - `update` input: at most the session's configured chunk size;
//! - `update` output: at most `input + chunk_size + 21`;
//! - `finish` output: at most `chunk_size + 21` (frame header + GCM tag).

use maskura_error::{MaskuraError, codes};
use sha2::{Digest as _, Sha256};

use super::object_bindings::{Context as WitContext, ObjectTransformer, Operation as WitOperation};
use crate::{
    CancellationToken, DEFAULT_FUEL, RuntimeCapabilityProfile, RuntimeComponent, RuntimeLimits,
    guest_failure, startup_error,
};

fn component_digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Hard ceiling on the `begin` result (the complete envelope header).
pub const MAX_OBJECT_BEGIN_BYTES: usize = 4096;
/// Framing allowance a well-behaved object guest may add per emitted frame:
/// 5-byte frame header + 16-byte AES-GCM tag.
pub const OBJECT_FRAME_OVERHEAD_BYTES: usize = 21;

/// Required host entropy seed length.
pub const OBJECT_SEED_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ObjectOperation {
    #[default]
    Write,
    Read,
}

/// Immutable start context for one object session. The entropy seed is
/// explicit host input (never substituted with a host RNG draw) so multipart
/// completion can reproduce byte-identical ciphertext across retries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectContext {
    pub format: String,
    pub content_type: String,
    pub policy_version: u64,
    pub operation: ObjectOperation,
    pub config_json: Option<String>,
    pub public_key_pem: Option<String>,
    pub entropy_seed: [u8; OBJECT_SEED_BYTES],
}

pub struct ObjectFilterEngine {
    runtime: RuntimeComponent,
    component_digest: String,
}

impl ObjectFilterEngine {
    pub fn new(component_bytes: &[u8]) -> Result<Self, MaskuraError> {
        Self::with_fuel(component_bytes, DEFAULT_FUEL)
    }

    pub fn with_fuel(component_bytes: &[u8], fuel: u64) -> Result<Self, MaskuraError> {
        Self::with_limits(
            component_bytes,
            RuntimeLimits {
                cumulative_fuel: fuel,
                per_call_fuel: fuel,
                ..RuntimeLimits::default()
            },
        )
    }

    /// Compile with the operator's pipeline fuel as the per-call budget and a
    /// practically-unbounded cumulative budget. Object sessions span many
    /// bounded calls over multi-MB streams; per-call fuel plus the epoch
    /// deadline, wall-clock object deadline, guest memory, and host output
    /// bounds remain the DoS guards, while cumulative fuel would size-limit
    /// whole objects (AES-GCM in portable Wasm costs hundreds of fuel units
    /// per byte).
    pub fn with_pipeline_fuel(
        component_bytes: &[u8],
        per_call_fuel: u64,
    ) -> Result<Self, MaskuraError> {
        Self::with_limits(
            component_bytes,
            RuntimeLimits {
                cumulative_fuel: u64::MAX / 4,
                per_call_fuel,
                ..RuntimeLimits::default()
            },
        )
    }

    pub fn with_limits(
        component_bytes: &[u8],
        limits: RuntimeLimits,
    ) -> Result<Self, MaskuraError> {
        let runtime = RuntimeComponent::compile(
            component_bytes,
            limits,
            RuntimeCapabilityProfile::NoHostImports,
        )
        .map_err(|error| MaskuraError::new(codes::COMPONENT_LOAD, error.to_string()))?;
        Ok(Self {
            runtime,
            component_digest: component_digest(component_bytes),
        })
    }

    pub fn component_digest(&self) -> &str {
        &self.component_digest
    }

    pub fn guest_memory_limit(&self) -> usize {
        self.runtime.limits.guest_memory_bytes
    }

    pub fn cumulative_fuel_limit(&self) -> u64 {
        self.runtime.limits.cumulative_fuel
    }

    /// Instantiate once and bind the canonical object-world exports without
    /// invoking guest lifecycle methods. Catalog import uses this to reject
    /// components that do not implement the declared world.
    pub fn validate_object_world(&self) -> Result<(), MaskuraError> {
        let (mut runtime, instance) = self.runtime.instantiate(
            CancellationToken::new(),
            std::time::Instant::now() + self.runtime.limits.object_timeout,
            self.runtime.limits.cumulative_fuel,
            wasmtime_wasi::WasiCtxBuilder::new().build(),
        )?;
        ObjectTransformer::new(&mut runtime.store, &instance).map_err(|error| {
            startup_error(
                codes::WIT_INVALID,
                error,
                &runtime.cancellation,
                runtime.object_deadline,
            )
        })?;
        Ok(())
    }

    pub fn start_session(
        &self,
        context: &ObjectContext,
        cancellation: CancellationToken,
        chunk_size: usize,
    ) -> Result<(ObjectFilterSession, Vec<u8>), MaskuraError> {
        let deadline = std::time::Instant::now() + self.runtime.limits.object_timeout;
        self.start_session_with_deadline(context, cancellation, chunk_size, deadline)
    }

    /// Instantiate, invoke `begin`, validate the bound header output, and
    /// return the running session plus the header bytes.
    pub fn start_session_with_deadline(
        &self,
        context: &ObjectContext,
        cancellation: CancellationToken,
        chunk_size: usize,
        object_deadline: std::time::Instant,
    ) -> Result<(ObjectFilterSession, Vec<u8>), MaskuraError> {
        if chunk_size == 0 {
            return Err(MaskuraError::new(
                codes::CONFIG_INVALID,
                "object session chunk size must be greater than zero",
            ));
        }
        let object_deadline =
            object_deadline.min(std::time::Instant::now() + self.runtime.limits.object_timeout);
        crate::check_start_control(&cancellation, object_deadline)?;
        let (mut runtime, instance) = self.runtime.instantiate(
            cancellation,
            object_deadline,
            self.runtime.limits.cumulative_fuel,
            wasmtime_wasi::WasiCtxBuilder::new().build(),
        )?;
        let funcs = ObjectTransformer::new(&mut runtime.store, &instance).map_err(|error| {
            startup_error(
                codes::WIT_INVALID,
                error,
                &runtime.cancellation,
                runtime.object_deadline,
            )
        })?;
        let wit_context = WitContext {
            format: context.format.clone(),
            content_type: context.content_type.clone(),
            operation: match context.operation {
                ObjectOperation::Write => WitOperation::Write,
                ObjectOperation::Read => WitOperation::Read,
            },
            policy_version: context.policy_version,
            config_json: context.config_json.clone(),
            public_key_pem: context.public_key_pem.clone(),
            entropy_seed: Some(context.entropy_seed.to_vec()),
        };
        let mut session = ObjectFilterSession {
            runtime,
            funcs,
            chunk_size,
            finished: false,
        };
        let header = session.call_begin(&wit_context)?;
        if header.len() > MAX_OBJECT_BEGIN_BYTES {
            return Err(MaskuraError::new(
                codes::LIMIT_OUTPUT_BYTES,
                "object plugin begin output exceeds the header bound",
            ));
        }
        Ok((session, header))
    }
}

pub struct ObjectFilterSession {
    runtime: crate::RuntimeSession,
    funcs: ObjectTransformer,
    chunk_size: usize,
    finished: bool,
}

impl core::fmt::Debug for ObjectFilterSession {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ObjectFilterSession")
            .field("chunk_size", &self.chunk_size)
            .field("finished", &self.finished)
            .field("fuel_consumed", &self.runtime.fuel_consumed)
            .finish_non_exhaustive()
    }
}

impl ObjectFilterSession {
    pub fn fuel_consumed(&self) -> u64 {
        self.runtime.fuel_consumed
    }

    fn call_begin(&mut self, context: &WitContext) -> Result<Vec<u8>, MaskuraError> {
        let window = self.runtime.prepare_call(u64::MAX)?;
        let result = self.funcs.call_begin(&mut self.runtime.store, context);
        let output = self
            .runtime
            .complete_call(window, result, "begin", codes::WASM_INIT)?;
        output.map_err(|_| guest_failure(codes::WASM_INIT, "begin"))
    }

    /// Feed one bounded plaintext slice. The host enforces the input slice
    /// bound and the guest's per-call output bound.
    pub fn update(&mut self, chunk: &[u8]) -> Result<Vec<u8>, MaskuraError> {
        if self.finished {
            return Err(MaskuraError::new(
                codes::LIMIT_OUTPUT_BYTES,
                "object session already finished",
            ));
        }
        if chunk.len() > self.chunk_size {
            return Err(MaskuraError::new(
                codes::LIMIT_INPUT_BYTES,
                "object update slice exceeds the configured chunk size",
            ));
        }
        let window = self.runtime.prepare_call(u64::MAX)?;
        let result = self.funcs.call_update(&mut self.runtime.store, chunk);
        let output = self
            .runtime
            .complete_call(window, result, "update", codes::WASM_TRAP)?;
        let output = output.map_err(|_| guest_failure(codes::WASM_TRAP, "update"))?;
        let bound = chunk
            .len()
            .checked_add(self.chunk_size)
            .and_then(|value| value.checked_add(OBJECT_FRAME_OVERHEAD_BYTES))
            .expect("chunk bounds are validated at start");
        if output.len() > bound {
            return Err(MaskuraError::new(
                codes::LIMIT_OUTPUT_BYTES,
                "object plugin update output exceeds the frame bound",
            ));
        }
        Ok(output)
    }

    /// Emit the closing call; the guest must produce exactly one final frame
    /// (frame-structure validation is the gateway's, this is the size bound).
    pub fn finish(&mut self) -> Result<Vec<u8>, MaskuraError> {
        if self.finished {
            return Err(MaskuraError::new(
                codes::LIMIT_OUTPUT_BYTES,
                "object session already finished",
            ));
        }
        self.finished = true;
        let window = self.runtime.prepare_call(u64::MAX)?;
        let result = self.funcs.call_finish(&mut self.runtime.store);
        let output = self
            .runtime
            .complete_call(window, result, "finish", codes::WASM_TRAP)?;
        let output = output.map_err(|_| guest_failure(codes::WASM_TRAP, "finish"))?;
        let bound = self
            .chunk_size
            .checked_add(OBJECT_FRAME_OVERHEAD_BYTES)
            .expect("chunk bounds are validated at start");
        if output.len() > bound {
            return Err(MaskuraError::new(
                codes::LIMIT_OUTPUT_BYTES,
                "object plugin finish output exceeds the frame bound",
            ));
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Duration;

    fn repo_target() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
    }

    fn test_component() -> Vec<u8> {
        std::fs::read(
            repo_target()
                .join("test-components")
                .join("test-object-transformer.component.wasm"),
        )
        .expect("test-object-transformer.component.wasm; run just build-plugins")
    }

    fn official_component() -> Vec<u8> {
        std::fs::read(
            repo_target()
                .join("components")
                .join("whole-object-encrypt.component.wasm"),
        )
        .expect("whole-object-encrypt.component.wasm; run just build-plugins")
    }

    fn transformer_component() -> Vec<u8> {
        std::fs::read(
            repo_target()
                .join("test-components")
                .join("test-transformer.component.wasm"),
        )
        .expect("test-transformer.component.wasm; run just build-plugins")
    }

    fn context(config_json: Option<&str>) -> ObjectContext {
        ObjectContext {
            format: "binary".to_string(),
            content_type: "application/octet-stream".to_string(),
            policy_version: 0,
            operation: ObjectOperation::Write,
            config_json: config_json.map(str::to_string),
            public_key_pem: None,
            entropy_seed: [0xA7; OBJECT_SEED_BYTES],
        }
    }

    fn engine() -> ObjectFilterEngine {
        ObjectFilterEngine::with_fuel(&test_component(), 1_000_000_000).unwrap()
    }

    #[test]
    fn object_world_validates_and_cross_world_binding_is_rejected() {
        engine().validate_object_world().unwrap();
        ObjectFilterEngine::with_fuel(&official_component(), 1_000_000_000)
            .unwrap()
            .validate_object_world()
            .unwrap();
        // A transformer-world component cannot bind to the object engine.
        let error = ObjectFilterEngine::with_fuel(&transformer_component(), 1_000_000_000)
            .unwrap()
            .validate_object_world()
            .expect_err("transformer world must not satisfy the object world");
        assert_eq!(error.code(), codes::WIT_INVALID);
        // And the transformer validator must reject the object component.
        let filter = crate::FilterEngine::with_fuel(&test_component(), 1_000_000_000).unwrap();
        filter
            .validate_transformer_world()
            .expect_err("object components may not enter transformer pipelines");
    }

    #[test]
    fn begin_update_finish_round_trips_bytes() {
        let engine = engine();
        let (mut session, header) = engine
            .start_session(&context(None), CancellationToken::new(), 4096)
            .unwrap();
        assert_eq!(header, b"OBJHEAD");
        assert_eq!(session.update(b"payload").unwrap(), b"payload");
        assert_eq!(session.finish().unwrap(), b"OBJFIN");
        assert!(session.fuel_consumed() > 0);
        // Terminal-state misuse.
        assert_eq!(
            session.update(b"more").unwrap_err().code(),
            codes::LIMIT_OUTPUT_BYTES
        );
        assert_eq!(
            session.finish().unwrap_err().code(),
            codes::LIMIT_OUTPUT_BYTES
        );
    }

    #[test]
    fn host_seed_is_delivered_verbatim() {
        let engine = engine();
        let mut seed_context = context(Some("seed"));
        seed_context.entropy_seed = [0x5E; OBJECT_SEED_BYTES];
        let (_session, header) = engine
            .start_session(&seed_context, CancellationToken::new(), 4096)
            .unwrap();
        assert_eq!(header, vec![0x5E; 32]);
    }

    #[test]
    fn operation_is_delivered_to_the_guest() {
        let engine = engine();
        let mut read = context(Some("read-visible"));
        read.operation = ObjectOperation::Read;
        let (_session, header) = engine
            .start_session(&read, CancellationToken::new(), 4096)
            .unwrap();
        assert_eq!(header, b"read");
        let (_, header) = engine
            .start_session(
                &context(Some("read-visible")),
                CancellationToken::new(),
                4096,
            )
            .unwrap();
        assert_eq!(header, b"write");
    }

    #[test]
    fn session_state_is_isolated_per_object() {
        let engine = engine();
        let (first, header) = engine
            .start_session(&context(Some("isolation")), CancellationToken::new(), 4096)
            .unwrap();
        assert_eq!(header, b"BEGIN:0");
        drop(first);
        let (_, header) = engine
            .start_session(&context(Some("isolation")), CancellationToken::new(), 4096)
            .unwrap();
        assert_eq!(
            header, b"BEGIN:0",
            "every object gets a fresh instance: guest thread-local state must not carry over"
        );
    }

    #[test]
    fn host_enforces_every_call_bound() {
        let engine = engine();
        // begin output beyond the header bound.
        let error = engine
            .start_session(
                &context(Some("oversize-begin")),
                CancellationToken::new(),
                4096,
            )
            .expect_err("5000-byte header must fail");
        assert_eq!(error.code(), codes::LIMIT_OUTPUT_BYTES);
        let (mut session, _) = engine
            .start_session(
                &context(Some("oversize-update")),
                CancellationToken::new(),
                128,
            )
            .unwrap();
        let error = session
            .update(b"small")
            .expect_err("100000-byte update output must fail");
        assert_eq!(error.code(), codes::LIMIT_OUTPUT_BYTES);
        let (mut session, _) = engine
            .start_session(
                &context(Some("oversize-finish")),
                CancellationToken::new(),
                64,
            )
            .unwrap();
        let error = session
            .finish()
            .expect_err("100000-byte finish output must fail");
        assert_eq!(error.code(), codes::LIMIT_OUTPUT_BYTES);
    }

    #[test]
    fn update_rejects_oversized_input_slices() {
        let engine = engine();
        let (mut session, _) = engine
            .start_session(&context(None), CancellationToken::new(), 16)
            .unwrap();
        let error = session
            .update(&[0u8; 17])
            .expect_err("input slices are bounded by the chunk size");
        assert_eq!(error.code(), codes::LIMIT_INPUT_BYTES);
    }

    #[test]
    fn guest_failures_map_to_stable_codes() {
        let engine = engine();
        let error = engine
            .start_session(
                &context(Some("reject-begin")),
                CancellationToken::new(),
                4096,
            )
            .expect_err("begin rejection");
        assert_eq!(error.code(), codes::WASM_INIT);
        let (mut session, _) = engine
            .start_session(
                &context(Some("reject-update")),
                CancellationToken::new(),
                4096,
            )
            .unwrap();
        assert_eq!(session.update(b"x").unwrap_err().code(), codes::WASM_TRAP);
        let (mut session, _) = engine
            .start_session(
                &context(Some("reject-finish")),
                CancellationToken::new(),
                4096,
            )
            .unwrap();
        assert_eq!(session.finish().unwrap_err().code(), codes::WASM_TRAP);
    }

    #[test]
    fn looping_guest_trips_fuel_and_deadline() {
        let engine = ObjectFilterEngine::with_limits(
            &test_component(),
            RuntimeLimits {
                cumulative_fuel: 2_000_000,
                per_call_fuel: 1_000_000,
                per_call_timeout: Duration::from_secs(30),
                object_timeout: Duration::from_secs(60),
                ..RuntimeLimits::default()
            },
        )
        .unwrap();
        let (mut session, _) = engine
            .start_session(&context(Some("loop-update")), CancellationToken::new(), 64)
            .unwrap();
        let error = session
            .update(b"loop")
            .expect_err("infinite loop must exhaust the fuel budget");
        assert_eq!(error.code(), codes::WASM_FUEL);

        let fast = ObjectFilterEngine::with_limits(
            &test_component(),
            RuntimeLimits {
                cumulative_fuel: u64::MAX / 2,
                per_call_fuel: u64::MAX / 2,
                per_call_timeout: Duration::from_millis(50),
                object_timeout: Duration::from_secs(30),
                ..RuntimeLimits::default()
            },
        )
        .unwrap();
        let (mut session, _) = fast
            .start_session(&context(Some("loop-update")), CancellationToken::new(), 64)
            .unwrap();
        let error = session
            .update(b"loop")
            .expect_err("infinite loop must trip the call deadline");
        assert_eq!(error.code(), codes::WASM_DEADLINE);
    }

    #[test]
    fn cancellation_short_circuits_calls() {
        let engine = engine();
        let token = CancellationToken::new();
        let (mut session, _) = engine
            .start_session(&context(None), token.clone(), 4096)
            .unwrap();
        token.cancel();
        let error = session
            .update(b"gone")
            .expect_err("cancelled sessions refuse further calls");
        assert_eq!(error.code(), codes::WASM_CANCELLED);
    }

    #[test]
    fn chunk_size_must_be_positive() {
        let error = engine()
            .start_session(&context(None), CancellationToken::new(), 0)
            .expect_err("zero chunks are rejected at start");
        assert_eq!(error.code(), codes::CONFIG_INVALID);
    }

    #[test]
    fn official_plugin_matches_the_shared_vectors() {
        use base64::Engine as _;
        use maskura_object_crypto::envelope::decrypt_bytes;
        use maskura_object_crypto::hybrid::HybridPrivateKey;

        let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("object-crypto")
            .join("tests")
            .join("fixtures")
            .join("whole-object-vectors.json");
        let raw = std::fs::read(&fixture_path).expect("shared vectors fixture");
        let document: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let private_pem = document["recipient"]["private_pem"].as_str().unwrap();
        let private = HybridPrivateKey::parse_pem(private_pem).unwrap();
        let public_pem = document["recipient"]["public_pem"].as_str().unwrap();
        let chunk = document["chunk_size"].as_u64().unwrap() as usize;
        // The production pipeline budget for crypto plugins.
        let engine = ObjectFilterEngine::with_fuel(&official_component(), 1_000_000_000).unwrap();
        for case in document["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let seed: [u8; 32] = base64::engine::general_purpose::STANDARD
                .decode(case["seed_b64"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let plaintext = base64::engine::general_purpose::STANDARD
                .decode(case["plaintext_b64"].as_str().unwrap())
                .unwrap();
            let expected = base64::engine::general_purpose::STANDARD
                .decode(case["ciphertext_b64"].as_str().unwrap())
                .unwrap();
            let config = serde_json::json!({
                "key_id": case["key_id"].as_str().unwrap(),
                "public_key": public_pem,
                "chunk_size": chunk,
            });
            let start = ObjectContext {
                format: "binary".to_string(),
                content_type: "application/octet-stream".to_string(),
                policy_version: 0,
                operation: ObjectOperation::Write,
                config_json: Some(config.to_string()),
                public_key_pem: Some("must-be-ignored".to_string()),
                entropy_seed: seed,
            };
            let (mut session, header) = engine
                .start_session(&start, CancellationToken::new(), chunk)
                .unwrap_or_else(|error| panic!("{name} begin: {error}"));
            let mut out = header;
            for slice in plaintext.chunks(chunk) {
                out.extend(
                    session
                        .update(slice)
                        .unwrap_or_else(|error| panic!("{name} update: {error}")),
                );
            }
            out.extend(
                session
                    .finish()
                    .unwrap_or_else(|error| panic!("{name} finish: {error}")),
            );
            assert_eq!(out, expected, "{name}: plugin output drifted from vectors");
            // And the ciphertext decrypts back with the shared client crate.
            let (decoded, _) = decrypt_bytes(&private, &out).expect("{name} decrypt");
            assert_eq!(decoded, plaintext, "{name}");
        }
    }

    #[test]
    fn official_plugin_enforces_the_policy_contract() {
        let engine = ObjectFilterEngine::with_fuel(&official_component(), 1_000_000_000).unwrap();
        // Missing configuration fails begin.
        let error = engine
            .start_session(&context(None), CancellationToken::new(), 4096)
            .expect_err("config is required");
        assert_eq!(error.code(), codes::WASM_INIT);
        // Read operations are refused.
        let mut read = context(Some(
            r#"{"key_id":"k","public_key":"x","chunk_size":65536}"#,
        ));
        read.operation = ObjectOperation::Read;
        assert_eq!(
            engine
                .start_session(&read, CancellationToken::new(), 4096)
                .expect_err("read must be refused")
                .code(),
            codes::WASM_INIT
        );
        // Unknown config keys fail closed.
        let bad = context(Some(
            r#"{"key_id":"k","public_key":"x","chunk_size":65536,"extra":true}"#,
        ));
        assert_eq!(
            engine
                .start_session(&bad, CancellationToken::new(), 4096)
                .expect_err("strict config")
                .code(),
            codes::WASM_INIT
        );
    }
}
