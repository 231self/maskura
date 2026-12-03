//! Whole-object encryption (ADR 0039): policy-required binary encryption,
//! ciphertext-only reads with the marker fail-closed gate, part-number
//! rejection, and encrypted multipart completion (pre-rule uploads refused).
//!
//! The resolver seam is exercised exactly like the hosted contract: a
//! key-aware resolver returns `scope = encrypted` resolutions pinned to the
//! official `whole-object-encrypt` component, whose bytes are served by a
//! test `ComponentSource`.

use super::*;

use std::sync::atomic::{AtomicBool, Ordering};

use maskura_object_crypto::envelope::{
    ENCRYPTION_MARKER, decrypt_bytes, looks_like_object_envelope,
};
use maskura_object_crypto::hybrid::{HybridPrivateKey, HybridPublicKey, generate_keypair};
use sha2::{Digest as _, Sha256};

const KEY_ID: &str = "team-2026-01";
const CHUNK: u32 = 64 * 1024;
const REVISION: &str = "whole-object-v1";

fn recipient() -> (HybridPublicKey, HybridPrivateKey) {
    generate_keypair([0x11; 32], [0x22; 64])
}

fn object_component_bytes() -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/components/whole-object-encrypt.component.wasm");
    std::fs::read(path).expect("whole-object-encrypt.component.wasm; run just build-plugins")
}

fn sha_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Serves the object plugin bytes to the snapshot compiler (the snapshot
/// builder validates the content digest itself).
struct ObjectComponentSource {
    bytes: Vec<u8>,
    inner: Arc<dyn ComponentSource>,
}

#[async_trait::async_trait]
impl ComponentSource for ObjectComponentSource {
    async fn load(&self, component_hash: &str) -> Result<Bytes, maskura_error::MaskuraError> {
        if sha_hex(&self.bytes) == component_hash {
            return Ok(Bytes::from(self.bytes.clone()));
        }
        self.inner.load(component_hash).await
    }
}

/// A key-aware resolver declaring the encrypted scope `secure/exports/`,
/// switchable to simulate a rule taking effect between operations.
struct EncryptedScopeResolver {
    inner: Arc<dyn PipelineResolver>,
    active: Arc<AtomicBool>,
    component_hash: String,
    config_json: String,
}

fn encrypted_resolution(
    component_hash: &str,
    config_json: &str,
    direction: PipelineDirection,
) -> PipelineResolution {
    let limits = PipelineLimits::default();
    let (steps, explicit_passthrough) = match direction {
        PipelineDirection::Write => (
            vec![maskura_gateway::pipeline::PipelineStep {
                component_hash: component_hash.to_string(),
                plugin_version_id: None,
                enabled: true,
                version: Some("1.0.0".to_string()),
                config_json: Some(config_json.to_string()),
                capabilities: maskura_gateway::plugin_registry::PluginCapabilities::default(),
                sensitive_grant: maskura_wasm_runtime::SensitiveGrant {
                    entropy_seed: true,
                    ..maskura_wasm_runtime::SensitiveGrant::NONE
                },
                world: maskura_gateway::plugin_registry::OBJECT_WORLD.to_string(),
            }],
            false,
        ),
        PipelineDirection::Read => (Vec::new(), true),
    };
    let fingerprint = maskura_gateway::pipeline::resolution_fingerprint_scoped(
        direction,
        REVISION,
        &steps,
        explicit_passthrough,
        limits,
        None,
        None,
        maskura_gateway::pipeline::PipelineScope::Encrypted,
    );
    PipelineResolution {
        locator: PipelineLocator {
            revision: REVISION.to_string(),
            fingerprint,
            assignment_id: None,
        },
        steps,
        policy_generation: None,
        explicit_passthrough,
        limits,
        scope: maskura_gateway::pipeline::PipelineScope::Encrypted,
    }
}

#[async_trait::async_trait]
impl PipelineResolver for EncryptedScopeResolver {
    async fn resolve(
        &self,
        workspace_id: &str,
        bucket: &str,
        direction: PipelineDirection,
    ) -> Result<PipelineResolution, maskura_error::MaskuraError> {
        self.inner.resolve(workspace_id, bucket, direction).await
    }

    async fn resolve_for_key(
        &self,
        _workspace_id: &str,
        bucket: &str,
        key: &str,
        direction: PipelineDirection,
    ) -> Result<Option<PipelineResolution>, maskura_error::MaskuraError> {
        if !self.active.load(Ordering::SeqCst) || bucket != "secure" || !key.starts_with("exports/")
        {
            return Ok(None);
        }
        Ok(Some(encrypted_resolution(
            &self.component_hash,
            &self.config_json,
            direction,
        )))
    }
}

async fn encrypted_state() -> (Arc<AppState>, Arc<AtomicBool>) {
    let config = test_config();
    let mut state = build_state_with_pipeline_template(
        Arc::new(NoopControlPlane),
        fixture_wrapping(),
        Arc::new(InMemoryWorkspaceStorageRepository::new()),
        test_pipeline_template(),
        &config,
    )
    .await
    .expect("build encrypted-scope state");
    let bytes = object_component_bytes();
    let component_hash = sha_hex(&bytes);
    let (public, _) = recipient();
    let config_json = serde_json::json!({
        "chunk_size": CHUNK,
        "key_id": KEY_ID,
        "public_key": public.to_pem().trim(),
    })
    .to_string();
    let active = Arc::new(AtomicBool::new(true));
    let inner = state.gateway.resolver.clone().expect("resolver configured");
    let source = state
        .gateway
        .component_source
        .clone()
        .expect("component source configured");
    let gateway = state.gateway.as_ref().clone().with_resolver(
        Arc::new(EncryptedScopeResolver {
            inner,
            active: Arc::clone(&active),
            component_hash,
            config_json,
        }),
        Arc::new(ObjectComponentSource {
            bytes,
            inner: source,
        }),
    );
    Arc::get_mut(&mut state)
        .expect("test state is uniquely owned")
        .gateway = Arc::new(gateway);
    (state, active)
}

fn put(
    uri: &str,
    content_type: &str,
    body: &[u8],
    headers: &[(&'static str, String)],
) -> Request<Body> {
    add_headers(
        Request::builder()
            .method("PUT")
            .uri(uri)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body.to_vec()))
            .unwrap(),
        headers,
    )
}

fn request(
    method: &str,
    uri: &str,
    body: Option<Vec<u8>>,
    headers: &[(&'static str, String)],
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/xml");
    }
    add_headers(
        builder.body(Body::from(body.unwrap_or_default())).unwrap(),
        headers,
    )
}

async fn body_of(response: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body")
        .to_vec()
}

fn client_decrypt(private: &HybridPrivateKey, envelope: &[u8]) -> Vec<u8> {
    let (plaintext, summary) =
        decrypt_bytes(private, envelope).expect("committed ciphertext must decrypt");
    assert_eq!(summary.key_id, KEY_ID);
    plaintext
}

#[tokio::test]
async fn encrypted_put_stores_ciphertext_and_serves_it_with_markers() {
    let (state, _active) = encrypted_state().await;
    let app = build_router(state.clone());
    let (access_key, secret_key) = make_key(&state).await;
    let headers = auth_headers(&access_key, &secret_key);
    let (_, private) = recipient();
    let plaintext = b"binary payload that must never be stored in the clear".to_vec();

    let response = app
        .clone()
        .oneshot(put(
            "/secure/exports/a.bin",
            "image/png",
            &plaintext,
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{:?}",
        String::from_utf8_lossy(&body_of(response).await)
    );

    let response = app
        .clone()
        .oneshot(request("GET", "/secure/exports/a.bin", None, &headers))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let headers_map = response.headers().clone();
    let stored = body_of(response).await;
    assert!(
        looks_like_object_envelope(&stored),
        "stored bytes must be the envelope"
    );
    assert_ne!(stored, plaintext);
    assert_eq!(client_decrypt(&private, &stored), plaintext);
    assert_eq!(
        headers_map
            .get("content-type")
            .map(|value| value.to_str().unwrap()),
        Some("application/octet-stream")
    );
    assert_eq!(
        headers_map
            .get("x-amz-meta-maskura-encryption")
            .map(|value| value.to_str().unwrap()),
        Some(ENCRYPTION_MARKER)
    );
    assert_eq!(
        headers_map
            .get("x-amz-meta-maskura-key-id")
            .map(|value| value.to_str().unwrap()),
        Some(hex::encode(KEY_ID).as_str())
    );
    assert_eq!(
        headers_map
            .get("x-amz-meta-maskura-original-content-type")
            .map(|value| value.to_str().unwrap()),
        Some("image/png")
    );

    // HEAD carries ciphertext metadata.
    let response = app
        .clone()
        .oneshot(request("HEAD", "/secure/exports/a.bin", None, &headers))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .map(|value| value.to_str().unwrap().parse::<usize>().unwrap()),
        Some(stored.len())
    );
    assert_eq!(
        response
            .headers()
            .get("x-amz-meta-maskura-encryption")
            .map(|value| value.to_str().unwrap()),
        Some(ENCRYPTION_MARKER)
    );

    // Range serves ciphertext slices.
    let mut range = headers.clone();
    range.push(("range", "bytes=0-7".to_string()));
    let response = app
        .clone()
        .oneshot(request("GET", "/secure/exports/a.bin", None, &range))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(body_of(response).await, &stored[..8]);

    // `x-maskura-process: read` never decrypts.
    let mut process = headers.clone();
    process.push(("x-maskura-process", "read".to_string()));
    let response = app
        .clone()
        .oneshot(request("GET", "/secure/exports/a.bin", None, &process))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_of(response).await, stored);

    // partNumber fails closed on encrypted GETs.
    let response = app
        .clone()
        .oneshot(request(
            "GET",
            "/secure/exports/a.bin?partNumber=1",
            None,
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Non-matching keys keep the normal pipeline: the base read assignment
    // (a record pipeline) rejects this octet-stream object instead of the
    // encrypted raw path — proving the scope did NOT apply.
    let response = app
        .clone()
        .oneshot(put(
            "/secure/plain/b.bin",
            "application/octet-stream",
            b"plain",
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = app
        .clone()
        .oneshot(request("GET", "/secure/plain/b.bin", None, &headers))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        String::from_utf8_lossy(&body_of(response).await).contains("transformed-read"),
        "non-matching key must not take the encrypted raw read path"
    );
}

#[tokio::test]
async fn marker_gate_denies_pre_rule_objects_and_reserved_names_are_rejected() {
    let (state, active) = encrypted_state().await;
    let app = build_router(state.clone());
    let (access_key, secret_key) = make_key(&state).await;
    let headers = auth_headers(&access_key, &secret_key);

    // Write a plaintext object while no rule matches (pre-rule state).
    active.store(false, Ordering::SeqCst);
    let response = app
        .clone()
        .oneshot(put(
            "/secure/exports/legacy.bin",
            "application/octet-stream",
            b"legacy plaintext",
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // The rule takes effect: the old plaintext object must not be served as
    // if it were protected.
    active.store(true, Ordering::SeqCst);
    let response = app
        .clone()
        .oneshot(request("GET", "/secure/exports/legacy.bin", None, &headers))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = app
        .clone()
        .oneshot(request(
            "HEAD",
            "/secure/exports/legacy.bin",
            None,
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    // Rewriting the key through the encrypted path makes it readable.
    let response = app
        .clone()
        .oneshot(put(
            "/secure/exports/legacy.bin",
            "application/octet-stream",
            b"now encrypted",
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = app
        .clone()
        .oneshot(request("GET", "/secure/exports/legacy.bin", None, &headers))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let envelope = body_of(response).await;
    let (_, private) = recipient();
    assert_eq!(client_decrypt(&private, &envelope), b"now encrypted");

    // Reserved marker names are customer-rejected on every write path.
    let mut spoof = headers.clone();
    spoof.push((
        "x-amz-meta-maskura-encryption",
        ENCRYPTION_MARKER.to_string(),
    ));
    let response = app
        .clone()
        .oneshot(put(
            "/secure/exports/spoof.bin",
            "application/octet-stream",
            b"spoof",
            &spoof,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let mut spoof = headers.clone();
    spoof.push(("x-amz-meta-maskura-key-id", "6162".to_string()));
    let response = app
        .clone()
        .oneshot(put(
            "/secure/plain/spoof.bin",
            "application/octet-stream",
            b"spoof",
            &spoof,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
