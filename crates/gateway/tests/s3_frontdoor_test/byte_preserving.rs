//! Byte-preserving storage scopes and conditional writes (ADR 0036/0037).
//!
//! An external table catalog (for example an Iceberg REST catalog) owns its
//! commit lifecycle. The operator declares its bucket/prefix as a
//! byte-preserving scope; covered keys are stored and served exactly as
//! written, with no table classification and no format adapter. These tests
//! pin that matrix, the config/selection boundary, and the conditional-write
//! contract on the real router.

use super::*;

use maskura_gateway::byte_preserving::BytePreservingScopes;
use maskura_gateway::sigv4::SigV4Policy;

/// Builds state with the Iceberg gate in the requested position and the
/// operator scope set. The scope is normally parsed from the environment at
/// startup; tests override the validated value on a uniquely-owned state so
/// parallel tests never race on process globals.
async fn scoped_state(gate_open: bool, scopes: Option<&str>) -> Arc<AppState> {
    let mut config = test_config();
    config.features.enable_iceberg = gate_open;
    let mut state = build_state_with_pipeline_template(
        Arc::new(NoopControlPlane),
        fixture_wrapping(),
        Arc::new(InMemoryWorkspaceStorageRepository::new()),
        test_pipeline_template(),
        &config,
    )
    .await
    .expect("build scoped state");
    Arc::get_mut(&mut state)
        .expect("test state is uniquely owned")
        .byte_preserving = BytePreservingScopes::parse(scopes).expect("valid scope configuration");
    state
}

fn put_request(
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

fn simple_request(method: &str, uri: &str, headers: &[(&'static str, String)]) -> Request<Body> {
    add_headers(
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap(),
        headers,
    )
}

async fn read_body(response: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body")
        .to_vec()
}

/// A first table metadata document, exactly as a catalog writes it: unusual
/// spacing and key order prove the bytes are never re-serialized.
const FIRST_METADATA_JSON: &[u8] =
    br#"{ "format-version" : 2,  "location":"s3://warehouse/probe",  "schemas": [] }"#;

#[tokio::test]
async fn scope_stores_catalog_objects_byte_for_byte() {
    let state = scoped_state(false, Some("warehouse/probe")).await;
    let app = build_router(state.clone());
    let (access_key, secret_key) = make_key(&state).await;
    let headers = auth_headers(&access_key, &secret_key);
    let metadata_uri = "/warehouse/probe/metadata/00000-probe.metadata.json";

    // The exact reported failure: a first metadata JSON write. Gate closed,
    // content type octet-stream.
    let response = app
        .clone()
        .oneshot(put_request(
            metadata_uri,
            "application/octet-stream",
            FIRST_METADATA_JSON,
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "in-scope catalog write must not hit the Iceberg gate"
    );

    // `application/json` would be re-serialized by the record decoder; the
    // scope must bypass it.
    let json_uri = "/warehouse/probe/metadata/00001-probe.metadata.json";
    let json_body = br#"{ "format-version" : 2,  "snapshots": [ { "snapshot-id": 1 } ] }"#;
    let response = app
        .clone()
        .oneshot(put_request(
            json_uri,
            "application/json",
            json_body,
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Manifest and data-file media types select adapters outside the scope.
    let manifest = b"Obj\x01manifest-bytes";
    let data_file = b"PAR1parquet-bytes";
    for (uri, content_type, body) in [
        (
            "/warehouse/probe/metadata/snap-1-0-x.avro",
            "application/avro",
            manifest.as_slice(),
        ),
        (
            "/warehouse/probe/data/00000-0-x.parquet",
            "application/vnd.apache.parquet",
            data_file.as_slice(),
        ),
        (
            "/warehouse/probe/metadata/version-hint.text",
            "text/plain",
            b"0\n".as_slice(),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(put_request(uri, content_type, body, &headers))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{uri} round trip");
    }

    for (uri, content_type, expected) in [
        (
            metadata_uri,
            "application/octet-stream",
            FIRST_METADATA_JSON,
        ),
        (json_uri, "application/json", json_body.as_slice()),
        (
            "/warehouse/probe/metadata/snap-1-0-x.avro",
            "application/avro",
            manifest.as_slice(),
        ),
        (
            "/warehouse/probe/data/00000-0-x.parquet",
            "application/vnd.apache.parquet",
            data_file.as_slice(),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(simple_request("GET", uri, &headers))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{uri} read");
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some(content_type),
            "{uri} content type is preserved"
        );
        assert_eq!(read_body(response).await, expected, "{uri} bytes");
    }

    // HEAD serves the stored metadata: catalogs depend on it.
    let response = app
        .clone()
        .oneshot(simple_request("HEAD", metadata_uri, &headers))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some(FIRST_METADATA_JSON.len().to_string().as_str())
    );

    // Conditional writes work inside the scope: catalogs use them to guard a
    // first commit.
    let mut create = headers.clone();
    create.push(("if-none-match", "*".to_string()));
    let response = app
        .clone()
        .oneshot(put_request(
            "/warehouse/probe/metadata/00002-probe.metadata.json",
            "application/octet-stream",
            FIRST_METADATA_JSON,
            &create,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = app
        .oneshot(put_request(
            "/warehouse/probe/metadata/00002-probe.metadata.json",
            "application/octet-stream",
            FIRST_METADATA_JSON,
            &create,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn scope_round_trips_signed_fixed_length_and_chunked_puts() {
    use aws_sigv4::http_request::SignableBody;
    use base64::Engine as _;
    use crc::{CRC_32_ISO_HDLC, Crc};

    let mut state = scoped_state(false, Some("warehouse")).await;
    Arc::get_mut(&mut state)
        .expect("test state is uniquely owned")
        .sigv4_policy = SigV4Policy::new("us-east-1", true);
    let app = build_router(state.clone());
    let (access_key, secret_key) = make_key(&state).await;

    let fixed_uri = "http://maskura.local/warehouse/fixed/metadata/00000-fixed.metadata.json";
    let request = signed_request(
        &access_key,
        &secret_key,
        "PUT",
        fixed_uri,
        FIRST_METADATA_JSON,
        &[("content-type", "application/octet-stream")],
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "fixed-length signed PUT");

    // AWS SigV4 streaming framing (`aws-chunked`), the transport shape the
    // reported catalog request used.
    let chunked_uri = "http://maskura.local/warehouse/chunked/metadata/00000-chunked.metadata.json";
    let crc = Crc::<u32>::new(&CRC_32_ISO_HDLC);
    let checksum = base64::engine::general_purpose::STANDARD
        .encode(crc.checksum(FIRST_METADATA_JSON).to_be_bytes());
    let framed = format!(
        "{:X}\r\n{}\r\n0\r\nx-amz-checksum-crc32:{checksum}\r\n\r\n",
        FIRST_METADATA_JSON.len(),
        String::from_utf8_lossy(FIRST_METADATA_JSON)
    );
    let decoded_length = FIRST_METADATA_JSON.len().to_string();
    let request = signed_request_with_signable(
        &access_key,
        &secret_key,
        "PUT",
        chunked_uri,
        framed.as_bytes(),
        &[
            ("content-type", "application/octet-stream"),
            ("content-encoding", "aws-chunked"),
            ("x-amz-decoded-content-length", decoded_length.as_str()),
            ("x-amz-sdk-checksum-algorithm", "CRC32"),
            ("x-amz-trailer", "x-amz-checksum-crc32"),
        ],
        SignableBody::StreamingUnsignedPayloadTrailer,
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "chunked signed PUT");

    for uri in [
        "/warehouse/fixed/metadata/00000-fixed.metadata.json",
        "/warehouse/chunked/metadata/00000-chunked.metadata.json",
    ] {
        let response = app
            .clone()
            .oneshot(simple_request(
                "GET",
                uri,
                &auth_headers(&access_key, &secret_key),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        assert_eq!(
            read_body(response).await,
            FIRST_METADATA_JSON,
            "{uri} bytes"
        );
    }
}

/// AWS SigV4 chunk signing (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`), the exact
/// transport the reported catalog request used. The seed signature comes from
/// the normal request signer; the chunk signatures are derived from it.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac as _};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn signing_key(secret: &str, date: &str) -> [u8; 32] {
    let date_key = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let region_key = hmac_sha256(&date_key, b"us-east-1");
    let service_key = hmac_sha256(&region_key, b"s3");
    hmac_sha256(&service_key, b"aws4_request")
}

fn chunk_signature(
    key: &[u8; 32],
    timestamp: &str,
    scope: &str,
    previous: &str,
    data: &[u8],
) -> String {
    use sha2::Digest as _;
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{}\n{}",
        timestamp,
        scope,
        previous,
        hex::encode(sha2::Sha256::digest(b"")),
        hex::encode(sha2::Sha256::digest(data)),
    );
    hex::encode(hmac_sha256(key, string_to_sign.as_bytes()))
}

fn chunk_signed_put(
    access_key: &str,
    secret: &str,
    uri: &str,
    content_type: &str,
    data: &[u8],
) -> Request<Body> {
    use aws_sigv4::http_request::SignableBody;
    let decoded_length = data.len().to_string();
    let request = signed_request_with_signable(
        access_key,
        secret,
        "PUT",
        uri,
        data,
        &[
            ("content-type", content_type),
            ("content-encoding", "aws-chunked"),
            ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
            ("x-amz-decoded-content-length", decoded_length.as_str()),
        ],
        SignableBody::Precomputed("STREAMING-AWS4-HMAC-SHA256-PAYLOAD".to_string()),
    );
    let authorization = request
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .expect("signed request carries authorization")
        .to_string();
    let timestamp = request
        .headers()
        .get("x-amz-date")
        .and_then(|value| value.to_str().ok())
        .expect("signed request carries x-amz-date")
        .to_string();
    let seed = authorization
        .rsplit("Signature=")
        .next()
        .expect("authorization carries a signature")
        .trim()
        .to_string();
    let credential = authorization
        .split("Credential=")
        .nth(1)
        .and_then(|value| value.split(',').next())
        .expect("authorization carries a credential scope");
    let scope = credential
        .split_once('/')
        .map(|(_, scope)| scope)
        .expect("credential scope");
    let key = signing_key(secret, &timestamp[..8]);
    let mut framed = String::new();
    let signature = chunk_signature(&key, &timestamp, scope, &seed, data);
    framed.push_str(&format!(
        "{:X};chunk-signature={signature}\r\n{}\r\n",
        data.len(),
        String::from_utf8_lossy(data)
    ));
    let final_signature = chunk_signature(&key, &timestamp, scope, &signature, b"");
    framed.push_str(&format!("0;chunk-signature={final_signature}\r\n\r\n"));
    let (parts, _) = request.into_parts();
    Request::from_parts(parts, Body::from(framed))
}

#[tokio::test]
async fn scope_round_trips_chunk_signed_sigv4_puts() {
    let mut state = scoped_state(false, Some("warehouse")).await;
    Arc::get_mut(&mut state)
        .expect("test state is uniquely owned")
        .sigv4_policy = SigV4Policy::new("us-east-1", true);
    let app = build_router(state.clone());
    let (access_key, secret_key) = make_key(&state).await;
    let uri = "http://maskura.local/warehouse/signed/metadata/00000-signed.metadata.json";
    let read_uri = "/warehouse/signed/metadata/00000-signed.metadata.json";
    let headers = auth_headers(&access_key, &secret_key);

    let response = app
        .clone()
        .oneshot(chunk_signed_put(
            &access_key,
            &secret_key,
            uri,
            "application/octet-stream",
            FIRST_METADATA_JSON,
        ))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "chunk-signed SigV4 PUT must store the catalog object"
    );
    let response = app
        .clone()
        .oneshot(simple_request("GET", read_uri, &headers))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(read_body(response).await, FIRST_METADATA_JSON);

    // A tampered chunk signature is rejected and stores nothing new.
    let tampered_uri = "http://maskura.local/warehouse/signed/metadata/00001-signed.metadata.json";
    let request = chunk_signed_put(
        &access_key,
        &secret_key,
        tampered_uri,
        "application/octet-stream",
        FIRST_METADATA_JSON,
    );
    let (mut parts, body) = request.into_parts();
    let framed = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let mut tampered = String::from_utf8(framed.to_vec()).unwrap();
    let signature_start = tampered.find("chunk-signature=").unwrap() + "chunk-signature=".len();
    let replacement = if tampered.as_bytes()[signature_start] == b'a' {
        "b"
    } else {
        "a"
    };
    tampered.replace_range(signature_start..signature_start + 1, replacement);
    parts
        .headers
        .insert(header::CONTENT_LENGTH, tampered.len().into());
    let request = Request::from_parts(parts, Body::from(tampered));
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "a tampered chunk signature must fail closed"
    );
    assert!(
        state
            .store
            .get("warehouse", "signed/metadata/00001-signed.metadata.json")
            .is_none()
    );
}

#[tokio::test]
async fn the_scope_cannot_be_selected_by_a_request() {
    let gate_closed = scoped_state(false, Some("warehouse/probe")).await;
    let app = build_router(gate_closed.clone());
    let (access_key, secret_key) = make_key(&gate_closed).await;
    let mut headers = auth_headers(&access_key, &secret_key);

    // A header, a query parameter, and a key suffix cannot grant the scope.
    headers.extend([
        ("x-maskura-byte-preserving", "1".to_string()),
        ("x-maskura-storage-mode", "byte-preserving".to_string()),
    ]);
    for uri in [
        // Outside the declared prefix inside the bucket.
        "/warehouse/other/metadata/00000-probe.metadata.json",
        // A sibling prefix that shares the covered prefix's characters.
        "/warehouse/probe2/metadata/00000-probe.metadata.json",
        // Outside the declared bucket, with the would-be selector in the query.
        "/other/probe/metadata/00000-probe.metadata.json?byte-preserving=1",
    ] {
        let response = app
            .clone()
            .oneshot(put_request(
                uri,
                "application/octet-stream",
                FIRST_METADATA_JSON,
                &headers,
            ))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::NOT_IMPLEMENTED,
            "{uri} must keep the default gate-closed rejection"
        );
    }

    // The covered key still works against the same state.
    let response = app
        .clone()
        .oneshot(put_request(
            "/warehouse/probe/metadata/00000-probe.metadata.json",
            "application/octet-stream",
            FIRST_METADATA_JSON,
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_same_key_outside_the_scope_keeps_the_adapter_verdict() {
    // Gate closed: 501 before the body is read, nothing stored.
    let closed = scoped_state(false, Some("warehouse")).await;
    let app = build_router(closed.clone());
    let (access_key, secret_key) = make_key(&closed).await;
    let headers = auth_headers(&access_key, &secret_key);
    let uri = "/bucket/probe/metadata/00000-probe.metadata.json";
    let response = app
        .clone()
        .oneshot(put_request(
            uri,
            "application/octet-stream",
            FIRST_METADATA_JSON,
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    assert!(
        closed
            .store
            .get("bucket", "probe/metadata/00000-probe.metadata.json")
            .is_none()
    );

    // Gate open: the adapter still demands an existing table state.
    let open = scoped_state(true, Some("warehouse")).await;
    let app = build_router(open.clone());
    let (access_key, secret_key) = make_key(&open).await;
    let headers = auth_headers(&access_key, &secret_key);
    let response = app
        .clone()
        .oneshot(put_request(
            uri,
            "application/octet-stream",
            FIRST_METADATA_JSON,
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "processed scope keeps the missing-metadata rejection"
    );
}

#[tokio::test]
async fn invalid_credentials_and_checksums_are_still_rejected_in_scope() {
    let state = scoped_state(false, Some("warehouse")).await;
    let app = build_router(state.clone());
    let (access_key, secret_key) = make_key(&state).await;
    let uri = "/warehouse/probe/metadata/00000-probe.metadata.json";

    let response = app
        .clone()
        .oneshot(put_request(
            uri,
            "application/octet-stream",
            FIRST_METADATA_JSON,
            &auth_headers(&access_key, "not-the-secret"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(
        state
            .store
            .get("warehouse", "probe/metadata/00000-probe.metadata.json")
            .is_none()
    );

    let mut headers = auth_headers(&access_key, &secret_key);
    headers.push(("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==".to_string()));
    let response = app
        .clone()
        .oneshot(put_request(
            uri,
            "application/octet-stream",
            FIRST_METADATA_JSON,
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "checksum mismatch stays rejected"
    );
    assert!(
        state
            .store
            .get("warehouse", "probe/metadata/00000-probe.metadata.json")
            .is_none()
    );
}

async fn object_etag(app: &Router, uri: &str, headers: &[(&'static str, String)]) -> String {
    let response = app
        .clone()
        .oneshot(simple_request("HEAD", uri, headers))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{uri} HEAD");
    response
        .headers()
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .expect("HEAD returns an entity tag")
        .to_string()
}

#[tokio::test]
async fn conditional_writes_compare_and_swap_and_keep_the_previous_object() {
    // Raw reads keep the mechanics observable; the conditional contract is
    // independent of the read pipeline (and of the byte-preserving scope,
    // which the last block exercises).
    let state = explicit_passthrough_test_state(None).await;
    let app = build_router(state.clone());
    let (access_key, secret_key) = make_key(&state).await;
    let headers = auth_headers(&access_key, &secret_key);
    let uri = "/demo/conditional.bin";

    let mut create = headers.clone();
    create.push(("if-none-match", "*".to_string()));
    let response = app
        .clone()
        .oneshot(put_request(
            uri,
            "application/octet-stream",
            b"first",
            &create,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "create-if-absent");

    // A second create-if-absent fails and leaves the first object unchanged.
    let response = app
        .clone()
        .oneshot(put_request(
            uri,
            "application/octet-stream",
            b"second",
            &create,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    let response = app
        .clone()
        .oneshot(simple_request("GET", uri, &headers))
        .await
        .unwrap();
    assert_eq!(read_body(response).await, b"first");

    let first_etag = object_etag(&app, uri, &headers).await;

    // A matching entity tag publishes the replacement.
    let mut matching = headers.clone();
    matching.push(("if-match", first_etag.clone()));
    let response = app
        .clone()
        .oneshot(put_request(
            uri,
            "application/octet-stream",
            b"second",
            &matching,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // A stale entity tag fails and the second object stays.
    let response = app
        .clone()
        .oneshot(put_request(
            uri,
            "application/octet-stream",
            b"third",
            &matching,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    let response = app
        .clone()
        .oneshot(simple_request("GET", uri, &headers))
        .await
        .unwrap();
    assert_eq!(read_body(response).await, b"second");

    // Combining both conditional headers is an invalid request.
    let mut both = headers.clone();
    both.push(("if-match", "*".to_string()));
    both.push(("if-none-match", "*".to_string()));
    let response = app
        .clone()
        .oneshot(put_request(uri, "application/octet-stream", b"x", &both))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// --- ADR 0038: resolver-provided signed key scopes (the hosted seam) ---

/// A resolver that declares a signed byte-preserving scope for one
/// bucket/prefix, delegating everything else to the inner resolver. The
/// returned resolution carries its own revision, exactly like the hosted
/// control plane's signed-route resolution.
struct KeyScopeResolver {
    inner: Arc<dyn PipelineResolver>,
    bucket: String,
    prefix: String,
    revision: &'static str,
}

#[async_trait::async_trait]
impl PipelineResolver for KeyScopeResolver {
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
        if bucket != self.bucket || !key.starts_with(&self.prefix) {
            return Ok(None);
        }
        let limits = PipelineLimits::default();
        let steps = Vec::new();
        let fingerprint =
            maskura_gateway::pipeline::resolution_fingerprint(direction, &steps, true, limits);
        Ok(Some(PipelineResolution {
            scope: maskura_gateway::pipeline::PipelineScope::Normal,
            locator: PipelineLocator {
                revision: self.revision.to_string(),
                fingerprint,
                assignment_id: None,
            },
            steps,
            policy_generation: None,
            explicit_passthrough: true,
            limits,
        }))
    }
}

/// State whose resolver declares the signed scope `warehouse/probe/`, with an
/// optional operator env scope and an optional recording control plane.
async fn resolver_scoped_state(
    gate_open: bool,
    env_scopes: Option<&str>,
    control: Option<Arc<dyn ControlPlane>>,
) -> Arc<AppState> {
    let mut config = test_config();
    config.features.enable_iceberg = gate_open;
    let mut state = build_state_with_pipeline_template(
        control.unwrap_or_else(|| Arc::new(NoopControlPlane)),
        fixture_wrapping(),
        Arc::new(InMemoryWorkspaceStorageRepository::new()),
        test_pipeline_template(),
        &config,
    )
    .await
    .expect("build resolver-scoped state");
    let state_mut = Arc::get_mut(&mut state).expect("test state is uniquely owned");
    state_mut.byte_preserving =
        BytePreservingScopes::parse(env_scopes).expect("valid scope configuration");
    let inner = state_mut
        .gateway
        .resolver
        .clone()
        .expect("resolver configured");
    let source = state_mut
        .gateway
        .component_source
        .clone()
        .expect("component source configured");
    let gateway = state_mut.gateway.as_ref().clone().with_resolver(
        Arc::new(KeyScopeResolver {
            inner,
            bucket: "warehouse".to_string(),
            prefix: "probe/".to_string(),
            revision: "signed-catalog-scope-v1",
        }),
        source,
    );
    state_mut.gateway = Arc::new(gateway);
    state
}

#[tokio::test]
async fn resolver_scope_stores_catalog_objects_byte_for_byte() {
    // No operator env scope: coverage comes only from the resolver's signed
    // key-aware declaration, exactly as in the hosted service.
    let state = resolver_scoped_state(false, None, None).await;
    let app = build_router(state.clone());
    let (access_key, secret_key) = make_key(&state).await;
    let headers = auth_headers(&access_key, &secret_key);
    let metadata_uri = "/warehouse/probe/metadata/00000-resolver.metadata.json";

    let response = app
        .clone()
        .oneshot(put_request(
            metadata_uri,
            "application/octet-stream",
            FIRST_METADATA_JSON,
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "a resolver-scoped catalog write must not hit the Iceberg gate"
    );

    let response = app
        .clone()
        .oneshot(simple_request("GET", metadata_uri, &headers))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(read_body(response).await, FIRST_METADATA_JSON);

    // The JSON content type would be re-serialized by the record decoder; the
    // signed scope must bypass it just like the operator scope.
    let json_uri = "/warehouse/probe/metadata/00001-resolver.metadata.json";
    let json_body = br#"{ "format-version" : 2,  "snapshots": [ { "snapshot-id": 1 } ] }"#;
    let response = app
        .clone()
        .oneshot(put_request(
            json_uri,
            "application/json",
            json_body,
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = app
        .clone()
        .oneshot(simple_request("GET", json_uri, &headers))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(read_body(response).await, json_body);
}

#[tokio::test]
async fn resolver_scope_uncovered_table_key_keeps_the_gate() {
    let state = resolver_scoped_state(false, None, None).await;
    let app = build_router(state.clone());
    let (access_key, secret_key) = make_key(&state).await;
    let headers = auth_headers(&access_key, &secret_key);

    // Outside the declared prefix the normal path is unchanged: gate closed,
    // table-root write fails closed with 501.
    let response = app
        .clone()
        .oneshot(put_request(
            "/warehouse/other/metadata/00000-uncovered.metadata.json",
            "application/octet-stream",
            FIRST_METADATA_JSON,
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
async fn resolver_scope_wins_over_the_operator_env_scope() {
    // Both sources cover the same key. The resolver's signed resolution must
    // execute: the recorded authorization carries its revision, not the env
    // scope's local revision.
    let control = Arc::new(RecordingMeteringControl::default());
    let state = resolver_scoped_state(false, Some("warehouse/probe"), Some(control.clone())).await;
    let app = build_router(state.clone());
    let (access_key, secret_key) = make_key(&state).await;
    let headers = auth_headers(&access_key, &secret_key);

    let response = app
        .clone()
        .oneshot(put_request(
            "/warehouse/probe/metadata/00000-precedence.metadata.json",
            "application/octet-stream",
            FIRST_METADATA_JSON,
            &headers,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let authorizations = control.authorizations.lock().unwrap().clone();
    assert!(
        authorizations
            .iter()
            .any(|(_, authorization)| authorization.pipeline_revision()
                == Some("signed-catalog-scope-v1")),
        "the resolver's signed resolution must win over the env scope: {authorizations:?}"
    );
    assert!(
        !authorizations
            .iter()
            .any(|(_, authorization)| authorization.pipeline_revision()
                == Some(maskura_gateway::byte_preserving::BYTE_PRESERVING_REVISION)),
        "the env scope's local revision must not execute when the resolver covers the key"
    );
}
