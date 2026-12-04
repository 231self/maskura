//! S3 object open/metadata helpers, reads, writes, and listings.
//!
//! Extracted from `server.rs`. Items are re-exported from [`crate::server`].

use super::*;
use maskura_pipeline_config::PolicyOperation;

use crate::policy_gate::{PolicyRequest, enforce_policy, policy_error_response};
use crate::s3_safety::{S3Missing, record_s3_client_failure};

/// Escape a value for inclusion in an S3 XML document.
pub(crate) fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// URL-encode a key for `encoding-type=url` list responses (S3 url-encoding:
/// everything except unreserved `A-Za-z0-9-_.~`).
pub(crate) fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) fn backend_resolver(state: &AppState) -> BackendResolver {
    BackendResolver::new(
        state.workspace_storage.clone(),
        state.service_storage.clone(),
        state.s3_client.clone(),
        state.store.clone(),
        state.explicit_single_tenant,
        state.workspace_endpoint_policy.clone(),
    )
    .with_file_store(state.file_store.clone())
}

fn local_appliance_read_allows_backend(
    resolution: &crate::pipeline::PipelineResolution,
    kind: BackendKind,
) -> bool {
    resolution.locator.revision != crate::pipeline::LOCAL_APPLIANCE_REVISION
        || kind == BackendKind::File
}

#[cfg(test)]
mod local_appliance_backend_tests {
    use super::*;
    use crate::pipeline::{LocalAppliancePipelineResolver, PipelineDirection, PipelineResolver};

    #[tokio::test]
    async fn default_appliance_read_denies_external_destinations() {
        let registry = Arc::new(PluginRegistry::new());
        let resolver = LocalAppliancePipelineResolver::new(registry).unwrap();
        let resolution = resolver
            .resolve("root", "maskura", PipelineDirection::Read)
            .await
            .unwrap();
        assert!(local_appliance_read_allows_backend(
            &resolution,
            BackendKind::File
        ));
        for kind in [
            BackendKind::PresignedHttp,
            BackendKind::PerUserS3,
            BackendKind::Managed,
            BackendKind::GlobalS3,
            BackendKind::Memory,
        ] {
            assert!(!local_appliance_read_allows_backend(&resolution, kind));
        }
    }
}

pub(crate) async fn resolve_backend(
    state: &AppState,
    auth: &Auth,
    headers: &HeaderMap,
    operation: StorageOperation,
) -> Result<crate::backend::ResolvedBackendSelection, String> {
    backend_resolver(state)
        .resolve_with_routing(auth.workspace_id(), headers, operation)
        .await
}

/// Freeze managed placement from authority metadata before the policy gate
/// (check/use discipline). Reads must execute against the physical targets
/// recorded at write time, never a re-placed rendezvous of a mutable ring.
/// Non-managed backends and objects without authority are left unchanged.
pub(crate) async fn freeze_read_placement(
    selection: &mut crate::backend::ResolvedBackendSelection,
    workspace_id: &str,
    bucket: &str,
    key: &str,
) {
    let crate::backend::ResolvedBackend::Managed(storage) = &selection.backend else {
        return;
    };
    let logical = crate::managed::LogicalObjectKey::new(workspace_id, bucket, key);
    match storage.get_authority(&logical).await {
        Ok(Some(authority)) => {
            selection.freeze_managed_placement(
                authority.primary_backend_id,
                authority.replica_backend_id,
            );
        }
        Ok(None) => {}
        Err(error) => {
            warn!(
                %error,
                "managed authority lookup failed; proceeding without frozen placement"
            );
        }
    }
}

pub(crate) fn backend_resolution_error_response(key: &str) -> axum::response::Response {
    warn!("workspace backend resolution failed");
    s3_error::service_unavailable(key, "workspace storage is unavailable")
}

#[derive(Debug)]
pub(crate) enum OpenObjectError {
    FileVersion(crate::file_store::FileStoreError),
    UnsupportedVersion,
    NotFound,
    InvalidRange { object_length: u64 },
    Rejected(String),
    Backend(String),
    S3(S3Failure),
    PresignedTransport(PresignedTransportFailure),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PresignedTransportFailure {
    Timeout,
    Connect,
    Request,
}

impl PresignedTransportFailure {
    pub(crate) fn from_reqwest(error: &reqwest::Error) -> Self {
        if error.is_timeout() {
            Self::Timeout
        } else if error.is_connect() {
            Self::Connect
        } else {
            Self::Request
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Connect => "connect",
            Self::Request => "request",
        }
    }
}

/// S3-faithful error document for a failed S3-backend request: documented
/// missing conditions mirror S3's own typed 404 responses instead of surfacing
/// as opaque `InternalError` failures.
pub(crate) fn s3_failure_response(
    bucket: &str,
    key: &str,
    failure: S3Failure,
) -> axum::response::Response {
    match failure.missing() {
        Some(S3Missing::Bucket) => s3_error::no_such_bucket(bucket),
        Some(S3Missing::Object) => s3_error::no_such_key(key),
        None => s3_error::internal_error(key, failure.client_message()),
    }
}

pub(crate) fn open_error_response(
    bucket: &str,
    key: &str,
    error: OpenObjectError,
) -> axum::response::Response {
    match error {
        OpenObjectError::FileVersion(error) => {
            super::s3_versioning::file_error_response(key, error)
        }
        OpenObjectError::UnsupportedVersion => s3_error::not_implemented(key),
        OpenObjectError::NotFound => s3_error::no_such_key(key),
        OpenObjectError::InvalidRange { object_length } => {
            s3_error::invalid_range(key, object_length)
        }
        OpenObjectError::Rejected(detail) => {
            drop(detail);
            warn!(error_category = "policy", "presigned source rejected");
            s3_error::access_denied(key)
        }
        OpenObjectError::Backend(detail) => {
            drop(detail);
            warn!(error_category = "backend", "backend read failed");
            s3_error::internal_error(key, "backend read failed")
        }
        OpenObjectError::S3(failure) => s3_failure_response(bucket, key, failure),
        OpenObjectError::PresignedTransport(failure) => {
            warn!(
                category = failure.as_str(),
                "presigned source transport failed"
            );
            s3_error::internal_error(key, "presigned backend request failed")
        }
    }
}

pub(crate) fn insert_header(
    metadata: &mut ObjectMetadata,
    name: &'static str,
    value: Option<&str>,
) {
    if let Some(value) = value {
        metadata.insert(HeaderName::from_static(name), value);
    }
}

pub(crate) fn insert_number<T: ToString>(
    metadata: &mut ObjectMetadata,
    name: &'static str,
    value: Option<T>,
) {
    if let Some(value) = value {
        metadata.insert(HeaderName::from_static(name), value.to_string());
    }
}

pub(crate) fn http_date(millis: i64) -> Option<String> {
    aws_smithy_types::DateTime::from_millis(millis)
        .fmt(DateTimeFormat::HttpDate)
        .ok()
}

pub(crate) fn s3_response_body(
    body: aws_sdk_s3::primitives::ByteStream,
    operation: &'static str,
) -> axum::body::Body {
    axum::body::Body::new(body.into_inner().map_err(move |_| {
        std::io::Error::other(crate::s3_safety::record_s3_body_failure(operation))
    }))
}

pub(crate) fn s3_get_metadata(
    output: &aws_sdk_s3::operation::get_object::GetObjectOutput,
) -> ObjectMetadata {
    let mut metadata = ObjectMetadata {
        version_id: output.version_id.clone(),
        ..ObjectMetadata::default()
    };
    insert_number(&mut metadata, "content-length", output.content_length);
    insert_header(&mut metadata, "accept-ranges", output.accept_ranges());
    insert_header(&mut metadata, "content-range", output.content_range());
    insert_header(&mut metadata, "content-type", output.content_type());
    insert_header(&mut metadata, "content-encoding", output.content_encoding());
    insert_header(
        &mut metadata,
        "content-disposition",
        output.content_disposition(),
    );
    insert_header(&mut metadata, "content-language", output.content_language());
    insert_header(&mut metadata, "cache-control", output.cache_control());
    insert_header(&mut metadata, "etag", output.e_tag());
    insert_header(
        &mut metadata,
        "x-amz-checksum-crc32",
        output.checksum_crc32(),
    );
    insert_header(
        &mut metadata,
        "x-amz-checksum-crc32c",
        output.checksum_crc32_c(),
    );
    insert_header(
        &mut metadata,
        "x-amz-checksum-crc64nvme",
        output.checksum_crc64_nvme(),
    );
    insert_header(&mut metadata, "x-amz-checksum-sha1", output.checksum_sha1());
    insert_header(
        &mut metadata,
        "x-amz-checksum-sha256",
        output.checksum_sha256(),
    );
    insert_header(
        &mut metadata,
        "x-amz-checksum-sha512",
        output.checksum_sha512(),
    );
    insert_header(&mut metadata, "x-amz-checksum-md5", output.checksum_md5());
    insert_header(
        &mut metadata,
        "x-amz-checksum-xxhash64",
        output.checksum_xxhash64(),
    );
    insert_header(
        &mut metadata,
        "x-amz-checksum-xxhash3",
        output.checksum_xxhash3(),
    );
    insert_header(
        &mut metadata,
        "x-amz-checksum-xxhash128",
        output.checksum_xxhash128(),
    );
    insert_header(
        &mut metadata,
        "x-amz-checksum-type",
        output.checksum_type().map(|value| value.as_str()),
    );
    insert_header(&mut metadata, "x-amz-version-id", output.version_id());
    insert_number(&mut metadata, "x-amz-mp-parts-count", output.parts_count);
    insert_number(&mut metadata, "x-amz-missing-meta", output.missing_meta);
    insert_header(&mut metadata, "x-amz-expiration", output.expiration());
    insert_header(&mut metadata, "x-amz-restore", output.restore());
    insert_header(
        &mut metadata,
        "x-amz-website-redirect-location",
        output.website_redirect_location(),
    );
    if let Some(last_modified) = output.last_modified()
        && let Ok(value) = last_modified.fmt(DateTimeFormat::HttpDate)
    {
        metadata.insert(header::LAST_MODIFIED, value);
    }
    if let Some(user_metadata) = output.metadata() {
        for (name, value) in user_metadata {
            if let Ok(name) = HeaderName::from_bytes(format!("x-amz-meta-{name}").as_bytes()) {
                metadata.append(name, value);
            }
        }
    }
    metadata
}

pub(crate) fn s3_head_metadata(
    output: &aws_sdk_s3::operation::head_object::HeadObjectOutput,
) -> ObjectMetadata {
    let mut metadata = ObjectMetadata {
        version_id: output.version_id.clone(),
        ..ObjectMetadata::default()
    };
    insert_number(&mut metadata, "content-length", output.content_length);
    insert_header(&mut metadata, "accept-ranges", output.accept_ranges());
    insert_header(&mut metadata, "content-range", output.content_range());
    insert_header(&mut metadata, "content-type", output.content_type());
    insert_header(&mut metadata, "content-encoding", output.content_encoding());
    insert_header(
        &mut metadata,
        "content-disposition",
        output.content_disposition(),
    );
    insert_header(&mut metadata, "content-language", output.content_language());
    insert_header(&mut metadata, "cache-control", output.cache_control());
    insert_header(&mut metadata, "etag", output.e_tag());
    insert_header(
        &mut metadata,
        "x-amz-checksum-crc32",
        output.checksum_crc32(),
    );
    insert_header(
        &mut metadata,
        "x-amz-checksum-crc32c",
        output.checksum_crc32_c(),
    );
    insert_header(
        &mut metadata,
        "x-amz-checksum-crc64nvme",
        output.checksum_crc64_nvme(),
    );
    insert_header(&mut metadata, "x-amz-checksum-sha1", output.checksum_sha1());
    insert_header(
        &mut metadata,
        "x-amz-checksum-sha256",
        output.checksum_sha256(),
    );
    insert_header(
        &mut metadata,
        "x-amz-checksum-sha512",
        output.checksum_sha512(),
    );
    insert_header(&mut metadata, "x-amz-checksum-md5", output.checksum_md5());
    insert_header(
        &mut metadata,
        "x-amz-checksum-xxhash64",
        output.checksum_xxhash64(),
    );
    insert_header(
        &mut metadata,
        "x-amz-checksum-xxhash3",
        output.checksum_xxhash3(),
    );
    insert_header(
        &mut metadata,
        "x-amz-checksum-xxhash128",
        output.checksum_xxhash128(),
    );
    insert_header(
        &mut metadata,
        "x-amz-checksum-type",
        output.checksum_type().map(|value| value.as_str()),
    );
    insert_header(&mut metadata, "x-amz-version-id", output.version_id());
    insert_number(&mut metadata, "x-amz-mp-parts-count", output.parts_count);
    insert_number(&mut metadata, "x-amz-missing-meta", output.missing_meta);
    insert_header(&mut metadata, "x-amz-expiration", output.expiration());
    insert_header(&mut metadata, "x-amz-restore", output.restore());
    insert_header(
        &mut metadata,
        "x-amz-website-redirect-location",
        output.website_redirect_location(),
    );
    if let Some(last_modified) = output.last_modified()
        && let Ok(value) = last_modified.fmt(DateTimeFormat::HttpDate)
    {
        metadata.insert(header::LAST_MODIFIED, value);
    }
    if let Some(user_metadata) = output.metadata() {
        for (name, value) in user_metadata {
            if let Ok(name) = HeaderName::from_bytes(format!("x-amz-meta-{name}").as_bytes()) {
                metadata.append(name, value);
            }
        }
    }
    metadata
}

/// Body limits used for raw reads inside an encrypted scope: ciphertext is
/// legitimately larger than the plaintext source limit (ADR 0039).
pub(crate) fn ciphertext_read_limits(state: &AppState) -> BodyLimits {
    let mut limits = state.source_body_limits;
    limits.max_bytes = limits.max_bytes.max(state.max_pipeline_output_bytes);
    limits
}

/// Whether an object carries a well-formed whole-object encryption marker
/// set (operational guard; client-side envelope verification is
/// authoritative).
pub(crate) fn encryption_markers_present(metadata: &ObjectMetadata) -> bool {
    let encryption = metadata
        .headers
        .get("x-amz-meta-maskura-encryption")
        .and_then(|value| value.to_str().ok());
    if encryption != Some(maskura_object_crypto::envelope::ENCRYPTION_MARKER) {
        return false;
    }
    metadata
        .headers
        .get("x-amz-meta-maskura-key-id")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|key_id| crate::transaction::metadata::decode_key_id_hex(key_id).is_some())
}

pub(crate) fn forwarded_read_headers(headers: &HeaderMap) -> HeaderMap {
    let mut forwarded = HeaderMap::new();
    for name in [
        header::RANGE,
        header::IF_MATCH,
        header::IF_NONE_MATCH,
        header::IF_MODIFIED_SINCE,
        header::IF_UNMODIFIED_SINCE,
        HeaderName::from_static("x-amz-checksum-mode"),
    ] {
        for value in headers.get_all(&name) {
            forwarded.append(name.clone(), value.clone());
        }
    }
    forwarded
}

pub(crate) async fn open_http_object(
    state: &AppState,
    url: reqwest::Url,
    headers: &HeaderMap,
    head_only: bool,
) -> Result<OpenedObject, OpenObjectError> {
    let body_limits = state.source_body_limits;
    let client = state
        .presigned_http_policy
        .client_for(&url)
        .await
        .map_err(OpenObjectError::Rejected)?;
    let method = if head_only {
        reqwest::Method::HEAD
    } else {
        reqwest::Method::GET
    };
    let response = client
        .request(method, url)
        .headers(forwarded_read_headers(headers))
        .send()
        .await
        .map_err(|error| {
            OpenObjectError::PresignedTransport(PresignedTransportFailure::from_reqwest(&error))
        })?;
    if response.status().is_redirection() {
        return Err(OpenObjectError::Rejected(
            "presigned HTTP source redirects are forbidden".to_string(),
        ));
    }
    let response: axum::http::Response<reqwest::Body> = response.into();
    let (parts, body) = response.into_parts();
    let mut response_headers = parts.headers;
    filter_presigned_response_headers(&mut response_headers);
    let version_id = response_headers
        .get("x-amz-version-id")
        .or_else(|| response_headers.get("x-goog-generation"))
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);
    let metadata = ObjectMetadata {
        headers: response_headers,
        version_id,
    };
    let body = if head_only {
        axum::body::Body::empty()
    } else {
        axum::body::Body::new(body)
    };
    Ok(OpenedObject::new(parts.status, metadata, body, body_limits))
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ByteRange {
    pub(crate) start: u64,
    pub(crate) length: u64,
    pub(crate) content_range: Option<String>,
}

pub(crate) fn parse_byte_range(
    object_length: u64,
    range: Option<&str>,
) -> Result<ByteRange, OpenObjectError> {
    let invalid_range = || OpenObjectError::InvalidRange { object_length };
    let Some(range) = range else {
        return Ok(ByteRange {
            start: 0,
            length: object_length,
            content_range: None,
        });
    };
    let spec = range
        .strip_prefix("bytes=")
        .filter(|spec| !spec.contains(','))
        .ok_or_else(invalid_range)?;
    let (start, end) = spec.split_once('-').ok_or_else(invalid_range)?;
    if object_length == 0 {
        return Err(invalid_range());
    }
    let (start, end) = if start.is_empty() {
        let suffix = end.parse::<u64>().map_err(|_| invalid_range())?;
        if suffix == 0 {
            return Err(invalid_range());
        }
        (object_length.saturating_sub(suffix), object_length - 1)
    } else {
        let start = start.parse::<u64>().map_err(|_| invalid_range())?;
        let end = if end.is_empty() {
            object_length - 1
        } else {
            end.parse::<u64>().map_err(|_| invalid_range())?
        };
        if start >= object_length || start > end {
            return Err(invalid_range());
        }
        (start, end.min(object_length - 1))
    };
    Ok(ByteRange {
        start,
        length: end - start + 1,
        content_range: Some(format!("bytes {start}-{end}/{object_length}")),
    })
}

pub(crate) fn memory_range(
    data: &bytes::Bytes,
    range: Option<&str>,
) -> Result<(bytes::Bytes, Option<String>), OpenObjectError> {
    let selected = parse_byte_range(data.len() as u64, range)?;
    let start = usize::try_from(selected.start).expect("byte range start fits memory object");
    let length = usize::try_from(selected.length).expect("byte range length fits memory object");
    Ok((data.slice(start..start + length), selected.content_range))
}

/// Reproduces the initiation metadata FileStore persisted at multipart
/// completion: representation headers, `x-amz-meta-*` user metadata, the
/// tagging header, and the stored SHA-256 checksum.
pub(crate) fn apply_file_stored_headers(
    metadata: &mut ObjectMetadata,
    representation_headers: &std::collections::BTreeMap<String, String>,
    user_metadata: &std::collections::BTreeMap<String, String>,
    tags: &std::collections::BTreeMap<String, String>,
    checksum: Option<&LocalChecksumState>,
) {
    for (name, value) in representation_headers {
        if let Ok(name) = HeaderName::from_bytes(name.as_bytes()) {
            metadata.insert(name, value);
        }
    }
    for (name, value) in user_metadata {
        if let Ok(name) = HeaderName::from_bytes(format!("x-amz-meta-{name}").as_bytes()) {
            metadata.insert(name, value);
        }
    }
    if !tags.is_empty() {
        let joined = tags
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("&");
        metadata.insert(HeaderName::from_static("x-amz-tagging"), joined);
    }
    if let Some(state) = checksum.filter(|state| state.algorithm.eq_ignore_ascii_case("sha256")) {
        metadata.insert(
            HeaderName::from_static("x-amz-checksum-sha256"),
            &state.value,
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_backend_object(
    state: &AppState,
    backend: ResolvedBackend,
    auth: &Auth,
    bucket: &str,
    key: &str,
    headers: &HeaderMap,
    version: Option<&str>,
    head_only: bool,
    body_limits: BodyLimits,
) -> Result<OpenedObject, OpenObjectError> {
    if version.is_some() && !matches!(&backend, ResolvedBackend::File(_)) {
        return Err(OpenObjectError::UnsupportedVersion);
    }
    let range = headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok());
    match backend {
        ResolvedBackend::PresignedHttp(url) => {
            open_http_object(state, url, headers, head_only).await
        }
        ResolvedBackend::S3 { client, .. } => {
            let checksum_mode = headers
                .get("x-amz-checksum-mode")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.eq_ignore_ascii_case("enabled"));
            if head_only {
                let mut request = client.head_object().bucket(bucket).key(key);
                if checksum_mode {
                    request = request.checksum_mode(ChecksumMode::Enabled);
                }
                let output = request.send().await.map_err(|error| {
                    if error
                        .as_service_error()
                        .is_some_and(|service| service.is_not_found())
                    {
                        OpenObjectError::NotFound
                    } else {
                        OpenObjectError::S3(record_s3_client_failure("head_object", &error))
                    }
                })?;
                return Ok(OpenedObject::new(
                    StatusCode::OK,
                    s3_head_metadata(&output),
                    axum::body::Body::empty(),
                    body_limits,
                ));
            }
            let mut request = client.get_object().bucket(bucket).key(key);
            if let Some(range) = range {
                request = request.range(range);
            }
            if checksum_mode {
                request = request.checksum_mode(ChecksumMode::Enabled);
            }
            let output = request.send().await.map_err(|error| {
                if error
                    .as_service_error()
                    .is_some_and(|service| service.is_no_such_key())
                {
                    OpenObjectError::NotFound
                } else {
                    OpenObjectError::S3(record_s3_client_failure("get_object", &error))
                }
            })?;
            let status = if output.content_range.is_some() {
                StatusCode::PARTIAL_CONTENT
            } else {
                StatusCode::OK
            };
            let metadata = s3_get_metadata(&output);
            let body = s3_response_body(output.body, "get_object_body");
            Ok(OpenedObject::new(status, metadata, body, body_limits))
        }
        ResolvedBackend::Managed(storage) => {
            let logical = managed_logical_key(auth, bucket, key);
            let workspace_id = auth.workspace_id().as_str();
            if head_only {
                let output = if storage.managed_mode() == ManagedStreamingMode::Off
                    || (storage.managed_mode() == ManagedStreamingMode::Observe
                        && !storage
                            .has_authority(&logical)
                            .await
                            .map_err(|error| OpenObjectError::Backend(error.to_string()))?)
                {
                    storage
                        .head_output(&format!("{workspace_id}/{bucket}/{key}"))
                        .await
                } else {
                    storage
                        .head_authoritative(&logical)
                        .await
                        .map_err(|error| OpenObjectError::Backend(error.to_string()))?
                }
                .ok_or(OpenObjectError::NotFound)?;
                return Ok(OpenedObject::new(
                    StatusCode::OK,
                    s3_head_metadata(&output),
                    axum::body::Body::empty(),
                    body_limits,
                ));
            }
            let output = if storage.managed_mode() == ManagedStreamingMode::Off
                || (storage.managed_mode() == ManagedStreamingMode::Observe
                    && !storage
                        .has_authority(&logical)
                        .await
                        .map_err(|error| OpenObjectError::Backend(error.to_string()))?)
            {
                storage
                    .open(&format!("{workspace_id}/{bucket}/{key}"), range)
                    .await
            } else {
                storage
                    .open_authoritative(&logical, range)
                    .await
                    .map_err(|error| OpenObjectError::Backend(error.to_string()))?
            }
            .ok_or(OpenObjectError::NotFound)?;
            let status = if output.content_range.is_some() {
                StatusCode::PARTIAL_CONTENT
            } else {
                StatusCode::OK
            };
            let metadata = s3_get_metadata(&output);
            let body = s3_response_body(output.body, "managed_get_object_body");
            Ok(OpenedObject::new(status, metadata, body, body_limits))
        }
        ResolvedBackend::File(store) => {
            if head_only {
                let stored = store
                    .stored_meta_version(bucket, key, version)
                    .await
                    .map_err(OpenObjectError::FileVersion)?
                    .ok_or(OpenObjectError::NotFound)?;
                let mut metadata = ObjectMetadata::default();
                metadata.insert(header::CONTENT_LENGTH, stored.size.to_string());
                metadata.insert(header::CONTENT_TYPE, &stored.content_type);
                metadata.insert(header::ETAG, &stored.etag);
                metadata.insert(header::ACCEPT_RANGES, "bytes");
                if let Some(modified) = stored.last_modified_ms.and_then(http_date) {
                    metadata.insert(header::LAST_MODIFIED, modified);
                }
                apply_file_stored_headers(
                    &mut metadata,
                    &stored.representation_headers,
                    &stored.user_metadata,
                    &stored.tags,
                    stored.checksum.as_ref(),
                );
                if let Some(version) = stored.version_id {
                    metadata.insert(HeaderName::from_static("x-amz-version-id"), &version);
                    metadata.version_id = Some(version);
                }
                return Ok(OpenedObject::new(
                    StatusCode::OK,
                    metadata,
                    axum::body::Body::empty(),
                    body_limits,
                ));
            }
            let object = store
                .open_version(bucket, key, version)
                .await
                .map_err(OpenObjectError::FileVersion)?
                .ok_or(OpenObjectError::NotFound)?;
            let selected = parse_byte_range(object.object_length, range)?;
            let mut metadata = ObjectMetadata::default();
            metadata.insert(header::CONTENT_LENGTH, selected.length.to_string());
            metadata.insert(header::CONTENT_TYPE, &object.content_type);
            metadata.insert(header::ETAG, &object.etag);
            metadata.insert(header::ACCEPT_RANGES, "bytes");
            if let Some(modified) = object.last_modified_ms.and_then(http_date) {
                metadata.insert(header::LAST_MODIFIED, modified);
            }
            apply_file_stored_headers(
                &mut metadata,
                &object.representation_headers,
                &object.user_metadata,
                &object.tags,
                object.checksum.as_ref(),
            );
            if let Some(version) = &object.version_id {
                metadata.insert(HeaderName::from_static("x-amz-version-id"), version);
                metadata.version_id = Some(version.clone());
            }
            let object = object
                .into_range(selected.start, selected.length)
                .await
                .map_err(|error| OpenObjectError::Backend(error.to_string()))?;
            if let Some(content_range) = selected.content_range {
                metadata.insert(header::CONTENT_RANGE, content_range);
            }
            let status = if range.is_some() {
                StatusCode::PARTIAL_CONTENT
            } else {
                StatusCode::OK
            };
            let body = axum::body::Body::from_stream(ReaderStream::with_capacity(
                object.reader,
                state.source_body_limits.max_frame_bytes.max(1),
            ));
            Ok(OpenedObject::new(status, metadata, body, body_limits))
        }
        ResolvedBackend::Memory(store) => {
            if head_only {
                let (object, stored) = store
                    .get_with_metadata(bucket, key)
                    .ok_or(OpenObjectError::NotFound)?;
                let mut metadata = ObjectMetadata::default();
                metadata.insert(header::CONTENT_LENGTH, object.data.len().to_string());
                metadata.insert(header::CONTENT_TYPE, &object.content_type);
                metadata.insert(header::ETAG, &object.etag);
                metadata.insert(header::ACCEPT_RANGES, "bytes");
                apply_file_stored_headers(
                    &mut metadata,
                    &stored.representation_headers,
                    &stored.user_metadata,
                    &stored.tags,
                    None,
                );
                return Ok(OpenedObject::new(
                    StatusCode::OK,
                    metadata,
                    axum::body::Body::empty(),
                    body_limits,
                ));
            }
            let (object, stored) = store
                .get_with_metadata(bucket, key)
                .ok_or(OpenObjectError::NotFound)?;
            let (data, content_range) = memory_range(&object.data, range)?;
            let mut metadata = ObjectMetadata::default();
            metadata.insert(header::CONTENT_LENGTH, data.len().to_string());
            metadata.insert(header::CONTENT_TYPE, object.content_type);
            metadata.insert(header::ETAG, object.etag);
            metadata.insert(header::ACCEPT_RANGES, "bytes");
            apply_file_stored_headers(
                &mut metadata,
                &stored.representation_headers,
                &stored.user_metadata,
                &stored.tags,
                None,
            );
            if let Some(content_range) = content_range {
                metadata.insert(header::CONTENT_RANGE, content_range);
            }
            let status = if range.is_some() {
                StatusCode::PARTIAL_CONTENT
            } else {
                StatusCode::OK
            };
            let body = axum::body::Body::new(ChunkedBytesBody::new(
                data,
                state.source_body_limits.max_frame_bytes,
            ));
            Ok(OpenedObject::new(status, metadata, body, body_limits))
        }
    }
}

pub(crate) fn s3_xml_ok(xml: String) -> axum::response::Response {
    let mut response = axum::response::Response::new(axum::body::Body::from(xml));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/xml".parse().expect("static content type"),
    );
    harden_object_response_headers(response.headers_mut());
    response
}

#[derive(Debug)]
pub(crate) enum TransformedReadError {
    InvalidRequest(String),
    Capacity(String),
    Source(String),
    Pipeline(maskura_error::MaskuraError),
    Spool(TransactionError),
}

impl From<maskura_error::MaskuraError> for TransformedReadError {
    fn from(error: maskura_error::MaskuraError) -> Self {
        Self::Pipeline(error)
    }
}

impl From<TransactionError> for TransformedReadError {
    fn from(error: TransactionError) -> Self {
        Self::Spool(error)
    }
}

pub(crate) fn transformed_read_error_response(
    key: &str,
    error: TransformedReadError,
) -> axum::response::Response {
    match error {
        TransformedReadError::InvalidRequest(detail) => s3_error::invalid_request(key, &detail),
        TransformedReadError::Capacity(detail) => {
            drop(detail);
            s3_error::service_unavailable(
                key,
                "transformed-read capacity is temporarily unavailable",
            )
        }
        TransformedReadError::Source(detail) => s3_error::internal_error(key, &detail),
        TransformedReadError::Spool(TransactionError::CapacityExceeded) => {
            s3_error::service_unavailable(
                key,
                "encrypted transformed-read staging capacity is unavailable",
            )
        }
        TransformedReadError::Spool(error) => s3_error::internal_error(key, &error.to_string()),
        TransformedReadError::Pipeline(error) => pipeline_error_response(key, &error),
    }
}

/// A transformed representation has different validators and range semantics
/// from its source. Keep only descriptive representation metadata.
pub(crate) fn transformed_response_headers(
    metadata: &ObjectMetadata,
    content_length: Option<u64>,
) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for name in [
        header::CONTENT_TYPE,
        header::CONTENT_DISPOSITION,
        header::CONTENT_LANGUAGE,
    ] {
        for value in metadata.headers.get_all(&name) {
            headers.append(name.clone(), value.clone());
        }
    }
    if let Some(content_length) = content_length
        && let Ok(value) = content_length.to_string().parse()
    {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    harden_object_response_headers(&mut headers);
    headers
}

pub(crate) fn avro_read_preflight(
    headers: &HeaderMap,
    params: &S3Query,
    metadata: &ObjectMetadata,
) -> Option<TransformedReadError> {
    if headers.contains_key(header::RANGE) {
        return Some(TransformedReadError::InvalidRequest(
            "Range is not supported for transformed reads".to_string(),
        ));
    }
    if params.part_number.is_some() {
        return Some(TransformedReadError::InvalidRequest(
            "part-number reads are not supported for transformed reads".to_string(),
        ));
    }
    if let Some(encoding) = metadata.headers.get(header::CONTENT_ENCODING)
        && !encoding
            .to_str()
            .map(|value| value.eq_ignore_ascii_case("identity"))
            .unwrap_or(false)
    {
        return Some(TransformedReadError::InvalidRequest(
            "Content-Encoding is unsupported for transformed reads".to_string(),
        ));
    }
    None
}

pub(crate) fn transformed_read_preflight(
    headers: &HeaderMap,
    params: &S3Query,
    metadata: &ObjectMetadata,
) -> Result<(Format, String), TransformedReadError> {
    if headers.contains_key(header::RANGE) {
        return Err(TransformedReadError::InvalidRequest(
            "Range is not supported for transformed reads".to_string(),
        ));
    }
    if params.part_number.is_some() {
        return Err(TransformedReadError::InvalidRequest(
            "part-number reads are not supported for transformed reads".to_string(),
        ));
    }
    if let Some(encoding) = metadata.headers.get(header::CONTENT_ENCODING) {
        let encoding = encoding.to_str().map_err(|_| {
            TransformedReadError::InvalidRequest("invalid source Content-Encoding".to_string())
        })?;
        if !encoding.eq_ignore_ascii_case("identity") {
            return Err(TransformedReadError::InvalidRequest(
                "Content-Encoding is unsupported for transformed reads".to_string(),
            ));
        }
    }
    let content_type = metadata
        .headers
        .get(header::CONTENT_TYPE)
        .ok_or_else(|| {
            TransformedReadError::InvalidRequest(
                "Content-Type is required for transformed reads".to_string(),
            )
        })?
        .to_str()
        .map_err(|_| {
            TransformedReadError::InvalidRequest("invalid source Content-Type".to_string())
        })?;
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let format = match media_type.as_str() {
        "text/plain" => Format::Text,
        "application/x-ndjson" | "application/jsonlines" => Format::Jsonl,
        "application/json" => Format::Json,
        "text/csv" => Format::Csv,
        "text/tab-separated-values" => Format::Tsv,
        _ => {
            return Err(TransformedReadError::InvalidRequest(format!(
                "unsupported transformed-read Content-Type {media_type:?}"
            )));
        }
    };
    Ok((format, media_type))
}

/// An unversioned source is safe to transform only if both metadata responses
/// carry the same strong validator. Weak ETags are cache validators, not an
/// assertion that the bytes consumed by GET match the bytes inspected by HEAD.
pub(crate) fn transformed_source_matches_preflight(
    preflight: &ObjectMetadata,
    source: &ObjectMetadata,
) -> bool {
    (is_immutable_version_id(preflight.version_id.as_deref())
        && preflight.version_id == source.version_id)
        || strong_etag(preflight)
            .zip(strong_etag(source))
            .is_some_and(|(left, right)| left == right)
}

pub(crate) fn conditional_read_status(
    headers: &HeaderMap,
    metadata: &ObjectMetadata,
) -> Option<StatusCode> {
    let etag = metadata.headers.get(header::ETAG)?.to_str().ok()?;
    let matches = |condition: &str| {
        condition
            .split(',')
            .map(str::trim)
            .any(|candidate| candidate == "*" || candidate == etag)
    };
    if let Some(condition) = headers
        .get(header::IF_MATCH)
        .and_then(|value| value.to_str().ok())
    {
        (!matches(condition)).then_some(StatusCode::PRECONDITION_FAILED)
    } else if let Some(condition) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
    {
        matches(condition).then_some(StatusCode::NOT_MODIFIED)
    } else {
        None
    }
}

pub(crate) fn conditional_read_response(
    mut object: OpenedObject,
    status: StatusCode,
) -> axum::response::Response {
    let etag = object.metadata.headers[header::ETAG].clone();
    let version_id = object.metadata.version_id.clone();
    object.status = status;
    object.metadata.headers.clear();
    object.metadata.headers.insert(header::ETAG, etag);
    if let Some(version_id) = version_id
        && let Ok(value) = version_id.parse()
    {
        object.metadata.headers.insert("x-amz-version-id", value);
    }
    object.cancellation.cancel();
    object.body = axum::body::Body::empty();
    object.into_response()
}

pub(crate) fn is_immutable_version_id(version_id: Option<&str>) -> bool {
    matches!(version_id, Some(version_id) if !version_id.is_empty() && version_id != "null")
}

pub(crate) fn strong_etag(metadata: &ObjectMetadata) -> Option<&str> {
    let etag = metadata.headers.get(header::ETAG)?.to_str().ok()?;
    let etag = etag.trim();
    (etag.len() > 2 && etag.starts_with('"') && etag.ends_with('"') && !etag.starts_with("W/"))
        .then_some(etag)
}

pub(crate) fn schedule_spool_cleanup(config: CompatibilitySpoolConfig) {
    // A zero duration is useful for direct cleanup tests but must not create a
    // busy loop if a future caller reuses it for the service configuration.
    let interval = config.stale_after.max(Duration::from_secs(60));
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            match CompatibilitySpoolTransaction::cleanup_stale(&config).await {
                Ok(removed) if removed > 0 => {
                    info!(removed, "removed stale spool files");
                }
                Ok(_) => {}
                Err(_) => warn!(
                    error_category = "spool",
                    "failed to remove stale spool files"
                ),
            }
        }
    });
}

pub(crate) fn transformed_session(
    auth: &Auth,
    headers: &HeaderMap,
    format: Format,
    content_type: String,
) -> maskura_wasm_runtime::Session {
    maskura_wasm_runtime::Session {
        format: format.as_str().to_string(),
        content_type,
        policy_version: 0,
        operation: maskura_wasm_runtime::Operation::Read,
        config_json: None,
        public_key_pem: auth.public_key_pem.clone(),
        stable_key: auth.stable_key.clone(),
        stable_fields: customer_headers::validated(headers, customer_headers::STABLE_FIELDS)
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned),
    }
}

pub(crate) async fn collect_opened_object(
    object: &mut OpenedObject,
    max_bytes: usize,
) -> Result<Vec<u8>, TransformedReadError> {
    let mut output = Vec::new();
    while let Some(frame) = object.body.frame().await {
        let frame = frame.map_err(|error| TransformedReadError::Source(error.to_string()))?;
        let data = frame.into_data().map_err(|frame| {
            if frame.into_trailers().is_ok() {
                TransformedReadError::Source(
                    "source trailers are not valid for transformed reads".to_string(),
                )
            } else {
                TransformedReadError::Source("source returned a non-data frame".to_string())
            }
        })?;
        if output.len().saturating_add(data.len()) > max_bytes {
            object.cancellation.cancel();
            return Err(TransformedReadError::Source(
                "Avro source exceeds the configured byte limit".to_string(),
            ));
        }
        output.extend_from_slice(&data);
    }
    Ok(output)
}

pub(crate) async fn serve_spooled_bytes(
    state: &AppState,
    bytes: Vec<u8>,
    source_cancellation: maskura_wasm_runtime::CancellationToken,
) -> Result<(axum::body::Body, u64), TransformedReadError> {
    let mut spool = EncryptedReadSpool::begin(
        state.spool_config.directory.clone(),
        state.spool_config.max_object_bytes,
        Arc::clone(&state.spool_quota),
    )
    .await?;
    if let Err(error) = spool.write(bytes::Bytes::from(bytes)).await {
        spool.abort().await;
        return Err(TransformedReadError::from(error));
    }
    spool
        .into_body(source_cancellation)
        .await
        .map_err(TransformedReadError::from)
}

pub(crate) async fn avro_transformed_read_response(
    state: &AppState,
    auth: &Auth,
    headers: &HeaderMap,
    response_metadata: ObjectMetadata,
    mut object: OpenedObject,
    key: &str,
) -> (axum::response::Response, Option<u64>) {
    if !state.transformed_read_spool_enabled {
        object.cancellation.cancel();
        return (
            transformed_read_error_response(
                key,
                TransformedReadError::Capacity(
                    "unsafe transformed reads require MASKURA_TRANSFORMED_READ_SPOOL=encrypted"
                        .to_string(),
                ),
            ),
            None,
        );
    }
    let max_source_bytes = state.source_body_limits.max_bytes.min(64 * 1024 * 1024) as usize;
    let source = match collect_opened_object(&mut object, max_source_bytes).await {
        Ok(source) => source,
        Err(error) => return (transformed_read_error_response(key, error), None),
    };
    let limits = crate::avro::AvroLimits {
        max_source_bytes,
        ..crate::avro::AvroLimits::default()
    };
    let mut pump = match avro_pump(auth, headers, limits) {
        Ok(pump) => pump,
        Err(error) => {
            return (
                transformed_read_error_response(key, TransformedReadError::Pipeline(error)),
                None,
            );
        }
    };
    let output = match crate::avro::process_ocf(source.as_slice(), limits, &mut pump) {
        Ok(output) => output,
        Err(error) => {
            return (
                transformed_read_error_response(key, TransformedReadError::Pipeline(error)),
                None,
            );
        }
    };
    let (body, content_length) =
        match serve_spooled_bytes(state, output, object.cancellation.clone()).await {
            Ok(result) => result,
            Err(error) => return (transformed_read_error_response(key, error), None),
        };
    let mut response = axum::response::Response::builder().status(StatusCode::OK);
    response
        .headers_mut()
        .unwrap()
        .extend(transformed_response_headers(
            &response_metadata,
            Some(content_length),
        ));
    (response.body(body).unwrap(), Some(object.counters.bytes()))
}

pub(crate) async fn lance_transformed_read_response(
    state: &AppState,
    auth: &Auth,
    headers: &HeaderMap,
    response_metadata: ObjectMetadata,
    mut object: OpenedObject,
    key: &str,
) -> (axum::response::Response, Option<u64>) {
    if !state.transformed_read_spool_enabled {
        object.cancellation.cancel();
        return (
            transformed_read_error_response(
                key,
                TransformedReadError::Capacity(
                    "unsafe transformed reads require MASKURA_TRANSFORMED_READ_SPOOL=encrypted"
                        .to_string(),
                ),
            ),
            None,
        );
    }
    let max_source_bytes = state.source_body_limits.max_bytes.min(64 * 1024 * 1024) as usize;
    let source = match collect_opened_object(&mut object, max_source_bytes).await {
        Ok(source) => source,
        Err(error) => return (transformed_read_error_response(key, error), None),
    };
    let limits = crate::lance::LanceLimits {
        max_source_bytes,
        ..crate::lance::LanceLimits::default()
    };
    let mut pump = match lance_pump(auth, headers, limits) {
        Ok(pump) => pump,
        Err(error) => {
            return (
                transformed_read_error_response(key, TransformedReadError::Pipeline(error)),
                None,
            );
        }
    };
    let output = match crate::lance::process_lance(source.as_slice(), limits, &mut pump) {
        Ok(output) => output,
        Err(error) => {
            return (
                transformed_read_error_response(key, TransformedReadError::Pipeline(error)),
                None,
            );
        }
    };
    let (body, content_length) =
        match serve_spooled_bytes(state, output, object.cancellation.clone()).await {
            Ok(result) => result,
            Err(error) => return (transformed_read_error_response(key, error), None),
        };
    let mut response = axum::response::Response::builder().status(StatusCode::OK);
    response
        .headers_mut()
        .unwrap()
        .extend(transformed_response_headers(
            &response_metadata,
            Some(content_length),
        ));
    (response.body(body).unwrap(), Some(object.counters.bytes()))
}

pub(crate) async fn process_transformed_source<F, Fut>(
    mut object: OpenedObject,
    mut pipeline: StreamingPipelineSession,
    format: Format,
    max_source_frame_bytes: usize,
    mut emit: F,
) -> Result<u64, TransformedReadError>
where
    F: FnMut(bytes::Bytes) -> Fut,
    Fut: std::future::Future<Output = Result<(), TransformedReadError>>,
{
    let cancellation = object.cancellation.clone();
    let decoder_limits = crate::record::DecoderLimits {
        max_source_frame_bytes,
        ..crate::record::DecoderLimits::default()
    };
    // CountedBody enforces the configured source-frame bound before this point;
    // the decoder sees the same frame without copying it as a whole object.
    let mut decoder = crate::record::RecordDecoder::new(format, decoder_limits)?;
    let result = async {
        while let Some(frame) = object.body.frame().await {
            let frame = frame.map_err(|error| TransformedReadError::Source(error.to_string()))?;
            let data = frame.into_data().map_err(|frame| {
                if frame.into_trailers().is_ok() {
                    TransformedReadError::Source(
                        "source trailers are not valid for transformed reads".to_string(),
                    )
                } else {
                    TransformedReadError::Source("source returned a non-data frame".to_string())
                }
            })?;
            decoder.push(&data)?;
            while let Some(record) = decoder.next_record()? {
                if let Some(record) = pipeline.process(record).await? {
                    if !record.payload.is_empty() {
                        emit(record.payload).await?;
                    }
                    if !record.separator.is_empty() {
                        emit(record.separator).await?;
                    }
                }
            }
        }
        decoder.finish()?;
        while let Some(record) = decoder.next_record()? {
            if let Some(record) = pipeline.process(record).await? {
                if !record.payload.is_empty() {
                    emit(record.payload).await?;
                }
                if !record.separator.is_empty() {
                    emit(record.separator).await?;
                }
            }
        }
        let (records, fuel_consumed) = pipeline.finish().await?;
        for record in records {
            if !record.payload.is_empty() {
                emit(record.payload).await?;
            }
            if !record.separator.is_empty() {
                emit(record.separator).await?;
            }
        }
        Ok(fuel_consumed)
    }
    .await;
    if result.is_err() {
        cancellation.cancel();
        // Dropping an un-finished session interrupts a current guest call. The
        // worker owns it here, so no retry or raw fallback is possible.
    }
    result
}

pub(crate) enum DirectReadEvent {
    Data(bytes::Bytes),
    Failed(TransformedReadError),
    Done {
        source_bytes: u64,
        output_bytes: u64,
        evidence: Option<crate::control::PipelineEvidence>,
    },
}

pub(crate) const DIRECT_READ_SETTLEMENT_ATTEMPTS: usize = 3;

pub(crate) type DirectSettlementFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<(), MeteringError>> + Send + 'static>,
>;

pub(crate) fn direct_settlement_future(
    control: Arc<dyn ControlPlane>,
    context: AuthenticatedRequestContext,
    event: UsageEvent,
) -> DirectSettlementFuture {
    Box::pin(async move {
        let mut last_error = MeteringError::Unavailable;
        for attempt in 1..=DIRECT_READ_SETTLEMENT_ATTEMPTS {
            match control.record(&context, &event).await {
                Ok(()) => return Ok(()),
                Err(error) => {
                    last_error = error;
                    warn!(
                        operation_id = %event.operation_id(),
                        receipt_id = %event.receipt_id(),
                        attempt,
                        "direct transformed-read settlement retry failed"
                    );
                }
            }
        }
        Err(last_error)
    })
}

pub(crate) struct DirectReadBody {
    pub(crate) first: Option<bytes::Bytes>,
    pub(crate) receiver: tokio::sync::mpsc::Receiver<DirectReadEvent>,
    pub(crate) source_cancellation: maskura_wasm_runtime::CancellationToken,
    pub(crate) pipeline_cancellation: maskura_wasm_runtime::CancellationToken,
    pub(crate) control: Arc<dyn ControlPlane>,
    pub(crate) context: AuthenticatedRequestContext,
    pub(crate) grant: AuthorizationGrant,
    pub(crate) failure_operation: OperationIdentity,
    pub(crate) failure_bucket: String,
    pub(crate) failure_resolution: crate::pipeline::PipelineResolution,
    pub(crate) settlement: Option<DirectSettlementFuture>,
    pub(crate) disclosed: bool,
    pub(crate) reservation_owned: bool,
    pub(crate) done: bool,
}

impl http_body::Body for DirectReadBody {
    type Data = bytes::Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if let Some(settlement) = &mut self.settlement {
            return match settlement.as_mut().poll(cx) {
                std::task::Poll::Ready(Ok(())) => {
                    self.settlement = None;
                    self.reservation_owned = false;
                    self.done = true;
                    std::task::Poll::Ready(None)
                }
                std::task::Poll::Ready(Err(_)) => {
                    self.settlement = None;
                    self.done = true;
                    std::task::Poll::Ready(Some(Err(std::io::Error::other(
                        "direct transformed-read usage settlement failed",
                    ))))
                }
                std::task::Poll::Pending => std::task::Poll::Pending,
            };
        }
        if let Some(bytes) = self.first.take() {
            self.disclosed = true;
            return std::task::Poll::Ready(Some(Ok(http_body::Frame::data(bytes))));
        }
        match self.receiver.poll_recv(cx) {
            std::task::Poll::Ready(Some(DirectReadEvent::Data(bytes))) => {
                self.disclosed = true;
                std::task::Poll::Ready(Some(Ok(http_body::Frame::data(bytes))))
            }
            std::task::Poll::Ready(Some(DirectReadEvent::Failed(error))) => {
                self.done = true;
                let control = self.control.clone();
                let context = self.context.clone();
                let operation = self.failure_operation;
                let bucket = self.failure_bucket.clone();
                let resolution = self.failure_resolution.clone();
                let error_code = match &error {
                    TransformedReadError::Pipeline(error) => error.code(),
                    _ => maskura_error::codes::INTERNAL,
                };
                tokio::spawn(async move {
                    record_failed_pipeline_attempt(
                        control.as_ref(),
                        &context,
                        operation.operation_id,
                        &bucket,
                        crate::pipeline::PipelineDirection::Read,
                        Some(&resolution),
                        error_code,
                        0,
                    )
                    .await;
                });
                if !self.disclosed {
                    let control = self.control.clone();
                    let context = self.context.clone();
                    let operation_id = self.grant.operation_id();
                    tokio::spawn(async move {
                        let _ = control.release(&context, operation_id).await;
                    });
                    self.reservation_owned = false;
                }
                std::task::Poll::Ready(Some(Err(std::io::Error::other(
                    "direct transformed-read pipeline failed",
                ))))
            }
            std::task::Poll::Ready(Some(DirectReadEvent::Done {
                source_bytes,
                output_bytes,
                evidence,
            })) => {
                if source_bytes.max(output_bytes) > self.grant.max_processed_bytes() {
                    self.done = true;
                    return std::task::Poll::Ready(Some(Err(std::io::Error::other(
                        "direct transformed-read exceeded its authorized size",
                    ))));
                }
                let event = UsageEvent::from_grant(&self.grant, source_bytes, output_bytes);
                let event = match evidence {
                    Some(evidence) => event.with_pipeline_evidence(evidence),
                    None => event,
                };
                self.settlement = Some(direct_settlement_future(
                    self.control.clone(),
                    self.context.clone(),
                    event,
                ));
                self.poll_frame(cx)
            }
            std::task::Poll::Ready(None) => {
                self.done = true;
                self.source_cancellation.cancel();
                self.pipeline_cancellation.cancel();
                std::task::Poll::Ready(Some(Err(std::io::Error::other(
                    "transformed read worker terminated unexpectedly",
                ))))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl Drop for DirectReadBody {
    fn drop(&mut self) {
        if !self.done {
            self.source_cancellation.cancel();
            self.pipeline_cancellation.cancel();
            if self.reservation_owned && !self.disclosed {
                let control = self.control.clone();
                let context = self.context.clone();
                let operation_id = self.grant.operation_id();
                if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                    runtime.spawn(async move {
                        let _ = control.release(&context, operation_id).await;
                    });
                }
                self.reservation_owned = false;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn transformed_read_response(
    state: &AppState,
    auth: &Auth,
    operation: OperationIdentity,
    grant: &AuthorizationGrant,
    resolution: &crate::pipeline::PipelineResolution,
    headers: &HeaderMap,
    snapshot: PipelineSnapshot,
    preflight: (Format, String),
    response_metadata: ObjectMetadata,
    object: OpenedObject,
    key: &str,
    pipeline_evidence: &mut Option<crate::control::PipelineEvidence>,
) -> (axum::response::Response, Option<u64>, bool) {
    let (format, content_type) = preflight;
    *pipeline_evidence = None;
    let pipeline_started = std::time::Instant::now();
    let source_cancellation = object.cancellation.clone();
    let source_counters = object.counters.clone();
    let pipeline_cancellation = trusted_wasm_cancellation();
    let pipeline = match snapshot
        .clone()
        .start_streaming_session(
            transformed_session(auth, headers, format, content_type),
            pipeline_cancellation.clone(),
        )
        .await
    {
        Ok(pipeline) => pipeline,
        Err(error) => {
            return (
                transformed_read_error_response(key, error.into()),
                None,
                false,
            );
        }
    };
    let direct = snapshot
        .capabilities()
        .iter()
        .all(|capabilities| capabilities.prefix_safe_for_read);
    if direct {
        let max_source_frame_bytes = state.source_body_limits.max_frame_bytes;
        let output_bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let worker_output_bytes = output_bytes.clone();
        let worker_source_counters = source_counters.clone();
        let worker_snapshot = snapshot.clone();
        let (sender, mut receiver) = tokio::sync::mpsc::channel(2);
        tokio::spawn(async move {
            let result = process_transformed_source(
                object,
                pipeline,
                format,
                max_source_frame_bytes,
                |bytes| {
                    let sender = sender.clone();
                    let output_bytes = worker_output_bytes.clone();
                    async move {
                        output_bytes
                            .fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
                        sender
                            .send(DirectReadEvent::Data(bytes))
                            .await
                            .map_err(|_| {
                                TransformedReadError::Source(
                                    "client cancelled transformed read".to_string(),
                                )
                            })
                    }
                },
            )
            .await;
            let event = match result {
                Ok(fuel_consumed) => DirectReadEvent::Done {
                    source_bytes: worker_source_counters.bytes(),
                    output_bytes: worker_output_bytes.load(std::sync::atomic::Ordering::Relaxed),
                    evidence: worker_snapshot.pipeline_evidence(
                        fuel_consumed,
                        pipeline_started.elapsed().as_millis() as u64,
                        "none",
                    ),
                },
                Err(error) => DirectReadEvent::Failed(error),
            };
            let _ = sender.send(event).await;
        });
        let first_event = receiver.recv().await;
        if let Some(DirectReadEvent::Failed(error)) = first_event {
            return (transformed_read_error_response(key, error), None, false);
        }
        if first_event.is_none() {
            source_cancellation.cancel();
            pipeline_cancellation.cancel();
            return (
                transformed_read_error_response(
                    key,
                    TransformedReadError::Pipeline(maskura_error::MaskuraError::new(
                        maskura_error::codes::INTERNAL,
                        "transformed read worker terminated unexpectedly",
                    )),
                ),
                None,
                false,
            );
        }
        let (first, content_length, settlement) = match first_event {
            Some(DirectReadEvent::Data(bytes)) => (Some(bytes), None, None),
            Some(DirectReadEvent::Done {
                source_bytes,
                output_bytes,
                evidence,
            }) => {
                let event = UsageEvent::from_grant(grant, source_bytes, output_bytes);
                let event = match evidence {
                    Some(evidence) => event.with_pipeline_evidence(evidence),
                    None => event,
                };
                (
                    None,
                    Some(output_bytes),
                    Some(direct_settlement_future(
                        state.control.clone(),
                        auth.context.clone(),
                        event,
                    )),
                )
            }
            Some(DirectReadEvent::Failed(_)) | None => unreachable!("handled above"),
        };
        let mut response = axum::response::Response::builder().status(StatusCode::OK);
        response
            .headers_mut()
            .unwrap()
            .extend(transformed_response_headers(
                &response_metadata,
                content_length,
            ));
        return (
            response
                .body(axum::body::Body::new(DirectReadBody {
                    first,
                    receiver,
                    source_cancellation,
                    pipeline_cancellation,
                    control: state.control.clone(),
                    context: auth.context.clone(),
                    grant: grant.clone(),
                    failure_operation: operation,
                    failure_bucket: grant.bucket().to_string(),
                    failure_resolution: resolution.clone(),
                    settlement,
                    disclosed: false,
                    reservation_owned: true,
                    done: false,
                }))
                .unwrap(),
            None,
            true,
        );
    }
    if !state.transformed_read_spool_enabled {
        source_cancellation.cancel();
        return (
            transformed_read_error_response(
                key,
                TransformedReadError::Capacity(
                    "unsafe transformed reads require MASKURA_TRANSFORMED_READ_SPOOL=encrypted"
                        .to_string(),
                ),
            ),
            None,
            false,
        );
    }
    let spool = match EncryptedReadSpool::begin(
        state.spool_config.directory.clone(),
        state.spool_config.max_object_bytes,
        Arc::clone(&state.spool_quota),
    )
    .await
    {
        Ok(spool) => spool,
        Err(error) => {
            return (
                transformed_read_error_response(key, error.into()),
                None,
                false,
            );
        }
    };
    let (spool_sender, mut spool_receiver) = tokio::sync::mpsc::channel(2);
    let spool_writer = tokio::spawn(async move {
        let mut spool = spool;
        while let Some(bytes) = spool_receiver.recv().await {
            if let Err(error) = spool.write(bytes).await {
                spool.abort().await;
                return Err(TransformedReadError::from(error));
            }
        }
        Ok(spool)
    });
    let output_sender = spool_sender.clone();
    let result = process_transformed_source(
        object,
        pipeline,
        format,
        state.source_body_limits.max_frame_bytes,
        move |bytes| {
            let sender = output_sender.clone();
            async move {
                sender.send(bytes).await.map_err(|_| {
                    TransformedReadError::Capacity(
                        "encrypted transformed-read staging failed".to_string(),
                    )
                })
            }
        },
    )
    .await;
    drop(spool_sender);
    let pipeline_fuel = match result {
        Ok(fuel) => fuel,
        Err(error) => {
            let _ = spool_writer.await;
            return (transformed_read_error_response(key, error), None, false);
        }
    };
    let spool = match spool_writer.await {
        Ok(Ok(spool)) => spool,
        Ok(Err(error)) => return (transformed_read_error_response(key, error), None, false),
        Err(error) => {
            return (
                transformed_read_error_response(
                    key,
                    TransformedReadError::Capacity(format!(
                        "encrypted transformed-read staging task failed: {error}"
                    )),
                ),
                None,
                false,
            );
        }
    };
    *pipeline_evidence = snapshot.pipeline_evidence(
        pipeline_fuel,
        pipeline_started.elapsed().as_millis() as u64,
        "encrypted",
    );
    let (body, content_length) = match spool.into_body(source_cancellation).await {
        Ok(result) => result,
        Err(error) => {
            return (
                transformed_read_error_response(key, error.into()),
                None,
                false,
            );
        }
    };
    let mut response = axum::response::Response::builder().status(StatusCode::OK);
    response
        .headers_mut()
        .unwrap()
        .extend(transformed_response_headers(
            &response_metadata,
            Some(content_length),
        ));
    (
        response.body(body).unwrap(),
        Some(source_counters.bytes()),
        false,
    )
}

pub(crate) async fn s3_get(
    State(state): State<Arc<AppState>>,
    Path((bucket, key)): Path<(String, String)>,
    Query(params): Query<S3Query>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = match authenticate(method.as_str(), &uri, &headers, &[], &state.keys, &state).await {
        Ok(auth) => auth,
        Err(error) => return authentication_error_response(&key, error),
    };
    if let Some(response) = client_metering_id_rejection(&headers, &key) {
        return response;
    }
    // ListParts lists the parts of a caller-owned upload and is deliberately
    // out of the v1 policy claim (part listings are not object-data policy
    // surface); the create-time frozen verdict is still re-checked below.
    if params.upload_id.is_some() {
        let mut selection =
            match resolve_backend(&state, &auth, &headers, StorageOperation::Multipart).await {
                Ok(selection) => selection,
                Err(_) => return backend_resolution_error_response(&key),
            };
        // Present the same per-key managed placement the frozen binding was
        // approved under, so the check/use comparison below is apples-to-apples
        // across the multipart lifecycle (the rendezvous is deterministic for an
        // unchanged ring; ring/topology drift correctly denies — re-approval
        // required). Mutates only the snapshot, never the resolved backend.
        selection.resolve_managed_placement(auth.workspace_id().as_str(), &bucket, &key);
        let backend = &selection.backend;
        let Some(staging) = staged_multipart(&state).cloned() else {
            return s3_error::multipart_not_supported(&key);
        };
        let identity = multipart_identity(
            &auth,
            &bucket,
            &key,
            params.upload_id.as_deref().unwrap_or_default(),
        );
        if let ResolvedBackend::Managed(storage) = &backend {
            let upload = match staging.repository.get_authorized(&identity).await {
                Ok(upload) => upload,
                Err(StagingError::NotFound) => return s3_error::no_such_upload(&key),
                Err(error) => return s3_error::internal_error(&key, &error.to_string()),
            };
            // Frozen create-time verdict re-checked against the fresh resolution
            // (check/use; state/bounds mismatch → policy.denied).
            if let Err(error) = crate::policy_gate::consume_frozen_policy(
                upload.snapshot.verified_policy.as_ref(),
                &selection.snapshot,
            ) {
                return policy_error_response(&key, &error);
            }
            let Some(epoch) = upload.namespace_epoch else {
                return s3_error::service_unavailable(
                    &key,
                    "managed multipart upload has no namespace epoch",
                );
            };
            if storage
                .assert_managed_multipart(
                    &identity.upload_id,
                    auth.workspace_id().as_str(),
                    epoch,
                    false,
                )
                .await
                .is_err()
            {
                return s3_error::service_unavailable(
                    &key,
                    "managed multipart storage is temporarily unavailable",
                );
            }
        }
        let max_parts = match params.max_parts {
            Some(value) if !(1..=1000).contains(&value) => {
                return s3_error::invalid_argument(&key, "max-parts must be between 1 and 1000");
            }
            Some(value) => value as usize,
            None => 1000,
        };
        let part_number_marker = params.part_number_marker.unwrap_or(0);
        return match staging
            .repository
            .list_parts(&identity, part_number_marker, max_parts)
            .await
        {
            Ok((parts, truncated)) => s3_xml_ok(list_parts_xml(
                &bucket,
                &key,
                &identity.upload_id,
                part_number_marker,
                max_parts,
                &parts,
                truncated,
            )),
            Err(StagingError::NotFound) => s3_error::no_such_upload(&key),
            Err(error) => s3_error::internal_error(&key, &error.to_string()),
        };
    }
    let operation = request_operation_identity();
    let resolution_started = Instant::now();
    // Mandatory read pipeline: every read resolves the read pipeline for its
    // scope. An unassigned scope denies (silence is never passthrough); the
    // resolved `explicit_passthrough` assignment is the only route to stored
    // bytes, and a non-passthrough resolution is the only route to a
    // projection. No client input selects a representation. A key in an
    // operator byte-preserving scope resolves to the explicit passthrough
    // assignment (ADR 0036).
    let (resolution, request_scope) = match resolve_request_pipeline(
        &state,
        auth.workspace_id().as_str(),
        &bucket,
        &key,
        crate::pipeline::PipelineDirection::Read,
    )
    .await
    {
        Ok(scoped) => (scoped.resolution, scoped.scope),
        Err(error) => {
            record_failed_pipeline_attempt(
                state.control.as_ref(),
                &auth.context,
                operation.operation_id,
                &bucket,
                crate::pipeline::PipelineDirection::Read,
                None,
                error.code(),
                resolution_started.elapsed().as_millis() as u64,
            )
            .await;
            // Scope denials are AccessDenied with no detail; transient
            // resolution failures keep their existing error mapping.
            return if error.code() == maskura_error::codes::CONFIG_INVALID {
                s3_error::access_denied(&key)
            } else {
                pipeline_error_response(&key, &error)
            };
        }
    };
    let transformed_read = !resolution.explicit_passthrough;
    let authorization = operation.pipeline_authorization(
        &bucket,
        UsageRoute::GetObject,
        RequestKind::Read,
        object_max_processed_bytes(&state),
        &resolution,
    );
    let grant = match authorize_request(state.control.as_ref(), &auth.context, &authorization, &key)
        .await
    {
        Ok(grant) => grant,
        Err(response) => return response,
    };
    // ADR 0039: a completed encrypted object is one envelope with no
    // ciphertext part map; part-number reads fail closed instead of silently
    // returning the whole object. Range reads stay supported.
    if request_scope == RequestScope::Encrypted && params.part_number.is_some() {
        return release_failure(
            state.control.as_ref(),
            &auth.context,
            &grant,
            &key,
            s3_error::invalid_request(
                &key,
                "partNumber is not supported for whole-object encrypted reads",
            ),
        )
        .await;
    }
    let mut pipeline_snapshot = if transformed_read {
        match state.gateway.snapshot_for(&resolution).await {
            Ok(snapshot) => Some(snapshot),
            Err(error) => {
                record_failed_pipeline_attempt(
                    state.control.as_ref(),
                    &auth.context,
                    operation.operation_id,
                    &bucket,
                    crate::pipeline::PipelineDirection::Read,
                    Some(&resolution),
                    error.code(),
                    resolution_started.elapsed().as_millis() as u64,
                )
                .await;
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    pipeline_error_response(&key, &error),
                )
                .await;
            }
        }
    } else {
        None
    };
    let mut selection = match resolve_backend(&state, &auth, &headers, StorageOperation::Get).await
    {
        Ok(selection) => selection,
        Err(_) => {
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &key,
                backend_resolution_error_response(&key),
            )
            .await;
        }
    };
    if !local_appliance_read_allows_backend(&resolution, selection.backend.kind()) {
        return release_failure(
            state.control.as_ref(),
            &auth.context,
            &grant,
            &key,
            s3_error::access_denied(&key),
        )
        .await;
    }
    freeze_read_placement(&mut selection, auth.workspace_id().as_str(), &bucket, &key).await;
    let backend = &selection.backend;
    if let Some(error) = byte_preserving_backend_rejection(request_scope, backend) {
        return release_failure(
            state.control.as_ref(),
            &auth.context,
            &grant,
            &key,
            pipeline_error_response(&key, &error),
        )
        .await;
    }
    let policy = match enforce_policy(
        state.policy_gate.as_ref(),
        PolicyRequest {
            workspace_id: auth.workspace_id().as_str(),
            operation: if transformed_read {
                PolicyOperation::ProcessedGet
            } else {
                PolicyOperation::RawGet
            },
            bucket: &bucket,
            key: &key,
            // Gate convention: the frozen resolution is present only on paths
            // that execute a pipeline. An explicit passthrough read executes
            // none (its identity is still bound into the usage authorization).
            resolution: transformed_read.then_some(&resolution),
            destination: backend,
            snapshot: &selection.snapshot,
            direction: crate::pipeline::PipelineDirection::Read,
            frozen: None,
        },
    )
    .await
    {
        Ok(policy) => policy,
        Err(error) => {
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &key,
                policy_error_response(&key, &error),
            )
            .await;
        }
    };
    // Check/use: the bound verdict freezes the destination and the effective
    // limits execution must use. A transformed read tightens its wasm session
    // to `min(policy, operator)` for the fields a policy governs; raw GET has
    // no wasm session, so its snapshot stays untouched.
    let policy_binding = match crate::policy_gate::consume_policy(&policy, &selection.snapshot) {
        Ok(binding) => binding,
        Err(error) => {
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &key,
                policy_error_response(&key, &error),
            )
            .await;
        }
    };
    if let Some(binding) = policy_binding {
        pipeline_snapshot = match pipeline_snapshot {
            Some(snapshot) => Some(
                match snapshot
                    .constrained(crate::policy_gate::policy_session_limits(&binding.limits))
                {
                    Ok(snapshot) => snapshot,
                    Err(error) => {
                        return release_failure(
                            state.control.as_ref(),
                            &auth.context,
                            &grant,
                            &key,
                            policy_error_response(&key, &error),
                        )
                        .await;
                    }
                },
            ),
            None => None,
        };
    }
    // A transformed representation must be admitted from authoritative object
    // metadata before a source GET can start delivering bytes. Passthrough keeps
    // its existing one-request behavior below.
    if transformed_read {
        if matches!(&backend, ResolvedBackend::PresignedHttp(_)) {
            let response = transformed_read_error_response(
                &key,
                TransformedReadError::InvalidRequest(
                    "transformed reads require stored object metadata".to_string(),
                ),
            );
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &key,
                response,
            )
            .await;
        }
        let metadata = match open_backend_object(
            &state,
            backend.clone(),
            &auth,
            &bucket,
            &key,
            &headers,
            params.version_id.as_deref(),
            true,
            state.source_body_limits,
        )
        .await
        {
            Ok(object) => object.metadata,
            Err(error) => {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    open_error_response(&bucket, &key, error),
                )
                .await;
            }
        };
        // Table-unit dispatch runs before any per-object format dispatch: a
        // processed read inside a table root is a table operation or a named
        // fail-closed rejection (ADR 0028), never an ordinary object read.
        if let Some((response, completed_source_bytes)) =
            crate::server::iceberg::iceberg_transformed_read_response(
                &state,
                &auth,
                &headers,
                &params,
                &metadata.headers,
                backend,
                &bucket,
                &key,
            )
            .await
        {
            let source_bytes = content_length(&metadata.headers);
            return metered_read_response(
                state.control.clone(),
                &auth,
                &grant,
                &key,
                source_bytes.or(completed_source_bytes),
                response,
                None,
            )
            .await;
        }
        if is_lance_content_type(&metadata.headers) {
            if let Some(error) = avro_read_preflight(&headers, &params, &metadata) {
                return transformed_read_error_response(&key, error);
            }
            if !state.binary_lance_enabled {
                return transformed_read_error_response(
                    &key,
                    TransformedReadError::InvalidRequest(
                        "Lance processing is disabled; set MASKURA_ENABLE_LANCE=true".to_string(),
                    ),
                );
            }
            let object = match open_backend_object(
                &state,
                backend.clone(),
                &auth,
                &bucket,
                &key,
                &headers,
                params.version_id.as_deref(),
                false,
                state.source_body_limits,
            )
            .await
            {
                Ok(object) => object,
                Err(error) => return open_error_response(&bucket, &key, error),
            };
            let source_bytes = content_length(&object.metadata.headers);
            let response_metadata = object.metadata.clone();
            let version_id = response_metadata.version_id.clone();
            let (mut response, completed_source_bytes) = lance_transformed_read_response(
                &state,
                &auth,
                &headers,
                response_metadata,
                object,
                &key,
            )
            .await;
            super::s3_versioning::apply_read_version(&mut response, backend, version_id.as_deref());
            return metered_read_response(
                state.control.clone(),
                &auth,
                &grant,
                &key,
                source_bytes.or(completed_source_bytes),
                response,
                None,
            )
            .await;
        }
        if is_avro_content_type(&metadata.headers) {
            if let Some(error) = avro_read_preflight(&headers, &params, &metadata) {
                return transformed_read_error_response(&key, error);
            }
            if !state.binary_avro_enabled {
                return transformed_read_error_response(
                    &key,
                    TransformedReadError::InvalidRequest(
                        "Avro processing is disabled; set MASKURA_ENABLE_AVRO=true".to_string(),
                    ),
                );
            }
            let object = match open_backend_object(
                &state,
                backend.clone(),
                &auth,
                &bucket,
                &key,
                &headers,
                params.version_id.as_deref(),
                false,
                state.source_body_limits,
            )
            .await
            {
                Ok(object) => object,
                Err(error) => return open_error_response(&bucket, &key, error),
            };
            let source_bytes = content_length(&object.metadata.headers);
            let response_metadata = object.metadata.clone();
            let version_id = response_metadata.version_id.clone();
            let (mut response, completed_source_bytes) = avro_transformed_read_response(
                &state,
                &auth,
                &headers,
                response_metadata,
                object,
                &key,
            )
            .await;
            super::s3_versioning::apply_read_version(&mut response, backend, version_id.as_deref());
            return metered_read_response(
                state.control.clone(),
                &auth,
                &grant,
                &key,
                source_bytes.or(completed_source_bytes),
                response,
                None,
            )
            .await;
        }
        let preflight = match transformed_read_preflight(&headers, &params, &metadata) {
            Ok(preflight) => preflight,
            Err(error) => {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    transformed_read_error_response(&key, error),
                )
                .await;
            }
        };
        let object = match open_backend_object(
            &state,
            backend.clone(),
            &auth,
            &bucket,
            &key,
            &headers,
            params.version_id.as_deref(),
            false,
            state.source_body_limits,
        )
        .await
        {
            Ok(object) => object,
            Err(error) => {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    open_error_response(&bucket, &key, error),
                )
                .await;
            }
        };
        let source_preflight = match transformed_read_preflight(&headers, &params, &object.metadata)
        {
            Ok(preflight) => preflight,
            Err(error) => {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    transformed_read_error_response(&key, error),
                )
                .await;
            }
        };
        if source_preflight.0 != preflight.0
            || source_preflight.1 != preflight.1
            || !transformed_source_matches_preflight(&metadata, &object.metadata)
        {
            object.cancellation.cancel();
            let response = transformed_read_error_response(
                &key,
                TransformedReadError::Source(
                    "source metadata changed after transformed-read preflight".to_string(),
                ),
            );
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &key,
                response,
            )
            .await;
        }
        if let Some(status) = conditional_read_status(&headers, &object.metadata) {
            let response = conditional_read_response(object, status);
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &key,
                response,
            )
            .await;
        }
        let source_bytes = content_length(&object.metadata.headers);
        let response_metadata = object.metadata.clone();
        let version_id = response_metadata.version_id.clone();
        let mut pipeline_evidence = None;
        let (mut response, completed_source_bytes, direct) = transformed_read_response(
            &state,
            &auth,
            operation,
            &grant,
            &resolution,
            &headers,
            pipeline_snapshot.expect("transformed reads resolve a pipeline snapshot"),
            preflight,
            response_metadata,
            object,
            &key,
            &mut pipeline_evidence,
        )
        .await;
        super::s3_versioning::apply_read_version(&mut response, backend, version_id.as_deref());
        if direct {
            return response;
        }
        if !response.status().is_success() {
            record_failed_pipeline_attempt(
                state.control.as_ref(),
                &auth.context,
                operation.operation_id,
                &bucket,
                crate::pipeline::PipelineDirection::Read,
                Some(&resolution),
                maskura_error::codes::INTERNAL,
                resolution_started.elapsed().as_millis() as u64,
            )
            .await;
        }
        return metered_read_response(
            state.control.clone(),
            &auth,
            &grant,
            &key,
            source_bytes.or(completed_source_bytes),
            response,
            pipeline_evidence,
        )
        .await;
    }
    let raw_body_limits = if request_scope == RequestScope::Encrypted {
        ciphertext_read_limits(&state)
    } else {
        state.source_body_limits
    };
    let object = match open_backend_object(
        &state,
        backend.clone(),
        &auth,
        &bucket,
        &key,
        &headers,
        params.version_id.as_deref(),
        false,
        raw_body_limits,
    )
    .await
    {
        Ok(object) => object,
        Err(error) => {
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &key,
                open_error_response(&bucket, &key, error),
            )
            .await;
        }
    };
    // ADR 0039 fail-closed marker gate: an encrypted read scope never serves
    // bytes that lack the whole-object encryption marker set.
    if request_scope == RequestScope::Encrypted && !encryption_markers_present(&object.metadata) {
        object.cancellation.cancel();
        drop(object);
        return release_failure(
            state.control.as_ref(),
            &auth.context,
            &grant,
            &key,
            s3_error::access_denied(&key),
        )
        .await;
    }
    if let Some(status) = conditional_read_status(&headers, &object.metadata) {
        let response = conditional_read_response(object, status);
        return release_failure(
            state.control.as_ref(),
            &auth.context,
            &grant,
            &key,
            response,
        )
        .await;
    }

    metered_read_response(
        state.control.clone(),
        &auth,
        &grant,
        &key,
        None,
        object.into_response(),
        None,
    )
    .await
}

pub(crate) async fn s3_head(
    State(state): State<Arc<AppState>>,
    Path((bucket, key)): Path<(String, String)>,
    Query(params): Query<S3Query>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = match authenticate(method.as_str(), &uri, &headers, &[], &state.keys, &state).await {
        Ok(auth) => auth,
        Err(error) => return authentication_error_response(&key, error),
    };
    if let Some(response) = client_metering_id_rejection(&headers, &key) {
        return response;
    }
    let operation = request_operation_identity();
    let resolution_started = Instant::now();
    // Mandatory read pipeline: HEAD follows the read assignment. An explicit
    // passthrough scope serves stored object metadata; a protected scope
    // denies until transformed metadata is available; an unassigned scope
    // denies. A key in an operator byte-preserving scope is an explicit
    // passthrough assignment (ADR 0036).
    let (resolution, request_scope) = match resolve_request_pipeline(
        &state,
        auth.workspace_id().as_str(),
        &bucket,
        &key,
        crate::pipeline::PipelineDirection::Read,
    )
    .await
    {
        Ok(scoped) => (scoped.resolution, scoped.scope),
        Err(error) => {
            record_failed_pipeline_attempt(
                state.control.as_ref(),
                &auth.context,
                operation.operation_id,
                &bucket,
                crate::pipeline::PipelineDirection::Read,
                None,
                error.code(),
                resolution_started.elapsed().as_millis() as u64,
            )
            .await;
            return if error.code() == maskura_error::codes::CONFIG_INVALID {
                s3_error::access_denied(&key)
            } else {
                pipeline_error_response(&key, &error)
            };
        }
    };
    let authorization = operation.pipeline_authorization(
        &bucket,
        UsageRoute::HeadObject,
        RequestKind::Read,
        0,
        &resolution,
    );
    let grant = match authorize_request(state.control.as_ref(), &auth.context, &authorization, &key)
        .await
    {
        Ok(grant) => grant,
        Err(response) => return response,
    };
    if request_scope == RequestScope::Encrypted && params.part_number.is_some() {
        return release_failure(
            state.control.as_ref(),
            &auth.context,
            &grant,
            &key,
            s3_error::invalid_request(
                &key,
                "partNumber is not supported for whole-object encrypted reads",
            ),
        )
        .await;
    }
    if !resolution.explicit_passthrough {
        let response = s3_error::invalid_request(
            &key,
            "HEAD is not supported for transformed reads until transformed metadata is available",
        );
        return release_failure(
            state.control.as_ref(),
            &auth.context,
            &grant,
            &key,
            response,
        )
        .await;
    }

    let mut selection = match resolve_backend(&state, &auth, &headers, StorageOperation::Head).await
    {
        Ok(selection) => selection,
        Err(_) => {
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &key,
                backend_resolution_error_response(&key),
            )
            .await;
        }
    };
    if !local_appliance_read_allows_backend(&resolution, selection.backend.kind()) {
        return release_failure(
            state.control.as_ref(),
            &auth.context,
            &grant,
            &key,
            s3_error::access_denied(&key),
        )
        .await;
    }
    freeze_read_placement(&mut selection, auth.workspace_id().as_str(), &bucket, &key).await;
    let backend = &selection.backend;
    if let Some(error) = byte_preserving_backend_rejection(request_scope, backend) {
        return release_failure(
            state.control.as_ref(),
            &auth.context,
            &grant,
            &key,
            pipeline_error_response(&key, &error),
        )
        .await;
    }
    let policy = match enforce_policy(
        state.policy_gate.as_ref(),
        PolicyRequest {
            workspace_id: auth.workspace_id().as_str(),
            operation: PolicyOperation::Head,
            bucket: &bucket,
            key: &key,
            resolution: None,
            destination: backend,
            snapshot: &selection.snapshot,
            direction: crate::pipeline::PipelineDirection::Read,
            frozen: None,
        },
    )
    .await
    {
        Ok(policy) => policy,
        Err(error) => {
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &key,
                policy_error_response(&key, &error),
            )
            .await;
        }
    };
    if let Err(error) = crate::policy_gate::consume_policy(&policy, &selection.snapshot) {
        return release_failure(
            state.control.as_ref(),
            &auth.context,
            &grant,
            &key,
            policy_error_response(&key, &error),
        )
        .await;
    }
    let head_body_limits = if request_scope == RequestScope::Encrypted {
        ciphertext_read_limits(&state)
    } else {
        state.source_body_limits
    };
    match open_backend_object(
        &state,
        backend.clone(),
        &auth,
        &bucket,
        &key,
        &headers,
        params.version_id.as_deref(),
        true,
        head_body_limits,
    )
    .await
    {
        Ok(object) => {
            if request_scope == RequestScope::Encrypted
                && !encryption_markers_present(&object.metadata)
            {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    s3_error::access_denied(&key),
                )
                .await;
            }
            if let Some(status) = conditional_read_status(&headers, &object.metadata) {
                let response = conditional_read_response(object, status);
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    response,
                )
                .await;
            }
            let Some(object_bytes) = content_length(&object.metadata.headers) else {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    s3_error::service_unavailable(
                        &key,
                        "The object size is unavailable for HEAD accounting.",
                    ),
                )
                .await;
            };
            if object_bytes > head_body_limits.max_bytes {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    s3_error::entity_too_large(&key),
                )
                .await;
            }
            let response = object.into_response();
            if !response.status().is_success() {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    response,
                )
                .await;
            }
            if let Err(response) = record_operation(
                state.control.clone(),
                &auth.context,
                OperationUsage {
                    grant: &grant,
                    source_bytes: 0,
                    output_bytes: 0,
                },
                &key,
            )
            .await
            {
                return response;
            }
            response
        }
        Err(error) => {
            release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &key,
                open_error_response(&bucket, &key, error),
            )
            .await
        }
    }
}

pub(crate) async fn s3_delete(
    State(state): State<Arc<AppState>>,
    Path((bucket, key)): Path<(String, String)>,
    Query(params): Query<S3Query>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = match authenticate(method.as_str(), &uri, &headers, &[], &state.keys, &state).await {
        Ok(auth) => auth,
        Err(error) => return authentication_error_response(&key, error),
    };
    if let Some(response) = client_metering_id_rejection(&headers, &key) {
        return response;
    }
    let operation = request_operation_identity();
    let authorization = operation.authorization(
        &bucket,
        if params.upload_id.is_some() {
            UsageRoute::AbortMultipartUpload
        } else {
            UsageRoute::DeleteObject
        },
        RequestKind::Write,
        0,
    );
    let grant = match authorize_request(state.control.as_ref(), &auth.context, &authorization, &key)
        .await
    {
        Ok(grant) => grant,
        Err(response) => return response,
    };
    info!(
        operation_id = %grant.operation_id(),
        receipt_id = %grant.receipt_id(),
        "DELETE authorized"
    );

    if params.upload_id.is_some() {
        let mut selection =
            match resolve_backend(&state, &auth, &headers, StorageOperation::Multipart).await {
                Ok(selection) => selection,
                Err(_) => {
                    return release_failure(
                        state.control.as_ref(),
                        &auth.context,
                        &grant,
                        &key,
                        backend_resolution_error_response(&key),
                    )
                    .await;
                }
            };
        // Present the same per-key managed placement the frozen binding was
        // approved under, so the check/use comparison below is apples-to-apples
        // across the multipart lifecycle (the rendezvous is deterministic for an
        // unchanged ring; ring/topology drift correctly denies — re-approval
        // required). Mutates only the snapshot, never the resolved backend.
        selection.resolve_managed_placement(auth.workspace_id().as_str(), &bucket, &key);
        let backend = &selection.backend;
        // Load the staged upload before the gate so the create-time frozen
        // verdict can be threaded into the request (Slice 3 / spec §7.4): a
        // missing upload answers no_such_upload regardless of gate outcome.
        let Some(staging) = staged_multipart(&state).cloned() else {
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &key,
                s3_error::multipart_not_supported(&key),
            )
            .await;
        };
        let upload_id = params.upload_id.as_deref().unwrap_or_default();
        let identity = multipart_identity(&auth, &bucket, &key, upload_id);
        let upload = match staging.repository.get_authorized(&identity).await {
            Ok(upload) => upload,
            Err(StagingError::NotFound) => {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    s3_error::no_such_upload(&key),
                )
                .await;
            }
            Err(error) => {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    s3_error::internal_error(&key, &error.to_string()),
                )
                .await;
            }
        };
        let policy = match enforce_policy(
            state.policy_gate.as_ref(),
            PolicyRequest {
                workspace_id: auth.workspace_id().as_str(),
                operation: PolicyOperation::MultipartAbort,
                bucket: &bucket,
                key: &key,
                resolution: None,
                destination: backend,
                snapshot: &selection.snapshot,
                direction: crate::pipeline::PipelineDirection::Write,
                frozen: upload.snapshot.verified_policy.as_ref(),
            },
        )
        .await
        {
            Ok(policy) => policy,
            Err(error) => {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    policy_error_response(&key, &error),
                )
                .await;
            }
        };
        if let Err(error) = crate::policy_gate::consume_policy(&policy, &selection.snapshot) {
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &key,
                policy_error_response(&key, &error),
            )
            .await;
        }
        // Frozen create-time verdict re-checked against the fresh resolution
        // (check/use; state/bounds mismatch → policy.denied).
        if let Err(error) = crate::policy_gate::consume_frozen_policy(
            upload.snapshot.verified_policy.as_ref(),
            &selection.snapshot,
        ) {
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &key,
                policy_error_response(&key, &error),
            )
            .await;
        }
        if let ResolvedBackend::Managed(storage) = &backend {
            let Some(epoch) = upload.namespace_epoch else {
                let response = s3_error::service_unavailable(
                    &key,
                    "managed multipart upload has no namespace epoch",
                );
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    response,
                )
                .await;
            };
            if storage
                .assert_managed_multipart(upload_id, auth.workspace_id().as_str(), epoch, true)
                .await
                .is_err()
            {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    s3_error::service_unavailable(
                        &key,
                        "managed multipart storage is temporarily unavailable",
                    ),
                )
                .await;
            }
        }
        return match staging.repository.abort(&identity, now_ms()).await {
            Ok(parts) => {
                cleanup_staged_parts(&staging, upload_id, parts, "abort").await;
                if let Err(response) = record_operation(
                    state.control.clone(),
                    &auth.context,
                    OperationUsage {
                        grant: &grant,
                        source_bytes: 0,
                        output_bytes: 0,
                    },
                    &key,
                )
                .await
                {
                    return response;
                }
                StatusCode::NO_CONTENT.into_response()
            }
            Err(AbortMutationError::PreMutation(StagingError::NotFound)) => {
                release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    s3_error::no_such_upload(&key),
                )
                .await
            }
            Err(AbortMutationError::PreMutation(StagingError::NotOpen)) => {
                if let Err(response) = record_operation(
                    state.control.clone(),
                    &auth.context,
                    OperationUsage {
                        grant: &grant,
                        source_bytes: 0,
                        output_bytes: 0,
                    },
                    &key,
                )
                .await
                {
                    return response;
                }
                StatusCode::NO_CONTENT.into_response()
            }
            Err(AbortMutationError::PreMutation(error)) => {
                release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    s3_error::internal_error(&key, &error.to_string()),
                )
                .await
            }
            Err(AbortMutationError::MutationUnknown(error)) => {
                s3_error::internal_error(&key, &error.to_string())
            }
        };
    }

    match delete_authorized_object_key(
        &state,
        &auth,
        &headers,
        &bucket,
        &key,
        params.version_id.as_deref(),
        &grant,
    )
    .await
    {
        Ok(result) => super::s3_versioning::delete_response(result),
        Err(failure) => release_failed_key(state.control.as_ref(), &auth.context, &grant, failure)
            .await
            .response(&bucket, &key),
    }
}

pub(crate) async fn s3_post(
    State(state): State<Arc<AppState>>,
    Path((bucket, key)): Path<(String, String)>,
    Query(params): Query<S3Query>,
    request: Request,
) -> impl IntoResponse {
    let (parts, body) = request.into_parts();
    if let Some(upload_id) = params.upload_id.as_deref() {
        let authentication = match authenticate_headers(
            parts.method.as_str(),
            &parts.uri,
            &parts.headers,
            &state.keys,
            &state,
        )
        .await
        {
            Ok(value) => value,
            Err(error) => return authentication_error_response(&key, error),
        };
        if let Some(response) = client_metering_id_rejection(&parts.headers, &key) {
            return response;
        }
        let precondition = match write_precondition(&parts.headers) {
            Ok(precondition) => precondition,
            Err(error) => return streaming_put_error_response(&key, error),
        };
        let Some(staging) = staged_multipart(&state).cloned() else {
            return s3_error::multipart_not_supported(&key);
        };
        let identity = multipart_identity(&authentication.auth, &bucket, &key, upload_id);
        let mut upload = match staging.repository.get_authorized(&identity).await {
            Ok(upload) => upload,
            Err(StagingError::NotFound) => return s3_error::no_such_upload(&key),
            Err(error) => return s3_error::internal_error(&key, &error.to_string()),
        };
        let persisted_resolution = match restore_multipart_pipeline(
            &upload.snapshot.plugin_snapshot,
        ) {
            Ok(resolution) => resolution,
            Err(MultipartPipelineRestoreError::LegacyRawSnapshot) => {
                return s3_error::invalid_request(
                    &key,
                    "Legacy multipart pipeline snapshots cannot be resumed safely; abort and restart the upload.",
                );
            }
            Err(MultipartPipelineRestoreError::Invalid(error)) => {
                return pipeline_error_response(&key, &error);
            }
        };
        let mut selection = match resolve_backend(
            &state,
            &authentication.auth,
            &parts.headers,
            StorageOperation::Multipart,
        )
        .await
        {
            Ok(selection) => selection,
            Err(_) => return backend_resolution_error_response(&key),
        };
        selection.resolve_managed_placement(
            authentication.auth.workspace_id().as_str(),
            &bucket,
            &key,
        );
        let backend = &selection.backend;
        let policy = match enforce_policy(
            state.policy_gate.as_ref(),
            PolicyRequest {
                workspace_id: authentication.auth.workspace_id().as_str(),
                operation: PolicyOperation::MultipartComplete,
                bucket: &bucket,
                key: &key,
                resolution: Some(&persisted_resolution),
                destination: backend,
                snapshot: &selection.snapshot,
                direction: crate::pipeline::PipelineDirection::Write,
                frozen: upload.snapshot.verified_policy.as_ref(),
            },
        )
        .await
        {
            Ok(policy) => policy,
            Err(error) => return policy_error_response(&key, &error),
        };
        // Check/use: capture the fresh bound verdict so completion can tighten
        // the wasm session to its effective limits below.
        let fresh_binding = match crate::policy_gate::consume_policy(&policy, &selection.snapshot) {
            Ok(binding) => binding,
            Err(error) => return policy_error_response(&key, &error),
        };
        // Frozen create-time verdict re-checked against the fresh resolution
        // (check/use; state/bounds mismatch → policy.denied).
        let frozen_binding = match crate::policy_gate::consume_frozen_policy(
            upload.snapshot.verified_policy.as_ref(),
            &selection.snapshot,
        ) {
            Ok(binding) => binding,
            Err(error) => return policy_error_response(&key, &error),
        };
        // Effective completion limits (owner decision 2026-10-08 — fail-closed
        // composition): both bound → field-wise min; one bound → that one;
        // neither → none. The completion session never exceeds EITHER the
        // create-time admission (frozen state retained across policy changes)
        // OR the current policy (tightening applies immediately).
        let effective_policy_limits = match (frozen_binding, fresh_binding) {
            (Some(frozen), Some(fresh)) => Some(crate::policy_gate::min_policy_limits(
                &frozen.limits,
                &fresh.limits,
            )),
            (Some(frozen), None) => Some(frozen.limits),
            (None, Some(fresh)) => Some(fresh.limits),
            (None, None) => None,
        };
        if let Err(error) = validate_streaming_backend(&state, backend) {
            return streaming_put_error_response(&key, error);
        }
        let (auth, body) =
            match read_verified_body(authentication, body, MAX_COMPLETE_XML_BYTES).await {
                Ok(value) => value,
                Err(VerifiedBodyError::TooLarge) => {
                    return s3_error::invalid_request(
                        &key,
                        "CompleteMultipartUpload XML exceeds 1 MiB",
                    );
                }
                Err(VerifiedBodyError::Integrity(error)) => {
                    return s3_error::bad_digest(&key, &error.to_string());
                }
                Err(VerifiedBodyError::Transport) => {
                    return s3_error::invalid_request(
                        &key,
                        "CompleteMultipartUpload request body failed",
                    );
                }
            };
        let selected = match parse_complete_multipart_xml(&body) {
            Ok(parts) => parts,
            Err(error) if error.contains("sorted") => {
                return s3_error::invalid_part_order(&key);
            }
            Err(error) if error.contains("exceeds") => {
                return s3_error::invalid_request(&key, &error);
            }
            Err(error) => return s3_error::malformed_xml(&key, &error),
        };
        match staged_completion_sizes(staging.repository.as_ref(), &identity, &selected).await {
            Ok(Some(matched)) => {
                if let Err(error) = validate_completion_part_sizes(&matched) {
                    return match error {
                        CompletionPartSizeError::NonFinalTooSmall {
                            part_number,
                            size_bytes,
                        } => s3_error::entity_too_small(
                            &key,
                            &format!(
                                "part {part_number} is {size_bytes} bytes; every non-final part must be at least 5 MiB"
                            ),
                        ),
                        CompletionPartSizeError::AssembledTooLarge(_) => {
                            s3_error::entity_too_large(&key)
                        }
                    };
                }
            }
            Ok(None) => {}
            Err(StagingError::NotFound) => return s3_error::no_such_upload(&key),
            Err(error) => return s3_error::internal_error(&key, &error.to_string()),
        }
        if let ResolvedBackend::Managed(storage) = &backend {
            let Some(epoch) = upload.namespace_epoch else {
                let response = s3_error::service_unavailable(
                    &key,
                    "managed multipart upload has no namespace epoch",
                );
                return response;
            };
            if storage
                .assert_managed_multipart(upload_id, auth.workspace_id().as_str(), epoch, false)
                .await
                .is_err()
            {
                return s3_error::service_unavailable(
                    &key,
                    "managed multipart storage is temporarily unavailable",
                );
            }
        }
        let fingerprint = match completion_fingerprint(&upload, &selected) {
            Ok(fingerprint) => fingerprint,
            Err(error) => {
                return s3_error::internal_error(&key, &error.to_string());
            }
        };
        // A retry that declares a different condition is a different
        // operation, so the precondition is part of the completion identity.
        let fingerprint = match &precondition {
            Some(precondition) => format!("{fingerprint}-{}", precondition.fingerprint()),
            None => fingerprint,
        };
        // Exact retries share an operation; conflicting canonical requests do not.
        let operation = multipart_completion_operation_identity(upload_id, &fingerprint);
        let authorization = operation.pipeline_authorization(
            &bucket,
            UsageRoute::CompleteMultipartUpload,
            RequestKind::Write,
            object_max_processed_bytes(&state),
            &persisted_resolution,
        );
        let grant =
            match authorize_request(state.control.as_ref(), &auth.context, &authorization, &key)
                .await
            {
                Ok(grant) => grant,
                Err(response) => return response,
            };
        let lease = match staging
            .repository
            .acquire_completion(
                &identity,
                &fingerprint,
                &selected,
                &format!("complete-{}", Uuid::now_v7()),
                now_ms() + COMPLETION_LEASE.as_millis() as i64,
                now_ms(),
            )
            .await
        {
            Ok(CompletionAcquire::Replayed(result)) => {
                if let Err(response) = record_durable_operation_with_event(
                    state.operation_journal.as_ref(),
                    state.control.clone(),
                    &auth.context,
                    multipart_completion_event(&grant, &result),
                    &key,
                )
                .await
                {
                    return response;
                }
                let mut response = s3_xml_ok(complete_multipart_xml(&bucket, &key, &result));
                if let Some(version) = result.version_id
                    && let Ok(version) = version.parse()
                {
                    response.headers_mut().insert("x-amz-version-id", version);
                }
                return response;
            }
            Ok(CompletionAcquire::Busy) => {
                // This exact operation may still be committing in another worker.
                return s3_error::slow_down(&key);
            }
            Ok(CompletionAcquire::Acquired(lease)) => {
                // Acquisition persisted the completion fingerprint, fencing
                // token, and lease into the durable upload; refresh the local
                // snapshot so completion uses the exact acquired state.
                upload = match staging.repository.get_authorized(&identity).await {
                    Ok(upload) => upload,
                    Err(StagingError::NotFound) => return s3_error::no_such_upload(&key),
                    Err(error) => return s3_error::internal_error(&key, &error.to_string()),
                };
                lease
            }
            Err(StagingError::InvalidPart) => {
                let response = s3_error::invalid_part(
                    &key,
                    "submitted part is missing or does not match its staged ETag/checksum",
                );
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    response,
                )
                .await;
            }
            Err(StagingError::CompletionConflict) => {
                let response =
                    s3_error::invalid_request(&key, "conflicting CompleteMultipartUpload request");
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    response,
                )
                .await;
            }
            Err(StagingError::NotFound | StagingError::NotOpen) => {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    s3_error::no_such_upload(&key),
                )
                .await;
            }
            Err(error) => {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    s3_error::internal_error(&key, &error.to_string()),
                )
                .await;
            }
        };
        let destination_operation_id =
            crate::multipart_staging::DestinationCommitPermit::deterministic_operation_id(
                &identity,
                &fingerprint,
            );
        let recovered = match reconcile_existing_direct_completion(
            &state,
            backend,
            destination_operation_id,
            auth.workspace_id().as_str(),
            &bucket,
            &key,
        )
        .await
        {
            Ok(ExistingDirectCompletion::New) => None,
            Ok(ExistingDirectCompletion::Committed(operation)) => Some(*operation),
            Ok(ExistingDirectCompletion::ProvenAborted) => {
                return release_failure(
                    state.control.as_ref(),
                    &auth.context,
                    &grant,
                    &key,
                    s3_error::service_unavailable(
                        &key,
                        "The previous multipart completion attempt was proven aborted.",
                    ),
                )
                .await;
            }
            Ok(ExistingDirectCompletion::Pending) | Err(_) => {
                return s3_error::service_unavailable(
                    &key,
                    "The previous multipart completion outcome is still being reconciled.",
                );
            }
            Ok(ExistingDirectCompletion::Conflict) => {
                return s3_error::invalid_request(
                    &key,
                    "The multipart completion backend or routing identity changed.",
                );
            }
        };
        let result = if let Some(recovered_operation) = recovered {
            let result = match recovered_multipart_result(
                state.operation_journal.as_ref(),
                recovered_operation,
                &lease,
                operation.receipt_id,
            )
            .await
            {
                Ok(result) => result,
                Err(error) => return multipart_completion_error_response(&key, error),
            };
            let fingerprint = upload
                .complete_request_fingerprint
                .as_deref()
                .unwrap_or(&fingerprint);
            let coordinator = match multipart_completion_coordinator(&state, &staging) {
                Ok(coordinator) => coordinator,
                Err(error) => return multipart_completion_error_response(&key, error),
            };
            if let Err(error) = coordinator
                .complete_recovered_journal_result(
                    &identity,
                    fingerprint,
                    lease.fencing_token,
                    result.clone(),
                )
                .await
            {
                return multipart_completion_error_response(
                    &key,
                    MultipartCompletionError::from(error),
                );
            }
            result
        } else {
            let complete = tokio::time::timeout(
                Duration::from_secs(MAX_MULTIPART_COMPLETION_SECS),
                complete_staged_multipart(
                    &state,
                    &staging,
                    &identity,
                    &upload,
                    &lease,
                    AuthorizedOperation {
                        auth: &auth,
                        grant: &grant,
                    },
                    backend.clone(),
                    &persisted_resolution,
                    effective_policy_limits.as_ref(),
                    precondition,
                ),
            )
            .await;
            match complete {
                Ok(Ok(result)) => result,
                Ok(Err(error)) => {
                    return multipart_completion_failure_response(
                        state.control.as_ref(),
                        &auth.context,
                        &grant,
                        &key,
                        error,
                    )
                    .await;
                }
                Err(_) => {
                    return s3_error::service_unavailable(
                        &key,
                        "multipart completion exceeded the configured hosted time limit",
                    );
                }
            }
        };
        cleanup_staged_parts(&staging, upload_id, lease.cleanup_parts, "complete").await;
        if let Err(response) = record_durable_operation_with_event(
            state.operation_journal.as_ref(),
            state.control.clone(),
            &auth.context,
            multipart_completion_event(&grant, &result),
            &key,
        )
        .await
        {
            return response;
        }
        let mut response = s3_xml_ok(complete_multipart_xml(&bucket, &key, &result));
        if let Some(version) = result.version_id
            && let Ok(version) = version.parse()
        {
            response.headers_mut().insert("x-amz-version-id", version);
        }
        return response;
    }
    let auth = match authenticate(
        parts.method.as_str(),
        &parts.uri,
        &parts.headers,
        &[],
        &state.keys,
        &state,
    )
    .await
    {
        Ok(auth) => auth,
        Err(error) => return authentication_error_response(&key, error),
    };
    if let Some(response) = client_metering_id_rejection(&parts.headers, &key) {
        return response;
    }
    if params.uploads.is_some() {
        if let Some(response) = reserved_marker_rejection(&parts.headers, &key) {
            return response;
        }
        let resolution_started = Instant::now();
        let (resolution, request_scope) = match resolve_request_pipeline(
            &state,
            auth.workspace_id().as_str(),
            &bucket,
            &key,
            crate::pipeline::PipelineDirection::Write,
        )
        .await
        {
            Ok(scoped) => (scoped.resolution, scoped.scope),
            Err(error) => {
                let operation = request_operation_identity();
                record_failed_pipeline_attempt(
                    state.control.as_ref(),
                    &auth.context,
                    operation.operation_id,
                    &bucket,
                    crate::pipeline::PipelineDirection::Write,
                    None,
                    error.code(),
                    resolution_started.elapsed().as_millis() as u64,
                )
                .await;
                return pipeline_error_response(&key, &error);
            }
        };
        let mut selection =
            match resolve_backend(&state, &auth, &parts.headers, StorageOperation::Multipart).await
            {
                Ok(selection) => selection,
                Err(_) => return backend_resolution_error_response(&key),
            };
        selection.resolve_managed_placement(auth.workspace_id().as_str(), &bucket, &key);
        let backend = &selection.backend;
        if let Some(error) = byte_preserving_backend_rejection(request_scope, backend) {
            return pipeline_error_response(&key, &error);
        }
        let policy = match enforce_policy(
            state.policy_gate.as_ref(),
            PolicyRequest {
                workspace_id: auth.workspace_id().as_str(),
                operation: PolicyOperation::MultipartCreate,
                bucket: &bucket,
                key: &key,
                resolution: Some(&resolution),
                destination: backend,
                snapshot: &selection.snapshot,
                direction: crate::pipeline::PipelineDirection::Write,
                // MultipartCreate is the freeze point: nothing is frozen yet.
                frozen: None,
            },
        )
        .await
        {
            Ok(policy) => policy,
            Err(error) => return policy_error_response(&key, &error),
        };
        if let Err(error) = crate::policy_gate::consume_policy(&policy, &selection.snapshot) {
            return policy_error_response(&key, &error);
        }
        // Table units are single-object operations (ADR 0028): a multipart
        // create of a table-root document or sub-unit fails closed after the
        // policy gate has covered the request.
        if let Some(error) = crate::server::iceberg::multipart_table_rejection(
            backend,
            &bucket,
            &key,
            crate::server::iceberg::content_type_of(&parts.headers),
            request_scope,
        )
        .await
        {
            return pipeline_error_response(&key, &error);
        }
        if let Err(error) = validate_streaming_backend(&state, backend) {
            return streaming_put_error_response(&key, error);
        }
        if let Some(response) = require_file_bucket(backend, &bucket).await {
            return response;
        }
        if let ResolvedBackend::Managed(storage) = backend
            && storage
                .assert_namespace_active(auth.workspace_id().as_str())
                .await
                .is_err()
        {
            return s3_error::service_unavailable(
                &key,
                "managed namespace is temporarily unavailable",
            );
        }
        let Some(staging) = staged_multipart(&state).cloned() else {
            return s3_error::multipart_not_supported(&key);
        };
        // Freeze and serialize policy before creating managed multipart state.
        // Resolver or serialization failures therefore cannot orphan a managed
        // registration without a corresponding staging upload.
        let plugin_snapshot = match serde_json::to_value(&resolution) {
            Ok(snapshot) => snapshot,
            Err(error) => return s3_error::internal_error(&key, &error.to_string()),
        };
        // The upload id is generated before snapshot construction because the
        // encrypted seed payload binds to it (ADR 0039).
        let upload_id = Uuid::now_v7().to_string();
        let encryption_seed = if request_scope == RequestScope::Encrypted {
            let Some(staging) = staged_multipart(&state) else {
                return s3_error::multipart_not_supported(&key);
            };
            let seed = rand::random::<[u8; crate::multipart_staging::ENCRYPTION_SEED_BYTES]>();
            let payload = crate::multipart_staging::build_seed_payload(
                &seed,
                auth.workspace_id().as_str(),
                &bucket,
                &key,
                &upload_id,
                &resolution.locator.fingerprint,
            );
            let wrapped = match staging.wrapping.wrap(&payload) {
                Ok(wrapped) => wrapped,
                Err(_error) => {
                    return s3_error::internal_error(
                        &key,
                        "cannot persist the upload encryption seed",
                    );
                }
            };
            Some(crate::multipart_staging::WrappedEncryptionSeed::new(
                wrapped,
            ))
        } else {
            None
        };
        let snapshot = match multipart_snapshot(
            &parts.headers,
            backend,
            plugin_snapshot,
            state.source_body_limits.max_bytes,
            // Freeze only bound verdicts; unbound/legacy uploads have no
            // approval evidence to retain in the staged-artifact digest.
            policy.is_bound().then_some(policy),
        ) {
            Ok(mut snapshot) => {
                snapshot.encryption_seed = encryption_seed;
                snapshot
            }
            Err(detail) => return s3_error::invalid_request(&key, detail),
        };
        if let Err(detail) = validate_multipart_checksum_mode(&snapshot) {
            return s3_error::invalid_argument(&key, detail);
        }
        let managed_registration = if let ResolvedBackend::Managed(storage) = &backend {
            match storage
                .begin_managed_multipart(&upload_id, auth.workspace_id().as_str())
                .await
            {
                Ok(epoch) => Some((storage.clone(), epoch)),
                Err(_) => {
                    return s3_error::service_unavailable(
                        &key,
                        "managed multipart storage is temporarily unavailable",
                    );
                }
            }
        } else {
            None
        };
        let now = now_ms();
        let upload = MultipartUpload {
            identity: multipart_identity(&auth, &bucket, &key, &upload_id),
            namespace_epoch: managed_registration.as_ref().map(|(_, epoch)| *epoch),
            snapshot,
            lifecycle: MultipartLifecycle::Open,
            staged_bytes: 0,
            reserved_bytes: 0,
            created_at_ms: now,
            expires_at_ms: now + 24 * 60 * 60 * 1000,
            updated_at_ms: now,
            tombstone_until_ms: None,
            complete_request_fingerprint: None,
            completion_lease_owner: None,
            completion_lease_expires_at_ms: None,
            completion_fencing_token: 0,
            destination_operation_id: None,
            publishing_started_at_ms: None,
            destination_commit: None,
            completion_result: None,
        };
        return match staging.repository.create(upload).await {
            Ok(()) => {
                if let Some((storage, epoch)) = &managed_registration
                    && let Err(_) = storage
                        .confirm_managed_multipart(&upload_id, auth.workspace_id().as_str(), *epoch)
                        .await
                {
                    let identity = multipart_identity(&auth, &bucket, &key, &upload_id);
                    let _ = staging.repository.abort(&identity, now_ms()).await;
                    let _ = staging.repository.delete_terminal_upload(&identity).await;
                    let _ = storage
                        .finish_managed_multipart(&upload_id, auth.workspace_id().as_str(), *epoch)
                        .await;
                    return s3_error::service_unavailable(
                        &key,
                        "managed multipart storage is temporarily unavailable",
                    );
                }
                s3_xml_ok(create_multipart_xml(&bucket, &key, &upload_id))
            }
            Err(error) => {
                if let Some((storage, epoch)) = managed_registration {
                    let _ = storage
                        .finish_managed_multipart(&upload_id, auth.workspace_id().as_str(), epoch)
                        .await;
                }
                match error {
                    StagingError::QuotaExceeded => s3_error::slow_down(&key),
                    error => s3_error::internal_error(&key, &error.to_string()),
                }
            }
        };
    }
    s3_error::not_implemented(&key)
}

/// ListObjectsV2/ListObjectsV1 — `GET /{bucket}`.
pub(crate) async fn s3_list_objects(
    State(state): State<Arc<AppState>>,
    Path(bucket): Path<String>,
    Query(params): Query<S3Query>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = match authenticate(method.as_str(), &uri, &headers, &[], &state.keys, &state).await {
        Ok(auth) => auth,
        Err(error) => return authentication_error_response(&bucket, error),
    };
    if let Some(response) = client_metering_id_rejection(&headers, &bucket) {
        return response;
    }
    let operation = request_operation_identity();
    let authorization =
        operation.authorization(&bucket, UsageRoute::ListObjects, RequestKind::Read, 0);
    let grant = match authorize_request(
        state.control.as_ref(),
        &auth.context,
        &authorization,
        &bucket,
    )
    .await
    {
        Ok(grant) => grant,
        Err(response) => return response,
    };
    // In-progress upload listings disclose key names — the same disclosure
    // surface ListObjects scopes to approved prefixes — so `?uploads` presents
    // as `List` with the requested prefix and runs behind the same gate as the
    // plain LIST path. The gate runs before either branch.
    let selection = match resolve_backend(&state, &auth, &headers, StorageOperation::List).await {
        Ok(selection) => selection,
        Err(_) => {
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &bucket,
                backend_resolution_error_response(&bucket),
            )
            .await;
        }
    };
    let backend = &selection.backend;
    let policy = match enforce_policy(
        state.policy_gate.as_ref(),
        PolicyRequest {
            workspace_id: auth.workspace_id().as_str(),
            operation: PolicyOperation::List,
            bucket: &bucket,
            key: params.prefix.as_deref().unwrap_or_default(),
            resolution: None,
            destination: backend,
            snapshot: &selection.snapshot,
            direction: crate::pipeline::PipelineDirection::Read,
            frozen: None,
        },
    )
    .await
    {
        Ok(policy) => policy,
        Err(error) => {
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &bucket,
                policy_error_response(&bucket, &error),
            )
            .await;
        }
    };
    if let Err(error) = crate::policy_gate::consume_policy(&policy, &selection.snapshot) {
        return release_failure(
            state.control.as_ref(),
            &auth.context,
            &grant,
            &bucket,
            policy_error_response(&bucket, &error),
        )
        .await;
    }
    if params.uploads.is_some() {
        let response = list_multipart_uploads_response(&state, &auth, &bucket, &params).await;
        if !response.status().is_success() {
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &bucket,
                response,
            )
            .await;
        }
        if let Err(response) = record_operation(
            state.control.clone(),
            &auth.context,
            OperationUsage {
                grant: &grant,
                source_bytes: 0,
                output_bytes: 0,
            },
            &bucket,
        )
        .await
        {
            return response;
        }
        return response;
    }
    if params.versions.is_some() {
        let response =
            super::s3_versioning::list_versions_response(backend, &bucket, &params).await;
        if !response.status().is_success() {
            return release_failure(
                state.control.as_ref(),
                &auth.context,
                &grant,
                &bucket,
                response,
            )
            .await;
        }
        if let Err(response) = record_operation(
            state.control.clone(),
            &auth.context,
            OperationUsage {
                grant: &grant,
                source_bytes: 0,
                output_bytes: 0,
            },
            &bucket,
        )
        .await
        {
            return response;
        }
        return response;
    }
    // A File-backed bucket is explicit: listing (and HEAD, which is served by
    // this same handler) a bucket that was never created must return
    // NoSuchBucket, not an empty 200.
    if let Some(response) = require_file_bucket(backend, &bucket).await {
        return release_failure(
            state.control.as_ref(),
            &auth.context,
            &grant,
            &bucket,
            response,
        )
        .await;
    }
    let response = match backend {
        ResolvedBackend::S3 { client, .. } => match list_from_s3(client, &bucket, &params).await {
            Ok(xml) => s3_xml_ok(xml),
            Err(failure) => s3_failure_response(&bucket, &bucket, failure),
        },
        ResolvedBackend::Memory(store) => {
            match list_from_memory(store, &bucket, &params, &state.continuation_token_key) {
                Ok(xml) => s3_xml_ok(xml),
                Err(error) => s3_error::invalid_request(&bucket, &error),
            }
        }
        ResolvedBackend::File(store) => {
            match list_from_file(store, &bucket, &params, &state.continuation_token_key).await {
                Ok(xml) => s3_xml_ok(xml),
                Err(error) => s3_error::invalid_request(&bucket, &error),
            }
        }
        ResolvedBackend::Managed(storage) => match list_from_managed(
            storage,
            auth.workspace_id().as_str(),
            &bucket,
            &params,
            &state.continuation_token_key,
        )
        .await
        {
            Ok(xml) => s3_xml_ok(xml),
            Err(ManagedListError::InvalidRequest(error)) => {
                s3_error::invalid_request(&bucket, &error)
            }
            Err(ManagedListError::Unavailable) => {
                s3_error::service_unavailable(&bucket, "managed listing is temporarily unavailable")
            }
        },
        ResolvedBackend::PresignedHttp(url) => {
            match open_http_object(&state, url.clone(), &headers, false).await {
                Ok(object) => object.into_response(),
                Err(error) => open_error_response(&bucket, &bucket, error),
            }
        }
    };
    if !response.status().is_success() {
        return release_failure(
            state.control.as_ref(),
            &auth.context,
            &grant,
            &bucket,
            response,
        )
        .await;
    }
    if let Err(response) = record_operation(
        state.control.clone(),
        &auth.context,
        OperationUsage {
            grant: &grant,
            source_bytes: 0,
            output_bytes: 0,
        },
        &bucket,
    )
    .await
    {
        return response;
    }
    response
}

/// Forward a ListObjectsV2 request to an S3 backend.
pub(crate) async fn list_from_s3(
    s3: &Client,
    bucket: &str,
    params: &S3Query,
) -> Result<String, S3Failure> {
    if params.list_type.as_deref() != Some("2") {
        return list_from_s3_v1(s3, bucket, params).await;
    }
    let mut req = s3.list_objects_v2().bucket(bucket);
    if let Some(p) = params.prefix.as_deref() {
        req = req.prefix(p);
    }
    if let Some(d) = params.delimiter.as_deref() {
        req = req.delimiter(d);
    }
    if let Some(t) = params.continuation_token.as_deref() {
        req = req.continuation_token(t);
    }
    if let Some(s) = params.start_after.as_deref() {
        req = req.start_after(s);
    }
    if let Some(m) = params.max_keys {
        req = req.max_keys(m.min(1000) as i32);
    }
    let out = req
        .send()
        .await
        .map_err(|error| record_s3_client_failure("list_objects_v2", &error))?;

    let encoding = params.encoding_type.as_deref() == Some("url");
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
    );
    xml.push_str(&format!("<Name>{}</Name>", xml_escape(bucket)));
    xml.push_str(&format!(
        "<Prefix>{}</Prefix>",
        xml_escape(params.prefix.as_deref().unwrap_or(""))
    ));
    if let Some(d) = params.delimiter.as_deref() {
        xml.push_str(&format!("<Delimiter>{}</Delimiter>", xml_escape(d)));
    }
    xml.push_str(&format!(
        "<KeyCount>{}</KeyCount>",
        out.key_count().unwrap_or(0)
    ));
    xml.push_str(&format!(
        "<MaxKeys>{}</MaxKeys>",
        out.max_keys().unwrap_or(1000)
    ));
    xml.push_str(&format!(
        "<IsTruncated>{}</IsTruncated>",
        out.is_truncated().unwrap_or(false)
    ));
    if let Some(token) = out.continuation_token() {
        xml.push_str(&format!(
            "<ContinuationToken>{}</ContinuationToken>",
            xml_escape(token)
        ));
    }
    if let Some(token) = out.next_continuation_token() {
        xml.push_str(&format!(
            "<NextContinuationToken>{}</NextContinuationToken>",
            xml_escape(token)
        ));
    }
    if let Some(start) = params.start_after.as_deref() {
        xml.push_str(&format!("<StartAfter>{}</StartAfter>", xml_escape(start)));
    }
    for c in out.contents().iter() {
        let k = c.key().unwrap_or_default();
        let display = if encoding {
            url_encode(k)
        } else {
            k.to_string()
        };
        let etag = c.e_tag().unwrap_or_default();
        let size = c.size().unwrap_or(0);
        let lm = c.last_modified().map(|d| d.to_string()).unwrap_or_default();
        xml.push_str(&format!(
            "<Contents><Key>{}</Key><LastModified>{lm}</LastModified><ETag>{}</ETag><Size>{size}</Size><StorageClass>STANDARD</StorageClass></Contents>",
            xml_escape(&display),
            xml_escape(etag)
        ));
    }
    for cp in out.common_prefixes() {
        if let Some(p) = cp.prefix() {
            let display = if encoding {
                url_encode(p)
            } else {
                p.to_string()
            };
            xml.push_str(&format!(
                "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                xml_escape(&display)
            ));
        }
    }
    xml.push_str("</ListBucketResult>");
    Ok(xml)
}

pub(crate) async fn list_from_s3_v1(
    s3: &Client,
    bucket: &str,
    params: &S3Query,
) -> Result<String, S3Failure> {
    let mut request = s3.list_objects().bucket(bucket);
    if let Some(prefix) = params.prefix.as_deref() {
        request = request.prefix(prefix);
    }
    if let Some(delimiter) = params.delimiter.as_deref() {
        request = request.delimiter(delimiter);
    }
    if let Some(marker) = params.marker.as_deref() {
        request = request.marker(marker);
    }
    if let Some(max_keys) = params.max_keys {
        request = request.max_keys(max_keys.min(1000) as i32);
    }
    let output = request
        .send()
        .await
        .map_err(|error| record_s3_client_failure("list_objects_v1", &error))?;
    let encoding = params.encoding_type.as_deref() == Some("url");
    let display = |value: &str| {
        if encoding {
            url_encode(value)
        } else {
            value.to_string()
        }
    };
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
    );
    xml.push_str(&format!("<Name>{}</Name>", xml_escape(bucket)));
    xml.push_str(&format!(
        "<Prefix>{}</Prefix>",
        xml_escape(params.prefix.as_deref().unwrap_or(""))
    ));
    if let Some(delimiter) = params.delimiter.as_deref() {
        xml.push_str(&format!("<Delimiter>{}</Delimiter>", xml_escape(delimiter)));
    }
    if let Some(marker) = params.marker.as_deref() {
        xml.push_str(&format!("<Marker>{}</Marker>", xml_escape(marker)));
    }
    xml.push_str(&format!(
        "<MaxKeys>{}</MaxKeys>",
        output.max_keys().unwrap_or(1000)
    ));
    xml.push_str(&format!(
        "<IsTruncated>{}</IsTruncated>",
        output.is_truncated().unwrap_or(false)
    ));
    if let Some(marker) = output.next_marker() {
        xml.push_str(&format!("<NextMarker>{}</NextMarker>", xml_escape(marker)));
    }
    for content in output.contents() {
        let key = content.key().unwrap_or_default();
        let last_modified = content
            .last_modified()
            .map(|value| value.to_string())
            .unwrap_or_default();
        xml.push_str(&format!(
            "<Contents><Key>{}</Key><LastModified>{last_modified}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
            xml_escape(&display(key)),
            xml_escape(content.e_tag().unwrap_or_default()),
            content.size().unwrap_or(0),
        ));
    }
    for common_prefix in output.common_prefixes() {
        if let Some(prefix) = common_prefix.prefix() {
            xml.push_str(&format!(
                "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                xml_escape(&display(prefix))
            ));
        }
    }
    xml.push_str("</ListBucketResult>");
    Ok(xml)
}

pub(crate) fn encode_memory_continuation(
    key: &[u8; 32],
    bucket: &str,
    prefix: &str,
    delimiter: Option<&str>,
    last: &str,
) -> String {
    let payload = serde_json::to_vec(&(bucket, prefix, delimiter, last))
        .expect("continuation tuple is serializable");
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts fixed key");
    mac.update(&payload);
    let mut encoded = mac.finalize().into_bytes().to_vec();
    encoded.extend(payload);
    URL_SAFE_NO_PAD.encode(encoded)
}

pub(crate) fn decode_memory_continuation(
    key: &[u8; 32],
    token: &str,
    bucket: &str,
    prefix: &str,
    delimiter: Option<&str>,
) -> Result<String, String> {
    let encoded = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| "invalid continuation token".to_string())?;
    if encoded.len() < 32 {
        return Err("invalid continuation token".to_string());
    }
    let (tag, payload) = encoded.split_at(32);
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts fixed key");
    mac.update(payload);
    mac.verify_slice(tag)
        .map_err(|_| "invalid continuation token".to_string())?;
    let (token_bucket, token_prefix, token_delimiter, last): (
        String,
        String,
        Option<String>,
        String,
    ) = serde_json::from_slice(payload).map_err(|_| "invalid continuation token".to_string())?;
    (token_bucket == bucket && token_prefix == prefix && token_delimiter.as_deref() == delimiter)
        .then_some(last)
        .ok_or_else(|| "continuation token does not match this listing".to_string())
}

#[derive(Debug)]
pub(crate) enum ManagedListError {
    InvalidRequest(String),
    Unavailable,
}

pub(crate) fn encode_managed_continuation(
    key: &[u8; 32],
    tenant_id: &str,
    bucket: &str,
    prefix: &str,
    last: &str,
) -> String {
    let payload = serde_json::to_vec(&(tenant_id, bucket, prefix, last))
        .expect("managed continuation tuple is serializable");
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts fixed key");
    mac.update(&payload);
    let mut encoded = mac.finalize().into_bytes().to_vec();
    encoded.extend(payload);
    URL_SAFE_NO_PAD.encode(encoded)
}

pub(crate) fn decode_managed_continuation(
    key: &[u8; 32],
    token: &str,
    tenant_id: &str,
    bucket: &str,
    prefix: &str,
) -> Result<String, ManagedListError> {
    let encoded = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| ManagedListError::InvalidRequest("invalid continuation token".to_string()))?;
    if encoded.len() < 32 {
        return Err(ManagedListError::InvalidRequest(
            "invalid continuation token".to_string(),
        ));
    }
    let (tag, payload) = encoded.split_at(32);
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts fixed key");
    mac.update(payload);
    mac.verify_slice(tag)
        .map_err(|_| ManagedListError::InvalidRequest("invalid continuation token".to_string()))?;
    let (token_tenant, token_bucket, token_prefix, last): (String, String, String, String) =
        serde_json::from_slice(payload).map_err(|_| {
            ManagedListError::InvalidRequest("invalid continuation token".to_string())
        })?;
    (token_tenant == tenant_id && token_bucket == bucket && token_prefix == prefix)
        .then_some(last)
        .ok_or_else(|| {
            ManagedListError::InvalidRequest(
                "continuation token does not match this listing".to_string(),
            )
        })
}

#[cfg(test)]
#[test]
pub(crate) fn managed_list_continuation_is_bound_to_tenant_and_query() {
    let key = [7_u8; 32];
    let token = encode_managed_continuation(&key, "tenant-a", "bucket", "logs/", "logs/a");
    assert_eq!(
        decode_managed_continuation(&key, &token, "tenant-a", "bucket", "logs/").unwrap(),
        "logs/a"
    );
    assert!(matches!(
        decode_managed_continuation(&key, &token, "tenant-b", "bucket", "logs/"),
        Err(ManagedListError::InvalidRequest(_))
    ));
    assert!(matches!(
        decode_managed_continuation(&key, &token, "tenant-a", "bucket", "other/"),
        Err(ManagedListError::InvalidRequest(_))
    ));
}

/// ListObjects against the managed authority ledger. The ledger is the sole
/// logical namespace: service-provider generation keys are never listed.
pub(crate) async fn list_from_managed(
    storage: &ServiceStorage,
    tenant_id: &str,
    bucket: &str,
    params: &S3Query,
    continuation_key: &[u8; 32],
) -> Result<String, ManagedListError> {
    if params
        .delimiter
        .as_deref()
        .is_some_and(|value| !value.is_empty())
    {
        return Err(ManagedListError::InvalidRequest(
            "managed listing does not support delimiter".to_string(),
        ));
    }
    let prefix = params.prefix.as_deref().unwrap_or("");
    let is_v2 = params.list_type.as_deref() == Some("2");
    let max_keys = params.max_keys.unwrap_or(1000).clamp(0, 1000) as u64;
    let after = match params.continuation_token.as_deref() {
        Some(token) if is_v2 => Some(decode_managed_continuation(
            continuation_key,
            token,
            tenant_id,
            bucket,
            prefix,
        )?),
        Some(_) => {
            return Err(ManagedListError::InvalidRequest(
                "continuation-token requires list-type=2".to_string(),
            ));
        }
        None => params
            .start_after
            .as_deref()
            .or(params.marker.as_deref())
            .map(ToOwned::to_owned),
    };
    let page = storage
        .list_authority(AuthorityListQuery {
            tenant_id: tenant_id.to_string(),
            bucket: bucket.to_string(),
            prefix: prefix.to_string(),
            after: after.clone(),
            max_keys,
        })
        .await
        .map_err(|_| ManagedListError::Unavailable)?;
    let truncated = page.next_after.is_some();
    let encoding = params.encoding_type.as_deref() == Some("url");
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
    );
    xml.push_str(&format!("<Name>{}</Name>", xml_escape(bucket)));
    xml.push_str(&format!("<Prefix>{}</Prefix>", xml_escape(prefix)));
    xml.push_str(&format!("<KeyCount>{}</KeyCount>", page.objects.len()));
    xml.push_str(&format!("<MaxKeys>{max_keys}</MaxKeys>"));
    xml.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
    if encoding {
        xml.push_str("<EncodingType>url</EncodingType>");
    }
    if let Some(token) = params.continuation_token.as_deref() {
        xml.push_str(&format!(
            "<ContinuationToken>{}</ContinuationToken>",
            xml_escape(token)
        ));
    } else if let Some(position) = &after {
        let element = if is_v2 { "StartAfter" } else { "Marker" };
        xml.push_str(&format!("<{element}>{}</{element}>", xml_escape(position)));
    }
    if let Some(next_after) = &page.next_after {
        let next = if is_v2 {
            encode_managed_continuation(continuation_key, tenant_id, bucket, prefix, next_after)
        } else {
            next_after.clone()
        };
        let element = if is_v2 {
            "NextContinuationToken"
        } else {
            "NextMarker"
        };
        xml.push_str(&format!("<{element}>{}</{element}>", xml_escape(&next)));
    }
    for authority in page.objects {
        let key = if encoding {
            url_encode(&authority.logical.key)
        } else {
            authority.logical.key
        };
        let last_modified = chrono::DateTime::from_timestamp_millis(authority.updated_at_ms)
            .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
            .unwrap_or_else(|| "1970-01-01T00:00:00.000Z".to_string());
        xml.push_str(&format!(
            "<Contents><Key>{}</Key><LastModified>{last_modified}</LastModified><ETag>\"{}\"</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
            xml_escape(&key),
            xml_escape(&authority.digest),
            authority.size,
        ));
    }
    xml.push_str("</ListBucketResult>");
    Ok(xml)
}

/// ListObjectsV2 against the in-memory store.
pub(crate) fn list_from_memory(
    store: &MemoryStore,
    bucket: &str,
    params: &S3Query,
    continuation_key: &[u8; 32],
) -> Result<String, String> {
    let bucket_prefix = format!("{bucket}/");
    let objects = store
        .list_keys()
        .into_iter()
        .filter_map(|full| full.strip_prefix(&bucket_prefix).map(|key| key.to_string()))
        .map(|key| {
            let (size, _, etag) = store.metadata(bucket, &key).unwrap_or_default();
            (key, etag, size as u64, None)
        })
        .collect();
    list_from_local_objects(objects, bucket, params, continuation_key)
}

pub(crate) async fn list_from_file(
    store: &FileStore,
    bucket: &str,
    params: &S3Query,
    continuation_key: &[u8; 32],
) -> Result<String, String> {
    let objects = store
        .list_objects(bucket)
        .await
        .map_err(|error| error.to_string())?;
    list_from_local_objects(objects, bucket, params, continuation_key)
}

pub(crate) fn list_from_local_objects(
    objects: Vec<(String, String, u64, Option<i64>)>,
    bucket: &str,
    params: &S3Query,
    continuation_key: &[u8; 32],
) -> Result<String, String> {
    let is_v2 = params.list_type.as_deref() == Some("2");
    if params.continuation_token.is_some() && !is_v2 {
        return Err("continuation-token requires list-type=2".to_string());
    }
    if params
        .encoding_type
        .as_deref()
        .is_some_and(|encoding| encoding != "url")
    {
        return Err("encoding-type must be url".to_string());
    }
    let prefix = params.prefix.as_deref().unwrap_or("");
    let delimiter = params.delimiter.as_deref();
    let max_keys = params.max_keys.unwrap_or(1000).min(1000) as usize;
    let encoding = params.encoding_type.as_deref() == Some("url");
    let resume_after = match params.continuation_token.as_deref() {
        Some(token) => Some(decode_memory_continuation(
            continuation_key,
            token,
            bucket,
            prefix,
            delimiter,
        )?),
        None => params
            .start_after
            .as_deref()
            .or(params.marker.as_deref())
            .map(ToOwned::to_owned),
    };

    let mut objects: Vec<(String, String, u64, Option<i64>)> = objects
        .into_iter()
        .filter(|(key, _, _, _)| key.starts_with(prefix))
        .collect();
    objects.sort_by(|left, right| left.0.cmp(&right.0));
    enum Output {
        Content((String, String, u64, Option<i64>)),
        Common(String),
    }
    let mut outputs: Vec<Output> = Vec::new();
    let mut prev_common: Option<String> = None;
    for (k, etag, size, modified) in objects {
        if let Some(delim) = delimiter.filter(|d| !d.is_empty())
            && let Some(rel) = k.strip_prefix(prefix)
            && let Some(idx) = rel.find(delim)
        {
            let cp = format!("{prefix}{}", &rel[..=idx]);
            if prev_common.as_deref() != Some(cp.as_str()) {
                prev_common = Some(cp.clone());
                outputs.push(Output::Common(cp));
            }
            continue;
        }
        prev_common = None;
        outputs.push(Output::Content((k, etag, size, modified)));
    }

    // Continue from the previous *listed output*, not the raw object key. A
    // delimiter page can end at `logs/` while raw keys `logs/a` still sort
    // after it; filtering only raw keys would repeat that CommonPrefix forever.
    if let Some(resume_after) = &resume_after {
        outputs.retain(|output| match output {
            Output::Content((key, _, _, _)) => key > resume_after,
            Output::Common(prefix) => prefix > resume_after,
        });
    }

    let mut contents: Vec<(String, String, u64, Option<i64>)> = Vec::new();
    let mut commons: Vec<String> = Vec::new();
    let mut seen = 0usize;
    for out in outputs.iter().take(max_keys) {
        match out {
            Output::Content(entry) => contents.push(entry.clone()),
            Output::Common(cp) => commons.push(cp.clone()),
        }
        seen += 1;
    }
    // S3 permits max-keys=0. It returns an empty non-resumable page rather
    // than manufacturing a cursor that cannot advance.
    let truncated = max_keys > 0 && outputs.len() > seen;
    let next_token = if truncated && seen > 0 {
        outputs.get(seen - 1).map(|out| match out {
            Output::Content((k, _, _, _)) => k.clone(),
            Output::Common(cp) => cp.clone(),
        })
    } else {
        None
    };

    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
    );
    xml.push_str(&format!("<Name>{}</Name>", xml_escape(bucket)));
    xml.push_str(&format!("<Prefix>{}</Prefix>", xml_escape(prefix)));
    if let Some(d) = delimiter {
        xml.push_str(&format!("<Delimiter>{}</Delimiter>", xml_escape(d)));
    }
    xml.push_str(&format!(
        "<KeyCount>{}</KeyCount>",
        contents.len() + commons.len()
    ));
    xml.push_str(&format!("<MaxKeys>{max_keys}</MaxKeys>"));
    xml.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
    if encoding {
        xml.push_str("<EncodingType>url</EncodingType>");
    }
    if let Some(t) = params.continuation_token.as_deref() {
        let elem = if is_v2 {
            format!("<ContinuationToken>{}</ContinuationToken>", xml_escape(t))
        } else {
            format!("<Marker>{}</Marker>", xml_escape(t))
        };
        xml.push_str(&elem);
    } else if let Some(t) = &resume_after {
        let elem = if is_v2 {
            format!("<StartAfter>{}</StartAfter>", xml_escape(t))
        } else {
            format!("<Marker>{}</Marker>", xml_escape(t))
        };
        xml.push_str(&elem);
    }
    if let Some(t) = next_token {
        let elem = if is_v2 {
            format!(
                "<NextContinuationToken>{}</NextContinuationToken>",
                xml_escape(&encode_memory_continuation(
                    continuation_key,
                    bucket,
                    prefix,
                    delimiter,
                    &t,
                ))
            )
        } else {
            format!("<NextMarker>{}</NextMarker>", xml_escape(&t))
        };
        xml.push_str(&elem);
    }
    for (k, etag, size, modified) in &contents {
        let display = if encoding { url_encode(k) } else { k.clone() };
        let last_modified = modified
            .and_then(chrono::DateTime::from_timestamp_millis)
            .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
            .unwrap_or_else(|| "1970-01-01T00:00:00.000Z".to_string());
        xml.push_str(&format!(
            "<Contents><Key>{}</Key><LastModified>{last_modified}</LastModified><ETag>{}</ETag><Size>{size}</Size><StorageClass>STANDARD</StorageClass></Contents>",
            xml_escape(&display),
            xml_escape(etag)
        ));
    }
    for cp in &commons {
        let display = if encoding { url_encode(cp) } else { cp.clone() };
        xml.push_str(&format!(
            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
            xml_escape(&display)
        ));
    }
    xml.push_str("</ListBucketResult>");
    Ok(xml)
}

#[cfg(test)]
mod error_document_tests {
    use super::{OpenObjectError, open_error_response, s3_failure_response};
    use crate::s3_safety::{S3Failure, record_s3_client_failure};
    use aws_smithy_runtime_api::client::result::SdkError;
    use aws_smithy_types::error::metadata::{ErrorMetadata, ProvideErrorMetadata};
    use http_body_util::BodyExt as _;

    struct ProviderError {
        meta: ErrorMetadata,
    }

    impl ProvideErrorMetadata for ProviderError {
        fn code(&self) -> Option<&str> {
            self.meta.code()
        }

        fn meta(&self) -> &ErrorMetadata {
            &self.meta
        }
    }

    fn provider_failure(code: &'static str) -> S3Failure {
        record_s3_client_failure(
            "get_object",
            &SdkError::service_error(
                ProviderError {
                    meta: ErrorMetadata::builder().code(code).build(),
                },
                String::new(),
            ),
        )
    }

    async fn document(response: axum::response::Response) -> (axum::http::StatusCode, String) {
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn missing_bucket_is_a_no_such_bucket_document() {
        for response in [
            s3_failure_response(
                "guessed-bucket",
                "probe.txt",
                provider_failure("NoSuchBucket"),
            ),
            open_error_response(
                "guessed-bucket",
                "probe.txt",
                OpenObjectError::S3(provider_failure("NoSuchBucket")),
            ),
        ] {
            let (status, body) = document(response).await;
            assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "{body}");
            assert!(body.contains("<Code>NoSuchBucket</Code>"), "{body}");
            assert!(body.contains("<Key>guessed-bucket</Key>"), "{body}");
            assert!(!body.contains("InternalError"), "{body}");
        }
    }

    #[tokio::test]
    async fn missing_object_is_a_no_such_key_document() {
        for response in [
            s3_failure_response("bucket", "missing.txt", provider_failure("NoSuchKey")),
            s3_failure_response("bucket", "missing.txt", provider_failure("NotFound")),
            open_error_response(
                "bucket",
                "missing.txt",
                OpenObjectError::S3(provider_failure("NoSuchKey")),
            ),
        ] {
            let (status, body) = document(response).await;
            assert_eq!(status, axum::http::StatusCode::NOT_FOUND, "{body}");
            assert!(body.contains("<Code>NoSuchKey</Code>"), "{body}");
            assert!(body.contains("<Key>missing.txt</Key>"), "{body}");
        }
    }

    #[tokio::test]
    async fn other_provider_failures_remain_opaque_internal_errors() {
        for code in ["AccessDenied", "SlowDown", "ThrottlingException"] {
            let response = s3_failure_response("bucket", "probe.txt", provider_failure(code));
            let (status, body) = document(response).await;
            assert_eq!(
                status,
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "{body}"
            );
            assert!(body.contains("<Code>InternalError</Code>"), "{body}");
            assert!(!body.contains(code), "{body}");
        }
    }
}
