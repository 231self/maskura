//! Request scope resolution for the S3 request paths (ADR 0036, ADR 0038,
//! ADR 0039).
//!
//! The pipeline resolver's `resolve` has no key, so prefix scopes cannot be
//! resolved inside it. These helpers run in the handlers, before execution:
//! the resolved request scope decides which dispatch an object takes:
//!
//! - [`RequestScope::Normal`]: the ordinary record pipeline;
//! - [`RequestScope::BytePreserving`]: the operator env scope (self-hosted,
//!   ADR 0036) or a legacy key-aware `scope = normal` override (ADR 0038) —
//!   the exact stored bytes are the object, and a managed destination fails
//!   closed;
//! - [`RequestScope::Encrypted`]: a key-aware `scope = encrypted` result
//!   (ADR 0039) — whole-object encryption write/read paths run instead of
//!   format dispatch. Encryption is a transform, so managed storage is an
//!   allowed destination.
//!
//! The scope is resolved once per request and carried through dispatch;
//! format and table adapters receive the resolved mode instead of consulting
//! the resolver again.

use super::*;
use crate::byte_preserving::byte_preserving_resolution;
use crate::pipeline::{PipelineDirection, PipelineResolution, PipelineScope};

/// How one request's key was scoped. Drives dispatch and the
/// managed-destination fail-closed rejection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestScope {
    Normal,
    BytePreserving,
    Encrypted,
}

/// A resolution plus the request scope it was produced under.
pub(crate) struct ScopedResolution {
    pub resolution: PipelineResolution,
    pub scope: RequestScope,
}

fn key_aware_scope(
    resolution: &PipelineResolution,
) -> Result<RequestScope, maskura_error::MaskuraError> {
    match resolution.scope {
        PipelineScope::Encrypted => Ok(RequestScope::Encrypted),
        PipelineScope::Normal => {
            // A legacy key-aware normal override (ADR 0038) must be the
            // empty explicit-passthrough shape; anything else is a tampered
            // or misunderstood declaration and fails closed.
            if !resolution.explicit_passthrough || resolution.steps.iter().any(|step| step.enabled)
            {
                return Err(maskura_error::MaskuraError::new(
                    maskura_error::codes::CONFIG_INVALID,
                    "a key-aware normal override must be an empty explicit-passthrough resolution",
                ));
            }
            Ok(RequestScope::BytePreserving)
        }
    }
}

/// Scope coverage for pre-dispatch decisions (table classification, format
/// dispatch skips). Resolver errors propagate: a failed lookup is NEVER
/// treated as "not covered".
pub(crate) async fn request_scope_covers_async(
    state: &AppState,
    workspace_id: &str,
    bucket: &str,
    key: &str,
) -> Result<RequestScope, maskura_error::MaskuraError> {
    if let Some(resolution) = state
        .gateway
        .resolve_for_key(workspace_id, bucket, key, PipelineDirection::Write)
        .await?
    {
        return key_aware_scope(&resolution);
    }
    if state.byte_preserving.covers(bucket, key) {
        return Ok(RequestScope::BytePreserving);
    }
    Ok(RequestScope::Normal)
}

/// Resolves the pipeline for one request. Precedence: the resolver's signed
/// key-aware resolution (encrypted scope, or the legacy byte-preserving
/// override), then the operator env scope's local passthrough resolution,
/// then the normal resolver.
pub(crate) async fn resolve_request_pipeline(
    state: &AppState,
    workspace_id: &str,
    bucket: &str,
    key: &str,
    direction: PipelineDirection,
) -> Result<ScopedResolution, maskura_error::MaskuraError> {
    if let Some(resolution) = state
        .gateway
        .resolve_for_key(workspace_id, bucket, key, direction)
        .await?
    {
        let scope = key_aware_scope(&resolution)?;
        return Ok(ScopedResolution { resolution, scope });
    }
    if state.byte_preserving.covers(bucket, key) {
        return Ok(ScopedResolution {
            resolution: byte_preserving_resolution(direction, state.plugins.pipeline_limits()),
            scope: RequestScope::BytePreserving,
        });
    }
    Ok(ScopedResolution {
        resolution: state
            .gateway
            .resolve(workspace_id, bucket, direction)
            .await?,
        scope: RequestScope::Normal,
    })
}

/// Managed service storage is the protected product path. A byte-preserving
/// scope must never silently bypass its transforms, so a covered request that
/// resolves to managed storage fails closed instead of degrading to a raw
/// write. Applies to both byte-preserving sources (ADR 0036, ADR 0038).
/// Encrypted scopes are exempt: encryption is a transform, and managed
/// storage is its intended destination (ADR 0039).
pub(crate) fn byte_preserving_backend_rejection(
    scope: RequestScope,
    backend: &ResolvedBackend,
) -> Option<maskura_error::MaskuraError> {
    if scope == RequestScope::BytePreserving && matches!(backend, ResolvedBackend::Managed(_)) {
        return Some(maskura_error::MaskuraError::new(
            maskura_error::codes::CONFIG_INVALID,
            "the key is in a byte-preserving scope but the destination is managed storage; managed storage keeps its transforms (ADR 0036)",
        ));
    }
    None
}
