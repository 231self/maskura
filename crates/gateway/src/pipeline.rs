//! Pipeline resolution seam separating catalog/cache from per-request policy.
//!
//! Self-hosted OSS keeps the historical global behavior behind
//! [`StaticPipelineResolver`]; the hosted control plane injects a relational
//! resolver through the same [`PipelineResolver`] trait. Request paths resolve
//! once after authentication and freeze an immutable
//! [`PipelineResolution`] (revision locator + fingerprint + ordered steps)
//! before touching the body or disclosing the source.

use std::sync::Arc;

use async_trait::async_trait;
use maskura_error::{MaskuraError, codes};
use sha2::{Digest, Sha256};

use crate::plugin_registry::{PipelineLimits, PluginCapabilities, PluginInfo, PluginRegistry};

/// Write vs opt-in processed-read pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PipelineDirection {
    Write,
    Read,
}

/// Immutable identity of one resolved pipeline revision.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PipelineLocator {
    /// Opaque immutable revision identifier (hosted: relational revision UUID;
    /// static self-hosted: `static`).
    pub revision: String,
    /// Canonical fingerprint covering the ordered steps, limits, and
    /// pass-through flag for this direction.
    pub fingerprint: String,
    /// Immutable assignment selected at freeze time (hosted only). Legacy
    /// multipart snapshots and static/portable resolvers omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_id: Option<String>,
}

/// One ordered, content-addressed step in a resolved pipeline.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PipelineStep {
    pub component_hash: String,
    /// Exact immutable hosted plugin-version identity. Static catalogs omit
    /// this so their serialized snapshots and fingerprints stay compatible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_version_id: Option<String>,
    /// Disabled steps remain part of the immutable revision fingerprint but
    /// are not loaded or executed. Older persisted resolutions predate this
    /// field and contained only enabled steps.
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Bounded canonical JSON configuration for this plugin step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_json: Option<String>,
    pub capabilities: PluginCapabilities,
    /// Sensitive request context is denied unless the resolver explicitly
    /// grants individual fields to this exact step.
    #[serde(default)]
    pub sensitive_grant: maskura_wasm_runtime::SensitiveGrant,
    /// Wasm world the component must implement. The transformer default is
    /// omitted from serialization so every pre-object-world snapshot and
    /// fingerprint stays byte-for-byte identical.
    #[serde(
        default = "default_pipeline_world",
        skip_serializing_if = "is_transformer_world"
    )]
    pub world: String,
}

fn is_transformer_world(world: &String) -> bool {
    world == crate::plugin_registry::TRANSFORMER_WORLD
}

fn default_pipeline_world() -> String {
    crate::plugin_registry::TRANSFORMER_WORLD.to_string()
}

/// Canonical world a step runs on when `world` is absent (all persisted
/// pre-object resolutions) or explicitly set to this value.
pub const DEFAULT_PIPELINE_WORLD: &str = crate::plugin_registry::TRANSFORMER_WORLD;

const fn enabled_by_default() -> bool {
    true
}

/// Execution scope of a resolved pipeline. `Normal` is the historical
/// record-oriented pipeline; `Encrypted` selects the whole-object encryption
/// contract (write: exactly one object-transformer step; read: explicit raw
/// passthrough). The default is omitted from serialization so pre-scope
/// snapshots and fingerprints stay byte-for-byte identical.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineScope {
    #[default]
    Normal,
    Encrypted,
}

fn is_normal_scope(scope: &PipelineScope) -> bool {
    *scope == PipelineScope::Normal
}

/// Fully-resolved, immutable pipeline for one workspace/bucket/direction.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PipelineResolution {
    pub locator: PipelineLocator,
    pub steps: Vec<PipelineStep>,
    /// Monotonic hosted publication generation. Static and legacy resolutions
    /// omit it; a republish can therefore freeze a distinct policy identity
    /// even when every step is otherwise byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_generation: Option<u64>,
    /// An empty chain is legal only when this is true.
    #[serde(default)]
    pub explicit_passthrough: bool,
    pub limits: PipelineLimits,
    /// Resolution scope. Only key-aware resolvers may produce `Encrypted`.
    #[serde(default, skip_serializing_if = "is_normal_scope")]
    pub scope: PipelineScope,
}

#[derive(serde::Deserialize)]
struct PersistedPipelineResolution {
    locator: PipelineLocator,
    steps: Vec<PersistedPipelineStep>,
    #[serde(default)]
    policy_generation: Option<u64>,
    #[serde(default)]
    explicit_passthrough: bool,
    limits: PipelineLimits,
    #[serde(default)]
    scope: PipelineScope,
}

#[derive(serde::Deserialize)]
struct PersistedPipelineStep {
    component_hash: String,
    #[serde(default)]
    plugin_version_id: Option<String>,
    #[serde(default = "enabled_by_default")]
    enabled: bool,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    config_json: Option<String>,
    capabilities: PluginCapabilities,
    #[serde(default)]
    sensitive_grant: Option<maskura_wasm_runtime::SensitiveGrant>,
    #[serde(default = "default_pipeline_world")]
    world: String,
}

impl<'de> serde::Deserialize<'de> for PipelineResolution {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let persisted = PersistedPipelineResolution::deserialize(deserializer)?;
        let static_revision = persisted.locator.revision == "static";
        Ok(Self {
            locator: persisted.locator,
            steps: persisted
                .steps
                .into_iter()
                .map(|step| PipelineStep {
                    component_hash: step.component_hash,
                    plugin_version_id: step.plugin_version_id,
                    enabled: step.enabled,
                    version: step.version,
                    config_json: step.config_json,
                    capabilities: step.capabilities,
                    sensitive_grant: step.sensitive_grant.unwrap_or(if static_revision {
                        maskura_wasm_runtime::SensitiveGrant::ALL
                    } else {
                        maskura_wasm_runtime::SensitiveGrant::NONE
                    }),
                    world: step.world,
                })
                .collect(),
            policy_generation: persisted.policy_generation,
            explicit_passthrough: persisted.explicit_passthrough,
            limits: persisted.limits,
            scope: persisted.scope,
        })
    }
}

impl PipelineResolution {
    /// Verify persisted or externally resolved policy against the canonical
    /// public fingerprint for this request direction. Also validates the
    /// scope resolution shape before trusting the digest.
    pub fn verify_fingerprint(&self, direction: PipelineDirection) -> Result<(), MaskuraError> {
        if self
            .locator
            .assignment_id
            .as_ref()
            .is_some_and(|id| id.trim().is_empty())
            || (self.locator.assignment_id.is_some()
                && (self.policy_generation.is_none() || self.locator.revision == "static"))
        {
            return Err(MaskuraError::new(
                codes::CONFIG_INVALID,
                "invalid frozen assignment identity",
            ));
        }
        self.verify_shape(direction)?;
        let recomputed = match self.scope {
            PipelineScope::Normal => resolution_fingerprint_with_assignment(
                direction,
                &self.steps,
                self.explicit_passthrough,
                self.limits,
                self.policy_generation,
                self.locator.assignment_id.as_deref(),
            ),
            PipelineScope::Encrypted => resolution_fingerprint_scoped(
                direction,
                &self.locator.revision,
                &self.steps,
                self.explicit_passthrough,
                self.limits,
                self.policy_generation,
                self.locator.assignment_id.as_deref(),
                self.scope,
            ),
        };
        if recomputed != self.locator.fingerprint {
            return Err(MaskuraError::new(
                codes::CONFIG_INVALID,
                "pipeline fingerprint does not match its immutable resolution",
            ));
        }
        Ok(())
    }

    /// Scope resolution shape rules. `normal` resolutions run only on the
    /// transformer world; `encrypted` resolutions are strict: exactly one
    /// enabled object-transformer step for writes (with a valid encryption
    /// config and an entropy-seed-only grant), empty explicit passthrough
    /// for reads.
    fn verify_shape(&self, direction: PipelineDirection) -> Result<(), MaskuraError> {
        match self.scope {
            PipelineScope::Normal => {
                if self
                    .steps
                    .iter()
                    .any(|step| step.world != crate::plugin_registry::TRANSFORMER_WORLD)
                {
                    return Err(MaskuraError::new(
                        codes::CONFIG_INVALID,
                        "normal resolutions must use the transformer world",
                    ));
                }
                Ok(())
            }
            PipelineScope::Encrypted => match direction {
                PipelineDirection::Write => {
                    let [step] = self.steps.as_slice() else {
                        return Err(MaskuraError::new(
                            codes::CONFIG_INVALID,
                            "encrypted write resolutions carry exactly one object step",
                        ));
                    };
                    if !step.enabled
                        || step.world != crate::plugin_registry::OBJECT_WORLD
                        || self.explicit_passthrough
                    {
                        return Err(MaskuraError::new(
                            codes::CONFIG_INVALID,
                            "encrypted write steps must be one enabled object-world step",
                        ));
                    }
                    let grant = step.sensitive_grant;
                    if !grant.entropy_seed
                        || grant.public_key_pem
                        || grant.stable_key
                        || grant.stable_fields
                    {
                        return Err(MaskuraError::new(
                            codes::CONFIG_INVALID,
                            "encrypted write grants must contain only entropy_seed",
                        ));
                    }
                    if !step
                        .config_json
                        .as_deref()
                        .is_some_and(is_encryption_config_json)
                    {
                        return Err(MaskuraError::new(
                            codes::CONFIG_INVALID,
                            "encrypted write steps require a canonical encryption config",
                        ));
                    }
                    Ok(())
                }
                PipelineDirection::Read => {
                    if !self.steps.is_empty() || !self.explicit_passthrough {
                        return Err(MaskuraError::new(
                            codes::CONFIG_INVALID,
                            "encrypted read resolutions are explicit raw passthrough",
                        ));
                    }
                    Ok(())
                }
            },
        }
    }
}

/// Strict canonical encryption config shape: exactly the keys
/// `chunk_size`, `key_id`, and `public_key`.
fn is_encryption_config_json(config_json: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(config_json) else {
        return false;
    };
    let Some(object) = value.as_object() else {
        return false;
    };
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    keys == ["chunk_size", "key_id", "public_key"]
        && object["key_id"].is_string()
        && object["public_key"].is_string()
        && object["chunk_size"].as_u64().is_some_and(|value| value > 0)
}

/// Resolves the effective pipeline for a workspace + exact bucket + direction.
#[async_trait]
pub trait PipelineResolver: Send + Sync {
    async fn resolve(
        &self,
        workspace_id: &str,
        bucket: &str,
        direction: PipelineDirection,
    ) -> Result<PipelineResolution, MaskuraError>;

    /// Key-aware override for signed byte-preserving scopes (ADR 0038).
    /// `Some` wins over both the operator env scope and `resolve`; the
    /// returned resolution must already carry the signed route's locator,
    /// fingerprint, and limits. Default: no key-aware scopes.
    async fn resolve_for_key(
        &self,
        _workspace_id: &str,
        _bucket: &str,
        _key: &str,
        _direction: PipelineDirection,
    ) -> Result<Option<PipelineResolution>, MaskuraError> {
        Ok(None)
    }
}

/// Loads immutable component bytes by content address.
#[async_trait]
pub trait ComponentSource: Send + Sync {
    async fn load(&self, component_hash: &str) -> Result<bytes::Bytes, MaskuraError>;
}

/// OSS/self-hosted resolver: the catalog's enabled plugins in order.
///
/// `MASKURA_PLUGINS_DIR` and the bundled default
/// component remain a *catalog* of available artifacts; this resolver decides
/// the pipeline from that catalog exactly as the historical global chain did.
/// Read direction: an empty enabled set assigns no read pipeline and resolves
/// to an error — reads deny until a read pipeline is assigned (an explicit
/// passthrough is authored via the signed pipeline config's
/// `explicit_passthrough`, never inferred from silence). Write direction: an
/// empty enabled set remains the historical store-as-is passthrough.
pub struct StaticPipelineResolver {
    registry: Arc<PluginRegistry>,
}

/// Server-authored assignment for the genuine zero-config local appliance.
/// It is never used by configured or hosted deployments. A catalog edit
/// invalidates the assignment until restart rather than silently falling back
/// to raw reads after an operator changes a pipeline.
pub(crate) const LOCAL_APPLIANCE_REVISION: &str = "auto-local-byte-preserving-v1";

pub(crate) struct LocalAppliancePipelineResolver {
    registry: Arc<PluginRegistry>,
    generation: u64,
}

impl LocalAppliancePipelineResolver {
    pub(crate) fn new(registry: Arc<PluginRegistry>) -> Result<Self, MaskuraError> {
        let generation = registry.catalog_generation();
        if generation == u64::MAX || !registry.enabled_catalog().is_empty() {
            return Err(MaskuraError::new(
                codes::CONFIG_INVALID,
                "invalid local appliance catalog",
            ));
        }
        Ok(Self {
            registry,
            generation,
        })
    }
}

#[async_trait]
impl PipelineResolver for LocalAppliancePipelineResolver {
    async fn resolve(
        &self,
        workspace_id: &str,
        bucket: &str,
        direction: PipelineDirection,
    ) -> Result<PipelineResolution, MaskuraError> {
        if workspace_id != "root" || self.registry.catalog_generation() != self.generation {
            return Err(MaskuraError::new(
                codes::CONFIG_INVALID,
                "local appliance assignment is unavailable",
            ));
        }
        if direction == PipelineDirection::Write {
            return StaticPipelineResolver::new(self.registry.clone())
                .resolve(workspace_id, bucket, direction)
                .await;
        }
        let steps = Vec::new();
        let limits = self.registry.pipeline_limits();
        Ok(PipelineResolution {
            locator: PipelineLocator {
                revision: LOCAL_APPLIANCE_REVISION.to_string(),
                fingerprint: resolution_fingerprint(direction, &steps, true, limits),
                assignment_id: None,
            },
            steps,
            policy_generation: None,
            explicit_passthrough: true,
            limits,
            scope: PipelineScope::Normal,
        })
    }
}

impl StaticPipelineResolver {
    pub fn new(registry: Arc<PluginRegistry>) -> Self {
        Self { registry }
    }

    fn resolution(&self, direction: PipelineDirection) -> Result<PipelineResolution, MaskuraError> {
        let catalog = self.registry.enabled_catalog();
        let steps: Vec<PipelineStep> = catalog
            .into_iter()
            .map(|(info, component_hash, capabilities)| PipelineStep {
                component_hash,
                plugin_version_id: None,
                enabled: true,
                version: Some(info.version),
                config_json: None,
                capabilities,
                // Preserve the historical self-hosted contract explicitly;
                // hosted resolutions default to no sensitive grants.
                sensitive_grant: maskura_wasm_runtime::SensitiveGrant::ALL,
                world: crate::plugin_registry::TRANSFORMER_WORLD.to_string(),
            })
            .collect();
        if steps.is_empty() && matches!(direction, PipelineDirection::Read) {
            return Err(MaskuraError::new(
                codes::CONFIG_INVALID,
                "no read pipeline is assigned: the enabled plugin catalog is empty",
            ));
        }
        let explicit_passthrough = steps.is_empty();
        let limits = self.registry.pipeline_limits();
        let fingerprint = resolution_fingerprint(direction, &steps, explicit_passthrough, limits);
        Ok(PipelineResolution {
            locator: PipelineLocator {
                revision: "static".to_string(),
                fingerprint,
                assignment_id: None,
            },
            steps,
            policy_generation: None,
            explicit_passthrough,
            limits,
            scope: PipelineScope::Normal,
        })
    }
}

#[async_trait]
impl PipelineResolver for StaticPipelineResolver {
    async fn resolve(
        &self,
        _workspace_id: &str,
        _bucket: &str,
        direction: PipelineDirection,
    ) -> Result<PipelineResolution, MaskuraError> {
        self.resolution(direction)
    }
}

/// Canonical fingerprint over the ordered steps, pass-through flag, limits,
/// and direction. `serde_json` map keys sort canonically (BTreeMap default),
/// so the digest is stable across processes.
pub fn resolution_fingerprint(
    direction: PipelineDirection,
    steps: &[PipelineStep],
    explicit_passthrough: bool,
    limits: PipelineLimits,
) -> String {
    let canonical = serde_json::json!({
        "direction": format!("{direction:?}").to_ascii_lowercase(),
        "steps": steps,
        "explicit_passthrough": explicit_passthrough,
        "limits": limits,
    });
    let encoded = serde_json::to_vec(&canonical)
        .expect("canonical fingerprint encoding is always serializable");
    hex::encode(Sha256::digest(&encoded))
}

/// Canonical hosted fingerprint extension. Omitting the generation delegates
/// to the original byte contract exactly, preserving every static fingerprint.
pub fn resolution_fingerprint_with_generation(
    direction: PipelineDirection,
    steps: &[PipelineStep],
    explicit_passthrough: bool,
    limits: PipelineLimits,
    policy_generation: Option<u64>,
) -> String {
    let Some(policy_generation) = policy_generation else {
        return resolution_fingerprint(direction, steps, explicit_passthrough, limits);
    };
    let canonical = serde_json::json!({
        "direction": format!("{direction:?}").to_ascii_lowercase(),
        "steps": steps,
        "explicit_passthrough": explicit_passthrough,
        "limits": limits,
        "policy_generation": policy_generation,
    });
    let encoded = serde_json::to_vec(&canonical)
        .expect("canonical fingerprint encoding is always serializable");
    hex::encode(Sha256::digest(&encoded))
}

/// Versioned hosted fingerprint for the assignment selected at the request's
/// freeze point. A missing ID preserves the historical generation fingerprint
/// byte-for-byte (including persisted pre-assignment multipart snapshots).
pub fn resolution_fingerprint_with_assignment(
    direction: PipelineDirection,
    steps: &[PipelineStep],
    explicit_passthrough: bool,
    limits: PipelineLimits,
    policy_generation: Option<u64>,
    assignment_id: Option<&str>,
) -> String {
    let Some(assignment_id) = assignment_id else {
        return resolution_fingerprint_with_generation(
            direction,
            steps,
            explicit_passthrough,
            limits,
            policy_generation,
        );
    };
    let canonical = serde_json::json!({
        "fingerprint_version": 2,
        "direction": format!("{direction:?}").to_ascii_lowercase(),
        "steps": steps,
        "explicit_passthrough": explicit_passthrough,
        "limits": limits,
        "policy_generation": policy_generation,
        "assignment_id": assignment_id,
    });
    let encoded = serde_json::to_vec(&canonical)
        .expect("canonical fingerprint encoding is always serializable");
    hex::encode(Sha256::digest(&encoded))
}

/// Scope-aware fingerprint creation. `normal` delegates to the historical
/// byte contract exactly (preserving every static, hosted generation, and
/// hosted assignment fingerprint). `encrypted` is versioned and binds the
/// locator revision, scope, direction, limits, and ordered steps, so an
/// encrypted write pins plugin hash, world, config, key ID, public key, and
/// chunk size, while an encrypted read pins the encrypted scope, limits, and
/// signed revision.
#[allow(clippy::too_many_arguments)]
pub fn resolution_fingerprint_scoped(
    direction: PipelineDirection,
    revision: &str,
    steps: &[PipelineStep],
    explicit_passthrough: bool,
    limits: PipelineLimits,
    policy_generation: Option<u64>,
    assignment_id: Option<&str>,
    scope: PipelineScope,
) -> String {
    if scope == PipelineScope::Normal {
        return resolution_fingerprint_with_assignment(
            direction,
            steps,
            explicit_passthrough,
            limits,
            policy_generation,
            assignment_id,
        );
    }
    let canonical = serde_json::json!({
        "fingerprint_version": 1,
        "scope": "encrypted",
        "direction": format!("{direction:?}").to_ascii_lowercase(),
        "revision": revision,
        "steps": steps,
        "explicit_passthrough": explicit_passthrough,
        "limits": limits,
        "policy_generation": policy_generation,
        "assignment_id": assignment_id,
    });
    let encoded = serde_json::to_vec(&canonical)
        .expect("canonical fingerprint encoding is always serializable");
    hex::encode(Sha256::digest(&encoded))
}

/// Stable count plus digest fingerprint for the enabled component set. Digest
/// order is canonicalized because compilation COGS is content-addressed, not
/// execution-position-addressed.
pub fn component_digest_evidence(steps: &[PipelineStep]) -> String {
    let mut hashes: Vec<&str> = steps
        .iter()
        .filter(|step| step.enabled)
        .map(|step| step.component_hash.as_str())
        .collect();
    hashes.sort_unstable();
    let canonical =
        serde_json::to_vec(&hashes).expect("component digest evidence is always serializable");
    format!(
        "v1:{}:{}",
        hashes.len(),
        hex::encode(Sha256::digest(canonical))
    )
}

pub(crate) fn plugin_step_info(step: &PipelineStep) -> PluginInfo {
    PluginInfo {
        id: step.component_hash.clone(),
        name: step
            .version
            .clone()
            .unwrap_or_else(|| step.component_hash.chars().take(8).collect()),
        version: step.version.clone().unwrap_or_else(|| "0.1.0".to_string()),
        enabled: step.enabled,
        description: String::new(),
    }
}

pub(crate) fn pipeline_requires_passthrough(resolution: &PipelineResolution) -> bool {
    !resolution.steps.iter().any(|step| step.enabled) && !resolution.explicit_passthrough
}

pub(crate) fn missing_component_error(component_hash: &str) -> MaskuraError {
    MaskuraError::new(
        codes::WASM_INIT,
        format!("component {component_hash} is not available from its component source"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_pre_grant_steps_default_enabled_and_deny_sensitive_context() {
        let step: PipelineStep = serde_json::from_value(serde_json::json!({
            "component_hash": "a".repeat(64),
            "version": "0.2.0",
            "config_json": "{\"mode\":\"redact\"}",
            "capabilities": { "prefix_safe_for_read": false }
        }))
        .unwrap();

        assert!(step.enabled);
        assert_eq!(
            step.sensitive_grant,
            maskura_wasm_runtime::SensitiveGrant::NONE
        );
        assert_eq!(step.config_json.as_deref(), Some("{\"mode\":\"redact\"}"));
    }

    fn persisted_resolution_without_grant(revision: &str) -> serde_json::Value {
        serde_json::json!({
            "locator": {
                "revision": revision,
                "fingerprint": "legacy-fingerprint"
            },
            "steps": [{
                "component_hash": "b".repeat(64),
                "version": "0.1.0",
                "config_json": null,
                "capabilities": { "prefix_safe_for_read": false }
            }],
            "explicit_passthrough": false,
            "limits": serde_json::to_value(PipelineLimits::default()).unwrap()
        })
    }

    #[test]
    fn old_static_multipart_resolution_restores_legacy_grants_only_for_static_revision() {
        let static_resolution: PipelineResolution =
            serde_json::from_value(persisted_resolution_without_grant("static")).unwrap();
        assert_eq!(
            static_resolution.steps[0].sensitive_grant,
            maskura_wasm_runtime::SensitiveGrant::ALL
        );

        let hosted_resolution: PipelineResolution =
            serde_json::from_value(persisted_resolution_without_grant("relational-revision-id"))
                .unwrap();
        assert_eq!(
            hosted_resolution.steps[0].sensitive_grant,
            maskura_wasm_runtime::SensitiveGrant::NONE
        );
    }

    #[test]
    fn canonical_fingerprint_round_trips_and_rejects_persisted_tampering() {
        let resolver = StaticPipelineResolver::new(Arc::new(PluginRegistry::new()));
        let resolution = resolver.resolution(PipelineDirection::Write).unwrap();
        resolution
            .verify_fingerprint(PipelineDirection::Write)
            .unwrap();
        assert_eq!(
            resolution
                .verify_fingerprint(PipelineDirection::Read)
                .unwrap_err()
                .code(),
            codes::CONFIG_INVALID
        );

        let mut persisted: serde_json::Value = serde_json::to_value(&resolution).unwrap();
        persisted["explicit_passthrough"] = serde_json::Value::Bool(false);
        let tampered: PipelineResolution = serde_json::from_value(persisted).unwrap();
        assert_eq!(
            tampered
                .verify_fingerprint(PipelineDirection::Write)
                .unwrap_err()
                .code(),
            codes::CONFIG_INVALID
        );
    }

    #[test]
    fn component_evidence_has_explicit_count_and_order_independent_digest() {
        let step = |hash: &str| PipelineStep {
            world: crate::plugin_registry::TRANSFORMER_WORLD.to_string(),
            component_hash: hash.to_string(),
            plugin_version_id: None,
            enabled: true,
            version: None,
            config_json: None,
            capabilities: PluginCapabilities::default(),
            sensitive_grant: maskura_wasm_runtime::SensitiveGrant::NONE,
        };
        let first = component_digest_evidence(&[step("b"), step("a")]);
        let second = component_digest_evidence(&[step("a"), step("b")]);
        assert_eq!(first, second);
        assert!(first.starts_with("v1:2:"));
        assert_eq!(first.len(), 69);
    }

    #[test]
    fn exact_plugin_version_identity_and_policy_generation_are_fingerprint_inputs() {
        let step = |plugin_version_id: &str| PipelineStep {
            component_hash: "a".repeat(64),
            plugin_version_id: Some(plugin_version_id.to_string()),
            enabled: true,
            version: Some("same-label".to_string()),
            config_json: None,
            capabilities: PluginCapabilities::default(),
            sensitive_grant: maskura_wasm_runtime::SensitiveGrant::NONE,
            world: crate::plugin_registry::TRANSFORMER_WORLD.to_string(),
        };
        let limits = PipelineLimits::default();
        let first = resolution_fingerprint(
            PipelineDirection::Write,
            &[step("version-a")],
            false,
            limits,
        );
        let second = resolution_fingerprint(
            PipelineDirection::Write,
            &[step("version-b")],
            false,
            limits,
        );
        assert_ne!(
            first, second,
            "exact version identity must distinguish identical bytes and labels"
        );

        let steps = [step("version-a")];
        let generation_one = resolution_fingerprint_with_generation(
            PipelineDirection::Write,
            &steps,
            false,
            limits,
            Some(1),
        );
        let generation_two = resolution_fingerprint_with_generation(
            PipelineDirection::Write,
            &steps,
            false,
            limits,
            Some(2),
        );
        assert_ne!(
            generation_one, generation_two,
            "republishing must advance policy identity"
        );
    }

    #[test]
    fn absent_hosted_identity_fields_preserve_static_serialization_and_fingerprint() {
        let resolver = StaticPipelineResolver::new(Arc::new(PluginRegistry::new()));
        let resolution = resolver.resolution(PipelineDirection::Write).unwrap();
        let serialized = serde_json::to_value(&resolution).unwrap();
        assert!(serialized.get("policy_generation").is_none());
        assert!(serialized["locator"].get("assignment_id").is_none());
        assert!(
            serialized["steps"]
                .as_array()
                .unwrap()
                .iter()
                .all(|step| step.get("plugin_version_id").is_none())
        );

        let legacy_canonical = serde_json::json!({
            "direction": "write",
            "steps": resolution.steps,
            "explicit_passthrough": resolution.explicit_passthrough,
            "limits": resolution.limits,
        });
        let legacy = hex::encode(Sha256::digest(
            serde_json::to_vec(&legacy_canonical).unwrap(),
        ));
        assert_eq!(resolution.locator.fingerprint, legacy);
        assert_eq!(
            resolution_fingerprint_with_generation(
                PipelineDirection::Write,
                &resolution.steps,
                resolution.explicit_passthrough,
                resolution.limits,
                None,
            ),
            legacy
        );
    }

    #[test]
    fn frozen_hosted_assignment_distinguishes_identical_revisions_and_survives_restore() {
        let resolver = StaticPipelineResolver::new(Arc::new(PluginRegistry::new()));
        let mut first = resolver.resolution(PipelineDirection::Write).unwrap();
        first.locator.revision = "same-revision".into();
        first.policy_generation = Some(7);
        first.locator.assignment_id = Some("assignment-a".into());
        first.locator.fingerprint = resolution_fingerprint_with_assignment(
            PipelineDirection::Write,
            &first.steps,
            first.explicit_passthrough,
            first.limits,
            first.policy_generation,
            first.locator.assignment_id.as_deref(),
        );
        first.verify_fingerprint(PipelineDirection::Write).unwrap();
        let restored: PipelineResolution =
            serde_json::from_value(serde_json::to_value(&first).unwrap()).unwrap();
        assert_eq!(restored, first);
        restored
            .verify_fingerprint(PipelineDirection::Write)
            .unwrap();

        let mut second = first.clone();
        second.locator.assignment_id = Some("assignment-b".into());
        assert!(second.verify_fingerprint(PipelineDirection::Write).is_err());
        second.locator.fingerprint = resolution_fingerprint_with_assignment(
            PipelineDirection::Write,
            &second.steps,
            second.explicit_passthrough,
            second.limits,
            second.policy_generation,
            second.locator.assignment_id.as_deref(),
        );
        assert_ne!(first.locator.fingerprint, second.locator.fingerprint);
        second.verify_fingerprint(PipelineDirection::Write).unwrap();

        second.locator.assignment_id = Some(String::new());
        assert!(second.verify_fingerprint(PipelineDirection::Write).is_err());
    }

    fn encrypted_step() -> PipelineStep {
        PipelineStep {
            component_hash: "e".repeat(64),
            plugin_version_id: None,
            enabled: true,
            version: Some("1.0.0".to_string()),
            config_json: Some(
                r#"{"chunk_size":1048576,"key_id":"team-2026-01","public_key":"-----BEGIN MASKURA HYBRID PUBLIC KEY-----\nAAAA\n-----END MASKURA HYBRID PUBLIC KEY-----"}"#
                    .to_string(),
            ),
            capabilities: PluginCapabilities::default(),
            sensitive_grant: maskura_wasm_runtime::SensitiveGrant {
                entropy_seed: true,
                ..maskura_wasm_runtime::SensitiveGrant::NONE
            },
            world: crate::plugin_registry::OBJECT_WORLD.to_string(),
        }
    }

    fn encrypted_write(revision: &str) -> PipelineResolution {
        let steps = vec![encrypted_step()];
        let limits = PipelineLimits::default();
        let fingerprint = resolution_fingerprint_scoped(
            PipelineDirection::Write,
            revision,
            &steps,
            false,
            limits,
            None,
            None,
            PipelineScope::Encrypted,
        );
        PipelineResolution {
            locator: PipelineLocator {
                revision: revision.to_string(),
                fingerprint,
                assignment_id: None,
            },
            steps,
            policy_generation: None,
            explicit_passthrough: false,
            limits,
            scope: PipelineScope::Encrypted,
        }
    }

    #[test]
    fn encrypted_resolutions_verify_and_are_direction_bounded() {
        let write = encrypted_write("enc-revision");
        write.verify_fingerprint(PipelineDirection::Write).unwrap();
        // The direction is part of the scope digest.
        assert!(write.verify_fingerprint(PipelineDirection::Read).is_err());

        let read = {
            let limits = PipelineLimits::default();
            let fingerprint = resolution_fingerprint_scoped(
                PipelineDirection::Read,
                "enc-revision",
                &[],
                true,
                limits,
                None,
                None,
                PipelineScope::Encrypted,
            );
            PipelineResolution {
                locator: PipelineLocator {
                    revision: "enc-revision".to_string(),
                    fingerprint,
                    assignment_id: None,
                },
                steps: Vec::new(),
                policy_generation: None,
                explicit_passthrough: true,
                limits,
                scope: PipelineScope::Encrypted,
            }
        };
        read.verify_fingerprint(PipelineDirection::Read).unwrap();
    }

    #[test]
    fn encrypted_shape_violations_fail_before_digest() {
        let cases: Vec<(&str, PipelineResolution)> = vec![
            ("two steps", {
                let mut r = encrypted_write("r");
                r.steps.push(encrypted_step());
                r
            }),
            ("transformer world", {
                let mut r = encrypted_write("r");
                r.steps[0].world = crate::plugin_registry::TRANSFORMER_WORLD.to_string();
                r
            }),
            ("extra grant", {
                let mut r = encrypted_write("r");
                r.steps[0].sensitive_grant.public_key_pem = true;
                r
            }),
            ("no config", {
                let mut r = encrypted_write("r");
                r.steps[0].config_json = None;
                r
            }),
            ("junk config", {
                let mut r = encrypted_write("r");
                r.steps[0].config_json = Some(r#"{"a":1}"#.to_string());
                r
            }),
            ("passthrough flag", {
                let mut r = encrypted_write("r");
                r.explicit_passthrough = true;
                r
            }),
        ];
        for (label, resolution) in cases {
            let error = resolution
                .verify_fingerprint(PipelineDirection::Write)
                .expect_err(&format!("{label}: encrypted shape must fail"));
            assert_eq!(error.code(), codes::CONFIG_INVALID, "{label}");
        }
    }

    #[test]
    fn normal_resolutions_reject_object_steps_and_scope_digests_differ() {
        let steps = vec![encrypted_step()];
        let limits = PipelineLimits::default();
        let fingerprint = resolution_fingerprint(PipelineDirection::Write, &steps, false, limits);
        let normal_with_object = PipelineResolution {
            locator: PipelineLocator {
                revision: "static".to_string(),
                fingerprint: fingerprint.clone(),
                assignment_id: None,
            },
            steps: steps.clone(),
            policy_generation: None,
            explicit_passthrough: false,
            limits,
            scope: PipelineScope::Normal,
        };
        assert_eq!(
            normal_with_object
                .verify_fingerprint(PipelineDirection::Write)
                .expect_err("normal scope must reject object steps")
                .code(),
            codes::CONFIG_INVALID
        );
        // Same inputs, different scope: digests must not collide.
        let scoped = resolution_fingerprint_scoped(
            PipelineDirection::Write,
            "r",
            &steps,
            false,
            limits,
            None,
            None,
            PipelineScope::Encrypted,
        );
        assert_ne!(fingerprint, scoped);
    }

    #[test]
    fn normal_serialization_omits_scope_and_world_defaults() {
        let step = PipelineStep {
            component_hash: "a".repeat(64),
            plugin_version_id: None,
            enabled: true,
            version: None,
            config_json: None,
            capabilities: PluginCapabilities::default(),
            sensitive_grant: maskura_wasm_runtime::SensitiveGrant::NONE,
            world: crate::plugin_registry::TRANSFORMER_WORLD.to_string(),
        };
        let json = serde_json::to_string(&step).unwrap();
        assert!(!json.contains("world"), "{json}");
        let resolution = PipelineResolution {
            locator: PipelineLocator {
                revision: "static".to_string(),
                fingerprint: "x".to_string(),
                assignment_id: None,
            },
            steps: vec![step],
            policy_generation: None,
            explicit_passthrough: false,
            limits: PipelineLimits::default(),
            scope: PipelineScope::Normal,
        };
        let json = serde_json::to_string(&resolution).unwrap();
        assert!(!json.contains("scope"), "{json}");
        let back: PipelineResolution = serde_json::from_str(&json).unwrap();
        assert_eq!(back.scope, PipelineScope::Normal);
        assert_eq!(
            back.steps[0].world,
            crate::plugin_registry::TRANSFORMER_WORLD
        );
    }

    #[test]
    fn encrypted_resolution_round_trips_persisted_form() {
        let write = encrypted_write("enc-revision");
        let json = serde_json::to_string(&write).unwrap();
        assert!(json.contains(r#""scope":"encrypted""#), "{json}");
        assert!(
            json.contains(r#""world":"maskura:plugin/object-transformer@0.1.0""#),
            "{json}"
        );
        let back: PipelineResolution = serde_json::from_str(&json).unwrap();
        assert_eq!(back, write);
        back.verify_fingerprint(PipelineDirection::Write).unwrap();
    }

    #[test]
    fn pre_assignment_hosted_snapshots_keep_their_fingerprint() {
        // Fabricate the legacy pre-assignment hosted shape directly: an empty
        // chain recorded as explicit passthrough under the historical
        // resolution semantics. Reads no longer resolve this way (unassigned
        // reads deny), but persisted snapshots of this shape must keep
        // verifying.
        let mut legacy = PipelineResolution {
            locator: PipelineLocator {
                revision: "hosted-revision".into(),
                fingerprint: String::new(),
                assignment_id: None,
            },
            steps: Vec::new(),
            policy_generation: Some(5),
            explicit_passthrough: true,
            limits: PipelineLimits::default(),
            scope: PipelineScope::Normal,
        };
        legacy.locator.fingerprint = resolution_fingerprint_with_generation(
            PipelineDirection::Read,
            &legacy.steps,
            legacy.explicit_passthrough,
            legacy.limits,
            legacy.policy_generation,
        );
        assert_eq!(legacy.locator.assignment_id, None);
        legacy.verify_fingerprint(PipelineDirection::Read).unwrap();
        let restored: PipelineResolution =
            serde_json::from_value(serde_json::to_value(&legacy).unwrap()).unwrap();
        restored
            .verify_fingerprint(PipelineDirection::Read)
            .unwrap();

        let mut invented = restored;
        invented.locator.assignment_id = Some("forged-assignment".into());
        assert!(
            invented
                .verify_fingerprint(PipelineDirection::Read)
                .is_err()
        );
    }

    #[test]
    fn static_resolver_read_with_no_enabled_plugins_is_unassigned() {
        // Mandatory read pipeline: silence is never passthrough. An empty
        // enabled catalog assigns no read pipeline, so reads must deny.
        let resolver = StaticPipelineResolver::new(Arc::new(PluginRegistry::new()));
        assert_eq!(
            resolver
                .resolution(PipelineDirection::Read)
                .unwrap_err()
                .code(),
            codes::CONFIG_INVALID
        );
    }

    #[tokio::test]
    async fn auto_local_read_is_explicit_and_stale_catalog_fails_closed() {
        let registry = Arc::new(PluginRegistry::new());
        let resolver = LocalAppliancePipelineResolver::new(registry.clone()).unwrap();
        let read = resolver
            .resolve("root", "maskura", PipelineDirection::Read)
            .await
            .unwrap();
        assert_eq!(read.locator.revision, LOCAL_APPLIANCE_REVISION);
        assert!(read.explicit_passthrough);
        read.verify_fingerprint(PipelineDirection::Read).unwrap();
        assert!(
            resolver
                .resolve("other", "maskura", PipelineDirection::Read)
                .await
                .is_err()
        );
        // Even an edit that leaves the catalog empty invalidates the initial
        // default; changing a protected catalog cannot restore raw by silence.
        registry.reorder(Vec::new());
        assert!(
            resolver
                .resolve("root", "maskura", PipelineDirection::Read)
                .await
                .is_err()
        );
        assert!(
            StaticPipelineResolver::new(registry)
                .resolve("root", "maskura", PipelineDirection::Read)
                .await
                .is_err()
        );
    }

    #[test]
    fn static_resolver_write_with_no_enabled_plugins_remains_passthrough() {
        // Writes are unchanged: the empty enabled set stays the historical
        // store-as-is passthrough.
        let resolver = StaticPipelineResolver::new(Arc::new(PluginRegistry::new()));
        let resolution = resolver.resolution(PipelineDirection::Write).unwrap();
        assert!(resolution.explicit_passthrough);
        assert!(resolution.steps.is_empty());
    }

    #[test]
    fn static_resolver_read_with_enabled_plugins_resolves_the_chain() {
        let registry = PluginRegistry::new();
        let test_component = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join("target/test-components/test-transformer.component.wasm"),
        )
        .expect("test-transformer.component.wasm; run just build-plugins");
        registry
            .import("test-transformer", &test_component)
            .unwrap();
        let resolver = StaticPipelineResolver::new(Arc::new(registry));
        let resolution = resolver.resolution(PipelineDirection::Read).unwrap();
        assert_eq!(resolution.steps.len(), 1);
        assert!(!resolution.explicit_passthrough);
    }
}
