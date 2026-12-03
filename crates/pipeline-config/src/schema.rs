use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::canonical::{is_hex64, sha256_hex};
use crate::direction::Direction;
use crate::error::ConfigError;
use crate::plugin_ref::PluginRef;
use crate::policy::PolicySection;

pub const SCHEMA_VERSION: u32 = 1;
pub const IDENTITY_VERSION: u32 = 1;

const ALLOWED_GRANTS: [&str; 4] = [
    "public_key_pem",
    "entropy_seed",
    "stable_key",
    "stable_fields",
];

/// A signed, hierarchical pipeline definition.
///
/// Scopes are the default (`write`/`read`), `buckets.<bucket>`,
/// `workspaces.<id>`, and `workspaces.<id>.buckets.<bucket>`. Each scope
/// carries dedicated, ordered write and read chains.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineFile {
    pub schema_version: u32,
    pub signer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<DirectionPipeline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<DirectionPipeline>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub buckets: BTreeMap<String, ScopeOverride>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workspaces: BTreeMap<String, WorkspaceScope>,
    /// Standing policy envelope bounds. Absence keeps the historical
    /// unsigned-bounds behavior; presence is covered by the envelope artifact
    /// digest (`revision`). Hosted enforcement is a separate integration;
    /// parsing or verifying this file does not enforce these bounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicySection>,
    /// Whole-object encryption rules. Matching writes must encrypt through
    /// the pinned object-transformer plugin with the named recipient key;
    /// matching reads serve raw ciphertext. Absence (the default) keeps every
    /// existing file byte-identical in canonical form and revision.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub encryption: Vec<EncryptionRule>,
    /// Versioned export identity: `slug:version` ↔ component digests. Names
    /// are display; digests are the signed identity. Old readers reject files
    /// that carry the section (fail closed); policy-aware readers must
    /// require it via [`PipelineFile::require_identity`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentitySection>,
}

/// Versioned `slug:version` ↔ component-digest export identity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySection {
    /// Identity schema version; only [`IDENTITY_VERSION`] is defined.
    pub version: u32,
    /// One entry per distinct plugin reference used by the file's chains.
    /// The envelope `filters` lockfile is exactly this digest set.
    #[serde(default)]
    pub components: Vec<IdentityComponent>,
}

/// One name ↔ digest binding, shaped like the envelope's `FilterLockEntry`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityComponent {
    /// Exactly pinned `name:version` reference as written in `step.plugin`.
    pub plugin: PluginRef,
    /// 64 lowercase hex characters: the component byte digest.
    pub sha256: String,
    /// When present, every use of the component must hash to this config
    /// digest; when absent, configuration is free.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_hash: Option<String>,
}

impl IdentitySection {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version != IDENTITY_VERSION {
            return Err(ConfigError::invalid(format!(
                "unsupported identity version {}; expected {IDENTITY_VERSION}",
                self.version
            )));
        }
        let mut seen = BTreeSet::new();
        for component in &self.components {
            if !component.plugin.is_exactly_pinned() {
                return Err(ConfigError::invalid(format!(
                    "identity component {} must pin an exact version",
                    component.plugin
                )));
            }
            if !is_hex64(&component.sha256) {
                return Err(ConfigError::invalid(
                    "identity sha256 must be 64 lowercase hex characters",
                ));
            }
            if let Some(config_hash) = &component.config_hash
                && !is_hex64(config_hash)
            {
                return Err(ConfigError::invalid(
                    "identity config_hash must be 64 lowercase hex characters",
                ));
            }
            if !seen.insert(String::from(component.plugin.clone())) {
                return Err(ConfigError::invalid(format!(
                    "duplicate identity component {}",
                    component.plugin
                )));
            }
        }
        Ok(())
    }

    pub fn get(&self, plugin: &PluginRef) -> Option<&IdentityComponent> {
        let key = String::from(plugin.clone());
        self.components
            .iter()
            .find(|component| String::from(component.plugin.clone()) == key)
    }
}

/// Config digest for identity entries and the envelope lockfile: SHA-256 over
/// the canonical sorted-key JSON text of the step configuration (the same
/// encoding as [`StepDef::config_json`] and the frozen resolution's
/// `config_json`).
pub fn config_hash_of(config_json: &str) -> String {
    sha256_hex(config_json.as_bytes())
}

/// Identity config digest for one step; `None` when the step has no config.
pub fn step_config_hash(step: &StepDef) -> Result<Option<String>, ConfigError> {
    Ok(step.config_json()?.map(|json| config_hash_of(&json)))
}

/// Default whole-object chunk size: 1 MiB.
pub const DEFAULT_ENCRYPTION_CHUNK_SIZE: u32 = 1024 * 1024;
pub const MIN_ENCRYPTION_CHUNK_SIZE: u32 = 64 * 1024;
pub const MAX_ENCRYPTION_CHUNK_SIZE: u32 = 4 * 1024 * 1024;
pub const MIN_ENCRYPTION_KEY_ID_BYTES: usize = 1;
pub const MAX_ENCRYPTION_KEY_ID_BYTES: usize = 128;
pub const HYBRID_PUBLIC_KEY_PEM_MARKER: &str = "-----BEGIN MASKURA HYBRID PUBLIC KEY-----";
pub const HYBRID_PUBLIC_KEY_PEM_END: &str = "-----END MASKURA HYBRID PUBLIC KEY-----";

/// One signed whole-object encryption rule: a bucket (optionally scoped by
/// workspace and key prefix) that must store every new object through the
/// pinned object-transformer plugin toward the named recipient key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionRule {
    /// Exact workspace ID. Absent means the rule is global: every workspace
    /// in a self-hosted deployment. Hosted integrations must scope rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    pub bucket: String,
    /// Segment-aligned key prefix. `exports` and `exports/` normalize to
    /// `exports/`; absent or empty covers the whole bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Exactly pinned object-transformer plugin reference.
    pub plugin: PluginRef,
    pub key_id: String,
    /// `MASKURA HYBRID PUBLIC KEY` PEM block.
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size: Option<u32>,
}

impl EncryptionRule {
    pub fn normalized_prefix(&self) -> String {
        normalize_encryption_prefix(self.prefix.as_deref().unwrap_or_default())
    }

    pub fn effective_chunk_size(&self) -> Result<u32, ConfigError> {
        let chunk = self.chunk_size.unwrap_or(DEFAULT_ENCRYPTION_CHUNK_SIZE);
        if !(MIN_ENCRYPTION_CHUNK_SIZE..=MAX_ENCRYPTION_CHUNK_SIZE).contains(&chunk) {
            return Err(ConfigError::invalid(format!(
                "encryption chunk_size {chunk} is outside {}-{MAX_ENCRYPTION_CHUNK_SIZE}",
                MIN_ENCRYPTION_CHUNK_SIZE
            )));
        }
        Ok(chunk)
    }

    /// The canonical encryption config JSON delivered to the plugin step and
    /// hashed for identity `config_hash`: sorted keys `chunk_size`, `key_id`,
    /// `public_key` (trimmed PEM).
    pub fn canonical_config_json(&self) -> Result<String, ConfigError> {
        let value = serde_json::json!({
            "chunk_size": self.effective_chunk_size()?,
            "key_id": self.key_id,
            "public_key": self.public_key.trim(),
        });
        serde_json::to_string(&value).map_err(|error| {
            ConfigError::invalid(format!("cannot render encryption config: {error}"))
        })
    }

    pub fn matches(&self, workspace_id: &str, bucket: &str, key: &str) -> bool {
        self.bucket == bucket
            && self
                .workspace
                .as_deref()
                .is_none_or(|workspace| workspace == workspace_id)
            && prefix_matches(&self.normalized_prefix(), key)
    }

    pub fn is_workspace_specific(&self) -> bool {
        self.workspace.is_some()
    }

    fn validate(&self, label: &str) -> Result<(), ConfigError> {
        if let Some(workspace) = &self.workspace
            && workspace.trim().is_empty()
        {
            return Err(ConfigError::invalid(format!(
                "{label} workspace must not be empty"
            )));
        }
        if self.bucket.is_empty()
            || self.bucket.contains('/')
            || self
                .bucket
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(ConfigError::invalid(format!(
                "{label} bucket {:#?} is not a valid bucket name",
                self.bucket
            )));
        }
        if let Some(prefix) = &self.prefix {
            if prefix.starts_with('/') || prefix.contains("//") || prefix.contains("..") {
                return Err(ConfigError::invalid(format!(
                    "{label} prefix {prefix:?} is not a normalized key prefix"
                )));
            }
            if prefix.chars().any(char::is_control) {
                return Err(ConfigError::invalid(format!(
                    "{label} prefix contains control characters"
                )));
            }
        }
        if !self.plugin.is_exactly_pinned() {
            return Err(ConfigError::invalid(format!(
                "{label} plugin {} must pin an exact version",
                self.plugin
            )));
        }
        let key_id_bytes = self.key_id.as_bytes();
        if key_id_bytes.len() < MIN_ENCRYPTION_KEY_ID_BYTES
            || key_id_bytes.len() > MAX_ENCRYPTION_KEY_ID_BYTES
            || key_id_bytes
                .iter()
                .any(|byte| *byte < 0x20 || *byte == 0x7f)
        {
            return Err(ConfigError::invalid(format!(
                "{label} key_id must be 1-{MAX_ENCRYPTION_KEY_ID_BYTES} UTF-8 bytes without control characters"
            )));
        }
        let pem = self.public_key.trim();
        let without_markers = pem
            .strip_prefix(HYBRID_PUBLIC_KEY_PEM_MARKER)
            .and_then(|rest| rest.strip_suffix(HYBRID_PUBLIC_KEY_PEM_END))
            .ok_or_else(|| {
                ConfigError::invalid(format!(
                    "{label} public_key must be a MASKURA HYBRID PUBLIC KEY PEM block"
                ))
            })?;
        let compact: String = without_markers
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if compact.is_empty()
            || !compact
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c))
        {
            return Err(ConfigError::invalid(format!(
                "{label} public_key PEM carries no valid base64 body"
            )));
        }
        self.effective_chunk_size()?;
        Ok(())
    }
}

/// Normalize a key prefix to segment-aligned form (`""` or `prefix/`).
pub fn normalize_encryption_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let trimmed = trimmed.trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    format!("{trimmed}/")
}

fn prefix_matches(normalized: &str, key: &str) -> bool {
    if normalized.is_empty() {
        return true;
    }
    key == normalized.trim_end_matches('/') || key.starts_with(normalized)
}

/// A workspace scope: default direction chains plus per-bucket overrides.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<DirectionPipeline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<DirectionPipeline>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub buckets: BTreeMap<String, ScopeOverride>,
}

/// A non-workspace scope: direction chains only.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<DirectionPipeline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<DirectionPipeline>,
}

/// One ordered chain for a single direction within a scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectionPipeline {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub explicit_passthrough: bool,
    #[serde(default)]
    pub steps: Vec<StepDef>,
}

/// One ordered, content-addressed step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepDef {
    pub plugin: PluginRef,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant: Vec<String>,
    // Keep the nested `config` table last so TOML serialization emits all
    // key/value pairs before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<toml::Value>,
}

const fn enabled_by_default() -> bool {
    true
}

impl PipelineFile {
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let file: Self = toml::from_str(input)?;
        file.validate()?;
        Ok(file)
    }

    /// Render the manifest as TOML, including any current signature.
    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(self).map_err(|error| {
            ConfigError::invalid(format!("cannot serialize pipeline config: {error}"))
        })
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path).map_err(|error| {
            ConfigError::invalid(format!("cannot read {}: {error}", path.display()))
        })?;
        Self::from_toml_str(&raw)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ConfigError::invalid(format!(
                "unsupported schema_version {}; expected {SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        if self.signer_id.trim().is_empty() {
            return Err(ConfigError::invalid("signer_id must not be empty"));
        }
        if let (Some(not_before), Some(expires_at)) = (self.not_before, self.expires_at)
            && not_before >= expires_at
        {
            return Err(ConfigError::invalid(
                "not_before must be strictly before expires_at",
            ));
        }
        if let Some(pipeline) = &self.write {
            pipeline.validate("write")?;
        }
        if let Some(pipeline) = &self.read {
            pipeline.validate("read")?;
        }
        for (bucket, scope) in &self.buckets {
            scope.validate(&format!("buckets.{bucket}"))?;
        }
        for (workspace, scope) in &self.workspaces {
            scope.validate(&format!("workspaces.{workspace}"))?;
        }
        if let Some(policy) = &self.policy {
            policy.validate()?;
        }
        for (index, rule) in self.encryption.iter().enumerate() {
            rule.validate(&format!("encryption[{index}]"))?;
        }
        let mut seen_scopes: BTreeSet<(String, String, String)> = BTreeSet::new();
        for rule in &self.encryption {
            let scope = (
                rule.workspace.clone().unwrap_or_default(),
                rule.bucket.clone(),
                rule.normalized_prefix(),
            );
            if !seen_scopes.insert(scope.clone()) {
                return Err(ConfigError::invalid(format!(
                    "duplicate encryption rule for workspace {:?} bucket {} prefix {:?}",
                    if scope.0.is_empty() {
                        None
                    } else {
                        Some(scope.0.as_str())
                    },
                    scope.1,
                    scope.2
                )));
            }
        }
        if let Some(identity) = &self.identity {
            identity.validate()?;
            let mut used = BTreeSet::new();
            for (label, step) in self.each_step() {
                let plugin = String::from(step.plugin.clone());
                if !step.plugin.is_exactly_pinned() {
                    return Err(ConfigError::invalid(format!(
                        "{label} uses unpinned plugin {plugin}; identity requires exact versions"
                    )));
                }
                let entry = identity.get(&step.plugin).ok_or_else(|| {
                    ConfigError::invalid(format!(
                        "{label} uses plugin {plugin} with no identity entry"
                    ))
                })?;
                if let Some(expected) = &entry.config_hash
                    && step_config_hash(step)?.as_deref() != Some(expected)
                {
                    return Err(ConfigError::invalid(format!(
                        "{label} uses plugin {plugin} with a mismatched identity config_hash"
                    )));
                }
                used.insert(plugin);
            }
            for (index, rule) in self.encryption.iter().enumerate() {
                let label = format!("encryption[{index}]");
                let plugin = String::from(rule.plugin.clone());
                if !rule.plugin.is_exactly_pinned() {
                    return Err(ConfigError::invalid(format!(
                        "{label} uses unpinned plugin {plugin}; identity requires exact versions"
                    )));
                }
                let entry = identity.get(&rule.plugin).ok_or_else(|| {
                    ConfigError::invalid(format!(
                        "{label} uses plugin {plugin} with no identity entry"
                    ))
                })?;
                let actual = config_hash_of(&rule.canonical_config_json()?);
                if let Some(pinned) = &entry.config_hash
                    && *pinned != actual
                {
                    return Err(ConfigError::invalid(format!(
                        "{label} uses plugin {plugin} with a mismatched identity config_hash"
                    )));
                }
                used.insert(plugin);
            }
            for entry in &identity.components {
                if !used.contains(&String::from(entry.plugin.clone())) {
                    return Err(ConfigError::invalid(format!(
                        "identity component {} is not used by any chain",
                        entry.plugin
                    )));
                }
            }
        }
        Ok(())
    }

    /// Policy-aware readers must require the identity section: approving or
    /// verifying state without name ↔ digest bindings is a silent downgrade.
    pub fn require_identity(&self) -> Result<&IdentitySection, ConfigError> {
        self.identity.as_ref().ok_or_else(|| {
            ConfigError::invalid("policy identity section is required; this export carries none")
        })
    }

    /// Every step in every chain, with its scope label.
    fn each_step(&self) -> Vec<(String, &StepDef)> {
        fn walk<'a>(
            out: &mut Vec<(String, &'a StepDef)>,
            label: &str,
            pipeline: &'a DirectionPipeline,
        ) {
            for step in &pipeline.steps {
                out.push((label.to_string(), step));
            }
        }
        let mut steps = Vec::new();
        if let Some(pipeline) = &self.write {
            walk(&mut steps, "write", pipeline);
        }
        if let Some(pipeline) = &self.read {
            walk(&mut steps, "read", pipeline);
        }
        for (bucket, scope) in &self.buckets {
            if let Some(pipeline) = &scope.write {
                walk(&mut steps, &format!("buckets.{bucket}.write"), pipeline);
            }
            if let Some(pipeline) = &scope.read {
                walk(&mut steps, &format!("buckets.{bucket}.read"), pipeline);
            }
        }
        for (workspace, scope) in &self.workspaces {
            if let Some(pipeline) = &scope.write {
                walk(
                    &mut steps,
                    &format!("workspaces.{workspace}.write"),
                    pipeline,
                );
            }
            if let Some(pipeline) = &scope.read {
                walk(
                    &mut steps,
                    &format!("workspaces.{workspace}.read"),
                    pipeline,
                );
            }
            for (bucket, nested) in &scope.buckets {
                if let Some(pipeline) = &nested.write {
                    walk(
                        &mut steps,
                        &format!("workspaces.{workspace}.buckets.{bucket}.write"),
                        pipeline,
                    );
                }
                if let Some(pipeline) = &nested.read {
                    walk(
                        &mut steps,
                        &format!("workspaces.{workspace}.buckets.{bucket}.read"),
                        pipeline,
                    );
                }
            }
        }
        steps
    }

    /// Resolve the chain for `workspace_id`/`bucket`/`direction` using the
    /// precedence `workspace+bucket > workspace > bucket > default`. A more
    /// specific scope replaces rather than extends a chain.
    pub fn select(
        &self,
        workspace_id: &str,
        bucket: &str,
        direction: Direction,
    ) -> Result<&DirectionPipeline, ConfigError> {
        if let Some(workspace) = self.workspaces.get(workspace_id) {
            if let Some(scope) = workspace.buckets.get(bucket)
                && let Some(pipeline) = scope.get(direction)
            {
                return Ok(pipeline);
            }
            if let Some(pipeline) = workspace.get(direction) {
                return Ok(pipeline);
            }
        }
        if let Some(scope) = self.buckets.get(bucket)
            && let Some(pipeline) = scope.get(direction)
        {
            return Ok(pipeline);
        }
        self.get(direction).ok_or_else(|| {
            ConfigError::invalid(format!(
                "no {direction} pipeline is assigned for workspace {workspace_id:?} bucket {bucket:?}"
            ))
        })
    }

    pub fn get(&self, direction: Direction) -> Option<&DirectionPipeline> {
        match direction {
            Direction::Write => self.write.as_ref(),
            Direction::Read => self.read.as_ref(),
        }
    }

    /// Deterministic encryption rule selection: longest normalized prefix
    /// wins; at equal length an exact-workspace rule wins over a global rule;
    /// any remaining tie is an ambiguity error (callers must fail closed).
    pub fn select_encryption(
        &self,
        workspace_id: &str,
        bucket: &str,
        key: &str,
    ) -> Result<Option<&EncryptionRule>, ConfigError> {
        let mut best: Option<&EncryptionRule> = None;
        for rule in self
            .encryption
            .iter()
            .filter(|rule| rule.matches(workspace_id, bucket, key))
        {
            let Some(current) = best else {
                best = Some(rule);
                continue;
            };
            let new_len = rule.normalized_prefix().len();
            let current_len = current.normalized_prefix().len();
            if new_len > current_len {
                best = Some(rule);
                continue;
            }
            if new_len < current_len {
                continue;
            }
            if rule.is_workspace_specific() && !current.is_workspace_specific() {
                best = Some(rule);
            } else if rule.is_workspace_specific() == current.is_workspace_specific() {
                return Err(ConfigError::invalid(format!(
                    "ambiguous encryption rules match workspace {workspace_id:?} bucket {bucket:?} key {key:?}"
                )));
            }
        }
        Ok(best)
    }
}

impl DirectionPipeline {
    fn validate(&self, label: &str) -> Result<(), ConfigError> {
        if !self.steps.iter().any(|step| step.enabled) && !self.explicit_passthrough {
            return Err(ConfigError::invalid(format!(
                "{label} has no enabled steps; set explicit_passthrough = true for an identity chain"
            )));
        }
        for (index, step) in self.steps.iter().enumerate() {
            step.validate(&format!("{label}.steps[{index}]"))?;
        }
        Ok(())
    }
}

impl StepDef {
    /// Canonical JSON rendering of step configuration for transformer worlds
    /// that expose `config-json`.
    pub fn config_json(&self) -> Result<Option<String>, ConfigError> {
        let Some(config) = &self.config else {
            return Ok(None);
        };
        let value = serde_json::to_value(config)
            .map_err(|error| ConfigError::invalid(format!("step config is invalid: {error}")))?;
        let rendered = serde_json::to_string(&value)
            .map_err(|error| ConfigError::invalid(format!("step config is invalid: {error}")))?;
        Ok(Some(rendered))
    }

    fn validate(&self, label: &str) -> Result<(), ConfigError> {
        for grant in &self.grant {
            if !ALLOWED_GRANTS.contains(&grant.as_str()) {
                return Err(ConfigError::invalid(format!(
                    "{label}: unsupported grant {grant:?}; expected one of {ALLOWED_GRANTS:?}"
                )));
            }
        }
        Ok(())
    }
}

impl ScopeOverride {
    fn validate(&self, label: &str) -> Result<(), ConfigError> {
        if let Some(pipeline) = &self.write {
            pipeline.validate(&format!("{label}.write"))?;
        }
        if let Some(pipeline) = &self.read {
            pipeline.validate(&format!("{label}.read"))?;
        }
        Ok(())
    }

    fn get(&self, direction: Direction) -> Option<&DirectionPipeline> {
        match direction {
            Direction::Write => self.write.as_ref(),
            Direction::Read => self.read.as_ref(),
        }
    }
}

impl WorkspaceScope {
    fn validate(&self, label: &str) -> Result<(), ConfigError> {
        if let Some(pipeline) = &self.write {
            pipeline.validate(&format!("{label}.write"))?;
        }
        if let Some(pipeline) = &self.read {
            pipeline.validate(&format!("{label}.read"))?;
        }
        for (bucket, scope) in &self.buckets {
            scope.validate(&format!("{label}.buckets.{bucket}"))?;
        }
        Ok(())
    }

    fn get(&self, direction: Direction) -> Option<&DirectionPipeline> {
        match direction {
            Direction::Write => self.write.as_ref(),
            Direction::Read => self.read.as_ref(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
schema_version = 1
signer_id = "acme-prod"

[write]
[[write.steps]]
plugin = "pii-default"

[read]
[[read.steps]]
plugin = "envelope-decrypt"
"#;

    /// Exercises the full hierarchy from the design doc.
    const FULL: &str = r#"
schema_version = 1
signer_id = "acme-prod"

[write]
description = "applied to every PUT"
[[write.steps]]
plugin = "https://github.com/231self/maskura/plugins:stable-encrypt:1.2.0"
grant = ["stable_key", "stable_fields"]
[write.steps.config]
mode = "hash"
[[write.steps]]
plugin = "pii-default"
[[write.steps]]
plugin = "file:///srv/maskura/plugins:custom-redactor:0.2.0"

[read]
[[read.steps]]
plugin = "envelope-decrypt"
grant = ["public_key_pem"]

[workspaces."ws-1".write]
[[workspaces."ws-1".write.steps]]
plugin = "strict-redactor"

[workspaces."ws-1".buckets."tenant-a".write]
[[workspaces."ws-1".buckets."tenant-a".write.steps]]
plugin = "tenant-redactor"

[buckets."raw-events".write]
explicit_passthrough = true
"#;

    #[test]
    fn minimal_file_parses_with_default_and_direction_chains() {
        let file = PipelineFile::from_toml_str(MINIMAL).unwrap();
        assert_eq!(file.schema_version, SCHEMA_VERSION);
        assert_eq!(file.write.as_ref().unwrap().steps.len(), 1);
        assert_eq!(file.read.as_ref().unwrap().steps.len(), 1);
        assert!(file.buckets.is_empty());
        assert!(file.workspaces.is_empty());
    }

    #[test]
    fn full_hierarchy_parses() {
        let file = PipelineFile::from_toml_str(FULL).unwrap();
        let write = file.write.as_ref().unwrap();
        assert_eq!(write.steps.len(), 3);
        assert_eq!(write.steps[1].plugin.name, "pii-default");
        assert_eq!(write.steps[0].grant, ["stable_key", "stable_fields"]);
        assert_eq!(
            write.steps[0]
                .config
                .as_ref()
                .unwrap()
                .get("mode")
                .unwrap()
                .as_str(),
            Some("hash")
        );
        assert!(file.buckets.contains_key("raw-events"));
        assert!(
            file.workspaces
                .get("ws-1")
                .unwrap()
                .buckets
                .contains_key("tenant-a")
        );
    }

    #[test]
    fn unknown_top_level_key_is_rejected() {
        let input = format!("{MINIMAL}\nunexpected = true\n");
        assert!(PipelineFile::from_toml_str(&input).is_err());
    }

    #[test]
    fn unknown_step_key_is_rejected() {
        let input = r#"
schema_version = 1
signer_id = "acme-prod"
[write]
[[write.steps]]
plugin = "pii-default"
typo = true
"#;
        assert!(PipelineFile::from_toml_str(input).is_err());
    }

    #[test]
    fn empty_chain_requires_explicit_passthrough() {
        let input = r#"
schema_version = 1
signer_id = "acme-prod"
[write]
"#;
        let error = PipelineFile::from_toml_str(input).unwrap_err();
        assert!(error.to_string().contains("explicit_passthrough"));
    }

    #[test]
    fn empty_chain_with_explicit_passthrough_is_accepted() {
        let input = r#"
schema_version = 1
signer_id = "acme-prod"
[write]
explicit_passthrough = true
"#;
        let file = PipelineFile::from_toml_str(input).unwrap();
        assert!(file.write.as_ref().unwrap().steps.is_empty());
    }

    #[test]
    fn all_disabled_chain_requires_explicit_passthrough() {
        let input = r#"
schema_version = 1
signer_id = "acme-prod"
[write]
[[write.steps]]
plugin = "pii-default"
enabled = false
"#;
        let error = PipelineFile::from_toml_str(input).unwrap_err();
        assert!(error.to_string().contains("no enabled steps"));
    }

    #[test]
    fn all_disabled_chain_with_explicit_passthrough_is_accepted() {
        let input = r#"
schema_version = 1
signer_id = "acme-prod"
[write]
explicit_passthrough = true
[[write.steps]]
plugin = "pii-default"
enabled = false
"#;
        PipelineFile::from_toml_str(input).unwrap();
    }

    #[test]
    fn unsupported_grant_is_rejected() {
        let input = r#"
schema_version = 1
signer_id = "acme-prod"
[write]
[[write.steps]]
plugin = "pii-default"
grant = ["root"]
"#;
        assert!(PipelineFile::from_toml_str(input).is_err());
    }

    #[test]
    fn unsupported_schema_version_is_rejected() {
        let input = r#"
schema_version = 2
signer_id = "acme-prod"
[write]
[[write.steps]]
plugin = "pii-default"
"#;
        assert!(PipelineFile::from_toml_str(input).is_err());
    }

    fn step(plugin: &str) -> StepDef {
        StepDef {
            plugin: PluginRef::parse(plugin).unwrap(),
            enabled: true,
            config: None,
            grant: Vec::new(),
        }
    }

    #[test]
    fn selection_precedence_is_most_specific_first() {
        let mut file = PipelineFile::from_toml_str(FULL).unwrap();
        file.workspaces
            .get_mut("ws-1")
            .unwrap()
            .buckets
            .entry("tenant-a".to_string())
            .or_default()
            .read = Some(DirectionPipeline {
            description: None,
            explicit_passthrough: false,
            steps: vec![step("tenant-reader")],
        });
        file.workspaces
            .get_mut("ws-1")
            .unwrap()
            .buckets
            .entry("other".to_string())
            .or_default()
            .read = Some(DirectionPipeline {
            description: None,
            explicit_passthrough: false,
            steps: vec![step("bucket-reader")],
        });

        let selected = |workspace: &str, bucket: &str, direction| {
            file.select(workspace, bucket, direction).unwrap().steps[0]
                .plugin
                .name
                .clone()
        };

        assert_eq!(
            selected("ws-1", "tenant-a", Direction::Read),
            "tenant-reader"
        );
        assert_eq!(selected("ws-1", "other", Direction::Read), "bucket-reader");
        assert_eq!(
            selected("unknown", "no-such-bucket", Direction::Write),
            "stable-encrypt"
        );
    }

    #[test]
    fn bucket_scope_applies_to_any_workspace() {
        let file = PipelineFile::from_toml_str(FULL).unwrap();
        let pipeline = file.select("unknown-ws", "raw-events", Direction::Write);
        assert!(pipeline.unwrap().explicit_passthrough);
    }

    #[test]
    fn workspace_chain_replaces_default_for_that_workspace() {
        let file = PipelineFile::from_toml_str(FULL).unwrap();
        let selected = file.select("ws-1", "missing", Direction::Write).unwrap();
        assert_eq!(selected.steps[0].plugin.name, "strict-redactor");
    }

    #[test]
    fn unassigned_direction_returns_none() {
        let write_only = r#"
schema_version = 1
signer_id = "acme-prod"
[write]
[[write.steps]]
plugin = "pii-default"
"#;
        let file = PipelineFile::from_toml_str(write_only).unwrap();
        assert!(file.select("ws-1", "bucket", Direction::Read).is_err());
        assert!(file.select("ws-1", "bucket", Direction::Write).is_ok());
    }

    const IDENTITY: &str = r#"
schema_version = 1
signer_id = "acme-prod"

[write]
[[write.steps]]
plugin = "pii-default:1.0.0"
[write.steps.config]
mode = "redact"
[[write.steps]]
plugin = "envelope-decrypt:2.0.0"

[identity]
version = 1
[[identity.components]]
plugin = "pii-default:1.0.0"
sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
[[identity.components]]
plugin = "envelope-decrypt:2.0.0"
sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
"#;

    #[test]
    fn identity_section_parses_and_roundtrips() {
        let file = PipelineFile::from_toml_str(IDENTITY).unwrap();
        let identity = file.require_identity().expect("identity present");
        assert_eq!(identity.version, IDENTITY_VERSION);
        assert_eq!(identity.components.len(), 2);
        let rendered = file.to_toml_string().unwrap();
        let reparsed = PipelineFile::from_toml_str(&rendered).unwrap();
        assert_eq!(reparsed, file);
    }

    #[test]
    fn require_identity_fails_closed_without_the_section() {
        let file = PipelineFile::from_toml_str(MINIMAL).unwrap();
        let error = file.require_identity().expect_err("identity absent");
        assert!(error.to_string().contains("identity section is required"));
    }

    #[test]
    fn identity_validation_matrix_fails_closed() {
        let cases: [(&str, &str, &str); 4] = [
            (
                "bad version",
                r#"
schema_version = 1
signer_id = "acme-prod"
[write]
[[write.steps]]
plugin = "pii-default:1.0.0"
[identity]
version = 9
[[identity.components]]
plugin = "pii-default:1.0.0"
sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
"#,
                "unsupported identity version",
            ),
            (
                "uppercase digest",
                r#"
schema_version = 1
signer_id = "acme-prod"
[write]
[[write.steps]]
plugin = "pii-default:1.0.0"
[identity]
version = 1
[[identity.components]]
plugin = "pii-default:1.0.0"
sha256 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
"#,
                "lowercase hex",
            ),
            (
                "short digest",
                r#"
schema_version = 1
signer_id = "acme-prod"
[write]
[[write.steps]]
plugin = "pii-default:1.0.0"
[identity]
version = 1
[[identity.components]]
plugin = "pii-default:1.0.0"
sha256 = "abc"
"#,
                "lowercase hex",
            ),
            (
                "unpinned plugin",
                r#"
schema_version = 1
signer_id = "acme-prod"
[write]
[[write.steps]]
plugin = "pii-default:1.0.0"
[identity]
version = 1
[[identity.components]]
plugin = "pii-default"
sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
"#,
                "exact version",
            ),
        ];
        for (label, toml, expected) in cases {
            let error = PipelineFile::from_toml_str(toml)
                .expect_err(label)
                .to_string();
            assert!(error.contains(expected), "{label}: {error}");
        }
    }

    #[test]
    fn duplicate_identity_components_fail() {
        let toml = IDENTITY.replace(
            "[[identity.components]]\nplugin = \"envelope-decrypt:2.0.0\"",
            "[[identity.components]]\nplugin = \"pii-default:1.0.0\"",
        );
        let error = PipelineFile::from_toml_str(&toml)
            .expect_err("duplicate component")
            .to_string();
        assert!(error.contains("duplicate identity component"), "{error}");
    }

    #[test]
    fn steps_without_identity_entries_fail() {
        let toml = IDENTITY.replace(
            "[[identity.components]]\nplugin = \"envelope-decrypt:2.0.0\"\nsha256 = \"2222222222222222222222222222222222222222222222222222222222222222\"",
            "",
        );
        let error = PipelineFile::from_toml_str(&toml)
            .expect_err("missing identity entry")
            .to_string();
        assert!(error.contains("no identity entry"), "{error}");
    }

    #[test]
    fn config_hash_is_canonical_json_sha256() {
        let file = PipelineFile::from_toml_str(IDENTITY).unwrap();
        let identity = file.require_identity().unwrap();
        let unconfigured = identity
            .get(&file.write.as_ref().unwrap().steps[1].plugin)
            .unwrap();
        assert!(unconfigured.config_hash.is_none());
        let configurable = identity
            .get(&file.write.as_ref().unwrap().steps[0].plugin)
            .unwrap();
        assert!(configurable.config_hash.is_none());
        let with_config = file.write.as_ref().unwrap().steps[0].clone();
        let hash = step_config_hash(&with_config).unwrap().expect("has config");
        assert_eq!(hash.len(), 64);
        assert_eq!(
            hash,
            config_hash_of(&with_config.config_json().unwrap().unwrap())
        );
    }

    #[test]
    fn pinned_config_hash_must_match_every_occurrence() {
        let mut file = PipelineFile::from_toml_str(IDENTITY).unwrap();
        let first = &file.write.as_ref().unwrap().steps[0];
        let hash = step_config_hash(first).unwrap().unwrap();
        file.identity.as_mut().unwrap().components[0].config_hash = Some(hash);
        file.validate().unwrap();
        file.write.as_mut().unwrap().steps[0].config =
            Some(toml::from_str("mode = 'drop'").unwrap());
        assert!(
            file.validate()
                .unwrap_err()
                .to_string()
                .contains("identity config_hash")
        );
    }

    #[test]
    fn identity_rejects_unreferenced_component() {
        let mut file = PipelineFile::from_toml_str(IDENTITY).unwrap();
        file.identity
            .as_mut()
            .unwrap()
            .components
            .push(IdentityComponent {
                plugin: PluginRef::parse("unused:1.0.0").unwrap(),
                sha256: "a".repeat(64),
                config_hash: None,
            });
        assert!(
            file.validate()
                .unwrap_err()
                .to_string()
                .contains("not used by any chain")
        );
    }

    #[test]
    fn signed_identity_digest_changes_revision_and_invalidates_signature() {
        let mut file = PipelineFile::from_toml_str(IDENTITY).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[37; 32]);
        file.sign(&key).unwrap();
        let original = file.revision().unwrap();
        let mut roots = crate::signing::TrustRoots::new();
        roots.insert(file.signer_id.clone(), key.verifying_key());
        file.verify(&roots).unwrap();

        file.identity.as_mut().unwrap().components[0].sha256 = "a".repeat(64);
        assert_ne!(file.revision().unwrap(), original);
        assert!(file.verify(&roots).is_err());
    }
}

#[cfg(test)]
mod encryption_tests {
    use super::*;

    const PEM: &str = "-----BEGIN MASKURA HYBRID PUBLIC KEY-----\nYWJjZGVmZ2hpamtsbW5vcHFyc3R1\ndnZ3eHl6MTIzNA==\n-----END MASKURA HYBRID PUBLIC KEY-----";

    fn base(extra: &str) -> String {
        format!(
            r#"schema_version = 1
signer_id = "acme-prod"

[write]
[[write.steps]]
plugin = "pii-default:1.0.0"

[read]
explicit_passthrough = true
{extra}"#
        )
    }

    fn rule(workspace: &str, prefix: &str, key_id: &str) -> String {
        format!(
            r#"
[[encryption]]
bucket = "customer-data"
{workspace}prefix = "{prefix}"
plugin = "whole-object-encrypt:1.0.0"
key_id = "{key_id}"
public_key = """{PEM}"""
chunk_size = 1048576
"#
        )
    }

    #[test]
    fn absent_encryption_keeps_historical_canonical_form() {
        let file = PipelineFile::from_toml_str(&base("")).unwrap();
        assert!(file.encryption.is_empty());
        let rendered = file.to_toml_string().unwrap();
        assert!(!rendered.contains("encryption"));
        let reparsed = PipelineFile::from_toml_str(&rendered).unwrap();
        assert_eq!(file.revision().unwrap(), reparsed.revision().unwrap());
    }

    #[test]
    fn rules_parse_round_trip_and_change_revision() {
        let file = PipelineFile::from_toml_str(&base(&rule("", "exports/", "k1"))).unwrap();
        assert_eq!(file.encryption.len(), 1);
        let rendered = file.to_toml_string().unwrap();
        let reparsed = PipelineFile::from_toml_str(&rendered).unwrap();
        assert_eq!(file.encryption, reparsed.encryption);
        let without = PipelineFile::from_toml_str(&base("")).unwrap();
        assert_ne!(file.revision().unwrap(), without.revision().unwrap());
    }

    #[test]
    fn prefix_normalization_and_matching() {
        assert_eq!(normalize_encryption_prefix("exports"), "exports/");
        assert_eq!(normalize_encryption_prefix("exports/"), "exports/");
        assert_eq!(normalize_encryption_prefix(""), "");
        assert_eq!(normalize_encryption_prefix("/"), "");
        let file = PipelineFile::from_toml_str(&base(&rule("", "exports", "k1"))).unwrap();
        let selected = &file.encryption[0];
        assert!(selected.matches("ws", "customer-data", "exports"));
        assert!(selected.matches("ws", "customer-data", "exports/a.json"));
        assert!(!selected.matches("ws", "customer-data", "exports-old/a.json"));
        assert!(!selected.matches("ws", "other-bucket", "exports/a"));
        // The rule is global: every workspace matches.
        assert!(selected.matches("ws2", "customer-data", "exports/a"));
        let global = PipelineFile::from_toml_str(&base(&rule("", "", "k1"))).unwrap();
        assert!(global.encryption[0].matches("any", "customer-data", "anything"));
    }

    #[test]
    fn selection_is_longest_prefix_then_workspace_then_ambiguous() {
        let source = format!(
            "{}{}",
            rule("", "exports/", "bucket-wide"),
            rule("workspace = \"ws-1\"\n", "exports/secrets/", "deep"),
        );
        let file = PipelineFile::from_toml_str(&base(&source)).unwrap();
        let chosen = file
            .select_encryption("ws-1", "customer-data", "exports/secrets/s.csv")
            .unwrap()
            .unwrap();
        assert_eq!(chosen.key_id, "deep");
        let shallow = file
            .select_encryption("ws-1", "customer-data", "exports/other.csv")
            .unwrap()
            .unwrap();
        assert_eq!(shallow.key_id, "bucket-wide");
        let none = file
            .select_encryption("ws-1", "customer-data", "plain.csv")
            .unwrap();
        assert!(none.is_none());
        // Equal prefix length: exact workspace beats global.
        let tie = format!(
            "{}{}",
            rule("", "", "global"),
            rule("workspace = \"ws-2\"\n", "", "scoped"),
        );
        let file = PipelineFile::from_toml_str(&base(&tie)).unwrap();
        let chosen = file
            .select_encryption("ws-2", "customer-data", "k")
            .unwrap()
            .unwrap();
        assert_eq!(chosen.key_id, "scoped");
        let other = file
            .select_encryption("ws-9", "customer-data", "k")
            .unwrap()
            .unwrap();
        assert_eq!(other.key_id, "global");
        // Same-scope equal-prefix rules are duplicates (rejected at validate).
        let duplicate = format!("{}{}", rule("", "", "first"), rule("", "", "second"),);
        let error = PipelineFile::from_toml_str(&base(&duplicate)).unwrap_err();
        assert!(error.to_string().contains("duplicate encryption rule"));
    }

    #[test]
    fn validation_matrix_fails_closed() {
        for (label, source) in [
            (
                "unpinned plugin",
                rule("", "exports/", "k1")
                    .replace("whole-object-encrypt:1.0.0", "whole-object-encrypt"),
            ),
            (
                "chunk too small",
                rule("", "exports/", "k1").replace("1048576", "4096"),
            ),
            (
                "chunk too large",
                rule("", "exports/", "k1").replace("1048576", "8388608"),
            ),
            ("bad prefix", rule("", "/leading", "k1")),
            (
                "bad bucket",
                rule("", "exports/", "k1").replace("customer-data", "two/slash"),
            ),
            ("empty key id", rule("", "exports/", "")),
            (
                "bad PEM",
                rule("", "exports/", "k1").replace(PEM, "not-a-pem"),
            ),
        ] {
            let error = PipelineFile::from_toml_str(&base(&source)).unwrap_err_or_report(label);
            let _ = error;
        }
        // key_id over 128 bytes.
        let long = "x".repeat(129);
        let source = rule("", "exports/", &long);
        assert!(PipelineFile::from_toml_str(&base(&source)).is_err());
        // control character key id.
        let control = rule("", "exports/", "bad\nid");
        assert!(PipelineFile::from_toml_str(&base(&control)).is_err());
    }

    trait UnwrapOrReport {
        fn unwrap_err_or_report(self, label: &str) -> ConfigError;
    }
    impl UnwrapOrReport for Result<PipelineFile, ConfigError> {
        fn unwrap_err_or_report(self, label: &str) -> ConfigError {
            match self {
                Err(error) => error,
                Ok(_) => panic!("{label}: expected validation failure"),
            }
        }
    }

    #[test]
    fn unknown_fields_and_toml_shape_are_rejected() {
        let source = rule("", "exports/", "k1") + "extra = true\n";
        assert!(PipelineFile::from_toml_str(&base(&source)).is_err());
    }

    #[test]
    fn canonical_config_json_is_sorted_and_trimmed() {
        let mut file = PipelineFile::from_toml_str(&base(&rule("", "exports/", "k1"))).unwrap();
        let canonical = file.encryption[0].canonical_config_json().unwrap();
        assert_eq!(
            canonical,
            serde_json::json!({
                "chunk_size": 1048576u64,
                "key_id": "k1",
                "public_key": PEM,
            })
            .to_string()
        );
        // Whitespace-padded PEM yields the identical canonical JSON.
        file.encryption[0].public_key = format!("  \n{PEM}\n  ");
        assert_eq!(
            file.encryption[0].canonical_config_json().unwrap(),
            canonical
        );
        // Effective chunk size fills the default.
        file.encryption[0].chunk_size = None;
        let with_default = file.encryption[0].canonical_config_json().unwrap();
        assert!(
            with_default.contains(&format!("\"chunk_size\":{}", DEFAULT_ENCRYPTION_CHUNK_SIZE))
        );
    }

    #[test]
    fn identity_binds_encryption_rules() {
        let identity = format!(
            r#"
[identity]
version = 1

[[identity.components]]
plugin = "pii-default:1.0.0"
sha256 = "{}"

[[identity.components]]
plugin = "whole-object-encrypt:1.0.0"
sha256 = "{}"
config_hash = "{}"
"#,
            "b".repeat(64),
            "c".repeat(64),
            config_hash_of(
                &PipelineFile::from_toml_str(&base(&rule("", "exports/", "k1")))
                    .unwrap()
                    .encryption[0]
                    .canonical_config_json()
                    .unwrap()
            )
        );
        let file =
            PipelineFile::from_toml_str(&(base(&rule("", "exports/", "k1")) + &identity)).unwrap();
        file.validate().unwrap();

        // Encryption plugin missing from identity fails.
        let stripped = format!(
            r#"
[identity]
version = 1

[[identity.components]]
plugin = "pii-default:1.0.0"
sha256 = "{}"
"#,
            "b".repeat(64)
        );
        let error = PipelineFile::from_toml_str(&(base(&rule("", "exports/", "k1")) + &stripped))
            .unwrap_err();
        assert!(error.to_string().contains("no identity entry"), "{error}");

        // Wrong config hash fails.
        let wrong_hash = identity.replace(
            &config_hash_of(
                &PipelineFile::from_toml_str(&base(&rule("", "exports/", "k1")))
                    .unwrap()
                    .encryption[0]
                    .canonical_config_json()
                    .unwrap(),
            ),
            &"f".repeat(64),
        );
        let parsed =
            PipelineFile::from_toml_str(&(base(&rule("", "exports/", "k1")) + &wrong_hash))
                .unwrap_err();
        assert!(
            parsed.to_string().contains("identity config_hash"),
            "{parsed}"
        );
    }
}
