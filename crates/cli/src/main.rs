use anyhow::{Context, bail};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use maskura_customer_config::{
    Config as GatewayConfig, EnvAlias, aliases as customer_env, resolve as resolve_customer_env,
};
use reqwest::Url;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

mod hybrid;
mod policy;

const DEFAULT_GATEWAY: &str = "http://localhost:9000";
const HOSTED_WORKSPACE_ID_ENV: EnvAlias = EnvAlias::new("MASKURA_WORKSPACE_ID");
const HOSTED_ACCESS_TOKEN_ENV: EnvAlias = EnvAlias::new("MASKURA_ACCESS_TOKEN");

/// Map a destination key's file extension to the streaming Content-Type the
/// gateway needs to select a format. Falls back to `text/plain` (raw text),
/// which the pipeline treats as an opaque passthrough.
fn content_type_for_key(key: &str) -> &'static str {
    let ext = std::path::Path::new(key)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    match ext.as_deref() {
        Some("jsonl") | Some("ndjson") | Some("jsonlines") => "application/x-ndjson",
        Some("json") => "application/json",
        Some("csv") => "text/csv",
        Some("tsv") => "text/tab-separated-values",
        _ => "text/plain",
    }
}

#[derive(Parser)]
#[command(
    name = "maskura",
    about = "CLI for Maskura, a pluggable processing gateway for S3-compatible storage",
    version
)]
struct Cli {
    #[arg(short = 'e', long)]
    gateway: Option<String>,

    #[command(subcommand)]
    command: Command,

    #[arg(skip)]
    customer_env: CustomerEnv,

    #[arg(skip)]
    program: Program,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Program;

impl Program {
    fn current() -> Self {
        Self
    }

    fn name(self) -> &'static str {
        "maskura"
    }
}

#[derive(Subcommand)]
enum Command {
    /// Log in with a Maskura API key (uses the existing shared config path)
    Login {
        #[arg(short, long)]
        access_key: Option<String>,
        #[arg(short = 's', long)]
        secret_key: Option<String>,
        /// Bucket name for subsequent commands
        #[arg(short, long)]
        bucket: Option<String>,
    },

    /// Remove saved credentials
    Logout,

    /// Show current user info
    Whoami,

    /// Manage API keys
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },

    /// Manage backend storage configuration
    Backend {
        #[command(subcommand)]
        cmd: BackendCmd,
    },

    /// Manage Wasm filter plugins
    Plugin {
        #[command(subcommand)]
        cmd: PluginCmd,
    },

    /// Manage hosted filter pipelines as a workspace owner. Authenticates with a
    /// Supabase access token (`MASKURA_ACCESS_TOKEN` / `--token`) - never a
    /// Maskura data-plane API key.
    Hosted {
        /// Workspace ID (UUID)
        #[arg(long)]
        workspace: Option<String>,
        /// Supabase access token (JWT)
        #[arg(long)]
        token: Option<String>,
        #[command(subcommand)]
        cmd: HostedCmd,
    },

    /// Upload a file through Maskura (runs it through the plugin pipeline)
    Put {
        /// Source file to upload
        file: PathBuf,
        /// Destination key (e.g. ingest/data.jsonl)
        key: String,
        /// Bucket name
        #[arg(short, long)]
        bucket: Option<String>,
    },

    /// Download an object through Maskura
    Get {
        /// Object key to retrieve
        key: String,
        /// Bucket name
        #[arg(short, long)]
        bucket: Option<String>,
        /// Decrypt hybrid envelopes with this client-held private-key PEM
        #[arg(long, value_name = "PRIVATE_KEY_PEM")]
        decrypt: Option<PathBuf>,
    },

    /// List objects in the store
    List,

    /// Check gateway health
    Health,

    /// Validate gateway configuration without starting the gateway
    Config {
        /// Check the resolved configuration and exit
        #[arg(long)]
        check: bool,
        /// Explicit TOML path; otherwise uses MASKURA_CONFIG or ./maskura.toml
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },

    /// Local development environment
    Local {
        #[command(subcommand)]
        cmd: LocalCmd,
    },

    /// End-to-end filter test (uploads a fixture and verifies redaction)
    Test {
        #[command(subcommand)]
        cmd: TestCmd,
    },

    /// Sign, verify, and inspect signed TOML pipeline configuration files
    Pipelines {
        #[command(subcommand)]
        cmd: PipelinesCmd,
    },

    /// Verify policy-approval evidence against your local trust store
    /// (customer-verifiable approval history — not execution attestation)
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Create a new API key
    Create {
        #[arg(short, long)]
        label: Option<String>,
        /// Expiry: never, 30d, 90d, 1y
        #[arg(short, long, default_value = "never")]
        expiry: String,
        /// Generate and attach a hybrid encryption key to the new API key
        #[arg(long)]
        generate_encryption_key: bool,
        /// Private-key destination (defaults to maskura-private-key.pem)
        #[arg(long, value_name = "PATH", requires = "generate_encryption_key")]
        private_key_out: Option<PathBuf>,
    },

    /// List all API keys
    List,

    /// Revoke an API key
    Revoke { key_id: String },
}

#[derive(Subcommand)]
enum BackendCmd {
    /// Show current backend configuration
    Get,

    /// Configure AWS S3 backend (IAM Role)
    SetAws {
        /// IAM Role ARN (from Step 1 of AWS setup)
        #[arg(long)]
        role_arn: String,
        /// AWS region for the role's S3 access
        #[arg(long, default_value = "us-east-1")]
        region: String,
        /// External ID to assert when assuming the role (confused-deputy protection)
        #[arg(long)]
        external_id: Option<String>,
    },

    /// Configure Cloudflare R2 backend
    SetR2 {
        /// R2 endpoint URL
        #[arg(long)]
        endpoint: String,
        /// R2 API token
        #[arg(long)]
        token: String,
    },

    /// Configure Backblaze B2 backend
    SetB2 {
        /// B2 S3 endpoint
        #[arg(long)]
        endpoint: String,
        /// B2 Key ID
        #[arg(long)]
        key_id: String,
        /// B2 Application Key
        #[arg(long)]
        app_key: String,
    },

    /// Configure MinIO backend
    SetMinio {
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        access_key: String,
        #[arg(long)]
        secret_key: String,
    },

    /// Generate a presigned URL for your bucket (requires AWS CLI)
    Presign {
        /// Bucket name
        #[arg(short, long)]
        bucket: String,
        /// Object key
        key: String,
        /// Expiry in seconds (default 7 days)
        #[arg(short, long, default_value = "604800")]
        expires: u64,
    },
}

#[derive(Subcommand)]
enum PluginCmd {
    /// List installed plugins in pipeline order
    List,

    /// Upload a Wasm filter component
    Upload {
        /// Path to a .wasm component (e.g. target/components/*.component.wasm)
        file: PathBuf,
    },

    /// Enable a plugin (adds it to the pipeline)
    Enable { id: String },

    /// Disable a plugin (removes it from the pipeline)
    Disable { id: String },

    /// Delete a plugin from the registry
    Delete { id: String },

    /// Reorder the plugin pipeline (list all plugin ids in desired order)
    Reorder { ids: Vec<String> },
}

#[derive(Subcommand)]
enum HostedCmd {
    /// List the workspace plugin catalog (built-ins and custom, with versions
    /// and capability grants)
    Catalog,

    /// Stage a raw Wasm component into the private quarantine artifact store
    /// (content-addressed; no relational records are created)
    Stage {
        /// Path to a .wasm component
        file: PathBuf,
    },

    /// Stage a component and register a custom plugin version with a
    /// validation run (upload -> validate)
    Upload {
        /// Path to a .wasm component
        file: PathBuf,
        /// Unique plugin slug, e.g. `my-redactor`
        #[arg(long)]
        slug: String,
        /// Human-readable display name
        #[arg(long)]
        display_name: String,
        /// Human-readable version label, e.g. `1.0.0`
        #[arg(long)]
        version: String,
        /// WIT world implemented by the component
        #[arg(long, default_value = "maskura:plugin/transformer@0.1.0")]
        world: String,
        /// WIT version label
        #[arg(long, default_value = "0.1.0")]
        wit_version: String,
        /// Optional description
        #[arg(long)]
        description: Option<String>,
        /// Requested capability, repeatable (e.g. `stable_fields`)
        #[arg(long = "capability")]
        capability: Vec<String>,
        /// Path to a JSON config schema
        #[arg(long)]
        config_schema: Option<PathBuf>,
    },

    /// Poll the validation status of a plugin version
    Validation { version_id: String },

    /// Grant a capability to an installed plugin version
    Grant {
        /// Installation ID from the catalog
        #[arg(long)]
        installation_id: String,
        /// Capability name (e.g. `stable_fields`)
        #[arg(long)]
        capability: String,
        /// Plugin version ID being granted
        #[arg(long)]
        version_id: String,
    },

    /// Revoke a capability from an installed plugin version
    Revoke {
        #[arg(long)]
        installation_id: String,
        #[arg(long)]
        capability: String,
        #[arg(long)]
        version_id: String,
    },

    /// List, create, edit, publish, or roll back pipelines
    Pipelines {
        #[command(subcommand)]
        cmd: HostedPipelineCmd,
    },

    /// List pipeline assignments and bucket scopes
    Assignments,

    /// Set the workspace default pipeline for a direction
    AssignDefault {
        /// `write` or `read`
        direction: String,
        /// Pipeline ID
        #[arg(long)]
        pipeline_id: String,
    },

    /// Assign a pipeline to an exact logical bucket for a direction
    AssignBucket {
        /// `write` or `read`
        direction: String,
        /// Exact logical bucket name
        bucket: String,
        /// Pipeline ID
        #[arg(long)]
        pipeline_id: String,
    },

    /// Remove an exact bucket assignment (restores default inheritance)
    UnassignBucket {
        /// `write` or `read`
        direction: String,
        /// Exact logical bucket name
        bucket: String,
    },

    /// Show the workspace filter audit trail
    Audit {
        /// Maximum events to return (default 100, max 500)
        #[arg(long)]
        limit: Option<u64>,
    },
}

#[derive(Subcommand)]
enum HostedPipelineCmd {
    /// List pipelines with their published revisions
    List,

    /// Create a pipeline with an empty draft revision
    Create {
        /// `write` or `read`
        direction: String,
        /// Pipeline name
        name: String,
    },

    /// Replace the draft steps of a pipeline
    Draft {
        /// Pipeline ID
        pipeline_id: String,
        /// Explicitly publish an empty (pass-through) chain; false requires
        /// at least one step
        #[arg(long, default_value_t = false)]
        passthrough: bool,
        /// Step as `installation_id:version_id[:config.json]`, repeatable, in
        /// execution order
        #[arg(long = "step")]
        steps: Vec<String>,
    },

    /// Publish the current draft revision
    Publish { pipeline_id: String },

    /// Roll back to a prior published revision
    Rollback {
        /// Pipeline ID
        pipeline_id: String,
        /// Published revision ID to restore
        revision_id: String,
    },
}

#[derive(Subcommand)]
enum LocalCmd {
    /// Start local dev environment (Docker)
    Init,
    /// Stop local dev environment
    Down,
}

#[derive(Subcommand)]
enum TestCmd {
    /// Upload PII fixture and verify redaction
    Upload,
}

#[derive(Subcommand)]
enum PipelinesCmd {
    /// Generate a new Ed25519 signing key
    InitKey {
        /// Output path for the hex-encoded secret key
        #[arg(long)]
        out: PathBuf,
    },

    /// Sign a pipeline configuration file
    Sign {
        /// Hex-encoded Ed25519 signing key (from `init-key`)
        #[arg(long)]
        key: PathBuf,
        /// Write the signed TOML here instead of signing in place
        #[arg(long)]
        output: Option<PathBuf>,
        /// Pipeline TOML to sign
        file: PathBuf,
    },

    /// Verify a signed pipeline configuration file
    Verify {
        /// Trust roots as `signer_id=hex-public-key[;...]`
        #[arg(long, value_name = "ROOTS")]
        trust_roots: String,
        /// Pipeline TOML to verify
        file: PathBuf,
    },

    /// Parse, validate, and describe a pipeline configuration file
    Check {
        /// Optionally verify against `signer_id=hex-public-key[;...]`
        #[arg(long, value_name = "ROOTS")]
        trust_roots: Option<String>,
        /// Pipeline TOML to inspect
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Manage the local policy trust store (trust-root pins)
    Trust {
        #[command(subcommand)]
        cmd: PolicyTrustCmd,
    },

    /// Verify an EvidenceBundle export (kind "evidence" or "chain")
    Verify {
        /// EvidenceBundle JSON file obtained through your own channel
        file: PathBuf,
        /// Trust store directory (default: ~/.config/maskura/policy or
        /// MASKURA_POLICY_TRUST_DIR)
        #[arg(long, value_name = "DIR")]
        trust_dir: Option<PathBuf>,
        /// Evaluate validity at this instant (unix seconds or RFC3339 UTC);
        /// default is now with the ±60s skew convention
        #[arg(long, value_name = "TIME")]
        at: Option<String>,
        /// Emit the machine-readable verification report
        #[arg(long)]
        json: bool,
    },

    /// List retained checkpoints and flag gaps
    Checkpoints {
        /// Workspace to list (default: all)
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long, value_name = "DIR")]
        trust_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum PolicyTrustCmd {
    /// Import your own EvidenceBundle: verifies its self-consistency and
    /// approval proof, then auto-establishes the root pin on first import
    Import {
        /// EvidenceBundle JSON file (customer-controlled input)
        file: PathBuf,
        #[arg(long, value_name = "DIR")]
        trust_dir: Option<PathBuf>,
        /// Replace an existing pin with a different root fingerprint
        /// (explicit acceptance of a recorded discontinuity)
        #[arg(long)]
        force: bool,
        /// Confirm --force non-interactively
        #[arg(long)]
        yes: bool,
    },

    /// Pin a trust-root fingerprint manually (documented strict path)
    Add {
        /// Trust-root fingerprint (64 lowercase hex)
        fingerprint: String,
        /// Workspace ID
        #[arg(long)]
        workspace: String,
        /// Optional COSE trust bundle (JSON) to snapshot; must digest to the
        /// fingerprint
        #[arg(long, value_name = "FILE")]
        bundle: Option<PathBuf>,
        #[arg(long, value_name = "DIR")]
        trust_dir: Option<PathBuf>,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        yes: bool,
    },

    /// Show locally pinned trust roots
    Show {
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long, value_name = "DIR")]
        trust_dir: Option<PathBuf>,
    },

    /// Download a served trust bundle to compare or refresh one already
    /// matching a local pin. A server-fetched bundle never establishes a pin.
    Fetch {
        #[arg(long)]
        workspace: Option<String>,
        /// Bundle URL (default: the gateway trust endpoint)
        #[arg(long)]
        url: Option<String>,
        #[arg(long, value_name = "DIR")]
        trust_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct Config {
    access_key: Option<String>,
    secret_key: Option<String>,
    gateway: Option<String>,
    bucket: Option<String>,
}

#[derive(Debug, Default)]
struct CustomerEnv {
    gateway: Option<String>,
    access_key: Option<String>,
    secret_key: Option<String>,
    workspace_id: Option<String>,
    access_token: Option<String>,
}

impl CustomerEnv {
    fn from_process() -> anyhow::Result<Self> {
        Ok(Self {
            gateway: resolve_customer_env(customer_env::GATEWAY_URL)?,
            access_key: resolve_customer_env(customer_env::ACCESS_KEY)?,
            secret_key: resolve_customer_env(customer_env::SECRET_KEY)?,
            workspace_id: resolve_customer_env(HOSTED_WORKSPACE_ID_ENV)?,
            access_token: resolve_customer_env(HOSTED_ACCESS_TOKEN_ENV)?,
        })
    }
}

impl Cli {
    fn parse_for_program() -> Self {
        let program = Program::current();
        let matches = Self::command().name(program.name()).get_matches();
        let mut cli = Self::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());
        cli.program = program;
        cli
    }

    fn requested_gateway(&self) -> &str {
        self.gateway
            .as_deref()
            .or(self.customer_env.gateway.as_deref())
            .unwrap_or(DEFAULT_GATEWAY)
    }
}

impl Config {
    fn path() -> PathBuf {
        config_dir().join("config.json")
    }

    fn load() -> Self {
        std::fs::read_to_string(Self::path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save(&self) -> anyhow::Result<()> {
        let path = Self::path();
        let dir = path.parent().unwrap();
        std::fs::create_dir_all(dir)?;
        std::fs::write(&path, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }
}

fn config_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("maskura")
}

/// Generate a root access key + secret in the `maskura_`/`maskura_secret_`
/// namespace for a `local init` appliance.
fn random_root_credential() -> (String, String) {
    use rand::RngCore as _;
    let mut access = [0u8; 16];
    let mut secret = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut access);
    rand::rngs::OsRng.fill_bytes(&mut secret);
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    (format!("maskura_{}", hex(&access)), format!("maskura_secret_{}", hex(&secret)))
}

struct Client {
    gateway: String,
    access_key: String,
    secret_key: String,
    bucket: Option<String>,
    http: reqwest::Client,
}

impl Client {
    fn new(cli: &Cli, config: &Config) -> anyhow::Result<Self> {
        let access_key = config
            .access_key
            .clone()
            .or_else(|| cli.customer_env.access_key.clone());
        let secret_key = config
            .secret_key
            .clone()
            .or_else(|| cli.customer_env.secret_key.clone());
        let gateway = config
            .gateway
            .as_deref()
            .unwrap_or_else(|| cli.requested_gateway())
            .trim_end_matches('/')
            .to_string();
        let bucket = config.bucket.clone();
        Ok(Self {
            gateway,
            access_key: access_key.unwrap_or_default(),
            secret_key: secret_key.unwrap_or_default(),
            bucket,
            http: reqwest::Client::builder()
                .user_agent(format!(
                    "{}/{}",
                    cli.program.name(),
                    env!("CARGO_PKG_VERSION")
                ))
                .build()?,
        })
    }

    fn bucket(&self, _cli: &Cli, cmd_bucket: Option<&str>) -> String {
        cmd_bucket
            .or(self.bucket.as_deref())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "default".to_string())
    }

    fn auth_headers(&self) -> anyhow::Result<HeaderMap> {
        let mut h = HeaderMap::new();
        h.insert(
            "x-maskura-access-key",
            HeaderValue::from_str(&self.access_key)?,
        );
        h.insert(
            "x-maskura-secret-key",
            HeaderValue::from_str(&self.secret_key)?,
        );
        Ok(h)
    }

    fn json_headers(&self) -> anyhow::Result<HeaderMap> {
        let mut h = self.auth_headers()?;
        h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(h)
    }

    async fn api_get<T: for<'de> Deserialize<'de>>(&self, path: &str) -> anyhow::Result<T> {
        let resp = self
            .http
            .get(format!("{}{}", self.gateway, path))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            bail!("GET {}: {} — {}", path, status, body);
        }
        serde_json::from_str(&body).with_context(|| format!("parse GET {}: {}", path, body))
    }

    async fn api_post<T: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &T,
    ) -> anyhow::Result<R> {
        let resp = self
            .http
            .post(format!("{}{}", self.gateway, path))
            .headers(self.json_headers()?)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            bail!("POST {}: {} — {}", path, status, text);
        }
        serde_json::from_str(&text).with_context(|| format!("parse POST {}: {}", path, text))
    }

    async fn api_put<T: Serialize>(&self, path: &str, body: &T) -> anyhow::Result<()> {
        let resp = self
            .http
            .put(format!("{}{}", self.gateway, path))
            .headers(self.json_headers()?)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await?;
            bail!("PUT {}: {} — {}", path, status, text);
        }
        Ok(())
    }

    async fn api_delete(&self, path: &str, body: &serde_json::Value) -> anyhow::Result<()> {
        let resp = self
            .http
            .delete(format!("{}{}", self.gateway, path))
            .headers(self.json_headers()?)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await?;
            bail!("DELETE {}: {} — {}", path, status, text);
        }
        Ok(())
    }

    /// POST a raw byte body (used for Wasm plugin uploads); `name` is sent
    /// as the `x-maskura-plugin-name` header.
    async fn api_post_raw<R: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        name: &str,
        bytes: &[u8],
    ) -> anyhow::Result<R> {
        let mut headers = self.auth_headers()?;
        headers.insert(
            "x-maskura-plugin-name",
            HeaderValue::from_str(name).context("invalid plugin name")?,
        );
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/wasm"));
        let resp = self
            .http
            .post(format!("{}{}", self.gateway, path))
            .headers(headers)
            .body(bytes.to_vec())
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            bail!("POST {}: {} — {}", path, status, text);
        }
        serde_json::from_str(&text).with_context(|| format!("parse POST {}: {}", path, text))
    }

    async fn s3_put(&self, bucket: &str, key: &str, data: Vec<u8>) -> anyhow::Result<()> {
        let mut headers = self.auth_headers()?;
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static(content_type_for_key(key)),
        );
        let resp = self
            .http
            .put(format!("{}/{}/{}", self.gateway, bucket, key))
            .headers(headers)
            .body(data)
            .send()
            .await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            let body = resp.text().await?;
            bail!("S3 PUT failed: {}", body);
        }
    }

    async fn s3_get(&self, bucket: &str, key: &str) -> anyhow::Result<Vec<u8>> {
        let resp = self
            .http
            .get(format!("{}/{}/{}", self.gateway, bucket, key))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        if resp.status().is_success() {
            Ok(resp.bytes().await?.to_vec())
        } else {
            let body = resp.text().await?;
            bail!("S3 GET failed: {}", body);
        }
    }

    /// Returns an un-consumed streaming GET response for the decrypt path.
    async fn s3_get_stream(&self, bucket: &str, key: &str) -> anyhow::Result<reqwest::Response> {
        let resp = self
            .http
            .get(format!("{}/{}/{}", self.gateway, bucket, key))
            .headers(self.auth_headers()?)
            .send()
            .await?;
        if resp.status().is_success() {
            Ok(resp)
        } else {
            let body = resp.text().await?;
            bail!("S3 GET failed: {}", body);
        }
    }

    /// Streams the object body straight from disk; the CLI never buffers a
    /// whole file in memory for uploads.
    async fn s3_put_stream(
        &self,
        bucket: &str,
        key: &str,
        file: tokio::fs::File,
    ) -> anyhow::Result<()> {
        use tokio_util::io::ReaderStream;
        let mut headers = self.auth_headers()?;
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static(content_type_for_key(key)),
        );
        let stream = ReaderStream::with_capacity(file, 128 * 1024);
        let resp = self
            .http
            .put(format!("{}/{}/{}", self.gateway, bucket, key))
            .headers(headers)
            .body(reqwest::Body::wrap_stream(stream))
            .send()
            .await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            let body = resp.text().await?;
            bail!("S3 PUT failed: {}", body);
        }
    }
}

/// An owner-only temporary file for decrypted plaintext. Nothing is published
/// until the full envelope verifies; every failure path deletes the file.
struct TempPlain {
    path: std::path::PathBuf,
    file: Option<std::fs::File>,
}

impl std::fmt::Debug for TempPlain {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TempPlain")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl TempPlain {
    #[cfg(test)]
    fn read_staged(&mut self) -> anyhow::Result<Vec<u8>> {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let file = self.file.as_mut().expect("staged file");
        file.seek(SeekFrom::Start(0))?;
        let mut buffer = Vec::new();
        file.read_to_end(&mut buffer)?;
        Ok(buffer)
    }
}

impl TempPlain {
    fn create() -> anyhow::Result<Self> {
        let base = std::env::temp_dir();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        let mut last = None;
        for attempt in 0..4u32 {
            let path = base.join(format!(
                "maskura-decrypt-{}-{}-{attempt}.tmp",
                std::process::id(),
                stamp
            ));
            let mut options = std::fs::OpenOptions::new();
            options.write(true).read(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(file) => return Ok(Self { path, file: Some(file) }),
                Err(error) => last = Some(error),
            }
        }
        Err(anyhow::Error::new(last.expect("at least one attempt")))
            .context("cannot create a private temporary file")
    }

    fn write(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        use std::io::Write as _;
        if bytes.is_empty() {
            return Ok(());
        }
        self.file
            .as_mut()
            .expect("temp file open until publish")
            .write_all(bytes)
            .map_err(|error| {
                self.cleanup();
                anyhow::Error::new(error).context("cannot stage decrypted plaintext")
            })
    }

    /// Only called after full verification: flushes, rewinds, copies to
    /// stdout, and removes the staged file.
    fn publish_to_stdout(mut self) -> anyhow::Result<()> {
        use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
        let mut file = self
            .file
            .take()
            .expect("temp file open until publish");
        file.flush()?;
        file.seek(SeekFrom::Start(0))?;
        let mut stdout = std::io::stdout().lock();
        let mut buffer = vec![0u8; 128 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            stdout.write_all(&buffer[..read])?;
        }
        stdout.flush()?;
        self.cleanup();
        Ok(())
    }

    fn cleanup(&mut self) {
        self.file.take();
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for TempPlain {
    fn drop(&mut self) {
        self.file.take();
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Decrypt a whole-object envelope while streaming: frames are written to an
/// owner-only temporary file, the final frame must verify, and only then is
/// the plaintext published. No failure path leaves plaintext behind.
async fn decrypt_object_stream<S, E>(
    stream: S,
    head: Vec<u8>,
    private_pem: &str,
) -> anyhow::Result<TempPlain>
where
    S: futures_util::Stream<Item = Result<bytes::Bytes, E>> + Unpin,
    E: std::error::Error + Send + Sync + 'static,
{
    use futures_util::TryStreamExt as _;
    use maskura_object_crypto::HybridPrivateKey;
    use maskura_object_crypto::envelope::Decryptor;

    let private = HybridPrivateKey::parse_pem(private_pem.trim())
        .map_err(|error| anyhow::anyhow!("cannot load the whole-object private key: {error}"))?;
    let mut decryptor = Decryptor::new(private);
    let mut temp = TempPlain::create()?;
    let result: anyhow::Result<()> = async {
        let first = decryptor
            .push(&head)
            .map_err(|error| anyhow::anyhow!("envelope rejected: {error}"))?;
        temp.write(&first)?;
        let mut stream = stream;
        while let Some(chunk) = stream
            .try_next()
            .await
            .map_err(|error| anyhow::anyhow!(error).context("download failed"))?
        {
            let plain = decryptor
                .push(&chunk)
                .map_err(|error| anyhow::anyhow!("envelope rejected: {error}"))?;
            temp.write(&plain)?;
        }
        decryptor
            .finish()
            .map_err(|error| anyhow::anyhow!("envelope incomplete or tampered: {error}"))?;
        Ok(())
    }
    .await;
    if let Err(error) = result {
        temp.cleanup();
        return Err(error);
    }
    Ok(temp)
}

/// Hosted (SaaS control plane) client. Authenticates exclusively with a
/// Supabase access token; a data-plane API key is never accepted here.
struct HostedApi {
    gateway: Url,
    workspace: String,
    token: String,
    http: reqwest::Client,
}

#[derive(Debug)]
struct HostedHttpError {
    method: &'static str,
    url: Url,
    status: reqwest::StatusCode,
    body: String,
}

impl fmt::Display for HostedHttpError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.status == reqwest::StatusCode::CONFLICT {
            write!(
                formatter,
                "stale hosted state: {} {} returned {}: {}",
                self.method, self.url, self.status, self.body
            )
        } else {
            write!(
                formatter,
                "{} {} returned {}: {}",
                self.method, self.url, self.status, self.body
            )
        }
    }
}

impl std::error::Error for HostedHttpError {}

#[derive(Deserialize)]
struct HostedCatalog {
    plugins: Vec<HostedCatalogEntry>,
}

#[derive(Deserialize)]
struct HostedCatalogEntry {
    plugin: HostedCatalogPlugin,
    installation: HostedInstallation,
    versions: Vec<HostedCatalogVersion>,
}

#[derive(Deserialize)]
struct HostedCatalogPlugin {
    id: String,
    display_name: String,
    lifecycle_state: String,
}

#[derive(Deserialize)]
struct HostedInstallation {
    id: String,
}

#[derive(Deserialize)]
struct HostedCatalogVersion {
    version_label: String,
    artifact_digest: String,
    lifecycle_state: String,
    wit_world: String,
}

#[derive(Deserialize)]
struct HostedValidationStatus {
    version: HostedValidationVersion,
    runs: Vec<HostedValidationRun>,
}

#[derive(Deserialize)]
struct HostedValidationVersion {
    version_label: String,
    wit_world: String,
}

#[derive(Deserialize)]
struct HostedValidationRun {
    id: String,
    state: String,
    diagnostic_code: Option<String>,
    diagnostic_message: Option<String>,
}

#[derive(Deserialize)]
struct HostedPipelines {
    pipelines: Vec<HostedPipeline>,
}

#[derive(Deserialize)]
struct HostedPipeline {
    id: String,
    direction: String,
    name: String,
    active_revision_id: Option<String>,
    draft_revision: Option<HostedDraftRevision>,
    published_revisions: Vec<HostedPublishedRevision>,
}

#[derive(Deserialize)]
struct HostedDraftRevision {
    id: String,
}

#[derive(Deserialize)]
struct HostedPublishedRevision {
    revision_no: u64,
    published_at: Option<String>,
    explicit_passthrough: bool,
}

#[derive(Deserialize)]
struct HostedAssignments {
    assignments: Vec<HostedAssignment>,
    bucket_scopes: Vec<HostedBucketScope>,
}

#[derive(Deserialize)]
struct HostedAssignment {
    direction: String,
    pipeline_id: String,
    bucket_scope_id: Option<String>,
    lock_version: i64,
}

#[derive(Deserialize)]
struct HostedBucketScope {
    id: String,
    bucket_name: String,
}

#[derive(Serialize)]
struct SetAssignmentBody<'a> {
    pipeline_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    lock_version: Option<i64>,
}

#[derive(Deserialize)]
struct HostedAudit {
    events: Vec<HostedAuditEvent>,
}

#[derive(Deserialize)]
struct HostedAuditEvent {
    created_at: String,
    event_type: String,
    actor_user_id: String,
}

impl HostedApi {
    fn new(gateway: &str, workspace: &str, token: &str) -> anyhow::Result<Self> {
        let gateway = Url::parse(gateway).context("invalid hosted gateway URL")?;
        if gateway.cannot_be_a_base() {
            bail!("hosted gateway URL cannot be used as a base URL");
        }
        let loopback_http = gateway.scheme() == "http"
            && gateway.host_str().is_some_and(|host| {
                host.eq_ignore_ascii_case("localhost")
                    || host
                        .parse::<IpAddr>()
                        .is_ok_and(|address| address.is_loopback())
            });
        if gateway.scheme() != "https" && !loopback_http {
            bail!("refusing to send a hosted bearer token to non-HTTPS, non-loopback gateway");
        }
        Ok(Self {
            gateway,
            workspace: workspace.to_string(),
            token: token.to_string(),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        })
    }

    fn request_error(
        method: &'static str,
        url: Url,
        status: reqwest::StatusCode,
        body: String,
    ) -> anyhow::Error {
        HostedHttpError {
            method,
            url,
            status,
            body,
        }
        .into()
    }

    fn path(&self, segments: &[&str]) -> anyhow::Result<Url> {
        let mut url = self.gateway.clone();
        url.set_query(None);
        url.set_fragment(None);
        let mut path = url
            .path_segments_mut()
            .map_err(|_| anyhow::anyhow!("hosted gateway URL cannot contain path segments"))?;
        path.pop_if_empty();
        path.extend(["dashboard", "api", "workspaces"]);
        path.push(&self.workspace);
        path.extend(segments.iter().copied());
        drop(path);
        Ok(url)
    }

    fn path_with_query(&self, segments: &[&str], query: &[(&str, String)]) -> anyhow::Result<Url> {
        let mut url = self.path(segments)?;
        if !query.is_empty() {
            url.query_pairs_mut()
                .extend_pairs(query.iter().map(|(key, value)| (*key, value.as_str())));
        }
        Ok(url)
    }

    fn auth_headers(&self) -> anyhow::Result<HeaderMap> {
        let mut h = HeaderMap::new();
        h.insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {}", self.token))?,
        );
        Ok(h)
    }

    fn json_headers(&self) -> anyhow::Result<HeaderMap> {
        let mut h = self.auth_headers()?;
        h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(h)
    }

    async fn get<T: for<'de> Deserialize<'de>>(&self, segments: &[&str]) -> anyhow::Result<T> {
        self.get_with_query(segments, &[]).await
    }

    async fn get_with_query<T: for<'de> Deserialize<'de>>(
        &self,
        segments: &[&str],
        query: &[(&str, String)],
    ) -> anyhow::Result<T> {
        let url = self.path_with_query(segments, query)?;
        let resp = self
            .http
            .get(url.clone())
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(Self::request_error("GET", url, status, body));
        }
        serde_json::from_str(&body).with_context(|| format!("parse GET {}: {}", url, body))
    }

    async fn post<T: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        segments: &[&str],
        body: &T,
    ) -> anyhow::Result<R> {
        let url = self.path(segments)?;
        let resp = self
            .http
            .post(url.clone())
            .headers(self.json_headers()?)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(Self::request_error("POST", url, status, text));
        }
        serde_json::from_str(&text).with_context(|| format!("parse POST {}: {}", url, text))
    }

    async fn put<T: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        segments: &[&str],
        body: &T,
    ) -> anyhow::Result<R> {
        let url = self.path(segments)?;
        let resp = self
            .http
            .put(url.clone())
            .headers(self.json_headers()?)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(Self::request_error("PUT", url, status, text));
        }
        serde_json::from_str(&text).with_context(|| format!("parse PUT {}: {}", url, text))
    }

    async fn put_unit<T: Serialize>(&self, segments: &[&str], body: &T) -> anyhow::Result<()> {
        let url = self.path(segments)?;
        let resp = self
            .http
            .put(url.clone())
            .headers(self.json_headers()?)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(Self::request_error("PUT", url, status, text));
        }
        Ok(())
    }

    async fn delete_unit<T: Serialize>(&self, segments: &[&str], body: &T) -> anyhow::Result<()> {
        let url = self.path(segments)?;
        let resp = self
            .http
            .delete(url.clone())
            .headers(self.json_headers()?)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(Self::request_error("DELETE", url, status, text));
        }
        Ok(())
    }

    /// Stage raw Wasm bytes into the private quarantine artifact store.
    async fn stage_artifact(&self, bytes: &[u8]) -> anyhow::Result<serde_json::Value> {
        let mut headers = self.auth_headers()?;
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/wasm"));
        let url = self.path(&["filter-artifacts"])?;
        let resp = self
            .http
            .post(self.path(&["filter-artifacts"])?)
            .headers(headers)
            .body(bytes.to_vec())
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(Self::request_error("POST", url, status, text));
        }
        serde_json::from_str(&text)
            .with_context(|| format!("parse POST filter-artifacts: {}", text))
    }

    async fn current_draft_revision_id(&self, pipeline_id: &str) -> anyhow::Result<String> {
        let value: HostedPipelines = self.get(&["filter-pipelines"]).await?;
        let pipeline = value
            .pipelines
            .into_iter()
            .find(|pipeline| pipeline.id == pipeline_id)
            .with_context(|| format!("pipeline {pipeline_id} was not found"))?;
        pipeline
            .draft_revision
            .map(|revision| revision.id)
            .with_context(|| {
                format!("pipeline {pipeline_id} has no current draft; hosted state may be stale")
            })
    }

    async fn current_assignment_lock_version(
        &self,
        direction: &str,
        bucket: Option<&str>,
    ) -> anyhow::Result<Option<i64>> {
        let value: HostedAssignments = self.get(&["filter-assignments"]).await?;
        let bucket_scope_id = match bucket {
            Some(bucket) => match value
                .bucket_scopes
                .iter()
                .find(|scope| scope.bucket_name == bucket)
            {
                Some(scope) => Some(scope.id.as_str()),
                None => return Ok(None),
            },
            None => None,
        };
        Ok(value
            .assignments
            .iter()
            .find(|assignment| {
                assignment.direction == direction
                    && match bucket {
                        Some(_) => assignment.bucket_scope_id.as_deref() == bucket_scope_id,
                        None => assignment.bucket_scope_id.is_none(),
                    }
            })
            .map(|assignment| assignment.lock_version))
    }
}

fn project_root() -> anyhow::Result<PathBuf> {
    let mut dir = std::env::current_dir()?;
    loop {
        if dir.join("Cargo.toml").exists() && dir.join("local").join("docker-compose.yml").exists()
        {
            return Ok(dir);
        }
        if !dir.pop() {
            bail!("Could not find project root (Cargo.toml + local/docker-compose.yml)");
        }
    }
}

#[cfg(unix)]
fn write_private_key(path: &std::path::Path, pem: &str) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("Cannot create private key at {}", path.display()))?;
    file.write_all(pem.as_bytes())
        .with_context(|| format!("Cannot write private key at {}", path.display()))
}

#[cfg(not(unix))]
fn write_private_key(_path: &std::path::Path, _pem: &str) -> anyhow::Result<()> {
    anyhow::bail!("secure private-key file creation is unsupported on this platform")
}

fn parse_expiry(expiry: &str) -> u64 {
    match expiry {
        "never" | "0" => 0,
        "30d" | "30" => 2592000,
        "90d" | "90" => 7776000,
        "1y" | "365" => 31536000,
        s => s.parse().unwrap_or(0),
    }
}

/// Parse a hosted draft step of the form
/// `installation_id:version_id[:config.json]`. Config is optional and only
/// validated against the component's declared schema by the server.
fn parse_draft_step(raw: &str) -> anyhow::Result<serde_json::Value> {
    let parts = raw.split(':').collect::<Vec<_>>();
    if parts.len() < 2 || parts.len() > 3 {
        bail!("invalid step {raw:?}; expected installation_id:version_id[:config.json]");
    }
    let config_json = match parts.get(2) {
        Some(path) if !path.is_empty() => {
            let raw_config = std::fs::read_to_string(path)
                .with_context(|| format!("Cannot read step config {}", path))?;
            let config: serde_json::Value = serde_json::from_str(&raw_config)
                .with_context(|| format!("Invalid JSON in step config {}", path))?;
            Some(config)
        }
        _ => None,
    };
    Ok(serde_json::json!({
        "installation_id": parts[0],
        "plugin_version_id": parts[1],
        "enabled": true,
        "config_json": config_json,
    }))
}

fn check_gateway_config(path: Option<&std::path::Path>) -> anyhow::Result<()> {
    let selected = path.map(PathBuf::from).or_else(|| {
        std::env::var("MASKURA_CONFIG")
            .ok()
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    });
    match selected {
        Some(path) => {
            GatewayConfig::resolve(Some(&path))?;
        }
        None => {
            let default = PathBuf::from("maskura.toml");
            if default.exists() {
                GatewayConfig::resolve(Some(&default))?;
            } else {
                GatewayConfig::resolve(None)?;
            }
        }
    }
    Ok(())
}

fn pipelines_init_key(out: &std::path::Path) -> anyhow::Result<()> {
    use ed25519_dalek::SigningKey;
    use rand::RngCore as _;

    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let encoded = hex::encode(signing_key.to_bytes());
    write_private_key(out, &format!("{encoded}\n"))?;
    println!("wrote Ed25519 signing key to {}", out.display());
    println!(
        "trust root entry: <signer_id>={}",
        hex::encode(signing_key.verifying_key().to_bytes())
    );
    Ok(())
}

fn pipelines_sign(
    key_path: &std::path::Path,
    output: Option<&std::path::Path>,
    file: &std::path::Path,
) -> anyhow::Result<()> {
    let signing_key = read_signing_key(key_path)?;
    let mut pipeline = maskura_pipeline_config::PipelineFile::from_file(file)
        .with_context(|| format!("invalid pipeline file {}", file.display()))?;
    pipeline
        .sign(&signing_key)
        .map_err(|error| anyhow::anyhow!("cannot sign pipeline file: {error}"))?;
    let rendered = pipeline
        .to_toml_string()
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let target = output.unwrap_or(file);
    write_pipeline_atomically(target, rendered.as_bytes(), output.is_none())?;
    let revision = pipeline
        .revision()
        .map_err(|error| anyhow::anyhow!("cannot compute pipeline revision: {error}"))?;
    println!(
        "signed {} (revision {})",
        target.display(),
        revision
    );
    Ok(())
}

fn pipelines_verify(trust_roots: String, file: &std::path::Path) -> anyhow::Result<()> {
    let pipeline = maskura_pipeline_config::PipelineFile::from_file(file)
        .with_context(|| format!("invalid pipeline file {}", file.display()))?;
    let roots = maskura_pipeline_config::parse_trust_roots(&trust_roots)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    pipeline
        .verify(&roots)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let revision = pipeline
        .revision()
        .map_err(|error| anyhow::anyhow!("cannot compute pipeline revision: {error}"))?;
    println!(
        "signature valid (signer {}); revision {}",
        pipeline.signer_id,
        revision
    );
    Ok(())
}

fn pipelines_check(trust_roots: Option<&str>, file: &std::path::Path) -> anyhow::Result<()> {
    let pipeline = maskura_pipeline_config::PipelineFile::from_file(file)
        .with_context(|| format!("invalid pipeline file {}", file.display()))?;
    match trust_roots {
        Some(raw) => {
            let roots = maskura_pipeline_config::parse_trust_roots(raw)
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            pipeline
                .verify(&roots)
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            println!("signature: valid");
        }
        None if pipeline.signature.is_some() => {
            println!("signature: present (pass --trust-roots to verify)");
        }
        None => println!("signature: missing (unsigned)"),
    }
    println!("schema_version: {}", pipeline.schema_version);
    println!("signer_id: {}", pipeline.signer_id);
    println!(
        "revision: {}",
        pipeline
            .revision()
            .map_err(|error| anyhow::anyhow!("cannot compute pipeline revision: {error}"))?
    );
    summarize_chain("write", pipeline.write.as_ref());
    summarize_chain("read", pipeline.read.as_ref());
    for (bucket, scope) in &pipeline.buckets {
        summarize_directions(
            &format!("bucket {bucket:?}"),
            scope.write.as_ref(),
            scope.read.as_ref(),
        );
    }
    for (workspace, scope) in &pipeline.workspaces {
        summarize_directions(
            &format!("workspace {workspace:?}"),
            scope.write.as_ref(),
            scope.read.as_ref(),
        );
        for (bucket, nested) in &scope.buckets {
            summarize_directions(
                &format!("workspace {workspace:?} bucket {bucket:?}"),
                nested.write.as_ref(),
                nested.read.as_ref(),
            );
        }
    }
    Ok(())
}

fn summarize_directions(
    label: &str,
    write: Option<&maskura_pipeline_config::DirectionPipeline>,
    read: Option<&maskura_pipeline_config::DirectionPipeline>,
) {
    if write.is_some() {
        summarize_chain(&format!("{label} write"), write);
    }
    if read.is_some() {
        summarize_chain(&format!("{label} read"), read);
    }
}

fn summarize_chain(label: &str, pipeline: Option<&maskura_pipeline_config::DirectionPipeline>) {
    let Some(pipeline) = pipeline else {
        return;
    };
    if pipeline.steps.is_empty() {
        println!("{label}: pass-through");
        return;
    }
    let steps: Vec<String> = pipeline
        .steps
        .iter()
        .map(|step| step.plugin.to_string())
        .collect();
    println!("{label}: {}", steps.join(" -> "));
}

fn read_signing_key(path: &std::path::Path) -> anyhow::Result<ed25519_dalek::SigningKey> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read signing key {}", path.display()))?;
    let bytes = hex::decode(raw.trim())
        .with_context(|| format!("signing key {} is not valid hex", path.display()))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signing key {} must be 32 bytes", path.display()))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
}

fn write_pipeline_atomically(
    target: &std::path::Path,
    contents: &[u8],
    replace: bool,
) -> anyhow::Result<()> {
    use std::io::Write as _;

    let parent = target.parent().unwrap_or_else(|| std::path::Path::new("."));
    let parent = if parent.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        parent
    };
    let file_name = target.file_name().context("pipeline output path has no file name")?;
    let existing_permissions = replace
        .then(|| std::fs::metadata(target).map(|metadata| metadata.permissions()))
        .transpose()
        .with_context(|| format!("cannot inspect {}", target.display()))?;
    let mut temporary = None;
    for attempt in 0..100_u32 {
        let mut temporary_name = std::ffi::OsString::from(".");
        temporary_name.push(file_name);
        temporary_name.push(format!(".tmp-{}-{attempt}", std::process::id()));
        let candidate = parent.join(temporary_name);
        let opened = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate);
        match opened {
            Ok(file) => {
                temporary = Some((candidate, file));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("cannot create temporary output in {}", parent.display()));
            }
        }
    }
    let (temporary_path, mut temporary_file) =
        temporary.context("cannot allocate a unique temporary pipeline output")?;
    let result = (|| -> anyhow::Result<()> {
        temporary_file.write_all(contents)?;
        temporary_file.sync_all()?;
        drop(temporary_file);
        if let Some(permissions) = existing_permissions {
            std::fs::set_permissions(&temporary_path, permissions)?;
        }
        if replace {
            replace_file_atomically(&temporary_path, target)
                .with_context(|| format!("cannot replace {}", target.display()))?;
        } else {
            publish_file_atomically(&temporary_path, target)
                .with_context(|| format!("cannot create {} without overwriting", target.display()))?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary_path);
    }
    result
}

#[cfg(not(windows))]
fn replace_file_atomically(source: &std::path::Path, target: &std::path::Path) -> std::io::Result<()> {
    std::fs::rename(source, target)
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn publish_file_atomically(source: &std::path::Path, target: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;

    let source = std::ffi::CString::new(source.as_os_str().as_bytes())?;
    let target = std::ffi::CString::new(target.as_os_str().as_bytes())?;
    // SAFETY: both paths are NUL-terminated C strings valid for this call.
    let moved = unsafe { libc::renamex_np(source.as_ptr(), target.as_ptr(), libc::RENAME_EXCL) };
    if moved == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn publish_file_atomically(source: &std::path::Path, target: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;

    let source = std::ffi::CString::new(source.as_os_str().as_bytes())?;
    let target = std::ffi::CString::new(target.as_os_str().as_bytes())?;
    // SAFETY: both paths are NUL-terminated C strings valid for this call.
    let moved = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if moved == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos"
    ))
))]
fn publish_file_atomically(source: &std::path::Path, target: &std::path::Path) -> std::io::Result<()> {
    std::fs::hard_link(source, target)?;
    std::fs::remove_file(source)
}

#[cfg(windows)]
fn replace_file_atomically(source: &std::path::Path, target: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let source: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let target: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: both paths are NUL-terminated UTF-16 buffers valid for this call.
    let moved = unsafe {
        MoveFileExW(
            source.as_ptr(),
            target.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn publish_file_atomically(source: &std::path::Path, target: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};

    let source: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let target: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: both paths are NUL-terminated UTF-16 buffers valid for this call.
    let moved = unsafe { MoveFileExW(source.as_ptr(), target.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if moved == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut cli = Cli::parse_for_program();
    cli.customer_env = CustomerEnv::from_process()?;
    let config = Config::load();

    match &cli.command {
        Command::Login {
            access_key,
            secret_key,
            bucket,
        } => {
            let access_key = access_key
                .as_ref()
                .or(cli.customer_env.access_key.as_ref())
                .context("missing access key: use --access-key or MASKURA_ACCESS_KEY")?;
            let secret_key = secret_key
                .as_ref()
                .or(cli.customer_env.secret_key.as_ref())
                .context("missing secret key: use --secret-key or MASKURA_SECRET_KEY")?;
            let mut cfg = config;
            cfg.access_key = Some(access_key.clone());
            cfg.secret_key = Some(secret_key.clone());
            cfg.gateway = Some(cli.requested_gateway().to_string());
            if let Some(b) = bucket {
                cfg.bucket = Some(b.clone());
            }
            cfg.save()?;
            println!("Logged in. Config saved to {:?}", Config::path());
        }

        Command::Logout => {
            let path = Config::path();
            if path.exists() {
                std::fs::remove_file(&path)?;
            }
            println!("Logged out.");
        }

        Command::Whoami => {
            let client = Client::new(&cli, &config)?;
            let keys: Vec<serde_json::Value> = client.api_get("/dashboard/api/keys").await?;
            println!("Maskura Gateway: {}", client.gateway);
            println!(
                "Access Key: {}...",
                &client.access_key[..16.min(client.access_key.len())]
            );
            println!("API Keys: {}", keys.len());
        }

        Command::Key { cmd } => {
            let client = Client::new(&cli, &config)?;
            match cmd {
                KeyCmd::Create {
                    label,
                    expiry,
                    generate_encryption_key,
                    private_key_out,
                } => {
                    let encryption = if *generate_encryption_key {
                        let path = private_key_out
                            .clone()
                            .unwrap_or_else(|| PathBuf::from("maskura-private-key.pem"));
                        let (private_key_pem, public_key_pem) = hybrid::generate_keypair();
                        write_private_key(&path, &private_key_pem)?;
                        Some((path, public_key_pem))
                    } else {
                        None
                    };
                    let body = serde_json::json!({
                        "label": label.as_deref().unwrap_or("cli"),
                        "expires_in": parse_expiry(expiry),
                        "public_key_pem": encryption.as_ref().map(|(_, public_key)| public_key),
                    });
                    let resp: serde_json::Value =
                        client.api_post("/dashboard/api/keys", &body).await?;
                    println!("Key ID:     {}", resp["key_id"].as_str().unwrap_or("?"));
                    println!("Secret:     {}", resp["secret"].as_str().unwrap_or("?"));
                    println!("Label:      {}", resp["label"].as_str().unwrap_or("?"));
                    if let Some(exp) = resp["expires_at"].as_str() {
                        println!("Expires at: {}", exp);
                    }
                    if let Some((path, _)) = &encryption {
                        println!("Private key: {}", path.display());
                        println!(
                            "The public key is attached; the private key never left this machine."
                        );
                    }
                    println!("\nSave this secret — it won't be shown again.");
                }
                KeyCmd::List => {
                    let keys: Vec<serde_json::Value> =
                        client.api_get("/dashboard/api/keys").await?;
                    if keys.is_empty() {
                        println!(
                            "No keys. Create one with: {} key create --label my-key",
                            cli.program.name()
                        );
                    } else {
                        for k in &keys {
                            let exp = k["expires_at"]
                                .as_str()
                                .map(|_| " (has expiry)")
                                .unwrap_or("");
                            println!(
                                "{}  {}  {}{}",
                                k["key_id"].as_str().unwrap_or("?"),
                                k["label"].as_str().unwrap_or("?"),
                                k["created_at"].as_str().unwrap_or("?"),
                                exp
                            );
                        }
                    }
                }
                KeyCmd::Revoke { key_id } => {
                    let body = serde_json::json!({"key_id": key_id});
                    client.api_delete("/dashboard/api/keys", &body).await?;
                    println!("Key {} revoked.", key_id);
                }
            }
        }

        Command::Backend { cmd } => {
            let client = Client::new(&cli, &config)?;
            match cmd {
                BackendCmd::Get => {
                    let cfg: serde_json::Value = client.api_get("/dashboard/api/backend").await?;
                    println!("{}", serde_json::to_string_pretty(&cfg)?);
                }
                BackendCmd::SetAws {
                    role_arn,
                    region,
                    external_id,
                } => {
                    let mut body = serde_json::json!({
                        "backend_type": "aws_role",
                        "role_arn": role_arn,
                        "region": region,
                    });
                    if let Some(external_id) = external_id {
                        body["external_id"] = serde_json::Value::String(external_id.to_string());
                    }
                    client.api_put("/dashboard/api/backend", &body).await?;
                    println!("Backend set to AWS IAM Role: {}", role_arn);
                }
                BackendCmd::SetR2 { endpoint, token } => {
                    let body = serde_json::json!({
                        "backend_type": "s3_compatible",
                        "endpoint": endpoint,
                        "access_key": token,
                        "secret_key": token,
                        "region": "auto",
                    });
                    client.api_put("/dashboard/api/backend", &body).await?;
                    println!("Backend set to R2: {}", endpoint);
                }
                BackendCmd::SetB2 {
                    endpoint,
                    key_id,
                    app_key,
                } => {
                    let body = serde_json::json!({
                        "backend_type": "s3_compatible",
                        "endpoint": endpoint,
                        "access_key": key_id,
                        "secret_key": app_key,
                        "region": "us-west-004",
                    });
                    client.api_put("/dashboard/api/backend", &body).await?;
                    println!("Backend set to B2: {}", endpoint);
                }
                BackendCmd::SetMinio {
                    endpoint,
                    access_key,
                    secret_key,
                } => {
                    let body = serde_json::json!({
                        "backend_type": "s3_compatible",
                        "endpoint": endpoint,
                        "access_key": access_key,
                        "secret_key": secret_key,
                        "region": "us-east-1",
                    });
                    client.api_put("/dashboard/api/backend", &body).await?;
                    println!("Backend set to MinIO: {}", endpoint);
                }
                BackendCmd::Presign {
                    bucket,
                    key,
                    expires,
                } => {
                    // Generate a presigned URL using AWS CLI
                    let status = std::process::Command::new("aws")
                        .args([
                            "s3",
                            "presign",
                            &format!("s3://{}/{}", bucket, key),
                            "--expires-in",
                            &expires.to_string(),
                        ])
                        .output()
                        .with_context(|| "aws CLI not found. Install: brew install awscli")?;
                    if status.status.success() {
                        let url = String::from_utf8_lossy(&status.stdout).trim().to_string();
                        println!("Presigned PUT URL ({}s TTL):", expires);
                        println!("{}", url);
                        println!("\n# Use with {}:", cli.program.name());
                        println!(
                            "{} put ./file --key {} --bucket {}",
                            cli.program.name(),
                            key,
                            bucket
                        );
                        println!("# Or with curl:");
                        println!("curl -X PUT \"{}\" \\", url);
                        println!("  -H \"x-maskura-access-key: $MASKURA_ACCESS_KEY\" \\");
                        println!("  -H \"x-maskura-secret-key: $MASKURA_SECRET_KEY\"");
                        println!("  --data-binary @file");
                    } else {
                        let err = String::from_utf8_lossy(&status.stderr);
                        bail!("aws CLI error: {}", err);
                    }
                }
            }
        }

        Command::Plugin { cmd } => {
            let client = Client::new(&cli, &config)?;
            match cmd {
                PluginCmd::List => {
                    let plugins: Vec<serde_json::Value> =
                        client.api_get("/dashboard/api/plugins").await?;
                    if plugins.is_empty() {
                        println!("No plugins installed.");
                    } else {
                        for p in &plugins {
                            let state = if p["enabled"].as_bool().unwrap_or(false) {
                                "enabled "
                            } else {
                                "disabled"
                            };
                            println!(
                                "{}  {}  {}  {}",
                                p["id"].as_str().unwrap_or("?"),
                                p["name"].as_str().unwrap_or("?"),
                                p["version"].as_str().unwrap_or("?"),
                                state
                            );
                        }
                    }
                }
                PluginCmd::Upload { file } => {
                    let bytes = std::fs::read(file)
                        .with_context(|| format!("Cannot read {}", file.display()))?;
                    let name = file
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("imported")
                        .to_string();
                    let plugin: serde_json::Value = client
                        .api_post_raw("/dashboard/api/plugins", &name, &bytes)
                        .await?;
                    println!(
                        "Uploaded plugin {} ({}) as {}",
                        plugin["name"].as_str().unwrap_or(&name),
                        bytes.len(),
                        plugin["id"].as_str().unwrap_or("?")
                    );
                }
                PluginCmd::Enable { id } => {
                    let body = serde_json::json!({"enabled": true});
                    client
                        .api_put(&format!("/dashboard/api/plugins/{}", id), &body)
                        .await?;
                    println!("Plugin {id} enabled.");
                }
                PluginCmd::Disable { id } => {
                    let body = serde_json::json!({"enabled": false});
                    client
                        .api_put(&format!("/dashboard/api/plugins/{}", id), &body)
                        .await?;
                    println!("Plugin {id} disabled.");
                }
                PluginCmd::Delete { id } => {
                    client
                        .api_delete(
                            &format!("/dashboard/api/plugins/{}", id),
                            &serde_json::Value::Null,
                        )
                        .await?;
                    println!("Plugin {id} deleted.");
                }
                PluginCmd::Reorder { ids } => {
                    let body = serde_json::json!({"order": ids});
                    client
                        .api_put("/dashboard/api/plugins/reorder", &body)
                        .await?;
                    println!("Plugin pipeline reordered.");
                }
            }
        }

        Command::Hosted {
            workspace,
            token,
            cmd,
        } => {
            let workspace = workspace
                .as_deref()
                .or(cli.customer_env.workspace_id.as_deref())
                .context(
                    "hosted commands require a workspace via --workspace or MASKURA_WORKSPACE_ID",
                )?;
            let token = token
                .as_deref()
                .or(cli.customer_env.access_token.as_deref())
                .context(
                    "hosted commands require a Supabase access token via --token or MASKURA_ACCESS_TOKEN",
                )?;
            if token.is_empty() {
                bail!("MASKURA_ACCESS_TOKEN must not be empty");
            }
            let api = HostedApi::new(cli.requested_gateway(), workspace, token)?;
            match cmd {
                HostedCmd::Catalog => {
                    let catalog: HostedCatalog = api.get(&["filter-catalog"]).await?;
                    if catalog.plugins.is_empty() {
                        println!("No plugins in the workspace catalog.");
                    } else {
                        for entry in &catalog.plugins {
                            println!(
                                "{}  {}  install={}  state={}",
                                entry.plugin.id,
                                entry.plugin.display_name,
                                entry.installation.id,
                                entry.plugin.lifecycle_state,
                            );
                            for version in &entry.versions {
                                println!(
                                    "    version {}  world={}  digest={}  state={}",
                                    version.version_label,
                                    version.wit_world,
                                    version.artifact_digest.chars().take(12).collect::<String>(),
                                    version.lifecycle_state,
                                );
                            }
                        }
                    }
                }
                HostedCmd::Stage { file } => {
                    let bytes = std::fs::read(file)
                        .with_context(|| format!("Cannot read {}", file.display()))?;
                    let staged = api.stage_artifact(&bytes).await?;
                    println!(
                        "Staged {} bytes",
                        staged["size_bytes"].as_u64().unwrap_or(0)
                    );
                    println!("Digest:    {}", staged["digest"].as_str().unwrap_or("?"));
                    println!(
                        "ObjectKey: {}",
                        staged["object_key"].as_str().unwrap_or("?")
                    );
                }
                HostedCmd::Upload {
                    file,
                    slug,
                    display_name,
                    version,
                    world,
                    wit_version,
                    description,
                    capability,
                    config_schema,
                } => {
                    let bytes = std::fs::read(file)
                        .with_context(|| format!("Cannot read {}", file.display()))?;
                    let staged = api.stage_artifact(&bytes).await?;
                    let digest = staged["digest"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("artifact staging returned no digest"))?
                        .to_string();
                    let object_key = staged["object_key"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("artifact staging returned no object key"))?
                        .to_string();
                    let config_schema = match &config_schema {
                        Some(path) => {
                            let raw = std::fs::read_to_string(path)
                                .with_context(|| format!("Cannot read {}", path.display()))?;
                            let schema: serde_json::Value = serde_json::from_str(&raw)
                                .with_context(|| {
                                    format!("Invalid JSON config schema in {}", path.display())
                                })?;
                            Some(schema)
                        }
                        None => None,
                    };
                    let body = serde_json::json!({
                        "slug": slug,
                        "display_name": display_name,
                        "description": description,
                        "version": version,
                        "world": world,
                        "wit_version": wit_version,
                        "digest": digest,
                        "artifact_object_key": object_key,
                        "capability_requests": capability,
                        "config_schema": config_schema,
                    });
                    let created: serde_json::Value = api.post(&["filter-plugins"], &body).await?;
                    println!(
                        "Uploaded {}: plugin={} version={} validation_run={}",
                        slug,
                        created["plugin_id"].as_str().unwrap_or("?"),
                        created["version_id"].as_str().unwrap_or("?"),
                        created["validation_run_id"].as_str().unwrap_or("?")
                    );
                    println!(
                        "Poll with: {} hosted --workspace {} validation {}",
                        cli.program.name(),
                        api.workspace,
                        created["version_id"].as_str().unwrap_or("?")
                    );
                }
                HostedCmd::Validation { version_id } => {
                    let value: HostedValidationStatus = api
                        .get(&["filter-plugin-versions", version_id, "validation"])
                        .await?;
                    println!(
                        "Version {} (world {})",
                        value.version.version_label, value.version.wit_world
                    );
                    if value.runs.is_empty() {
                        println!("No validation runs yet.");
                    } else {
                        for run in &value.runs {
                            let diagnostic = run
                                .diagnostic_code
                                .as_deref()
                                .zip(run.diagnostic_message.as_deref())
                                .map(|(code, message)| format!("{code}: {message}"))
                                .unwrap_or_else(|| "ok".to_string());
                            println!(
                                "run {}  state={}  {}",
                                run.id,
                                run.state,
                                if run.state == "succeeded" {
                                    "succeeded"
                                } else {
                                    &diagnostic
                                }
                            );
                        }
                    }
                }
                HostedCmd::Grant {
                    installation_id,
                    capability,
                    version_id,
                } => {
                    let body = serde_json::json!({ "version_id": version_id });
                    api.put_unit(
                        &[
                            "filter-installations",
                            installation_id,
                            "capabilities",
                            capability,
                        ],
                        &body,
                    )
                    .await?;
                    println!("Capability {capability} granted on installation {installation_id}.");
                }
                HostedCmd::Revoke {
                    installation_id,
                    capability,
                    version_id,
                } => {
                    let body = serde_json::json!({ "version_id": version_id });
                    api.delete_unit(
                        &[
                            "filter-installations",
                            installation_id,
                            "capabilities",
                            capability,
                        ],
                        &body,
                    )
                    .await?;
                    println!("Capability {capability} revoked on installation {installation_id}.");
                }
                HostedCmd::Pipelines { cmd } => match cmd {
                    HostedPipelineCmd::List => {
                        let value: HostedPipelines = api.get(&["filter-pipelines"]).await?;
                        if value.pipelines.is_empty() {
                            println!("No pipelines.");
                        } else {
                            for pipeline in &value.pipelines {
                                println!(
                                    "{}  {}  {}  active_revision={}",
                                    pipeline.id,
                                    pipeline.direction,
                                    pipeline.name,
                                    pipeline.active_revision_id.as_deref().unwrap_or("-")
                                );
                                for revision in &pipeline.published_revisions {
                                    println!(
                                        "    rev {}  published_at={}  passthrough={}",
                                        revision.revision_no,
                                        revision.published_at.as_deref().unwrap_or("?"),
                                        revision.explicit_passthrough
                                    );
                                }
                            }
                        }
                    }
                    HostedPipelineCmd::Create { direction, name } => {
                        let body = serde_json::json!({ "direction": direction, "name": name });
                        let created: serde_json::Value =
                            api.post(&["filter-pipelines"], &body).await?;
                        println!(
                            "Created pipeline {} (draft revision {})",
                            created["pipeline"]["id"].as_str().unwrap_or("?"),
                            created["draft_revision"]["id"].as_str().unwrap_or("?")
                        );
                    }
                    HostedPipelineCmd::Draft {
                        pipeline_id,
                        passthrough,
                        steps,
                    } => {
                        let parsed = steps
                            .iter()
                            .map(|raw| parse_draft_step(raw))
                            .collect::<anyhow::Result<Vec<_>>>()?;
                        let draft_revision_id = api.current_draft_revision_id(pipeline_id).await?;
                        let body = serde_json::json!({
                            "draft_revision_id": draft_revision_id,
                            "explicit_passthrough": passthrough,
                            "steps": parsed,
                        });
                        let updated: serde_json::Value = api
                            .put(&["filter-pipelines", pipeline_id, "draft"], &body)
                            .await?;
                        println!(
                            "Draft updated: revision {} fingerprint={} steps={}",
                            updated["revision_id"].as_str().unwrap_or("?"),
                            updated["fingerprint"].as_str().unwrap_or("?"),
                            updated["steps"].as_u64().unwrap_or(0)
                        );
                    }
                    HostedPipelineCmd::Publish { pipeline_id } => {
                        let draft_revision_id = api.current_draft_revision_id(pipeline_id).await?;
                        let body = serde_json::json!({
                            "draft_revision_id": draft_revision_id,
                        });
                        let published: serde_json::Value = api
                            .post(&["filter-pipelines", pipeline_id, "publish"], &body)
                            .await?;
                        println!(
                            "Published revision {} (revision_no {}) fingerprint={}",
                            published["revision_id"].as_str().unwrap_or("?"),
                            published["revision_no"].as_u64().unwrap_or(0),
                            published["fingerprint"].as_str().unwrap_or("?")
                        );
                    }
                    HostedPipelineCmd::Rollback {
                        pipeline_id,
                        revision_id,
                    } => {
                        let body = serde_json::json!({});
                        let rolled_back: serde_json::Value = api
                            .post(
                                &["filter-pipelines", pipeline_id, "rollback", revision_id],
                                &body,
                            )
                            .await?;
                        println!(
                            "Rolled back to revision {} (revision_no {}) fingerprint={}",
                            rolled_back["revision_id"].as_str().unwrap_or("?"),
                            rolled_back["revision_no"].as_u64().unwrap_or(0),
                            rolled_back["fingerprint"].as_str().unwrap_or("?")
                        );
                    }
                },
                HostedCmd::Assignments => {
                    let value: HostedAssignments = api.get(&["filter-assignments"]).await?;
                    if value.assignments.is_empty() {
                        println!("No assignments (workspace defaults inherit).");
                    } else {
                        for assignment in &value.assignments {
                            println!(
                                "{}  pipeline={}  scope={}  lock_version={}",
                                assignment.direction,
                                assignment.pipeline_id,
                                assignment.bucket_scope_id.as_deref().unwrap_or("-"),
                                assignment.lock_version,
                            );
                        }
                    }
                    for scope in &value.bucket_scopes {
                        println!("bucket scope {} = {}", scope.id, scope.bucket_name);
                    }
                }
                HostedCmd::AssignDefault {
                    direction,
                    pipeline_id,
                } => {
                    let lock_version = api.current_assignment_lock_version(direction, None).await?;
                    let body = SetAssignmentBody {
                        pipeline_id,
                        lock_version,
                    };
                    let _: serde_json::Value = api
                        .put(&["filter-assignments", direction, "default"], &body)
                        .await?;
                    println!("Default {direction} pipeline set to {pipeline_id}.");
                }
                HostedCmd::AssignBucket {
                    direction,
                    bucket,
                    pipeline_id,
                } => {
                    let lock_version = api
                        .current_assignment_lock_version(direction, Some(bucket))
                        .await?;
                    let body = SetAssignmentBody {
                        pipeline_id,
                        lock_version,
                    };
                    let _: serde_json::Value = api
                        .put(&["filter-assignments", direction, "buckets", bucket], &body)
                        .await?;
                    println!("{direction} pipeline {pipeline_id} assigned to bucket {bucket}.");
                }
                HostedCmd::UnassignBucket { direction, bucket } => {
                    let lock_version = api
                        .current_assignment_lock_version(direction, Some(bucket))
                        .await?
                        .with_context(|| {
                            format!(
                                "no {direction} assignment exists for bucket {bucket}; hosted state may already have changed"
                            )
                        })?;
                    let body = serde_json::json!({ "lock_version": lock_version });
                    api.delete_unit(&["filter-assignments", direction, "buckets", bucket], &body)
                        .await?;
                    println!("Removed {direction} assignment for bucket {bucket}.");
                }
                HostedCmd::Audit { limit } => {
                    let query = limit
                        .map(|limit| vec![("limit", limit.to_string())])
                        .unwrap_or_default();
                    let value: HostedAudit = api.get_with_query(&["filter-audit"], &query).await?;
                    if value.events.is_empty() {
                        println!("No audit events.");
                    } else {
                        for event in &value.events {
                            println!(
                                "{}  {}  {}",
                                event.created_at, event.event_type, event.actor_user_id
                            );
                        }
                    }
                }
            }
        }

        Command::Put { file, key, bucket } => {
            let client = Client::new(&cli, &config)?;
            // Streamed straight from disk: the CLI never buffers a whole file.
            let opened = tokio::fs::File::open(file).await.with_context(|| {
                format!(
                    "Cannot read {} — create it first, e.g. `echo \"jane.doe@example.com 4111111111111111\" > {}`",
                    file.display(),
                    file.display()
                )
            })?;
            let len = opened.metadata().await?.len();
            let bucket = client.bucket(&cli, bucket.as_deref());
            client.s3_put_stream(&bucket, key, opened).await?;
            println!(
                "Uploaded {} -> {}/{} ({} bytes)",
                file.display(),
                bucket,
                key,
                len
            );
        }

        Command::Get {
            key,
            bucket,
            decrypt,
        } => {
            let client = Client::new(&cli, &config)?;
            let bucket = client.bucket(&cli, bucket.as_deref());
            if let Some(path) = decrypt {
                let private_key_pem = std::fs::read_to_string(path)
                    .with_context(|| format!("Cannot read private key at {}", path.display()))?;
                let response = client.s3_get_stream(&bucket, key).await?;
                use futures_util::TryStreamExt as _;
                let mut stream = response.bytes_stream();
                // Detect the envelope format from the stream head: `MSKURA01`
                // routes to the whole-object path; everything else keeps the
                // JSON field-envelope behavior.
                let mut head: Vec<u8> = Vec::new();
                loop {
                    let next = stream
                        .try_next()
                        .await
                        .map_err(|error| anyhow::anyhow!("download failed: {error}"))?;
                    let Some(chunk) = next else { break };
                    head.extend_from_slice(&chunk);
                    if head.len() >= 8 {
                        break;
                    }
                }
                if maskura_object_crypto::envelope::looks_like_object_envelope(&head) {
                    let temp = decrypt_object_stream(stream, head, &private_key_pem).await?;
                    temp.publish_to_stdout()?;
                } else {
                    // Existing JSON field-envelope path (whole buffer).
                    let mut data = head;
                    while let Some(chunk) = stream
                        .try_next()
                        .await
                        .map_err(|error| anyhow::anyhow!("download failed: {error}"))?
                    {
                        data.extend_from_slice(&chunk);
                    }
                    let plain = hybrid::decrypt_payload(&data, &private_key_pem)
                        .context("Cannot decrypt object payload")?;
                    std::io::Write::write_all(&mut std::io::stdout(), &plain)?;
                }
            } else {
                let data = client.s3_get(&bucket, key).await?;
                std::io::Write::write_all(&mut std::io::stdout(), &data)?;
            }
        }

        Command::List => {
            let client = Client::new(&cli, &config)?;
            let objects: Vec<serde_json::Value> = client.api_get("/dashboard/api/objects").await?;
            if objects.is_empty() {
                println!("No objects in store.");
            } else {
                for o in &objects {
                    println!(
                        "{}  {} bytes",
                        o["key"].as_str().unwrap_or("?"),
                        o["size"].as_u64().unwrap_or(0),
                    );
                }
            }
        }

        Command::Health => {
            let gateway = cli
                .gateway
                .clone()
                .or_else(|| cli.customer_env.gateway.clone())
                .or_else(|| Config::load().gateway)
                .unwrap_or_else(|| DEFAULT_GATEWAY.to_string());
            let resp = reqwest::get(format!("{gateway}/health")).await?;
            if resp.status().is_success() {
                println!("Maskura Gateway is healthy at {gateway}");
            } else {
                bail!(
                    "Gateway unhealthy: {} {}",
                    resp.status(),
                    resp.text().await?
                );
            }
        }

        Command::Config { check, config } => {
            if !check {
                bail!("`maskura config` requires `--check`");
            }
            check_gateway_config(config.as_deref())?;
            println!("Configuration is valid.");
        }

        Command::Pipelines { cmd } => match cmd {
            PipelinesCmd::InitKey { out } => pipelines_init_key(out)?,
            PipelinesCmd::Sign {
                key,
                output,
                file,
            } => pipelines_sign(key, output.as_deref(), file)?,
            PipelinesCmd::Verify { trust_roots, file } => pipelines_verify(trust_roots.clone(), file)?,
            PipelinesCmd::Check { trust_roots, file } => {
                pipelines_check(trust_roots.as_deref(), file)?
            }
        },

        Command::Policy { cmd } => {
            let open_store = |trust_dir: &Option<PathBuf>| -> anyhow::Result<policy::TrustStore> {
                policy::TrustStore::open(policy::TrustStore::resolve(trust_dir.clone()))
            };
            match cmd {
                PolicyCmd::Trust { cmd } => match cmd {
                    PolicyTrustCmd::Import {
                        file,
                        trust_dir,
                        force,
                        yes,
                    } => {
                        let store = open_store(trust_dir)?;
                        policy::trust_import(&store, file, *force, *yes)?;
                    }
                    PolicyTrustCmd::Add {
                        fingerprint,
                        workspace,
                        bundle,
                        trust_dir,
                        force,
                        yes,
                    } => {
                        let store = open_store(trust_dir)?;
                        policy::trust_add(
                            &store,
                            fingerprint,
                            workspace,
                            bundle.as_deref(),
                            *force,
                            *yes,
                        )?;
                    }
                    PolicyTrustCmd::Show {
                        workspace,
                        trust_dir,
                    } => {
                        let store = open_store(trust_dir)?;
                        policy::trust_show(&store, workspace.as_deref())?;
                    }
                    PolicyTrustCmd::Fetch {
                        workspace,
                        url,
                        trust_dir,
                    } => {
                        let store = open_store(trust_dir)?;
                        policy::trust_fetch(
                            &store,
                            workspace.as_deref(),
                            url.as_deref(),
                            cli.requested_gateway(),
                        )
                        .await?;
                    }
                },
                PolicyCmd::Verify {
                    file,
                    trust_dir,
                    at,
                    json,
                } => {
                    let store = open_store(trust_dir)?;
                    policy::policy_verify(&store, file, at.as_deref(), *json)?;
                }
                PolicyCmd::Checkpoints {
                    workspace,
                    trust_dir,
                } => {
                    let store = open_store(trust_dir)?;
                    policy::checkpoints(&store, workspace.as_deref())?;
                }
            }
        }

        Command::Local { cmd } => {
            const LOCAL_GATEWAY_NAME: &str = "maskura-local-gateway";
            // Pin the gateway image to the CLI version so CLI and gateway
            // always match; never use :latest.
            let local_gateway_image = format!(
                "ghcr.io/231self/maskura/maskura:v{}",
                env!("CARGO_PKG_VERSION")
            );

            match cmd {
                LocalCmd::Init => {
                    // Runs the published gateway image standalone (no repo
                    // clone, no Postgres or MinIO): durable FileStore data,
                    // multipart state, wrapping key, and keys share one
                    // named volume.
                    let docker_ok = std::process::Command::new("docker")
                        .args(["version", "--format", "{{.Server.Version}}"])
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                    if !docker_ok {
                        bail!("docker is not running — start Docker/colima first");
                    }

                    // Pick a free host port and publish on the loopback
                    // interface only. The appliance listens on the container's
                    // MinIO-convention port 9000.
                    let port = (9000u16..=9020u16)
                        .find(|p| std::net::TcpListener::bind(("127.0.0.1", *p)).is_ok())
                        .expect("no free port in 9000..9020");

                    // Generate (or reuse) a stable root credential so the CLI
                    // can always authenticate the local appliance. The gateway
                    // bootstraps it into its persisted key store.
                    let mut cfg = Config::load();
                    let (access_key, secret_key) = match (cfg.access_key.clone(), cfg.secret_key.clone())
                    {
                        (Some(access), Some(secret)) => (access, secret),
                        _ => {
                            let (access, secret) = random_root_credential();
                            cfg.access_key = Some(access.clone());
                            cfg.secret_key = Some(secret.clone());
                            (access, secret)
                        }
                    };

                    let _ = std::process::Command::new("docker")
                        .args(["rm", "-f", LOCAL_GATEWAY_NAME])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                    let run_status = std::process::Command::new("docker")
                        .args([
                            "run",
                            "-d",
                            "--name",
                            LOCAL_GATEWAY_NAME,
                            "-p",
                            &format!("127.0.0.1:{port}:9000"),
                            "-v",
                            "maskura-local-keys:/data",
                            "-e",
                            &format!("MASKURA_ROOT_USER={access_key}"),
                            "-e",
                            &format!("MASKURA_ROOT_PASSWORD={secret_key}"),
                            &local_gateway_image,
                        ])
                        .status()?;
                    if !run_status.success() {
                        bail!(
                            "failed to start gateway container — is {local_gateway_image} pullable? \
                             (the image tag must match the {} version; has v{} been released?)",
                            cli.program.name(),
                            env!("CARGO_PKG_VERSION")
                        );
                    }

                    let url = format!("http://127.0.0.1:{port}");
                    let mut healthy = false;
                    for _ in 0..30 {
                        if reqwest::get(format!("{url}/health"))
                            .await
                            .map(|r| r.status().is_success())
                            .unwrap_or(false)
                        {
                            healthy = true;
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                    if !healthy {
                        // Surface the container logs so a broken image is easy to diagnose.
                        let logs = std::process::Command::new("docker")
                            .args(["logs", LOCAL_GATEWAY_NAME])
                            .output()
                            .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
                            .unwrap_or_default();
                        if !logs.is_empty() {
                            eprintln!("gateway logs:\n{logs}");
                        }
                        bail!("gateway did not become healthy at {url}/health");
                    }

                    // Point the CLI at the local appliance with its root
                    // credential and the canonical bucket.
                    cfg.gateway = Some(url.clone());
                    cfg.bucket = Some("maskura".to_string());
                    cfg.save()?;

                    println!("Maskura Gateway is running locally (published image).");
                    println!("  Gateway: {url}");
                    println!("  Bucket:  maskura");
                    println!("  Storage: durable local filesystem (/data)");
                    println!("  Volume:  maskura-local-keys (keys and object state)");
                    println!();
                    println!("Quickstart:");
                    println!(
                        "  {} put ./data.csv ingest/data.csv --bucket maskura",
                        cli.program.name()
                    );
                    println!(
                        "  {} get ingest/data.csv --bucket maskura",
                        cli.program.name()
                    );
                    println!();
                    println!("Stop with: {} local down", cli.program.name());
                }
                LocalCmd::Down => {
                    let status = std::process::Command::new("docker")
                        .args(["rm", "-f", LOCAL_GATEWAY_NAME])
                        .status()?;
                    if status.success() {
                        println!("Maskura Gateway stopped locally.");
                    } else {
                        println!("Maskura Gateway is not running locally.");
                    }
                }
            }
        }

        Command::Test { cmd } => match cmd {
            TestCmd::Upload => {
                use std::io::Read;
                let root = project_root()?;
                let fixture = root
                    .join("tests")
                    .join("fixtures")
                    .join("pii")
                    .join("sample1.txt");
                let mut data = Vec::new();
                std::fs::File::open(&fixture)
                    .with_context(|| format!("Fixture not found at {}", fixture.display()))?
                    .read_to_end(&mut data)?;

                let client = Client::new(&cli, &config).unwrap_or_else(|_| Client {
                    gateway: cli.requested_gateway().to_string(),
                    access_key: String::new(),
                    secret_key: String::new(),
                    bucket: None,
                    http: reqwest::Client::new(),
                });

                let key = "test-upload.txt";
                let bucket = "maskura-local";

                // PUT
                if !client.access_key.is_empty() {
                    client.s3_put(bucket, key, data.clone()).await?;
                } else {
                    // Demo mode — no auth
                    let resp = client
                        .http
                        .put(format!("{}/{}/{}", client.gateway, bucket, key))
                        .header("Content-Type", "text/plain")
                        .body(data.clone())
                        .send()
                        .await?;
                    if !resp.status().is_success() {
                        bail!("PUT failed: {}", resp.text().await?);
                    }
                }

                // GET
                let stored = if !client.access_key.is_empty() {
                    client.s3_get(bucket, key).await?
                } else {
                    let resp = client
                        .http
                        .get(format!("{}/{}/{}", client.gateway, bucket, key))
                        .send()
                        .await?;
                    if !resp.status().is_success() {
                        bail!("GET failed: {}", resp.text().await?);
                    }
                    resp.bytes().await?.to_vec()
                };

                let stored_str = String::from_utf8_lossy(&stored);

                let checks = [
                    (
                        "REDACTED_EMAIL",
                        stored_str.contains("[REDACTED_EMAIL]"),
                        "johndoe@example.com should not appear",
                    ),
                    (
                        "REDACTED_SSN",
                        stored_str.contains("[REDACTED_SSN]"),
                        "123-45-6789 should not appear",
                    ),
                    (
                        "REDACTED_CARD",
                        stored_str.contains("[REDACTED_CARD]"),
                        "4111-1111-1111-1111 should not appear",
                    ),
                ];

                let mut failed = false;
                for (name, ok, msg) in &checks {
                    if *ok {
                        println!("[PASS] Check {} passed", name);
                    } else {
                        println!("[FAIL] Check {} failed — {}", name, msg);
                        failed = true;
                    }
                }

                if !stored_str.contains("johndoe@example.com")
                    && !stored_str.contains("123-45-6789")
                    && !stored_str.contains("4111-1111-1111-1111")
                {
                    println!("\nPII redaction: PASS");
                } else {
                    println!("\nPII redaction: FAIL — original PII found in stored data");
                    failed = true;
                }

                if failed {
                    bail!("Some checks failed");
                }
            }
        },
    }

    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn success_server(body: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        response_server("200 OK", &[], body).await
    }

    async fn response_server(
        status: &'static str,
        headers: &'static [(&'static str, &'static str)],
        body: &'static str,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 16 * 1024];
            let read = socket.read(&mut request).await.unwrap();
            request.truncate(read);
            let extra_headers = headers
                .iter()
                .map(|(name, value)| format!("{name}: {value}\r\n"))
                .collect::<String>();
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        (format!("http://{address}"), task)
    }

    #[test]
    fn parse_draft_step_accepts_installation_and_version() {
        let step = parse_draft_step("install-1:version-2").unwrap();
        assert_eq!(step["installation_id"], "install-1");
        assert_eq!(step["plugin_version_id"], "version-2");
        assert_eq!(step["enabled"], true);
        assert!(step["config_json"].is_null());
    }

    #[test]
    fn parse_draft_step_reads_config_file() {
        let dir = std::env::temp_dir().join(format!(
            "maskura-step-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.json");
        std::fs::write(&config, r#"{"field": "pii"}"#).unwrap();
        let raw = format!("install-1:version-2:{}", config.display());
        let step = parse_draft_step(&raw).unwrap();
        assert_eq!(step["config_json"]["field"], "pii");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn parse_draft_step_rejects_malformed_input() {
        assert!(parse_draft_step("only-one-part").is_err());
        assert!(parse_draft_step("a:b:c:d").is_err());
        assert!(parse_draft_step("").is_err());
    }

    #[test]
    fn hosted_api_path_scopes_to_the_workspace() {
        let api = HostedApi::new("http://localhost:9000/", "ws-abc", "token").unwrap();
        assert_eq!(
            api.path(&["filter-catalog"]).unwrap().as_str(),
            "http://localhost:9000/dashboard/api/workspaces/ws-abc/filter-catalog"
        );
    }

    #[test]
    fn hosted_api_percent_encodes_every_dynamic_path_segment() {
        let api = HostedApi::new("https://api.example/base", "ws/abc", "token").unwrap();
        assert_eq!(
            api.path(&["filter-assignments", "read/write", "buckets", "bucket name"])
                .unwrap()
                .as_str(),
            "https://api.example/base/dashboard/api/workspaces/ws%2Fabc/filter-assignments/read%2Fwrite/buckets/bucket%20name"
        );
    }

    #[test]
    fn hosted_token_is_never_fallback_to_data_plane_keys() {
        let api = HostedApi::new("http://localhost:9000", "ws-abc", "secret-token").unwrap();
        let headers = api.auth_headers().unwrap();
        assert_eq!(
            headers.get("Authorization").unwrap().to_str().unwrap(),
            "Bearer secret-token"
        );
        assert!(headers.get("x-maskura-access-key").is_none());
    }

    #[test]
    fn hosted_token_rejects_unapproved_non_loopback_http_destinations() {
        let error = HostedApi::new("http://api.example", "ws-abc", "secret-token")
            .err()
            .unwrap();
        assert!(error.to_string().contains("non-HTTPS, non-loopback"));
        assert!(!error.to_string().contains("secret-token"));
    }

    #[tokio::test]
    async fn hosted_client_does_not_follow_bearer_redirects() {
        let (gateway, request) = response_server(
            "302 Found",
            &[("Location", "http://api.example/collect")],
            "redirect",
        )
        .await;
        let api = HostedApi::new(&gateway, "ws-abc", "secret-token").unwrap();
        let error = api
            .get::<serde_json::Value>(&["filter-catalog"])
            .await
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<HostedHttpError>().unwrap().status,
            reqwest::StatusCode::FOUND
        );
        assert!(
            request
                .await
                .unwrap()
                .contains("authorization: Bearer secret-token\r\n")
        );
    }

    #[tokio::test]
    async fn hosted_conflicts_are_typed_as_stale_state() {
        let (gateway, request) = response_server("409 Conflict", &[], "assignment changed").await;
        let api = HostedApi::new(&gateway, "ws-abc", "secret-token").unwrap();
        let error = api
            .put_unit(
                &["filter-assignments", "write", "default"],
                &serde_json::json!({"pipeline_id": "pipeline-1", "lock_version": 1}),
            )
            .await
            .unwrap_err();
        let typed = error.downcast_ref::<HostedHttpError>().unwrap();
        assert_eq!(typed.status, reqwest::StatusCode::CONFLICT);
        assert!(error.to_string().contains("stale hosted state"));
        request.await.unwrap();
    }

    #[tokio::test]
    async fn hosted_unit_mutations_accept_text_and_empty_success_bodies() {
        let (gateway, put_request) = success_server("capability granted").await;
        let api = HostedApi::new(&gateway, "ws-abc", "secret-token").unwrap();
        api.put_unit(
            &[
                "filter-installations",
                "install-1",
                "capabilities",
                "stable_fields",
            ],
            &serde_json::json!({"version_id": "version-1"}),
        )
        .await
        .unwrap();
        let request = put_request.await.unwrap();
        assert!(request.starts_with("PUT /dashboard/api/workspaces/ws-abc/"));
        assert!(request.contains("authorization: Bearer secret-token\r\n"));

        let (gateway, delete_request) = success_server("").await;
        let api = HostedApi::new(&gateway, "ws-abc", "secret-token").unwrap();
        api.delete_unit(
            &["filter-assignments", "write", "buckets", "bucket-a"],
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        let request = delete_request.await.unwrap();
        assert!(request.starts_with("DELETE /dashboard/api/workspaces/ws-abc/"));
    }

    #[test]
    fn program_uses_the_maskura_name() {
        assert_eq!(Program.name(), "maskura");
    }

    #[test]
    fn cli_parses_hybrid_key_creation_and_decryption_paths() {
        let create = Cli::try_parse_from([
            "maskura",
            "key",
            "create",
            "--generate-encryption-key",
            "--private-key-out",
            "private.pem",
        ])
        .unwrap();
        assert!(matches!(
            create.command,
            Command::Key {
                cmd: KeyCmd::Create {
                    generate_encryption_key: true,
                    private_key_out: Some(path),
                    ..
                }
            } if path == std::path::Path::new("private.pem")
        ));

        let get =
            Cli::try_parse_from(["maskura", "get", "object.jsonl", "--decrypt", "private.pem"])
                .unwrap();
        assert!(matches!(
            get.command,
            Command::Get {
                decrypt: Some(path),
                ..
            } if path == std::path::Path::new("private.pem")
        ));
    }

    #[test]
    fn cli_parses_config_check_with_an_explicit_path() {
        let cli = Cli::try_parse_from([
            "maskura",
            "config",
            "--check",
            "--config",
            "/tmp/maskura.toml",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Config {
                check: true,
                config: Some(path),
            } if path == std::path::Path::new("/tmp/maskura.toml")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn private_key_files_are_create_new_and_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!(
            "maskura-private-key-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        write_private_key(&path, "private").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_private_key(&path, "replacement").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "private");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn pipeline_key_creation_does_not_overwrite_an_existing_file() {
        let path = std::env::temp_dir().join(format!(
            "maskura-pipeline-key-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, "existing key").unwrap();

        assert!(pipelines_init_key(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "existing key");

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn atomic_pipeline_output_is_complete_and_does_not_overwrite() {
        let dir = std::env::temp_dir().join(format!(
            "maskura-pipeline-output-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let output = dir.join("signed.toml");

        write_pipeline_atomically(&output, b"complete output", false).unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"complete output");
        assert!(write_pipeline_atomically(&output, b"replacement", false).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), b"complete output");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn atomic_pipeline_replacement_preserves_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!(
            "maskura-pipeline-replace-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let output = dir.join("pipeline.toml");
        std::fs::write(&output, "old").unwrap();
        std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o640)).unwrap();

        write_pipeline_atomically(&output, b"new", true).unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"new");
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hosted_env_names_are_canonical() {
        assert_eq!(HOSTED_WORKSPACE_ID_ENV.name(), "MASKURA_WORKSPACE_ID");
        assert_eq!(HOSTED_ACCESS_TOKEN_ENV.name(), "MASKURA_ACCESS_TOKEN");
    }
}

#[cfg(test)]
mod object_decrypt_tests {
    use super::*;
    use base64::Engine as _;
    use maskura_object_crypto::hybrid::generate_keypair;

    fn fixture_case(name: &str) -> (String, Vec<u8>, Vec<u8>, String) {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../object-crypto/tests/fixtures/whole-object-vectors.json");
        let raw = std::fs::read(path).expect("shared vectors fixture");
        let document: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let private_pem = document["recipient"]["private_pem"].as_str().unwrap().to_string();
        for case in document["cases"].as_array().unwrap() {
            if case["name"] == name {
                return (
                    case["seed_b64"].as_str().unwrap().to_string(),
                    base64::engine::general_purpose::STANDARD
                        .decode(case["plaintext_b64"].as_str().unwrap())
                        .unwrap(),
                    base64::engine::general_purpose::STANDARD
                        .decode(case["ciphertext_b64"].as_str().unwrap())
                        .unwrap(),
                    private_pem,
                );
            }
        }
        panic!("missing vector case {name}");
    }

    fn ok_stream(
        chunks: Vec<bytes::Bytes>,
    ) -> futures_util::stream::BoxStream<
        'static,
        Result<bytes::Bytes, std::io::Error>,
    > {
        use futures_util::StreamExt as _;
        futures_util::stream::iter(chunks.into_iter().map(Ok)).boxed()
    }

    #[tokio::test]
    async fn object_decrypt_reassembles_plaintext_from_wire_chunks() {
        let (_seed, plaintext, ciphertext, private_pem) = fixture_case("chunk-plus-one");
        // Split like the network would: 7-byte head probe plus ragged chunks.
        let head = ciphertext[..7].to_vec();
        let rest: Vec<bytes::Bytes> = ciphertext[7..]
            .chunks(5000)
            .map(<[u8]>::to_vec)
            .map(bytes::Bytes::from)
            .collect();
        let mut temp = decrypt_object_stream(ok_stream(rest), head, &private_pem)
            .await
            .expect("streaming decrypt");
        let path = temp.path.clone();
        let staged = temp.read_staged().unwrap();
        assert_eq!(staged, plaintext);
        drop(temp);
        assert!(!path.exists(), "staged plaintext must be removed on drop");
    }

    #[tokio::test]
    async fn truncated_download_fails_and_leaves_no_plaintext() {
        let (_seed, _plaintext, ciphertext, private_pem) = fixture_case("two-chunks-plus-three");
        let head = ciphertext[..40].to_vec();
        let truncated = ciphertext[40..ciphertext.len() - 30].to_vec();
        let error = decrypt_object_stream(
            ok_stream(vec![bytes::Bytes::from(truncated)]),
            head,
            &private_pem,
        )
        .await
        .expect_err("truncation must fail");
        assert!(format!("{error:?}").contains("envelope"));
    }

    #[tokio::test]
    async fn wrong_key_fails_with_the_header_key_id() {
        let (_seed, _plaintext, ciphertext, _pem) = fixture_case("one-byte");
        let (_, wrong) = generate_keypair([0xFE; 32], [0xFD; 64]);
        let head = ciphertext[..16].to_vec();
        let rest = ciphertext[16..].to_vec();
        let error = decrypt_object_stream(
            ok_stream(vec![bytes::Bytes::from(rest)]),
            head,
            &wrong.to_pem(),
        )
        .await
        .expect_err("wrong recipient must fail");
        let message = format!("{error:?}");
        assert!(message.contains("key id"), "{message}");
    }

    #[tokio::test]
    async fn tampered_ciphertext_fails_the_stream_decrypt() {
        let (_seed, _plaintext, ciphertext, private_pem) = fixture_case("exact-chunk");
        let mut tampered = ciphertext.clone();
        let position = tampered.len() / 2;
        tampered[position] ^= 0x80;
        let error = decrypt_object_stream(
            ok_stream(vec![bytes::Bytes::from(tampered[32..].to_vec())]),
            tampered[..32].to_vec(),
            &private_pem,
        )
        .await
        .expect_err("bit flip must fail");
        assert!(format!("{error:?}").contains("envelope"));
    }
}
