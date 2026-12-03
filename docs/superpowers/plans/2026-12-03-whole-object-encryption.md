# Whole-object encryption implementation plan

Status: Complete (Tasks 1-7 done locally; `just check` and `just pre-push`
passed on 2026-12-08 including RUSTSEC-2026-0620 fix via curve25519-dalek
5.1.0; publication intentionally not performed — awaiting a separate request)

**Goal:** Implement policy-required whole-object binary encryption with hybrid
post-quantum keys: a streaming Wasm `object-transformer` plugin, the `MSKURA01`
envelope format, gateway write/read/multipart paths, and client-side decryption
in the CLI and SDKs.

**Design:**
`docs/superpowers/specs/2026-12-03-whole-object-encryption-design.md`
(approved 2026-12-03; the spec is normative — re-read it before changing any
format, policy, or gateway behavior here).

## Resume state (read this first)

- Base: public `main` = merge commit `5ca66345` (PR #287), workspace version
  **v0.7.37**. Release target for this change is **v0.8.0**.
- Public workspace:
  `/Users/amitmor/ExternalProjects/maskura/.worktrees/whole-object-encryption`,
  bookmark `whole-object-encryption`. Spec commit: change `xqzksuuv`.
  Implementation proceeds in the child change (`jj new` was run after the
  spec; verify with `jj log`). Do **not** push without a separate request.
- Toolchain: pinned by `rust-toolchain.toml` to 1.97.0 with targets
  `wasm32-wasip1` and `wasm32-unknown-unknown`. A bare `rustc --version` in a
  fresh shell may print 1.98.1; `rustup show active-toolchain` confirms the
  override. Cargo picks the pinned toolchain automatically inside the worktree.
- Verification rhythm per task: `just check-fmt`, focused
  `cargo test -p <crate> ...`, then `cargo clippy -p <crate> --all-targets
  -- -D warnings`. Final gate: `just check`, `just build-plugins`,
  `just pre-push` (never a bare `jj git push`).
- The public default workspace has an unrelated modified `Cargo.toml`; never
  touch it. All work happens in this worktree only.

### Facts already proven (do not re-derive)

- `crates/gateway/src/hybrid.rs`: `X25519_KEY_LEN=32`, `MLKEM_EK_LEN=1184`,
  `MLKEM_CT_LEN=1088`, `ENC_DEK_LEN=1120`, `HYBRID_PUBLIC_KEY_LEN=1216`,
  `KDF_INFO = b"maskura/hybrid/envelope-dek/v1"`. `encapsulate_dek` takes
  `(x25519_eph, m)` and uses `encapsulate_deterministic`. PEM labels
  `MASKURA HYBRID PUBLIC KEY` / `MASKURA HYBRID PRIVATE KEY`; `decode_pem`
  trims whitespace inside the block. Move this file into
  `crates/object-crypto` and keep the gateway API path re-exporting it.
- Header math: 8+4+1+4+4+32+1120 = 1173 fixed bytes, + key ID (1–128). Max
  header 4096. AAD = SHA-256(header) || chunk_index u64 || flags u8 ||
  plaintext_length u32 || total_chunks u64 || total_plaintext_bytes u64.
- Workspace deps available: `hkdf`, `sha2`, `ml-kem 0.3`, `x25519-dalek 3`
  (default-features off), `aes-gcm` (alloc), `zeroize`, `hex`, `serde_json`,
  `rand`. The envelope plugin pins `base64 0.23`; `aes-gcm` there uses
  `default-features = false, features = ["aes", "alloc"]`.
- `PipelineStep`/`PipelineResolution` (`crates/gateway/src/pipeline.rs`) use
  custom `Deserialize` companions (`PersistedPipelineStep`,
  `PersistedPipelineResolution`) — add `world` and `scope` to BOTH the derive
  serializer and the persisted deserializers.
- `resolution_fingerprint` (plain) is the shared static + byte-preserving +
  local-appliance wrapper; `resolution_fingerprint_with_generation` and
  `..._with_assignment` delegate down when their extra inputs are absent. Keep
  all three byte-identical for `scope = normal`; add new scope-aware variants
  instead of editing these.
- `crates/gateway/src/server/pipeline_scope.rs`: `ScopedResolution {
  resolution, byte_preserving }`, `byte_preserving_covers_async` (swallows
  resolver errors — must change), `resolve_request_pipeline` (returns
  byte_preserving=true for ANY `resolve_for_key` hit — must become scope
  aware), `byte_preserving_backend_rejection` (apply only to
  `BytePreserving`).
- Call sites of `resolve_request_pipeline` today: `s3_put_inner`
  (s3_upload.rs ~1297), `s3_get` (~1986), `s3_head` (~2542), multipart
  initiate (`?uploads` branch ~3491). `streaming_single_put` re-derives
  coverage via `byte_preserving_covers_async` (~359) and branches on
  `!byte_preserving` for Iceberg/Lance/Avro/format dispatch.
  `complete_staged_multipart` (multipart.rs ~934) also calls
  `byte_preserving_covers_async` (~990) AFTER building the snapshot, and
  Lance/Avro completions read `content-type` from the snapshot.
- `MultipartSnapshot` (`multipart_staging/types.rs`) derives
  `Serialize/Deserialize/Debug` (Debug leaks new secret fields — needs a
  manual impl or `#[serde(skip)]`-style wrapper type that redacts).
  Postgres maps columns one-by-one in `multipart_staging/postgres.rs`
  (`upload_model` ~148, `upload_from_model` ~241); entity is
  `crates/gateway/src/entity/multipart_upload.rs`. `completion_fingerprint`
  (types.rs ~268) hashes a fixed JSON field set — `encryption_seed` stays OUT
  of it (it is upload-constant; the binding digest covers the resolution
  fingerprint).
- `crate::transaction::metadata`: `RESERVED_PROVIDER_NAMES` list +
  `valid_user_name` rejection + `decode` allow-list (only content-type,
  ENCODING_KEY, four internal keys, and `:maskura:user:` prefixed names). The
  three marker names go into `RESERVED_PROVIDER_NAMES`. Note `decode` maps
  `:maskura:user:maskura-encryption` to user metadata `maskura-encryption` and
  revalidates via `valid_user_name` — since reserved names are rejected there,
  the gateway must add markers through a trusted encoder entry point, not by
  pre-seeding the user map. `multipart_stored_metadata` (server/multipart.rs
  ~181) is the replay path and must reject the three names as well;
  `single_put_stored_metadata` keeps reserved names present (even unreadable
  values) so pre-sink `encode_with_representation` rejects them — same pattern
  for the new names.
- Multipart seed wrapping provider: `MultipartStaging.wrapping: Arc<dyn
  KeyWrapping>` (server/multipart.rs ~14); `KeyWrapping` trait in
  `key_cipher.rs` has no AAD — bind via versioned payload + post-unwrap
  binding digest check.
- Pipeline config schema (`crates/pipeline-config/src/schema.rs`):
  `PipelineFile` is `deny_unknown_fields`; add `encryption: Vec<EncryptionRule>`
  with `#[serde(default, skip_serializing_if = "Vec::is_empty")]` so old files
  keep identical canonical bodies and revisions. Identity section validation
  (`each_step` + unused-entry check) must include encryption rules as uses;
  `config_hash_of` = SHA-256 of canonical JSON text.
- `PluginRegistry` (gateway): `TRANSFORMER_WORLD = "maskura:plugin/transformer@0.1.0"`;
  `Plugin { engine: Arc<FilterEngine> }` and import paths validate the world
  (~line 450). `snapshot_for` (~725) builds `PipelineSnapshot { plugins,
  limits, executor, fingerprint, revision }`; `constrained`,
  `guest_memory_reservation`, `pipeline_evidence`, `start_session*` all read
  `plugins`. Object slot = separate `Option<ObjectSnapshotPlugin>` field.
- wasm-runtime: `bindgen!` per world module (transformer at crate root,
  binary-reductor in its own module). `RuntimeComponent::compile(bytes,
  limits, NoHostImports)` already supports the no-imports profile
  (BinaryReductorEngine uses it, binary_reductor.rs ~150).
  `build_context` currently always calls `fresh_entropy_seed()` when granted —
  object sessions must pass an explicit seed instead (add a seed-carrying
  start API; do not change transformer behavior).
- `object_max_processed_bytes` (server/auth.rs ~137) is already
  `source_body_limits.max_bytes.max(max_pipeline_output_bytes)` — reuse it for
  encrypted raw reads instead of `source_body_limits.max_bytes`.
- `s3_get`/`s3_head` reject `CONFIG_INVALID` resolution errors as
  `access_denied` already; encrypted reads resolve `scope = encrypted` with
  explicit passthrough, so `transformed_read == false` and the raw path runs —
  the marker gate is NEW code on that raw path, not in `open_backend_object`.
- SDK overlay: `sdks/overlay/<lang>/` high-level client is re-applied by
  `scripts/generate-sdks.sh` after openapi-generator; extend
  `highlevel.py`/`highlevel.ts` `decrypt_payload`/`decryptPayload` with
  `MSKURA01` detection there (hand-written overlay code, regenerable).
- Task 3+4 landed (change `qrmyrkky`): `PipelineScope {Normal, Encrypted}` +
  `PipelineStep.world` (both omitted from serialization at defaults; custom
  deserializers carry them; existing fingerprint/compat tests still pass).
  `verify_fingerprint` now runs `verify_shape` BEFORE the digest compare.
  `resolution_fingerprint_scoped(direction, revision, steps,
  explicit_passthrough, limits, policy_generation, assignment_id, scope)` is
  the single scope-aware creator: Normal delegates byte-identically.
  `TRANSFORMER_WORLD`/`OBJECT_WORLD` are now `pub` in plugin_registry.
  Schema: `[[encryption]]` + `EncryptionRule` (normalized prefix, canonical
  config JSON, `select_encryption`) + identity integration;
  `SignedTomlPipelineResolver::resolve_for_key` builds both encrypted shapes;
  startup overlap lives in `byte_preserving_scopes_from` (now 4 args) using
  `BytePreservingScopes::overlaps_prefix` + `ConfiguredPipelineFile::
  encryption_scopes()`. Snapshot object slot: `snapshot_for_encrypted`,
  `start_object_session*` (config_json is INJECTED from the frozen resolution
  — callers cannot override it), record-session rejection, evidence includes
  the object hash, `registry::object_slot_tests` covers the vector parity
  through the snapshot path.
- jj caution: `jj undo` reverts disk content to the undone snapshot (it
  deleted the regenerated fixture once). Prefer `jj describe`/`commit`
  recovery over undo; regenerate fixtures with the `--ignored` test if lost.

- Migrations are sequential `.sql` under workspace-root `migrations/`
  (`sqlx::migrate!`). Next timestamp must be > `20261008000001`.
- Worktree environment: this worktree needs a `target` symlink to
  `/Users/amitmor/ExternalProjects/maskura-target` (cargo resolves the shared
  target dir via the main checkout's VCS-excluded `.cargo/config.toml`;
  `just build-plugins` reads `$ROOT/target/...`). The symlink was created
  2026-12-03; recreate it if the worktree is rebuilt.
- Task 1 landed (change `umyxmonk`): `crates/object-crypto` with hybrid
  (info-parameterized `encapsulate_dek_with_info` /
  `decapsulate_dek_with_info`, `fingerprint()`, `public_key()`), `seed`
  (HKDF expansion + nonce builder), `envelope` (Header/Encryptor/Decryptor +
  `decrypt_bytes` + error matrix), 23 unit tests +
  `tests/whole_object_vectors.rs` with the committed base64 fixture
  `crates/object-crypto/tests/fixtures/whole-object-vectors.json`
  (`maskura-whole-object-vectors-v1`; regenerate with the `--ignored` test).
  Gateway `hybrid.rs` is now a pure re-export shim; gateway lib +
  `encrypt_roundtrip` (4 tests) green. Frame on-disk size is
  `5 + plaintext + 16` (21 overhead), not `5 + plaintext`.

## Tasks

### Task 1 — `crates/object-crypto` (shared Rust crypto + format)

- New workspace member `maskura-object-crypto` (path dep + workspace
  dependency entry). Modules: `hybrid` (moved code, KDF-info-parameterized
  `encapsulate_dek_with_info` / `decapsulate_dek_with_info`; existing
  `encapsulate_dek` keeps `envelope-dek/v1`), `seed` (HKDF expansion with the
  three recorded labels; 32-byte input, outputs x25519_eph, mlkem_coin,
  4-byte nonce prefix), `envelope` (`Header` encode/decode with the exact
  1173+len rules, `Encryptor`, `Decryptor` streaming frame state machine with
  the AAD matrix), `vectors` (golden vector JSON: keypair seeds, object seed,
  plaintext sizes [], header hex, frames hex, expected errors).
- Gateway `hybrid.rs` becomes a re-export shim (`pub use
  maskura_object_crypto::hybrid::*;`) so every existing import path and test
  stays green. Add the crate to `crates/gateway/Cargo.toml`.
- Tests: full format matrix from the spec (empty..large, truncation at every
  boundary, reorder/dup/bitflip/trailing, wrong key, AAD field tampering,
  nonce uniqueness, deterministic seed expansion). Golden vectors committed
  under `tests/fixtures/object-envelope/` for CLI/SDK cross-checking.
- Gate: `cargo test -p maskura-object-crypto -p maskura-gateway hybrid`,
  clippy both crates.

### Task 2 — object world: WIT, plugin SDK, runtime engine, official plugin

- `crates/plugin-sdk/wit/world.wit`: add `object-transformer` world exactly as
  the spec block. plugin-sdk `lib.rs`: second `wit_bindgen::generate!` module
  with its own export macro (`export_object_plugin`), re-export object
  `Context/Operation/Guest` (object trait name: `ObjectGuest` to avoid the
  clash).
- `crates/wasm-runtime`: `object.rs` — `ObjectFilterEngine` +
  `ObjectSession` (`begin(context, entropy_seed)`, `update(chunk) ->
  Vec<u8>` with per-call bound `input+chunk+21`, `finish()` bound `chunk+21`,
  bounds checked host-side on returned lengths; reuse `RuntimeComponent`,
  `NoHostImports`, fuel/epoch/cancellation machinery; validate object world
  exports at construction). Export from lib.rs. Tests with a new
  `tests/plugins/object-transformer` fixture component (script-driven
  behavior for bound/limit tests + real-crypto parity via Task 1 vectors).
- `plugins/crypto/whole-object-encrypt/`: cdylib on the object world, deps
  `maskura-plugin-sdk` + `maskura-object-crypto`; `plugin.toml` declaring
  world `maskura:plugin/object-transformer@0.1.0`; read op rejects; emits
  exactly the shared-vector bytes for a fixed seed/config. Register in
  `scripts/build-plugins.sh` + justfile if the script enumerates components.
- Gate: `just build-plugins`, runtime + plugin crate tests.

### Task 3 — policy schema, resolution shapes, scope-aware fingerprints, snapshot slot

- `maskura-pipeline-config`: `[[encryption]]` section (fields, normalization,
  validation, duplicate/ambiguity checks, identity uses + config_hash,
  selection order helper). Canonical JSON encryption config builder shared
  with gateway.
- `gateway/pipeline.rs`: `PipelineStep.world` (default transformer, skip on
  serialize, deserializer support), `PipelineResolution.scope` enum
  (normal omitted), shape validation inside `verify_fingerprint`, new
  `resolution_fingerprint_with_scope*` creation helpers; `pipeline_requires_passthrough`
  unchanged for normal.
- `gateway/pipeline_config.rs`: build encrypted write/read resolutions in
  `resolve_for_key` (prefix selection, workspace-over-global), verify identity
  digests, fail closed on wrong world/digest. Byte-preserving overlap startup
  check against `MASKURA_BYTE_PRESERVING_SCOPES` + `validate_all`.
- `gateway/plugin_registry.rs`: object-world import allowed only through
  policy paths (catalog keeps rejecting non-transformer worlds at import —
  object components load via a dedicated import entry used by
  `snapshot_for`/`engine_for_object`); `PipelineSnapshot` object slot,
  `snapshot_for` shape branch, `start_object_session`, reservation/constrained/
  evidence inclusion, `snapshot()`/`enabled_catalog()` exclusion of object
  plugins, `TRANSFORMER_WORLD` + `OBJECT_WORLD` constants.
- Tests: schema matrix, fingerprint compatibility (static/hosted vectors
  unchanged), resolution shape acceptance/rejection, snapshot slot behavior.

### Task 4 — gateway request paths

- Scope modes: `RequestScope {Normal, BytePreserving, Encrypted}` in
  `pipeline_scope.rs`; `resolve_request_pipeline` returns it; new
  `request_scope_covers_async` propagates resolver errors; update the four
  `resolve_request_pipeline` call sites + `streaming_single_put` +
  `complete_staged_multipart` to thread the mode (no second resolution).
- Marker reservation: add the three names to `RESERVED_PROVIDER_NAMES`;
  trusted `encode_encrypted(...)` entry point in `transaction/metadata.rs`;
  replay rejection in `multipart_stored_metadata`; GET/HEAD response path
  shows markers as ordinary `x-amz-meta-*`.
- Single PUT: `Encrypted` branch in `streaming_single_put` before Iceberg —
  `streaming_encrypted_single_put` (fresh 32-byte seed, header validation
  against config, chunked `update`, single final frame check, dual byte
  accounting, usage/evidence with object hash, sink abort on all errors).
  Reject in `s3_put_inner` when `Encrypted` + final-output validation.
- Reads: `Encrypted` raw GET/HEAD — reject `partNumber` (400) before open;
  marker + key-ID-format gate after open (403 + body drop); ciphertext-aware
  limit via `object_max_processed_bytes`.
- Multipart initiate: capture resolution scope; for `Encrypted` skip table
  rejection, generate upload id first, wrap seed payload
  `{version, seed, binding}` with `staging.wrapping`, store
  `MultipartSnapshot.encryption_seed` (redacted Debug, `skip_serializing_if`
  None), validation-before-registration ordering.
- Migration `2026XXXXXX_multipart_encryption_seed.sql`: nullable
  `encryption_seed BYTEA` + entity column + both Postgres mappings; file
  repos unchanged (snapshot JSON).
- Completion: frozen-scope branch before current-scope lookup; normal-frozen +
  now-Encrypted → fail closed; encrypted path `complete_staged_encrypted_multipart`:
  unwrap+verify binding, derive completion seed (canonical selected-parts
  digest), stream selected parts through ONE object session (no boundary
  flush, `Format::Binary`-style raw writes), existing coordinator publish,
  retry-stable precommit evidence (`duration_ms = 0`, reuse durable evidence).
- Encrypted completion metadata: `application/octet-stream` + three markers
  through the trusted encoder; part ETags/checksums unchanged.
- Tests: everything in the spec "Tests → Gateway" list, frontdoor-style
  (in-memory/file backends) + a stub signed resolver; marker, scope-mode,
  migration round-trip, and nonce-reuse/retry cases.

### Task 5 — CLI + SDK decryption

- CLI: `maskura put` streams from disk (file body, no full read);
  `maskura get --decrypt <pem>` sniffs `MSKURA01`, streams response→`Decryptor`
  into a private temp file (0600), verifies final frame, then publishes to
  stdout/destination; fingerprint mismatch reports header key ID; keeps
  JSON field-envelope path. Uses `maskura-object-crypto` + shared vectors.
- SDK overlays: Python `highlevel.py` + TypeScript `highlevel.ts`
  decrypt auto-detect (`MSKURA01` → new decoder; ML-KEM/X25519/AES-GCM via
  the client crypto already used for field envelopes — extend with
  whole-object KDF info + seed expansion + frame AAD), file/stream helpers,
  no plaintext until final frame verified. Vector-driven unit tests in
  `sdks/python/test` + `sdks/typescript` test setup if present.
- Gate: CLI tests + overlay tests against committed fixtures.

### Task 6 — ADR, docs, version

- `docs/adr/0039-whole-object-encryption.md` (template from OWNERS.md),
  cross-linked ADR 0038/0021/0011 notes where scope semantics change.
- Update `docs/encryption.md`, `docs/security.md`, pipeline config docs,
  plugin authoring docs (new world), CLI docs; examples if relevant.
- Workspace version → 0.8.0 (`Cargo.toml` + any surfaces
  `scripts/check-release-contract.py` validates).

### Task 7 — full gate + handoff

- `just check`, `just build-plugins`, `just pre-push`; fix fallout.
- Report status to the user. NO push/deploy/merge without a separate request.

- Task 4 also landed in `qrmyrkky`: `RequestScope {Normal, BytePreserving,
  Encrypted}` in pipeline_scope.rs (`resolve_request_pipeline` returns
  `ScopedResolution { resolution, scope }`; `request_scope_covers_async`
  propagates resolver errors; `byte_preserving_backend_rejection` is
  BytePreserving-only), `streaming_encrypted_single_put` +
  `EncryptionStepConfig`/header+frame validation + `write_encrypted_output`
  in s3_upload.rs, ingestion `reserved_marker_rejection` (PUT, part upload,
  multipart create), metadata trusted encoder `encode_with_encryption_markers`
  + `ENCRYPTION_MARKER_NAMES` reserved + decode-allow +
  `encode_key_id_hex`/`decode_key_id_hex`, `MultipartStoredMetadata.
  encryption_markers`, GET/HEAD marker gate (403) + partNumber (400) +
  `ciphertext_read_limits`, multipart initiate seed wrap (upload-id-first
  ordering, validation-before-registration) + `encryption_seed` BYTEA
  migration/entity/both mappings, `complete_staged_encrypted_multipart`
  (binding-verified unwrap, per-completion seed, duration_ms=0 evidence),
  pre-rule completion refusal. Object engines compile via
  `ObjectFilterEngine::with_pipeline_fuel` (per-call fuel = pipeline fuel,
  cumulative unbounded; portable-Wasm AES-GCM costs ~615 fuel/byte, measured).
  Tests: `s3_frontdoor_test/whole_object.rs` + `tests/whole_object_multipart.rs`.
- Task 5 landed in `nwwskwyr`: CLI put streams from disk
  (`s3_put_stream`/ReaderStream), `maskura get --decrypt` sniffs `MSKURA01`
  and streams through `ObjectEnvelopeDecryptor` into a 0600 temp file
  (`TempPlain`, publish only after finish; Drop cleans up); CLI unit tests
  cover vector streaming, truncation, wrong key, bit flips. Python overlay:
  `ObjectEnvelopeDecryptor` + `decrypt_object_response` (staged file +
  os.replace) + auto-detect in `decrypt_payload`; tests in both overlay and
  generated trees. TypeScript overlay: `ObjectEnvelopeDecryptor` class +
  `decryptObjectPayload` + auto-detect; node --test vector/mutation suites.
  `sdks/typescript/highlevel.ts` + `sdks/python/...` synced with overlays
  (generate-sdks re-applies the same copies).

## Final delivery state (local)

- Stack on bookmark `whole-object-encryption`: `xqzksuuv` (spec) ->
  `zrvwnoss` (plan) -> `umyxmonk` (crate + world + runtime + official plugin)
  -> `qrmyrkky` (policy + scope modes + single-PUT/reads/multipart gateway
  paths + seed migration) -> `nwwskwyr` (CLI + Python + TS decryption) ->
  `uuzzzlnk` (ADR 0039 + docs + v0.8.0 release contract + lock/security pin).
- Gate results: `just check` green; `just pre-push` green (exit 0) — advisories
  (incl. new RUSTSEC-2026-0620 fix), bans, licenses, sources, pip/npm audits,
  immutable CI references.
- Deferred follow-ups (private repo): hosted control-plane policy generation /
  enrollment UI; plaintext range reads (open decision in the spec).
