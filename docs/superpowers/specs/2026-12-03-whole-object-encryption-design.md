# Whole-object encryption with hybrid post-quantum keys

Status: Proposed design, approved in conversation on 2026-12-03. Implementation
not started. Public engine, official Wasm plugin, CLI, and SDK scope. Hosted
control-plane wiring is a separate private-repository change.

## Summary

Add a policy-required, whole-object encryption mode for arbitrary binary files.
The gateway encrypts the complete object on write with a fresh data key. A
normal S3 GET returns the stored ciphertext. The CLI and SDKs decrypt locally
with the client-held private key.

The feature uses a new `object-transformer` Wasm world and a new official
`whole-object-encrypt` plugin. It does not use the record-oriented `transformer`
world. The encrypted format is a new streaming binary envelope, not the existing
JSON field-envelope format.

## Goals

- Encrypt every byte of an object, regardless of content type.
- Use the existing hybrid X25519 + ML-KEM-768 key establishment and
  AES-256-GCM authenticated encryption.
- Require encryption by signed policy for a workspace, bucket, and optional key
  prefix. A matching write must encrypt or fail; there is no plaintext fallback.
- Let the policy name the recipient key. The gateway receives only the public
  key. The private key never leaves the client.
- Support single PUT and multipart uploads with bounded memory.
- Detect truncation, reordering, modified headers, trailing data, and malformed
  frames during client-side decryption.
- Keep normal S3 reads useful as ciphertext reads: GET returns ciphertext, HEAD
  returns ciphertext metadata, and Range returns ciphertext ranges.
- Provide matching decryption in the CLI, Python SDK, and TypeScript SDK.

## Non-goals

- No server-side decryption and no private-key upload.
- No plaintext range reads. A range of an encrypted object is a range of
  ciphertext.
- No encryption of S3 user metadata, tags, or object keys. Those remain visible.
  Object content type is stored as `application/octet-stream`; the original
  content type is retained in a non-secret metadata marker.
- No automatic re-encryption of old objects after key rotation or after an
  encryption rule is added. A pre-existing object without the encryption marker
  is not served through an encrypted read scope; it must be rewritten from a
  trusted source before it becomes readable through that scope.
- No multi-recipient encryption in v1. A rule has one active recipient key.
- No part-number reads for encrypted objects. A completed encrypted multipart
  upload is one envelope and has no ciphertext part map. `partNumber` requests
  are rejected instead of silently returning the whole object. Range reads
  remain supported.
- No hosted control-plane UI or policy-generation changes in this repository.
  The public resolver contract supports that follow-up.
- No attempt to make the record pipeline process ciphertext.

## User-visible behavior

### Write

1. Resolve policy before consuming the body. Resolve the request scope once and
   carry it through dispatch; do not re-resolve it inside format or table
   adapters.
2. If an encryption rule matches, require the configured plugin and recipient
   public key. Reject the write if either is missing or invalid.
3. Reject representation `Content-Encoding`. The only accepted value is the
   transport token `aws-chunked` when the existing body verifier consumes it.
   Transport framing is never stored as the ciphertext representation.
4. Stream the request body through the object plugin. Write only plugin output
   to the storage sink. The host supplies a fresh 32-byte seed for a single
   PUT; multipart completion derives its seed as described below.
5. Store `Content-Type: application/octet-stream` and these metadata markers:
   - `x-amz-meta-maskura-encryption: whole-object-v1`
   - `x-amz-meta-maskura-key-id: <lowercase hex of the UTF-8 key ID>`
   - `x-amz-meta-maskura-original-content-type: <original content type>`

   The key ID is hex-encoded so every valid UTF-8 key ID has an exact,
   header-safe representation. The binary envelope carries the UTF-8 bytes
   directly. The original content type defaults to
   `application/octet-stream` when the request omitted it.

   These three names are reserved at request ingestion. Caller-supplied values
   are rejected on every write, not only encrypted writes. The metadata codec
   therefore has separate customer and trusted entry points: the customer entry
   point rejects these names, while the trusted encrypted-metadata builder is
   the only caller allowed to add them, after validation. They are stored in the
   user-metadata namespace and survive the existing S3, file, and managed
   metadata paths. The multipart replay path (`multipart_stored_metadata`)
   rejects them in an initiation snapshot; encrypted multipart completion adds
   them only after that replay validation, so a snapshot cannot smuggle
   caller-supplied markers into a completed object.
6. On any plugin, integrity, limit, or storage failure, abort the sink. No
   plaintext object is published.

`Content-MD5` and request-body integrity checks still apply to the plaintext
request body. The stored ETag and checksum describe the ciphertext, as they do
for other transformed writes. Multipart part ETags and part checksums still
describe the staged plaintext parts; the completed object checksum describes
the ciphertext.

### Read

- A matching read resolves to explicit raw passthrough with `scope = encrypted`.
  It does not run a record pipeline and does not use the byte-preserving
  managed-storage rejection. Encryption is a transform, so managed storage is
  an allowed destination.
- GET returns the stored ciphertext. HEAD returns ciphertext size, ETag, and
  metadata. Range returns ciphertext ranges. None of them produces plaintext.
- An encrypted read requires the stored marker
  `x-amz-meta-maskura-encryption: whole-object-v1` and a well-formed key-ID
  marker. The key-ID marker must be 2–256 lowercase hexadecimal characters
  (an even number of digits), decoding to 1–128 bytes of valid UTF-8 without
  control characters. A missing, unknown, or malformed marker fails closed with
  `403 AccessDenied` and no body. GET enforces this on the opened object's
  metadata before constructing the response and drops the source body on
  failure; HEAD enforces it on the HEAD metadata. This prevents a pre-rule
  plaintext object from being served as if it were protected. The marker is an
  operational guard, not cryptographic proof; client-side envelope verification
  remains authoritative.
- The marker key ID does not have to match the current rule. Old ciphertext
  remains readable after key rotation.
- `partNumber` is rejected with `400 InvalidRequest` for encrypted GET and HEAD
  requests, before opening the object. Range is the supported way to read a
  ciphertext slice. Normal, non-encrypted objects keep their existing behavior.
- Encrypted raw reads use the ciphertext-aware limit
  `max(source_body_limits.max_bytes, max_pipeline_output_bytes)` for body
  counting and HEAD size checks. A valid ciphertext must not become unreadable
  because framing pushed it above the plaintext source limit.
- `x-maskura-process: read` does not decrypt. Decryption is always client-side.

### Key rotation

- Replace the rule's `key_id` and `public_key` for new writes.
- Keep old private keys. Existing objects carry their original key ID and
  public-key fingerprint in the encrypted header.
- In-flight multipart uploads keep the policy and recipient key frozen at
  initiation. Completion uses that frozen policy, not the current rule.

## Architecture

```
write request
    │
    ▼
policy resolution ──► object-transformer Wasm plugin ──► encrypted sink
    │                       │
    │                       ├─ begin: header + wrapped data key
    │                       ├─ update: bounded plaintext chunks → frames
    │                       └─ finish: final authenticated frame
    ▼
normal S3 GET returns ciphertext
    │
    ▼
CLI / SDK private key ──► local decryption ──► original bytes
```

The gateway never receives the private key. It sees plaintext transiently
while encryption runs, just as it does for field transforms. Wasm isolation
constrains the plugin; it does not protect plaintext from a malicious gateway
operator.

## New Wasm world

Add to `crates/plugin-sdk/wit/world.wit`:

```wit
world object-transformer {
  enum operation {
    write,
    read,
  }

  record context {
    format: string,
    content-type: string,
    operation: operation,
    policy-version: u64,
    config-json: option<string>,
    public-key-pem: option<string>,
    entropy-seed: option<list<u8>>,
  }

  export begin: func(context: context) -> result<list<u8>, string>;
  export update: func(chunk: list<u8>) -> result<list<u8>, string>;
  export finish: func() -> result<list<u8>, string>;
}
```

- `begin` returns the complete envelope header.
- `update` accepts a bounded plaintext chunk and returns zero or more complete
  non-final ciphertext frames. It may retain a partial chunk between calls, but
  it must never emit the final frame.
- `finish` emits exactly one final authenticated frame, including for an empty
  object.
- Each object gets a fresh component instance. The host supplies the 32-byte
  entropy seed explicitly through `start_object_session`; the runtime must not
  replace it with its own random value. Single PUT generates a fresh seed.
  Multipart completion supplies the deterministic seed described below.
  Existing transformer sessions keep their current host-generated seed
  behavior. Seed copies held by the host are zeroized after `begin` and after
  use.
- The recipient public key is supplied only in `config-json`. The host must not
  substitute the API key's bound public key through `public-key-pem`.
- The plugin SDK generates a separate object-world guest trait and export macro.
  The existing transformer guest API stays unchanged.
- The host feeds `update` in slices no larger than the configured chunk size.
  It enforces a `begin` bound of 4096 bytes, an `update` bound of
  `input_length + chunk_size + 21` bytes, and a `finish` bound of
  `chunk_size + 21` bytes (21 bytes is the frame header plus GCM tag), as well
  as the total output limit.
- The host enforces per-call output bounds, fuel, deadlines, cancellation, and
  guest-memory limits. The plugin has no storage, network, environment, or
  private-key access. It uses the `NoHostImports` runtime profile.
- The plugin rejects `operation = read`; the gateway never invokes it for reads.

## Binary envelope format

All integers are big-endian. The format is versioned by its magic bytes.

### Header

| Field | Size | Meaning |
|---|---:|---|
| magic | 8 bytes | ASCII `MSKURA01` |
| header length | 4 bytes | Total header length, including magic and this field |
| key ID length | 1 byte | 1–128 |
| chunk size | 4 bytes | Plaintext bytes per non-final frame |
| nonce prefix | 4 bytes | Derived from the object seed |
| public-key fingerprint | 32 bytes | SHA-256 of the raw hybrid public key |
| wrapped data key | 1120 bytes | X25519 ephemeral public key + ML-KEM-768 ciphertext |
| key ID | variable | UTF-8, 1–128 bytes |

The header is exactly 1173 + key-ID-length bytes. The maximum accepted header
is 4096 bytes. A decoder rejects a header whose length field is not exactly
the length implied by its key ID. The public-key fingerprint is SHA-256 over
the raw public-key bytes (`x25519_public || mlkem_encapsulation_key`).

Where this document says `canonical_json`, it means UTF-8 JSON with object keys
sorted lexicographically and no insignificant whitespace, matching the
repository's existing `serde_json` map encoding. Array order is preserved.

### Frames

Each frame is:

| Field | Size | Meaning |
|---|---:|---|
| flags | 1 byte | Bit 0 = final; all other bits must be zero |
| ciphertext length | 4 bytes | Ciphertext plus 16-byte authentication tag |
| ciphertext | variable | AES-256-GCM output |

- Non-final frames must contain exactly `chunk_size` plaintext bytes.
- The final frame contains 0 to `chunk_size` plaintext bytes.
- An empty object has one final frame with zero plaintext bytes.
- A file whose size is an exact multiple of `chunk_size` still has a final empty
  frame.
- `nonce = nonce_prefix || chunk_index` (4 + 8 = 12 bytes), with `chunk_index`
  starting at zero.
- Each object uses a fresh data key, so nonce prefixes are independent across
  objects and counters are unique within an object.

### Authentication

For every frame, the AES-GCM additional authenticated data is:

```text
SHA-256(header bytes)
|| chunk_index (u64)
|| flags (u8)
|| plaintext_length (u32)
|| total_chunks (u64)
|| total_plaintext_bytes (u64)
```

`total_chunks` and `total_plaintext_bytes` are zero for non-final frames. For
the final frame they contain the complete object totals. This binds the header,
chunk order, final marker, and complete length to the ciphertext.

Decoders must reject:

- bad magic, unsupported version, oversized header, invalid key ID, invalid
  chunk size, or trailing header bytes;
- non-final frames with the wrong plaintext length;
- frames after the final frame;
- truncated frames or a missing final frame;
- reordered or duplicated frames;
- modified header, key ID, chunk size, nonce prefix, or wrapped key;
- trailing bytes after the final frame;
- authentication failure or a private key whose fingerprint does not match.

### Key establishment

The plugin derives a fresh data key per object using the existing hybrid
construction:

- X25519 ECDH and ML-KEM-768 shared secrets are combined with HKDF-SHA256.
- The whole-object KDF info string is
  `maskura/hybrid/whole-object-dek/v1`, distinct from field envelopes.
- The wrapped data key is the X25519 ephemeral public key followed by the
  ML-KEM-768 ciphertext (1120 bytes).
- AES-256-GCM encrypts each frame with the derived data key.

The 32-byte object seed is expanded deterministically so the official plugin
and shared test vectors agree:

```text
seed_prk   = HKDF-Extract(salt = None, ikm = object_seed)
x25519_eph = HKDF-Expand(seed_prk,
                         "maskura/whole-object-seed/x25519/v1", 32)
mlkem_coin = HKDF-Expand(seed_prk,
                         "maskura/whole-object-seed/ml-kem/v1", 32)
nonce_pref = HKDF-Expand(seed_prk,
                         "maskura/whole-object-seed/nonce-prefix/v1", 4)
```

`x25519_eph` and `mlkem_coin` are passed to the existing deterministic hybrid
encapsulation operation with the whole-object KDF info. The nonce prefix is
stored in the header. A fresh seed therefore gives a fresh data key, while a
multipart retry with the same completion seed reproduces the same ciphertext.

`maskura-object-crypto` exposes a KDF-info-parameterized encapsulation and
decapsulation API. The gateway's existing field-envelope API keeps
`maskura/hybrid/envelope-dek/v1`; the whole-object API uses
`maskura/hybrid/whole-object-dek/v1`.

## Policy configuration

Add a top-level `[[encryption]]` array to the signed pipeline file. Example:

```toml
[[encryption]]
bucket = "customer-data"
prefix = "exports/"
plugin = "whole-object-encrypt:1.0.0"
key_id = "team-2026-01"
public_key = """-----BEGIN MASKURA HYBRID PUBLIC KEY-----
...
-----END MASKURA HYBRID PUBLIC KEY-----"""
chunk_size = 1048576
```

Fields:

- `workspace` (optional): exact workspace ID. If omitted, the rule is global
  and applies to every workspace in a self-hosted deployment. Hosted
  control-plane integration must scope rules explicitly.
- `bucket` (required): exact bucket name.
- `prefix` (optional, default empty): empty means the whole bucket. Otherwise
  it is a segment-aligned key prefix; `exports` and `exports/` normalize to
  `exports/`. A normalized prefix matches the key `exports` and keys below
  `exports/`, but not `exports-old/...`.
- `plugin` (required): exactly pinned plugin reference. The resolved component
  must use `maskura:plugin/object-transformer@0.1.0`.
- `key_id` (required): 1–128 UTF-8 bytes, no control characters.
- `public_key` (required): a `MASKURA HYBRID PUBLIC KEY` PEM block.
- `chunk_size` (optional): default 1 MiB; allowed range 64 KiB–4 MiB.

Validation:

- Reject malformed workspace/bucket/prefix values, duplicate or ambiguous
  rules, invalid public keys, invalid chunk sizes, unpinned plugins, and plugins
  with the wrong world.
- Normalize prefixes before comparing them. Reject exact duplicate
  workspace/bucket/prefix rules. A global rule and a workspace-specific rule
  with the same bucket/prefix may coexist.
- Selection is deterministic:
  1. The longest matching normalized prefix wins.
  2. At equal prefix length, the exact-workspace rule wins over a global rule.
  3. A remaining tie is a startup error.
- If `identity` is present, every encryption plugin must have a matching
  identity entry, and identity entries must not be unused. Encryption rules are
  plugin uses for this check. The identity `config_hash`, when present, is the
  SHA-256 of the canonical encryption config JSON (`key_id`, trimmed
  `public_key` PEM, and effective `chunk_size`).
- Startup fails if an encryption rule overlaps an operator byte-preserving
  scope. Compare normalized prefixes in the same bucket; disjoint prefixes may
  coexist. The operator scope is global, so any workspace-specific encryption
  rule that overlaps it also fails startup.
- Encryption rules do not conflict with normal record pipelines. For matching
  keys, encryption takes precedence in both write and read directions; other
  keys keep their normal pipeline.

## Resolution and policy binding

Extend `PipelineStep` with a `world` field. It defaults to
`maskura:plugin/transformer@0.1.0` and is omitted from serialization for that
default, preserving existing fingerprints and persisted resolutions. Add the
field to the custom persisted-step deserializer as well.

Extend `PipelineResolution` with a `scope` field:

- `normal` (default, omitted from serialization);
- `encrypted`.

Add it to the custom persisted-resolution deserializer. `verify_fingerprint`
validates the resolution shape before checking its digest:

- `normal`: every step uses the transformer world. Existing passthrough and
  empty-chain rules are unchanged.
- encrypted write: exactly one step, enabled, using the object-transformer
  world; `explicit_passthrough = false`, a valid encryption config, and a
  sensitive grant containing only `entropy_seed`.
- encrypted read: no steps, `explicit_passthrough = true`, and
  `scope = encrypted`.

For an encrypted write resolution:

- the step's `component_hash` is the pinned plugin hash;
- `config_json` is the canonical JSON form of `key_id`, trimmed `public_key`
  PEM, and effective `chunk_size`;
- `sensitive_grant.entropy_seed = true`;
- `explicit_passthrough = false`;
- `scope = encrypted`.

For an encrypted read resolution:

- no steps;
- `explicit_passthrough = true`;
- `scope = encrypted`.

`resolve_for_key` is the selection seam. `SignedTomlPipelineResolver`
implements it from the signed `[[encryption]]` rules: a matching key returns
the encrypted write or read resolution, and a non-matching key returns `None`
so normal resolution continues. Its ordinary `resolve` method ignores
encryption rules and always returns `scope = normal`; hosted resolvers follow
the same contract. `resolve_request_pipeline` returns a scope mode, not a
boolean:

- `Normal` — the ordinary resolver result;
- `BytePreserving` — the operator scope or a legacy key-aware `scope = normal`
  override;
- `Encrypted` — a key-aware `scope = encrypted` result.

A key-aware `scope = normal` override must be an empty explicit-passthrough
resolution; otherwise resolution fails closed. `resolve` (the non-key-aware
method) must return `scope = normal`; an encrypted scope is valid only from
`resolve_for_key`. Managed-storage rejection applies only to `BytePreserving`,
not to `Encrypted`.

Fingerprints include `scope` only when it is not `normal`. Keep the existing
fingerprint functions as normal-scope wrappers so every static, hosted
generation, and hosted assignment fingerprint stays byte-for-byte identical.
Add scope-aware variants for creation and verification. The encrypted encoding
is versioned and binds the locator revision, scope, direction, limits, and
ordered steps. An encrypted write therefore binds the plugin hash, world,
config, key ID, public key, and chunk size. An encrypted read binds the
encrypted scope, limits, and signed file revision; it does not bind recipient
key material because no plugin executes on a raw read.

`PipelineSnapshot` gains an object-encryption slot. `snapshot_for` validates
the resolution shape and compiles the object-transformer component into an
`ObjectFilterEngine` in that slot. For normal resolutions, an object-world step
is rejected. `start_session` and `start_streaming_session` reject the object
slot. A new `start_object_session` requires exactly one object plugin, returns
an object session, and uses the same bounded executor, memory reservation,
fuel, deadline, and cancellation controls as streaming sessions.
`guest_memory_reservation`, `constrained`, and `pipeline_evidence` include the
object slot; evidence includes the object plugin hash. The legacy global
`PluginRegistry::snapshot()` and `enabled_catalog()` exclude object-world
plugins so they never enter a normal catalog-order pipeline.

## Gateway write paths

### Scope dispatch

`resolve_request_pipeline` returns the resolution plus a `RequestScope` mode.
`s3_put_inner`, GET, HEAD, and multipart initiation pass that mode through
their existing dispatch instead of resolving the key again.

Replace `byte_preserving_covers_async` with a scope-aware helper. Resolver
errors propagate; they are never treated as "not covered". Table/Iceberg
helpers receive the already-resolved mode instead of performing their own
key-aware lookup.

### Single PUT

`s3_put_inner` resolves the scope once. If the mode is `Encrypted` and
final-output validation is configured, it rejects the request before
`factory.begin` and before consuming the body. The record-oriented validator
cannot validate ciphertext.

`streaming_single_put` receives the resolved mode. For `Encrypted`, it calls
`streaming_encrypted_single_put` before any Iceberg, Lance, Avro, or
record-format dispatch. The normal and byte-preserving paths keep their
existing behavior.

The encrypted path:

1. Rejects representation `Content-Encoding`. The only accepted value is the
   transport token `aws-chunked` when the existing body verifier consumes it.
2. Builds metadata with `application/octet-stream`, the original content type,
   the caller's validated user metadata and tags, and the three gateway
   markers through the trusted metadata entry point. Representation
   `Content-Encoding` is cleared.
3. Starts an object session with a fresh 32-byte host seed. The host validates
   the returned header's magic, exact length, key ID, chunk size, nonce prefix,
   and public-key fingerprint against the resolved config and seed before
   writing it.
4. Reads and verifies request-body chunks with the existing body verifier and
   `Content-MD5` logic. It feeds bounded plaintext slices to `update` and
   writes only returned ciphertext to the sink.
5. Calls `finish`, writes the final frame, and verifies that exactly one final
   frame was produced. The host validates frame flags, lengths, and final-frame
   placement; AEAD tag verification remains client-side.
6. Counts plaintext source bytes and ciphertext output bytes. It enforces both
   the source limit and the constrained snapshot output limit before writing.
7. Verifies the sink byte count and digest, records usage/evidence, and
   completes the sink atomically. Evidence includes the object plugin hash.
8. On every error, cancels the object session and aborts the sink using the
   existing reservation-preserving cleanup rules.

The path never calls the record decoder, the record pipeline, or a format
adapter.

### Multipart

At initiation:

- Resolve and persist the encrypted resolution in `plugin_snapshot`.
- Skip table/Iceberg rejection for `Encrypted`; encryption takes precedence
  over format adapters.
- Generate the upload ID before creating the snapshot. Generate a 32-byte
  `upload_seed` and wrap it with the staging `KeyWrapping` provider.
- Bind the wrapped payload to the upload identity and frozen resolution. The
  payload is versioned and contains the seed plus
  `SHA-256(canonical_json({workspace_id, bucket, key, upload_id,
  resolution_fingerprint}))`. `KeyWrapping` has no AAD parameter, so this
  binding is verified after unwrap and prevents a wrapped seed from being
  moved to another upload.
- Store only the wrapped bytes as `MultipartSnapshot.encryption_seed`. The
  field is optional for old snapshots, omitted from serialization when absent,
  and redacted in `Debug` output. Plaintext seed material is zeroized after
  wrapping and after use.
- Add a nullable `encryption_seed BYTEA` column to `multipart_uploads`, with
  the SeaORM entity and both Postgres mapping directions. File-backed
  repositories serialize the snapshot directly. Omitting `None` preserves
  existing snapshot bytes and artifact digests.
- Do all fallible validation, including checksum-mode validation and seed
  wrapping, before managed registration or repository creation. A wrapping
  failure leaves no upload behind.

At completion:

- Restore the frozen resolution and verify its fingerprint and shape.
- If the frozen scope is `normal`, re-check the current key scope. If it is now
  `Encrypted`, reject completion and require a new upload. Resolver errors
  fail closed. A pre-rule upload must not become a plaintext write after the
  rule takes effect.
- If the frozen scope is `encrypted`, branch to
  `complete_staged_encrypted_multipart` before the current-scope lookup,
  table rejection, or format dispatch. Do not consult the current rule; the
  frozen recipient and plugin remain authoritative.
- Unwrap and verify the seed binding against the upload identity and frozen
  resolution fingerprint. Missing seed, bad binding, or unwrap failure fails
  closed.
- Derive a per-completion seed from the upload seed and the selected content:

  ```text
  selected_digest = SHA-256(canonical_json([
    { part_number, size_bytes, checksum_sha256 }, ... in completion order
  ]))
  completion_seed = HKDF-SHA256(
    salt = selected_digest,
    ikm  = upload_seed,
    info = "maskura/whole-object-multipart-completion/v1"
           || resolution_fingerprint_bytes,
    length = 32
  )
  ```

  The same upload, selected parts, and frozen resolution therefore produce the
  same ciphertext on retry. A different part selection or different part
  content produces a different data key and nonce prefix, so a retry can never
  reuse an AES-GCM nonce with different plaintext.
- Start one object session with `completion_seed`. Read selected staged parts
  in order, verify their existing sizes and SHA-256/MD5 checksums, and feed
  their plaintext through that session without flushing at part boundaries.
- Write one envelope for the complete object, then use the existing completion
  coordinator, checksum verification, lease fencing, and atomic publish path.
- The durable precommit result must be retry-stable. Use `duration_ms = 0` in
  its pipeline evidence and reuse existing durable usage/completion evidence
  when present instead of appending a second timing-different copy. Wall-clock
  timing remains in logs and metrics.
- A retry that reaches encryption again produces identical ciphertext. Exact
  replays of an already committed operation return the stored result. Existing
  proven-aborted and ambiguous-publish recovery behavior is unchanged; this
  feature does not add a new restart path for those states.

## Client decryption

### Shared Rust implementation

Add `crates/object-crypto` (`maskura-object-crypto`) with:

- hybrid key parsing and fingerprint calculation;
- header parsing and validation;
- streaming `Encryptor` and `Decryptor`;
- `decrypt_bytes` for whole-buffer callers;
- test-vector generation and verification.

The gateway re-exports the existing hybrid key API from this crate so field
and whole-object encryption share one key implementation. The CLI and the
official plugin also use it.

`Decryptor::push` returns plaintext only for fully authenticated frames. Its
output is provisional until `finish` confirms the final frame and total length.
Callers must not expose provisional plaintext as a successful result.

### CLI

- `maskura get --decrypt private.pem` detects `MSKURA01`.
- For whole-object envelopes, stream the HTTP response and decryption through a
  private temporary file. Verify the final frame, then copy to stdout or rename
  to the requested destination. A failure leaves no partial plaintext output.
- If the key fingerprint does not match, fail with the header's key ID.
- Keep existing JSON field-envelope decryption for non-`MSKURA01` objects.

### Python and TypeScript

- `decrypt_payload` / `decryptPayload` auto-detects the whole-object magic and
  uses the new format; existing field-envelope behavior remains.
- Add file/stream helpers for large objects where the platform supports them.
- Use the same header layout, KDF info string, frame rules, and test vectors as
  Rust. Do not return plaintext until final-frame verification succeeds.

## Limits and failure behavior

- Existing single-object and multipart source limits remain in force. The
  encrypted output, including framing overhead, must also fit the configured
  output limit. Boundary objects may need to be slightly smaller than the
  plaintext limit.
- Default chunk size: 1 MiB. Allowed range: 64 KiB–4 MiB.
- Maximum header: 4096 bytes. Maximum key ID: 128 bytes.
- Per-update output is bounded by the input plus one buffered chunk and a small
  framing allowance. `finish` output is bounded by one chunk plus framing.
- Guest memory, fuel, wall-clock deadline, cancellation, and output limits are
  enforced. Exceeding any limit aborts the write.
- Missing plugin, wrong world, invalid public key, invalid chunk size, missing
  entropy, missing multipart seed, or unwrap failure all fail closed.
- No error path writes plaintext to the destination.

## Tests

### `object-crypto`

- Empty, one-byte, exact-chunk, chunk±1, multi-chunk, and large objects.
- Truncation at every frame boundary and inside frames.
- Reordering, duplication, bit flips, trailing bytes, bad header, bad key ID,
  wrong private key, malformed lengths, and unsupported version.
- Any change to AAD-bound fields (chunk index, flags, plaintext length, final
  totals, header digest) fails authentication.
- Seed expansion is deterministic: the same object seed and recipient key
  produce the same header and ciphertext; different seeds differ in the data
  key and nonce prefix.
- Nonce uniqueness across chunks and objects.
- Deterministic shared vectors for Rust, Python, and TypeScript.

### Wasm runtime and plugin

- Object-world validation and rejection of the wrong world.
- State isolation between objects.
- Fuel, deadline, cancellation, memory, and output-bound enforcement.
- Per-call bounds: oversized `begin`, oversized `update`/`finish` output, and
  a final frame emitted by `update` are all rejected.
- Plugin output matches the shared vectors for the same seed and config.
- `update` never emits the final frame; `finish` emits exactly one.
- `operation = read` is rejected by the plugin.
- Guest cannot read host environment, filesystem, network, or private keys.
- `start_session` and `start_streaming_session` reject a snapshot with an
  object slot; `start_object_session` requires exactly one object plugin.

### Gateway

- Scope-mode propagation: `resolve_request_pipeline` returns `Normal`,
  `BytePreserving`, or `Encrypted`; a resolver error in the coverage helper
  propagates instead of reporting "not covered".
- Persisted-shape compatibility: existing resolutions serialize and fingerprint
  byte-for-byte unchanged; a key-aware `scope = normal` override that is not an
  empty explicit passthrough fails closed; `resolve` returning `scope =
  encrypted` fails closed.
- Single PUT encrypts arbitrary binary content; stored bytes are not plaintext.
- GET and HEAD return ciphertext and metadata; Range returns ciphertext ranges.
- Encrypted reads on objects without the encryption marker, or with a
  malformed key-ID marker, return `403 AccessDenied` with no body.
- `partNumber` on an encrypted GET and HEAD returns `400 InvalidRequest`.
- `x-maskura-process: read` does not decrypt.
- Caller-supplied reserved marker names are rejected on every write path,
  including single PUT, multipart initiation, and snapshot replay; the trusted
  encrypted builder is the only writer.
- Prefix matching, longest-prefix selection, workspace-over-global tie
  breaking, non-matching keys, and startup rejection of invalid, duplicate,
  ambiguous, or byte-preserving-overlapping rules.
- Missing plugin, wrong world, invalid key, and invalid chunk size fail startup.
- Encryption rules do not change normal record pipelines for non-matching keys.
- Multipart round trip produces one envelope and decrypts to the concatenated
  plaintext. Retry completion produces identical ciphertext and identical
  durable precommit evidence.
- Completing the same upload with a different part selection or changed part
  content produces a different data key and nonce prefix (no AES-GCM nonce
  reuse across different plaintexts).
- A pre-rule (normal-scope) upload cannot complete as plaintext once an
  encryption rule matches the key; completion fails closed.
- Missing seed, failed unwrap, or a seed bound to another upload identity or
  resolution fingerprint fails closed.
- Snapshot compatibility: old snapshots without `encryption_seed` restore and
  complete normally; Postgres round trip maps the wrapped seed in both
  directions; `Debug` output never shows seed material.
- Metadata markers, original content type, and user metadata behavior; stored
  `Content-Type` is `application/octet-stream`.
- Output-limit and expansion accounting, including the ciphertext-aware read
  limit and HEAD size checks.

### CLI and SDKs

- Shared-vector decryption, wrong-key failure, truncated-input failure, and
  large-file streaming.
- CLI upload streams from disk without buffering the whole object.
- Decryption writes to a private temporary file and publishes plaintext only
  after final-frame verification; no partial plaintext output on failure.
- `MSKURA01` detection routes whole-object envelopes to the new path and JSON
  field envelopes to the existing path.

### Final gate

`just check`, `just build-plugins`, and `just pre-push` must pass before
publication.

## Delivery

1. Add `crates/object-crypto` and shared test vectors. Move the hybrid key
   implementation there and re-export it from the gateway unchanged.
2. Add the `object-transformer` WIT world, plugin-SDK guest trait, runtime
   `ObjectFilterEngine`/`ObjectSession`, and the official
   `whole-object-encrypt` plugin plus its build recipe.
3. Add the `[[encryption]]` policy schema, validation, identity checks,
   `resolve_for_key` support, `PipelineStep.world` / `PipelineResolution.scope`,
   scope-aware fingerprints, and the snapshot object slot.
4. Add the gateway paths: scope-mode dispatch, marker reservation,
   single-PUT encrypted streaming, encrypted reads (marker enforcement,
   `partNumber` rejection, ciphertext-aware limits), and encrypted multipart
   completion. Add the nullable `encryption_seed BYTEA` migration with the
   SeaORM entity and both Postgres mapping directions.
5. Add CLI decryption streaming from disk and SDK decryption helpers in the
   Python and TypeScript overlays.
6. Add ADR 0039, update encryption/security/configuration/plugin docs, and bump
   the workspace version to 0.8.0.
7. Run the complete gate. Do not publish or deploy without a separate request.

Hosted control-plane wiring, UI, and policy generation are follow-up work in the
private repository. This design provides the public resolver and policy
contract they need.

## Open decisions

- Whether hosted control-plane policy generation should expose one recipient
  key per rule or a key set for multi-recipient encryption.
- Whether a later release should support plaintext range reads through a
  client-side index. v1 deliberately returns ciphertext ranges only.
