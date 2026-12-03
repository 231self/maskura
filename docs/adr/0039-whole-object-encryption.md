# ADR 0039: Whole-object encryption with a streaming object-transformer world

- Status: Accepted
- Date: 2026-12-03

## Context

Maskura's encryption surface was field-oriented: the `transformer` Wasm world
processes decoded records and the envelope plugin replaces PII spans with JSON
field envelopes. Customers storing arbitrary binaries (exports, images, model
files, Parquet/Lance/Avro payloads the platform must not parse) need every
byte of an object confidential at rest, still enforced by signed policy, and
with the private key held only by the client. A normal S3 GET must return
ciphertext; decryption happens client-side.

Options considered:

1. Push whole files through the record `transformer` world. Rejected: the
   world is record-oriented (`transform(record)`), assumes decodable
   text/record formats, and cannot express bounded streaming of opaque
   binaries or a complete-object authentication tag.
2. Gateway-native (non-Wasm) encryption. Rejected: the transform pipeline is
   the product's security boundary, is what policy approvals bind, and the
   engine should stay plugin-declarable like every other transform.
3. A new streaming Wasm world plus an official plugin, a binary envelope
   format, and client-side decryption in the CLI/SDKs. Chosen.

Key establishment reuses ADR 0011's hybrid X25519 + ML-KEM-768 construction;
the ADR 0038 key-aware resolver seam supplies per-key signed scopes.

## Decision

1. **New Wasm world.** `maskura:plugin/object-transformer@0.1.0` exports
   `begin(context) -> header`, `update(chunk) -> frames`, `finish() ->
   final frame`. Object guests run with the no-host-imports profile: the
   only entropy is the explicit 32-byte host seed in the context. The host
   bounds `begin` output to 4096 bytes, `update` input to the configured
   chunk size, and outputs to `input + chunk + 21` / `chunk + 21` (5-byte
   frame header + 16-byte GCM tag), alongside fuel, epoch deadline,
   wall-clock, guest memory, and cancellation. Object-world components never
   enter catalog-order pipelines; snapshots carry a dedicated object slot
   and record-session APIs reject it.
2. **Binary envelope `MSKURA01`.** A fixed-layout header (magic, exact
   header length, key ID, chunk size, derived 4-byte nonce prefix,
   SHA-256 fingerprint of the raw hybrid public key, and the 1120-byte
   X25519+ML-KEM-768 wrapped per-object DEK) followed by AES-256-GCM
   frames. Every frame authenticates AAD
   `SHA-256(header) || chunk_index || flags || plaintext_len ||
   total_chunks || total_plaintext_bytes`; the final frame carries the
   object totals, binding chunk order, final marker, and complete length.
   Decoders reject truncation, reordering, duplication, trailing data,
   header tampering, and wrong recipients. The whole-object DEK derives
   under its own HKDF info domain
   (`maskura/hybrid/whole-object-dek/v1`), so a field-envelope DEK can
   never serve object frames, and vice versa.
3. **Policy-required.** Signed pipeline files gain a top-level
   `[[encryption]]` section (workspace?, bucket, prefix?, exactly-pinned
   object plugin, key ID, recipient PEM, chunk size). Selection is
   deterministic (longest normalized prefix, workspace over global, ties
   and duplicates are startup errors); rules that overlap the operator
   byte-preserving scope fail startup. Matching keys resolve through the
   ADR 0038 seam to `scope = encrypted` resolutions with strict shapes
   (write: one object step with an entropy-seed-only grant; read: empty
   explicit passthrough) and scope-bound fingerprints, so approvals and
   frozen multipart snapshots bind the exact recipient, plugin, and chunk
   policy.
4. **Ciphertext-only reads.** GET/HEAD/Range serve stored ciphertext;
   there is no server-side decryption and no plaintext range reads in v1.
   An encrypted read scope fails closed (403) on objects lacking the
   gateway-authored marker set, so a pre-rule plaintext object is never
   served as if protected. `partNumber` is rejected on encrypted objects
   (one envelope has no ciphertext part map). Encrypted raw reads use a
   ciphertext-aware size ceiling.
5. **Retry-stable multipart.** Initiation generates a 32-byte upload seed,
   wraps it with the staging `KeyWrapping` provider, and binds it (versioned
   payload digest) to the upload identity plus frozen resolution fingerprint.
   Completion derives a per-attempt seed via HKDF over
   (upload seed, digest of selected parts, resolution fingerprint): identical
   retries reproduce byte-identical ciphertext and durable evidence, while
   any change in part selection or content changes the DEK and nonce prefix,
   so AES-GCM nonces never repeat across different plaintexts. Pre-rule
   uploads cannot complete as plaintext once a rule matches.
6. **Clients decrypt.** `maskura-object-crypto` (Rust, also the plugin's
   implementation), the CLI, and both SDK overlays verify then publish:
   plaintext is staged in an owner-only temporary file and released only
   after the final frame verifies.

## Consequences

- A second Wasm ABI exists. The contract checker accepts both worlds; object
  components are catalog-visible but excluded from record pipelines, and
  hosted control planes must emit encrypted resolutions only through
  `resolve_for_key`.
- Gateway memory stays bounded (host-side slicing plus per-call caps), but
  portable-Wasm AES-GCM costs hundreds of fuel units per byte; object
  engines therefore run with an unbounded cumulative fuel budget guarded by
  per-call fuel, deadlines, output caps, and staging quotas. Operators
  cap object sizes through the existing source/output limits.
- Object metadata (keys, tags, content type via marker, sizes, ETags)
  remains visible; the design is content confidentiality, not metadata
  concealment. Marker names are reserved against every customer write path
  and authored only by the gateway.
- Old objects are not re-encrypted automatically. Adding or rotating a rule
  affects new writes; old ciphertext stays readable through its embedded
  key ID, and pre-existing plaintext objects become unreadable under an
  encrypted scope until rewritten — fail-closed by design.
- `MultipartSnapshot`/`multipart_uploads` gain one nullable wrapped-seed
  column; absent values serialize exactly as before.
- Range requests against ciphertext support client-side seeking only in
  chunk multiples if a future client chooses to implement it; v1 exposes
  raw ranges only.
