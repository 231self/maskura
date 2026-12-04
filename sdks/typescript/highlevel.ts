/** High-level Maskura data-plane and envelope-encryption client. */
import { x25519 } from "@noble/curves/ed25519";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { ml_kem768 } from "@noble/post-quantum/ml-kem";

declare const globalThis: any;

const HYBRID_ALG = "X25519+ML-KEM-768/AES-256-GCM";
const LEGACY_RSA_ALG = "RSA-OAEP/AES-256-GCM";
const HYBRID_PUBLIC_LABEL = "MASKURA HYBRID PUBLIC KEY";
const HYBRID_PRIVATE_LABEL = "MASKURA HYBRID PRIVATE KEY";
const KDF_INFO = new TextEncoder().encode("maskura/hybrid/envelope-dek/v1");
const X25519_KEY_LEN = 32;
const MLKEM_CIPHERTEXT_LEN = 1088;
const MLKEM_SEED_LEN = 64;
const OBJECT_MAGIC = [0x4d, 0x53, 0x4b, 0x55, 0x52, 0x41]; // "MSKURA"
const OBJECT_VERSION = [0x30, 0x31]; // "01"
const WHOLE_OBJECT_KDF_INFO = new TextEncoder().encode(
  "maskura/hybrid/whole-object-dek/v1",
);
const OBJECT_FIXED_HEADER = 1173;
const OBJECT_MAX_HEADER = 4096;
const OBJECT_TAG_LEN = 16;
const OBJECT_MIN_CHUNK = 65536;
const OBJECT_MAX_CHUNK = 4 * 1024 * 1024;

export interface MaskuraClientOptions {
  endpoint: string;
  accessKey: string;
  secretKey: string;
  timeoutMs?: number;
}

export class MaskuraClient {
  private readonly endpoint: string;
  private readonly accessKey: string;
  private readonly secretKey: string;
  private readonly timeoutMs: number;

  constructor(opts: MaskuraClientOptions) {
    this.endpoint = opts.endpoint.replace(/\/$/, "");
    this.accessKey = opts.accessKey;
    this.secretKey = opts.secretKey;
    this.timeoutMs = opts.timeoutMs ?? 60_000;
  }

  private authHeaders(): Record<string, string> {
    return { "x-maskura-access-key": this.accessKey, "x-maskura-secret-key": this.secretKey };
  }

  /** Generate a gateway-compatible X25519 + ML-KEM-768 keypair. */
  static async generateKeypair(): Promise<{ privateKeyPem: string; publicKeyPem: string }> {
    const x25519Secret = MaskuraClient.randomBytes(X25519_KEY_LEN);
    const mlkemSeed = MaskuraClient.randomBytes(MLKEM_SEED_LEN);
    const mlkem = ml_kem768.keygen(mlkemSeed);
    return {
      publicKeyPem: MaskuraClient.toPem(
        MaskuraClient.concat(x25519.getPublicKey(x25519Secret), mlkem.publicKey),
        HYBRID_PUBLIC_LABEL,
      ),
      privateKeyPem: MaskuraClient.toPem(
        MaskuraClient.concat(x25519Secret, mlkemSeed),
        HYBRID_PRIVATE_LABEL,
      ),
    };
  }

  /** Generate an RSA keypair for pre-hybrid gateways and old fixtures. */
  static async generateLegacyRsaKeypair(): Promise<{ privateKeyPem: string; publicKeyPem: string }> {
    const subtle = globalThis.crypto.subtle;
    const kp = await subtle.generateKey(
      {
        name: "RSA-OAEP",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["encrypt", "decrypt"],
    );
    return {
      publicKeyPem: MaskuraClient.toPem(new Uint8Array(await subtle.exportKey("spki", kp.publicKey)), "PUBLIC KEY"),
      privateKeyPem: MaskuraClient.toPem(new Uint8Array(await subtle.exportKey("pkcs8", kp.privateKey)), "PRIVATE KEY"),
    };
  }

  /** Bind a Maskura hybrid public key to this API key. */
  async attachPublicKey(publicKeyPem: string): Promise<void> {
    const resp = await fetch(`${this.endpoint}/dashboard/api/keys/public-key`, {
      method: "PUT",
      headers: { ...this.authHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ key_id: this.accessKey, public_key_pem: publicKeyPem }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!resp.ok) throw new Error(`attachPublicKey failed: ${resp.status} ${await resp.text()}`);
  }

  /** Upload `data` to `bucket/key` through the Maskura filter pipeline. */
  async putObject(
    bucket: string,
    key: string,
    data: Uint8Array,
    contentType = "text/plain",
  ): Promise<void> {
    const resp = await fetch(`${this.endpoint}/${bucket}/${key}`, {
      method: "PUT",
      headers: { ...this.authHeaders(), "Content-Type": contentType },
      body: data,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!resp.ok) throw new Error(`putObject failed: ${resp.status} ${await resp.text()}`);
  }

  /** Download the object stored at `bucket/key` (envelopes included). */
  async getObject(bucket: string, key: string): Promise<Uint8Array> {
    const resp = await fetch(`${this.endpoint}/${bucket}/${key}`, {
      method: "GET",
      headers: this.authHeaders(),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!resp.ok) throw new Error(`getObject failed: ${resp.status} ${await resp.text()}`);
    return new Uint8Array(await resp.arrayBuffer());
  }

  /**
   * Decrypt an object payload. `MSKURA01` whole-object envelopes decrypt to
   * the original binary; everything else keeps the JSON field-envelope
   * behavior (hybrid or legacy RSA).
   */
  static async decryptPayload(payload: Uint8Array, privateKeyPem: string): Promise<Uint8Array> {
    if (looksLikeObjectEnvelope(payload)) {
      return MaskuraClient.decryptObjectPayload(payload, privateKeyPem);
    }
    const hybrid = privateKeyPem.includes(`-----BEGIN ${HYBRID_PRIVATE_LABEL}-----`);
    const algorithm = hybrid ? HYBRID_ALG : LEGACY_RSA_ALG;
    const privateKey = hybrid
      ? MaskuraClient.parseHybridPrivateKey(privateKeyPem)
      : await MaskuraClient.importLegacyRsaPrivateKey(privateKeyPem);
    const bytes = Array.from(payload);
    const marker = Array.from(new TextEncoder().encode(`"alg":"${algorithm}"`));
    const out: number[] = [];
    let pos = 0;
    while (true) {
      const idx = MaskuraClient.indexOf(bytes, marker, pos);
      if (idx < 0) {
        for (let i = pos; i < bytes.length; i++) out.push(bytes[i]!);
        break;
      }
      const start = bytes.lastIndexOf(0x7b, idx);
      if (start < 0) {
        for (let i = pos; i < idx + marker.length; i++) out.push(bytes[i]!);
        pos = idx + marker.length;
        continue;
      }
      let depth = 0;
      let end = -1;
      for (let offset = start; offset < bytes.length; offset++) {
        if (bytes[offset] === 0x7b) depth++;
        else if (bytes[offset] === 0x7d && --depth === 0) {
          end = offset + 1;
          break;
        }
      }
      if (end < 0) {
        for (let i = pos; i < bytes.length; i++) out.push(bytes[i]!);
        break;
      }
      const env = JSON.parse(new TextDecoder().decode(new Uint8Array(bytes.slice(start, end))));
      const plain = hybrid
        ? await MaskuraClient.decryptHybridEnvelope(env, privateKey as HybridPrivateKey)
        : await MaskuraClient.decryptLegacyRsaEnvelope(env, privateKey as CryptoKey);
      for (let i = pos; i < start; i++) out.push(bytes[i]!);
      for (let i = 0; i < plain.length; i++) out.push(plain[i]!);
      pos = end;
    }
    return new Uint8Array(out);
  }

  /** @internal */ static parseHybridPrivateKey(pem: string): HybridPrivateKey {
    const raw = MaskuraClient.pemToBytes(pem, HYBRID_PRIVATE_LABEL);
    const expected = X25519_KEY_LEN + MLKEM_SEED_LEN;
    if (raw.length !== expected) {
      throw new Error(`Hybrid private key must contain ${expected} bytes, got ${raw.length}.`);
    }
    const x25519Secret = raw.slice(0, X25519_KEY_LEN);
    const mlkem = ml_kem768.keygen(raw.slice(X25519_KEY_LEN));
    return {
      x25519Secret,
      mlkemSecret: mlkem.secretKey,
      publicKey: MaskuraClient.concat(x25519.getPublicKey(x25519Secret), mlkem.publicKey),
    };
  }

  private static async decryptHybridEnvelope(env: any, key: HybridPrivateKey): Promise<Uint8Array> {
    if (env.alg !== HYBRID_ALG) throw new Error(`unsupported alg: ${env.alg}`);
    const encapsulated = MaskuraClient.b64ToBytes(env.enc_dek);
    const expected = X25519_KEY_LEN + MLKEM_CIPHERTEXT_LEN;
    if (encapsulated.length !== expected) {
      throw new Error(`Hybrid enc_dek must contain ${expected} bytes, got ${encapsulated.length}.`);
    }
    const x25519Shared = x25519.getSharedSecret(key.x25519Secret, encapsulated.slice(0, X25519_KEY_LEN));
    const mlkemShared = ml_kem768.decapsulate(encapsulated.slice(X25519_KEY_LEN), key.mlkemSecret);
    const dek = hkdf(
      sha256,
      MaskuraClient.concat(x25519Shared, mlkemShared),
      new Uint8Array(0),
      KDF_INFO,
      32,
    );
    return MaskuraClient.decryptAesGcm(env, dek);
  }

  private static async importLegacyRsaPrivateKey(pem: string): Promise<CryptoKey> {
    return globalThis.crypto.subtle.importKey(
      "pkcs8",
      MaskuraClient.pemToBytes(pem, "PRIVATE KEY"),
      { name: "RSA-OAEP", hash: "SHA-256" },
      false,
      ["decrypt"],
    );
  }

  private static async decryptLegacyRsaEnvelope(env: any, key: CryptoKey): Promise<Uint8Array> {
    if (env.alg !== LEGACY_RSA_ALG) throw new Error(`unsupported alg: ${env.alg}`);
    const dek = await globalThis.crypto.subtle.decrypt(
      { name: "RSA-OAEP" },
      key,
      MaskuraClient.b64ToBytes(env.enc_dek),
    );
    return MaskuraClient.decryptAesGcm(env, new Uint8Array(dek));
  }

  private static async decryptAesGcm(env: any, dek: Uint8Array): Promise<Uint8Array> {
    const subtle = globalThis.crypto.subtle;
    const key = await subtle.importKey("raw", dek, "AES-GCM", false, ["decrypt"]);
    const plaintext = await subtle.decrypt(
      { name: "AES-GCM", iv: MaskuraClient.b64ToBytes(env.iv), tagLength: 128 },
      key,
      MaskuraClient.concat(MaskuraClient.b64ToBytes(env.ct), MaskuraClient.b64ToBytes(env.tag)),
    );
    return new Uint8Array(plaintext);
  }

  private static randomBytes(length: number): Uint8Array {
    return globalThis.crypto.getRandomValues(new Uint8Array(length));
  }

  /** @internal */ static concat(...arrays: Uint8Array[]): Uint8Array {
    const output = new Uint8Array(arrays.reduce((sum, value) => sum + value.length, 0));
    let offset = 0;
    for (const value of arrays) {
      output.set(value, offset);
      offset += value.length;
    }
    return output;
  }

  private static toPem(bytes: Uint8Array, label: string): string {
    let binary = "";
    for (let offset = 0; offset < bytes.length; offset += 0x8000) {
      binary += String.fromCharCode.apply(
        null,
        Array.from(bytes.subarray(offset, offset + 0x8000)),
      );
    }
    const body = btoa(binary).match(/.{1,64}/g)?.join("\n") ?? "";
    return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
  }

  /** @internal */ static pemToBytes(pem: string, label: string): Uint8Array {
    const begin = `-----BEGIN ${label}-----`;
    const end = `-----END ${label}-----`;
    const value = pem.trim();
    if (!value.startsWith(begin) || !value.endsWith(end)) {
      throw new Error(`Expected a ${label} PEM block.`);
    }
    return MaskuraClient.b64ToBytes(value.slice(begin.length, -end.length).replace(/\s+/g, ""));
  }

  private static b64ToBytes(value: string): Uint8Array {
    const binary = atob(value);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  }

  /** Decrypt a whole `MSKURA01` envelope buffer (see ObjectEnvelopeDecryptor for streaming). */
  static async decryptObjectPayload(payload: Uint8Array, privateKeyPem: string): Promise<Uint8Array> {
    const decryptor = new ObjectEnvelopeDecryptor(privateKeyPem);
    return decryptor.decryptAll(payload);
  }

  private static indexOf(haystack: number[], needle: number[], from: number): number {
    outer: for (let i = from; i <= haystack.length - needle.length; i++) {
      for (let j = 0; j < needle.length; j++) {
        if (haystack[i + j] !== needle[j]) continue outer;
      }
      return i;
    }
    return -1;
  }
}

interface HybridPrivateKey {
  x25519Secret: Uint8Array;
  mlkemSecret: Uint8Array;
  publicKey: Uint8Array;
}

function readU32BE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] ?? 0) * 0x1000000) +
    ((bytes[offset + 1] ?? 0) << 16) +
    ((bytes[offset + 2] ?? 0) << 8) +
    (bytes[offset + 3] ?? 0)
  );
}

function looksLikeObjectEnvelope(payload: Uint8Array): boolean {
  return payload.length >= 6 && OBJECT_MAGIC.every((value, index) => payload[index] === value);
}

/**
 * Streaming decryptor for the `MSKURA01` whole-object envelope. `push`
 * resolves plaintext only for fully authenticated frames, and that output
 * stays provisional until `finish` confirms the final frame, the object
 * totals, and the absence of trailing data. Never publish staged plaintext
 * before `finish` resolves.
 */
export class ObjectEnvelopeDecryptor {
  private readonly keyPair: HybridPrivateKey;
  private readonly fingerprint: Uint8Array;
  private header: Uint8Array | null = null;
  private headerDigest: Uint8Array | null = null;
  private aesKey: CryptoKey | null = null;
  private noncePrefix = new Uint8Array(4);
  private chunkSize = 0;
  private keyId = "";
  private pending: number[] = [];
  private index = 0;
  private total = 0;
  private finalSeen = false;

  constructor(privateKeyPem: string) {
    this.keyPair = MaskuraClient.parseHybridPrivateKey(privateKeyPem);
    this.fingerprint = sha256(this.keyPair.publicKey);
  }

  async push(data: Uint8Array): Promise<Uint8Array> {
    if (this.finalSeen) {
      if (data.length > 0) throw new Error("bytes follow the final frame");
      return new Uint8Array(0);
    }
    for (let i = 0; i < data.length; i++) this.pending.push(data[i]!);
    const out: number[] = [];
    if (this.header === null) {
      await this.tryParseHeader();
    }
    if (this.header === null) return new Uint8Array(0);
    while (true) {
      const frame = this.takeFrame();
      if (frame === null) break;
      const plain = await this.decryptFrame(frame.flags, frame.body);
      for (let i = 0; i < plain.length; i++) out.push(plain[i]!);
    }
    return new Uint8Array(out);
  }

  async finish(): Promise<{ plaintextBytes: number; keyId: string; totalChunks: number }> {
    if (this.pending.length > 0) throw new Error("envelope ended inside an incomplete frame");
    if (!this.finalSeen) throw new Error("envelope ended before the final frame");
    return { plaintextBytes: this.total, keyId: this.keyId, totalChunks: this.index };
  }

  async decryptAll(payload: Uint8Array): Promise<Uint8Array> {
    const out = await this.push(payload);
    await this.finish();
    return out;
  }

  private async tryParseHeader(): Promise<void> {
    const bytes = new Uint8Array(this.pending);
    if (bytes.length < 8) return;
    if (!OBJECT_MAGIC.every((value, index) => bytes[index] === value)) {
      throw new Error("not a whole-object envelope");
    }
    if (bytes[6] !== OBJECT_VERSION[0] || bytes[7] !== OBJECT_VERSION[1]) {
      throw new Error("unsupported whole-object envelope version");
    }
    if (bytes.length < 12) return;
    const headerLen = readU32BE(bytes, 8);
    if (headerLen > OBJECT_MAX_HEADER) throw new Error("whole-object header is too large");
    if (headerLen < OBJECT_FIXED_HEADER + 1) throw new Error("whole-object header is too short");
    if (bytes.length < headerLen) return;
    const keyIdLen = bytes[12] ?? 0;
    if (keyIdLen < 1 || keyIdLen > 128 || headerLen !== OBJECT_FIXED_HEADER + keyIdLen) {
      throw new Error("header length disagrees with the key ID length");
    }
    const chunkSize = readU32BE(bytes, 13);
    if (chunkSize < OBJECT_MIN_CHUNK || chunkSize > OBJECT_MAX_CHUNK) {
      throw new Error(`invalid chunk size ${chunkSize}`);
    }
    const headerFingerprint = bytes.slice(21, 53);
    if (headerFingerprint.some((value, index) => value !== this.fingerprint[index])) {
      const keyBytes = bytes.slice(OBJECT_FIXED_HEADER, headerLen);
      const label = new TextDecoder("utf-8", { fatal: false }).decode(keyBytes);
      throw new Error(`envelope was encrypted for a different recipient (key id ${JSON.stringify(label)})`);
    }
    const wrapped = bytes.slice(53, OBJECT_FIXED_HEADER);
    const keyBytes = bytes.slice(OBJECT_FIXED_HEADER, headerLen);
    const header = bytes.slice(0, headerLen);
    this.pending.splice(0, headerLen);
    if (wrapped.length !== X25519_KEY_LEN + MLKEM_CIPHERTEXT_LEN) {
      throw new Error("wrapped data key has an invalid length");
    }
    const shared = MaskuraClient.concat(
      x25519.getSharedSecret(this.keyPair.x25519Secret, wrapped.slice(0, X25519_KEY_LEN)),
      ml_kem768.decapsulate(wrapped.slice(X25519_KEY_LEN), this.keyPair.mlkemSecret),
    );
    const dek = hkdf(sha256, shared, new Uint8Array(0), WHOLE_OBJECT_KDF_INFO, 32);
    this.header = header;
    this.headerDigest = sha256(header);
    this.noncePrefix = header.slice(17, 21);
    this.chunkSize = chunkSize;
    this.keyId = new TextDecoder("utf-8", { fatal: true }).decode(keyBytes);
    this.aesKey = await globalThis.crypto.subtle.importKey("raw", dek, "AES-GCM", false, [
      "decrypt",
    ]);
  }

  private takeFrame(): { flags: number; body: Uint8Array } | null {
    if (this.pending.length < 5) return null;
    const flags = this.pending[0]!;
    if (flags & ~0x01) throw new Error("frame flags carry bits outside the final marker");
    const declared = readU32BE(new Uint8Array(this.pending.slice(1, 5)), 0);
    if (declared < OBJECT_TAG_LEN || declared > this.chunkSize + OBJECT_TAG_LEN) {
      throw new Error(`frame ciphertext length ${declared} is out of bounds`);
    }
    if (this.pending.length < 5 + declared) return null;
    const body = new Uint8Array(this.pending.splice(0, 5 + declared)).slice(5);
    return { flags, body };
  }

  private async decryptFrame(flags: number, body: Uint8Array): Promise<Uint8Array> {
    if (this.aesKey === null || this.headerDigest === null) {
      throw new Error("whole-object session not started");
    }
    const isFinal = (flags & 0x01) === 1;
    const plaintextLen = body.length - OBJECT_TAG_LEN;
    if (!isFinal && plaintextLen !== this.chunkSize) {
      throw new Error("non-final frame carries a partial chunk");
    }
    const totalChunks = isFinal ? this.index + 1 : 0;
    const totalBytes = isFinal ? this.total + plaintextLen : 0;
    const aad = new Uint8Array(32 + 8 + 1 + 4 + 8 + 8);
    aad.set(this.headerDigest, 0);
    const view = new DataView(aad.buffer);
    let offset = 32;
    const putBE = (value: number, size: number) => {
      for (let i = size - 1; i >= 0; i--) {
        aad[offset + i] = value % 256;
        value = Math.floor(value / 256);
      }
      offset += size;
    };
    // chunk_index (u64) — safe below 2^53 frame counts.
    putBE(this.index, 8);
    aad[offset++] = flags;
    putBE(plaintextLen, 4);
    putBE(totalChunks, 8);
    putBE(totalBytes, 8);
    const nonce = new Uint8Array(12);
    nonce.set(this.noncePrefix, 0);
    for (let i = 0; i < 8; i++) {
      nonce[4 + i] = Math.floor(this.index / 2 ** (8 * (7 - i))) % 256;
    }
    let plaintext: ArrayBuffer;
    try {
      plaintext = await globalThis.crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
        this.aesKey,
        body,
      );
    } catch {
      throw new Error("frame authentication failed");
    }
    this.index += 1;
    this.total += plaintextLen;
    if (isFinal) {
      if (this.pending.length > 0) throw new Error("bytes follow the final frame");
      this.finalSeen = true;
    }
    return new Uint8Array(plaintext);
  }
}
