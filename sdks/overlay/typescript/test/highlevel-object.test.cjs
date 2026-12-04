const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { MaskuraClient, ObjectEnvelopeDecryptor } = require("../dist/highlevel.js");

const FIXTURE = path.resolve(
  __dirname,
  "../../../crates/object-crypto/tests/fixtures/whole-object-vectors.json",
);
const document = JSON.parse(fs.readFileSync(FIXTURE, "utf8"));
const privatePem = document.recipient.private_pem;
const decodeB64 = (value) => new Uint8Array(Buffer.from(value, "base64"));

test("whole-object vectors decrypt", async () => {
  for (const case_ of document.cases) {
    const plaintext = decodeB64(case_.plaintext_b64);
    const ciphertext = decodeB64(case_.ciphertext_b64);
    const decrypted = await MaskuraClient.decryptPayload(ciphertext, privatePem);
    assert.deepEqual(Buffer.from(decrypted), Buffer.from(plaintext), case_.name);
  }
});

test("byte-at-a-time streaming matches and reports totals", async () => {
  const case_ = document.cases.find((item) => item.name === "two-chunks-plus-three");
  const ciphertext = decodeB64(case_.ciphertext_b64);
  const plaintext = decodeB64(case_.plaintext_b64);
  const decryptor = new ObjectEnvelopeDecryptor(privatePem);
  const out = [];
  for (const byte of ciphertext) out.push(await decryptor.push(new Uint8Array([byte])));
  const summary = await decryptor.finish();
  const bytes = new Uint8Array(out.reduce((sum, value) => sum + value.length, 0));
  let offset = 0;
  for (const chunk of out) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  assert.deepEqual(Buffer.from(bytes), Buffer.from(plaintext));
  assert.equal(summary.plaintextBytes, plaintext.length);
  assert.equal(summary.keyId, case_.key_id);
});

test("truncation, trailing, and bit flips fail closed", async () => {
  for (const case_ of document.cases) {
    const ciphertext = decodeB64(case_.ciphertext_b64);
    await assert.rejects(
      MaskuraClient.decryptPayload(ciphertext.slice(0, ciphertext.length - 1), privatePem),
      /envelope|frame/,
      case_.name,
    );
    const trailing = new Uint8Array(ciphertext.length + 1);
    trailing.set(ciphertext);
    await assert.rejects(
      MaskuraClient.decryptPayload(trailing, privatePem),
      /final frame/,
      case_.name,
    );
    const flipped = Uint8Array.from(ciphertext);
    flipped[flipped.length - 2] ^= 0x80;
    await assert.rejects(
      MaskuraClient.decryptPayload(flipped, privatePem),
      /authentication/,
      case_.name,
    );
  }
});

test("wrong recipient reports the header key id", async () => {
  const other = await MaskuraClient.generateKeypair();
  const case_ = document.cases[0];
  const ciphertext = decodeB64(case_.ciphertext_b64);
  await assert.rejects(
    MaskuraClient.decryptPayload(ciphertext, other.privateKeyPem),
    (error) => error.message.includes("different recipient") && error.message.includes(case_.key_id),
  );
});
