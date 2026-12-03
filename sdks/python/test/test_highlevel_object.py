import base64
import json
from pathlib import Path

from maskura_client.highlevel import (
    MaskuraClient,
    ObjectEnvelopeDecryptor,
    decrypt_object_response,
)

def _find_fixture() -> Path:
    # Depth differs between sdks/overlay/python/test and the generated
    # sdks/python/test copy, so walk up to the repository root instead.
    directory = Path(__file__).resolve().parent
    for _ in range(8):
        candidate = directory / "crates/object-crypto/tests/fixtures/whole-object-vectors.json"
        if candidate.exists():
            return candidate
        directory = directory.parent
    raise AssertionError("shared whole-object vectors fixture not found")


FIXTURE = _find_fixture()


def _document():
    return json.loads(FIXTURE.read_text())


def _cases():
    document = _document()
    private_pem = document["recipient"]["private_pem"]
    for case in document["cases"]:
        yield case["name"], case, private_pem


def test_whole_object_vectors_decrypt():
    for name, case, private_pem in _cases():
        ciphertext = base64.b64decode(case["ciphertext_b64"])
        plaintext = base64.b64decode(case["plaintext_b64"])
        assert ciphertext[:6] == b"MSKURA"
        assert MaskuraClient.decrypt_payload(ciphertext, private_pem) == plaintext, name
        # Byte-at-a-time streaming matches as well.
        decryptor = ObjectEnvelopeDecryptor(private_pem)
        out = bytearray()
        for index in range(len(ciphertext)):
            out += decryptor.push(ciphertext[index : index + 1])
        total, key_id, chunks = decryptor.finish()
        assert bytes(out) == plaintext, name
        assert total == len(plaintext), name
        assert key_id == case["key_id"], name


def test_truncation_and_trailing_and_flips_fail():
    for name, case, private_pem in _cases():
        ciphertext = base64.b64decode(case["ciphertext_b64"])
        truncated = ciphertext[:-1]
        try:
            MaskuraClient.decrypt_payload(truncated, private_pem)
            raise AssertionError(f"{name}: truncation must fail")
        except ValueError:
            pass
        try:
            MaskuraClient.decrypt_payload(ciphertext + b"\x00", private_pem)
            raise AssertionError(f"{name}: trailing byte must fail")
        except ValueError:
            pass
        flipped = bytearray(ciphertext)
        flipped[len(flipped) - 2] ^= 0x80
        try:
            MaskuraClient.decrypt_payload(bytes(flipped), private_pem)
            raise AssertionError(f"{name}: bit flip must fail")
        except ValueError:
            pass


def test_wrong_key_reports_header_key_id():
    _document()
    other_private, _ = MaskuraClient.generate_keypair()
    case = _document()["cases"][0]
    ciphertext = base64.b64decode(case["ciphertext_b64"])
    try:
        MaskuraClient.decrypt_payload(ciphertext, other_private)
        raise AssertionError("wrong recipient must fail")
    except ValueError as error:
        assert "different recipient" in str(error)


def test_stream_download_stages_then_publishes(tmp_path):
    private_pem = _document()["recipient"]["private_pem"]
    case = next(item for item in _document()["cases"] if item["name"] == "chunk-plus-one")
    ciphertext = base64.b64decode(case["ciphertext_b64"])
    plaintext = base64.b64decode(case["plaintext_b64"])

    class Response:
        def __init__(self, data):
            self._data = data

        def iter_content(self, chunk_size):
            for offset in range(0, len(self._data), chunk_size):
                yield self._data[offset : offset + chunk_size]

    destination = tmp_path / "out.bin"
    decrypt_object_response(Response(ciphertext), private_pem, str(destination))
    assert destination.read_bytes() == plaintext

    # A truncated stream leaves no partial plaintext and no staged file.
    stale = tmp_path / "partial.bin"
    try:
        decrypt_object_response(Response(ciphertext[:-40]), private_pem, str(stale))
        raise AssertionError("truncation must fail")
    except ValueError:
        pass
    assert not stale.exists()
    assert list(tmp_path.glob(".maskura-decrypt-*")) == []
