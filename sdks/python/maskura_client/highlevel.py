"""High-level Maskura client: object I/O and envelope encryption helpers.

The generated low-level client covers the dashboard API. This module adds the
S3 data-plane operations plus client-held hybrid key generation and decryption.
New keys use X25519 + ML-KEM-768; legacy RSA envelopes remain readable.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
from typing import Optional, Tuple

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_HYBRID_ALG = "X25519+ML-KEM-768/AES-256-GCM"
_LEGACY_RSA_ALG = "RSA-OAEP/AES-256-GCM"
_HYBRID_PUBLIC_LABEL = "MASKURA HYBRID PUBLIC KEY"
_HYBRID_PRIVATE_LABEL = "MASKURA HYBRID PRIVATE KEY"
_KDF_INFO = b"maskura/hybrid/envelope-dek/v1"
_WHOLE_OBJECT_KDF_INFO = b"maskura/hybrid/whole-object-dek/v1"
_X25519_KEY_LEN = 32
_MLKEM_CIPHERTEXT_LEN = 1088
_MLKEM_SEED_LEN = 64
_OBJECT_MAGIC = b"MSKURA01"
_OBJECT_FIXED_HEADER = 1173
_OBJECT_MAX_HEADER = 4096
_OBJECT_TAG_LEN = 16
_OBJECT_MIN_CHUNK = 65536
_OBJECT_MAX_CHUNK = 4 * 1024 * 1024
_OBJECT_ENCRYPTION_MARKER = "whole-object-v1"
_OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def _encode_pem(label: str, raw: bytes) -> str:
    body = base64.b64encode(raw).decode()
    lines = "\n".join(body[offset : offset + 64] for offset in range(0, len(body), 64))
    return f"-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n"


def _decode_pem(label: str, pem: str) -> bytes:
    begin = f"-----BEGIN {label}-----"
    end = f"-----END {label}-----"
    value = pem.strip()
    if not value.startswith(begin) or not value.endswith(end):
        raise ValueError(f"expected a {label} PEM block")
    body = "".join(value[len(begin) : -len(end)].split())
    return base64.b64decode(body, validate=True)


class MaskuraClient:
    """Minimal high-level client for the Maskura S3 data plane."""

    def __init__(self, endpoint: str, access_key: str, secret_key: str, timeout: int = 60):
        self.endpoint = endpoint.rstrip("/")
        self.access_key = access_key
        self.secret_key = secret_key
        self.timeout = timeout

    def _headers(self) -> dict:
        return {
            "x-maskura-access-key": self.access_key,
            "x-maskura-secret-key": self.secret_key,
        }

    @staticmethod
    def generate_keypair() -> Tuple[str, str]:
        """Generate a gateway-compatible hybrid keypair.

        Returns ``(private_key_pem, public_key_pem)``. The private PEM contains
        only the X25519 secret and the ML-KEM seed and must never be uploaded.
        """
        x25519_private = x25519.X25519PrivateKey.generate()
        mlkem_private = MLKEM768PrivateKey.generate()
        private_raw = x25519_private.private_bytes_raw() + mlkem_private.private_bytes_raw()
        public_raw = (
            x25519_private.public_key().public_bytes_raw()
            + mlkem_private.public_key().public_bytes_raw()
        )
        return (
            _encode_pem(_HYBRID_PRIVATE_LABEL, private_raw),
            _encode_pem(_HYBRID_PUBLIC_LABEL, public_raw),
        )

    @staticmethod
    def generate_legacy_rsa_keypair() -> Tuple[str, str]:
        """Generate an RSA keypair for pre-hybrid gateways and old fixtures."""
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_pem = private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode()
        public_pem = private.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        return private_pem, public_pem

    def attach_public_key(self, public_key_pem: str) -> None:
        """Bind a Maskura hybrid public key to this API key."""
        resp = requests.put(
            f"{self.endpoint}/dashboard/api/keys/public-key",
            headers=self._headers(),
            json={"key_id": self.access_key, "public_key_pem": public_key_pem},
            timeout=self.timeout,
        )
        resp.raise_for_status()

    def put_object(self, bucket: str, key: str, data: bytes, content_type: str = "text/plain") -> None:
        """Upload ``data`` to ``bucket/key`` through the Maskura pipeline."""
        resp = requests.put(
            f"{self.endpoint}/{bucket}/{key}",
            headers={**self._headers(), "Content-Type": content_type},
            data=data,
            timeout=self.timeout,
        )
        resp.raise_for_status()

    def get_object(self, bucket: str, key: str) -> bytes:
        """Download the object stored at ``bucket/key`` (envelopes included)."""
        resp = requests.get(
            f"{self.endpoint}/{bucket}/{key}",
            headers=self._headers(),
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.content

    @staticmethod
    def decrypt_payload(payload: bytes, private_key_pem: str) -> bytes:
        """Decrypt an object payload.

        ``MSKURA01`` whole-object envelopes decrypt to the original binary;
        everything else keeps the JSON field-envelope behavior (hybrid or
        legacy RSA)."""
        if payload[:6] == _OBJECT_MAGIC[:6] and len(payload) >= len(_OBJECT_MAGIC):
            return ObjectEnvelopeDecryptor(private_key_pem).decrypt_all(payload)
        if f"-----BEGIN {_HYBRID_PRIVATE_LABEL}-----" in private_key_pem:
            key = MaskuraClient._load_hybrid_private_key(private_key_pem)
            supported_alg = _HYBRID_ALG
        else:
            key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
            if not isinstance(key, rsa.RSAPrivateKey):
                raise ValueError("expected a Maskura hybrid or RSA private key")
            supported_alg = _LEGACY_RSA_ALG

        marker = b'"alg":"' + supported_alg.encode() + b'"'
        out = bytearray()
        pos = 0
        while True:
            idx = payload.find(marker, pos)
            if idx < 0:
                out += payload[pos:]
                break
            start = payload.rfind(b"{", 0, idx)
            if start < 0:
                out += payload[pos : idx + len(marker)]
                pos = idx + len(marker)
                continue
            depth = 0
            end = -1
            for offset in range(start, len(payload)):
                if payload[offset] == 0x7B:
                    depth += 1
                elif payload[offset] == 0x7D:
                    depth -= 1
                    if depth == 0:
                        end = offset + 1
                        break
            if end < 0:
                out += payload[pos:]
                break
            env = json.loads(payload[start:end])
            plain = MaskuraClient._decrypt_envelope(env, key)
            out += payload[pos:start]
            out += plain
            pos = end
        return bytes(out)

    @staticmethod
    def _load_hybrid_private_key(private_key_pem: str) -> tuple[x25519.X25519PrivateKey, MLKEM768PrivateKey]:
        raw = _decode_pem(_HYBRID_PRIVATE_LABEL, private_key_pem)
        expected = _X25519_KEY_LEN + _MLKEM_SEED_LEN
        if len(raw) != expected:
            raise ValueError(f"hybrid private key must contain {expected} bytes, got {len(raw)}")
        return (
            x25519.X25519PrivateKey.from_private_bytes(raw[:_X25519_KEY_LEN]),
            MLKEM768PrivateKey.from_seed_bytes(raw[_X25519_KEY_LEN:]),
        )

    @staticmethod
    def _decrypt_envelope(env: dict, private_key) -> bytes:
        algorithm = env.get("alg")
        enc_dek = base64.b64decode(env["enc_dek"], validate=True)
        if algorithm == _HYBRID_ALG:
            x25519_private, mlkem_private = private_key
            expected = _X25519_KEY_LEN + _MLKEM_CIPHERTEXT_LEN
            if len(enc_dek) != expected:
                raise ValueError(f"hybrid enc_dek must contain {expected} bytes, got {len(enc_dek)}")
            x25519_public = x25519.X25519PublicKey.from_public_bytes(enc_dek[:_X25519_KEY_LEN])
            shared = x25519_private.exchange(x25519_public) + mlkem_private.decapsulate(
                enc_dek[_X25519_KEY_LEN:]
            )
            dek = HKDF(
                algorithm=hashes.SHA256(), length=32, salt=None, info=_KDF_INFO
            ).derive(shared)
        elif algorithm == _LEGACY_RSA_ALG:
            dek = private_key.decrypt(enc_dek, _OAEP)
        else:
            raise ValueError(f"unsupported envelope algorithm: {algorithm or 'missing'}")
        ciphertext = base64.b64decode(env["ct"], validate=True) + base64.b64decode(
            env["tag"], validate=True
        )
        return AESGCM(dek).decrypt(base64.b64decode(env["iv"], validate=True), ciphertext, None)



class ObjectEnvelopeDecryptor:
    """Streaming decryptor for the ``MSKURA01`` whole-object envelope.

    ``push`` returns plaintext only for fully authenticated frames and that
    output stays provisional until :meth:`finish` confirms the final frame,
    the object totals, and the absence of trailing data. Callers must not
    publish staged plaintext before ``finish`` succeeds.
    """

    def __init__(self, private_key_pem: str):
        if _HYBRID_PRIVATE_LABEL not in private_key_pem and (
            f"-----BEGIN {_HYBRID_PRIVATE_LABEL}-----" not in private_key_pem
        ):
            raise ValueError("whole-object envelopes need a Maskura hybrid private key")
        self._x25519_private, self._mlkem_private = MaskuraClient._load_hybrid_private_key(
            private_key_pem
        )
        fingerprint = hashlib.sha256(
            self._x25519_private.public_key().public_bytes_raw()
            + self._mlkem_private.public_key().public_bytes_raw()
        ).digest()
        self._fingerprint = fingerprint
        self._header: Optional[bytes] = None
        self._header_digest: Optional[bytes] = None
        self._cipher: Optional[AESGCM] = None
        self._nonce_prefix = b""
        self._key_id = ""
        self._chunk_size = 0
        self._pending = bytearray()
        self._index = 0
        self._total = 0
        self._final_seen = False

    # -- public API ----------------------------------------------------

    def push(self, data: bytes) -> bytes:
        """Feed ciphertext bytes; returns plaintext of newly authenticated frames."""
        if self._final_seen:
            if data:
                raise ValueError("bytes follow the final frame")
            return b""
        self._pending.extend(data)
        out = bytearray()
        if self._header is None:
            if not self._try_parse_header():
                return bytes(out)
        while True:
            frame = self._take_frame()
            if frame is None:
                break
            out += self._decrypt_frame(*frame)
        return bytes(out)

    def finish(self) -> Tuple[int, str, int]:
        """Confirm the final frame; returns ``(plaintext_bytes, key_id, chunks)``."""
        if self._pending:
            raise ValueError("envelope ended inside an incomplete frame")
        if not self._final_seen:
            raise ValueError("envelope ended before the final frame")
        return self._total, self._key_id, self._index

    def decrypt_all(self, payload: bytes) -> bytes:
        out = self.push(payload)
        self.finish()
        return out

    # -- internals -----------------------------------------------------

    def _try_parse_header(self) -> bool:
        if len(self._pending) < 12:
            return False
        if self._pending[:6] != _OBJECT_MAGIC[:6]:
            raise ValueError("not a whole-object envelope")
        if bytes(self._pending[6:8]) != _OBJECT_MAGIC[6:8]:
            raise ValueError("unsupported whole-object envelope version")
        header_len = int.from_bytes(self._pending[8:12], "big")
        if header_len > _OBJECT_MAX_HEADER:
            raise ValueError(f"header length {header_len} exceeds the maximum")
        if header_len < _OBJECT_FIXED_HEADER + 1:
            raise ValueError("header is shorter than the fixed layout")
        if len(self._pending) < header_len:
            return False
        key_id_len = self._pending[12]
        if key_id_len < 1 or key_id_len > 128 or header_len != _OBJECT_FIXED_HEADER + key_id_len:
            raise ValueError("header length disagrees with the key ID length")
        chunk_size = int.from_bytes(self._pending[13:17], "big")
        if chunk_size < _OBJECT_MIN_CHUNK or chunk_size > _OBJECT_MAX_CHUNK:
            raise ValueError(f"invalid chunk size {chunk_size}")
        if bytes(self._pending[21:53]) != self._fingerprint:
            key_id = bytes(self._pending[_OBJECT_FIXED_HEADER : header_len])
            raise ValueError(
                "envelope was encrypted for a different recipient "
                f"(key id {key_id.decode('utf-8', 'replace')!r})"
            )
        wrapped = bytes(self._pending[53:_OBJECT_FIXED_HEADER])
        key_id = bytes(self._pending[_OBJECT_FIXED_HEADER:header_len])
        header = bytes(self._pending[:header_len])
        del self._pending[:header_len]
        self._header = header
        self._header_digest = hashlib.sha256(header).digest()
        self._nonce_prefix = header[17:21]
        self._chunk_size = chunk_size
        self._key_id = key_id.decode("utf-8")
        if len(key_id) < 1 or any(byte < 0x20 or byte == 0x7F for byte in key_id):
            raise ValueError("invalid key ID in envelope header")
        if len(wrapped) != _X25519_KEY_LEN + _MLKEM_CIPHERTEXT_LEN:
            raise ValueError("wrapped data key has an invalid length")
        x25519_public = x25519.X25519PublicKey.from_public_bytes(wrapped[:_X25519_KEY_LEN])
        shared = self._x25519_private.exchange(x25519_public) + self._mlkem_private.decapsulate(
            wrapped[_X25519_KEY_LEN:]
        )
        dek = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=_WHOLE_OBJECT_KDF_INFO,
        ).derive(shared)
        self._cipher = AESGCM(dek)
        return True

    def _take_frame(self):
        if len(self._pending) < 5:
            return None
        flags = self._pending[0]
        if flags & ~0x01:
            raise ValueError("frame flags carry bits outside the final marker")
        declared = int.from_bytes(self._pending[1:5], "big")
        if declared < _OBJECT_TAG_LEN or declared > self._chunk_size + _OBJECT_TAG_LEN:
            raise ValueError(f"frame ciphertext length {declared} is out of bounds")
        if len(self._pending) < 5 + declared:
            return None
        frame = bytes(self._pending[: 5 + declared])
        del self._pending[: 5 + declared]
        return flags, frame

    def _decrypt_frame(self, flags: int, frame: bytes) -> bytes:
        assert self._cipher is not None and self._header_digest is not None
        is_final = (flags & 0x01) == 1
        body = frame[5:]
        plaintext_len = len(body) - _OBJECT_TAG_LEN
        if not is_final and plaintext_len != self._chunk_size:
            raise ValueError("non-final frame carries a partial chunk")
        total_chunks = self._index + 1 if is_final else 0
        total_bytes = self._total + plaintext_len if is_final else 0
        aad = (
            self._header_digest
            + self._index.to_bytes(8, "big")
            + bytes([flags])
            + plaintext_len.to_bytes(4, "big")
            + total_chunks.to_bytes(8, "big")
            + total_bytes.to_bytes(8, "big")
        )
        nonce = self._nonce_prefix + self._index.to_bytes(8, "big")
        try:
            plaintext = self._cipher.decrypt(nonce, body, aad)
        except Exception:
            raise ValueError("frame authentication failed") from None
        self._index += 1
        self._total += plaintext_len
        if is_final:
            if self._pending:
                raise ValueError("bytes follow the final frame")
            self._final_seen = True
        return plaintext


def _read_object_stream(response, chunk_size: int = 65536):
    for chunk in response.iter_content(chunk_size=chunk_size):
        if chunk:
            yield chunk


def decrypt_object_response(
    response,
    private_key_pem: str,
    destination: Optional[str] = None,
) -> bytes:
    """Stream a downloaded whole-object envelope to verified plaintext.

    With ``destination`` the plaintext is staged in a private temporary file
    and moved into place only after the final frame verifies; failures never
    leave partial plaintext behind. Without it the plaintext is returned.
    """
    decryptor = ObjectEnvelopeDecryptor(private_key_pem)
    if destination is None:
        out = bytearray()
        for chunk in _read_object_stream(response):
            out += decryptor.push(chunk)
        decryptor.finish()
        return bytes(out)
    directory = os.path.dirname(os.path.abspath(destination)) or "."
    handle, staged = tempfile.mkstemp(prefix=".maskura-decrypt-", dir=directory)
    os.fchmod(handle, 0o600)
    try:
        with os.fdopen(handle, "wb") as stage_file:
            for chunk in _read_object_stream(response):
                stage_file.write(decryptor.push(chunk))
            decryptor.finish()
            stage_file.flush()
            os.fsync(stage_file.fileno())
        os.replace(staged, destination)
    except BaseException:
        try:
            os.unlink(staged)
        except OSError:
            pass
        raise
    return b""
