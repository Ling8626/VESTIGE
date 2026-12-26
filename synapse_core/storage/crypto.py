"""Per-Record HKDF-SHA256 + AES-256-GCM vault_secret cryptography & key lifecycle (Task 3.4).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§4.2 M-01, P-01, D-3 Scheme 2) and
``DEVELOPMENT_ROADMAP.md`` Task 3.4:
- Closed P-01 minimal-exposure plaintext whitelist envelope stored in flat opaque
  ``vault_secrets/<id>.md`` (``0o600``) so path components never leak ``scope``/``capsule_id``.
- Every encryption generates a fresh 256-bit random ``msg_salt`` + 96-bit ``nonce`` and
  derives a single-use 256-bit ``record_key`` via RFC 5869 HKDF-SHA256 with unambiguous
  length-prefixed binary ``info`` (``uint16_be(len) + utf8``).
- Project-defined DEK derivation lifecycle threshold ``DEK_ROTATION_THRESHOLD = 2^24``
  (explicitly NOT claimed as a NIST SP 800-38D GCM limit; each GCM ``record_key`` is
  invoked strictly once).
- Dual-wrapped DEKs in ``vault_keys.json`` (``0o600``): Keychain KEK (AES-256-GCM) +
  offline Recovery Key (X25519 ephemeral ECDH + HKDF-SHA256 + AES-256-GCM so newly minted
  DEKs after restore/rotation remain 100% recoverable with the original offline Recovery Key).
- Locked-mode integrity verification (zero decryption) vs unlocked decryption + logical
  sanitization when upgrading plaintext nodes to ``vault_secret`` with honest residual warnings.

Honest memory/storage disclosures (§4.2):
- Python ``str`` objects are GC-managed; ``bytearray`` zeroing narrows key residency but
  cannot guarantee 100% physical RAM erasure.
- Local filesystems lack an external monotonic anchor; ``post-restore-rotate`` is mandatory
  operational discipline after ANY restore path (not all silent manual rollbacks can be
  auto-detected by ``doctor``).
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

import keyring
import yaml
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.kernel.models import (
    CURRENT_SCHEMA_VERSION,
    DEFAULT_SECRET_PUBLIC_ALIAS,
    MemoryNode,
    PrivacyLevel,
    generate_ulid,
    is_opaque_capsule_id,
)
from synapse_core.storage.sqlite_store import SecretStubInput, SqliteDerivedStore
from synapse_core.storage.vault_files import (
    VaultFileStore,
    compute_sha256_bytes,
    sync_dir,
    sync_fd,
)

if TYPE_CHECKING:
    from synapse_core.storage.transactional_store import TransactionalStore

CRYPTO_PROTOCOL_VERSION = "2.1.2"
CRYPTO_ALGORITHM = "HKDF-SHA256+AES-256-GCM"
HKDF_PURPOSE = "synapse-node-record-key"
# Project-defined DEK derivation & lifecycle rotation threshold (~16.77M derivations;
# per-record HKDF ensures each AES-GCM record_key is used strictly once).
DEK_ROTATION_THRESHOLD = 1 << 24
VAULT_SECRETS_DIR_NAME = "vault_secrets"
RECOVERY_KEY_PREFIX = "synrec_"

PLAINTEXT_ENVELOPE_WHITELIST: frozenset[str] = frozenset(
    {"id", "schema_version", "privacy_level", "capsule_id", "public_alias", "crypto"}
)
_REQUIRED_CRYPTO_KEYS: frozenset[str] = frozenset(
    {"protocol_version", "alg", "dek_id", "msg_salt_b64", "nonce_b64", "ciphertext_sha256"}
)
RESIDUAL_SANITIZATION_WARNINGS: tuple[str, ...] = (
    "git_history",
    "backup_archives",
    "macos_apfs_snapshots",
    "ssd_wear_leveling",
)


class CryptoError(RuntimeError):
    """Base error for Synapse-Core cryptographic operations."""


class EnvelopeIntegrityError(CryptoError):
    """Raised when an encrypted envelope fails structural, whitelist, or SHA-256 checks."""


class EnvelopeDecryptionError(CryptoError):
    """Raised when AES-256-GCM authenticated decryption fails (wraps ``InvalidTag``)."""


class KeyVaultError(CryptoError):
    """Raised when ``vault_keys.json``, Keychain, or Recovery Key operations fail."""


class KeychainBackend(Protocol):
    """Minimal Keychain storage contract (isolated mock in tests, macOS Keychain in prod)."""

    def backend_name(self) -> str: ...
    def get_secret(self, account: str) -> str | None: ...
    def set_secret(self, account: str, secret: str) -> None: ...
    def delete_secret(self, account: str) -> None: ...


class InMemoryKeychainBackend:
    """Isolated in-memory Keychain double for deterministic tests and recovery drills."""

    def __init__(self) -> None:
        self._store: dict[str, str] = {}

    def backend_name(self) -> str:
        return "InMemoryKeychainBackend"

    def get_secret(self, account: str) -> str | None:
        return self._store.get(account)

    def set_secret(self, account: str, secret: str) -> None:
        self._store[account] = secret

    def delete_secret(self, account: str) -> None:
        self._store.pop(account, None)

    def clear(self) -> None:
        self._store.clear()


class SystemKeychainBackend:
    """Host OS Keychain adapter backed by ``keyring`` (macOS Keychain on Darwin)."""

    def __init__(self, service_name: str = "synapse-core-vault") -> None:
        self._service_name = service_name

    def backend_name(self) -> str:
        kr = keyring.get_keyring()
        return f"{type(kr).__module__}.{type(kr).__name__}"

    def get_secret(self, account: str) -> str | None:
        return keyring.get_password(self._service_name, account)

    def set_secret(self, account: str, secret: str) -> None:
        keyring.set_password(self._service_name, account, secret)

    def delete_secret(self, account: str) -> None:
        try:
            keyring.delete_password(self._service_name, account)
        except keyring.errors.PasswordDeleteError:
            pass


@dataclass(frozen=True, slots=True)
class EncryptedEnvelope:
    """Serialized double-layer ``vault_secret`` envelope ready for atomic persistence."""

    node_id: str
    dek_id: str
    msg_salt_b64: str
    nonce_b64: str
    ciphertext_sha256: str
    file_sha256: str
    stub_capsule_id: str | None
    public_alias: str
    crypto_header: dict[str, Any]
    raw_bytes: bytes


@dataclass(frozen=True, slots=True)
class VaultInitResult:
    """Returned once by ``initialize_vault_keys``; ``recovery_key`` is never stored on disk."""

    vault_key_id: str
    active_dek_id: str
    recovery_key: str
    vault_keys_path: Path


@dataclass(frozen=True, slots=True)
class ReencryptReport:
    """Summary of emergency ``rotate-dek --reencrypt`` migration."""

    previous_active_dek_id: str
    new_active_dek_id: str
    retired_dek_ids: tuple[str, ...]
    nodes_reencrypted: int


@dataclass(frozen=True, slots=True)
class LogicalSanitizationReport:
    """Result of upgrading a plaintext node to ``vault_secret`` with honest residual warnings."""

    upgraded_node_id: str
    removed_plaintext_relpath: str
    secret_relpath: str
    rebuilt_nodes: int
    rebuilt_secret_stubs: int
    residual_risk_warnings: tuple[str, ...]


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _zero_bytearray(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str, *, expected_len: int | None = None, label: str = "field") -> bytes:
    if not isinstance(text, str) or not text:
        raise EnvelopeIntegrityError(f"Missing or non-string base64 {label}")
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise EnvelopeIntegrityError(f"Malformed base64 in {label}") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise EnvelopeIntegrityError(f"Invalid byte length for {label}: expected {expected_len}")
    return raw


def _atomic_write_private(target: Path, data: bytes, *, stage: str) -> None:
    """Atomically write ``data`` to ``target`` with strict ``0o600`` permissions + fsync."""
    if target.is_symlink():
        raise CryptoError(f"Refusing symlink private crypto target: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f".{target.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
        sync_fd(fd, stage=stage)
    except Exception:
        os.close(fd)
        tmp.unlink(missing_ok=True)
        raise
    else:
        os.close(fd)
    try:
        os.replace(tmp, target)
        os.chmod(target, 0o600)
        sync_dir(target.parent)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def encode_hkdf_info(
    protocol_version: str,
    purpose: str,
    node_id: str,
    dek_id: str,
) -> bytes:
    """Encode HKDF ``info`` with unambiguous big-endian ``uint16`` length prefixes (§4.2)."""
    parts = (protocol_version, purpose, node_id, dek_id)
    out = bytearray()
    for part in parts:
        if not isinstance(part, str) or not part:
            raise CryptoError("HKDF info component must be a non-empty string")
        raw = part.encode("utf-8")
        if len(raw) > 0xFFFF:
            raise CryptoError("HKDF info component exceeds uint16 length limit")
        out.extend(struct.pack(">H", len(raw)))
        out.extend(raw)
    return bytes(out)


def derive_record_key(
    dek: bytes | bytearray,
    *,
    msg_salt: bytes,
    node_id: str,
    dek_id: str,
    protocol_version: str = CRYPTO_PROTOCOL_VERSION,
    purpose: str = HKDF_PURPOSE,
) -> bytearray:
    """Derive a single-use 256-bit ``record_key`` using RFC 5869 HKDF-SHA256."""
    if len(dek) != 32:
        raise CryptoError("DEK must be 32 bytes (256-bit)")
    if len(msg_salt) != 32:
        raise CryptoError("msg_salt must be 32 bytes (256-bit)")
    info = encode_hkdf_info(protocol_version, purpose, node_id, dek_id)
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=msg_salt, info=info)
    return bytearray(hkdf.derive(bytes(dek)))


def _build_canonical_aad(header: dict[str, Any]) -> bytes:
    """Canonical JSON AAD binding ALL plaintext envelope & crypto header fields."""
    crypto = header["crypto"]
    aad_doc: dict[str, Any] = {
        "id": header["id"],
        "schema_version": header["schema_version"],
        "privacy_level": header["privacy_level"],
        "public_alias": header["public_alias"],
        "crypto": {
            "protocol_version": crypto["protocol_version"],
            "alg": crypto["alg"],
            "dek_id": crypto["dek_id"],
            "msg_salt_b64": crypto["msg_salt_b64"],
            "nonce_b64": crypto["nonce_b64"],
        },
    }
    if "capsule_id" in header:
        aad_doc["capsule_id"] = header["capsule_id"]
    return json.dumps(aad_doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def _split_envelope_bytes(raw: bytes) -> tuple[dict[str, Any], bytes]:
    if not raw.startswith(b"---\n"):
        raise EnvelopeIntegrityError("Secret envelope missing YAML frontmatter start delimiter")
    end_idx = raw.find(b"\n---\n", 3)
    if end_idx == -1:
        raise EnvelopeIntegrityError("Secret envelope missing YAML frontmatter end delimiter")
    try:
        header = yaml.safe_load(raw[4 : end_idx + 1].decode("utf-8"))
    except Exception as exc:
        raise EnvelopeIntegrityError("Malformed YAML frontmatter in secret envelope") from exc
    if not isinstance(header, dict):
        raise EnvelopeIntegrityError("Secret envelope frontmatter must be a mapping")
    body_b64 = raw[end_idx + 5 :].strip()
    if not body_b64:
        raise EnvelopeIntegrityError("Secret envelope missing ciphertext payload")
    try:
        ciphertext = base64.b64decode(b"".join(body_b64.splitlines()), validate=True)
    except Exception as exc:
        raise EnvelopeIntegrityError("Malformed base64 ciphertext body in secret envelope") from exc
    if len(ciphertext) < 16:
        raise EnvelopeIntegrityError("Secret envelope ciphertext shorter than GCM tag")
    return header, ciphertext


def _wrap_dek_symmetric(kek: bytes, dek: bytes, aad: bytes) -> dict[str, str]:
    nonce = os.urandom(12)
    ct = AESGCM(kek).encrypt(nonce, dek, aad)
    return {"nonce_b64": _b64e(nonce), "ct_b64": _b64e(ct)}


def _unwrap_dek_symmetric(kek: bytes, blob: dict[str, Any], aad: bytes) -> bytearray:
    nonce = _b64d(str(blob.get("nonce_b64", "")), expected_len=12, label="wrap_nonce")
    ct = _b64d(str(blob.get("ct_b64", "")), label="wrap_ct")
    try:
        return bytearray(AESGCM(kek).decrypt(nonce, ct, aad))
    except InvalidTag as exc:
        raise KeyVaultError("Keychain KEK failed to unwrap DEK (InvalidTag)") from exc


def _recovery_priv_from_token(recovery_key: str) -> X25519PrivateKey:
    if not isinstance(recovery_key, str) or not recovery_key.startswith(RECOVERY_KEY_PREFIX):
        raise KeyVaultError("Malformed offline recovery key format")
    encoded = recovery_key[len(RECOVERY_KEY_PREFIX) :]
    padded = encoded + "=" * ((4 - len(encoded) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise KeyVaultError("Malformed offline recovery key encoding") from exc
    if len(raw) != 32:
        raise KeyVaultError("Offline recovery key must decode to 32 bytes")
    return X25519PrivateKey.from_private_bytes(raw)


def _wrap_dek_for_recovery_pub(pub_bytes: bytes, dek: bytes, aad: bytes) -> dict[str, str]:
    peer_pub = X25519PublicKey.from_public_bytes(pub_bytes)
    eph_priv = X25519PrivateKey.generate()
    eph_pub_bytes = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    shared = eph_priv.exchange(peer_pub)
    wrap_key = bytearray(
        HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub_bytes, info=aad).derive(shared)
    )
    try:
        nonce = os.urandom(12)
        ct = AESGCM(bytes(wrap_key)).encrypt(nonce, dek, aad)
        return {
            "ephemeral_pub_b64": _b64e(eph_pub_bytes),
            "nonce_b64": _b64e(nonce),
            "ct_b64": _b64e(ct),
        }
    finally:
        _zero_bytearray(wrap_key)


def _unwrap_dek_with_recovery_priv(
    priv: X25519PrivateKey, blob: dict[str, Any], aad: bytes
) -> bytearray:
    eph_pub_bytes = _b64d(
        str(blob.get("ephemeral_pub_b64", "")), expected_len=32, label="ephemeral_pub"
    )
    nonce = _b64d(str(blob.get("nonce_b64", "")), expected_len=12, label="rec_nonce")
    ct = _b64d(str(blob.get("ct_b64", "")), label="rec_ct")
    shared = priv.exchange(X25519PublicKey.from_public_bytes(eph_pub_bytes))
    wrap_key = bytearray(
        HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub_bytes, info=aad).derive(shared)
    )
    try:
        return bytearray(AESGCM(bytes(wrap_key)).decrypt(nonce, ct, aad))
    except InvalidTag as exc:
        raise KeyVaultError("Offline Recovery Key failed to unwrap DEK (InvalidTag)") from exc
    finally:
        _zero_bytearray(wrap_key)


class VaultCryptoSession:
    """Unlocked in-memory DEK session; supports automatic DEK rotation at ``2^24`` threshold."""

    def __init__(
        self,
        *,
        vault_key_id: str,
        active_dek_id: str,
        deks: dict[str, bytearray],
        derivation_counts: dict[str, int] | None = None,
        dek_rotation_threshold: int = DEK_ROTATION_THRESHOLD,
        key_manager: VaultKeyManager | None = None,
    ) -> None:
        self.vault_key_id = vault_key_id
        self._active_dek_id = active_dek_id
        self._deks = {k: bytearray(v) for k, v in deks.items()}
        self._derivation_counts = dict(derivation_counts or {})
        self._dek_rotation_threshold = dek_rotation_threshold
        self._key_manager = key_manager
        self._closed = False

    @property
    def active_dek_id(self) -> str:
        self._assert_open()
        return self._active_dek_id

    def _assert_open(self) -> None:
        if self._closed:
            raise KeyVaultError("VaultCryptoSession is closed.")

    def find_dek(self, dek_id: str) -> bytes | None:
        self._assert_open()
        raw = self._deks.get(dek_id)
        return bytes(raw) if raw is not None else None

    def get_dek(self, dek_id: str) -> bytes:
        raw = self.find_dek(dek_id)
        if raw is None:
            raise KeyVaultError(f"DEK {dek_id!r} is not loaded in active session.")
        return raw

    def list_dek_ids(self) -> tuple[str, ...]:
        self._assert_open()
        return tuple(sorted(self._deks.keys()))

    def register_active_dek(self, dek_id: str, dek_bytes: bytes | bytearray) -> None:
        self._assert_open()
        self._deks[dek_id] = bytearray(dek_bytes)
        self._active_dek_id = dek_id
        self._derivation_counts[dek_id] = 0

    def acquire_active_dek_for_encryption(self) -> tuple[str, bytes]:
        """Return ``(active_dek_id, dek_bytes)``, auto-rotating if threshold is reached."""
        self._assert_open()
        cur_count = self._derivation_counts.get(self._active_dek_id, 0)
        if cur_count >= self._dek_rotation_threshold and self._key_manager is not None:
            self._key_manager.post_restore_rotate_dek(self)
        dek_id = self._active_dek_id
        self._derivation_counts[dek_id] = self._derivation_counts.get(dek_id, 0) + 1
        return dek_id, bytes(self._deks[dek_id])

    def retire_deks(self, dek_ids: list[str] | tuple[str, ...]) -> None:
        self._assert_open()
        for dek_id in dek_ids:
            buf = self._deks.pop(dek_id, None)
            if buf is not None:
                _zero_bytearray(buf)
            self._derivation_counts.pop(dek_id, None)

    def close(self) -> None:
        for buf in self._deks.values():
            _zero_bytearray(buf)
        self._deks.clear()
        self._closed = True


def encrypt_secret_node(node: MemoryNode, session: VaultCryptoSession) -> EncryptedEnvelope:
    """Encrypt a ``vault_secret`` node into a P-01 minimal-exposure double-layer envelope."""
    if node.privacy_level != PrivacyLevel.VAULT_SECRET:
        raise CryptoError("encrypt_secret_node requires privacy_level == 'vault_secret'")

    dek_id, dek_bytes = session.acquire_active_dek_for_encryption()
    msg_salt = os.urandom(32)
    nonce = os.urandom(12)
    msg_salt_b64 = _b64e(msg_salt)
    nonce_b64 = _b64e(nonce)

    header: dict[str, Any] = {
        "id": node.id,
        "schema_version": node.schema_version,
        "privacy_level": PrivacyLevel.VAULT_SECRET.value,
        "public_alias": node.public_alias or DEFAULT_SECRET_PUBLIC_ALIAS,
    }
    stub_capsule_id: str | None = None
    if is_opaque_capsule_id(node.capsule_id):
        header["capsule_id"] = node.capsule_id
        stub_capsule_id = node.capsule_id

    crypto_header: dict[str, Any] = {
        "protocol_version": CRYPTO_PROTOCOL_VERSION,
        "alg": CRYPTO_ALGORITHM,
        "dek_id": dek_id,
        "msg_salt_b64": msg_salt_b64,
        "nonce_b64": nonce_b64,
    }
    header["crypto"] = crypto_header
    aad = _build_canonical_aad(header)

    payload_dict = node.export_secret_payload(allow_secret_plaintext=True)
    plaintext_bytes = bytearray(
        json.dumps(payload_dict, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    )
    record_key = derive_record_key(
        dek_bytes, msg_salt=msg_salt, node_id=node.id, dek_id=dek_id
    )
    try:
        ciphertext = AESGCM(bytes(record_key)).encrypt(nonce, bytes(plaintext_bytes), aad)
    finally:
        _zero_bytearray(record_key)
        _zero_bytearray(plaintext_bytes)

    ct_sha256 = compute_sha256_bytes(ciphertext)
    crypto_header["ciphertext_sha256"] = ct_sha256
    yaml_text = yaml.safe_dump(header, sort_keys=False, allow_unicode=True)
    raw_bytes = (f"---\n{yaml_text}---\n{_b64e(ciphertext)}\n").encode("utf-8")

    return EncryptedEnvelope(
        node_id=node.id,
        dek_id=dek_id,
        msg_salt_b64=msg_salt_b64,
        nonce_b64=nonce_b64,
        ciphertext_sha256=ct_sha256,
        file_sha256=compute_sha256_bytes(raw_bytes),
        stub_capsule_id=stub_capsule_id,
        public_alias=str(header["public_alias"]),
        crypto_header=dict(crypto_header),
        raw_bytes=raw_bytes,
    )


def verify_locked_secret_envelope(raw: bytes, file_relpath: str) -> SecretStubInput:
    """Validate locked ``vault_secret`` envelope P-01 whitelist & SHA-256 WITHOUT decryption."""
    header, ciphertext = _split_envelope_bytes(raw)
    extra_keys = set(header.keys()) - PLAINTEXT_ENVELOPE_WHITELIST
    if extra_keys:
        raise EnvelopeIntegrityError(
            f"P-01 violation: forbidden plaintext keys in secret envelope: {sorted(extra_keys)}"
        )
    if header.get("privacy_level") != PrivacyLevel.VAULT_SECRET.value:
        raise EnvelopeIntegrityError("Locked secret envelope must declare privacy_level='vault_secret'")
    node_id = header.get("id")
    schema_ver = header.get("schema_version")
    public_alias = header.get("public_alias")
    if not isinstance(node_id, str) or len(node_id) != 26:
        raise EnvelopeIntegrityError("Invalid or missing ULID id in locked secret envelope")
    if not isinstance(schema_ver, str) or not schema_ver.strip():
        raise EnvelopeIntegrityError("Invalid or missing schema_version in locked secret envelope")
    if not isinstance(public_alias, str) or not public_alias.strip():
        raise EnvelopeIntegrityError("Invalid or missing public_alias in locked secret envelope")

    cap_id = header.get("capsule_id")
    if cap_id is not None and not is_opaque_capsule_id(str(cap_id)):
        raise EnvelopeIntegrityError("P-01 violation: non-opaque capsule_id in plaintext envelope")

    crypto = header.get("crypto")
    if not isinstance(crypto, dict) or set(crypto.keys()) != _REQUIRED_CRYPTO_KEYS:
        raise EnvelopeIntegrityError("Invalid or incomplete crypto header in locked secret envelope")
    if crypto["protocol_version"] != CRYPTO_PROTOCOL_VERSION or crypto["alg"] != CRYPTO_ALGORITHM:
        raise EnvelopeIntegrityError("Unsupported crypto protocol_version or alg")
    if not isinstance(crypto["dek_id"], str) or not crypto["dek_id"].strip():
        raise EnvelopeIntegrityError("Invalid dek_id in locked secret envelope")
    _b64d(crypto["msg_salt_b64"], expected_len=32, label="msg_salt_b64")
    _b64d(crypto["nonce_b64"], expected_len=12, label="nonce_b64")

    if compute_sha256_bytes(ciphertext) != str(crypto["ciphertext_sha256"]):
        raise EnvelopeIntegrityError(
            f"Locked secret ciphertext SHA-256 mismatch for {file_relpath!r}"
        )

    return SecretStubInput(
        id=node_id,
        schema_version=schema_ver,
        capsule_id=str(cap_id) if cap_id is not None else None,
        public_alias=public_alias,
        file_relpath=file_relpath,
        file_sha256=compute_sha256_bytes(raw),
        crypto_header=dict(crypto),
    )


def decrypt_secret_envelope(raw: bytes, session: VaultCryptoSession) -> MemoryNode:
    """Authenticate AAD + ciphertext via AES-256-GCM first, then reconstruct ``MemoryNode``."""
    header, ciphertext = _split_envelope_bytes(raw)
    crypto = header.get("crypto")
    if not isinstance(crypto, dict) or not _REQUIRED_CRYPTO_KEYS.issubset(crypto.keys()):
        raise EnvelopeIntegrityError("Secret envelope missing required crypto header fields")

    if compute_sha256_bytes(ciphertext) != str(crypto["ciphertext_sha256"]):
        raise EnvelopeDecryptionError("Secret envelope ciphertext SHA-256 mismatch")

    msg_salt = _b64d(crypto["msg_salt_b64"], expected_len=32, label="msg_salt_b64")
    nonce = _b64d(crypto["nonce_b64"], expected_len=12, label="nonce_b64")
    aad = _build_canonical_aad(header)

    dek_id = str(crypto["dek_id"])
    dek_bytes = session.find_dek(dek_id)
    key_ikm = dek_bytes if dek_bytes is not None else os.urandom(32)
    record_key = derive_record_key(
        key_ikm,
        msg_salt=msg_salt,
        node_id=str(header["id"]),
        dek_id=dek_id,
        protocol_version=str(crypto["protocol_version"]),
    )
    try:
        plaintext_raw = AESGCM(bytes(record_key)).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise EnvelopeDecryptionError(
            "AES-256-GCM AAD/ciphertext authentication failed (InvalidTag)"
        ) from exc
    finally:
        _zero_bytearray(record_key)

    if dek_bytes is None or header.get("privacy_level") != PrivacyLevel.VAULT_SECRET.value:
        raise EnvelopeDecryptionError("Post-auth envelope header invariants failed")
    if crypto["alg"] != CRYPTO_ALGORITHM or crypto["protocol_version"] != CRYPTO_PROTOCOL_VERSION:
        raise EnvelopeDecryptionError("Post-auth crypto protocol mismatch")

    payload = json.loads(plaintext_raw.decode("utf-8"))
    if payload.get("id") != header["id"]:
        raise EnvelopeDecryptionError("Decrypted payload id does not match authenticated header id")
    return MemoryNode.from_raw_dict(payload)


class VaultKeyManager:
    """Manages ``vault_keys.json``, Keychain KEK wrapping, Recovery Key, and DEK rotation."""

    def __init__(
        self,
        config: SynapseConfig,
        *,
        keychain: KeychainBackend | None = None,
        dek_rotation_threshold: int = DEK_ROTATION_THRESHOLD,
    ) -> None:
        if dek_rotation_threshold < 1:
            raise ValueError("dek_rotation_threshold must be >= 1")
        self._config = config
        self._keychain: KeychainBackend = keychain or SystemKeychainBackend()
        self._dek_rotation_threshold = dek_rotation_threshold

    def _read_keys_doc(self) -> dict[str, Any]:
        path = self._config.vault_keys_path
        if path.is_symlink() or not path.exists():
            raise KeyVaultError(f"vault_keys.json missing or unsafe: {path}")
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise KeyVaultError(f"Malformed vault_keys.json: {exc}") from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("deks"), dict):
            raise KeyVaultError("Invalid vault_keys.json structure")
        return doc

    def _write_keys_doc(self, doc: dict[str, Any]) -> None:
        target = VaultPathGuard.assert_safe_write_path(
            self._config.vault_root, self._config.vault_keys_path
        )
        raw = (json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _atomic_write_private(target, raw, stage="vault_keys_write")

    def _get_keychain_kek(self, account: str) -> bytearray:
        secret = self._keychain.get_secret(account)
        if not secret:
            raise KeyVaultError(f"Keychain entry missing for account {account!r}")
        return bytearray(_b64d(secret, expected_len=32, label="keychain_kek"))

    def initialize_vault_keys(self) -> VaultInitResult:
        """Initialize ``vault_keys.json`` with dual-wrapped DEK (Keychain KEK + Recovery Key)."""
        if self._config.vault_keys_path.exists():
            raise KeyVaultError("vault_keys.json already exists; refusing overwrite")

        vault_key_id = f"vk_{generate_ulid()}"
        dek_id = f"dek_{generate_ulid()}"
        account = f"synapse_kek_{vault_key_id}"
        kek = bytearray(os.urandom(32))
        dek = bytearray(os.urandom(32))
        rec_raw = bytearray(os.urandom(32))
        try:
            rec_priv = X25519PrivateKey.from_private_bytes(bytes(rec_raw))
            rec_pub = rec_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
            )
            recovery_token = RECOVERY_KEY_PREFIX + base64.urlsafe_b64encode(
                bytes(rec_raw)
            ).decode("ascii").rstrip("=")

            now = _utc_now_z()
            doc: dict[str, Any] = {
                "schema_version": CURRENT_SCHEMA_VERSION,
                "protocol_version": CRYPTO_PROTOCOL_VERSION,
                "vault_key_id": vault_key_id,
                "keychain_account": account,
                "recovery_public_key_b64": _b64e(rec_pub),
                "active_dek_id": dek_id,
                "dek_rotation_threshold": self._dek_rotation_threshold,
                "created_at": now,
                "updated_at": now,
                "deks": {
                    dek_id: {
                        "status": "active",
                        "created_at": now,
                        "derivation_count": 0,
                        "wrapped_by_keychain": _wrap_dek_symmetric(
                            bytes(kek), bytes(dek), f"wrap:keychain:{vault_key_id}:{dek_id}".encode()
                        ),
                        "wrapped_by_recovery": _wrap_dek_for_recovery_pub(
                            rec_pub, bytes(dek), f"wrap:recovery:{vault_key_id}:{dek_id}".encode()
                        ),
                    }
                },
            }
            self._keychain.set_secret(account, _b64e(bytes(kek)))
            self._write_keys_doc(doc)
        finally:
            _zero_bytearray(kek)
            _zero_bytearray(dek)
            _zero_bytearray(rec_raw)

        return VaultInitResult(
            vault_key_id=vault_key_id,
            active_dek_id=dek_id,
            recovery_key=recovery_token,
            vault_keys_path=self._config.vault_keys_path,
        )

    def unlock_with_keychain(self) -> VaultCryptoSession:
        """Unlock active and ``decrypt_only`` DEKs using the configured Keychain backend."""
        doc = self._read_keys_doc()
        vk_id = str(doc["vault_key_id"])
        kek = self._get_keychain_kek(str(doc["keychain_account"]))
        deks: dict[str, bytearray] = {}
        counts: dict[str, int] = {}
        try:
            for dek_id, meta in doc["deks"].items():
                if meta.get("status") not in ("active", "decrypt_only"):
                    continue
                aad = f"wrap:keychain:{vk_id}:{dek_id}".encode()
                deks[dek_id] = _unwrap_dek_symmetric(bytes(kek), meta["wrapped_by_keychain"], aad)
                counts[dek_id] = int(meta.get("derivation_count", 0))
        finally:
            _zero_bytearray(kek)

        active_id = str(doc["active_dek_id"])
        if active_id not in deks:
            raise KeyVaultError(f"Active DEK {active_id!r} missing from unlocked key set")
        return VaultCryptoSession(
            vault_key_id=vk_id,
            active_dek_id=active_id,
            deks=deks,
            derivation_counts=counts,
            dek_rotation_threshold=self._dek_rotation_threshold,
            key_manager=self,
        )

    def unlock_with_recovery_key(self, recovery_key: str) -> VaultCryptoSession:
        """Unlock active and ``decrypt_only`` DEKs offline using the Recovery Key."""
        doc = self._read_keys_doc()
        vk_id = str(doc["vault_key_id"])
        rec_priv = _recovery_priv_from_token(recovery_key)
        deks: dict[str, bytearray] = {}
        counts: dict[str, int] = {}
        for dek_id, meta in doc["deks"].items():
            if meta.get("status") not in ("active", "decrypt_only"):
                continue
            aad = f"wrap:recovery:{vk_id}:{dek_id}".encode()
            deks[dek_id] = _unwrap_dek_with_recovery_priv(rec_priv, meta["wrapped_by_recovery"], aad)
            counts[dek_id] = int(meta.get("derivation_count", 0))

        active_id = str(doc["active_dek_id"])
        if active_id not in deks:
            raise KeyVaultError(f"Active DEK {active_id!r} missing after recovery unlock")
        return VaultCryptoSession(
            vault_key_id=vk_id,
            active_dek_id=active_id,
            deks=deks,
            derivation_counts=counts,
            dek_rotation_threshold=self._dek_rotation_threshold,
            key_manager=self,
        )

    def recover_keychain_from_recovery_key(self, recovery_key: str) -> None:
        """Re-provision a fresh Keychain KEK and re-wrap all active/decrypt_only DEKs."""
        session = self.unlock_with_recovery_key(recovery_key)
        try:
            self.rotate_kek_keychain(session)
        finally:
            session.close()

    def rotate_kek_keychain(self, session: VaultCryptoSession) -> None:
        """O(1) KEK rotation: re-wrap DEKs in ``vault_keys.json`` without touching ``.md`` files."""
        doc = self._read_keys_doc()
        vk_id = str(doc["vault_key_id"])
        account = str(doc["keychain_account"])
        new_kek = bytearray(os.urandom(32))
        try:
            for dek_id, meta in doc["deks"].items():
                if meta.get("status") not in ("active", "decrypt_only"):
                    continue
                dek_bytes = session.get_dek(dek_id)
                aad = f"wrap:keychain:{vk_id}:{dek_id}".encode()
                meta["wrapped_by_keychain"] = _wrap_dek_symmetric(bytes(new_kek), dek_bytes, aad)
            doc["updated_at"] = _utc_now_z()
            self._keychain.set_secret(account, _b64e(bytes(new_kek)))
            self._write_keys_doc(doc)
        finally:
            _zero_bytearray(new_kek)

    def post_restore_rotate_dek(self, session: VaultCryptoSession) -> str:
        """Downgrade current active DEK to ``decrypt_only`` and mint a fresh ``active_dek_id``."""
        doc = self._read_keys_doc()
        vk_id = str(doc["vault_key_id"])
        account = str(doc["keychain_account"])
        rec_pub = _b64d(str(doc["recovery_public_key_b64"]), expected_len=32, label="recovery_pub")
        kek = self._get_keychain_kek(account)
        new_dek = bytearray(os.urandom(32))
        new_dek_id = f"dek_{generate_ulid()}"
        now = _utc_now_z()
        try:
            old_active = str(doc["active_dek_id"])
            if old_active in doc["deks"] and doc["deks"][old_active]["status"] == "active":
                doc["deks"][old_active]["status"] = "decrypt_only"
            doc["deks"][new_dek_id] = {
                "status": "active",
                "created_at": now,
                "derivation_count": 0,
                "wrapped_by_keychain": _wrap_dek_symmetric(
                    bytes(kek), bytes(new_dek), f"wrap:keychain:{vk_id}:{new_dek_id}".encode()
                ),
                "wrapped_by_recovery": _wrap_dek_for_recovery_pub(
                    rec_pub, bytes(new_dek), f"wrap:recovery:{vk_id}:{new_dek_id}".encode()
                ),
            }
            doc["active_dek_id"] = new_dek_id
            doc["updated_at"] = now
            self._write_keys_doc(doc)
            session.register_active_dek(new_dek_id, new_dek)
        finally:
            _zero_bytearray(kek)
            _zero_bytearray(new_dek)
        return new_dek_id

    def reencrypt_all_secret_nodes(self, session: VaultCryptoSession) -> ReencryptReport:
        """Emergency ``rotate-dek --reencrypt``: mint new DEK, re-encrypt all secrets, retire old."""
        file_store = VaultFileStore(self._config)
        with file_store.vault_lock():
            prev_active = session.active_dek_id
            new_dek_id = self.post_restore_rotate_dek(session)

            secrets_dir = self._config.vault_root / VAULT_SECRETS_DIR_NAME
            sqlite_store = (
                SqliteDerivedStore(self._config) if self._config.index_db_path.exists() else None
            )
            reencrypted = 0
            if secrets_dir.exists() and not secrets_dir.is_symlink():
                for path in sorted(secrets_dir.glob("*.md"), key=lambda p: p.name):
                    if path.name.startswith(".") or path.is_symlink() or not path.is_file():
                        continue
                    node = decrypt_secret_envelope(path.read_bytes(), session)
                    env = encrypt_secret_node(node, session)
                    _atomic_write_private(path, env.raw_bytes, stage="secret_reencrypt")
                    if sqlite_store is not None:
                        relpath = f"{VAULT_SECRETS_DIR_NAME}/{path.name}"
                        sqlite_store.upsert_secret_stub(
                            verify_locked_secret_envelope(env.raw_bytes, relpath)
                        )
                    reencrypted += 1

            doc = self._read_keys_doc()
            retired: list[str] = []
            for dek_id, meta in doc["deks"].items():
                if dek_id != new_dek_id and meta.get("status") != "retired":
                    meta["status"] = "retired"
                    retired.append(dek_id)
            doc["updated_at"] = _utc_now_z()
            self._write_keys_doc(doc)
            session.retire_deks(retired)

        return ReencryptReport(
            previous_active_dek_id=prev_active,
            new_active_dek_id=new_dek_id,
            retired_dek_ids=tuple(sorted(retired)),
            nodes_reencrypted=reencrypted,
        )


def write_secret_envelope_file(
    config: SynapseConfig,
    envelope: EncryptedEnvelope,
) -> Path:
    """Persist an ``EncryptedEnvelope`` atomically at ``vault_secrets/<id>.md`` (``0o600``)."""
    relpath = f"{VAULT_SECRETS_DIR_NAME}/{envelope.node_id}.md"
    target = VaultPathGuard.assert_safe_write_path(config.vault_root, Path(relpath))
    _atomic_write_private(target, envelope.raw_bytes, stage="secret_envelope_write")
    return target


def upgrade_plaintext_node_to_secret(
    store: TransactionalStore,
    session: VaultCryptoSession,
    plaintext_node_id: str,
) -> LogicalSanitizationReport:
    """Upgrade a plaintext node to ``vault_secret`` and perform active-DB logical sanitization.

    Deletes ``.synapse/index.db`` (``-wal``/``-shm``) and rebuilds fresh from authoritative
    files so zero active-DB/FTS5 bytes retain old plaintext, while explicitly returning
    honest residual risk warnings (Git history, backup archives, APFS snapshots, SSD wear).
    """
    from synapse_core.doctor.rebuilder import rebuild_index

    store.assert_ready_for_service()
    with store.repository.files.vault_lock():
        rec = store.get_node_record(plaintext_node_id)
        if rec is None:
            raise CryptoError(f"Node {plaintext_node_id!r} not found for secret upgrade.")
        if rec["privacy_level"] == PrivacyLevel.VAULT_SECRET.value:
            raise CryptoError(f"Node {plaintext_node_id!r} is already vault_secret.")

        old_relpath = str(rec["file_relpath"])
        old_path = VaultPathGuard.assert_safe_write_path(store.config.vault_root, Path(old_relpath))
        if old_path.is_symlink() or not old_path.is_file():
            raise CryptoError(f"Refusing symlink or missing plaintext source: {old_relpath}")

        plain_node = store.repository.files.read_node(old_path)
        secret_node = plain_node.model_copy(
            update={
                "privacy_level": PrivacyLevel.VAULT_SECRET,
                "public_alias": plain_node.public_alias or DEFAULT_SECRET_PUBLIC_ALIAS,
            }
        )
        env = encrypt_secret_node(secret_node, session)
        write_secret_envelope_file(store.config, env)
        old_path.unlink()
        sync_dir(old_path.parent)
        store.repository.sqlite.delete_database_files()

    # Rebuild fresh derived DB outside outer lock to avoid same-process multi-fd flock deadlock.
    rb = rebuild_index(store.config, wipe_derived_dir=False)
    return LogicalSanitizationReport(
        upgraded_node_id=plaintext_node_id,
        removed_plaintext_relpath=old_relpath,
        secret_relpath=f"{VAULT_SECRETS_DIR_NAME}/{plaintext_node_id}.md",
        rebuilt_nodes=rb.nodes_rebuilt,
        rebuilt_secret_stubs=rb.secret_stubs_rebuilt,
        residual_risk_warnings=RESIDUAL_SANITIZATION_WARNINGS,
    )


__all__ = [
    "CRYPTO_ALGORITHM",
    "CRYPTO_PROTOCOL_VERSION",
    "DEK_ROTATION_THRESHOLD",
    "HKDF_PURPOSE",
    "PLAINTEXT_ENVELOPE_WHITELIST",
    "RESIDUAL_SANITIZATION_WARNINGS",
    "VAULT_SECRETS_DIR_NAME",
    "CryptoError",
    "EncryptedEnvelope",
    "EnvelopeDecryptionError",
    "EnvelopeIntegrityError",
    "InMemoryKeychainBackend",
    "KeyVaultError",
    "KeychainBackend",
    "LogicalSanitizationReport",
    "ReencryptReport",
    "SystemKeychainBackend",
    "VaultCryptoSession",
    "VaultInitResult",
    "VaultKeyManager",
    "decrypt_secret_envelope",
    "derive_record_key",
    "encode_hkdf_info",
    "encrypt_secret_node",
    "upgrade_plaintext_node_to_secret",
    "verify_locked_secret_envelope",
    "write_secret_envelope_file",
]
