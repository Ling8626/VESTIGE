"""Trusted CallerGuard, unforgeable VerifiedCaller, and Credential Firewall (Phase 3 / Task 3.4).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§4.2) and ``DEVELOPMENT_ROADMAP.md`` Task 3.4:
- Server-side / registry-issued ``VerifiedCaller`` guarded by a module-private sentinel
  so callers cannot forge elevated capabilities by direct instantiation.
- SHA-256 token hashing with constant-time ``hmac.compare_digest`` matching (raw bearer
  tokens are never stored in memory or echoed in error messages).
- Privacy ceiling, capsule ACL, write permission, ``allow_secret_unlock``, and
  ``include_frozen=True`` triple gate (explicit flag + ``allow_frozen_read`` +
  target capsule/privacy ACL).
- Born-Secret Credential Firewall blocking plaintext private keys, API keys, Bearer
  tokens, and password assignments without ever echoing raw credential material.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import Any

from synapse_core.kernel.models import CapsuleStatus, MemoryNode, PrivacyLevel

# Unexported module-private sentinel preventing direct forgery of VerifiedCaller.
_ISSUER_SENTINEL = object()

_PRIVACY_RANK: dict[PrivacyLevel, int] = {
    PrivacyLevel.PUBLIC: 0,
    PrivacyLevel.PERSONAL: 1,
    PrivacyLevel.VAULT_SECRET: 2,
}

_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")

# Credential Firewall rules (rule_name -> compiled regex).
# Matched secret substrings are NEVER included in exceptions or logs.
_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pem_private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "sk_api_key",
        re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b"),
    ),
    (
        "aws_access_key_id",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "github_token",
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
        ),
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    ),
    (
        "credential_assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|api[_-]?key|secret[_-]?key|access[_-]?token|"
            r"private[_-]?key)\s*[:=]\s*['\"]?[^\s'\"]{8,}"
        ),
    ),
)


class CallerAuthError(PermissionError):
    """Raised when caller authentication fails or a ``VerifiedCaller`` is forged."""


class CallerPermissionError(PermissionError):
    """Raised when an authenticated caller violates ACL, privacy, write, or frozen gates."""


class CredentialFirewallError(ValueError):
    """Raised when plaintext content contains suspected secret credentials."""

    def __init__(self, message: str, *, matched_rules: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.matched_rules = matched_rules


def privacy_rank(level: PrivacyLevel) -> int:
    """Return ordinal privacy rank (``public < personal < vault_secret``)."""
    return _PRIVACY_RANK[level]


def hash_caller_token(raw_token: str) -> str:
    """Return lowercase SHA-256 hex digest of a non-empty caller token."""
    if not isinstance(raw_token, str) or not raw_token.strip():
        raise CallerAuthError("Caller authentication token must be a non-empty string.")
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class CallerProfile:
    """Immutable server-side capability profile mapped from a verified token or binding."""

    profile_id: str
    allowed_capsules: frozenset[str] = frozenset()
    max_privacy_level: PrivacyLevel = PrivacyLevel.PUBLIC
    allow_write: bool = False
    allow_frozen_read: bool = False
    allow_secret_unlock: bool = False
    is_human: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.profile_id, str) or not self.profile_id.strip():
            raise ValueError("profile_id must be a non-empty string")
        if not isinstance(self.allowed_capsules, frozenset):
            object.__setattr__(self, "allowed_capsules", frozenset(self.allowed_capsules))
        if not isinstance(self.max_privacy_level, PrivacyLevel):
            raise ValueError("max_privacy_level must be a PrivacyLevel member")


@dataclass(frozen=True, slots=True)
class VerifiedCaller:
    """Unforgeable authenticated caller token issued exclusively by ``CallerRegistry``."""

    profile: CallerProfile
    auth_method: str = "token"
    _issuer_token: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._issuer_token is not _ISSUER_SENTINEL:
            raise CallerAuthError(
                "VerifiedCaller cannot be instantiated directly; authenticate via CallerRegistry."
            )
        if not isinstance(self.profile, CallerProfile):
            raise CallerAuthError("VerifiedCaller requires a valid CallerProfile.")


class CallerRegistry:
    """Trusted server-side registry issuing ``VerifiedCaller`` from token hashes or bindings."""

    def __init__(self) -> None:
        self._token_hashes: dict[str, CallerProfile] = {}
        self._profiles: dict[str, CallerProfile] = {}

    def register_profile(self, profile: CallerProfile) -> None:
        """Register an immutable ``CallerProfile`` for startup-bound processes (e.g. MCP)."""
        self._profiles[profile.profile_id] = profile

    def register_token(self, raw_token: str, profile: CallerProfile) -> str:
        """Hash ``raw_token`` with SHA-256 and map the digest to ``profile`` (never stores raw)."""
        digest = hash_caller_token(raw_token)
        self._token_hashes[digest] = profile
        self._profiles[profile.profile_id] = profile
        return digest

    def register_token_hash(self, token_sha256: str, profile: CallerProfile) -> None:
        """Register a pre-computed 64-char lowercase SHA-256 token digest."""
        if not isinstance(token_sha256, str) or not _SHA256_HEX_RE.fullmatch(token_sha256):
            raise ValueError("token_sha256 must be a 64-character lowercase hex SHA-256 digest")
        self._token_hashes[token_sha256] = profile
        self._profiles[profile.profile_id] = profile

    def authenticate(self, raw_token: str) -> VerifiedCaller:
        """Verify ``raw_token`` in constant time and issue a ``VerifiedCaller``."""
        candidate = hash_caller_token(raw_token)
        matched_profile: CallerProfile | None = None
        for stored_digest, profile in self._token_hashes.items():
            if hmac.compare_digest(stored_digest, candidate):
                matched_profile = profile
        if matched_profile is None:
            raise CallerAuthError("Authentication failed: unrecognized caller token.")
        return VerifiedCaller(
            profile=matched_profile,
            auth_method="token",
            _issuer_token=_ISSUER_SENTINEL,
        )

    def bind_profile(self, profile_id: str) -> VerifiedCaller:
        """Issue a ``VerifiedCaller`` bound to a startup-configured profile (e.g. MCP/CLI)."""
        profile = self._profiles.get(profile_id)
        if profile is None:
            raise CallerAuthError(f"Unknown caller profile_id: {profile_id!r}")
        return VerifiedCaller(
            profile=profile,
            auth_method="bound_profile",
            _issuer_token=_ISSUER_SENTINEL,
        )


class CallerGuard:
    """Kernel-level authorization enforcer for privacy, capsule ACL, write, and frozen gates."""

    @staticmethod
    def assert_verified_caller(caller: Any) -> VerifiedCaller:
        if not isinstance(caller, VerifiedCaller) or caller._issuer_token is not _ISSUER_SENTINEL:
            raise CallerAuthError("Unverified or forged caller context rejected.")
        return caller

    @staticmethod
    def _is_capsule_allowed(profile: CallerProfile, capsule_id: str) -> bool:
        return "*" in profile.allowed_capsules or capsule_id in profile.allowed_capsules

    def can_penetrate_frozen(
        self,
        caller: VerifiedCaller,
        *,
        include_frozen: bool,
    ) -> bool:
        verified = self.assert_verified_caller(caller)
        return bool(include_frozen and verified.profile.allow_frozen_read)

    def effective_allowed_capsules(
        self,
        caller: VerifiedCaller,
        requested: Collection[str] | None = None,
    ) -> set[str] | None:
        verified = self.assert_verified_caller(caller)
        if "*" in verified.profile.allowed_capsules:
            return set(requested) if requested is not None else None
        allowed = set(verified.profile.allowed_capsules)
        return allowed if requested is None else (allowed & set(requested))

    def assert_can_read(
        self,
        caller: VerifiedCaller,
        *,
        capsule_id: str,
        privacy_level: PrivacyLevel,
        capsule_status: CapsuleStatus = CapsuleStatus.ACTIVE,
        include_frozen: bool = False,
    ) -> None:
        verified = self.assert_verified_caller(caller)
        prof = verified.profile
        if not self._is_capsule_allowed(prof, capsule_id):
            raise CallerPermissionError(
                f"Caller {prof.profile_id!r} lacks read ACL for capsule {capsule_id!r}."
            )
        if privacy_rank(privacy_level) > privacy_rank(prof.max_privacy_level):
            raise CallerPermissionError(
                f"Caller {prof.profile_id!r} privacy ceiling ({prof.max_privacy_level.value}) "
                f"blocks reading {privacy_level.value}."
            )
        if privacy_level == PrivacyLevel.VAULT_SECRET and not prof.allow_secret_unlock:
            raise CallerPermissionError(
                f"Caller {prof.profile_id!r} lacks allow_secret_unlock capability."
            )
        if capsule_status == CapsuleStatus.FROZEN:
            if not (include_frozen and prof.allow_frozen_read):
                raise CallerPermissionError(
                    f"Frozen capsule {capsule_id!r} requires triple gate: "
                    "include_frozen=True + allow_frozen_read + capsule ACL."
                )

    def assert_can_write(
        self,
        caller: VerifiedCaller,
        *,
        capsule_id: str,
        privacy_level: PrivacyLevel,
    ) -> None:
        verified = self.assert_verified_caller(caller)
        prof = verified.profile
        if not prof.allow_write:
            raise CallerPermissionError(f"Caller {prof.profile_id!r} is read-only (allow_write=False).")
        if not self._is_capsule_allowed(prof, capsule_id):
            raise CallerPermissionError(
                f"Caller {prof.profile_id!r} lacks write ACL for capsule {capsule_id!r}."
            )
        if privacy_rank(privacy_level) > privacy_rank(prof.max_privacy_level):
            raise CallerPermissionError(
                f"Caller {prof.profile_id!r} privacy ceiling ({prof.max_privacy_level.value}) "
                f"blocks writing {privacy_level.value}."
            )
        if privacy_level == PrivacyLevel.VAULT_SECRET and not prof.allow_secret_unlock:
            raise CallerPermissionError(
                f"Caller {prof.profile_id!r} lacks allow_secret_unlock capability for vault_secret write."
            )


def _iter_strings(obj: Any) -> list[str]:
    found: list[str] = []
    if isinstance(obj, str):
        found.append(obj)
    elif isinstance(obj, Mapping):
        for val in obj.values():
            found.extend(_iter_strings(val))
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for item in obj:
            found.extend(_iter_strings(item))
    return found


def scan_for_credentials(text: str) -> tuple[str, ...]:
    """Return sorted Credential Firewall rule names triggered by ``text`` (never echoes values)."""
    if not isinstance(text, str) or not text:
        return ()
    hits = [name for name, pat in _CREDENTIAL_PATTERNS if pat.search(text)]
    return tuple(sorted(set(hits)))


def check_node_credentials(node: MemoryNode) -> None:
    """Block suspected credentials in plaintext nodes; Born-Secret ``vault_secret`` passes."""
    if node.privacy_level == PrivacyLevel.VAULT_SECRET:
        return

    candidates: list[str] = [node.title, node.content]
    if node.provenance is not None and node.provenance.locator is not None:
        candidates.append(node.provenance.locator)
    if node.model_extra:
        candidates.extend(_iter_strings(node.model_extra))

    matched: set[str] = set()
    for text in candidates:
        matched.update(scan_for_credentials(text))

    if matched:
        rules = tuple(sorted(matched))
        raise CredentialFirewallError(
            f"Credential Firewall blocked plaintext node (matched rules={list(rules)}); "
            "store sensitive credentials under privacy_level='vault_secret'.",
            matched_rules=rules,
        )


__all__ = [
    "CallerAuthError",
    "CallerGuard",
    "CallerPermissionError",
    "CallerProfile",
    "CallerRegistry",
    "CredentialFirewallError",
    "VerifiedCaller",
    "check_node_credentials",
    "hash_caller_token",
    "privacy_rank",
    "scan_for_credentials",
]
