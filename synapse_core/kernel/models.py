"""Core Pydantic v2 data models for Synapse-Core v2.1.2 (schema_version: "2.1.2").

Implements the authoritative data contracts specified in
``docs/ARCHITECTURE_v2.1.md`` (§2.1–§2.4, §3.1, §4.2 P-01) and
``DEVELOPMENT_ROADMAP.md`` Task 1.2:
- Strict enums & non-coercing field validators (no silent coercion of invalid types).
- Immutable (``frozen=True``) models with immutable ``tuple`` containers and
  re-validated ``model_copy`` to prevent post-construction invariant bypasses.
- Strict ``\\Z`` regex boundaries (blocking trailing newline injection) and strict
  SemVer (rejecting leading zeros) plus null-byte/control-character guards.
- UTC ISO-8601 (``Z``) timestamp enforcement.
- Table A single-row Space/Scope/Slot cross-field invariants + global lifecycle
  invariants (``(candidate, verified)`` forbidden; ``Core Self`` active requires
  ``verified`` and forbids ``context_override``).
- Forward ``schema_version`` migration entry point preserving unknown extension fields
  with deep-copy isolation and legacy conflict detection.
- Minimal-exposure privacy safeguards for ``vault_secret`` nodes across direct
  dumps, nested Pydantic models, ``TypeAdapter``, ``dict()``, ``repr()``/``str()``,
  ``model_copy()``, and ``ValidationError`` structured error outputs.

Note: This module defines pure data contracts only. File I/O, SQLite storage,
transactions, encryption, and retrieval belong to Tasks 1.3+.
"""

from __future__ import annotations

import copy
import math
import os
import re
import time
from datetime import datetime, timedelta, timezone
from enum import Enum
from types import MappingProxyType
from typing import Annotated, Any, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
    SerializerFunctionWrapHandler,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    model_serializer,
    model_validator,
)
from pydantic_core import PydanticCustomError

CURRENT_SCHEMA_VERSION = "2.1.2"
SUPPORTED_MIGRATION_SOURCES: frozenset[str] = frozenset({"2.1.0", "2.1.1", "2.1.2"})
DEFAULT_SECRET_PUBLIC_ALIAS = "[LOCKED SECRET]"

# Crockford Base32 alphabet for canonical 26-char ULIDs (no I, L, O, U).
# All regexes strictly terminate with \Z (never $) to block trailing newline injection.
_CROCKFORD_B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_ULID_RE = re.compile(r"\A[0-7][0-9A-HJKMNP-TV-Z]{25}\Z")
_UTC_ISO_Z_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z\Z")
_SEMVER_RE = re.compile(r"\A(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\Z")
_ENTITY_REF_RE = re.compile(r"\A[a-z][a-z0-9_]{0,31}:[a-z0-9][a-z0-9._-]{0,63}\Z")
_CAPSULE_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
# Opaque capsule_id whitelist for vault_secret plaintext envelope (P-01):
# strictly non-semantic hex or lowercase ULID-style opaque identifiers (e.g. cap_9f3a1c02b8e4).
_OPAQUE_CAPSULE_ID_RE = re.compile(
    r"\Acap_(?:[0-9a-f]{8,64}|[0-7][0-9a-hjkmnp-tv-z]{25})\Z"
)
_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_MIME_TYPE_RE = re.compile(
    r"\A[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\Z"
)
_QUIET_HOUR_RE = re.compile(r"\A(?:[01]\d|2[0-3]):[0-5]\d\Z")


class SchemaMigrationError(ValueError):
    """Raised when a raw payload carries an unsupported, malformed, or conflicting schema_version."""


class SecretExposureError(ValueError):
    """Raised when code attempts unsafe plaintext export or privacy downgrade of a ``vault_secret`` node."""


def generate_ulid(timestamp_ms: int | None = None) -> str:
    """Generate a canonical 26-character Crockford Base32 ULID using UTC ms + CSPRNG."""
    ts = int(time.time() * 1000) if timestamp_ms is None else timestamp_ms
    if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0 or ts >= (1 << 48):
        raise ValueError("timestamp_ms must be an integer in [0, 2^48 - 1]")
    rand_int = int.from_bytes(os.urandom(10), "big")
    value = (ts << 80) | rand_int
    chars = ["0"] * 26
    for i in range(25, -1, -1):
        chars[i] = _CROCKFORD_B32[value & 0x1F]
        value >>= 5
    return "".join(chars)


def is_opaque_capsule_id(capsule_id: str) -> bool:
    """Return True iff ``capsule_id`` is a non-semantic opaque identifier allowed in P-01 AAD."""
    return type(capsule_id) is str and bool(_OPAQUE_CAPSULE_ID_RE.fullmatch(capsule_id))


def sanitize_validation_error(
    exc: ValidationError,
    *,
    redact_messages: bool = False,
) -> ValidationError:
    """Return a copy of ``ValidationError`` with all input payloads replaced by ``'<REDACTED>'``.

    Safe for structured logging, REST/MCP error responses, and ``exc.errors()``/``exc.json()``.
    """
    line_errors: list[dict[str, Any]] = []
    for err in exc.errors(include_input=False):
        err_type = str(err["type"])
        err_msg = (
            "invalid input (<REDACTED>)"
            if (redact_messages or err_type == "json_invalid")
            else str(err["msg"])
        )
        line_errors.append(
            {
                "type": PydanticCustomError(err_type, "{msg}", {"msg": err_msg}),
                "loc": err["loc"],
                "input": "<REDACTED>",
            }
        )
    return ValidationError.from_exception_data(exc.title, line_errors, hide_input=True)


def _is_secret_raw_input(data: Any) -> bool:
    if isinstance(data, MemoryNode):
        return data.privacy_level == PrivacyLevel.VAULT_SECRET
    if isinstance(data, dict):
        pl = data.get("privacy_level")
        return pl == PrivacyLevel.VAULT_SECRET or pl == PrivacyLevel.VAULT_SECRET.value
    if isinstance(data, (str, bytes, bytearray)):
        needle = b"vault_secret" if isinstance(data, (bytes, bytearray)) else "vault_secret"
        return needle in data
    return False


# ---------------------------------------------------------------------------
# Strict Enums (verbatim from docs/ARCHITECTURE_v2.1.md v2.1.2)
# ---------------------------------------------------------------------------


class Zone(str, Enum):
    """Six domain-agnostic cognitive memory zones (§2.2)."""

    WORKING = "working"
    EPISODIC = "episodic"
    FACTUAL = "factual"
    PREFERENCE = "preference"
    SUMMARY = "summary"
    PROCEDURAL = "procedural"


DEFAULT_IMMUNE_ZONES: frozenset[Zone] = frozenset(
    {Zone.FACTUAL, Zone.PREFERENCE, Zone.SUMMARY, Zone.PROCEDURAL}
)


class SpaceScope(str, Enum):
    """Three-tier memory isolation scopes (§2.1 & §2.4 Table A)."""

    CORE_SELF = "core_self"
    CAPSULE = "capsule"
    ENTITY_SANDBOX = "entity_sandbox"


class BindingScope(str, Enum):
    """Slot binding modes separating long-term defaults from context overrides (§2.4)."""

    ENTITY_DEFAULT = "entity_default"
    CONTEXT_OVERRIDE = "context_override"
    STANDALONE = "standalone"


class InitialStatus(str, Enum):
    """Allowed creation-time statuses for immutable nodes (§2.4 Table B & §3.1)."""

    CANDIDATE = "candidate"
    ACTIVE = "active"


class EffectiveStatus(str, Enum):
    """Derived lifecycle statuses computed by SQLite projection (§2.3 & §3.2)."""

    CANDIDATE = "candidate"
    ACTIVE = "active"
    SUPERSEDED = "superseded"
    ARCHIVED = "archived"
    REJECTED = "rejected"
    CONFLICT_QUARANTINED = "conflict_quarantined"
    LOCKED_OPAQUE = "locked_opaque"


class TrustTier(str, Enum):
    """Epistemic trust levels (§2.4 & §3.1)."""

    VERIFIED = "verified"
    OBSERVED = "observed"
    INFERRED = "inferred"


class PrivacyLevel(str, Enum):
    """Three-level privacy classification (§3.1 & §4.2)."""

    PUBLIC = "public"
    PERSONAL = "personal"
    VAULT_SECRET = "vault_secret"


class RigorProfile(str, Enum):
    """Three governance rigor profiles for Memory Capsules (§2.2)."""

    STRICT = "strict"
    BALANCED = "balanced"
    FLUID = "fluid"


class CapsuleStatus(str, Enum):
    """In-place logical lifecycle states for Memory Capsules (§2.1, D-2)."""

    ACTIVE = "active"
    DISTILLING = "distilling"
    FROZEN = "frozen"


class RelationType(str, Enum):
    """Authoritative out-edge types persisted in node YAML ``relations[]`` (§3.1).

    ``SUPERSEDED_BY`` is intentionally excluded because it is deterministically
    derived from single-direction ``supersedes``.
    """

    BELONGS_TO = "BELONGS_TO"
    DERIVED_FROM = "DERIVED_FROM"
    CAUSED_BY = "CAUSED_BY"


class EdgeType(str, Enum):
    """All four strong edge types stored in derived SQLite ``memory_edges`` (§3.2)."""

    BELONGS_TO = "BELONGS_TO"
    DERIVED_FROM = "DERIVED_FROM"
    CAUSED_BY = "CAUSED_BY"
    SUPERSEDED_BY = "SUPERSEDED_BY"


class StateEventType(str, Enum):
    """Append-only state transition events in ``audit/state_events.jsonl`` (§1.3 & §2.3)."""

    APPROVE = "APPROVE"
    REJECT = "REJECT"
    ARCHIVE = "ARCHIVE"
    RESOLVE_CONFLICT = "RESOLVE_CONFLICT"


class FeedbackType(str, Enum):
    """Feedback event kinds in ``audit/feedback.jsonl`` (§1.3 & Task 4.3)."""

    ACCESS = "access"
    ADOPT = "adopt"
    WRONG = "wrong"


class ModalityType(str, Enum):
    """Supported attachment modality categories for future multimodal evolution (§3.1)."""

    TEXT = "text"
    IMAGE = "image"
    AUDIO = "audio"
    VIDEO = "video"
    DOCUMENT = "document"
    BINARY = "binary"


# ---------------------------------------------------------------------------
# Strict Field Validators (zero lax coercion; never echo raw secrets in msg)
# ---------------------------------------------------------------------------


def _require_non_empty_str(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("value must be a string")
    if value == "" or value.strip() == "":
        raise ValueError("string must not be empty or whitespace-only")
    if "\x00" in value:
        raise ValueError("string must not contain null bytes")
    return value


def _require_trimmed_token(value: str) -> str:
    _require_non_empty_str(value)
    if value != value.strip():
        raise ValueError("identifier must not contain leading or trailing whitespace")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("identifier must not contain ASCII control characters")
    return value


def _require_ulid(value: str) -> str:
    if type(value) is not str or not _ULID_RE.fullmatch(value):
        raise ValueError("must be a valid 26-character canonical Crockford Base32 ULID")
    return value


def _require_semver(value: str) -> str:
    if type(value) is not str or not _SEMVER_RE.fullmatch(value):
        raise ValueError("schema_version must match strict semantic version format 'X.Y.Z'")
    major, minor, _patch = (int(part) for part in value.split("."))
    if (major, minor) != (2, 1):
        raise ValueError("unsupported schema_version; only compatible 2.1.x versions are accepted")
    return value


def _require_capsule_id(value: str) -> str:
    if type(value) is not str or not _CAPSULE_ID_RE.fullmatch(value):
        raise ValueError(
            "capsule_id must match ^[a-z0-9][a-z0-9_-]{0,63}$ (no spaces, newlines, or path separators)"
        )
    return value


def _require_entity_ref(value: str) -> str:
    if type(value) is not str or not _ENTITY_REF_RE.fullmatch(value):
        raise ValueError("entity_ref must match '<type>:<slug>' (lowercase ASCII, single colon)")
    if ".." in value:
        raise ValueError("entity_ref must not contain '..'")
    return value


def _require_sha256_hex(value: str) -> str:
    if type(value) is not str or not _SHA256_HEX_RE.fullmatch(value):
        raise ValueError("hash must be a 64-character lowercase hexadecimal SHA-256 digest")
    return value


def _require_mime_type(value: str) -> str:
    if type(value) is not str or not _MIME_TYPE_RE.fullmatch(value):
        raise ValueError("mime_type must match lowercase 'type/subtype' format")
    return value


def _require_strict_weight(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("weight must be a numeric value (booleans and strings rejected)")
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0.0 or fval > 1.0:
        raise ValueError("weight must be finite and in (0.0, 1.0]")
    return fval


def _require_strict_sequence(value: Any) -> tuple[Any, ...]:
    if not isinstance(value, (list, tuple)):
        raise ValueError("sequence field requires a list or tuple")
    return tuple(value)


def _require_strict_quiet_hours(value: Any) -> tuple[str, str] | None:
    if value is None:
        return None
    if not isinstance(value, (list, tuple)) or len(value) != 2:
        raise ValueError("quiet_hours must be a 2-element sequence of 'HH:MM' strings")
    start, end = value[0], value[1]
    if type(start) is not str or type(end) is not str:
        raise ValueError("quiet_hours entries must be strings")
    if not _QUIET_HOUR_RE.fullmatch(start) or not _QUIET_HOUR_RE.fullmatch(end):
        raise ValueError("quiet_hours entries must match 24-hour 'HH:MM' format")
    if start == end:
        raise ValueError("quiet_hours start and end must differ")
    return (start, end)


def _parse_strict_utc_datetime(value: Any) -> datetime:
    """Strictly validate UTC ISO-8601 (``Z``) timestamps.

    Rejects naive datetimes, non-UTC offsets (e.g. ``+08:00``), non-``Z`` strings
    (including ``+00:00``), trailing newlines, and numeric epoch timestamps.
    """
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() != timedelta(0):
            raise ValueError("datetime must be timezone-aware UTC (offset 0)")
        return value.astimezone(timezone.utc)
    if type(value) is str:
        if not _UTC_ISO_Z_RE.fullmatch(value):
            raise ValueError(
                "timestamp string must be strict UTC ISO-8601 ending with 'Z' "
                "(e.g. '2026-12-11T15:30:00Z')"
            )
        try:
            parsed = datetime.fromisoformat(value[:-1] + "+00:00")
        except ValueError as exc:
            raise ValueError("invalid UTC ISO-8601 calendar timestamp") from exc
        return parsed.astimezone(timezone.utc)
    raise ValueError("timestamp must be a UTC ISO-8601 'Z' string or UTC-aware datetime")


def _format_utc_iso_z(dt: datetime) -> str:
    utc_dt = dt.astimezone(timezone.utc)
    if utc_dt.microsecond:
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _strict_enum_validator(enum_cls: type[Enum]) -> Any:
    allowed = [m.value for m in enum_cls]

    def _validate(value: Any) -> Any:
        if isinstance(value, enum_cls):
            return value
        if type(value) is str:
            try:
                return enum_cls(value)
            except ValueError as exc:
                raise ValueError(f"invalid {enum_cls.__name__}; allowed: {allowed}") from exc
        raise ValueError(f"{enum_cls.__name__} must be an exact string or {enum_cls.__name__} member")

    return BeforeValidator(_validate)


NonEmptyStr = Annotated[StrictStr, AfterValidator(_require_non_empty_str)]
TrimmedTokenStr = Annotated[StrictStr, AfterValidator(_require_trimmed_token)]
UlidStr = Annotated[StrictStr, AfterValidator(_require_ulid)]
SchemaVersionStr = Annotated[StrictStr, AfterValidator(_require_semver)]
CapsuleIdStr = Annotated[StrictStr, AfterValidator(_require_capsule_id)]
EntityRefStr = Annotated[StrictStr, AfterValidator(_require_entity_ref)]
Sha256HexStr = Annotated[StrictStr, AfterValidator(_require_sha256_hex)]
MimeTypeStr = Annotated[StrictStr, AfterValidator(_require_mime_type)]
StrictWeight = Annotated[float, BeforeValidator(_require_strict_weight)]
StrictUtcDatetime = Annotated[
    datetime,
    BeforeValidator(_parse_strict_utc_datetime),
    PlainSerializer(_format_utc_iso_z, return_type=str, when_used="json"),
]

StrictZone = Annotated[Zone, _strict_enum_validator(Zone)]
StrictSpaceScope = Annotated[SpaceScope, _strict_enum_validator(SpaceScope)]
StrictBindingScope = Annotated[BindingScope, _strict_enum_validator(BindingScope)]
StrictInitialStatus = Annotated[InitialStatus, _strict_enum_validator(InitialStatus)]
StrictTrustTier = Annotated[TrustTier, _strict_enum_validator(TrustTier)]
StrictPrivacyLevel = Annotated[PrivacyLevel, _strict_enum_validator(PrivacyLevel)]
StrictRigorProfile = Annotated[RigorProfile, _strict_enum_validator(RigorProfile)]
StrictCapsuleStatus = Annotated[CapsuleStatus, _strict_enum_validator(CapsuleStatus)]
StrictRelationType = Annotated[RelationType, _strict_enum_validator(RelationType)]
StrictEdgeType = Annotated[EdgeType, _strict_enum_validator(EdgeType)]
StrictStateEventType = Annotated[StateEventType, _strict_enum_validator(StateEventType)]
StrictFeedbackType = Annotated[FeedbackType, _strict_enum_validator(FeedbackType)]
StrictModalityType = Annotated[ModalityType, _strict_enum_validator(ModalityType)]


def _freeze_extra_value(value: Any) -> Any:
    """Return a deep read-only view of unknown extra values without mutating stored data."""
    if isinstance(value, (dict, MappingProxyType)):
        return MappingProxyType({k: _freeze_extra_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_extra_value(v) for v in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze_extra_value(v) for v in value)
    if isinstance(value, bytearray):
        return bytes(value)
    return value


def _thaw_extra_value(value: Any) -> Any:
    """Detach and normalize extra values into plain JSON/deepcopy-safe Python containers."""
    if isinstance(value, (dict, MappingProxyType)):
        return {k: _thaw_extra_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw_extra_value(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return {_thaw_extra_value(v) for v in value}
    return copy.deepcopy(value)


class _StrictImmutableModel(BaseModel):
    """Frozen Pydantic v2 base whose ``model_copy(update=...)`` always re-validates."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    def model_copy(
        self,
        *,
        update: dict[str, Any] | None = None,
        deep: bool = False,
    ) -> Self:
        if not update:
            return super().model_copy(deep=deep)
        merged = super().model_dump(mode="python")
        if deep:
            merged = copy.deepcopy(merged)
        merged.update(update)
        return type(self).model_validate(merged)


class _StrictExtraImmutableModel(_StrictImmutableModel):
    """Frozen model with ``extra='allow'`` enforcing deep read-only ``model_extra`` views.

    Internally stores detached plain Python containers in ``__pydantic_extra__`` so
    Pydantic serialization (``model_dump`` / ``model_dump_json``) and ``copy.deepcopy``
    remain 100% compatible without storing unpicklable ``MappingProxyType`` objects.
    Public reads via ``node.model_extra`` or attribute access return recursive read-only
    views (``MappingProxyType``, ``tuple``, ``frozenset``, ``bytes``).
    """

    model_config = ConfigDict(frozen=True, extra="allow", hide_input_in_errors=True)

    def _detach_and_thaw_extras(self) -> None:
        extra = self.__pydantic_extra__
        if extra:
            object.__setattr__(
                self,
                "__pydantic_extra__",
                {k: _thaw_extra_value(v) for k, v in extra.items()},
            )

    @property
    def model_extra(self) -> MappingProxyType[str, Any] | None:  # type: ignore[override]
        extra = self.__pydantic_extra__
        if extra is None:
            return None
        return MappingProxyType({k: _freeze_extra_value(v) for k, v in extra.items()})

    def __getattr__(self, item: str) -> Any:
        extra = object.__getattribute__(self, "__pydantic_extra__")
        if extra is not None and item in extra:
            return _freeze_extra_value(extra[item])
        return super().__getattr__(item)

    def model_copy(
        self,
        *,
        update: dict[str, Any] | None = None,
        deep: bool = False,
    ) -> Self:
        if not update:
            # Always deep-copy to prevent shallow aliasing of __pydantic_extra__.
            return BaseModel.model_copy(self, deep=True)
        return super().model_copy(update=update, deep=deep)


# ---------------------------------------------------------------------------
# Sub-Models (all frozen + immutable containers)
# ---------------------------------------------------------------------------


class RelationRef(_StrictImmutableModel):
    """Authoritative out-edge persisted inside a MemoryNode's ``relations[]`` (§3.1)."""

    type: StrictRelationType
    target_id: UlidStr
    weight: StrictWeight = 1.0


class MemoryEdge(_StrictImmutableModel):
    """Strong edge record for derived SQLite ``memory_edges`` (§3.1 & §3.2)."""

    source_id: UlidStr
    target_id: UlidStr
    edge_type: StrictEdgeType
    weight: StrictWeight = 1.0
    derived: StrictBool = False

    @model_validator(mode="after")
    def _validate_edge_invariants(self) -> MemoryEdge:
        if self.source_id == self.target_id:
            raise ValueError("MemoryEdge cannot be a self-loop (source_id == target_id)")
        if self.edge_type == EdgeType.SUPERSEDED_BY and not self.derived:
            raise ValueError("SUPERSEDED_BY edges must have derived=True")
        return self


class Provenance(_StrictImmutableModel):
    """Structured evidence lineage attached to memory nodes (§3.1)."""

    source_type: TrimmedTokenStr
    source_id: TrimmedTokenStr
    locator: NonEmptyStr | None = None
    content_hash: Sha256HexStr | None = None
    captured_at: StrictUtcDatetime
    verified_by: TrimmedTokenStr | None = None


class ModalityAttachment(_StrictImmutableModel):
    """Multimodal asset envelope with integrity hash (§3.1 & Task 6.4 contract)."""

    modality: StrictModalityType
    uri: TrimmedTokenStr
    mime_type: MimeTypeStr
    sha256: Sha256HexStr
    size_bytes: StrictInt | None = Field(default=None, ge=0)
    encrypted: StrictBool = False


class ContextTrigger(_StrictImmutableModel):
    """Passive digest / future proactive trigger contract (§3.1 & Task 6.4)."""

    intents: Annotated[tuple[TrimmedTokenStr, ...], BeforeValidator(_require_strict_sequence)] = ()
    keywords: Annotated[tuple[TrimmedTokenStr, ...], BeforeValidator(_require_strict_sequence)] = ()
    priority: StrictInt = Field(default=0, ge=0, le=100)
    cooldown_sec: StrictInt = Field(default=0, ge=0)
    quiet_hours: Annotated[
        tuple[StrictStr, StrictStr] | None,
        BeforeValidator(_require_strict_quiet_hours),
    ] = None
    max_daily_fires: StrictInt | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _validate_trigger_invariants(self) -> ContextTrigger:
        if not self.intents and not self.keywords:
            raise ValueError("ContextTrigger requires at least one intent or keyword")
        return self


# ---------------------------------------------------------------------------
# Authoritative Core Models
# ---------------------------------------------------------------------------


class CapsuleMetadata(_StrictExtraImmutableModel):
    """Authoritative ``capsules/<capsule_id>/capsule.yaml`` contract (§1.3, §2.1, §2.2)."""

    capsule_id: CapsuleIdStr
    schema_version: SchemaVersionStr = CURRENT_SCHEMA_VERSION
    rigor_profile: StrictRigorProfile
    capsule_status: StrictCapsuleStatus = CapsuleStatus.ACTIVE
    frozen_at: StrictUtcDatetime | None = None
    created_at: StrictUtcDatetime

    @model_validator(mode="after")
    def _validate_capsule_invariants(self) -> CapsuleMetadata:
        if self.capsule_id == "core_self":
            raise ValueError("capsule_id 'core_self' is reserved for Core Self, not capsules/")
        if self.capsule_status == CapsuleStatus.FROZEN and self.frozen_at is None:
            raise ValueError("frozen_at is required when capsule_status == 'frozen'")
        if self.capsule_status != CapsuleStatus.FROZEN and self.frozen_at is not None:
            raise ValueError("frozen_at must be None unless capsule_status == 'frozen'")
        if self.frozen_at is not None and self.frozen_at < self.created_at:
            raise ValueError("frozen_at cannot be earlier than created_at")
        self._detach_and_thaw_extras()
        return self


class MemoryNode(_StrictExtraImmutableModel):
    """Authoritative immutable MemoryNode contract (``schema_version: "2.1.2"``).

    Preserves unknown extension fields (``extra="allow"``) for forward schema
    evolution (§3.1) with deep read-only ``model_extra``/attribute views and
    deep-copy isolation from caller-owned dicts.
    For ``privacy_level == "vault_secret"`` nodes, ``@model_serializer(mode="wrap")``,
    ``__iter__()``, ``repr()``, ``str()``, ``model_copy()``, and ``ValidationError``
    sanitization enforce the P-01 minimal-exposure closed plaintext whitelist across
    direct serialization, nested models, ``TypeAdapter``, ``dict()``, and error logs.
    """

    id: UlidStr
    schema_version: SchemaVersionStr = CURRENT_SCHEMA_VERSION
    capsule_id: CapsuleIdStr
    zone: StrictZone
    scope: StrictSpaceScope
    entity_ref: EntityRefStr | None = None

    title: NonEmptyStr
    content: NonEmptyStr

    binding_scope: StrictBindingScope = BindingScope.STANDALONE
    slot_key: TrimmedTokenStr | None = None
    context_id: TrimmedTokenStr | None = None

    initial_status: StrictInitialStatus = InitialStatus.ACTIVE
    supersedes: UlidStr | None = None
    reverted_from: UlidStr | None = None

    relations: Annotated[tuple[RelationRef, ...], BeforeValidator(_require_strict_sequence)] = ()
    immune: StrictBool = False
    trust_tier: StrictTrustTier = TrustTier.OBSERVED
    provenance: Provenance | None = None

    created_at: StrictUtcDatetime

    privacy_level: StrictPrivacyLevel = PrivacyLevel.PERSONAL
    public_alias: TrimmedTokenStr | None = None

    modalities: Annotated[
        tuple[ModalityAttachment, ...], BeforeValidator(_require_strict_sequence)
    ] = ()
    context_triggers: Annotated[
        tuple[ContextTrigger, ...], BeforeValidator(_require_strict_sequence)
    ] = ()

    def __init__(self, **data: Any) -> None:
        try:
            super().__init__(**data)
        except ValidationError as exc:
            if _is_secret_raw_input(data):
                raise sanitize_validation_error(exc) from None
            raise

    @classmethod
    def model_validate(cls, obj: Any, **kwargs: Any) -> MemoryNode:
        try:
            return super().model_validate(obj, **kwargs)
        except ValidationError as exc:
            if _is_secret_raw_input(obj):
                raise sanitize_validation_error(exc) from None
            raise

    @classmethod
    def model_validate_json(cls, json_data: str | bytes | bytearray, **kwargs: Any) -> MemoryNode:
        try:
            return super().model_validate_json(json_data, **kwargs)
        except ValidationError as exc:
            if _is_secret_raw_input(json_data):
                raise sanitize_validation_error(exc) from None
            raise

    @model_validator(mode="before")
    @classmethod
    def _apply_zone_and_privacy_defaults(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        payload = dict(data)
        if "immune" not in payload and "zone" in payload:
            raw_zone = payload["zone"]
            if isinstance(raw_zone, Zone):
                resolved_zone: Zone | None = raw_zone
            elif type(raw_zone) is str:
                try:
                    resolved_zone = Zone(raw_zone)
                except ValueError:
                    resolved_zone = None
            else:
                resolved_zone = None
            if resolved_zone is not None:
                payload["immune"] = resolved_zone in DEFAULT_IMMUNE_ZONES

        if "public_alias" not in payload or payload["public_alias"] is None:
            raw_privacy = payload.get("privacy_level", PrivacyLevel.PERSONAL)
            if raw_privacy is PrivacyLevel.VAULT_SECRET or (
                type(raw_privacy) is str and raw_privacy == PrivacyLevel.VAULT_SECRET.value
            ):
                payload["public_alias"] = DEFAULT_SECRET_PUBLIC_ALIAS
        return payload

    @model_validator(mode="after")
    def _validate_node_invariants(self) -> MemoryNode:
        # --- Table A: Space & Slot single-row structural invariants (§2.4) ---
        if self.scope == SpaceScope.CORE_SELF:
            if self.capsule_id != "core_self":
                raise ValueError("scope 'core_self' requires capsule_id == 'core_self'")
            if self.entity_ref is not None:
                raise ValueError("scope 'core_self' requires entity_ref to be None")
            if self.binding_scope == BindingScope.CONTEXT_OVERRIDE:
                raise ValueError("scope 'core_self' forbids binding_scope == 'context_override'")
            # Table B single-row Core Self rule (§2.4): active Core Self must be verified.
            if self.initial_status == InitialStatus.ACTIVE and self.trust_tier != TrustTier.VERIFIED:
                raise ValueError(
                    "Core Self nodes with initial_status='active' require trust_tier='verified'"
                )
        elif self.scope == SpaceScope.CAPSULE:
            if self.capsule_id == "core_self":
                raise ValueError("scope 'capsule' requires capsule_id != 'core_self'")
            if self.entity_ref is not None:
                raise ValueError("scope 'capsule' requires entity_ref to be None")
        elif self.scope == SpaceScope.ENTITY_SANDBOX:
            if self.capsule_id == "core_self":
                raise ValueError("scope 'entity_sandbox' requires capsule_id != 'core_self'")
            if self.entity_ref is None:
                raise ValueError("scope 'entity_sandbox' requires non-null entity_ref '<type>:<slug>'")

        # --- Slot binding invariants (Table A) ---
        if self.binding_scope == BindingScope.STANDALONE:
            if self.slot_key is not None or self.context_id is not None:
                raise ValueError("binding_scope 'standalone' requires slot_key=None and context_id=None")
        elif self.binding_scope == BindingScope.ENTITY_DEFAULT:
            if self.slot_key is None or self.context_id is not None:
                raise ValueError(
                    "binding_scope 'entity_default' requires non-null slot_key and context_id=None"
                )
        elif self.binding_scope == BindingScope.CONTEXT_OVERRIDE:
            if self.slot_key is None or self.context_id is None:
                raise ValueError(
                    "binding_scope 'context_override' requires both slot_key and context_id"
                )

        # --- Table B global forbidden combination (§2.4) ---
        if self.initial_status == InitialStatus.CANDIDATE and self.trust_tier == TrustTier.VERIFIED:
            raise ValueError("forbidden combination: initial_status='candidate' with trust_tier='verified'")

        # --- Immutable version chain & self-loop / duplicate edge guards (§2.3) ---
        if self.supersedes is not None and self.supersedes == self.id:
            raise ValueError("supersedes cannot reference self.id")
        if self.reverted_from is not None:
            if self.reverted_from == self.id:
                raise ValueError("reverted_from cannot reference self.id")
            if self.supersedes is None:
                raise ValueError("reverted_from requires supersedes to point to the superseded version")
            if self.reverted_from == self.supersedes:
                raise ValueError("reverted_from must differ from supersedes")

        seen_edges: set[tuple[RelationType, str]] = set()
        for rel in self.relations:
            if rel.target_id == self.id:
                raise ValueError("relations[] cannot contain a self-loop targeting self.id")
            edge_key = (rel.type, rel.target_id)
            if edge_key in seen_edges:
                raise ValueError("relations[] must not contain duplicate (type, target_id) entries")
            seen_edges.add(edge_key)

        # --- Privacy invariants for vault_secret (§4.2 P-01) ---
        if self.privacy_level == PrivacyLevel.VAULT_SECRET:
            if self.public_alias is None:
                object.__setattr__(self, "public_alias", DEFAULT_SECRET_PUBLIC_ALIAS)
            for attachment in self.modalities:
                if not attachment.encrypted:
                    raise ValueError(
                        "vault_secret modality attachments must have encrypted=True (§4.2 P-01)"
                    )

        # Detach and normalize unknown extension containers from caller-owned mutable objects.
        self._detach_and_thaw_extras()

        return self

    # --- Privacy-safe projection, serialization, iteration & copying (P-01) ---

    def to_locked_envelope_metadata(self) -> dict[str, Any]:
        """Return ONLY the P-01 closed minimal-exposure plaintext whitelist.

        Never includes title, content, zone, scope, entity_ref, slot_key,
        context_id, initial_status, supersedes, reverted_from, created_at,
        binding_scope, immune, trust_tier, provenance, relations, modalities,
        context_triggers, or unknown extension fields. ``capsule_id`` is included
        ONLY if it is a non-semantic opaque identifier.
        """
        envelope: dict[str, Any] = {
            "id": self.id,
            "schema_version": self.schema_version,
            "privacy_level": self.privacy_level.value,
            "public_alias": self.public_alias or DEFAULT_SECRET_PUBLIC_ALIAS,
        }
        if is_opaque_capsule_id(self.capsule_id):
            envelope["capsule_id"] = self.capsule_id
        return envelope

    @model_serializer(mode="wrap")
    def _serialize_with_secret_redaction(
        self,
        handler: SerializerFunctionWrapHandler,
        info: Any,
    ) -> Any:
        ctx = info.context if isinstance(info.context, dict) else {}
        if self.privacy_level == PrivacyLevel.VAULT_SECRET and not ctx.get(
            "allow_secret_plaintext", False
        ):
            return self.to_locked_envelope_metadata()
        return handler(self)

    def export_secret_payload(self, *, allow_secret_plaintext: bool = False) -> dict[str, Any]:
        """Explicit, auditable export of full JSON-ready payload for Phase 3 encryption.

        Calling this on a ``vault_secret`` node without ``allow_secret_plaintext=True``
        raises ``SecretExposureError``.
        """
        if self.privacy_level == PrivacyLevel.VAULT_SECRET and not allow_secret_plaintext:
            raise SecretExposureError(
                "Refusing plaintext export of vault_secret node without explicit "
                "allow_secret_plaintext=True opt-in."
            )
        return super().model_dump(mode="json", context={"allow_secret_plaintext": True})

    def model_dump(self, *args: Any, redact_secrets: bool = True, **kwargs: Any) -> dict[str, Any]:
        """Serialize model; ``vault_secret`` nodes default to P-01 redacted whitelist."""
        ctx = dict(kwargs.get("context") or {})
        if not redact_secrets:
            ctx["allow_secret_plaintext"] = True
        kwargs["context"] = ctx
        return super().model_dump(*args, **kwargs)

    def model_dump_json(self, *args: Any, redact_secrets: bool = True, **kwargs: Any) -> str:
        """Serialize model to JSON; ``vault_secret`` nodes default to P-01 redacted whitelist."""
        ctx = dict(kwargs.get("context") or {})
        if not redact_secrets:
            ctx["allow_secret_plaintext"] = True
        kwargs["context"] = ctx
        return super().model_dump_json(*args, **kwargs)

    def model_copy(
        self,
        *,
        update: dict[str, Any] | None = None,
        deep: bool = False,
    ) -> MemoryNode:
        if not update:
            # Always deep-copy to prevent shallow aliasing of __pydantic_extra__.
            return BaseModel.model_copy(self, deep=True)
        if self.privacy_level == PrivacyLevel.VAULT_SECRET and "privacy_level" in update:
            new_pl = update["privacy_level"]
            if new_pl != PrivacyLevel.VAULT_SECRET and new_pl != PrivacyLevel.VAULT_SECRET.value:
                raise SecretExposureError(
                    "Downgrading privacy_level from 'vault_secret' via model_copy is forbidden."
                )
        merged = super().model_dump(mode="python", context={"allow_secret_plaintext": True})
        if deep:
            merged = copy.deepcopy(merged)
        merged.update(update)
        return type(self).model_validate(merged)

    def __iter__(self):  # type: ignore[override]
        if self.privacy_level == PrivacyLevel.VAULT_SECRET:
            return iter(self.to_locked_envelope_metadata().items())
        return super().__iter__()

    def __repr__(self) -> str:
        if self.privacy_level == PrivacyLevel.VAULT_SECRET:
            alias = self.public_alias or DEFAULT_SECRET_PUBLIC_ALIAS
            return (
                f"MemoryNode(id={self.id!r}, schema_version={self.schema_version!r}, "
                f"privacy_level='vault_secret', public_alias={alias!r}, <REDACTED>)"
            )
        return super().__repr__()

    def __str__(self) -> str:
        if self.privacy_level == PrivacyLevel.VAULT_SECRET:
            return self.__repr__()
        return super().__str__()

    @classmethod
    def from_raw_dict(cls, raw: dict[str, Any]) -> MemoryNode:
        """Parse raw dict via forward ``schema_version`` migration chain, preserving unknown extras."""
        migrated = migrate_node_payload(raw)
        return cls.model_validate(migrated)


class StateEvent(_StrictImmutableModel):
    """Append-only state transition record in ``audit/state_events.jsonl`` (§2.3 & P-02)."""

    event_id: UlidStr
    schema_version: SchemaVersionStr = CURRENT_SCHEMA_VERSION
    event_type: StrictStateEventType
    target_node_id: UlidStr
    actor: TrimmedTokenStr
    created_at: StrictUtcDatetime
    prev_event_hash: Sha256HexStr | None = None
    expected_predecessor_id: UlidStr | None = None
    resolved_conflict_event_ids: Annotated[
        tuple[UlidStr, ...], BeforeValidator(_require_strict_sequence)
    ] = ()
    reason: NonEmptyStr | None = None

    @model_validator(mode="after")
    def _validate_state_event_invariants(self) -> StateEvent:
        if (
            self.expected_predecessor_id is not None
            and self.expected_predecessor_id == self.target_node_id
        ):
            raise ValueError("expected_predecessor_id cannot equal target_node_id")
        if len(set(self.resolved_conflict_event_ids)) != len(self.resolved_conflict_event_ids):
            raise ValueError("resolved_conflict_event_ids must not contain duplicates")
        if self.event_id in self.resolved_conflict_event_ids:
            raise ValueError("resolved_conflict_event_ids cannot reference self.event_id")
        if self.event_type == StateEventType.RESOLVE_CONFLICT:
            if not self.resolved_conflict_event_ids:
                raise ValueError(
                    "RESOLVE_CONFLICT events must cite at least one conflicted event_id"
                )
            if self.reason is None:
                raise ValueError("RESOLVE_CONFLICT events require a non-empty reason")
        else:
            if self.resolved_conflict_event_ids:
                raise ValueError(
                    "resolved_conflict_event_ids is only allowed for RESOLVE_CONFLICT events"
                )
        return self


class FeedbackEvent(_StrictImmutableModel):
    """Append-only access/adoption/negative feedback record in ``audit/feedback.jsonl`` (§1.3)."""

    event_id: UlidStr
    schema_version: SchemaVersionStr = CURRENT_SCHEMA_VERSION
    target_node_id: UlidStr
    feedback_type: StrictFeedbackType
    actor: TrimmedTokenStr
    created_at: StrictUtcDatetime
    query_ref: NonEmptyStr | None = None
    reason: NonEmptyStr | None = None


# ---------------------------------------------------------------------------
# Forward Schema Migration Entry Point (§3.1)
# ---------------------------------------------------------------------------


def migrate_node_payload(raw: dict[str, Any]) -> dict[str, Any]:
    """Forward-migrate a raw MemoryNode mapping to ``CURRENT_SCHEMA_VERSION`` (``"2.1.2"``).

    - Rejects non-dict payloads, malformed/leading-zero semver strings, and unsupported
      major/minor versions.
    - Deep-copies input to prevent caller-dict mutation aliasing.
    - Upgrades ``"2.1.0"`` -> ``"2.1.1"`` -> ``"2.1.2"`` step-by-step while rejecting
      conflicting legacy ``status`` / ``initial_status`` pairs and preserving unknown extras.
    - Tolerates future minor/patch ``2.1.x`` payloads without stripping unknown fields.
    """
    if not isinstance(raw, dict):
        raise SchemaMigrationError("raw node payload must be a dict")

    payload = copy.deepcopy(raw)
    raw_version = payload.get("schema_version")
    if type(raw_version) is not str or not _SEMVER_RE.fullmatch(raw_version):
        raise SchemaMigrationError("missing or malformed schema_version (expected strict 'X.Y.Z')")

    major, minor, patch = (int(part) for part in raw_version.split("."))
    if (major, minor) != (2, 1):
        raise SchemaMigrationError(
            f"unsupported schema_version {raw_version!r}; only 2.1.x forward chain is supported"
        )

    if raw_version == "2.1.0":
        # 2.1.0 -> 2.1.1: normalize legacy 'status' key to 'initial_status'; reject conflicts.
        if "status" in payload:
            legacy_status = payload.pop("status")
            if "initial_status" not in payload:
                payload["initial_status"] = legacy_status
            elif payload["initial_status"] != legacy_status:
                raise SchemaMigrationError(
                    "conflicting legacy 'status' and 'initial_status' in schema 2.1.0 payload"
                )
        payload["schema_version"] = "2.1.1"
        raw_version = "2.1.1"

    if raw_version == "2.1.1":
        # 2.1.1 -> 2.1.2: schema-compatible structural upgrade; keep all unknown extras intact.
        payload["schema_version"] = CURRENT_SCHEMA_VERSION
        return payload

    # Current (2.1.2) or forward-compatible 2.1.x (patch >= 2): tolerant pass-through.
    if patch >= 2:
        return payload

    raise SchemaMigrationError(f"unhandled schema_version: {raw_version!r}")


__all__ = [
    "CURRENT_SCHEMA_VERSION",
    "DEFAULT_IMMUNE_ZONES",
    "DEFAULT_SECRET_PUBLIC_ALIAS",
    "SUPPORTED_MIGRATION_SOURCES",
    "BindingScope",
    "CapsuleMetadata",
    "CapsuleStatus",
    "ContextTrigger",
    "EdgeType",
    "EffectiveStatus",
    "FeedbackEvent",
    "FeedbackType",
    "InitialStatus",
    "MemoryEdge",
    "MemoryNode",
    "ModalityAttachment",
    "ModalityType",
    "PrivacyLevel",
    "Provenance",
    "RelationRef",
    "RelationType",
    "RigorProfile",
    "SchemaMigrationError",
    "SecretExposureError",
    "SpaceScope",
    "StateEvent",
    "StateEventType",
    "TrustTier",
    "Zone",
    "generate_ulid",
    "is_opaque_capsule_id",
    "migrate_node_payload",
    "sanitize_validation_error",
]
