"""Python Native SDK (``MemoryOS``) for Synapse-Core v2.1.2 (Phase 4 / Task 4.4).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.3, §4.2 item 5) and
``DEVELOPMENT_ROADMAP.md`` Task 4.4:
- ``MemoryOS.open(vault_path, caller_token=...)`` authenticates strictly through
  ``CallerRegistry`` (loaded from ``vault.yaml`` token SHA-256 digests or injected
  server-side registry) and binds a module-private ``VerifiedCaller`` capability.
- Direct ``MemoryOS(...)`` instantiation, forged callers, and raw permission dicts
  are unconditionally rejected with ``CallerAuthError``.
- Honest同进程边界声明 (§4.2): Python SDK capability boundaries guard against
  accidental misuse inside the same OS user process, but cannot stop malicious
  same-process code from directly reading plaintext ``.md`` files on disk; untrusted
  agents MUST run across a process boundary (local REST API or MCP Server).
- Zero heavy web/ML top-level imports so CLI short commands stay zero-cold-load.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from synapse_core.config import DEFAULT_CODE_ROOT, SynapseConfig, VaultPathGuard
from synapse_core.doctor.health_check import DoctorReport, run_health_check
from synapse_core.kernel.feedback import FeedbackProcessor, FeedbackResult
from synapse_core.kernel.memory_kernel import MemoryKernel, RetainResult, SlotStateView
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    CapsuleStatus,
    FeedbackType,
    MemoryNode,
    PrivacyLevel,
    RigorProfile,
    SpaceScope,
)
from synapse_core.kernel.rigor import WriteSource
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerGuard,
    CallerPermissionError,
    CallerProfile,
    CallerRegistry,
    VerifiedCaller,
    privacy_rank,
)
from synapse_core.retrieval.digest_builder import ContextDigest, ContextDigestBuilder
from synapse_core.retrieval.hybrid_search import (
    HybridSearchEngine,
    HybridSearchResponse,
    ScoringConfig,
)
from synapse_core.storage.crypto import VaultCryptoSession, VaultKeyManager
from synapse_core.storage.repository import NodeNotFoundError
from synapse_core.storage.transactional_store import TransactionalStore

_SDK_OPEN_SENTINEL = object()
_FORBIDDEN_YAML_TOKEN_KEYS: frozenset[str] = frozenset(
    {"token", "raw_token", "bearer_token", "secret_token", "api_key", "password"}
)


@dataclass(frozen=True, slots=True)
class EntityInspectionView:
    """ACL-filtered view of an entity sandbox's active non-secret memories."""

    capsule_id: str
    entity_ref: str
    capsule_status: str
    entity_defaults: tuple[dict[str, Any], ...]
    context_overrides: tuple[dict[str, Any], ...]
    standalone_nodes: tuple[dict[str, Any], ...]


def _require_yaml_bool(raw: Mapping[str, Any], key: str, *, default: bool = False) -> bool:
    if key not in raw:
        return default
    val = raw[key]
    if not isinstance(val, bool):
        raise ValueError(f"vault.yaml field {key!r} must be a strict YAML boolean (got {type(val).__name__})")
    return val


def _parse_profile_entry(raw: Mapping[str, Any]) -> tuple[CallerProfile, str | None]:
    bad_keys = [k for k in raw if str(k).lower() in _FORBIDDEN_YAML_TOKEN_KEYS]
    if bad_keys:
        raise ValueError(
            f"vault.yaml must store token_sha256 digests only, never plaintext token fields ({bad_keys})."
        )
    profile_id = str(raw.get("profile_id") or "").strip()
    raw_caps = raw.get("allowed_capsules", [])
    if not isinstance(raw_caps, list) or not all(isinstance(c, str) and c.strip() for c in raw_caps):
        raise ValueError(f"Profile {profile_id!r} allowed_capsules must be a list of non-empty strings")
    raw_priv = str(raw.get("max_privacy_level", PrivacyLevel.PUBLIC.value))
    profile = CallerProfile(
        profile_id=profile_id,
        allowed_capsules=frozenset(raw_caps),
        max_privacy_level=PrivacyLevel(raw_priv),
        allow_write=_require_yaml_bool(raw, "allow_write", default=False),
        allow_frozen_read=_require_yaml_bool(raw, "allow_frozen_read", default=False),
        allow_secret_unlock=_require_yaml_bool(raw, "allow_secret_unlock", default=False),
        is_human=_require_yaml_bool(raw, "is_human", default=False),
    )
    digest = raw.get("token_sha256")
    if digest is not None and not isinstance(digest, str):
        raise ValueError(f"Profile {profile_id!r} token_sha256 must be a string")
    return profile, digest


def load_caller_registry_from_vault_yaml(vault_yaml_path: Path) -> CallerRegistry:
    """Load ``CallerProfile`` & SHA-256 token bindings strictly from ``vault.yaml``."""
    path = Path(vault_yaml_path)
    if path.is_symlink():
        raise ValueError(f"Refusing symlink vault.yaml: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"Caller configuration vault.yaml not found: {path}")

    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, Mapping):
        raise ValueError("vault.yaml must contain a YAML mapping")
    entries = loaded.get("caller_profiles")
    if not isinstance(entries, list) or not entries:
        raise ValueError("vault.yaml must define a non-empty 'caller_profiles' list")

    registry = CallerRegistry()
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise ValueError("Each caller_profiles entry in vault.yaml must be a mapping")
        profile, token_sha256 = _parse_profile_entry(entry)
        if token_sha256 is not None:
            registry.register_token_hash(token_sha256, profile)
        else:
            registry.register_profile(profile)
    return registry


def assert_caller_scope_request(
    caller: VerifiedCaller,
    *,
    capsule_ids: Collection[str] | None = None,
    include_frozen: bool = False,
) -> None:
    """Fail-closed pre-flight check rejecting explicit unauthorized capsule or frozen opt-ins."""
    prof = caller.profile
    if include_frozen and not prof.allow_frozen_read:
        raise CallerPermissionError(
            f"Caller {prof.profile_id!r} lacks allow_frozen_read privilege for include_frozen=True."
        )
    if capsule_ids is not None and "*" not in prof.allowed_capsules:
        denied = sorted(set(capsule_ids) - set(prof.allowed_capsules))
        if denied:
            raise CallerPermissionError(
                f"Caller {prof.profile_id!r} lacks read ACL for requested capsules: {denied}."
            )


class MemoryOS:
    """Capability-bound Python Native SDK for Synapse-Core v2.1.2.

    Must be opened exclusively via ``MemoryOS.open(vault_path, caller_token=...)``.
    """

    def __init__(
        self,
        *,
        config: SynapseConfig | None = None,
        store: TransactionalStore | None = None,
        caller: VerifiedCaller | None = None,
        caller_guard: CallerGuard | None = None,
        kernel: MemoryKernel | None = None,
        search_engine: HybridSearchEngine | None = None,
        digest_builder: ContextDigestBuilder | None = None,
        feedback_processor: FeedbackProcessor | None = None,
        _sdk_token: object = None,
    ) -> None:
        if _sdk_token is not _SDK_OPEN_SENTINEL:
            raise CallerAuthError(
                "MemoryOS cannot be instantiated directly; use MemoryOS.open(vault_path, caller_token=...)."
            )
        assert (
            config is not None
            and store is not None
            and caller is not None
            and caller_guard is not None
            and kernel is not None
            and search_engine is not None
            and digest_builder is not None
            and feedback_processor is not None
        )
        self._config = config
        self._store = store
        self._caller = caller_guard.assert_verified_caller(caller)
        self._guard = caller_guard
        self._kernel = kernel
        self._search = search_engine
        self._digest = digest_builder
        self._feedback = feedback_processor

    @classmethod
    def open(
        cls,
        vault_path: Path | str,
        *,
        caller_token: str,
        registry: CallerRegistry | None = None,
        code_root: Path | str = DEFAULT_CODE_ROOT,
        embedder: Any = None,
        vec_store: Any = None,
        scoring_config: ScoringConfig | None = None,
        key_manager: VaultKeyManager | None = None,
    ) -> MemoryOS:
        """Authenticate ``caller_token`` via ``CallerRegistry`` and open a capability-bound SDK."""
        if not isinstance(caller_token, str) or not caller_token.strip():
            raise CallerAuthError("MemoryOS.open requires a non-empty string caller_token.")

        cfg = SynapseConfig(vault_root=Path(vault_path), code_root=Path(code_root))
        reg = (
            registry
            if registry is not None
            else load_caller_registry_from_vault_yaml(cfg.vault_config_path)
        )
        verified = reg.authenticate(caller_token)
        store = TransactionalStore.open(config=cfg)
        guard = CallerGuard()
        kernel = MemoryKernel(
            store, caller_guard=guard, key_manager=key_manager, require_caller=True
        )
        search_engine = HybridSearchEngine(
            store,
            embedder=embedder,
            vec_store=vec_store,
            scoring_config=scoring_config,
            caller_guard=guard,
            require_caller=True,
        )
        digest_builder = ContextDigestBuilder(store, caller_guard=guard, require_caller=True)
        feedback_proc = FeedbackProcessor(store, caller_guard=guard, require_caller=True)
        return cls(
            config=cfg,
            store=store,
            caller=verified,
            caller_guard=guard,
            kernel=kernel,
            search_engine=search_engine,
            digest_builder=digest_builder,
            feedback_processor=feedback_proc,
            _sdk_token=_SDK_OPEN_SENTINEL,
        )

    @property
    def profile_id(self) -> str:
        return self._caller.profile.profile_id

    @property
    def vault_root(self) -> Path:
        return self._config.vault_root

    def _capsule_status(self, capsule_id: str) -> CapsuleStatus:
        if capsule_id == SpaceScope.CORE_SELF.value:
            return CapsuleStatus.ACTIVE
        row = self._store.repository.sqlite.get_capsule(capsule_id)
        return CapsuleStatus(str(row["capsule_status"])) if row is not None else CapsuleStatus.ACTIVE

    def register_capsule(
        self,
        capsule_id: str,
        *,
        rigor_profile: RigorProfile,
        created_at: str | None = None,
        idempotency_key: str | None = None,
    ) -> CapsuleMetadata:
        self._guard.assert_can_write(
            self._caller, capsule_id=capsule_id, privacy_level=PrivacyLevel.PUBLIC
        )
        return self._kernel.spaces.register_capsule(
            capsule_id,
            rigor_profile=rigor_profile,
            created_at=created_at,
            idempotency_key=idempotency_key,
        )

    def retain(
        self,
        node: MemoryNode,
        *,
        source: WriteSource | None = None,
        human_confirmed: bool = False,
        ambiguous_conflict: bool = False,
        reason: str | None = None,
        idempotency_key: str | None = None,
        crypto_session: VaultCryptoSession | None = None,
    ) -> RetainResult:
        """Persist a memory node strictly under the authenticated caller's capabilities."""
        eff_source = source or (
            WriteSource.HUMAN if self._caller.profile.is_human else WriteSource.AI_CONVERSATION
        )
        if not self._caller.profile.is_human and (human_confirmed or eff_source == WriteSource.HUMAN):
            raise CallerPermissionError(
                f"Caller {self.profile_id!r} is non-human (is_human=False) and cannot assert "
                "human_confirmed=True or WriteSource.HUMAN."
            )
        return self._kernel.retain(
            node,
            source=eff_source,
            human_confirmed=human_confirmed,
            ambiguous_conflict=ambiguous_conflict,
            reason=reason,
            idempotency_key=idempotency_key,
            caller=self._caller,
            crypto_session=crypto_session,
        )

    def recall(
        self,
        query: str,
        *,
        limit: int = 5,
        capsule_ids: Collection[str] | None = None,
        entity_ref: str | None = None,
        context_id: str | None = None,
        include_frozen: bool = False,
        cross_capsule_authorized: bool = False,
        now: datetime | str | None = None,
        simulated_offset_days: float = 0.0,
        exact_model_only: bool = False,
    ) -> HybridSearchResponse:
        assert_caller_scope_request(
            self._caller, capsule_ids=capsule_ids, include_frozen=include_frozen
        )
        return self._search.search(
            query,
            limit=limit,
            capsule_ids=capsule_ids,
            entity_ref=entity_ref,
            context_id=context_id,
            include_frozen=include_frozen,
            caller=self._caller,
            cross_capsule_authorized=cross_capsule_authorized,
            now=now,
            simulated_offset_days=simulated_offset_days,
            exact_model_only=exact_model_only,
        )

    def digest(
        self,
        *,
        max_tokens: int = 800,
        capsule_ids: Collection[str] | None = None,
        entity_ref: str | None = None,
        context_id: str | None = None,
        opening_text: str | None = None,
        intents: Collection[str] | None = None,
        keywords: Collection[str] | None = None,
        include_core_self: bool = True,
        include_frozen: bool = False,
        now: datetime | str | None = None,
        simulated_offset_days: float = 0.0,
    ) -> ContextDigest:
        assert_caller_scope_request(
            self._caller, capsule_ids=capsule_ids, include_frozen=include_frozen
        )
        return self._digest.build_digest(
            max_tokens=max_tokens,
            caller=self._caller,
            capsule_ids=capsule_ids,
            entity_ref=entity_ref,
            context_id=context_id,
            opening_text=opening_text,
            intents=intents,
            keywords=keywords,
            include_core_self=include_core_self,
            include_frozen=include_frozen,
            now=now,
            simulated_offset_days=simulated_offset_days,
        )

    def feedback(
        self,
        target_node_id: str,
        feedback_type: FeedbackType | str,
        *,
        query_ref: str | None = None,
        reason: str | None = None,
        created_at: str | None = None,
        idempotency_key: str | None = None,
        include_frozen: bool = False,
    ) -> FeedbackResult:
        return self._feedback.record_feedback(
            target_node_id,
            feedback_type,
            caller=self._caller,
            actor=self.profile_id,
            query_ref=query_ref,
            reason=reason,
            created_at=created_at,
            idempotency_key=idempotency_key,
            include_frozen=include_frozen,
        )

    def read_node(
        self,
        node_id: str,
        *,
        include_frozen: bool = False,
        crypto_session: VaultCryptoSession | None = None,
    ) -> dict[str, Any]:
        """Read a single node strictly enforcing privacy ceiling, capsule ACL, frozen & secret locks."""
        rec = self._store.get_node_record(node_id)
        if rec is None:
            raise NodeNotFoundError(f"Node {node_id!r} not found.")
        priv = PrivacyLevel(str(rec["privacy_level"]))
        if priv == PrivacyLevel.VAULT_SECRET:
            if (
                not self._caller.profile.allow_secret_unlock
                or privacy_rank(self._caller.profile.max_privacy_level) < privacy_rank(priv)
            ):
                raise CallerPermissionError(
                    f"Caller {self.profile_id!r} lacks secret unlock privilege."
                )
            if crypto_session is None:
                raise CallerPermissionError(
                    "vault_secret node is locked; an unlocked VaultCryptoSession is required."
                )
            decrypted = self._kernel.read_secret_node(
                node_id,
                caller=self._caller,
                crypto_session=crypto_session,
                include_frozen=include_frozen,
            )
            return decrypted.export_secret_payload(allow_secret_plaintext=True)

        cap_id = str(rec["capsule_id"])
        self._guard.assert_can_read(
            self._caller,
            capsule_id=cap_id,
            privacy_level=priv,
            capsule_status=self._capsule_status(cap_id),
            include_frozen=include_frozen,
        )
        return dict(rec)

    def get_slot_state(
        self,
        capsule_id: str,
        slot_key: str,
        *,
        entity_ref: str | None = None,
        context_id: str | None = None,
        include_frozen: bool = False,
    ) -> SlotStateView:
        return self._kernel.get_slot_state(
            capsule_id,
            slot_key,
            entity_ref=entity_ref,
            context_id=context_id,
            caller=self._caller,
            include_frozen=include_frozen,
        )

    def inspect_entity(
        self,
        capsule_id: str,
        entity_ref: str,
        *,
        include_frozen: bool = False,
    ) -> EntityInspectionView:
        """Inspect active non-secret memories bound to ``(capsule_id, entity_ref)`` under ACL."""
        cap_status = self._capsule_status(capsule_id)
        self._guard.assert_can_read(
            self._caller,
            capsule_id=capsule_id,
            privacy_level=PrivacyLevel.PUBLIC,
            capsule_status=cap_status,
            include_frozen=include_frozen,
        )
        max_rank = privacy_rank(self._caller.profile.max_privacy_level)
        with self._store.repository.sqlite.connect() as conn:
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM memory_nodes "
                    "WHERE capsule_id = ? AND entity_ref = ? "
                    "AND effective_status = 'active' AND privacy_level != 'vault_secret' "
                    "ORDER BY created_at ASC, id ASC",
                    (capsule_id, entity_ref),
                ).fetchall()
            ]
        visible = [
            r for r in rows if privacy_rank(PrivacyLevel(str(r["privacy_level"]))) <= max_rank
        ]
        defaults = tuple(r for r in visible if r["binding_scope"] == BindingScope.ENTITY_DEFAULT.value)
        overrides = tuple(r for r in visible if r["binding_scope"] == BindingScope.CONTEXT_OVERRIDE.value)
        standalone = tuple(r for r in visible if r["binding_scope"] == BindingScope.STANDALONE.value)
        return EntityInspectionView(
            capsule_id=capsule_id,
            entity_ref=entity_ref,
            capsule_status=cap_status.value,
            entity_defaults=defaults,
            context_overrides=overrides,
            standalone_nodes=standalone,
        )

    def doctor(
        self,
        *,
        max_inbox_items: int = 5,
        max_inbox_age_hours: float = 72.0,
    ) -> DoctorReport:
        """Run read-only 6-point Memory Doctor health check (requires vault-wide '*' ACL)."""
        if "*" not in self._caller.profile.allowed_capsules:
            raise CallerPermissionError(
                f"Caller {self.profile_id!r} lacks vault-wide ('*') ACL required for doctor."
            )
        VaultPathGuard.assert_code_vault_separated(self._config.code_root, self._config.vault_root)
        return run_health_check(
            self._config,
            max_inbox_items=max_inbox_items,
            max_inbox_age_hours=max_inbox_age_hours,
        )


__all__ = [
    "EntityInspectionView",
    "MemoryOS",
    "assert_caller_scope_request",
    "load_caller_registry_from_vault_yaml",
]
