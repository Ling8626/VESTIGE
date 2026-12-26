"""Standard MCP Server for Synapse-Core v2.1.2 (Phase 4 / Task 4.5).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.3, §4.2 item 5, §5.1 Eval-4b) and
``DEVELOPMENT_ROADMAP.md`` Task 4.5:
- Startup-bound ``--caller-profile`` authenticated strictly via ``CallerRegistry.bind_profile()``
  from authoritative ``vault.yaml`` (fail-closed on missing or unknown profile).
- Exposes 8 strict MCP tool primitives with ``additionalProperties: false`` and
  ZERO privilege or identity override parameters in any tool schema:
  ``memory_digest``, ``memory_retain``, ``memory_recall``, ``memory_feedback``,
  ``memory_inspect_entity``, ``memory_doctor``, ``memory_sleep_prepare``,
  ``memory_sleep_commit``.
- Runtime firewall recursively rejects injected privilege fields and unknown extra arguments,
  blocks ``vault_secret`` over MCP, enforces non-human anti-escalation, and sanitizes errors
  so raw tokens, secrets, or credentials are never echoed.
- Keep heavy ``mcp`` imports isolated inside this module so CLI short commands
  (``doctor`` / ``rebuild-index``) stay zero-cold-load.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp import types
from mcp.server import Server
from pydantic import ValidationError

from synapse_core.config import (
    DEFAULT_CODE_ROOT,
    DEFAULT_VAULT_ROOT,
    SynapseConfig,
    VaultPathGuard,
)
from synapse_core.consolidation.sleep_protocol import (
    SleepConsolidationError,
    SleepConsolidationProtocol,
    SleepProposal,
)
from synapse_core.doctor.health_check import run_health_check
from synapse_core.interfaces.sdk import (
    assert_caller_scope_request,
    load_caller_registry_from_vault_yaml,
)
from synapse_core.kernel.feedback import FeedbackError, FeedbackProcessor
from synapse_core.kernel.memory_kernel import MemoryKernel
from synapse_core.kernel.models import (
    CURRENT_SCHEMA_VERSION,
    BindingScope,
    CapsuleStatus,
    FeedbackType,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    SecretExposureError,
    SpaceScope,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.kernel.rigor import RigorPolicyError, WriteSource
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerGuard,
    CallerPermissionError,
    CallerRegistry,
    CredentialFirewallError,
    VerifiedCaller,
    privacy_rank,
)
from synapse_core.kernel.spaces import (
    CapsuleNotFoundError,
    CapsuleReadOnlyError,
    CoreSelfPromotionError,
    EntitySandboxBoundaryError,
)
from synapse_core.retrieval.digest_builder import ContextDigestBuilder
from synapse_core.retrieval.hybrid_search import HybridSearchEngine, ScoringConfig
from synapse_core.storage.journal import IdempotencyConflictError
from synapse_core.storage.repository import (
    InvalidStateTransitionError,
    NodeNotFoundError,
    VersionConflictError,
)
from synapse_core.storage.transactional_store import TransactionalStore

_MCP_OPEN_SENTINEL = object()

MCP_TOOL_NAMES: tuple[str, ...] = (
    "memory_digest",
    "memory_retain",
    "memory_recall",
    "memory_feedback",
    "memory_inspect_entity",
    "memory_doctor",
    "memory_sleep_prepare",
    "memory_sleep_commit",
)

FORBIDDEN_MCP_FIELDS: frozenset[str] = frozenset(
    {
        "caller",
        "verified_caller",
        "caller_profile",
        "caller_context",
        "caller_token",
        "profile",
        "profile_id",
        "allowed_capsules",
        "max_privacy_level",
        "allow_write",
        "allow_frozen_read",
        "allow_secret_unlock",
        "is_human",
        "human_confirmed",
        "actor",
        "crypto_session",
        "token",
        "authorization",
    }
)


class _ForbiddenMCPFieldError(PermissionError):
    """Raised when an MCP tool call attempts to inject privilege or identity override fields."""


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_read_tool_defs() -> dict[str, tuple[str, dict[str, Any]]]:
    """Return strict JSON Schemas for read/diagnostic MCP primitives (zero privilege params)."""
    str_list = {"type": "array", "items": {"type": "string", "minLength": 1}}
    return {
        "memory_digest": (
            "Build a token-budgeted session context digest with passive context triggers.",
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "max_tokens": {"type": "integer", "minimum": 1, "maximum": 32000},
                    "capsule_ids": str_list,
                    "entity_ref": {"type": "string", "minLength": 1},
                    "context_id": {"type": "string", "minLength": 1},
                    "opening_text": {"type": "string"},
                    "intents": str_list,
                    "keywords": str_list,
                    "include_core_self": {"type": "boolean"},
                    "include_frozen": {"type": "boolean"},
                },
                "required": [],
            },
        ),
        "memory_recall": (
            "Search memories via hybrid retrieval (FTS5 + vector + spreading activation + decay).",
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                    "capsule_ids": str_list,
                    "entity_ref": {"type": "string", "minLength": 1},
                    "context_id": {"type": "string", "minLength": 1},
                    "include_frozen": {"type": "boolean"},
                    "cross_capsule_authorized": {"type": "boolean"},
                    "exact_model_only": {"type": "boolean"},
                },
                "required": ["query"],
            },
        ),
        "memory_inspect_entity": (
            "Inspect active non-secret entity_default, context_override, and standalone memories.",
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "capsule_id": {"type": "string", "minLength": 1},
                    "entity_ref": {"type": "string", "minLength": 1},
                    "include_frozen": {"type": "boolean"},
                },
                "required": ["capsule_id", "entity_ref"],
            },
        ),
        "memory_doctor": (
            "Run read-only 6-point Memory Doctor health diagnostics (requires vault-wide '*' ACL).",
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "max_inbox_items": {"type": "integer", "minimum": 1, "maximum": 1000},
                    "max_inbox_age_hours": {"type": "number", "minimum": 0},
                },
                "required": [],
            },
        ),
    }


def _build_write_tool_defs() -> dict[str, tuple[str, dict[str, Any]]]:
    """Return strict JSON Schemas for write/feedback MCP primitives (zero privilege params)."""
    str_list = {"type": "array", "items": {"type": "string", "minLength": 1}}
    return {
        "memory_retain": (
            "Persist a new memory node through MemoryKernel governance and Credential Firewall.",
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "id": {"type": "string", "minLength": 26, "maxLength": 26},
                    "capsule_id": {"type": "string", "minLength": 1},
                    "zone": {"type": "string", "enum": [z.value for z in Zone]},
                    "scope": {"type": "string", "enum": [s.value for s in SpaceScope]},
                    "entity_ref": {"type": "string", "minLength": 1},
                    "binding_scope": {"type": "string", "enum": [b.value for b in BindingScope]},
                    "slot_key": {"type": "string", "minLength": 1},
                    "context_id": {"type": "string", "minLength": 1},
                    "title": {"type": "string", "minLength": 1},
                    "content": {"type": "string", "minLength": 1},
                    "privacy_level": {
                        "type": "string",
                        "enum": [PrivacyLevel.PUBLIC.value, PrivacyLevel.PERSONAL.value],
                    },
                    "initial_status": {"type": "string", "enum": [s.value for s in InitialStatus]},
                    "trust_tier": {"type": "string", "enum": [t.value for t in TrustTier]},
                    "supersedes": {"type": "string", "minLength": 26, "maxLength": 26},
                    "reverted_from": {"type": "string", "minLength": 26, "maxLength": 26},
                    "tags": str_list,
                    "relations": {"type": "array", "items": {"type": "object"}},
                    "context_triggers": {"type": "array", "items": {"type": "object"}},
                    "provenance": {"type": "object"},
                    "created_at": {"type": "string", "minLength": 1},
                    "source": {"type": "string", "enum": [w.value for w in WriteSource]},
                    "ambiguous_conflict": {"type": "boolean"},
                    "reason": {"type": "string"},
                    "idempotency_key": {"type": "string", "minLength": 1},
                },
                "required": ["capsule_id", "zone", "scope", "title", "content"],
            },
        ),
        "memory_feedback": (
            "Record access/adopt LTP reinforcement or immediate wrong stop-loss feedback.",
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "target_node_id": {"type": "string", "minLength": 1},
                    "feedback_type": {"type": "string", "enum": [f.value for f in FeedbackType]},
                    "query_ref": {"type": "string"},
                    "reason": {"type": "string"},
                    "created_at": {"type": "string"},
                    "idempotency_key": {"type": "string"},
                    "include_frozen": {"type": "boolean"},
                },
                "required": ["target_node_id", "feedback_type"],
            },
        ),
    }


def _build_sleep_tool_defs() -> dict[str, tuple[str, dict[str, Any]]]:
    """Return strict JSON Schemas for host-driven Sleep Consolidation MCP primitives."""
    str_list = {"type": "array", "items": {"type": "string", "minLength": 1}}
    return {
        "memory_sleep_prepare": (
            "Read-only scan returning unconsolidated active episodic/working clusters by (capsule, entity).",
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "capsule_ids": str_list,
                    "entity_ref": {"type": "string", "minLength": 1},
                    "min_cluster_size": {"type": "integer", "minimum": 1, "maximum": 100},
                    "max_clusters": {"type": "integer", "minimum": 1, "maximum": 100},
                    "max_nodes_per_cluster": {"type": "integer", "minimum": 1, "maximum": 100},
                },
                "required": [],
            },
        ),
        "memory_sleep_commit": (
            "Commit a host-distilled summary/procedural proposal with mandatory DERIVED_FROM edges.",
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "capsule_id": {"type": "string", "minLength": 1},
                    "zone": {"type": "string", "enum": [Zone.SUMMARY.value, Zone.PROCEDURAL.value]},
                    "title": {"type": "string", "minLength": 1},
                    "content": {"type": "string", "minLength": 1},
                    "source_node_ids": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"type": "string", "minLength": 1},
                    },
                    "entity_ref": {"type": "string", "minLength": 1},
                    "privacy_level": {
                        "type": "string",
                        "enum": [PrivacyLevel.PUBLIC.value, PrivacyLevel.PERSONAL.value],
                    },
                    "provenance": {"type": "object"},
                    "binding_scope": {"type": "string", "enum": [b.value for b in BindingScope]},
                    "slot_key": {"type": "string", "minLength": 1},
                    "context_id": {"type": "string", "minLength": 1},
                    "reason": {"type": "string"},
                    "idempotency_key": {"type": "string", "minLength": 1},
                },
                "required": ["capsule_id", "zone", "title", "content", "source_node_ids"],
            },
        ),
    }


_TOOL_DEFINITIONS: dict[str, tuple[str, dict[str, Any]]] = {
    **_build_read_tool_defs(),
    **_build_write_tool_defs(),
    **_build_sleep_tool_defs(),
}


def _has_forbidden_key(obj: Any) -> bool:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if str(k).strip().lower() in FORBIDDEN_MCP_FIELDS:
                return True
            if _has_forbidden_key(v):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if _has_forbidden_key(item):
                return True
    return False


def _validate_raw_args(tool_name: str, raw_args: Mapping[str, Any] | None) -> dict[str, Any]:
    if tool_name not in _TOOL_DEFINITIONS:
        raise ValueError(f"Unknown MCP tool: {tool_name!r}")
    if raw_args is None:
        return {}
    if not isinstance(raw_args, Mapping):
        raise ValueError("MCP tool arguments must be a JSON object.")
    if _has_forbidden_key(raw_args):
        raise _ForbiddenMCPFieldError("Privilege or identity override fields are forbidden in MCP calls.")
    allowed_keys = set(_TOOL_DEFINITIONS[tool_name][1]["properties"].keys())
    extra_keys = set(raw_args.keys()) - allowed_keys
    if extra_keys:
        raise ValueError("Unexpected extra MCP tool arguments rejected.")
    return dict(raw_args)


def _req_bool(args: Mapping[str, Any], key: str, *, default: bool = False) -> bool:
    if key not in args:
        return default
    val = args[key]
    if not isinstance(val, bool):
        raise ValueError(f"Field {key!r} must be a strict boolean.")
    return val


def _req_int(
    args: Mapping[str, Any],
    key: str,
    *,
    default: int,
    min_value: int,
    max_value: int,
) -> int:
    if key not in args:
        return default
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, int) or not (min_value <= val <= max_value):
        raise ValueError(f"Field {key!r} must be an integer in [{min_value}, {max_value}].")
    return val


def _req_nonneg_float(args: Mapping[str, Any], key: str, *, default: float) -> float:
    if key not in args:
        return default
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Field {key!r} must be a finite non-negative number.")
    fval = float(val)
    if not math.isfinite(fval) or fval < 0.0:
        raise ValueError(f"Field {key!r} must be a finite non-negative number.")
    return fval


def _opt_str(args: Mapping[str, Any], key: str) -> str | None:
    if key not in args or args[key] is None:
        return None
    val = args[key]
    if not isinstance(val, str):
        raise ValueError(f"Field {key!r} must be a string.")
    return val


def _req_nonempty_str(args: Mapping[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Field {key!r} must be a non-empty string.")
    return val


def _req_str_list(args: Mapping[str, Any], key: str) -> list[str] | None:
    if key not in args or args[key] is None:
        return None
    val = args[key]
    if not isinstance(val, list) or not all(isinstance(item, str) and item.strip() for item in val):
        raise ValueError(f"Field {key!r} must be a list of non-empty strings.")
    return list(val)


def _serialize_search_hit(hit: Any) -> dict[str, Any]:
    folded = (
        {
            "node_id": hit.folded_entity_default.node_id,
            "title": hit.folded_entity_default.title,
            "content": hit.folded_entity_default.content,
            "trust_tier": hit.folded_entity_default.trust_tier,
            "badges": list(hit.folded_entity_default.badges),
        }
        if hit.folded_entity_default is not None
        else None
    )
    return {
        "node_id": hit.node_id,
        "capsule_id": hit.capsule_id,
        "capsule_status": hit.capsule_status,
        "scope": hit.scope,
        "entity_ref": hit.entity_ref,
        "binding_scope": hit.binding_scope,
        "slot_key": hit.slot_key,
        "context_id": hit.context_id,
        "title": hit.title,
        "content": hit.content,
        "trust_tier": hit.trust_tier,
        "s_hyb": round(hit.s_hyb, 6),
        "badges": list(hit.badges),
        "folded_entity_default": folded,
    }


def _error_payload(exc: Exception) -> dict[str, Any]:
    if isinstance(exc, (_ForbiddenMCPFieldError, CallerPermissionError, CallerAuthError, SecretExposureError)):
        return {"ok": False, "error": "forbidden", "detail": "Access denied by security policy."}
    if isinstance(exc, (NodeNotFoundError, CapsuleNotFoundError)):
        return {"ok": False, "error": "not_found", "detail": "Requested resource not found."}
    if isinstance(exc, CredentialFirewallError):
        return {
            "ok": False,
            "error": "credential_firewall",
            "detail": "Plaintext credential blocked.",
            "rules": list(exc.matched_rules),
        }
    if isinstance(
        exc,
        (
            ValidationError,
            ValueError,
            RigorPolicyError,
            CoreSelfPromotionError,
            EntitySandboxBoundaryError,
            FeedbackError,
            SleepConsolidationError,
        ),
    ):
        return {"ok": False, "error": "bad_request", "detail": "Request validation or policy check failed."}
    if isinstance(
        exc,
        (CapsuleReadOnlyError, VersionConflictError, InvalidStateTransitionError, IdempotencyConflictError),
    ):
        return {"ok": False, "error": "conflict", "detail": "State transition or resource conflict."}
    return {"ok": False, "error": "internal_error", "detail": "Internal server error."}


class SynapseMCPService:
    """Startup-profile-bound MCP runtime service enforcing exact ACL parity with SDK/REST."""

    def __init__(
        self,
        *,
        config: SynapseConfig | None = None,
        store: TransactionalStore | None = None,
        caller: VerifiedCaller | None = None,
        guard: CallerGuard | None = None,
        kernel: MemoryKernel | None = None,
        search_engine: HybridSearchEngine | None = None,
        digest_builder: ContextDigestBuilder | None = None,
        feedback_processor: FeedbackProcessor | None = None,
        sleep_protocol: SleepConsolidationProtocol | None = None,
        _mcp_token: object = None,
    ) -> None:
        if _mcp_token is not _MCP_OPEN_SENTINEL:
            raise CallerAuthError(
                "SynapseMCPService cannot be instantiated directly; use SynapseMCPService.from_config()."
            )
        assert (
            config is not None
            and store is not None
            and caller is not None
            and guard is not None
            and kernel is not None
            and search_engine is not None
            and digest_builder is not None
            and feedback_processor is not None
            and sleep_protocol is not None
        )
        self._config = config
        self._store = store
        self._caller = guard.assert_verified_caller(caller)
        self._guard = guard
        self._kernel = kernel
        self._search = search_engine
        self._digest = digest_builder
        self._feedback = feedback_processor
        self._sleep = sleep_protocol

    @classmethod
    def from_config(
        cls,
        config: SynapseConfig,
        *,
        caller_profile: str,
        registry: CallerRegistry | None = None,
        embedder: Any = None,
        vec_store: Any = None,
        scoring_config: ScoringConfig | None = None,
    ) -> SynapseMCPService:
        """Bind a startup ``--caller-profile`` from ``vault.yaml`` and open service components."""
        if not isinstance(caller_profile, str) or not caller_profile.strip():
            raise CallerAuthError("MCP server requires a non-empty startup --caller-profile.")
        reg = (
            registry
            if registry is not None
            else load_caller_registry_from_vault_yaml(config.vault_config_path)
        )
        verified = reg.bind_profile(caller_profile.strip())
        store = TransactionalStore.open(config=config)
        guard = CallerGuard()
        kernel = MemoryKernel(store, caller_guard=guard, require_caller=True)
        eff_scoring = scoring_config or ScoringConfig(
            scoring_config_version="mcp-default-v1",
            dataset_version="1.0.0",
            model_gen_id=embedder.model_gen_id if embedder is not None else None,
            theta_hybrid=0.05,
        )
        search_engine = HybridSearchEngine(
            store,
            embedder=embedder,
            vec_store=vec_store,
            scoring_config=eff_scoring,
            caller_guard=guard,
            require_caller=True,
        )
        digest_builder = ContextDigestBuilder(store, caller_guard=guard, require_caller=True)
        feedback_proc = FeedbackProcessor(store, caller_guard=guard, require_caller=True)
        sleep_proto = SleepConsolidationProtocol(kernel, caller_guard=guard, require_caller=True)
        return cls(
            config=config,
            store=store,
            caller=verified,
            guard=guard,
            kernel=kernel,
            search_engine=search_engine,
            digest_builder=digest_builder,
            feedback_processor=feedback_proc,
            sleep_protocol=sleep_proto,
            _mcp_token=_MCP_OPEN_SENTINEL,
        )

    @property
    def profile_id(self) -> str:
        return self._caller.profile.profile_id

    def _capsule_status(self, capsule_id: str) -> CapsuleStatus:
        if capsule_id == SpaceScope.CORE_SELF.value:
            return CapsuleStatus.ACTIVE
        row = self._store.repository.sqlite.get_capsule(capsule_id)
        return CapsuleStatus(str(row["capsule_status"])) if row is not None else CapsuleStatus.ACTIVE

    def list_tools(self) -> list[types.Tool]:
        return [
            types.Tool(name=name, description=desc, input_schema=schema)
            for name in MCP_TOOL_NAMES
            for desc, schema in (_TOOL_DEFINITIONS[name],)
        ]

    def _tool_digest(self, args: Mapping[str, Any]) -> dict[str, Any]:
        inc_frozen = _req_bool(args, "include_frozen", default=False)
        cap_ids = _req_str_list(args, "capsule_ids")
        assert_caller_scope_request(self._caller, capsule_ids=cap_ids, include_frozen=inc_frozen)
        res = self._digest.build_digest(
            max_tokens=_req_int(args, "max_tokens", default=800, min_value=1, max_value=32000),
            caller=self._caller,
            capsule_ids=cap_ids,
            entity_ref=_opt_str(args, "entity_ref"),
            context_id=_opt_str(args, "context_id"),
            opening_text=_opt_str(args, "opening_text"),
            intents=_req_str_list(args, "intents"),
            keywords=_req_str_list(args, "keywords"),
            include_core_self=_req_bool(args, "include_core_self", default=True),
            include_frozen=inc_frozen,
        )
        return {
            "ok": True,
            "rendered_text": res.rendered_text,
            "max_tokens": res.max_tokens,
            "used_tokens": res.used_tokens,
            "truncated": res.truncated,
            "triggered_node_ids": list(res.triggered_node_ids),
            "items": [
                {
                    "node_id": it.node_id,
                    "capsule_id": it.capsule_id,
                    "title": it.title,
                    "content": it.content,
                    "trust_tier": it.trust_tier,
                    "badges": list(it.badges),
                }
                for it in res.items
            ],
        }

    def _tool_retain(self, args: Mapping[str, Any]) -> dict[str, Any]:
        if str(args.get("privacy_level") or "").strip().lower() == PrivacyLevel.VAULT_SECRET.value:
            raise CallerPermissionError("vault_secret writes are disabled over MCP.")
        raw_source = args.get("source")
        if raw_source is not None:
            eff_source = WriteSource(str(raw_source))
            if eff_source == WriteSource.HUMAN and not self._caller.profile.is_human:
                raise CallerPermissionError("Non-human callers cannot assert source='human'.")
        else:
            eff_source = (
                WriteSource.HUMAN if self._caller.profile.is_human else WriteSource.AI_CONVERSATION
            )
        node_payload = {
            k: v
            for k, v in args.items()
            if k not in ("source", "ambiguous_conflict", "reason", "idempotency_key")
        }
        node_payload.setdefault("id", generate_ulid())
        node_payload.setdefault("created_at", _utc_now_z())
        node = MemoryNode.model_validate(node_payload)
        result = self._kernel.retain(
            node,
            source=eff_source,
            human_confirmed=bool(self._caller.profile.is_human and eff_source == WriteSource.HUMAN),
            ambiguous_conflict=_req_bool(args, "ambiguous_conflict", default=False),
            reason=_opt_str(args, "reason"),
            idempotency_key=_opt_str(args, "idempotency_key"),
            caller=self._caller,
        )
        return {
            "ok": True,
            "action": result.action.value,
            "node_id": result.node.id,
            "capsule_id": result.node.capsule_id,
            "review_id": result.review_item.review_id if result.review_item else None,
        }

    def _tool_recall(self, args: Mapping[str, Any]) -> dict[str, Any]:
        query = args.get("query")
        if not isinstance(query, str):
            raise ValueError("Field 'query' must be a string.")
        inc_frozen = _req_bool(args, "include_frozen", default=False)
        cap_ids = _req_str_list(args, "capsule_ids")
        assert_caller_scope_request(self._caller, capsule_ids=cap_ids, include_frozen=inc_frozen)
        resp = self._search.search(
            query,
            limit=_req_int(args, "limit", default=5, min_value=1, max_value=100),
            capsule_ids=cap_ids,
            entity_ref=_opt_str(args, "entity_ref"),
            context_id=_opt_str(args, "context_id"),
            include_frozen=inc_frozen,
            caller=self._caller,
            cross_capsule_authorized=_req_bool(args, "cross_capsule_authorized", default=False),
            exact_model_only=_req_bool(args, "exact_model_only", default=False),
        )
        return {
            "ok": True,
            "results": [_serialize_search_hit(h) for h in resp.results],
            "total_eligible": resp.total_eligible,
            "filtered_below_theta": resp.filtered_below_theta,
        }

    def _tool_feedback(self, args: Mapping[str, Any]) -> dict[str, Any]:
        res = self._feedback.record_feedback(
            _req_nonempty_str(args, "target_node_id"),
            _req_nonempty_str(args, "feedback_type"),
            caller=self._caller,
            actor=self.profile_id,
            query_ref=_opt_str(args, "query_ref"),
            reason=_opt_str(args, "reason"),
            created_at=_opt_str(args, "created_at"),
            idempotency_key=_opt_str(args, "idempotency_key"),
            include_frozen=_req_bool(args, "include_frozen", default=False),
        )
        return {
            "ok": True,
            "target_node_id": res.target_node_id,
            "feedback_type": res.feedback_type.value,
            "ltp_count": res.ltp_count,
            "effective_status": res.effective_status,
            "stopped_from_recall": res.stopped_from_recall,
        }

    def _tool_inspect_entity(self, args: Mapping[str, Any]) -> dict[str, Any]:
        cap_id = _req_nonempty_str(args, "capsule_id")
        ent_ref = _req_nonempty_str(args, "entity_ref")
        inc_frozen = _req_bool(args, "include_frozen", default=False)
        cap_status = self._capsule_status(cap_id)
        self._guard.assert_can_read(
            self._caller,
            capsule_id=cap_id,
            privacy_level=PrivacyLevel.PUBLIC,
            capsule_status=cap_status,
            include_frozen=inc_frozen,
        )
        max_rank = privacy_rank(self._caller.profile.max_privacy_level)
        with self._store.repository.sqlite.connect() as conn:
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM memory_nodes WHERE capsule_id = ? AND entity_ref = ? "
                    "AND effective_status = 'active' AND privacy_level != 'vault_secret' "
                    "ORDER BY created_at ASC, id ASC",
                    (cap_id, ent_ref),
                ).fetchall()
            ]
        vis = [r for r in rows if privacy_rank(PrivacyLevel(str(r["privacy_level"]))) <= max_rank]
        return {
            "ok": True,
            "capsule_id": cap_id,
            "entity_ref": ent_ref,
            "capsule_status": cap_status.value,
            "entity_defaults": [r for r in vis if r["binding_scope"] == BindingScope.ENTITY_DEFAULT.value],
            "context_overrides": [r for r in vis if r["binding_scope"] == BindingScope.CONTEXT_OVERRIDE.value],
            "standalone_nodes": [r for r in vis if r["binding_scope"] == BindingScope.STANDALONE.value],
        }

    def _tool_doctor(self, args: Mapping[str, Any]) -> dict[str, Any]:
        if "*" not in self._caller.profile.allowed_capsules:
            raise CallerPermissionError("Vault-wide ('*') ACL required for memory_doctor.")
        VaultPathGuard.assert_code_vault_separated(self._config.code_root, self._config.vault_root)
        max_items = _req_int(args, "max_inbox_items", default=5, min_value=1, max_value=1000)
        max_age = _req_nonneg_float(args, "max_inbox_age_hours", default=72.0)
        report = run_health_check(
            self._config, max_inbox_items=max_items, max_inbox_age_hours=max_age
        )
        return {"ok": True, **report.to_dict()}

    def _tool_sleep_prepare(self, args: Mapping[str, Any]) -> dict[str, Any]:
        res = self._sleep.prepare(
            caller=self._caller,
            capsule_ids=_req_str_list(args, "capsule_ids"),
            entity_ref=_opt_str(args, "entity_ref"),
            min_cluster_size=_req_int(args, "min_cluster_size", default=1, min_value=1, max_value=100),
            max_clusters=_req_int(args, "max_clusters", default=20, min_value=1, max_value=100),
            max_nodes_per_cluster=_req_int(
                args, "max_nodes_per_cluster", default=20, min_value=1, max_value=100
            ),
        )
        return {"ok": True, **res.to_dict()}

    def _tool_sleep_commit(self, args: Mapping[str, Any]) -> dict[str, Any]:
        if str(args.get("privacy_level") or "").strip().lower() == PrivacyLevel.VAULT_SECRET.value:
            raise CallerPermissionError("vault_secret writes are disabled over MCP.")
        src_ids = _req_str_list(args, "source_node_ids")
        if not src_ids:
            raise SleepConsolidationError("Field 'source_node_ids' must be a non-empty list.")
        prov = args.get("provenance")
        if prov is not None and not isinstance(prov, Mapping):
            raise SleepConsolidationError("Field 'provenance' must be a JSON object.")
        proposal = SleepProposal(
            capsule_id=_req_nonempty_str(args, "capsule_id"),
            zone=_req_nonempty_str(args, "zone"),
            title=_req_nonempty_str(args, "title"),
            content=_req_nonempty_str(args, "content"),
            source_node_ids=src_ids,
            entity_ref=_opt_str(args, "entity_ref"),
            privacy_level=_opt_str(args, "privacy_level"),
            provenance=prov,
            binding_scope=_opt_str(args, "binding_scope") or BindingScope.STANDALONE,
            slot_key=_opt_str(args, "slot_key"),
            context_id=_opt_str(args, "context_id"),
            reason=_opt_str(args, "reason"),
            idempotency_key=_opt_str(args, "idempotency_key"),
        )
        res = self._sleep.commit(proposal, caller=self._caller)
        return {"ok": True, **res.to_dict()}

    def dispatch_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None,
    ) -> tuple[dict[str, Any], bool]:
        """Validate, authorize, and execute an MCP tool call; returns ``(payload, is_error)``."""
        try:
            clean_args = _validate_raw_args(name, arguments)
            handlers = {
                "memory_digest": self._tool_digest,
                "memory_retain": self._tool_retain,
                "memory_recall": self._tool_recall,
                "memory_feedback": self._tool_feedback,
                "memory_inspect_entity": self._tool_inspect_entity,
                "memory_doctor": self._tool_doctor,
                "memory_sleep_prepare": self._tool_sleep_prepare,
                "memory_sleep_commit": self._tool_sleep_commit,
            }
            return handlers[name](clean_args), False
        except Exception as exc:
            return _error_payload(exc), True


def create_mcp_server(
    config: SynapseConfig,
    *,
    caller_profile: str,
    registry: CallerRegistry | None = None,
    embedder: Any = None,
    vec_store: Any = None,
    scoring_config: ScoringConfig | None = None,
) -> Server:
    """Create a standard MCP ``Server`` permanently bound to ``caller_profile``."""
    service = SynapseMCPService.from_config(
        config,
        caller_profile=caller_profile,
        registry=registry,
        embedder=embedder,
        vec_store=vec_store,
        scoring_config=scoring_config,
    )

    async def _on_list_tools(
        _ctx: Any, _params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=service.list_tools())

    async def _on_call_tool(
        _ctx: Any, params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        payload, is_err = service.dispatch_tool(params.name, params.arguments)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(payload, ensure_ascii=False))],
            is_error=is_err,
        )

    return Server(
        name="synapse-core",
        version=CURRENT_SCHEMA_VERSION,
        on_list_tools=_on_list_tools,
        on_call_tool=_on_call_tool,
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="synapse-mcp",
        description="Synapse-Core v2.1.2 Standard MCP Server (startup-bound Caller Profile).",
    )
    parser.add_argument(
        "--caller-profile",
        required=True,
        help="Authoritative caller_profile ID defined in vault.yaml (bound at process startup).",
    )
    parser.add_argument(
        "--vault",
        type=Path,
        default=DEFAULT_VAULT_ROOT,
        help="Path to the target Memory-Vault directory.",
    )
    parser.add_argument(
        "--code-root",
        type=Path,
        default=DEFAULT_CODE_ROOT,
        help="Path to Synapse-Core code root (enforces code/vault separation).",
    )
    return parser


def run_stdio_server(server: Server) -> None:
    """Serve ``server`` over standard MCP stdio transport."""
    import anyio
    from mcp.server.stdio import stdio_server

    async def _serve() -> None:
        async with stdio_server() as (read_stream, write_stream):
            init_opts = server.create_initialization_options()
            await server.run(read_stream, write_stream, init_opts)

    anyio.run(_serve)


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = SynapseConfig(vault_root=args.vault, code_root=args.code_root)
    server = create_mcp_server(cfg, caller_profile=args.caller_profile)
    run_stdio_server(server)
    return 0


__all__ = [
    "FORBIDDEN_MCP_FIELDS",
    "MCP_TOOL_NAMES",
    "SynapseMCPService",
    "build_arg_parser",
    "create_mcp_server",
    "main",
    "run_stdio_server",
]

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
