"""Local-only secure REST API for Synapse-Core v2.1.2 (Phase 4 / Task 4.4).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§4.2 item 5) and
``DEVELOPMENT_ROADMAP.md`` Task 4.4:
- Strictly enforces loopback-only binding (``127.0.0.1`` ONLY; rejects ``0.0.0.0`` / ``::`` / LAN).
- Mandatory ``Host`` header whitelist (``127.0.0.1[:port]``, ``localhost[:port]``) blocking
  DNS Rebinding attacks with ``403 Forbidden``.
- Zero wildcard CORS: refuses ``"*"`` at startup, rejects untrusted ``Origin`` with ``403``,
  and never emits ``Access-Control-Allow-Origin: *``.
- Mandatory ``Authorization: Bearer <token>`` server-side authentication on 100% of routes
  (zero bare routes), issuing unforgeable ``VerifiedCaller`` and never echoing raw tokens.
- Recursive request-body & query-param privilege-field firewall rejecting forged permission
  or identity override fields with ``403 Forbidden``.
- Disables ``vault_secret`` plaintext access over HTTP (``403``) and sanitizes all errors.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Mapping
from datetime import datetime, timezone
from typing import Any

from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from synapse_core.config import SynapseConfig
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
    MemoryNode,
    PrivacyLevel,
    SecretExposureError,
    SpaceScope,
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

ALLOWED_BIND_HOSTS: frozenset[str] = frozenset({"127.0.0.1"})
DEFAULT_ALLOWED_HOST_NAMES: frozenset[str] = frozenset({"127.0.0.1", "localhost"})
MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB

FORBIDDEN_PRIVILEGE_FIELDS: frozenset[str] = frozenset(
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
    }
)

_HOST_HEADER_RE = re.compile(r"\A([a-z0-9.-]+)(?::(\d{1,5}))?\Z")
_LOOPBACK_ORIGIN_RE = re.compile(r"\Ahttps?://(127\.0\.0\.1|localhost)(?::(\d{1,5}))?\Z")


class _ForbiddenFieldError(PermissionError):
    """Raised when a client attempts to inject privilege or identity override fields."""


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_bind_host(host: str) -> str:
    """Enforce loopback-only ``127.0.0.1`` bind host (rejects ``0.0.0.0``, ``::``, LAN, etc.)."""
    if not isinstance(host, str) or host not in ALLOWED_BIND_HOSTS:
        raise ValueError(
            f"Synapse-Core REST API is strictly restricted to bind host '127.0.0.1' (got {host!r})."
        )
    return host


def _validate_allowed_origins(allowed_origins: Collection[str] | None) -> frozenset[str]:
    if not allowed_origins:
        return frozenset()
    validated: set[str] = set()
    for raw in allowed_origins:
        origin = str(raw).strip()
        if origin == "*" or "*" in origin:
            raise ValueError("Wildcard CORS '*' is strictly forbidden in Synapse-Core REST API.")
        m = _LOOPBACK_ORIGIN_RE.fullmatch(origin)
        if not m:
            raise ValueError(f"Only explicit loopback origins are permitted in CORS (got {origin!r}).")
        if m.group(2) is not None and not (1 <= int(m.group(2)) <= 65535):
            raise ValueError(f"Invalid origin port in {origin!r}.")
        validated.add(origin)
    return frozenset(validated)


def _is_valid_host_header(raw_host: str, allowed_host_names: frozenset[str]) -> bool:
    candidate = raw_host.strip().lower()
    m = _HOST_HEADER_RE.fullmatch(candidate)
    if not m:
        return False
    hostname, port_str = m.group(1), m.group(2)
    if hostname not in allowed_host_names:
        return False
    if port_str is not None:
        port = int(port_str)
        if not (1 <= port <= 65535):
            return False
    return True


def _has_forbidden_key(obj: Any) -> bool:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if str(k).strip().lower() in FORBIDDEN_PRIVILEGE_FIELDS:
                return True
            if _has_forbidden_key(v):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if _has_forbidden_key(item):
                return True
    return False


def _require_body_bool(body: Mapping[str, Any], key: str, *, default: bool = False) -> bool:
    if key not in body:
        return default
    val = body[key]
    if not isinstance(val, bool):
        raise ValueError(f"Field {key!r} must be a strict JSON boolean.")
    return val


def _require_body_int(body: Mapping[str, Any], key: str, *, default: int) -> int:
    if key not in body:
        return default
    val = body[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Field {key!r} must be a strict JSON integer.")
    return val


def _require_body_str_list(body: Mapping[str, Any], key: str) -> list[str] | None:
    if key not in body or body[key] is None:
        return None
    val = body[key]
    if not isinstance(val, list) or not all(isinstance(item, str) and item.strip() for item in val):
        raise ValueError(f"Field {key!r} must be a JSON array of non-empty strings.")
    return list(val)


def _parse_bool_query(value: str | None, *, default: bool = False) -> bool:
    if value is None:
        return default
    low = value.strip().lower()
    if low in ("true", "1", "yes"):
        return True
    if low in ("false", "0", "no"):
        return False
    raise ValueError("Boolean query parameter must be true or false.")


def _extract_bearer_token(auth_header: str | None) -> str:
    if not auth_header or not auth_header.startswith("Bearer "):
        raise CallerAuthError("Missing or malformed Bearer Authorization header.")
    token = auth_header[7:]
    if not token or token != token.strip() or any(ord(c) < 32 or c.isspace() for c in token):
        raise CallerAuthError("Invalid Bearer token format.")
    return token


class _LocalSecurityMiddleware:
    """ASGI guard enforcing Host whitelist, zero-wildcard CORS, query firewall & Bearer auth."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        registry: CallerRegistry,
        allowed_host_names: frozenset[str],
        allowed_origins: frozenset[str],
    ) -> None:
        self._app = app
        self._registry = registry
        self._allowed_hosts = allowed_host_names
        self._allowed_origins = allowed_origins

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        raw_headers = scope.get("headers") or []
        hosts = [v.decode("latin-1") for k, v in raw_headers if k.lower() == b"host"]
        if len(hosts) != 1 or not _is_valid_host_header(hosts[0], self._allowed_hosts):
            resp = JSONResponse({"error": "forbidden_host", "detail": "Disallowed Host header."}, status_code=403)
            await resp(scope, receive, send)
            return

        origins = [v.decode("latin-1").strip() for k, v in raw_headers if k.lower() == b"origin"]
        matched_origin: str | None = None
        if origins:
            if len(origins) != 1 or origins[0] not in self._allowed_origins:
                resp = JSONResponse({"error": "forbidden_origin", "detail": "Origin not allowed."}, status_code=403)
                await resp(scope, receive, send)
                return
            matched_origin = origins[0]

        method = str(scope.get("method") or "GET").upper()
        req_hdr_names = {k.lower() for k, _v in raw_headers}
        if method == "OPTIONS" and matched_origin is not None and b"access-control-request-method" in req_hdr_names:
            resp = Response(
                status_code=204,
                headers={
                    "Access-Control-Allow-Origin": matched_origin,
                    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                    "Access-Control-Allow-Headers": "Authorization, Content-Type",
                    "Vary": "Origin",
                    "X-Content-Type-Options": "nosniff",
                    "Cache-Control": "no-store",
                },
            )
            await resp(scope, receive, send)
            return

        request = Request(scope, receive=receive)
        if any(k.strip().lower() in FORBIDDEN_PRIVILEGE_FIELDS for k in request.query_params.keys()):
            resp = JSONResponse(
                {"error": "forbidden_privilege_field", "detail": "Privilege fields are forbidden in query params."},
                status_code=403,
            )
            await resp(scope, receive, send)
            return

        try:
            raw_token = _extract_bearer_token(request.headers.get("authorization"))
            verified = self._registry.authenticate(raw_token)
        except CallerAuthError:
            resp = JSONResponse(
                {"error": "unauthorized", "detail": "Valid Bearer token required."},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
            )
            await resp(scope, receive, send)
            return

        scope.setdefault("state", {})["verified_caller"] = verified

        async def _send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                hdrs = list(message.get("headers") or [])
                hdrs.append((b"x-content-type-options", b"nosniff"))
                hdrs.append((b"cache-control", b"no-store"))
                if matched_origin is not None:
                    hdrs.append((b"access-control-allow-origin", matched_origin.encode("latin-1")))
                    hdrs.append((b"vary", b"Origin"))
                message["headers"] = hdrs
            await send(message)

        await self._app(scope, receive, _send_with_headers)


async def _read_clean_json_body(request: Request) -> dict[str, Any]:
    raw = await request.body()
    if len(raw) > MAX_REQUEST_BODY_BYTES:
        raise ValueError("Request body exceeds maximum allowed size.")
    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Request body must be valid UTF-8 JSON.") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Request body must be a JSON object.")
    if _has_forbidden_key(parsed):
        raise _ForbiddenFieldError("Privilege or identity override fields are forbidden in API requests.")
    return parsed


def _error_response(exc: Exception) -> JSONResponse:
    if isinstance(exc, CallerAuthError):
        return JSONResponse({"error": "unauthorized", "detail": "Authentication failed."}, status_code=401)
    if isinstance(exc, (_ForbiddenFieldError, CallerPermissionError, SecretExposureError)):
        return JSONResponse({"error": "forbidden", "detail": "Access denied by security policy."}, status_code=403)
    if isinstance(exc, (NodeNotFoundError, CapsuleNotFoundError)):
        return JSONResponse({"error": "not_found", "detail": "Requested resource not found."}, status_code=404)
    if isinstance(exc, CredentialFirewallError):
        return JSONResponse(
            {"error": "credential_firewall", "detail": "Plaintext credential blocked.", "rules": list(exc.matched_rules)},
            status_code=400,
        )
    if isinstance(
        exc,
        (ValidationError, ValueError, RigorPolicyError, CoreSelfPromotionError, EntitySandboxBoundaryError, FeedbackError),
    ):
        return JSONResponse({"error": "bad_request", "detail": "Request validation or policy check failed."}, status_code=400)
    if isinstance(
        exc,
        (CapsuleReadOnlyError, VersionConflictError, InvalidStateTransitionError, IdempotencyConflictError),
    ):
        return JSONResponse({"error": "conflict", "detail": "State transition or resource conflict."}, status_code=409)
    return JSONResponse({"error": "internal_error", "detail": "Internal server error."}, status_code=500)


class _RestServiceContext:
    """Server-side runtime state shared by all authenticated REST routes."""

    def __init__(
        self,
        config: SynapseConfig,
        *,
        embedder: Any = None,
        vec_store: Any = None,
        scoring_config: ScoringConfig | None = None,
    ) -> None:
        self.config = config
        self.store = TransactionalStore.open(config=config)
        self.guard = CallerGuard()
        self.kernel = MemoryKernel(self.store, caller_guard=self.guard, require_caller=True)
        self.search = HybridSearchEngine(
            self.store,
            embedder=embedder,
            vec_store=vec_store,
            scoring_config=scoring_config
            or ScoringConfig(
                scoring_config_version="rest-default-v1",
                dataset_version="1.0.0",
                model_gen_id=embedder.model_gen_id if embedder is not None else None,
                theta_hybrid=0.05,
            ),
            caller_guard=self.guard,
            require_caller=True,
        )
        self.digest = ContextDigestBuilder(self.store, caller_guard=self.guard, require_caller=True)
        self.feedback = FeedbackProcessor(self.store, caller_guard=self.guard, require_caller=True)

    def capsule_status(self, capsule_id: str) -> CapsuleStatus:
        if capsule_id == SpaceScope.CORE_SELF.value:
            return CapsuleStatus.ACTIVE
        row = self.store.repository.sqlite.get_capsule(capsule_id)
        return CapsuleStatus(str(row["capsule_status"])) if row is not None else CapsuleStatus.ACTIVE


    def _verified_caller(self, request: Request) -> VerifiedCaller:
        return self.guard.assert_verified_caller(request.state.verified_caller)

    async def ep_health(self, request: Request) -> JSONResponse:
        verified = self._verified_caller(request)
        return JSONResponse(
            {"status": "ok", "schema_version": CURRENT_SCHEMA_VERSION, "profile_id": verified.profile.profile_id}
        )

    async def ep_doctor(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified_caller(request)
            if "*" not in verified.profile.allowed_capsules:
                raise CallerPermissionError("Vault-wide ('*') ACL required for doctor endpoint.")
            max_items = int(request.query_params.get("max_inbox_items", "5"))
            max_age = float(request.query_params.get("max_inbox_age_hours", "72.0"))
            report = run_health_check(self.config, max_inbox_items=max_items, max_inbox_age_hours=max_age)
            return JSONResponse(report.to_dict())
        except Exception as exc:
            return _error_response(exc)

    async def ep_read_node(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified_caller(request)
            node_id = str(request.path_params["node_id"])
            inc_frozen = _parse_bool_query(request.query_params.get("include_frozen"), default=False)
            rec = self.store.get_node_record(node_id)
            if rec is None:
                raise NodeNotFoundError(f"Node {node_id!r} not found.")
            priv = PrivacyLevel(str(rec["privacy_level"]))
            if priv == PrivacyLevel.VAULT_SECRET:
                raise CallerPermissionError("vault_secret access is disabled over HTTP.")
            cap_id = str(rec["capsule_id"])
            self.guard.assert_can_read(
                verified,
                capsule_id=cap_id,
                privacy_level=priv,
                capsule_status=self.capsule_status(cap_id),
                include_frozen=inc_frozen,
            )
            return JSONResponse({"node": dict(rec)})
        except Exception as exc:
            return _error_response(exc)

    async def ep_inspect_entity(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified_caller(request)
            cap_id = str(request.path_params["capsule_id"])
            ent_ref = str(request.path_params["entity_ref"])
            inc_frozen = _parse_bool_query(request.query_params.get("include_frozen"), default=False)
            cap_status = self.capsule_status(cap_id)
            self.guard.assert_can_read(
                verified,
                capsule_id=cap_id,
                privacy_level=PrivacyLevel.PUBLIC,
                capsule_status=cap_status,
                include_frozen=inc_frozen,
            )
            max_rank = privacy_rank(verified.profile.max_privacy_level)
            with self.store.repository.sqlite.connect() as conn:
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
            return JSONResponse(
                {
                    "capsule_id": cap_id,
                    "entity_ref": ent_ref,
                    "capsule_status": cap_status.value,
                    "entity_defaults": [r for r in vis if r["binding_scope"] == BindingScope.ENTITY_DEFAULT.value],
                    "context_overrides": [r for r in vis if r["binding_scope"] == BindingScope.CONTEXT_OVERRIDE.value],
                    "standalone_nodes": [r for r in vis if r["binding_scope"] == BindingScope.STANDALONE.value],
                }
            )
        except Exception as exc:
            return _error_response(exc)

    async def ep_digest(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified_caller(request)
            body = await _read_clean_json_body(request)
            inc_frozen = _require_body_bool(body, "include_frozen", default=False)
            cap_ids = _require_body_str_list(body, "capsule_ids")
            assert_caller_scope_request(verified, capsule_ids=cap_ids, include_frozen=inc_frozen)
            res = self.digest.build_digest(
                max_tokens=_require_body_int(body, "max_tokens", default=800),
                caller=verified,
                capsule_ids=cap_ids,
                entity_ref=body.get("entity_ref"),
                context_id=body.get("context_id"),
                opening_text=body.get("opening_text"),
                intents=_require_body_str_list(body, "intents"),
                keywords=_require_body_str_list(body, "keywords"),
                include_core_self=_require_body_bool(body, "include_core_self", default=True),
                include_frozen=inc_frozen,
            )
            return JSONResponse(
                {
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
            )
        except Exception as exc:
            return _error_response(exc)

    async def ep_recall(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified_caller(request)
            body = await _read_clean_json_body(request)
            inc_frozen = _require_body_bool(body, "include_frozen", default=False)
            cap_ids = _require_body_str_list(body, "capsule_ids")
            assert_caller_scope_request(verified, capsule_ids=cap_ids, include_frozen=inc_frozen)
            resp = self.search.search(
                str(body.get("query") or ""),
                limit=_require_body_int(body, "limit", default=5),
                capsule_ids=cap_ids,
                entity_ref=body.get("entity_ref"),
                context_id=body.get("context_id"),
                include_frozen=inc_frozen,
                caller=verified,
                cross_capsule_authorized=_require_body_bool(body, "cross_capsule_authorized", default=False),
                exact_model_only=_require_body_bool(body, "exact_model_only", default=False),
            )
            return JSONResponse(
                {
                    "results": [_serialize_search_hit(h) for h in resp.results],
                    "total_eligible": resp.total_eligible,
                    "filtered_below_theta": resp.filtered_below_theta,
                }
            )
        except Exception as exc:
            return _error_response(exc)

    async def ep_retain(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified_caller(request)
            body = await _read_clean_json_body(request)
            if str(body.get("privacy_level") or "").strip().lower() == PrivacyLevel.VAULT_SECRET.value:
                raise CallerPermissionError("vault_secret writes require a local unlocked VaultCryptoSession.")
            raw_source = body.get("source")
            if raw_source is not None:
                eff_source = WriteSource(str(raw_source))
                if eff_source == WriteSource.HUMAN and not verified.profile.is_human:
                    raise CallerPermissionError("Non-human callers cannot assert source='human'.")
            else:
                eff_source = WriteSource.HUMAN if verified.profile.is_human else WriteSource.AI_CONVERSATION

            node_payload = {
                k: v
                for k, v in body.items()
                if k not in ("source", "ambiguous_conflict", "reason", "idempotency_key")
            }
            node_payload.setdefault("id", generate_ulid())
            node_payload.setdefault("created_at", _utc_now_z())
            node = MemoryNode.model_validate(node_payload)
            result = self.kernel.retain(
                node,
                source=eff_source,
                human_confirmed=verified.profile.is_human,
                ambiguous_conflict=_require_body_bool(body, "ambiguous_conflict", default=False),
                reason=body.get("reason"),
                idempotency_key=body.get("idempotency_key"),
                caller=verified,
            )
            return JSONResponse(
                {
                    "action": result.action.value,
                    "node_id": result.node.id,
                    "capsule_id": result.node.capsule_id,
                    "review_id": result.review_item.review_id if result.review_item else None,
                },
                status_code=201,
            )
        except Exception as exc:
            return _error_response(exc)

    async def ep_feedback(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified_caller(request)
            body = await _read_clean_json_body(request)
            res = self.feedback.record_feedback(
                str(body.get("target_node_id") or ""),
                str(body.get("feedback_type") or ""),
                caller=verified,
                actor=verified.profile.profile_id,
                query_ref=body.get("query_ref"),
                reason=body.get("reason"),
                created_at=body.get("created_at"),
                idempotency_key=body.get("idempotency_key"),
                include_frozen=_require_body_bool(body, "include_frozen", default=False),
            )
            return JSONResponse(
                {
                    "target_node_id": res.target_node_id,
                    "feedback_type": res.feedback_type.value,
                    "ltp_count": res.ltp_count,
                    "effective_status": res.effective_status,
                    "stopped_from_recall": res.stopped_from_recall,
                }
            )
        except Exception as exc:
            return _error_response(exc)

    def routes(self) -> list[Route]:
        return [
            Route("/v1/health", self.ep_health, methods=["GET"]),
            Route("/v1/doctor", self.ep_doctor, methods=["GET"]),
            Route("/v1/nodes/{node_id}", self.ep_read_node, methods=["GET"]),
            Route("/v1/entities/{capsule_id}/{entity_ref:path}", self.ep_inspect_entity, methods=["GET"]),
            Route("/v1/digest", self.ep_digest, methods=["POST"]),
            Route("/v1/recall", self.ep_recall, methods=["POST"]),
            Route("/v1/retain", self.ep_retain, methods=["POST"]),
            Route("/v1/feedback", self.ep_feedback, methods=["POST"]),
        ]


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


def create_rest_app(
    config: SynapseConfig,
    *,
    registry: CallerRegistry | None = None,
    embedder: Any = None,
    vec_store: Any = None,
    scoring_config: ScoringConfig | None = None,
    allowed_host_names: Collection[str] | None = None,
    allowed_origins: Collection[str] | None = None,
) -> ASGIApp:
    """Build a hardened Starlette ASGI app enforcing Host whitelist, CORS, and Bearer ACL."""
    eff_registry = (
        registry
        if registry is not None
        else load_caller_registry_from_vault_yaml(config.vault_config_path)
    )
    eff_hosts = (
        frozenset(str(h).strip().lower() for h in allowed_host_names if str(h).strip())
        if allowed_host_names is not None
        else DEFAULT_ALLOWED_HOST_NAMES
    )
    if not eff_hosts or "*" in eff_hosts:
        raise ValueError("allowed_host_names must be non-empty and cannot contain '*'.")
    eff_origins = _validate_allowed_origins(allowed_origins)

    ctx = _RestServiceContext(
        config, embedder=embedder, vec_store=vec_store, scoring_config=scoring_config
    )
    app = Starlette(debug=False, routes=ctx.routes())
    return _LocalSecurityMiddleware(
        app,
        registry=eff_registry,
        allowed_host_names=eff_hosts,
        allowed_origins=eff_origins,
    )


def run_local_server(
    app: ASGIApp,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    log_level: str = "info",
) -> None:
    """Run Uvicorn strictly bound to ``127.0.0.1``."""
    safe_host = validate_bind_host(host)
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"port must be an integer in 1..65535 (got {port!r}).")
    import uvicorn

    uvicorn.run(app, host=safe_host, port=port, log_level=log_level)


__all__ = [
    "ALLOWED_BIND_HOSTS",
    "DEFAULT_ALLOWED_HOST_NAMES",
    "FORBIDDEN_PRIVILEGE_FIELDS",
    "create_rest_app",
    "run_local_server",
    "validate_bind_host",
]
