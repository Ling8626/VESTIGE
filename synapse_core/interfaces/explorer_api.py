"""Web Explorer Aggregation API for Synapse-Core v2.1.2 (Phase 5 / Task 5.1).

Implements ``DEVELOPMENT_ROADMAP.md`` Task 5.1 and ``docs/ARCHITECTURE_v2.1.md`` (§4.2, §5.2):
- Reuses ``rest_api.py``'s local security base (loopback-only ``127.0.0.1`` bind, ``Host``
  header whitelist anti-DNS-rebinding, zero-wildcard CORS, mandatory ``Authorization: Bearer``
  on 100% of routes, recursive body & query privilege-field injection firewall).
- Provides aggregation endpoints powering all three Web Explorer views:
  1. Dashboard Overview, explicit Doctor, Pending Review Inbox & Human Adjudication
  2. Six-Zone Memory Archive Cards, Bidirectional Acyclic Version Timeline & Append-Only Rollback
  3. Local 1-2 Hop Strong-Edge Ego-Graph & 100% Read-Only ``+N Days`` ACT-R Decay Simulation
- Strictly enforces ``CallerGuard`` across every route, never decrypts or leaks ``vault_secret``
  plaintext/ciphertext/crypto headers, and keeps CLI short commands zero-cold-load.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Collection, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import ASGIApp

from synapse_core.config import DEFAULT_CODE_ROOT, SynapseConfig
from synapse_core.doctor.health_check import run_health_check
from synapse_core.interfaces.rest_api import (
    ALLOWED_BIND_HOSTS,
    DEFAULT_ALLOWED_HOST_NAMES,
    FORBIDDEN_PRIVILEGE_FIELDS,
    _error_response,
    _LocalSecurityMiddleware,
    _parse_bool_query,
    _read_clean_json_body,
    _require_body_bool,
    _require_body_int,
    _require_body_str_list,
    _RestServiceContext,
    _validate_allowed_origins,
    run_local_server,
    validate_bind_host,
)
from synapse_core.interfaces.sdk import (
    assert_caller_scope_request,
    load_caller_registry_from_vault_yaml,
)
from synapse_core.kernel.conflict import (
    ConflictReviewError,
    ReviewDecision,
    ReviewNotFoundError,
)
from synapse_core.kernel.decay import compute_actr_retention, get_default_decay_params
from synapse_core.kernel.models import (
    CURRENT_SCHEMA_VERSION,
    DEFAULT_SECRET_PUBLIC_ALIAS,
    BindingScope,
    CapsuleStatus,
    EdgeType,
    InitialStatus,
    PrivacyLevel,
    RigorProfile,
    SpaceScope,
    TrustTier,
    Zone,
)
from synapse_core.kernel.rigor import INFERRED_BADGE, can_associate_capsules
from synapse_core.kernel.security import (
    CallerPermissionError,
    CallerRegistry,
    VerifiedCaller,
    privacy_rank,
)
from synapse_core.kernel.spaces import FROZEN_HISTORICAL_TAG, can_spread_edge
from synapse_core.retrieval.hybrid_search import ScoringConfig
from synapse_core.storage.repository import NodeNotFoundError

_STRONG_EDGE_TYPES: frozenset[str] = frozenset(m.value for m in EdgeType)
_VALID_ZONES: frozenset[str] = frozenset(z.value for z in Zone)
_VALID_TRUST: frozenset[str] = frozenset(t.value for t in TrustTier)
_VALID_STATUSES: frozenset[str] = frozenset(
    {"candidate", "active", "superseded", "archived", "rejected", "conflict_quarantined", "all"}
)
MAX_SIMULATED_OFFSET_DAYS = 36500.0  # 100 years upper bound


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_int_query(raw: str | None, *, default: int, min_val: int, max_val: int, name: str) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Query parameter {name!r} must be an integer.") from exc
    if not (min_val <= val <= max_val):
        raise ValueError(f"Query parameter {name!r} must be in [{min_val}, {max_val}].")
    return val


def _parse_nonneg_float_query(raw: str | None, *, default: float, name: str) -> float:
    if raw is None or not raw.strip():
        return default
    try:
        val = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Query parameter {name!r} must be a finite number.") from exc
    if not math.isfinite(val) or val < 0.0:
        raise ValueError(f"Query parameter {name!r} must be a finite non-negative number.")
    return val


def _parse_offset_days(body: Mapping[str, Any]) -> float:
    raw = body.get("simulated_offset_days", 0.0)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError("Field 'simulated_offset_days' must be a finite non-negative number.")
    val = float(raw)
    if not math.isfinite(val) or not (0.0 <= val <= MAX_SIMULATED_OFFSET_DAYS):
        raise ValueError(f"Field 'simulated_offset_days' must be in [0, {MAX_SIMULATED_OFFSET_DAYS}].")
    return val


def _opt_nonempty_str(val: Any, *, name: str) -> str | None:
    if val is None:
        return None
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Field {name!r} must be a non-empty string.")
    return val.strip()


def _explorer_error_response(exc: Exception) -> JSONResponse:
    if isinstance(exc, ReviewNotFoundError):
        return JSONResponse({"error": "not_found", "detail": "Review item not found."}, status_code=404)
    if isinstance(exc, ConflictReviewError):
        return JSONResponse({"error": "bad_request", "detail": "Invalid conflict review request."}, status_code=400)
    return _error_response(exc)


def _edge_allowed_for_graph(
    src_row: Mapping[str, Any],
    tgt_row: Mapping[str, Any],
    rigor_by_capsule: Mapping[str, RigorProfile],
    cross_capsule_authorized: bool,
) -> bool:
    src_cap = str(src_row.get("capsule_id") or "")
    tgt_cap = str(tgt_row.get("capsule_id") or "")
    src_scope = str(src_row.get("scope") or "")
    tgt_scope = str(tgt_row.get("scope") or "")
    if src_cap == tgt_cap:
        if src_scope == SpaceScope.CORE_SELF.value:
            return True
        return can_spread_edge(src_row, tgt_row, rigor_by_capsule.get(src_cap, RigorProfile.BALANCED))
    src_rigor = (
        RigorProfile.BALANCED
        if src_scope == SpaceScope.CORE_SELF.value
        else rigor_by_capsule.get(src_cap, RigorProfile.BALANCED)
    )
    tgt_rigor = (
        RigorProfile.BALANCED
        if tgt_scope == SpaceScope.CORE_SELF.value
        else rigor_by_capsule.get(tgt_cap, RigorProfile.BALANCED)
    )
    return can_associate_capsules(
        src_rigor, tgt_rigor, same_capsule=False, cross_capsule_authorized=cross_capsule_authorized
    )


def _node_badges(row: Mapping[str, Any], *, capsule_status: CapsuleStatus) -> list[str]:
    badges: list[str] = []
    if capsule_status == CapsuleStatus.FROZEN:
        badges.append(FROZEN_HISTORICAL_TAG)
    tier = str(row.get("trust_tier") or "")
    if tier == TrustTier.INFERRED.value:
        badges.append(INFERRED_BADGE)
    elif tier == TrustTier.OBSERVED.value:
        badges.append("[OBSERVED]")
    elif tier == TrustTier.VERIFIED.value:
        badges.append("[VERIFIED]")
    if bool(row.get("immune")):
        badges.append("[IMMUNE]")
    bscope = str(row.get("binding_scope") or "")
    if bscope == BindingScope.CONTEXT_OVERRIDE.value:
        badges.append("[ACTIVE_CONTEXT_OVERRIDE]")
    elif bscope == BindingScope.ENTITY_DEFAULT.value:
        badges.append("[ENTITY_DEFAULT]")
    if row.get("reverted_from"):
        badges.append("[ROLLBACK]")
    return badges


def _sanitize_node_card(
    row: Mapping[str, Any],
    *,
    capsule_status: CapsuleStatus,
    include_content: bool = True,
) -> dict[str, Any]:
    """Return an Explorer-safe node card; ``vault_secret`` yields ONLY minimal opaque alias stub."""
    if str(row.get("privacy_level")) == PrivacyLevel.VAULT_SECRET.value:
        return {
            "id": str(row["id"]),
            "schema_version": str(row.get("schema_version") or CURRENT_SCHEMA_VERSION),
            "privacy_level": PrivacyLevel.VAULT_SECRET.value,
            "effective_status": "locked_opaque",
            "capsule_id": row.get("capsule_id"),
            "public_alias": str(row.get("public_alias") or DEFAULT_SECRET_PUBLIC_ALIAS),
            "locked": True,
            "badges": [DEFAULT_SECRET_PUBLIC_ALIAS],
        }

    prov_raw = row.get("provenance_json")
    provenance = json.loads(prov_raw) if isinstance(prov_raw, str) and prov_raw.strip() else None
    card: dict[str, Any] = {
        "id": str(row["id"]),
        "schema_version": str(row.get("schema_version") or CURRENT_SCHEMA_VERSION),
        "capsule_id": str(row["capsule_id"]),
        "capsule_status": capsule_status.value,
        "zone": str(row["zone"]),
        "scope": str(row["scope"]),
        "entity_ref": row.get("entity_ref"),
        "binding_scope": str(row["binding_scope"]),
        "slot_key": row.get("slot_key"),
        "context_id": row.get("context_id"),
        "title": str(row.get("title") or ""),
        "privacy_level": str(row["privacy_level"]),
        "initial_status": str(row.get("initial_status") or ""),
        "effective_status": str(row["effective_status"]),
        "ever_activated": bool(row.get("ever_activated")),
        "supersedes": row.get("supersedes"),
        "superseded_by": row.get("superseded_by"),
        "reverted_from": row.get("reverted_from"),
        "immune": bool(row.get("immune")),
        "trust_tier": str(row.get("trust_tier") or ""),
        "ltp_count": int(row.get("ltp_count") or 0),
        "created_at": row.get("created_at"),
        "last_accessed_at": row.get("last_accessed_at"),
        "provenance": provenance,
        "locked": False,
        "badges": _node_badges(row, capsule_status=capsule_status),
    }
    if include_content:
        card["content"] = str(row.get("content") or "")
    return card


def _build_acyclic_chains(
    rows: list[dict[str, Any]],
    *,
    capsule_status: CapsuleStatus,
) -> tuple[list[dict[str, Any]], bool]:
    """Group entity rows into ordered oldest->newest version chains and check acyclicity."""
    by_id = {str(r["id"]): r for r in rows}
    children: dict[str, list[str]] = {}
    roots: list[str] = []
    for r in rows:
        nid = str(r["id"])
        pred = r.get("supersedes")
        if pred and str(pred) in by_id:
            children.setdefault(str(pred), []).append(nid)
        else:
            roots.append(nid)

    visited: set[str] = set()
    chains: list[dict[str, Any]] = []
    has_cycle = False

    def _trace(start_id: str) -> None:
        nonlocal has_cycle
        ordered: list[dict[str, Any]] = []
        local_seen: set[str] = set()
        queue = [start_id]
        while queue:
            cur = queue.pop(0)
            if cur in local_seen:
                has_cycle = True
                continue
            local_seen.add(cur)
            visited.add(cur)
            row = by_id[cur]
            card = _sanitize_node_card(row, capsule_status=capsule_status, include_content=True)
            ordered.append(card)
            nxts = sorted(
                children.get(cur, []),
                key=lambda x: (str(by_id[x].get("created_at") or ""), x),
            )
            queue.extend(nxts)
        if ordered:
            head = ordered[-1]
            chains.append(
                {
                    "root_id": ordered[0]["id"],
                    "head_id": head["id"],
                    "slot_key": head.get("slot_key"),
                    "binding_scope": head.get("binding_scope"),
                    "length": len(ordered),
                    "nodes": ordered,
                }
            )

    for root_id in sorted(roots, key=lambda x: (str(by_id[x].get("created_at") or ""), x)):
        if root_id not in visited:
            _trace(root_id)
    if len(visited) < len(by_id):
        has_cycle = True
    return chains, has_cycle


class _ExplorerServiceContext:
    """Server-side aggregation layer composing ``_RestServiceContext`` under ``CallerGuard``."""

    def __init__(self, rest_ctx: _RestServiceContext) -> None:
        self._rest = rest_ctx

    def _verified(self, request: Request) -> VerifiedCaller:
        return self._rest.guard.assert_verified_caller(request.state.verified_caller)

    def _load_capsule_maps(self) -> tuple[dict[str, CapsuleStatus], dict[str, RigorProfile], dict[str, dict[str, Any]]]:
        statuses: dict[str, CapsuleStatus] = {SpaceScope.CORE_SELF.value: CapsuleStatus.ACTIVE}
        rigors: dict[str, RigorProfile] = {SpaceScope.CORE_SELF.value: RigorProfile.BALANCED}
        meta_rows: dict[str, dict[str, Any]] = {}
        with self._rest.store.repository.sqlite.connect() as conn:
            for r in conn.execute("SELECT * FROM capsules ORDER BY capsule_id ASC").fetchall():
                d = dict(r)
                cid = str(d["capsule_id"])
                statuses[cid] = CapsuleStatus(str(d["capsule_status"]))
                rigors[cid] = RigorProfile(str(d["rigor_profile"]))
                meta_rows[cid] = d
        return statuses, rigors, meta_rows

    def _is_row_visible(
        self,
        verified: VerifiedCaller,
        row: Mapping[str, Any],
        statuses: Mapping[str, CapsuleStatus],
        *,
        include_frozen: bool,
        allow_secret_stubs: bool = False,
    ) -> bool:
        prof = verified.profile
        priv = PrivacyLevel(str(row["privacy_level"]))
        if priv == PrivacyLevel.VAULT_SECRET:
            if not allow_secret_stubs or prof.max_privacy_level != PrivacyLevel.VAULT_SECRET:
                return False
            cid = row.get("capsule_id")
            if cid is None:
                return "*" in prof.allowed_capsules
            cid_str = str(cid)
            if "*" not in prof.allowed_capsules and cid_str not in prof.allowed_capsules:
                return False
            st = statuses.get(cid_str, CapsuleStatus.ACTIVE)
            return st != CapsuleStatus.FROZEN or (include_frozen and prof.allow_frozen_read)

        cid_str = str(row["capsule_id"])
        if "*" not in prof.allowed_capsules and cid_str not in prof.allowed_capsules:
            return False
        if privacy_rank(priv) > privacy_rank(prof.max_privacy_level):
            return False
        st = statuses.get(cid_str, CapsuleStatus.ACTIVE)
        if st == CapsuleStatus.FROZEN and not (include_frozen and prof.allow_frozen_read):
            return False
        return True

    def _fetch_all_rows(self) -> list[dict[str, Any]]:
        with self._rest.store.repository.sqlite.connect() as conn:
            return [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM memory_nodes ORDER BY created_at DESC, id DESC"
                ).fetchall()
            ]

    async def ep_overview(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified(request)
            inc_frozen = _parse_bool_query(request.query_params.get("include_frozen"), default=False)
            inc_doctor = _parse_bool_query(request.query_params.get("include_doctor"), default=True)
            assert_caller_scope_request(verified, include_frozen=inc_frozen)

            statuses, _rigors, cap_meta = self._load_capsule_maps()
            all_rows = self._fetch_all_rows()
            by_zone = {z.value: 0 for z in Zone}
            by_status: dict[str, int] = {}
            by_trust = {t.value: 0 for t in TrustTier}
            cap_counts: dict[str, dict[str, int]] = {}
            immune_n = 0
            non_immune_n = 0
            secret_stubs_n = 0
            total_visible = 0

            for r in all_rows:
                if str(r["privacy_level"]) == PrivacyLevel.VAULT_SECRET.value:
                    if self._is_row_visible(verified, r, statuses, include_frozen=inc_frozen, allow_secret_stubs=True):
                        secret_stubs_n += 1
                    continue
                if not self._is_row_visible(verified, r, statuses, include_frozen=inc_frozen):
                    continue
                total_visible += 1
                z = str(r["zone"])
                st_val = str(r["effective_status"])
                tr = str(r["trust_tier"])
                cid = str(r["capsule_id"])
                by_zone[z] = by_zone.get(z, 0) + 1
                by_status[st_val] = by_status.get(st_val, 0) + 1
                by_trust[tr] = by_trust.get(tr, 0) + 1
                if bool(r["immune"]):
                    immune_n += 1
                else:
                    non_immune_n += 1
                cc = cap_counts.setdefault(cid, {"active": 0, "candidate": 0, "total": 0})
                cc["total"] += 1
                if st_val == "active":
                    cc["active"] += 1
                elif st_val == "candidate":
                    cc["candidate"] += 1

            capsules_out: list[dict[str, Any]] = []
            for cid, meta in sorted(cap_meta.items()):
                if "*" not in verified.profile.allowed_capsules and cid not in verified.profile.allowed_capsules:
                    continue
                cst = statuses[cid]
                if cst == CapsuleStatus.FROZEN and not (inc_frozen and verified.profile.allow_frozen_read):
                    continue
                cc = cap_counts.get(cid, {"active": 0, "candidate": 0, "total": 0})
                capsules_out.append(
                    {
                        "capsule_id": cid,
                        "rigor_profile": str(meta["rigor_profile"]),
                        "capsule_status": cst.value,
                        "frozen_at": meta.get("frozen_at"),
                        "active_count": cc["active"],
                        "candidate_count": cc["candidate"],
                        "total_visible_count": cc["total"],
                    }
                )

            pending_reviews = self._rest.kernel.list_pending_reviews(caller=verified)
            doctor_payload: dict[str, Any] | None = None
            doctor_access = "skipped"
            if inc_doctor:
                if "*" in verified.profile.allowed_capsules:
                    max_items = _parse_int_query(
                        request.query_params.get("max_inbox_items"), default=5, min_val=1, max_val=1000, name="max_inbox_items"
                    )
                    max_age = _parse_nonneg_float_query(
                        request.query_params.get("max_inbox_age_hours"), default=72.0, name="max_inbox_age_hours"
                    )
                    doctor_payload = run_health_check(
                        self._rest.config, max_inbox_items=max_items, max_inbox_age_hours=max_age
                    ).to_dict()
                    doctor_access = "granted"
                else:
                    doctor_access = "forbidden_scoped_caller"

            return JSONResponse(
                {
                    "schema_version": CURRENT_SCHEMA_VERSION,
                    "profile_id": verified.profile.profile_id,
                    "generated_at": _utc_now_z(),
                    "capsules": capsules_out,
                    "counts": {
                        "total_visible_nodes": total_visible,
                        "by_zone": by_zone,
                        "by_status": by_status,
                        "by_trust_tier": by_trust,
                        "immune_count": immune_n,
                        "non_immune_count": non_immune_n,
                        "pending_reviews_count": len(pending_reviews),
                        "locked_secret_stubs_count": secret_stubs_n,
                    },
                    "doctor_access": doctor_access,
                    "doctor": doctor_payload,
                }
            )
        except Exception as exc:
            return _explorer_error_response(exc)

    async def ep_doctor(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified(request)
            if "*" not in verified.profile.allowed_capsules:
                raise CallerPermissionError("Vault-wide ('*') ACL required for Explorer doctor endpoint.")
            max_items = _parse_int_query(
                request.query_params.get("max_inbox_items"), default=5, min_val=1, max_val=1000, name="max_inbox_items"
            )
            max_age = _parse_nonneg_float_query(
                request.query_params.get("max_inbox_age_hours"), default=72.0, name="max_inbox_age_hours"
            )
            report = run_health_check(
                self._rest.config, max_inbox_items=max_items, max_inbox_age_hours=max_age
            )
            return JSONResponse(report.to_dict())
        except Exception as exc:
            return _explorer_error_response(exc)

    async def ep_inbox_list(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified(request)
            cap_filter = request.query_params.get("capsule_id")
            if cap_filter is not None and cap_filter.strip():
                assert_caller_scope_request(verified, capsule_ids=[cap_filter.strip()])
            statuses, _rigors, _meta = self._load_capsule_maps()
            items = self._rest.kernel.list_pending_reviews(caller=verified)
            enriched: list[dict[str, Any]] = []
            for item in items:
                if cap_filter and item.capsule_id != cap_filter.strip():
                    continue
                cand_row = self._rest.store.get_node_record(item.node_id)
                if cand_row is not None and not self._is_row_visible(
                    verified, cand_row, statuses, include_frozen=False
                ):
                    continue
                existing_row = (
                    self._rest.store.get_node_record(item.existing_active_node_id)
                    if item.existing_active_node_id
                    else None
                )
                existing_card = (
                    _sanitize_node_card(
                        existing_row,
                        capsule_status=statuses.get(str(existing_row["capsule_id"]), CapsuleStatus.ACTIVE),
                    )
                    if existing_row is not None
                    and self._is_row_visible(verified, existing_row, statuses, include_frozen=False)
                    else None
                )
                cand_card = (
                    _sanitize_node_card(
                        cand_row,
                        capsule_status=statuses.get(str(cand_row["capsule_id"]), CapsuleStatus.ACTIVE),
                    )
                    if cand_row is not None
                    else None
                )
                enriched.append(
                    {
                        "review_id": item.review_id,
                        "node_id": item.node_id,
                        "existing_active_node_id": item.existing_active_node_id,
                        "capsule_id": item.capsule_id,
                        "scope": item.scope,
                        "entity_ref": item.entity_ref,
                        "slot_key": item.slot_key,
                        "reason": item.reason,
                        "created_at": item.created_at,
                        "candidate_node": cand_card,
                        "existing_active_node": existing_card,
                    }
                )
            return JSONResponse({"total": len(enriched), "items": enriched})
        except Exception as exc:
            return _explorer_error_response(exc)

    async def ep_inbox_adjudicate(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified(request)
            if not verified.profile.is_human or not verified.profile.allow_write:
                raise CallerPermissionError("Human caller with write privilege is required for adjudication.")
            body = await _read_clean_json_body(request)
            review_id = str(request.path_params["review_id"])
            raw_decision = _opt_nonempty_str(body.get("decision"), name="decision")
            if raw_decision is None:
                raise ValueError("Field 'decision' is required.")
            decision = ReviewDecision(raw_decision)
            result = self._rest.kernel.adjudicate_review(
                review_id,
                decision=decision,
                actor=verified.profile.profile_id,
                context_id=_opt_nonempty_str(body.get("context_id"), name="context_id"),
                reason=_opt_nonempty_str(body.get("reason"), name="reason"),
                idempotency_key=_opt_nonempty_str(body.get("idempotency_key"), name="idempotency_key"),
                caller=verified,
            )
            return JSONResponse(
                {
                    "review_id": result.review_id,
                    "decision": result.decision.value,
                    "activated_node_id": result.activated_node_id,
                    "superseded_node_id": result.superseded_node_id,
                    "override_node_id": result.override_node_id,
                    "rejected_node_id": result.rejected_node_id,
                    "state_event_id": result.state_event_id,
                }
            )
        except Exception as exc:
            return _explorer_error_response(exc)

    async def ep_nodes_list(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified(request)
            qp = request.query_params
            cap_id = qp.get("capsule_id")
            zone = qp.get("zone")
            entity_ref = qp.get("entity_ref")
            eff_status = (qp.get("effective_status") or "active").strip()
            trust = qp.get("trust_tier")
            immune_raw = qp.get("immune")
            inc_frozen = _parse_bool_query(qp.get("include_frozen"), default=False)
            inc_secrets = _parse_bool_query(qp.get("include_secret_stubs"), default=False)
            limit = _parse_int_query(qp.get("limit"), default=50, min_val=1, max_val=200, name="limit")
            offset = _parse_int_query(qp.get("offset"), default=0, min_val=0, max_val=100000, name="offset")

            if cap_id is not None and cap_id.strip():
                assert_caller_scope_request(verified, capsule_ids=[cap_id.strip()], include_frozen=inc_frozen)
            else:
                assert_caller_scope_request(verified, include_frozen=inc_frozen)
            if zone is not None and zone not in _VALID_ZONES:
                raise ValueError("Invalid zone filter.")
            if eff_status not in _VALID_STATUSES:
                raise ValueError("Invalid effective_status filter.")
            if trust is not None and trust not in _VALID_TRUST:
                raise ValueError("Invalid trust_tier filter.")
            immune_filter = _parse_bool_query(immune_raw, default=False) if immune_raw is not None else None

            statuses, _rigors, _meta = self._load_capsule_maps()
            if cap_id and statuses.get(cap_id.strip(), CapsuleStatus.ACTIVE) == CapsuleStatus.FROZEN:
                if not (inc_frozen and verified.profile.allow_frozen_read):
                    raise CallerPermissionError("Frozen capsule requires triple gate.")

            matched: list[dict[str, Any]] = []
            for r in self._fetch_all_rows():
                is_sec = str(r["privacy_level"]) == PrivacyLevel.VAULT_SECRET.value
                if not self._is_row_visible(
                    verified, r, statuses, include_frozen=inc_frozen, allow_secret_stubs=inc_secrets
                ):
                    continue
                if cap_id and str(r.get("capsule_id") or "") != cap_id.strip():
                    continue
                if is_sec:
                    if zone or entity_ref or trust or immune_filter is not None:
                        continue
                else:
                    if zone and str(r["zone"]) != zone:
                        continue
                    if entity_ref and str(r.get("entity_ref") or "") != entity_ref.strip():
                        continue
                    if eff_status != "all" and str(r["effective_status"]) != eff_status:
                        continue
                    if trust and str(r["trust_tier"]) != trust:
                        continue
                    if immune_filter is not None and bool(r["immune"]) != immune_filter:
                        continue
                cst = statuses.get(str(r.get("capsule_id") or ""), CapsuleStatus.ACTIVE)
                matched.append(_sanitize_node_card(r, capsule_status=cst, include_content=True))

            page = matched[offset : offset + limit]
            return JSONResponse({"total": len(matched), "limit": limit, "offset": offset, "nodes": page})
        except Exception as exc:
            return _explorer_error_response(exc)

    async def ep_timeline(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified(request)
            qp = request.query_params
            node_id = qp.get("node_id")
            cap_id = qp.get("capsule_id")
            entity_ref = qp.get("entity_ref")
            slot_key = qp.get("slot_key")
            inc_frozen = _parse_bool_query(qp.get("include_frozen"), default=False)
            assert_caller_scope_request(verified, include_frozen=inc_frozen)
            statuses, _rigors, _meta = self._load_capsule_maps()

            if node_id and node_id.strip():
                nid = node_id.strip()
                rec = self._rest.store.get_node_record(nid)
                if rec is None:
                    raise NodeNotFoundError(f"Node {nid!r} not found.")
                if str(rec["privacy_level"]) == PrivacyLevel.VAULT_SECRET.value:
                    raise CallerPermissionError("vault_secret timeline is disabled over HTTP.")
                chain_rows = self._rest.kernel.get_version_chain(
                    nid, caller=verified, include_frozen=inc_frozen
                )
                cst = statuses.get(str(rec["capsule_id"]), CapsuleStatus.ACTIVE)
                cards = [_sanitize_node_card(r, capsule_status=cst, include_content=True) for r in chain_rows]
                seen_ids = [c["id"] for c in cards]
                has_cycle = len(seen_ids) != len(set(seen_ids))
                return JSONResponse(
                    {
                        "mode": "node",
                        "capsule_id": str(rec["capsule_id"]),
                        "entity_ref": rec.get("entity_ref"),
                        "has_cycle": has_cycle,
                        "total_nodes": len(cards),
                        "chains": [
                            {
                                "root_id": cards[0]["id"] if cards else None,
                                "head_id": cards[-1]["id"] if cards else None,
                                "slot_key": rec.get("slot_key"),
                                "binding_scope": rec.get("binding_scope"),
                                "length": len(cards),
                                "nodes": cards,
                            }
                        ],
                    }
                )

            if not (cap_id and cap_id.strip() and entity_ref and entity_ref.strip()):
                raise ValueError("Provide either 'node_id' or both 'capsule_id' and 'entity_ref'.")
            cid = cap_id.strip()
            eref = entity_ref.strip()
            cst = statuses.get(cid, CapsuleStatus.ACTIVE)
            self._rest.guard.assert_can_read(
                verified,
                capsule_id=cid,
                privacy_level=PrivacyLevel.PUBLIC,
                capsule_status=cst,
                include_frozen=inc_frozen,
            )
            with self._rest.store.repository.sqlite.connect() as conn:
                rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM memory_nodes WHERE capsule_id = ? AND entity_ref = ? "
                        "AND privacy_level != 'vault_secret' ORDER BY created_at ASC, id ASC",
                        (cid, eref),
                    ).fetchall()
                ]
            visible = [
                r
                for r in rows
                if self._is_row_visible(verified, r, statuses, include_frozen=inc_frozen)
                and (not slot_key or str(r.get("slot_key") or "") == slot_key.strip())
            ]
            chains, has_cycle = _build_acyclic_chains(visible, capsule_status=cst)
            return JSONResponse(
                {
                    "mode": "entity",
                    "capsule_id": cid,
                    "entity_ref": eref,
                    "has_cycle": has_cycle,
                    "total_nodes": len(visible),
                    "chains": chains,
                }
            )
        except Exception as exc:
            return _explorer_error_response(exc)

    async def ep_rollback(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified(request)
            if not verified.profile.is_human or not verified.profile.allow_write:
                raise CallerPermissionError("Human caller with write privilege is required for rollback.")
            body = await _read_clean_json_body(request)
            head_id = _opt_nonempty_str(body.get("current_head_id"), name="current_head_id")
            target_id = _opt_nonempty_str(body.get("target_historical_id"), name="target_historical_id")
            if head_id is None or target_id is None:
                raise ValueError("Fields 'current_head_id' and 'target_historical_id' are required.")
            for check_id in (head_id, target_id):
                rec = self._rest.store.get_node_record(check_id)
                if rec is not None and str(rec["privacy_level"]) == PrivacyLevel.VAULT_SECRET.value:
                    raise CallerPermissionError("vault_secret rollback is disabled over HTTP.")

            new_node, write_res = self._rest.kernel.rollback(
                current_head_id=head_id,
                target_historical_id=target_id,
                initial_status=InitialStatus.ACTIVE,
                idempotency_key=_opt_nonempty_str(body.get("idempotency_key"), name="idempotency_key"),
                caller=verified,
            )
            return JSONResponse(
                {
                    "new_node_id": new_node.id,
                    "supersedes": new_node.supersedes,
                    "reverted_from": new_node.reverted_from,
                    "capsule_id": new_node.capsule_id,
                    "effective_status": "active",
                    "file_sha256": write_res.sha256,
                },
                status_code=201,
            )
        except Exception as exc:
            return _explorer_error_response(exc)

    def _resolve_graph_centers(
        self,
        verified: VerifiedCaller,
        qp: Mapping[str, str],
        statuses: Mapping[str, CapsuleStatus],
        *,
        include_frozen: bool,
    ) -> dict[str, dict[str, Any]]:
        center_id = qp.get("center_node_id")
        if center_id and center_id.strip():
            cid_node = center_id.strip()
            rec = self._rest.store.get_node_record(cid_node)
            if rec is None:
                raise NodeNotFoundError(f"Center node {cid_node!r} not found.")
            if str(rec["privacy_level"]) == PrivacyLevel.VAULT_SECRET.value:
                raise CallerPermissionError("vault_secret cannot be inspected in ego-graph.")
            self._rest.guard.assert_can_read(
                verified,
                capsule_id=str(rec["capsule_id"]),
                privacy_level=PrivacyLevel(str(rec["privacy_level"])),
                capsule_status=statuses.get(str(rec["capsule_id"]), CapsuleStatus.ACTIVE),
                include_frozen=include_frozen,
            )
            return {cid_node: rec}

        cap_id = qp.get("capsule_id")
        ent_ref = qp.get("entity_ref")
        if not (cap_id and cap_id.strip() and ent_ref and ent_ref.strip()):
            raise ValueError("Provide either 'center_node_id' or both 'capsule_id' and 'entity_ref'.")
        cid = cap_id.strip()
        eref = ent_ref.strip()
        self._rest.guard.assert_can_read(
            verified,
            capsule_id=cid,
            privacy_level=PrivacyLevel.PUBLIC,
            capsule_status=statuses.get(cid, CapsuleStatus.ACTIVE),
            include_frozen=include_frozen,
        )
        with self._rest.store.repository.sqlite.connect() as conn:
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM memory_nodes WHERE capsule_id = ? AND entity_ref = ? "
                    "AND effective_status = 'active' AND privacy_level != 'vault_secret' "
                    "ORDER BY created_at DESC, id DESC LIMIT 20",
                    (cid, eref),
                ).fetchall()
            ]
        return {
            str(r["id"]): r
            for r in rows
            if self._is_row_visible(verified, r, statuses, include_frozen=include_frozen)
        }

    async def ep_ego_graph(self, request: Request) -> JSONResponse:
        try:
            verified = self._verified(request)
            qp = request.query_params
            hops = _parse_int_query(qp.get("hops"), default=2, min_val=1, max_val=2, name="hops")
            max_nodes = _parse_int_query(qp.get("max_nodes"), default=60, min_val=1, max_val=200, name="max_nodes")
            inc_frozen = _parse_bool_query(qp.get("include_frozen"), default=False)
            cross_cap = _parse_bool_query(qp.get("cross_capsule_authorized"), default=False)
            assert_caller_scope_request(verified, include_frozen=inc_frozen)

            statuses, rigors, _meta = self._load_capsule_maps()
            centers = self._resolve_graph_centers(verified, qp, statuses, include_frozen=inc_frozen)
            node_rows: dict[str, dict[str, Any]] = dict(centers)
            hop_of: dict[str, int] = {nid: 0 for nid in centers}
            origin_of: dict[str, str] = {nid: nid for nid in centers}
            frontier = sorted(centers.keys())
            collected_edges: dict[tuple[str, str, str], dict[str, Any]] = {}
            truncated = False

            with self._rest.store.repository.sqlite.connect() as conn:
                for depth in range(1, hops + 1):
                    if not frontier:
                        break
                    ph = ",".join("?" for _ in frontier)
                    edge_rows = conn.execute(
                        f"SELECT source_id, target_id, edge_type, weight, derived FROM memory_edges "
                        f"WHERE source_id IN ({ph}) OR target_id IN ({ph}) "
                        f"ORDER BY source_id ASC, target_id ASC, edge_type ASC",
                        [*frontier, *frontier],
                    ).fetchall()
                    neighbor_ids = sorted(
                        {
                            str(e["source_id"]) for e in edge_rows if str(e["source_id"]) not in node_rows
                        }
                        | {
                            str(e["target_id"]) for e in edge_rows if str(e["target_id"]) not in node_rows
                        }
                    )
                    fetched: dict[str, dict[str, Any]] = {}
                    if neighbor_ids:
                        nph = ",".join("?" for _ in neighbor_ids)
                        for nr in conn.execute(
                            f"SELECT * FROM memory_nodes WHERE id IN ({nph})", neighbor_ids
                        ).fetchall():
                            nd = dict(nr)
                            if self._is_row_visible(verified, nd, statuses, include_frozen=inc_frozen):
                                fetched[str(nd["id"])] = nd

                    next_frontier: list[str] = []
                    for e in edge_rows:
                        etype = str(e["edge_type"])
                        if etype not in _STRONG_EDGE_TYPES:
                            continue
                        s_id, t_id = str(e["source_id"]), str(e["target_id"])
                        for u_id, v_id in ((s_id, t_id), (t_id, s_id)):
                            if u_id not in frontier:
                                continue
                            u_row = node_rows[u_id]
                            v_row = node_rows.get(v_id) or fetched.get(v_id)
                            if v_row is None:
                                continue
                            if not _edge_allowed_for_graph(u_row, v_row, rigors, cross_cap):
                                continue
                            center_row = centers[origin_of[u_id]]
                            if depth >= 2 and not _edge_allowed_for_graph(center_row, v_row, rigors, cross_cap):
                                continue
                            if v_id not in node_rows:
                                if len(node_rows) >= max_nodes:
                                    truncated = True
                                    continue
                                node_rows[v_id] = v_row
                                hop_of[v_id] = depth
                                origin_of[v_id] = origin_of[u_id]
                                next_frontier.append(v_id)
                            if s_id in node_rows and t_id in node_rows:
                                collected_edges[(s_id, t_id, etype)] = {
                                    "source_id": s_id,
                                    "target_id": t_id,
                                    "edge_type": etype,
                                    "weight": float(e["weight"]),
                                    "derived": bool(e["derived"]),
                                }
                    frontier = sorted(set(next_frontier))

            nodes_out = []
            for nid in sorted(node_rows.keys(), key=lambda x: (hop_of[x], x)):
                row = node_rows[nid]
                cst = statuses.get(str(row["capsule_id"]), CapsuleStatus.ACTIVE)
                card = _sanitize_node_card(row, capsule_status=cst, include_content=False)
                card["hop"] = hop_of[nid]
                nodes_out.append(card)
            edges_out = [collected_edges[k] for k in sorted(collected_edges.keys())]
            return JSONResponse(
                {
                    "center_ids": sorted(centers.keys()),
                    "hops": hops,
                    "truncated": truncated,
                    "node_count": len(nodes_out),
                    "edge_count": len(edges_out),
                    "nodes": nodes_out,
                    "edges": edges_out,
                }
            )
        except Exception as exc:
            return _explorer_error_response(exc)

    async def ep_decay_simulate(self, request: Request) -> JSONResponse:
        """100% read-only ``+N days`` ACT-R retention simulation (zero disk or SQLite writes)."""
        try:
            verified = self._verified(request)
            body = await _read_clean_json_body(request)
            offset_days = _parse_offset_days(body)
            cap_ids = _require_body_str_list(body, "capsule_ids")
            node_ids = _require_body_str_list(body, "node_ids")
            entity_ref = _opt_nonempty_str(body.get("entity_ref"), name="entity_ref")
            inc_frozen = _require_body_bool(body, "include_frozen", default=False)
            limit = _require_body_int(body, "limit", default=200)
            if not (1 <= limit <= 500):
                raise ValueError("Field 'limit' must be in [1, 500].")
            now_raw = _opt_nonempty_str(body.get("now"), name="now")
            now_val: str | datetime = now_raw if now_raw is not None else datetime.now(timezone.utc)
            assert_caller_scope_request(verified, capsule_ids=cap_ids, include_frozen=inc_frozen)

            statuses, rigors, _meta = self._load_capsule_maps()
            cap_set = set(cap_ids) if cap_ids is not None else None
            node_set = set(node_ids) if node_ids is not None else None

            sim_nodes: list[dict[str, Any]] = []
            immune_n = 0
            decayed_n = 0
            eff_now_iso: str | None = None

            for r in self._fetch_all_rows():
                if str(r["privacy_level"]) == PrivacyLevel.VAULT_SECRET.value:
                    continue
                if str(r["effective_status"]) != "active":
                    continue
                if not self._is_row_visible(verified, r, statuses, include_frozen=inc_frozen):
                    continue
                cid = str(r["capsule_id"])
                if cap_set is not None and cid not in cap_set:
                    continue
                if node_set is not None and str(r["id"]) not in node_set:
                    continue
                if entity_ref is not None and str(r.get("entity_ref") or "") != entity_ref:
                    continue
                ts = r.get("last_accessed_at") or r.get("created_at")
                if not ts:
                    continue
                rigor = rigors.get(cid, RigorProfile.BALANCED)
                zone = Zone(str(r["zone"]))
                params = get_default_decay_params(rigor, zone)
                dr = compute_actr_retention(
                    immune=bool(r["immune"]),
                    last_timestamp=str(ts),
                    now=now_val,
                    simulated_offset_days=offset_days,
                    ltp_count=int(r.get("ltp_count") or 0),
                    params=params,
                    node_id=str(r["id"]),
                )
                eff_now_iso = dr.effective_now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
                if dr.immune:
                    immune_n += 1
                elif dr.retention < 1.0:
                    decayed_n += 1
                sim_nodes.append(
                    {
                        "node_id": str(r["id"]),
                        "capsule_id": cid,
                        "zone": zone.value,
                        "title": str(r.get("title") or ""),
                        "immune": dr.immune,
                        "locked_immune": dr.immune,
                        "retention": round(dr.retention, 6),
                        "visual_opacity": round(dr.retention, 4),
                        "delta_days": round(dr.delta_days, 4),
                        "ltp_count": dr.ltp_count,
                        "r_min": params.r_min,
                        "d_decay": params.d_decay,
                    }
                )
                if len(sim_nodes) >= limit:
                    break

            return JSONResponse(
                {
                    "read_only": True,
                    "simulated_offset_days": offset_days,
                    "effective_now_utc": eff_now_iso or _utc_now_z(),
                    "total_simulated": len(sim_nodes),
                    "immune_count": immune_n,
                    "decayed_count": decayed_n,
                    "nodes": sim_nodes,
                }
            )
        except Exception as exc:
            return _explorer_error_response(exc)

    def routes(self) -> list[Route]:
        return [
            Route("/v1/explorer/overview", self.ep_overview, methods=["GET"]),
            Route("/v1/explorer/doctor", self.ep_doctor, methods=["GET"]),
            Route("/v1/explorer/inbox", self.ep_inbox_list, methods=["GET"]),
            Route("/v1/explorer/inbox/{review_id}/adjudicate", self.ep_inbox_adjudicate, methods=["POST"]),
            Route("/v1/explorer/nodes", self.ep_nodes_list, methods=["GET"]),
            Route("/v1/explorer/timeline", self.ep_timeline, methods=["GET"]),
            Route("/v1/explorer/rollback", self.ep_rollback, methods=["POST"]),
            Route("/v1/explorer/graph", self.ep_ego_graph, methods=["GET"]),
            Route("/v1/explorer/decay/simulate", self.ep_decay_simulate, methods=["POST"]),
        ]


def create_explorer_app(
    config: SynapseConfig,
    *,
    registry: CallerRegistry | None = None,
    embedder: Any = None,
    vec_store: Any = None,
    scoring_config: ScoringConfig | None = None,
    allowed_host_names: Collection[str] | None = None,
    allowed_origins: Collection[str] | None = None,
    include_core_rest_routes: bool = True,
) -> ASGIApp:
    """Build the hardened local-only Web Explorer ASGI app (zero bare routes)."""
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

    rest_ctx = _RestServiceContext(
        config, embedder=embedder, vec_store=vec_store, scoring_config=scoring_config
    )
    exp_ctx = _ExplorerServiceContext(rest_ctx)
    all_routes = (rest_ctx.routes() if include_core_rest_routes else []) + exp_ctx.routes()
    app = Starlette(debug=False, routes=all_routes)
    return _LocalSecurityMiddleware(
        app,
        registry=eff_registry,
        allowed_host_names=eff_hosts,
        allowed_origins=eff_origins,
    )


def run_explorer_server(
    app: ASGIApp,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    log_level: str = "info",
) -> None:
    """Run Web Explorer API strictly bound to ``127.0.0.1``."""
    safe_host = validate_bind_host(host)
    run_local_server(app, host=safe_host, port=port, log_level=log_level)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="synapse-explorer",
        description="Synapse-Core v2.1.2 Local Web Explorer API (strictly binds 127.0.0.1).",
    )
    parser.add_argument("--vault", type=Path, required=True, help="Target Memory-Vault directory.")
    parser.add_argument("--code-root", type=Path, default=DEFAULT_CODE_ROOT, help="Synapse-Core code root.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (ONLY 127.0.0.1 permitted).")
    parser.add_argument("--port", type=int, default=8765, help="Local TCP port (1..65535).")
    parser.add_argument(
        "--allowed-origin",
        action="append",
        default=[],
        help="Explicit loopback CORS origin (e.g. http://127.0.0.1:8765); wildcard '*' forbidden.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    safe_host = validate_bind_host(args.host)
    cfg = SynapseConfig(vault_root=args.vault, code_root=args.code_root)
    app = create_explorer_app(cfg, allowed_origins=args.allowed_origin or None)
    run_explorer_server(app, host=safe_host, port=args.port)
    return 0


__all__ = [
    "ALLOWED_BIND_HOSTS",
    "DEFAULT_ALLOWED_HOST_NAMES",
    "FORBIDDEN_PRIVILEGE_FIELDS",
    "build_arg_parser",
    "create_explorer_app",
    "main",
    "run_explorer_server",
    "validate_bind_host",
]

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
