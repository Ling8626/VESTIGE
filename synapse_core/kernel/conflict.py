"""Conflict router, review_inbox persistence, and human adjudication flow (Phase 3 / Task 3.3).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.3, §2.2, §2.3) and
``DEVELOPMENT_ROADMAP.md`` Task 3.3:
- Separates ``entity_default`` (long-term default) from ``context_override`` (one-time exception).
- Routes unconfirmed ``strict`` default-slot changes, ambiguous ``balanced`` conflicts, and
  unconfirmed ``Core Self`` candidates to ``Memory-Vault/review_inbox/<review_id>.yaml``.
- Supports three explicit human adjudication outcomes:
  1. ``APPROVE_OVERRIDE``: promotes candidate (``ever_activated=1``), old version derives ``superseded``.
  2. ``CONVERT_TO_OVERRIDE``: creates isolated ``context_override`` + rejects candidate (default untouched).
  3. ``REJECT``: rejects candidate (``ever_activated=0``), never blocking future candidates.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.kernel.models import (
    BindingScope,
    InitialStatus,
    MemoryNode,
    RigorProfile,
    SpaceScope,
    TrustTier,
    generate_ulid,
)
from synapse_core.kernel.rigor import WriteSource
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import sync_dir, sync_fd

_SAFE_REVIEW_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_-]{0,80}\Z")


class ConflictReviewError(RuntimeError):
    """Raised on invalid conflict routing or adjudication arguments/state."""


class ReviewNotFoundError(ConflictReviewError):
    """Raised when a requested ``review_id`` does not exist in ``review_inbox/``."""


class ReviewDecision(StrEnum):
    APPROVE_OVERRIDE = "approve_override"
    CONVERT_TO_OVERRIDE = "convert_to_override"
    REJECT = "reject"


@dataclass(frozen=True, slots=True)
class ReviewItem:
    """Pending conflict or promotion approval card stored in ``review_inbox/*.yaml``."""

    review_id: str
    node_id: str
    existing_active_node_id: str | None
    capsule_id: str
    scope: str
    entity_ref: str | None
    slot_key: str | None
    reason: str
    created_at: str
    file_relpath: str

    def to_yaml_dict(self) -> dict[str, Any]:
        return {
            "review_id": self.review_id,
            "node_id": self.node_id,
            "existing_active_node_id": self.existing_active_node_id,
            "capsule_id": self.capsule_id,
            "scope": self.scope,
            "entity_ref": self.entity_ref,
            "slot_key": self.slot_key,
            "reason": self.reason,
            "created_at": self.created_at,
            "status": "pending",
        }


@dataclass(frozen=True, slots=True)
class AdjudicationResult:
    """Deterministic outcome of adjudicating a pending ``review_inbox`` ticket."""

    review_id: str
    decision: ReviewDecision
    activated_node_id: str | None = None
    superseded_node_id: str | None = None
    override_node_id: str | None = None
    rejected_node_id: str | None = None
    state_event_id: str | None = None


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_review_id(review_id: str) -> str:
    if not isinstance(review_id, str) or not _SAFE_REVIEW_ID_RE.fullmatch(review_id):
        raise ConflictReviewError(f"Invalid review_id format: {review_id!r}")
    return review_id


class ReviewInboxStore:
    """Atomic YAML persistence for pending review cards in ``Memory-Vault/review_inbox/``."""

    def __init__(self, config: SynapseConfig) -> None:
        self._config = config

    def _item_path(self, review_id: str) -> Path:
        rid = _validate_review_id(review_id)
        return VaultPathGuard.assert_safe_write_path(
            self._config.vault_root, self._config.review_inbox_dir / f"{rid}.yaml"
        )

    def write(self, item: ReviewItem) -> Path:
        target = self._item_path(item.review_id)
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = yaml.safe_dump(item.to_yaml_dict(), sort_keys=False, allow_unicode=True).encode("utf-8")
        tmp = target.parent / f".{target.name}.{os.getpid()}.tmp"
        try:
            with tmp.open("wb") as fh:
                fh.write(raw)
                fh.flush()
                sync_fd(fh.fileno(), stage="review_inbox_write")
            os.replace(tmp, target)
            sync_dir(target.parent)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise
        return target

    def get(self, review_id: str) -> ReviewItem | None:
        path = self._item_path(review_id)
        if not path.exists() or path.is_symlink() or not path.is_file():
            return None
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            return None
        if not isinstance(data, dict) or not isinstance(data.get("node_id"), str):
            return None
        return ReviewItem(
            review_id=str(data.get("review_id") or review_id),
            node_id=str(data["node_id"]),
            existing_active_node_id=data.get("existing_active_node_id"),
            capsule_id=str(data.get("capsule_id", "")),
            scope=str(data.get("scope", "")),
            entity_ref=data.get("entity_ref"),
            slot_key=data.get("slot_key"),
            reason=str(data.get("reason", "")),
            created_at=str(data.get("created_at", "")),
            file_relpath=path.relative_to(self._config.vault_root).as_posix(),
        )

    def list_pending(self) -> list[ReviewItem]:
        inbox = self._config.review_inbox_dir
        if not inbox.exists() or inbox.is_symlink() or not inbox.is_dir():
            return []
        items: list[ReviewItem] = []
        for path in sorted(inbox.glob("*.yaml"), key=lambda p: p.name):
            if path.name.startswith(".") or path.is_symlink() or not path.is_file():
                continue
            item = self.get(path.stem)
            if item is not None:
                items.append(item)
        return items

    def remove(self, review_id: str) -> None:
        path = self._item_path(review_id)
        if path.exists():
            path.unlink()
            sync_dir(path.parent)


def find_active_slot_owner(store: TransactionalStore, node: MemoryNode) -> dict[str, Any] | None:
    """Return the active SQLite row occupying ``node``'s slot (or ``None`` if standalone/empty)."""
    if node.binding_scope == BindingScope.STANDALONE or node.slot_key is None:
        return None
    clauses = [
        "capsule_id = ?",
        "binding_scope = ?",
        "slot_key = ?",
        "effective_status = 'active'",
        "privacy_level != 'vault_secret'",
    ]
    params: list[Any] = [node.capsule_id, node.binding_scope.value, node.slot_key]
    if node.entity_ref is None:
        clauses.append("entity_ref IS NULL")
    else:
        clauses.append("entity_ref = ?")
        params.append(node.entity_ref)
    if node.binding_scope == BindingScope.CONTEXT_OVERRIDE:
        clauses.append("context_id = ?")
        params.append(node.context_id)
    else:
        clauses.append("context_id IS NULL")

    sql = f"SELECT * FROM memory_nodes WHERE {' AND '.join(clauses)} LIMIT 1"
    with store.repository.sqlite.connect() as conn:
        row = conn.execute(sql, params).fetchone()
    return dict(row) if row is not None else None


def prepare_node_for_routing(
    node: MemoryNode,
    *,
    rigor_profile: RigorProfile | None,
    existing_active_id: str | None,
    source: WriteSource,
    human_confirmed: bool,
    ambiguous_conflict: bool,
) -> tuple[bool, MemoryNode, str]:
    """Decide whether to save directly or route to ``review_inbox/`` as a candidate."""
    # Core Self unconfirmed writes ALWAYS enter review_inbox as candidate
    if node.scope == SpaceScope.CORE_SELF:
        if not human_confirmed:
            upd: dict[str, Any] = {"initial_status": InitialStatus.CANDIDATE}
            if node.trust_tier == TrustTier.VERIFIED:
                upd["trust_tier"] = TrustTier.OBSERVED
            if existing_active_id is not None and node.supersedes is None:
                upd["supersedes"] = existing_active_id
            return True, node.model_copy(update=upd), "core_self_promotion_review"
        if existing_active_id is not None and node.supersedes is None:
            return False, node.model_copy(update={"supersedes": existing_active_id}), "direct_supersede"
        return False, node, "direct_save"

    # Context overrides NEVER touch entity_default; only link same-context override if already active
    if node.binding_scope == BindingScope.CONTEXT_OVERRIDE:
        if existing_active_id is not None and node.supersedes is None:
            return False, node.model_copy(update={"supersedes": existing_active_id}), "override_update"
        return False, node, "context_override_isolated"

    # Entity default slot conflict routing by Rigor Profile
    if node.binding_scope == BindingScope.ENTITY_DEFAULT and existing_active_id is not None:
        strict_needs_review = rigor_profile == RigorProfile.STRICT and (
            source != WriteSource.HUMAN or not human_confirmed
        )
        balanced_needs_review = rigor_profile == RigorProfile.BALANCED and (
            ambiguous_conflict or node.initial_status == InitialStatus.CANDIDATE
        )
        if strict_needs_review or balanced_needs_review:
            upd = {
                "initial_status": InitialStatus.CANDIDATE,
                "supersedes": node.supersedes or existing_active_id,
            }
            if node.trust_tier == TrustTier.VERIFIED:
                upd["trust_tier"] = TrustTier.OBSERVED
            reason = "strict_default_conflict" if strict_needs_review else "balanced_ambiguous_conflict"
            return True, node.model_copy(update=upd), reason
        if node.supersedes is None:
            return False, node.model_copy(update={"supersedes": existing_active_id}), "direct_supersede"

    return False, node, "direct_save"


def adjudicate_review_item(
    store: TransactionalStore,
    inbox: ReviewInboxStore,
    review_id: str,
    *,
    decision: ReviewDecision,
    actor: str,
    context_id: str | None = None,
    reason: str | None = None,
    idempotency_key: str | None = None,
) -> AdjudicationResult:
    """Execute explicit human adjudication on a pending ``review_inbox`` ticket."""
    item = inbox.get(review_id)
    if item is None:
        raise ReviewNotFoundError(f"Review item {review_id!r} not found in review_inbox/")

    cand_rec = store.get_node_record(item.node_id)
    if cand_rec is None or cand_rec["effective_status"] != "candidate":
        raise ConflictReviewError(
            f"Candidate node {item.node_id!r} for review {review_id!r} is missing or not in 'candidate' state."
        )

    if decision == ReviewDecision.APPROVE_OVERRIDE:
        ev = store.approve_node(
            item.node_id, actor=actor, reason=reason, idempotency_key=idempotency_key
        )
        inbox.remove(review_id)
        return AdjudicationResult(
            review_id=review_id,
            decision=decision,
            activated_node_id=item.node_id,
            superseded_node_id=cand_rec.get("supersedes"),
            state_event_id=ev.event_id,
        )

    if decision == ReviewDecision.REJECT:
        ev = store.reject_node(
            item.node_id, actor=actor, reason=reason, idempotency_key=idempotency_key
        )
        inbox.remove(review_id)
        return AdjudicationResult(
            review_id=review_id,
            decision=decision,
            rejected_node_id=item.node_id,
            state_event_id=ev.event_id,
        )

    if decision == ReviewDecision.CONVERT_TO_OVERRIDE:
        ctx = context_id.strip() if isinstance(context_id, str) else ""
        if not ctx:
            raise ConflictReviewError("CONVERT_TO_OVERRIDE requires a non-empty context_id.")
        if cand_rec["scope"] == SpaceScope.CORE_SELF.value or not cand_rec.get("slot_key"):
            raise ConflictReviewError("CONVERT_TO_OVERRIDE requires a non-Core-Self slotted node.")

        cand_path = store.config.vault_root / str(cand_rec["file_relpath"])
        orig_node = store.repository.files.read_node(cand_path)
        override_node = orig_node.model_copy(
            update={
                "id": generate_ulid(),
                "binding_scope": BindingScope.CONTEXT_OVERRIDE,
                "context_id": ctx,
                "initial_status": InitialStatus.ACTIVE,
                "supersedes": None,
                "reverted_from": None,
                "trust_tier": TrustTier.VERIFIED,
                "created_at": _utc_now_z(),
            }
        )
        existing_ov = find_active_slot_owner(store, override_node)
        if existing_ov is not None:
            override_node = override_node.model_copy(update={"supersedes": str(existing_ov["id"])})
        store.save_node(override_node)
        ev = store.reject_node(
            item.node_id,
            actor=actor,
            reason=reason or f"Converted to context_override {ctx} ({override_node.id})",
        )
        inbox.remove(review_id)
        return AdjudicationResult(
            review_id=review_id,
            decision=decision,
            override_node_id=override_node.id,
            rejected_node_id=item.node_id,
            state_event_id=ev.event_id,
        )

    raise ConflictReviewError(f"Unsupported review decision: {decision!r}")


__all__ = [
    "AdjudicationResult",
    "ConflictReviewError",
    "ReviewDecision",
    "ReviewInboxStore",
    "ReviewItem",
    "ReviewNotFoundError",
    "adjudicate_review_item",
    "find_active_slot_owner",
    "prepare_node_for_routing",
]
