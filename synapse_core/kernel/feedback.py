"""Closed-loop memory feedback processor (LTP reinforcement & ``wrong`` stop-loss, Task 4.3).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.3, §2.3, §4.2) and
``DEVELOPMENT_ROADMAP.md`` Task 4.3:
- Enforces ``CallerGuard`` authentication and write/capsule/privacy/frozen ACL
  (fail-closed by default with ``require_caller=True``).
- ``access`` / ``adopt`` append durably to ``audit/feedback.jsonl`` to reinforce
  derived ``ltp_count`` and ``last_accessed_at`` WITHOUT modifying immutable ``.md`` files.
- ``wrong`` appends ``REJECT`` to ``audit/state_events.jsonl`` FIRST (immediate stop-loss
  exiting regular recall, hybrid search, and context digest, surviving ``rebuild-index``
  100%) and then appends a non-LTP ``wrong`` audit entry to ``audit/feedback.jsonl``.
- Strictly blocks feedback mutations on ``vault_secret`` locked stubs and read-only
  (``distilling`` / ``frozen``) capsules.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from synapse_core.kernel.models import (
    CapsuleStatus,
    EffectiveStatus,
    FeedbackEvent,
    FeedbackType,
    PrivacyLevel,
    SpaceScope,
    StateEvent,
    generate_ulid,
)
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerGuard,
    CallerPermissionError,
    VerifiedCaller,
    privacy_rank,
)
from synapse_core.kernel.spaces import CapsuleReadOnlyError
from synapse_core.storage.journal import IdempotencyConflictError, validate_idempotency_key
from synapse_core.storage.repository import NodeNotFoundError
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import WriteResult

_CROCKFORD_B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


class FeedbackError(RuntimeError):
    """Raised when a feedback operation violates node lifecycle or secret boundaries."""


@dataclass(frozen=True, slots=True)
class FeedbackResult:
    """Durable outcome of ``FeedbackProcessor.record_feedback`` / ``memory_feedback``."""

    target_node_id: str
    feedback_type: FeedbackType
    actor: str
    feedback_event: FeedbackEvent
    feedback_write: WriteResult
    state_event: StateEvent | None
    ltp_count: int
    effective_status: str
    stopped_from_recall: bool


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_feedback_type(value: FeedbackType | str) -> FeedbackType:
    if isinstance(value, FeedbackType):
        return value
    if isinstance(value, str):
        try:
            return FeedbackType(value)
        except ValueError as exc:
            raise ValueError(
                f"Invalid feedback_type {value!r}; expected one of {[m.value for m in FeedbackType]}"
            ) from exc
    raise ValueError(f"feedback_type must be FeedbackType or str (got {type(value).__name__})")


def _deterministic_ulid(seed_text: str) -> str:
    """Derive a canonical 26-char Crockford Base32 ULID deterministically from ``seed_text``."""
    digest = hashlib.sha256(seed_text.encode("utf-8")).digest()
    value = int.from_bytes(digest[:16], "big")
    chars = [_CROCKFORD_B32[(value >> 125) & 0x07]]
    for shift in range(120, -1, -5):
        chars.append(_CROCKFORD_B32[(value >> shift) & 0x1F])
    return "".join(chars)


class FeedbackProcessor:
    """Authoritative feedback closed-loop handler over ``TransactionalStore``."""

    def __init__(
        self,
        store: TransactionalStore,
        *,
        caller_guard: CallerGuard | None = None,
        require_caller: bool = True,
    ) -> None:
        store.assert_ready_for_service()
        self._store = store
        self._caller_guard = caller_guard or CallerGuard()
        self._require_caller = bool(require_caller)

    def _authenticate_caller(self, caller: VerifiedCaller | None) -> VerifiedCaller | None:
        if self._require_caller and caller is None:
            raise CallerAuthError("FeedbackProcessor requires an authenticated VerifiedCaller.")
        if caller is None:
            return None
        verified = self._caller_guard.assert_verified_caller(caller)
        if not verified.profile.allow_write:
            raise CallerPermissionError(
                f"Caller {verified.profile.profile_id!r} is read-only (allow_write=False)."
            )
        return verified

    def _authorize_target_node(
        self,
        rec: dict[str, Any],
        *,
        verified: VerifiedCaller | None,
        include_frozen: bool,
    ) -> None:
        priv = PrivacyLevel(str(rec["privacy_level"]))
        raw_cap = rec.get("capsule_id")

        if priv == PrivacyLevel.VAULT_SECRET:
            if verified is not None:
                prof = verified.profile
                if (
                    privacy_rank(priv) > privacy_rank(prof.max_privacy_level)
                    or not prof.allow_secret_unlock
                ):
                    raise CallerPermissionError(
                        f"Caller {prof.profile_id!r} lacks permission for vault_secret target."
                    )
                if raw_cap is not None:
                    self._caller_guard.assert_can_write(
                        verified, capsule_id=str(raw_cap), privacy_level=priv
                    )
            raise FeedbackError(
                "Plaintext feedback on locked vault_secret opaque stubs is forbidden."
            )

        cap_id = str(raw_cap)
        if verified is not None:
            self._caller_guard.assert_can_write(verified, capsule_id=cap_id, privacy_level=priv)

        if str(rec["scope"]) != SpaceScope.CORE_SELF.value:
            cap_row = self._store.repository.sqlite.get_capsule(cap_id)
            if cap_row is not None:
                cap_status = CapsuleStatus(str(cap_row["capsule_status"]))
                if cap_status == CapsuleStatus.FROZEN and verified is not None:
                    if not self._caller_guard.can_penetrate_frozen(
                        verified, include_frozen=include_frozen
                    ):
                        raise CallerPermissionError(
                            f"Frozen capsule {cap_id!r} requires triple gate before access."
                        )
                if cap_status != CapsuleStatus.ACTIVE:
                    raise CapsuleReadOnlyError(
                        f"Capsule {cap_id!r} is in {cap_status.value!r} state and refuses feedback mutations."
                    )

    def _resolve_feedback_event(
        self,
        *,
        fb_idem_key: str | None,
        target_node_id: str,
        fb_type: FeedbackType,
        actor: str,
        query_ref: str | None,
        reason: str | None,
        created_at: str | None,
    ) -> tuple[FeedbackEvent, bool]:
        if fb_idem_key is None:
            event = FeedbackEvent(
                event_id=generate_ulid(),
                target_node_id=target_node_id,
                feedback_type=fb_type,
                actor=actor,
                created_at=created_at or _utc_now_z(),
                query_ref=query_ref,
                reason=reason,
            )
            return event, False

        det_id = _deterministic_ulid(f"synapse-feedback:{fb_idem_key}")
        if self._store.config.feedback_log_path.exists():
            for existing in self._store.repository.files.read_feedback_events():
                if existing.event_id != det_id:
                    continue
                same_intent = (
                    existing.target_node_id == target_node_id
                    and existing.feedback_type == fb_type
                    and existing.actor == actor
                    and existing.query_ref == query_ref
                    and existing.reason == reason
                )
                if created_at is not None and existing.model_dump(mode="json")["created_at"] != created_at:
                    same_intent = False
                if not same_intent:
                    raise IdempotencyConflictError(
                        f"idempotency_key {fb_idem_key!r} already bound to different feedback intent"
                    )
                return existing, True

        event = FeedbackEvent(
            event_id=det_id,
            target_node_id=target_node_id,
            feedback_type=fb_type,
            actor=actor,
            created_at=created_at or _utc_now_z(),
            query_ref=query_ref,
            reason=reason,
        )
        return event, False

    def record_feedback(
        self,
        target_node_id: str,
        feedback_type: FeedbackType | str,
        *,
        caller: VerifiedCaller | None = None,
        actor: str | None = None,
        query_ref: str | None = None,
        reason: str | None = None,
        created_at: str | None = None,
        idempotency_key: str | None = None,
        include_frozen: bool = False,
    ) -> FeedbackResult:
        """Record ``access``/``adopt`` (LTP) or ``wrong`` (immediate ``REJECT`` stop-loss)."""
        fb_type = _parse_feedback_type(feedback_type)
        verified = self._authenticate_caller(caller)
        base_key = validate_idempotency_key(idempotency_key)

        rec = self._store.get_node_record(target_node_id)
        if rec is None:
            raise NodeNotFoundError(f"Target node {target_node_id!r} does not exist")
        self._authorize_target_node(rec, verified=verified, include_frozen=include_frozen)

        resolved_actor = actor or (verified.profile.profile_id if verified is not None else "system")
        fb_idem_key = f"{base_key}:feedback" if base_key is not None else None
        fb_event, is_existing_fb = self._resolve_feedback_event(
            fb_idem_key=fb_idem_key,
            target_node_id=target_node_id,
            fb_type=fb_type,
            actor=resolved_actor,
            query_ref=query_ref,
            reason=reason,
            created_at=created_at,
        )

        state_event: StateEvent | None = None
        if fb_type == FeedbackType.WRONG:
            state_idem_key = f"{base_key}:state" if base_key is not None else None
            # Persist authoritative REJECT in state_events.jsonl FIRST so failed
            # transitions never leave stray WRONG lines in feedback.jsonl.
            state_event = self._store.reject_node(
                target_node_id,
                actor=resolved_actor,
                reason=reason or "negative feedback (wrong)",
                created_at=created_at,
                idempotency_key=state_idem_key,
            )
        elif not is_existing_fb and str(rec["effective_status"]) != EffectiveStatus.ACTIVE.value:
            raise FeedbackError(
                f"Cannot record {fb_type.value!r} feedback on non-active node "
                f"{target_node_id!r} (status={rec['effective_status']!r})."
            )

        write_res = self._store.append_feedback(fb_event, idempotency_key=fb_idem_key)
        updated = self._store.get_node_record(target_node_id) or rec
        return FeedbackResult(
            target_node_id=target_node_id,
            feedback_type=fb_type,
            actor=resolved_actor,
            feedback_event=fb_event,
            feedback_write=write_res,
            state_event=state_event,
            ltp_count=int(updated.get("ltp_count") or 0),
            effective_status=str(updated["effective_status"]),
            stopped_from_recall=fb_type == FeedbackType.WRONG,
        )


def memory_feedback(
    store: TransactionalStore,
    target_node_id: str,
    feedback_type: FeedbackType | str,
    *,
    caller: VerifiedCaller | None = None,
    caller_guard: CallerGuard | None = None,
    require_caller: bool = True,
    actor: str | None = None,
    query_ref: str | None = None,
    reason: str | None = None,
    created_at: str | None = None,
    idempotency_key: str | None = None,
    include_frozen: bool = False,
) -> FeedbackResult:
    """Convenience entry point wrapping ``FeedbackProcessor.record_feedback``."""
    processor = FeedbackProcessor(
        store, caller_guard=caller_guard, require_caller=require_caller
    )
    return processor.record_feedback(
        target_node_id,
        feedback_type,
        caller=caller,
        actor=actor,
        query_ref=query_ref,
        reason=reason,
        created_at=created_at,
        idempotency_key=idempotency_key,
        include_frozen=include_frozen,
    )


__all__ = [
    "FeedbackError",
    "FeedbackProcessor",
    "FeedbackResult",
    "memory_feedback",
]
