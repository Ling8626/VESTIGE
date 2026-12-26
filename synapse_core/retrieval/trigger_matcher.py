"""Jarvis evolution reserve contracts: multimodal envelope verifier & trigger simulator (Task 6.4).

Implements ``DEVELOPMENT_ROADMAP.md`` Task 6.4 and ``docs/ARCHITECTURE_v2.1.md``
(§1.1, §3.1, §4.2):
- Multimodal attachment integrity verifier aligned with ``ModalityAttachment`` and
  ``Memory Doctor`` Checks 4 & 5: validates local relative and ``file://`` attachment URIs
  through ``VaultPathGuard``, component-level symlink checks, and ``O_NOFOLLOW`` reads to
  detect missing files, SHA-256 fingerprint drift, declared size mismatches, and path
  traversal / symlink escapes without ever opening remote URLs.
- Pure-logic ``context_triggers`` matcher and noise-suppression simulator aligned with
  ``ContextTrigger``: enforces Stage-1 ``CallerGuard`` visibility filtering (capsule ACL,
  privacy ceiling, Frozen triple gate, 100% exclusion of ``vault_secret`` and non-active
  nodes), safe ASCII word-boundary & CJK matching, deterministic priority ordering, and
  100% accurate ``cooldown_sec``, daytime + cross-midnight ``quiet_hours``, and
  ``max_daily_fires`` daily-cap suppression with midnight reset.
- Strictly zero OS notifications, GUI popups, background daemons, network requests, or
  disk mutations; zero heavy ML/vector/web imports so CLI short commands stay zero-cold-load.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import stat
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone, tzinfo
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from synapse_core.config import (
    LegacyPlaceholderWriteError,
    PathBoundaryViolationError,
    VaultPathGuard,
)
from synapse_core.kernel.models import (
    ContextTrigger,
    MemoryNode,
    ModalityAttachment,
    PrivacyLevel,
)
from synapse_core.kernel.security import CallerGuard, VerifiedCaller
from synapse_core.storage.transactional_store import TransactionalStore

_URI_SCHEME_RE = re.compile(r"\A([A-Za-z][A-Za-z0-9+.-]*):")
_ASCII_ONLY_RE = re.compile(r"\A[\x20-\x7e]+\Z")
_QUIET_HOUR_RE = re.compile(r"\A([01][0-9]|2[0-3]):([0-5][0-9])\Z")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class AttachmentCheckStatus(StrEnum):
    OK = "ok"
    MISSING = "missing"
    HASH_MISMATCH = "hash_mismatch"
    SIZE_MISMATCH = "size_mismatch"
    UNSAFE_PATH = "unsafe_path"
    REMOTE_SKIPPED = "remote_skipped"


class TriggerDecisionStatus(StrEnum):
    FIRED = "fired"
    SUPPRESSED = "suppressed"


class SuppressionReason(StrEnum):
    QUIET_HOURS = "suppressed_quiet_hours"
    DAILY_CAP = "suppressed_daily_cap"
    COOLDOWN = "suppressed_cooldown"


@dataclass(frozen=True, slots=True)
class AttachmentCheckResult:
    """Deterministic integrity check outcome for a single ``ModalityAttachment``."""

    node_id: str | None
    uri: str
    modality: str
    mime_type: str
    encrypted: bool
    status: AttachmentCheckStatus
    expected_sha256: str
    actual_sha256: str | None
    expected_size_bytes: int | None
    actual_size_bytes: int | None
    hash_matched: bool | None
    size_matched: bool | None
    detail: str


@dataclass(frozen=True, slots=True)
class AttachmentAuditReport:
    """Aggregated integrity report over one node's or one vault's multimodal attachments."""

    items: tuple[AttachmentCheckResult, ...]
    ok_count: int
    missing_count: int
    hash_mismatch_count: int
    size_mismatch_count: int
    unsafe_path_count: int
    remote_skipped_count: int

    @property
    def all_valid(self) -> bool:
        return (
            self.missing_count == 0
            and self.hash_mismatch_count == 0
            and self.size_mismatch_count == 0
            and self.unsafe_path_count == 0
        )


@dataclass(frozen=True, slots=True)
class TriggerEvent:
    """Pure simulated context input driving ``TriggerMatcherSimulator``."""

    now: datetime | str
    text: str = ""
    intents: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()
    capsule_ids: tuple[str, ...] | None = None
    entity_ref: str | None = None
    context_id: str | None = None
    include_frozen: bool = False
    local_tz: tzinfo | None = None


@dataclass(frozen=True, slots=True)
class TriggerEvaluationItem:
    """Decision record for one matched ``ContextTrigger`` under frequency-control rules."""

    node_id: str
    trigger_index: int
    capsule_id: str
    capsule_status: str
    scope: str
    title: str
    priority: int
    matched_intents: tuple[str, ...]
    matched_keywords: tuple[str, ...]
    status: TriggerDecisionStatus
    suppression_reason: SuppressionReason | None
    all_suppression_reasons: tuple[SuppressionReason, ...]
    cooldown_sec: int
    remaining_cooldown_sec: float | None
    quiet_hours: tuple[str, str] | None
    max_daily_fires: int | None
    daily_fires_used: int


@dataclass(frozen=True, slots=True)
class TriggerSimulationResult:
    """Complete white-box output of a single simulated trigger evaluation tick."""

    evaluated_at_utc: str
    evaluated_local_day: str
    total_eligible_nodes: int
    fired: tuple[TriggerEvaluationItem, ...]
    suppressed: tuple[TriggerEvaluationItem, ...]
    all_matches: tuple[TriggerEvaluationItem, ...]


@dataclass(slots=True)
class _TriggerRuntimeState:
    last_fired_utc: datetime | None = None
    daily_fire_counts: dict[str, int] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Multimodal Envelope Path Safety & Integrity Verification
# ---------------------------------------------------------------------------


def _has_symlink_below_vault(resolved_vault: Path, raw_cand: Path) -> bool:
    """Return True if any path component strictly below ``resolved_vault`` is a symlink."""
    if not raw_cand.is_absolute():
        cur = resolved_vault
        for part in raw_cand.parts:
            if part == ".":
                continue
            if part == "..":
                if cur == resolved_vault:
                    return True
                cur = cur.parent
                continue
            cur = cur / part
            if cur.is_symlink():
                return True
        return False

    if raw_cand.is_symlink():
        return True
    parts = raw_cand.parts
    vault_anchor_idx: int | None = None
    cur = Path(parts[0])
    for idx in range(1, len(parts)):
        cur = cur / parts[idx]
        if cur.resolve(strict=False) == resolved_vault:
            vault_anchor_idx = idx
            break
    if vault_anchor_idx is None:
        return True
    walk = cur
    for part in parts[vault_anchor_idx + 1 :]:
        if part == ".":
            continue
        if part == "..":
            return True
        walk = walk / part
        if walk.is_symlink():
            return True
    return False


def _resolve_safe_attachment_path(
    vault_root: Path,
    raw_uri: str,
) -> tuple[str, Path | None, str]:
    """Classify an attachment URI as ``remote``, ``unsafe``, or ``local`` safe path."""
    ref = raw_uri.strip()
    if not ref or "\x00" in ref:
        return "unsafe", None, "Attachment URI is empty or contains null bytes."

    scheme_match = _URI_SCHEME_RE.match(ref)
    if scheme_match is not None:
        scheme = scheme_match.group(1).lower()
        if scheme != "file":
            return "remote", None, f"Skipped non-local URI scheme '{scheme}:'."
        parsed = urlparse(ref)
        if parsed.netloc not in ("", "localhost"):
            return "unsafe", None, f"Rejected non-local file:// host {parsed.netloc!r}."
        raw_path_str = unquote(parsed.path)
        if not raw_path_str or "\x00" in raw_path_str:
            return "unsafe", None, "file:// URI path is empty or contains null bytes."
    else:
        raw_path_str = ref

    raw_vault = Path(vault_root).expanduser()
    if raw_vault.is_symlink():
        return "unsafe", None, f"Refusing symlink vault_root: {raw_vault}"
    resolved_vault = raw_vault.resolve(strict=False)
    cand = Path(raw_path_str).expanduser()
    try:
        safe_resolved = VaultPathGuard.assert_safe_write_path(resolved_vault, cand)
    except (PathBoundaryViolationError, LegacyPlaceholderWriteError) as exc:
        return "unsafe", None, str(exc)

    if _has_symlink_below_vault(resolved_vault, cand):
        return "unsafe", None, f"Symlink component rejected along attachment path: {raw_uri!r}"

    return "local", safe_resolved, "ok"


def _read_regular_file_sha_and_size(path: Path) -> tuple[str, str | None, int | None, str]:
    """Open ``path`` with ``O_NOFOLLOW``, verify regular file, and compute SHA-256 + size."""
    flags = os.O_RDONLY | _O_NOFOLLOW
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        return "missing", None, None, f"Attachment file missing on disk: {path.name}"
    except NotADirectoryError:
        return "missing", None, None, f"Attachment parent path is not a directory: {path.name}"
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return "unsafe", None, None, f"Refused symlink target via O_NOFOLLOW: {path.name}"
        return "unsafe", None, None, f"Unable to open attachment safely ({exc.errno}): {path.name}"

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return "unsafe", None, None, f"Attachment target is not a regular file: {path.name}"
        hasher = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb", closefd=True) as fh:
            while chunk := fh.read(65536):
                hasher.update(chunk)
                total += len(chunk)
        return "ok", hasher.hexdigest(), total, "ok"
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _make_attachment_result(
    attachment: ModalityAttachment,
    *,
    node_id: str | None,
    status: AttachmentCheckStatus,
    detail: str,
    actual_sha256: str | None = None,
    actual_size_bytes: int | None = None,
    hash_matched: bool | None = None,
    size_matched: bool | None = None,
) -> AttachmentCheckResult:
    return AttachmentCheckResult(
        node_id=node_id,
        uri=attachment.uri,
        modality=attachment.modality.value,
        mime_type=attachment.mime_type,
        encrypted=attachment.encrypted,
        status=status,
        expected_sha256=attachment.sha256,
        actual_sha256=actual_sha256,
        expected_size_bytes=attachment.size_bytes,
        actual_size_bytes=actual_size_bytes,
        hash_matched=hash_matched,
        size_matched=size_matched,
        detail=detail,
    )


def verify_attachment(
    vault_root: Path,
    attachment: ModalityAttachment,
    *,
    node_id: str | None = None,
) -> AttachmentCheckResult:
    """Verify one ``ModalityAttachment`` against local disk safely without network I/O."""
    kind, safe_path, reason = _resolve_safe_attachment_path(vault_root, attachment.uri)
    if kind == "remote":
        return _make_attachment_result(
            attachment, node_id=node_id, status=AttachmentCheckStatus.REMOTE_SKIPPED, detail=reason
        )
    if kind == "unsafe" or safe_path is None:
        return _make_attachment_result(
            attachment, node_id=node_id, status=AttachmentCheckStatus.UNSAFE_PATH, detail=reason
        )

    read_status, actual_sha, actual_size, read_msg = _read_regular_file_sha_and_size(safe_path)
    if read_status == "missing":
        return _make_attachment_result(
            attachment,
            node_id=node_id,
            status=AttachmentCheckStatus.MISSING,
            detail=read_msg,
            hash_matched=False,
            size_matched=False if attachment.size_bytes is not None else None,
        )
    if read_status != "ok" or actual_sha is None or actual_size is None:
        return _make_attachment_result(
            attachment, node_id=node_id, status=AttachmentCheckStatus.UNSAFE_PATH, detail=read_msg
        )

    if attachment.encrypted:
        return _make_attachment_result(
            attachment,
            node_id=node_id,
            status=AttachmentCheckStatus.OK,
            detail="Encrypted attachment file exists within vault boundary (aligned with Doctor).",
            actual_sha256=actual_sha,
            actual_size_bytes=actual_size,
        )

    hash_ok = actual_sha == attachment.sha256
    size_ok = None if attachment.size_bytes is None else (actual_size == attachment.size_bytes)
    if not hash_ok:
        status = AttachmentCheckStatus.HASH_MISMATCH
        detail = "Attachment SHA-256 fingerprint mismatch."
    elif size_ok is False:
        status = AttachmentCheckStatus.SIZE_MISMATCH
        detail = (
            f"Attachment byte size mismatch: expected {attachment.size_bytes}, observed {actual_size}."
        )
    else:
        status = AttachmentCheckStatus.OK
        detail = "Attachment SHA-256 and size verified."

    return _make_attachment_result(
        attachment,
        node_id=node_id,
        status=status,
        detail=detail,
        actual_sha256=actual_sha,
        actual_size_bytes=actual_size,
        hash_matched=hash_ok,
        size_matched=size_ok,
    )


def _summarize_attachment_results(items: Sequence[AttachmentCheckResult]) -> AttachmentAuditReport:
    counts = {st: 0 for st in AttachmentCheckStatus}
    for item in items:
        counts[item.status] += 1
    return AttachmentAuditReport(
        items=tuple(items),
        ok_count=counts[AttachmentCheckStatus.OK],
        missing_count=counts[AttachmentCheckStatus.MISSING],
        hash_mismatch_count=counts[AttachmentCheckStatus.HASH_MISMATCH],
        size_mismatch_count=counts[AttachmentCheckStatus.SIZE_MISMATCH],
        unsafe_path_count=counts[AttachmentCheckStatus.UNSAFE_PATH],
        remote_skipped_count=counts[AttachmentCheckStatus.REMOTE_SKIPPED],
    )


def verify_node_modalities(vault_root: Path, node: MemoryNode) -> AttachmentAuditReport:
    """Verify every ``ModalityAttachment`` declared on ``node``."""
    results = [verify_attachment(vault_root, att, node_id=node.id) for att in node.modalities]
    return _summarize_attachment_results(results)


def _load_authorized_active_rows(
    store: TransactionalStore,
    *,
    caller: VerifiedCaller,
    caller_guard: CallerGuard,
    capsule_ids: Collection[str] | None,
    include_frozen: bool,
    entity_ref: str | None,
    context_id: str | None,
    require_column_not_null: str,
) -> list[dict[str, Any]]:
    """Read-only Stage-1 CallerGuard-filtered load of active non-secret nodes from ``index.db``."""
    verified = caller_guard.assert_verified_caller(caller)
    eff_allow_frozen = caller_guard.can_penetrate_frozen(verified, include_frozen=include_frozen)
    eff_caps = caller_guard.effective_allowed_capsules(verified, requested=capsule_ids)
    allowed_priv: tuple[str, ...] = (
        (PrivacyLevel.PUBLIC.value,)
        if verified.profile.max_privacy_level == PrivacyLevel.PUBLIC
        else (PrivacyLevel.PUBLIC.value, PrivacyLevel.PERSONAL.value)
    )

    priv_holders = ", ".join("?" for _ in allowed_priv)
    clauses: list[str] = [
        "m.effective_status = 'active'",
        f"m.privacy_level IN ({priv_holders})",
        f"m.{require_column_not_null} IS NOT NULL",
    ]
    params: list[Any] = list(allowed_priv)

    if eff_allow_frozen:
        clauses.append("(m.scope = 'core_self' OR c.capsule_status IN ('active', 'distilling', 'frozen'))")
    else:
        clauses.append("(m.scope = 'core_self' OR c.capsule_status IN ('active', 'distilling'))")

    if eff_caps is not None:
        if not eff_caps:
            return []
        sorted_caps = sorted(eff_caps)
        cap_holders = ", ".join("?" for _ in sorted_caps)
        clauses.append(f"m.capsule_id IN ({cap_holders})")
        params.extend(sorted_caps)

    if entity_ref is not None:
        clauses.append("m.entity_ref = ?")
        params.append(entity_ref)

    if context_id is None:
        clauses.append("m.binding_scope != 'context_override'")
    else:
        clauses.append("(m.binding_scope != 'context_override' OR m.context_id = ?)")
        params.append(context_id)

    sql = (
        "SELECT m.id, m.capsule_id, m.scope, m.title, m.modalities_json, m.context_triggers_json, "
        "COALESCE(c.capsule_status, 'active') AS capsule_status "
        "FROM memory_nodes m "
        "LEFT JOIN capsules c ON c.capsule_id = m.capsule_id "
        f"WHERE {' AND '.join(clauses)} ORDER BY m.id ASC"
    )
    with store.repository.sqlite.connect() as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


def verify_vault_attachments(
    store: TransactionalStore,
    *,
    caller: VerifiedCaller,
    capsule_ids: Collection[str] | None = None,
    include_frozen: bool = False,
    caller_guard: CallerGuard | None = None,
) -> AttachmentAuditReport:
    """Audit all multimodal attachments belonging to CallerGuard-authorized active non-secret nodes."""
    store.assert_ready_for_service()
    guard = caller_guard or CallerGuard()
    rows = _load_authorized_active_rows(
        store,
        caller=caller,
        caller_guard=guard,
        capsule_ids=capsule_ids,
        include_frozen=include_frozen,
        entity_ref=None,
        context_id=None,
        require_column_not_null="modalities_json",
    )
    items: list[AttachmentCheckResult] = []
    for row in rows:
        raw_json = row.get("modalities_json")
        if not raw_json:
            continue
        parsed = json.loads(str(raw_json))
        if not isinstance(parsed, list):
            continue
        nid = str(row["id"])
        for entry in parsed:
            att = ModalityAttachment.model_validate(entry)
            items.append(verify_attachment(store.config.vault_root, att, node_id=nid))
    return _summarize_attachment_results(items)


# ---------------------------------------------------------------------------
# Pure-Logic Context Trigger Matching & Noise-Suppression Simulator
# ---------------------------------------------------------------------------


def _parse_aware_timestamp(raw: datetime | str) -> datetime:
    if isinstance(raw, datetime):
        if raw.tzinfo is None or raw.utcoffset() is None:
            raise ValueError("Simulated timestamp 'now' must be timezone-aware.")
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(f"Invalid ISO-8601 timestamp: {raw!r}") from exc
        if dt.tzinfo is None or dt.utcoffset() is None:
            raise ValueError("Simulated timestamp string must include timezone ('Z' or offset).")
        return dt
    raise ValueError("Simulated timestamp 'now' must be a timezone-aware datetime or ISO-8601 string.")


def _hhmm_to_seconds(hhmm: str) -> int:
    match = _QUIET_HOUR_RE.fullmatch(hhmm)
    if match is None:
        raise ValueError(f"quiet_hours boundary must match 24-hour 'HH:MM': {hhmm!r}")
    return int(match.group(1)) * 3600 + int(match.group(2)) * 60


def is_within_quiet_hours(local_dt: datetime, quiet_hours: tuple[str, str]) -> bool:
    """Evaluate half-open ``[start, end)`` quiet window supporting both daytime & cross-midnight."""
    if local_dt.tzinfo is None or local_dt.utcoffset() is None:
        raise ValueError("local_dt must be timezone-aware.")
    start_sec = _hhmm_to_seconds(quiet_hours[0])
    end_sec = _hhmm_to_seconds(quiet_hours[1])
    if start_sec == end_sec:
        raise ValueError("quiet_hours start and end must differ.")
    cur_sec = (
        local_dt.hour * 3600
        + local_dt.minute * 60
        + local_dt.second
        + local_dt.microsecond / 1_000_000.0
    )
    if start_sec < end_sec:
        return start_sec <= cur_sec < end_sec
    return cur_sec >= start_sec or cur_sec < end_sec


def _keyword_matches_text(keyword: str, text: str, text_lower: str) -> bool:
    kw = keyword.strip()
    if not kw or not text:
        return False
    if _ASCII_ONLY_RE.fullmatch(kw):
        pattern = r"(?<![A-Za-z0-9_.-])" + re.escape(kw) + r"(?![A-Za-z0-9_.-])"
        return re.search(pattern, text, flags=re.IGNORECASE) is not None
    return kw.lower() in text_lower


def _match_single_trigger(
    trigger: ContextTrigger,
    *,
    text: str,
    text_lower: str,
    intent_set: frozenset[str],
    keyword_set: frozenset[str],
) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    hit_intents = tuple(
        sorted({intent for intent in trigger.intents if intent.lower() in intent_set})
    )
    hit_keywords = tuple(
        sorted(
            {
                kw
                for kw in trigger.keywords
                if kw.lower() in keyword_set or _keyword_matches_text(kw, text, text_lower)
            }
        )
    )
    if not hit_intents and not hit_keywords:
        return None
    return hit_intents, hit_keywords


def _evaluate_suppression_rules(
    trigger: ContextTrigger,
    state: _TriggerRuntimeState,
    *,
    now_utc: datetime,
    local_now: datetime,
    local_day: str,
) -> tuple[tuple[SuppressionReason, ...], float | None, int]:
    """Return ``(active_suppression_reasons, remaining_cooldown_sec, daily_fires_used)``."""
    reasons: list[SuppressionReason] = []
    fires_today = state.daily_fire_counts.get(local_day, 0)
    remaining_cd: float | None = None

    if trigger.quiet_hours is not None and is_within_quiet_hours(local_now, trigger.quiet_hours):
        reasons.append(SuppressionReason.QUIET_HOURS)

    if trigger.max_daily_fires is not None and fires_today >= trigger.max_daily_fires:
        reasons.append(SuppressionReason.DAILY_CAP)

    if trigger.cooldown_sec > 0 and state.last_fired_utc is not None:
        elapsed = (now_utc - state.last_fired_utc).total_seconds()
        if elapsed < float(trigger.cooldown_sec):
            remaining_cd = max(0.0, float(trigger.cooldown_sec) - elapsed)
            reasons.append(SuppressionReason.COOLDOWN)

    return tuple(reasons), remaining_cd, fires_today


class TriggerMatcherSimulator:
    """Pure in-memory ``context_triggers`` matcher & noise-suppression simulator (zero disk I/O)."""

    def __init__(
        self,
        store: TransactionalStore,
        *,
        caller_guard: CallerGuard | None = None,
    ) -> None:
        store.assert_ready_for_service()
        self._store = store
        self._guard = caller_guard or CallerGuard()
        self._state: dict[tuple[str, int], _TriggerRuntimeState] = {}

    def reset(self) -> None:
        """Clear all simulated in-memory cooldown and daily fire-count state."""
        self._state.clear()

    def get_fire_count(self, node_id: str, local_day: str, *, trigger_index: int = 0) -> int:
        """Return simulated successful fire count for ``(node_id, trigger_index)`` on ``local_day``."""
        st = self._state.get((node_id, trigger_index))
        return 0 if st is None else st.daily_fire_counts.get(local_day, 0)

    def _collect_matched_candidates(
        self,
        rows: Sequence[Mapping[str, Any]],
        event: TriggerEvent,
    ) -> list[tuple[Mapping[str, Any], int, ContextTrigger, tuple[str, ...], tuple[str, ...]]]:
        text = event.text or ""
        text_lower = text.lower()
        intent_set = frozenset(i.strip().lower() for i in event.intents if i and i.strip())
        keyword_set = frozenset(k.strip().lower() for k in event.keywords if k and k.strip())
        if not text and not intent_set and not keyword_set:
            return []

        matched: list[
            tuple[Mapping[str, Any], int, ContextTrigger, tuple[str, ...], tuple[str, ...]]
        ] = []
        for row in rows:
            raw_json = row.get("context_triggers_json")
            if not raw_json:
                continue
            parsed = json.loads(str(raw_json))
            if not isinstance(parsed, list):
                continue
            for trig_idx, trig_raw in enumerate(parsed):
                trig = ContextTrigger.model_validate(trig_raw)
                hit = _match_single_trigger(
                    trig,
                    text=text,
                    text_lower=text_lower,
                    intent_set=intent_set,
                    keyword_set=keyword_set,
                )
                if hit is not None:
                    matched.append((row, trig_idx, trig, hit[0], hit[1]))

        matched.sort(key=lambda item: (-item[2].priority, str(item[0]["id"]), item[1]))
        return matched

    def evaluate(
        self,
        event: TriggerEvent,
        *,
        caller: VerifiedCaller,
        record_fires: bool = True,
    ) -> TriggerSimulationResult:
        """Evaluate ``event`` against CallerGuard-visible active triggers under pure logic rules."""
        parsed_now = _parse_aware_timestamp(event.now)
        now_utc = parsed_now.astimezone(timezone.utc)
        local_now = parsed_now.astimezone(event.local_tz) if event.local_tz is not None else parsed_now
        local_day = local_now.date().isoformat()

        rows = _load_authorized_active_rows(
            self._store,
            caller=caller,
            caller_guard=self._guard,
            capsule_ids=event.capsule_ids,
            include_frozen=event.include_frozen,
            entity_ref=event.entity_ref,
            context_id=event.context_id,
            require_column_not_null="context_triggers_json",
        )
        candidates = self._collect_matched_candidates(rows, event)

        fired: list[TriggerEvaluationItem] = []
        suppressed: list[TriggerEvaluationItem] = []
        all_items: list[TriggerEvaluationItem] = []

        for row, trig_idx, trig, hit_intents, hit_keywords in candidates:
            nid = str(row["id"])
            key = (nid, trig_idx)
            st = self._state.get(key) or _TriggerRuntimeState()
            reasons, remaining_cd, fires_today = _evaluate_suppression_rules(
                trig, st, now_utc=now_utc, local_now=local_now, local_day=local_day
            )
            if reasons:
                item = TriggerEvaluationItem(
                    node_id=nid,
                    trigger_index=trig_idx,
                    capsule_id=str(row["capsule_id"]),
                    capsule_status=str(row["capsule_status"]),
                    scope=str(row["scope"]),
                    title=str(row["title"]),
                    priority=trig.priority,
                    matched_intents=hit_intents,
                    matched_keywords=hit_keywords,
                    status=TriggerDecisionStatus.SUPPRESSED,
                    suppression_reason=reasons[0],
                    all_suppression_reasons=reasons,
                    cooldown_sec=trig.cooldown_sec,
                    remaining_cooldown_sec=remaining_cd,
                    quiet_hours=trig.quiet_hours,
                    max_daily_fires=trig.max_daily_fires,
                    daily_fires_used=fires_today,
                )
                suppressed.append(item)
            else:
                new_daily_count = fires_today + 1
                if record_fires:
                    if key not in self._state:
                        self._state[key] = st
                    st.last_fired_utc = now_utc
                    st.daily_fire_counts[local_day] = new_daily_count
                item = TriggerEvaluationItem(
                    node_id=nid,
                    trigger_index=trig_idx,
                    capsule_id=str(row["capsule_id"]),
                    capsule_status=str(row["capsule_status"]),
                    scope=str(row["scope"]),
                    title=str(row["title"]),
                    priority=trig.priority,
                    matched_intents=hit_intents,
                    matched_keywords=hit_keywords,
                    status=TriggerDecisionStatus.FIRED,
                    suppression_reason=None,
                    all_suppression_reasons=(),
                    cooldown_sec=trig.cooldown_sec,
                    remaining_cooldown_sec=None,
                    quiet_hours=trig.quiet_hours,
                    max_daily_fires=trig.max_daily_fires,
                    daily_fires_used=new_daily_count,
                )
                fired.append(item)
            all_items.append(item)

        return TriggerSimulationResult(
            evaluated_at_utc=now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            evaluated_local_day=local_day,
            total_eligible_nodes=len(rows),
            fired=tuple(fired),
            suppressed=tuple(suppressed),
            all_matches=tuple(all_items),
        )

    def simulate_sequence(
        self,
        events: Sequence[TriggerEvent],
        *,
        caller: VerifiedCaller,
        record_fires: bool = True,
    ) -> list[TriggerSimulationResult]:
        """Run a deterministic sequence of simulated ``TriggerEvent`` ticks."""
        return [self.evaluate(evt, caller=caller, record_fires=record_fires) for evt in events]


__all__ = [
    "AttachmentAuditReport",
    "AttachmentCheckResult",
    "AttachmentCheckStatus",
    "SuppressionReason",
    "TriggerDecisionStatus",
    "TriggerEvaluationItem",
    "TriggerEvent",
    "TriggerMatcherSimulator",
    "TriggerSimulationResult",
    "is_within_quiet_hours",
    "verify_attachment",
    "verify_node_modalities",
    "verify_vault_attachments",
]
