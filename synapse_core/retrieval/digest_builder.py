"""Session Context Digest builder with strict token budget & passive triggers (Task 4.3).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.1, §2.1, §3.1, §4.2, §4.3) and
``DEVELOPMENT_ROADMAP.md`` Task 4.3:
- Enforces Stage-1 ``CallerGuard`` hard filtering (``require_caller=True`` by default,
  anti-forgery, Frozen triple gate, privacy ceiling, capsule/entity ACL, unconditional
  ``vault_secret`` exclusion, and ``context_override`` isolation).
- Performs Phase 4.3 passive opening ``context_triggers`` matching (``intents``,
  boundary-safe ``keywords``, and ``priority`` ranking) strictly over eligible active nodes.
- Prioritizes matching ``[ACTIVE_CONTEXT_OVERRIDE]`` with folded ``[ENTITY_DEFAULT]``,
  trigger-matched guidance, ``Core Self`` verified principles, and high-retention active nodes.
- Guarantees strict token-budget compliance (``used_tokens <= max_tokens``) and mandatory
  cognitive badges on every emitted item.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from synapse_core.kernel.decay import compute_actr_retention
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleStatus,
    PrivacyLevel,
    RigorProfile,
    SpaceScope,
    Zone,
)
from synapse_core.kernel.security import CallerAuthError, CallerGuard, VerifiedCaller
from synapse_core.kernel.spaces import FROZEN_HISTORICAL_TAG
from synapse_core.retrieval.evidence_formatter import (
    ACTIVE_CONTEXT_OVERRIDE_BADGE,
    ENTITY_DEFAULT_BADGE,
    TRUST_BADGES,
    FoldedDefaultReference,
)
from synapse_core.storage.transactional_store import TransactionalStore

TRIGGER_MATCHED_BADGE = "[TRIGGER_MATCHED]"

_TRUST_RANK: dict[str, int] = {"verified": 3, "observed": 2, "inferred": 1}
_TOKEN_UNIT_RE = re.compile(r"[\u4e00-\u9fff\u3400-\u4dbf]|[A-Za-z0-9]+|[^\s]")
_ASCII_ONLY_RE = re.compile(r"\A[\x20-\x7e]+\Z")

SlotKey = tuple[str, str | None, str]


@dataclass(frozen=True, slots=True)
class TriggerMatchInfo:
    """Passive opening ``context_triggers`` match provenance for a digest item."""

    matched_intents: tuple[str, ...]
    matched_keywords: tuple[str, ...]
    max_priority: int


@dataclass(frozen=True, slots=True)
class DigestItem:
    """Single cognitive entry selected into a session ``ContextDigest``."""

    node_id: str
    capsule_id: str
    capsule_status: str
    scope: str
    entity_ref: str | None
    binding_scope: str
    slot_key: str | None
    context_id: str | None
    title: str
    content: str
    trust_tier: str
    badges: tuple[str, ...]
    ltp_count: int
    r_actr: float
    trigger_match: TriggerMatchInfo | None = None
    folded_entity_default: FoldedDefaultReference | None = None
    truncated_content: bool = False
    estimated_tokens: int = 0


@dataclass(frozen=True, slots=True)
class ContextDigest:
    """Budget-strict rendered session digest with structured items and trigger provenance."""

    items: tuple[DigestItem, ...]
    rendered_text: str
    max_tokens: int
    used_tokens: int
    truncated: bool
    total_eligible: int
    omitted_count: int
    triggered_node_ids: tuple[str, ...]


def estimate_tokens(text: str) -> int:
    """Conservative, deterministic offline multilingual token estimator (zero ML cold-load)."""
    if not text:
        return 0
    total = 0
    for match in _TOKEN_UNIT_RE.finditer(text):
        piece = match.group(0)
        total += 1 if len(piece) == 1 else max(1, (len(piece) + 3) // 4)
    return total


def _keyword_matches_text(keyword: str, opening_text: str, opening_lower: str) -> bool:
    kw = keyword.strip()
    if not kw or not opening_text:
        return False
    if _ASCII_ONLY_RE.fullmatch(kw):
        pattern = r"(?<![A-Za-z0-9_.-])" + re.escape(kw) + r"(?![A-Za-z0-9_.-])"
        return re.search(pattern, opening_text, flags=re.IGNORECASE) is not None
    return kw.lower() in opening_lower


def _match_node_triggers(
    triggers_json: str | None,
    *,
    opening_text: str,
    opening_lower: str,
    intent_set: frozenset[str],
    keyword_set: frozenset[str],
) -> TriggerMatchInfo | None:
    if not triggers_json or (not opening_text and not intent_set and not keyword_set):
        return None
    try:
        raw_triggers = json.loads(triggers_json)
    except (TypeError, ValueError):
        return None
    if not isinstance(raw_triggers, list) or not raw_triggers:
        return None

    matched_intents: set[str] = set()
    matched_keywords: set[str] = set()
    max_priority = -1

    for trig in raw_triggers:
        if not isinstance(trig, Mapping):
            continue
        t_intents = [str(i).strip() for i in (trig.get("intents") or ()) if str(i).strip()]
        t_keywords = [str(k).strip() for k in (trig.get("keywords") or ()) if str(k).strip()]
        hit_intents = [i for i in t_intents if i.lower() in intent_set]
        hit_keywords = [
            k
            for k in t_keywords
            if k.lower() in keyword_set or _keyword_matches_text(k, opening_text, opening_lower)
        ]
        if hit_intents or hit_keywords:
            matched_intents.update(hit_intents)
            matched_keywords.update(hit_keywords)
            prio = int(trig.get("priority") or 0)
            if prio > max_priority:
                max_priority = prio

    if max_priority < 0:
        return None
    return TriggerMatchInfo(
        matched_intents=tuple(sorted(matched_intents)),
        matched_keywords=tuple(sorted(matched_keywords)),
        max_priority=max_priority,
    )


def _build_badges(
    trust_tier: str,
    binding_scope: str,
    capsule_status: str,
    *,
    is_active_override: bool,
    is_triggered: bool,
) -> tuple[str, ...]:
    trust_badge = TRUST_BADGES.get(trust_tier)
    if trust_badge is None:
        raise ValueError(f"Unknown trust_tier {trust_tier!r} in digest item")
    badges: list[str] = [trust_badge]
    if is_active_override:
        badges.append(ACTIVE_CONTEXT_OVERRIDE_BADGE)
    elif binding_scope == BindingScope.ENTITY_DEFAULT.value:
        badges.append(ENTITY_DEFAULT_BADGE)
    if is_triggered:
        badges.append(TRIGGER_MATCHED_BADGE)
    if capsule_status == CapsuleStatus.FROZEN.value:
        badges.append(FROZEN_HISTORICAL_TAG)
    return tuple(badges)


def _render_item_line(
    badges: Sequence[str],
    title: str,
    content: str,
    folded_default: FoldedDefaultReference | None,
    *,
    include_folded: bool = True,
) -> str:
    prefix = f"- {' '.join(badges)} {title}: {content}"
    if include_folded and folded_default is not None:
        def_badges = " ".join(folded_default.badges)
        prefix += f" (Default: {def_badges} {folded_default.title}: {folded_default.content})"
    return prefix


def _fit_truncated_line(
    existing_lines: Sequence[str],
    *,
    badges: Sequence[str],
    title: str,
    content: str,
    folded_default: FoldedDefaultReference | None,
    max_tokens: int,
    counter: Callable[[str], int],
) -> tuple[str, str] | None:
    """Binary-search largest content prefix whose rendered line fits within ``max_tokens``."""
    base_prefix = "\n".join(existing_lines)
    sep = "\n" if existing_lines else ""

    def _fits(cand_line: str) -> bool:
        return counter(f"{base_prefix}{sep}{cand_line}") <= max_tokens

    # Try keeping folded default first, then fall back to main entry without inline folded text.
    for inc_folded in (True, False) if folded_default is not None else (False,):
        full_line = _render_item_line(badges, title, content, folded_default, include_folded=inc_folded)
        if _fits(full_line):
            return full_line, content
        if len(content) <= 1:
            continue

        lo, hi = 1, len(content) - 1
        best: tuple[str, str] | None = None
        while lo <= hi:
            mid = (lo + hi) // 2
            snippet = content[:mid].rstrip() + "..."
            cand = _render_item_line(badges, title, snippet, folded_default, include_folded=inc_folded)
            if _fits(cand):
                best = (cand, snippet)
                lo = mid + 1
            else:
                hi = mid - 1
        if best is not None:
            return best
    return None


class ContextDigestBuilder:
    """Token-budget-strict session digest builder with Stage-1 ``CallerGuard`` enforcement."""

    def __init__(
        self,
        store: TransactionalStore,
        *,
        caller_guard: CallerGuard | None = None,
        require_caller: bool = True,
        token_counter: Callable[[str], int] | None = None,
    ) -> None:
        store.assert_ready_for_service()
        self._store = store
        self._caller_guard = caller_guard or CallerGuard()
        self._require_caller = bool(require_caller)
        self._token_counter = token_counter or estimate_tokens

    def _resolve_access(
        self,
        *,
        caller: VerifiedCaller | None,
        capsule_ids: Collection[str] | None,
        include_core_self: bool,
        include_frozen: bool,
        allow_frozen_read: bool,
        allowed_capsules: Collection[str] | None,
    ) -> tuple[bool, set[str] | None, tuple[str, ...], bool]:
        if self._require_caller and caller is None:
            raise CallerAuthError("ContextDigestBuilder requires an authenticated VerifiedCaller.")

        if caller is not None:
            verified = self._caller_guard.assert_verified_caller(caller)
            eff_allow_frozen = self._caller_guard.can_penetrate_frozen(
                verified, include_frozen=include_frozen
            )
            eff_caps = self._caller_guard.effective_allowed_capsules(verified, requested=capsule_ids)
            if allowed_capsules is not None:
                req = set(allowed_capsules)
                eff_caps = req if eff_caps is None else (eff_caps & req)
            if verified.profile.max_privacy_level == PrivacyLevel.PUBLIC:
                allowed_priv: tuple[str, ...] = (PrivacyLevel.PUBLIC.value,)
            else:
                allowed_priv = (PrivacyLevel.PUBLIC.value, PrivacyLevel.PERSONAL.value)
        else:
            eff_allow_frozen = bool(include_frozen and allow_frozen_read)
            eff_caps = set(capsule_ids) if capsule_ids is not None else None
            if allowed_capsules is not None:
                req = set(allowed_capsules)
                eff_caps = req if eff_caps is None else (eff_caps & req)
            allowed_priv = (PrivacyLevel.PUBLIC.value, PrivacyLevel.PERSONAL.value)

        exclude_core = not include_core_self
        if exclude_core and eff_caps is not None:
            eff_caps.discard("core_self")
        return eff_allow_frozen, eff_caps, allowed_priv, exclude_core

    def _load_eligible_rows(
        self,
        *,
        eff_allow_frozen: bool,
        eff_allowed_caps: set[str] | None,
        allowed_privacy: tuple[str, ...],
        exclude_core_self: bool,
        entity_ref: str | None,
        context_id: str | None,
    ) -> tuple[list[dict[str, Any]], dict[str, RigorProfile]]:
        priv_holders = ", ".join("?" for _ in allowed_privacy)
        clauses: list[str] = [
            "m.effective_status = 'active'",
            f"m.privacy_level IN ({priv_holders})",
        ]
        params: list[Any] = list(allowed_privacy)

        if eff_allow_frozen:
            clauses.append("(m.scope = 'core_self' OR c.capsule_status IN ('active', 'distilling', 'frozen'))")
        else:
            clauses.append("(m.scope = 'core_self' OR c.capsule_status IN ('active', 'distilling'))")

        if exclude_core_self:
            clauses.append("m.capsule_id != 'core_self'")

        if eff_allowed_caps is not None:
            if not eff_allowed_caps:
                clauses.append("1 = 0")
            else:
                sorted_caps = sorted(eff_allowed_caps)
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
            "SELECT m.*, COALESCE(c.capsule_status, 'active') AS capsule_status, "
            "c.rigor_profile AS rigor_profile "
            "FROM memory_nodes m "
            "LEFT JOIN capsules c ON c.capsule_id = m.capsule_id "
            f"WHERE {' AND '.join(clauses)} ORDER BY m.id ASC"
        )
        rows: list[dict[str, Any]] = []
        rigor_map: dict[str, RigorProfile] = {}
        with self._store.repository.sqlite.connect() as conn:
            for row in conn.execute(sql, params):
                rec = dict(row)
                rows.append(rec)
                cid = str(rec["capsule_id"])
                if cid != "core_self" and rec.get("rigor_profile"):
                    rigor_map[cid] = RigorProfile(str(rec["rigor_profile"]))
        return rows, rigor_map

    @staticmethod
    def _index_slots(
        rows: Sequence[dict[str, Any]],
        context_id: str | None,
    ) -> tuple[dict[SlotKey, dict[str, Any]], set[str]]:
        defaults_by_slot: dict[SlotKey, dict[str, Any]] = {}
        override_slots: set[SlotKey] = set()
        for rec in rows:
            sk_val = rec.get("slot_key")
            if not sk_val:
                continue
            sk: SlotKey = (str(rec["capsule_id"]), rec.get("entity_ref"), str(sk_val))
            bscope = str(rec["binding_scope"])
            if bscope == BindingScope.ENTITY_DEFAULT.value:
                defaults_by_slot[sk] = rec
            elif (
                context_id is not None
                and bscope == BindingScope.CONTEXT_OVERRIDE.value
                and rec.get("context_id") == context_id
            ):
                override_slots.add(sk)
        folded_ids = {
            str(defaults_by_slot[sk]["id"]) for sk in override_slots if sk in defaults_by_slot
        }
        return defaults_by_slot, folded_ids

    @staticmethod
    def _build_folded_default(
        rec: Mapping[str, Any],
        defaults_by_slot: Mapping[SlotKey, dict[str, Any]],
    ) -> FoldedDefaultReference | None:
        if not rec.get("slot_key"):
            return None
        sk: SlotKey = (str(rec["capsule_id"]), rec.get("entity_ref"), str(rec["slot_key"]))
        comp = defaults_by_slot.get(sk)
        if comp is None:
            return None
        comp_tier = str(comp["trust_tier"])
        return FoldedDefaultReference(
            node_id=str(comp["id"]),
            title=str(comp["title"]),
            content=str(comp["content"]),
            trust_tier=comp_tier,
            badges=_build_badges(
                comp_tier,
                BindingScope.ENTITY_DEFAULT.value,
                str(comp["capsule_status"]),
                is_active_override=False,
                is_triggered=False,
            ),
        )

    def _prepare_ranked_candidates(
        self,
        rows: Sequence[dict[str, Any]],
        rigor_map: Mapping[str, RigorProfile],
        *,
        context_id: str | None,
        opening_text: str,
        intent_set: frozenset[str],
        keyword_set: frozenset[str],
        now: datetime | str | None,
        simulated_offset_days: float,
    ) -> list[tuple[tuple[Any, ...], DigestItem]]:
        opening_lower = opening_text.lower()
        defaults_by_slot, folded_default_ids = self._index_slots(rows, context_id)
        ranked: list[tuple[tuple[Any, ...], DigestItem]] = []

        for rec in rows:
            nid = str(rec["id"])
            if nid in folded_default_ids:
                continue
            cid = str(rec["capsule_id"])
            bscope = str(rec["binding_scope"])
            is_override = (
                context_id is not None
                and bscope == BindingScope.CONTEXT_OVERRIDE.value
                and rec.get("context_id") == context_id
            )
            folded_ref = self._build_folded_default(rec, defaults_by_slot) if is_override else None
            t_match = _match_node_triggers(
                rec.get("context_triggers_json"),
                opening_text=opening_text,
                opening_lower=opening_lower,
                intent_set=intent_set,
                keyword_set=keyword_set,
            )
            rigor = None if rec["scope"] == SpaceScope.CORE_SELF.value else rigor_map.get(cid, RigorProfile.BALANCED)
            zone = Zone(str(rec["zone"])) if rec.get("zone") else None
            r_actr = compute_actr_retention(
                immune=bool(rec["immune"]),
                last_timestamp=rec.get("last_accessed_at") or rec.get("created_at"),
                now=now,
                simulated_offset_days=simulated_offset_days,
                ltp_count=int(rec.get("ltp_count") or 0),
                rigor_profile=rigor,
                zone=zone,
                node_id=nid,
            ).retention
            badges = _build_badges(
                str(rec["trust_tier"]), bscope, str(rec["capsule_status"]),
                is_active_override=is_override, is_triggered=t_match is not None,
            )
            item = DigestItem(
                node_id=nid, capsule_id=cid, capsule_status=str(rec["capsule_status"]),
                scope=str(rec["scope"]), entity_ref=rec.get("entity_ref"),
                binding_scope=bscope, slot_key=rec.get("slot_key"), context_id=rec.get("context_id"),
                title=str(rec["title"]), content=str(rec["content"]), trust_tier=str(rec["trust_tier"]),
                badges=badges, ltp_count=int(rec.get("ltp_count") or 0), r_actr=r_actr,
                trigger_match=t_match, folded_entity_default=folded_ref,
            )
            tier = 0 if is_override else (1 if t_match is not None else (2 if rec["scope"] == SpaceScope.CORE_SELF.value else 3))
            sort_key = (
                tier, -(t_match.max_priority if t_match is not None else -1),
                -_TRUST_RANK.get(item.trust_tier, 0), -round(r_actr, 6), -item.ltp_count, nid,
            )
            ranked.append((sort_key, item))

        ranked.sort(key=lambda pair: pair[0])
        return ranked

    def _pack_within_budget(
        self,
        ranked: Sequence[tuple[tuple[Any, ...], DigestItem]],
        *,
        max_tokens: int,
    ) -> tuple[list[DigestItem], list[str], bool]:
        lines: list[str] = []
        selected: list[DigestItem] = []
        truncated = False

        for _sort_key, item in ranked:
            full_line = _render_item_line(item.badges, item.title, item.content, item.folded_entity_default)
            if self._token_counter("\n".join([*lines, full_line])) <= max_tokens:
                lines.append(full_line)
                selected.append(
                    DigestItem(
                        node_id=item.node_id, capsule_id=item.capsule_id, capsule_status=item.capsule_status,
                        scope=item.scope, entity_ref=item.entity_ref, binding_scope=item.binding_scope,
                        slot_key=item.slot_key, context_id=item.context_id, title=item.title,
                        content=item.content, trust_tier=item.trust_tier, badges=item.badges,
                        ltp_count=item.ltp_count, r_actr=item.r_actr, trigger_match=item.trigger_match,
                        folded_entity_default=item.folded_entity_default,
                        truncated_content=False, estimated_tokens=self._token_counter(full_line),
                    )
                )
                continue

            truncated = True
            fitted = _fit_truncated_line(
                lines, badges=item.badges, title=item.title, content=item.content,
                folded_default=item.folded_entity_default, max_tokens=max_tokens, counter=self._token_counter,
            )
            if fitted is not None:
                line_text, snippet = fitted
                lines.append(line_text)
                selected.append(
                    DigestItem(
                        node_id=item.node_id, capsule_id=item.capsule_id, capsule_status=item.capsule_status,
                        scope=item.scope, entity_ref=item.entity_ref, binding_scope=item.binding_scope,
                        slot_key=item.slot_key, context_id=item.context_id, title=item.title,
                        content=snippet, trust_tier=item.trust_tier, badges=item.badges,
                        ltp_count=item.ltp_count, r_actr=item.r_actr, trigger_match=item.trigger_match,
                        folded_entity_default=item.folded_entity_default,
                        truncated_content=snippet != item.content, estimated_tokens=self._token_counter(line_text),
                    )
                )
            break
        return selected, lines, truncated

    def build_digest(
        self,
        *,
        max_tokens: int = 800,
        caller: VerifiedCaller | None = None,
        capsule_ids: Collection[str] | None = None,
        entity_ref: str | None = None,
        context_id: str | None = None,
        opening_text: str | None = None,
        intents: Collection[str] | None = None,
        keywords: Collection[str] | None = None,
        include_core_self: bool = True,
        include_frozen: bool = False,
        allow_frozen_read: bool = False,
        allowed_capsules: Collection[str] | None = None,
        now: datetime | str | None = None,
        simulated_offset_days: float = 0.0,
    ) -> ContextDigest:
        """Build a token-budget-strict session digest over Stage-1 eligible active nodes."""
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens < 1:
            raise ValueError(f"max_tokens must be a positive integer (got {max_tokens!r})")

        eff_allow_frozen, eff_caps, allowed_priv, exclude_core = self._resolve_access(
            caller=caller, capsule_ids=capsule_ids, include_core_self=include_core_self,
            include_frozen=include_frozen, allow_frozen_read=allow_frozen_read,
            allowed_capsules=allowed_capsules,
        )
        rows, rigor_map = self._load_eligible_rows(
            eff_allow_frozen=eff_allow_frozen, eff_allowed_caps=eff_caps,
            allowed_privacy=allowed_priv, exclude_core_self=exclude_core,
            entity_ref=entity_ref, context_id=context_id,
        )
        if not rows:
            return ContextDigest((), "", max_tokens, 0, False, 0, 0, ())

        ranked = self._prepare_ranked_candidates(
            rows, rigor_map, context_id=context_id,
            opening_text=(opening_text or "").strip(),
            intent_set=frozenset(str(i).strip().lower() for i in (intents or ()) if str(i).strip()),
            keyword_set=frozenset(str(k).strip().lower() for k in (keywords or ()) if str(k).strip()),
            now=now, simulated_offset_days=simulated_offset_days,
        )
        selected, lines, truncated = self._pack_within_budget(ranked, max_tokens=max_tokens)
        rendered = "\n".join(lines)
        return ContextDigest(
            items=tuple(selected),
            rendered_text=rendered,
            max_tokens=max_tokens,
            used_tokens=self._token_counter(rendered),
            truncated=truncated or len(selected) < len(ranked),
            total_eligible=len(rows),
            omitted_count=max(0, len(ranked) - len(selected)),
            triggered_node_ids=tuple(it.node_id for it in selected if it.trigger_match is not None),
        )


def memory_digest(
    store: TransactionalStore,
    *,
    max_tokens: int = 800,
    caller: VerifiedCaller | None = None,
    caller_guard: CallerGuard | None = None,
    require_caller: bool = True,
    token_counter: Callable[[str], int] | None = None,
    capsule_ids: Collection[str] | None = None,
    entity_ref: str | None = None,
    context_id: str | None = None,
    opening_text: str | None = None,
    intents: Collection[str] | None = None,
    keywords: Collection[str] | None = None,
    include_core_self: bool = True,
    include_frozen: bool = False,
    allow_frozen_read: bool = False,
    allowed_capsules: Collection[str] | None = None,
    now: datetime | str | None = None,
    simulated_offset_days: float = 0.0,
) -> ContextDigest:
    """Convenience entry point wrapping ``ContextDigestBuilder.build_digest``."""
    builder = ContextDigestBuilder(
        store,
        caller_guard=caller_guard,
        require_caller=require_caller,
        token_counter=token_counter,
    )
    return builder.build_digest(
        max_tokens=max_tokens,
        caller=caller,
        capsule_ids=capsule_ids,
        entity_ref=entity_ref,
        context_id=context_id,
        opening_text=opening_text,
        intents=intents,
        keywords=keywords,
        include_core_self=include_core_self,
        include_frozen=include_frozen,
        allow_frozen_read=allow_frozen_read,
        allowed_capsules=allowed_capsules,
        now=now,
        simulated_offset_days=simulated_offset_days,
    )


__all__ = [
    "TRIGGER_MATCHED_BADGE",
    "ContextDigest",
    "ContextDigestBuilder",
    "DigestItem",
    "TriggerMatchInfo",
    "estimate_tokens",
    "memory_digest",
]
