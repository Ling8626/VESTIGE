"""Controlled 1-2 hop strong-edge graph diffusion (Phase 4 / Task 4.2).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§2.1, §2.2, §4.3, §5.2 item 3):
- Diffuses ONLY across the 4 strong edge types (``BELONGS_TO``, ``DERIVED_FROM``,
  ``CAUSED_BY``, ``SUPERSEDED_BY``) between Stage-1 eligible nodes.
- Enforces Entity Sandbox boundaries (``can_spread_edge``) and cross-capsule
  Rigor association rules (``can_associate_capsules``).
- Applies degree fan-out penalty ``1 / sqrt(max(1, deg(u)))``, hop decay ``gamma^h``
  for ``h in {1, 2}``, self-loop exclusion, and upper cap ``g_graph <= G_max``
  (with ``G_max in [0, 0.30]``).
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from synapse_core.kernel.models import EdgeType, RigorProfile
from synapse_core.kernel.rigor import can_associate_capsules
from synapse_core.kernel.spaces import can_spread_edge

STRONG_EDGE_TYPES: frozenset[str] = frozenset(member.value for member in EdgeType)


@dataclass(frozen=True, slots=True)
class DiffusionResult:
    """Bounded graph diffusion boost and provenance for one eligible target node."""

    node_id: str
    boost: float
    hop_count: int
    seed_ids: tuple[str, ...]
    edge_types: tuple[str, ...]


def _validate_diffusion_params(gamma: float, g_max: float, max_hops: int) -> None:
    if not math.isfinite(gamma) or not (0.0 < gamma < 1.0):
        raise ValueError(f"gamma must be finite and in (0, 1) (got {gamma!r})")
    if not math.isfinite(g_max) or not (0.0 <= g_max <= 0.30):
        raise ValueError(f"g_max must be finite and in [0, 0.30] (got {g_max!r})")
    if isinstance(max_hops, bool) or max_hops not in (1, 2):
        raise ValueError(f"max_hops must be 1 or 2 (got {max_hops!r})")


def _edge_allowed(
    src_node: Mapping[str, Any],
    tgt_node: Mapping[str, Any],
    rigor_by_capsule: Mapping[str, RigorProfile],
    cross_capsule_authorized: bool,
) -> bool:
    src_cap = str(src_node.get("capsule_id") or "")
    tgt_cap = str(tgt_node.get("capsule_id") or "")
    src_scope = str(src_node.get("scope") or "")
    tgt_scope = str(tgt_node.get("scope") or "")

    if src_cap == tgt_cap:
        if src_scope == "core_self":
            return True
        rigor = rigor_by_capsule.get(src_cap, RigorProfile.BALANCED)
        return can_spread_edge(src_node, tgt_node, rigor)

    src_rigor = (
        RigorProfile.BALANCED
        if src_scope == "core_self"
        else rigor_by_capsule.get(src_cap, RigorProfile.BALANCED)
    )
    tgt_rigor = (
        RigorProfile.BALANCED
        if tgt_scope == "core_self"
        else rigor_by_capsule.get(tgt_cap, RigorProfile.BALANCED)
    )
    return can_associate_capsules(
        src_rigor,
        tgt_rigor,
        same_capsule=False,
        cross_capsule_authorized=cross_capsule_authorized,
    )


def _build_eligible_adjacency(
    eligible_nodes: Mapping[str, Mapping[str, Any]],
    edges: Sequence[Mapping[str, Any]],
    rigor_by_capsule: Mapping[str, RigorProfile],
    cross_capsule_authorized: bool,
) -> dict[str, list[tuple[str, str, float]]]:
    adj: dict[str, list[tuple[str, str, float]]] = {}
    for edge in edges:
        src = str(edge.get("source_id") or "")
        tgt = str(edge.get("target_id") or "")
        etype = str(edge.get("edge_type") or "")
        if not src or not tgt or src == tgt or etype not in STRONG_EDGE_TYPES:
            continue
        src_node = eligible_nodes.get(src)
        tgt_node = eligible_nodes.get(tgt)
        if src_node is None or tgt_node is None:
            continue
        weight = float(edge.get("weight", 1.0))
        if not math.isfinite(weight) or not (0.0 < weight <= 1.0):
            continue
        if not _edge_allowed(src_node, tgt_node, rigor_by_capsule, cross_capsule_authorized):
            continue
        adj.setdefault(src, []).append((tgt, etype, weight))

    for out_edges in adj.values():
        out_edges.sort(key=lambda item: (item[0], item[1]))
    return adj


def compute_graph_diffusion(
    *,
    seed_rrf: Mapping[str, float],
    eligible_nodes: Mapping[str, Mapping[str, Any]],
    edges: Sequence[Mapping[str, Any]],
    rigor_by_capsule: Mapping[str, RigorProfile],
    gamma: float = 0.5,
    g_max: float = 0.25,
    max_hops: int = 2,
    cross_capsule_authorized: bool = False,
) -> dict[str, DiffusionResult]:
    """Compute bounded 1-2 hop strong-edge diffusion scores strictly within ``eligible_nodes``."""
    _validate_diffusion_params(gamma, g_max, max_hops)
    if g_max == 0.0 or not seed_rrf or not eligible_nodes or not edges:
        return {}

    adj = _build_eligible_adjacency(
        eligible_nodes, edges, rigor_by_capsule, cross_capsule_authorized
    )
    if not adj:
        return {}

    raw_boost: dict[str, float] = {}
    min_hop: dict[str, int] = {}
    seed_map: dict[str, set[str]] = {}
    etype_map: dict[str, set[str]] = {}

    def _add_contrib(target: str, delta: float, hop: int, seed_id: str, etypes: tuple[str, ...]) -> None:
        if delta <= 0.0:
            return
        raw_boost[target] = raw_boost.get(target, 0.0) + delta
        prev_hop = min_hop.get(target)
        min_hop[target] = hop if prev_hop is None else min(prev_hop, hop)
        seed_map.setdefault(target, set()).add(seed_id)
        etype_map.setdefault(target, set()).update(etypes)

    gamma_sq = gamma * gamma
    for u, s_u in sorted(seed_rrf.items()):
        if not math.isfinite(s_u) or s_u <= 0.0 or u not in eligible_nodes:
            continue
        out_u = adj.get(u)
        if not out_u:
            continue
        fanout = 1.0 / math.sqrt(max(1, len(out_u)))
        for v, et1, w1 in out_u:
            if v == u:
                continue
            _add_contrib(v, s_u * gamma * (w1 * fanout), 1, u, (et1,))
            if max_hops >= 2:
                for w, et2, w2 in adj.get(v, ()):
                    if w == u or w == v:
                        continue
                    if not _edge_allowed(
                        eligible_nodes[u],
                        eligible_nodes[w],
                        rigor_by_capsule,
                        cross_capsule_authorized,
                    ):
                        continue
                    _add_contrib(w, s_u * gamma_sq * ((w1 * w2) * fanout), 2, u, (et1, et2))

    results: dict[str, DiffusionResult] = {}
    for nid, total in raw_boost.items():
        clamped = min(g_max, max(0.0, total))
        if clamped <= 0.0:
            continue
        results[nid] = DiffusionResult(
            node_id=nid,
            boost=clamped,
            hop_count=min_hop[nid],
            seed_ids=tuple(sorted(seed_map[nid])),
            edge_types=tuple(sorted(etype_map[nid])),
        )
    return results


__all__ = [
    "STRONG_EDGE_TYPES",
    "DiffusionResult",
    "compute_graph_diffusion",
]
