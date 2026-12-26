"""Selective ACT-R power-law decay engine for Synapse-Core v2.1.2 (Task 3.2).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§2.2, §5.2 item 2) and
``DEVELOPMENT_ROADMAP.md`` Task 3.2:
- Immune nodes (``immune == True``) always return retention ``1.0``.
- Non-immune nodes compute strictly in UTC with clock-rollback clamping
  ``delta_t_days = max(0.0, ...)``:
      R_actr(d) = clip((1 + delta_t_days)^(-d_decay) * (1 + beta_ltp * ln(1 + n_ltp)), R_min, 1.0)
- Supports simulated time offset (``+N days``) for evaluation and Web Explorer slider.
- Strictly pure / read-only: NEVER deletes or modifies any Vault files.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from synapse_core.kernel.models import RigorProfile, Zone
from synapse_core.kernel.rigor import get_rigor_policy

_SECONDS_PER_DAY = 86400.0


class DecayConfigError(ValueError):
    """Raised on invalid ACT-R decay parameters or negative LTP count."""


class ClockTimezoneError(ValueError):
    """Raised when a naive (non-UTC / timezone-unaware) timestamp is supplied."""


@dataclass(frozen=True, slots=True)
class ActrDecayParams:
    """Validated ACT-R retention parameters (§5.2: d_decay > 0, beta_ltp >= 0, 0 < r_min <= 1)."""

    d_decay: float
    beta_ltp: float
    r_min: float

    def __post_init__(self) -> None:
        if not math.isfinite(self.d_decay) or self.d_decay <= 0.0:
            raise DecayConfigError(f"d_decay must be finite and > 0 (got {self.d_decay!r})")
        if not math.isfinite(self.beta_ltp) or self.beta_ltp < 0.0:
            raise DecayConfigError(f"beta_ltp must be finite and >= 0 (got {self.beta_ltp!r})")
        if not math.isfinite(self.r_min) or not (0.0 < self.r_min <= 1.0):
            raise DecayConfigError(f"r_min must be in (0, 1] (got {self.r_min!r})")


@dataclass(frozen=True, slots=True)
class DecayResult:
    """Pure ACT-R retention computation output for one memory node."""

    node_id: str | None
    immune: bool
    retention: float
    delta_days: float
    raw_delta_seconds: float
    clock_rollback_clamped: bool
    ltp_count: int
    effective_now_utc: datetime


def _ensure_utc(value: datetime | str, *, label: str) -> datetime:
    """Parse or validate a strictly timezone-aware timestamp and normalize to UTC."""
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ClockTimezoneError(f"{label} must be timezone-aware UTC (got naive datetime)")
        return value.astimezone(timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ClockTimezoneError(f"{label} cannot be empty")
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ClockTimezoneError(f"Invalid ISO-8601 {label}: {value!r}") from exc
        if dt.tzinfo is None or dt.utcoffset() is None:
            raise ClockTimezoneError(f"{label} must include UTC/timezone offset: {value!r}")
        return dt.astimezone(timezone.utc)
    raise ClockTimezoneError(f"{label} must be datetime or ISO-8601 str")


def get_default_decay_params(
    rigor_profile: RigorProfile | None = None,
    zone: Zone | None = None,
) -> ActrDecayParams:
    """Return default ACT-R decay parameters derived from ``RigorProfile`` and optional ``Zone``."""
    profile = rigor_profile or RigorProfile.BALANCED
    pol = get_rigor_policy(profile)
    d_decay = pol.decay_exponent
    if zone == Zone.WORKING and profile != RigorProfile.STRICT:
        d_decay = round(d_decay * 1.5, 4)
    return ActrDecayParams(d_decay=d_decay, beta_ltp=pol.ltp_beta, r_min=pol.retention_floor)


def compute_actr_retention(
    *,
    immune: bool,
    last_timestamp: datetime | str,
    now: datetime | str | None = None,
    simulated_offset_days: float = 0.0,
    ltp_count: int = 0,
    params: ActrDecayParams | None = None,
    rigor_profile: RigorProfile | None = None,
    zone: Zone | None = None,
    node_id: str | None = None,
) -> DecayResult:
    """Compute ACT-R retention factor in ``[R_min, 1.0]`` with strict UTC & rollback clamping."""
    if not isinstance(ltp_count, int) or isinstance(ltp_count, bool) or ltp_count < 0:
        raise DecayConfigError(f"ltp_count must be an int >= 0 (got {ltp_count!r})")
    if not math.isfinite(simulated_offset_days):
        raise DecayConfigError(f"simulated_offset_days must be finite (got {simulated_offset_days!r})")

    last_utc = _ensure_utc(last_timestamp, label="last_timestamp")
    base_now = (
        datetime.now(timezone.utc)
        if now is None
        else _ensure_utc(now, label="now")
    )
    effective_now = base_now + timedelta(days=float(simulated_offset_days))
    raw_delta_sec = (effective_now - last_utc).total_seconds()
    rollback_clamped = raw_delta_sec < 0.0
    delta_days = max(0.0, raw_delta_sec / _SECONDS_PER_DAY)

    if immune:
        return DecayResult(
            node_id=node_id,
            immune=True,
            retention=1.0,
            delta_days=delta_days,
            raw_delta_seconds=raw_delta_sec,
            clock_rollback_clamped=rollback_clamped,
            ltp_count=ltp_count,
            effective_now_utc=effective_now,
        )

    eff_params = params or get_default_decay_params(rigor_profile, zone)
    base_decay = (1.0 + delta_days) ** (-eff_params.d_decay)
    ltp_boost = 1.0 + eff_params.beta_ltp * math.log1p(ltp_count)
    clipped = max(eff_params.r_min, min(1.0, base_decay * ltp_boost))

    return DecayResult(
        node_id=node_id,
        immune=False,
        retention=clipped,
        delta_days=delta_days,
        raw_delta_seconds=raw_delta_sec,
        clock_rollback_clamped=rollback_clamped,
        ltp_count=ltp_count,
        effective_now_utc=effective_now,
    )


def simulate_vault_decay(
    node_records: Iterable[Mapping[str, Any]],
    *,
    rigor_by_capsule: Mapping[str, RigorProfile],
    now: datetime | str | None = None,
    simulated_offset_days: float = 0.0,
) -> list[DecayResult]:
    """Read-only batch decay simulation for ``+N days`` evaluation and Explorer slider."""
    results: list[DecayResult] = []
    for row in node_records:
        if row.get("privacy_level") == "vault_secret":
            continue
        ts = row.get("last_accessed_at") or row.get("created_at")
        if ts is None:
            continue
        cid = str(row.get("capsule_id", ""))
        rigor = rigor_by_capsule.get(cid, RigorProfile.BALANCED)
        raw_zone = row.get("zone")
        zone = Zone(raw_zone) if isinstance(raw_zone, str) else None
        results.append(
            compute_actr_retention(
                immune=bool(row.get("immune", False)),
                last_timestamp=ts,
                now=now,
                simulated_offset_days=simulated_offset_days,
                ltp_count=int(row.get("ltp_count", 0)),
                rigor_profile=rigor,
                zone=zone,
                node_id=str(row["id"]) if "id" in row else None,
            )
        )
    return results


__all__ = [
    "ActrDecayParams",
    "ClockTimezoneError",
    "DecayConfigError",
    "DecayResult",
    "compute_actr_retention",
    "get_default_decay_params",
    "simulate_vault_decay",
]
