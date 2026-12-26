"""Read-only Memory Doctor health-check engine for Synapse-Core v2.1.2 (Task 2.4).

Implements the 6 core health checks + ``PRAGMA user_version`` check from
``DEVELOPMENT_ROADMAP.md`` Task 2.4 and ``docs/ARCHITECTURE_v2.1.md`` (§1.3,
§2.2, §2.3, §3.1, §3.2, §4.2):

0. ``schema_version``: ``.synapse/index.db`` presence, integrity, and ``PRAGMA user_version``.
1. ``hash_desync``: SHA-256 / path / metadata desync between authoritative files and
   SQLite (compatible with empty ``sync_manifest`` immediately after ``rebuild-index``),
   plus corrupt authoritative files and unfinished ``tx_journal.jsonl`` records.
2. ``version_chain_anomaly``: duplicate active slots, cross-device ``conflict_quarantined``
   forks, dangling ``supersedes``/``reverted_from``, cycles, and SQLite derived drift.
3. ``strict_missing_provenance``: ``factual`` / ``procedural`` nodes in ``strict``
   capsules missing ``provenance``.
4. ``broken_local_reference``: missing local files referenced by ``provenance`` or
   ``modalities``.
5. ``source_content_hash_drift``: local source document ``content_hash`` drift and
   unencrypted local ``modalities`` attachment ``sha256`` / ``size_bytes`` tampering.
6. ``review_inbox_backlog``: stale, overflowing, or corrupt ``review_inbox/*.yaml`` items.

Strictly read-only: never creates ``.synapse/``, ``index.db``, or ``vault.lock``,
never mutates authoritative files or ``tx_journal.jsonl``, and never touches
legacy ``frozen_capsules/``.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

import yaml

from synapse_core.config import LEGACY_FROZEN_DIR_NAME, SynapseConfig
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    InitialStatus,
    MemoryNode,
    RigorProfile,
    StateEvent,
    Zone,
)
from synapse_core.storage.repository import (
    DerivedProjection,
    VersionDerivationError,
    derive_version_projection,
)
from synapse_core.storage.sqlite_store import SCHEMA_USER_VERSION
from synapse_core.storage.vault_files import (
    VaultFileCorruptError,
    compute_sha256_bytes,
    compute_sha256_file,
    parse_capsule_yaml,
    parse_node_markdown,
)

_URI_SCHEME_RE = re.compile(r"\A([a-zA-Z][a-zA-Z0-9+.-]*):")
_LOCAL_PROVENANCE_TYPES = frozenset({"document", "file", "local_file", "attachment"})


class DoctorError(RuntimeError):
    """Raised when ``run_health_check`` cannot inspect an unsafe or missing Vault."""


class DoctorSeverity(StrEnum):
    ERROR = "error"
    WARNING = "warning"


class DoctorCheckCode(StrEnum):
    SCHEMA_VERSION = "schema_version"
    HASH_DESYNC = "hash_desync"
    VERSION_CHAIN_ANOMALY = "version_chain_anomaly"
    STRICT_MISSING_PROVENANCE = "strict_missing_provenance"
    BROKEN_LOCAL_REFERENCE = "broken_local_reference"
    SOURCE_CONTENT_HASH_DRIFT = "source_content_hash_drift"
    REVIEW_INBOX_BACKLOG = "review_inbox_backlog"


@dataclass(frozen=True, slots=True)
class DoctorFinding:
    """Single actionable diagnostic finding localized to file and/or node ID."""

    check: DoctorCheckCode
    severity: DoctorSeverity
    code: str
    message: str
    file_relpath: str | None = None
    node_id: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check.value,
            "severity": self.severity.value,
            "code": self.code,
            "message": self.message,
            "file_relpath": self.file_relpath,
            "node_id": self.node_id,
            "details": dict(self.details),
        }


@dataclass(frozen=True, slots=True)
class DoctorReport:
    """Complete deterministic read-only diagnostic report for a Vault."""

    vault_root: Path
    schema_user_version: int
    expected_schema_user_version: int
    index_db_present: bool
    capsules_scanned: int
    nodes_scanned: int
    review_inbox_count: int
    findings: tuple[DoctorFinding, ...]
    elapsed_ms: float

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == DoctorSeverity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == DoctorSeverity.WARNING)

    @property
    def healthy(self) -> bool:
        return self.error_count == 0 and self.warning_count == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "vault_root": str(self.vault_root),
            "healthy": self.healthy,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "schema_user_version": self.schema_user_version,
            "expected_schema_user_version": self.expected_schema_user_version,
            "index_db_present": self.index_db_present,
            "capsules_scanned": self.capsules_scanned,
            "nodes_scanned": self.nodes_scanned,
            "review_inbox_count": self.review_inbox_count,
            "findings": [f.to_dict() for f in self.findings],
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


@dataclass(slots=True)
class _VaultScan:
    capsules: dict[str, tuple[str, str, CapsuleMetadata]]
    nodes: dict[str, tuple[str, str, MemoryNode]]
    secret_stubs: dict[str, tuple[str, str]]
    file_hashes: dict[str, str]
    state_events: list[tuple[str, StateEvent]]
    state_events_valid: bool


def _add(
    findings: list[DoctorFinding],
    check: DoctorCheckCode,
    code: str,
    message: str,
    *,
    severity: DoctorSeverity = DoctorSeverity.ERROR,
    file_relpath: str | None = None,
    node_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    findings.append(
        DoctorFinding(
            check=check,
            severity=severity,
            code=code,
            message=message,
            file_relpath=file_relpath,
            node_id=node_id,
            details=details or {},
        )
    )


def _is_secret_frontmatter(raw: bytes) -> tuple[bool, str | None]:
    """Inspect YAML frontmatter safely to detect ``vault_secret`` envelopes."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, None
    if not text.startswith("---\n"):
        return False, None
    end = text.find("\n---\n", 3)
    if end == -1:
        return False, None
    try:
        data = yaml.safe_load(text[4 : end + 1])
    except yaml.YAMLError:
        return False, None
    if not isinstance(data, dict):
        return False, None
    is_secret = data.get("privacy_level") == "vault_secret"
    nid = data.get("id") if isinstance(data.get("id"), str) else None
    return is_secret, nid


def _walk_safe_files(
    base_dir: Path,
    vault_root: Path,
    suffix: str,
    findings: list[DoctorFinding],
) -> list[tuple[str, Path]]:
    """Walk regular non-hidden files under ``base_dir`` without following symlinks."""
    if not base_dir.exists():
        return []
    if base_dir.is_symlink() or not base_dir.is_dir():
        rel = base_dir.relative_to(vault_root).as_posix()
        _add(findings, DoctorCheckCode.HASH_DESYNC, "symlink_detected",
             f"Refusing symlink or non-directory authoritative path: {rel}", file_relpath=rel)
        return []

    found: list[tuple[str, Path]] = []
    stack = [base_dir]
    while stack:
        cur = stack.pop()
        for entry in sorted(cur.iterdir(), key=lambda p: p.name):
            if entry.name.startswith(".") or entry.name.endswith(".tmp"):
                continue
            rel = entry.relative_to(vault_root).as_posix()
            if entry.is_symlink():
                _add(findings, DoctorCheckCode.HASH_DESYNC, "symlink_detected",
                     f"Refusing symlink inside authoritative vault: {rel}", file_relpath=rel)
                continue
            if entry.is_dir():
                if entry.name == LEGACY_FROZEN_DIR_NAME and cur == vault_root:
                    continue
                stack.append(entry)
            elif entry.is_file() and entry.name.endswith(suffix):
                found.append((rel, entry))
    return sorted(found, key=lambda item: item[0])


def _scan_state_events(
    config: SynapseConfig,
    file_hashes: dict[str, str],
    findings: list[DoctorFinding],
) -> tuple[list[tuple[str, StateEvent]], bool]:
    """Read and validate ``audit/state_events.jsonl`` strictly read-only."""
    path = config.state_events_path
    rel = "audit/state_events.jsonl"
    if not path.exists():
        return [], True
    if path.is_symlink() or not path.is_file():
        _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "corrupt_state_events_log",
             "audit/state_events.jsonl is a symlink or non-regular file.", file_relpath=rel)
        return [], False

    raw = path.read_bytes()
    file_hashes[rel] = compute_sha256_bytes(raw)
    if not raw:
        return [], True
    if not raw.endswith(b"\n"):
        _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "corrupt_state_events_log",
             "audit/state_events.jsonl has an unterminated trailing line.", file_relpath=rel)
        return [], False

    events: list[tuple[str, StateEvent]] = []
    for idx, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            ev = StateEvent.model_validate_json(line)
        except Exception:
            _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "corrupt_state_events_log",
                 f"Malformed StateEvent JSONL at line {idx}.", file_relpath=rel, details={"line": idx})
            return [], False
        events.append((compute_sha256_bytes(line), ev))
    return events, True


def _scan_vault_readonly(config: SynapseConfig, findings: list[DoctorFinding]) -> _VaultScan:
    """Scan authoritative Vault files strictly read-only without side effects."""
    capsules: dict[str, tuple[str, str, CapsuleMetadata]] = {}
    nodes: dict[str, tuple[str, str, MemoryNode]] = {}
    secret_stubs: dict[str, tuple[str, str]] = {}
    file_hashes: dict[str, str] = {}

    if config.capsules_dir.exists() and not config.capsules_dir.is_symlink():
        for cap_dir in sorted(config.capsules_dir.iterdir(), key=lambda p: p.name):
            if cap_dir.name.startswith(".") or cap_dir.is_symlink() or not cap_dir.is_dir():
                continue
            cap_file = cap_dir / "capsule.yaml"
            if not cap_file.exists():
                continue
            rel = cap_file.relative_to(config.vault_root).as_posix()
            if cap_file.is_symlink() or not cap_file.is_file():
                _add(findings, DoctorCheckCode.HASH_DESYNC, "symlink_detected",
                     f"Refusing symlink capsule.yaml: {rel}", file_relpath=rel)
                continue
            raw = cap_file.read_bytes()
            sha = compute_sha256_bytes(raw)
            file_hashes[rel] = sha
            try:
                meta = parse_capsule_yaml(raw)
            except VaultFileCorruptError:
                _add(findings, DoctorCheckCode.HASH_DESYNC, "corrupt_capsule_yaml",
                     f"Malformed capsule.yaml at {rel}.", file_relpath=rel)
                continue
            capsules[meta.capsule_id] = (rel, sha, meta)

    md_files = _walk_safe_files(config.core_self_dir, config.vault_root, ".md", findings)
    md_files.extend(_walk_safe_files(config.capsules_dir, config.vault_root, ".md", findings))
    md_files.extend(_walk_safe_files(config.vault_root / "vault_secrets", config.vault_root, ".md", findings))

    for rel, path in md_files:
        raw = path.read_bytes()
        sha = compute_sha256_bytes(raw)
        file_hashes[rel] = sha
        is_secret, secret_id = _is_secret_frontmatter(raw)
        if is_secret:
            if secret_id is not None:
                secret_stubs[secret_id] = (rel, sha)
            continue
        try:
            node = parse_node_markdown(raw)
        except VaultFileCorruptError:
            _add(findings, DoctorCheckCode.HASH_DESYNC, "corrupt_node_markdown",
                 f"Malformed or invalid node Markdown at {rel}.", file_relpath=rel)
            continue
        if node.id in nodes:
            _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "duplicate_node_id",
                 f"Duplicate node ID {node.id!r} across authoritative files.",
                 file_relpath=rel, node_id=node.id, details={"existing_file": nodes[node.id][0]})
            continue
        nodes[node.id] = (rel, sha, node)

    if config.feedback_log_path.exists() and not config.feedback_log_path.is_symlink():
        file_hashes["audit/feedback.jsonl"] = compute_sha256_file(config.feedback_log_path)

    state_events, events_valid = _scan_state_events(config, file_hashes, findings)
    return _VaultScan(
        capsules=capsules,
        nodes=nodes,
        secret_stubs=secret_stubs,
        file_hashes=file_hashes,
        state_events=state_events,
        state_events_valid=events_valid,
    )


def _open_readonly_db(
    config: SynapseConfig, findings: list[DoctorFinding]
) -> tuple[sqlite3.Connection | None, int, bool]:
    """Open ``.synapse/index.db`` strictly read-only and check ``PRAGMA user_version``."""
    db_path = config.index_db_path
    rel = ".synapse/index.db"
    if config.derived_dir.is_symlink() or db_path.is_symlink():
        _add(findings, DoctorCheckCode.SCHEMA_VERSION, "symlink_derived_path",
             "Refusing symlink .synapse/ or index.db.", file_relpath=rel)
        return None, 0, False
    if not db_path.exists():
        _add(findings, DoctorCheckCode.SCHEMA_VERSION, "index_db_missing",
             "Derived index .synapse/index.db is missing; run 'synapse rebuild-index'.",
             file_relpath=rel)
        return None, 0, False

    try:
        conn = sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        row = conn.execute("PRAGMA user_version").fetchone()
        ver = int(row[0]) if row is not None else 0
    except sqlite3.DatabaseError as exc:
        _add(findings, DoctorCheckCode.SCHEMA_VERSION, "index_db_corrupt",
             f"Derived index .synapse/index.db cannot be opened: {exc}", file_relpath=rel)
        return None, 0, True

    if ver != SCHEMA_USER_VERSION:
        _add(findings, DoctorCheckCode.SCHEMA_VERSION, "schema_version_mismatch",
             f"Derived index PRAGMA user_version={ver} != expected {SCHEMA_USER_VERSION}; "
             "run 'synapse rebuild-index'.",
             file_relpath=rel, details={"actual": ver, "expected": SCHEMA_USER_VERSION})
        return conn, ver, True

    tables = {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }
    missing_tables = sorted({"memory_nodes", "capsules", "sync_manifest"} - tables)
    if missing_tables:
        conn.close()
        _add(findings, DoctorCheckCode.SCHEMA_VERSION, "index_db_corrupt",
             f"Derived index .synapse/index.db is missing required tables: {missing_tables}.",
             file_relpath=rel, details={"missing_tables": missing_tables})
        return None, ver, True
    return conn, ver, True


def _check_unfinished_tx_journal(config: SynapseConfig, findings: list[DoctorFinding]) -> None:
    """Inspect ``.synapse/tx_journal.jsonl`` read-only for unresolved transactions."""
    jpath = config.tx_journal_path
    rel = ".synapse/tx_journal.jsonl"
    if not jpath.exists() or jpath.is_symlink() or not jpath.is_file():
        return
    raw = jpath.read_bytes()
    if not raw:
        return
    if not raw.endswith(b"\n"):
        _add(findings, DoctorCheckCode.HASH_DESYNC, "unfinished_tx_journal",
             "tx_journal.jsonl has an unterminated trailing line requiring crash recovery.",
             file_relpath=rel)
        return

    tx_latest: dict[str, str] = {}
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            _add(findings, DoctorCheckCode.HASH_DESYNC, "unfinished_tx_journal",
                 "tx_journal.jsonl contains a corrupt JSON line requiring recovery.", file_relpath=rel)
            return
        tx_id, state = rec.get("tx_id"), rec.get("state")
        if isinstance(tx_id, str) and isinstance(state, str):
            tx_latest[tx_id] = state

    unresolved = sorted(tid for tid, st in tx_latest.items() if st not in ("COMMITTED", "ABORTED"))
    if unresolved:
        _add(findings, DoctorCheckCode.HASH_DESYNC, "unfinished_tx_journal",
             f"Found {len(unresolved)} unfinished transaction(s) in tx_journal.jsonl.",
             file_relpath=rel, details={"tx_ids": unresolved})


def _check_capsule_and_manifest_desync(
    scan: _VaultScan,
    conn: sqlite3.Connection,
    reported_relpaths: set[str],
    findings: list[DoctorFinding],
) -> None:
    """Compare capsules and populated ``sync_manifest`` rows against disk snapshots."""
    db_caps = {
        str(r["capsule_id"]): dict(r)
        for r in conn.execute("SELECT capsule_id, rigor_profile, capsule_status, frozen_at FROM capsules")
    }
    for cid, (rel, _sha, meta) in sorted(scan.capsules.items()):
        crow = db_caps.get(cid)
        if crow is None:
            reported_relpaths.add(rel)
            _add(findings, DoctorCheckCode.HASH_DESYNC, "capsule_missing_in_index",
                 f"Capsule {cid!r} ({rel}) is missing from SQLite capsules table.", file_relpath=rel)
            continue
        d = meta.model_dump(mode="json")
        if (
            crow["rigor_profile"] != d["rigor_profile"]
            or crow["capsule_status"] != d["capsule_status"]
            or crow["frozen_at"] != d["frozen_at"]
        ):
            reported_relpaths.add(rel)
            _add(findings, DoctorCheckCode.HASH_DESYNC, "capsule_metadata_desync",
                 f"Capsule {cid!r} ({rel}) metadata differs from SQLite index.", file_relpath=rel)

    for cid in sorted(db_caps.keys()):
        if cid not in scan.capsules:
            rel = f"capsules/{cid}/capsule.yaml"
            reported_relpaths.add(rel)
            _add(findings, DoctorCheckCode.HASH_DESYNC, "capsule_missing_on_disk",
                 f"Indexed capsule {cid!r} is missing {rel} on disk.", file_relpath=rel)

    # Verify populated sync_manifest entries (empty after rebuild-index -> zero false positives)
    for mrow in conn.execute("SELECT file_relpath, node_id, file_sha256 FROM sync_manifest"):
        rel = str(mrow["file_relpath"])
        if rel in reported_relpaths:
            continue
        nid = str(mrow["node_id"]) if mrow["node_id"] else None
        disk_sha = scan.file_hashes.get(rel)
        if disk_sha is None:
            _add(findings, DoctorCheckCode.HASH_DESYNC, "manifest_missing_on_disk",
                 f"sync_manifest entry {rel} is missing on disk.", file_relpath=rel, node_id=nid)
        elif disk_sha != mrow["file_sha256"]:
            _add(findings, DoctorCheckCode.HASH_DESYNC, "manifest_hash_mismatch",
                 f"sync_manifest SHA-256 mismatch for {rel}.", file_relpath=rel, node_id=nid,
                 details={"disk_sha256": disk_sha, "manifest_sha256": mrow["file_sha256"]})


def _check_hash_desync(
    config: SynapseConfig,
    scan: _VaultScan,
    conn: sqlite3.Connection | None,
    schema_ver: int,
    findings: list[DoctorFinding],
) -> None:
    """Check 1: Detect hash/existence/metadata desync between authoritative files and SQLite."""
    _check_unfinished_tx_journal(config, findings)
    if conn is None or schema_ver != SCHEMA_USER_VERSION:
        return

    db_nodes = {
        str(r["id"]): dict(r)
        for r in conn.execute("SELECT id, file_relpath, file_sha256 FROM memory_nodes")
    }
    reported_relpaths: set[str] = set()
    all_disk_nodes: dict[str, tuple[str, str]] = {
        nid: (rel, sha) for nid, (rel, sha, _n) in scan.nodes.items()
    }
    all_disk_nodes.update(scan.secret_stubs)

    for nid, (rel, sha) in sorted(all_disk_nodes.items()):
        row = db_nodes.get(nid)
        if row is None:
            reported_relpaths.add(rel)
            _add(findings, DoctorCheckCode.HASH_DESYNC, "missing_in_index",
                 f"Authoritative node {nid} ({rel}) is missing from SQLite index.",
                 file_relpath=rel, node_id=nid)
        elif row["file_sha256"] != sha:
            reported_relpaths.add(rel)
            _add(findings, DoctorCheckCode.HASH_DESYNC, "hash_mismatch",
                 f"SHA-256 mismatch for node {nid} ({rel}) vs SQLite index.",
                 file_relpath=rel, node_id=nid,
                 details={"disk_sha256": sha, "index_sha256": row["file_sha256"]})
        elif row["file_relpath"] != rel:
            reported_relpaths.add(rel)
            _add(findings, DoctorCheckCode.HASH_DESYNC, "relpath_mismatch",
                 f"File path drift for node {nid}: disk={rel}, index={row['file_relpath']}.",
                 file_relpath=rel, node_id=nid, details={"index_relpath": row["file_relpath"]})

    for nid, row in sorted(db_nodes.items()):
        if nid not in all_disk_nodes:
            rel = str(row["file_relpath"])
            reported_relpaths.add(rel)
            _add(findings, DoctorCheckCode.HASH_DESYNC, "missing_on_disk",
                 f"Indexed node {nid} ({rel}) no longer exists on disk.",
                 file_relpath=rel, node_id=nid)

    _check_capsule_and_manifest_desync(scan, conn, reported_relpaths, findings)


def _find_cycle_node_ids(nodes: Mapping[str, MemoryNode]) -> set[str]:
    """Return every node ID participating in a ``supersedes`` cycle."""
    in_cycle: set[str] = set()
    for start in sorted(nodes.keys()):
        seen_idx: dict[str, int] = {}
        path: list[str] = []
        cur: str | None = start
        while cur is not None and cur in nodes:
            if cur in seen_idx:
                in_cycle.update(path[seen_idx[cur] :])
                break
            seen_idx[cur] = len(path)
            path.append(cur)
            cur = nodes[cur].supersedes
    return in_cycle


def _slot_tuple(node: MemoryNode) -> tuple[Any, ...] | None:
    if node.binding_scope == BindingScope.ENTITY_DEFAULT:
        return ("entity_default", node.capsule_id, node.entity_ref, node.slot_key)
    if node.binding_scope == BindingScope.CONTEXT_OVERRIDE:
        return ("context_override", node.capsule_id, node.entity_ref, node.context_id, node.slot_key)
    return None


def _check_authoritative_version_graph(
    nodes_by_id: Mapping[str, MemoryNode],
    rel_by_id: Mapping[str, str],
    findings: list[DoctorFinding],
) -> tuple[set[str], set[str]]:
    """Detect dangling refs, cycles, static duplicate active slots, and duplicate successors."""
    for nid, node in sorted(nodes_by_id.items()):
        if node.supersedes is not None and node.supersedes not in nodes_by_id:
            _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "dangling_supersedes",
                 f"Node {nid} supersedes missing node {node.supersedes}.",
                 file_relpath=rel_by_id[nid], node_id=nid,
                 details={"missing_target_id": node.supersedes})
        if node.reverted_from is not None and node.reverted_from not in nodes_by_id:
            _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "dangling_reverted_from",
                 f"Node {nid} reverted_from missing node {node.reverted_from}.",
                 file_relpath=rel_by_id[nid], node_id=nid,
                 details={"missing_target_id": node.reverted_from})

    cycle_ids = _find_cycle_node_ids(nodes_by_id)
    for nid in sorted(cycle_ids):
        _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "supersedes_cycle",
             f"Node {nid} participates in a supersedes cycle.",
             file_relpath=rel_by_id[nid], node_id=nid)

    static_reported: set[str] = set()
    active_by_slot: dict[tuple[Any, ...], list[str]] = {}
    active_by_pred: dict[str, list[str]] = {}
    for nid, node in sorted(nodes_by_id.items()):
        if nid in cycle_ids or node.initial_status != InitialStatus.ACTIVE:
            continue
        if node.supersedes is not None:
            active_by_pred.setdefault(node.supersedes, []).append(nid)
        slot = _slot_tuple(node)
        if slot is not None:
            active_by_slot.setdefault(slot, []).append(nid)

    for pred, nids in sorted(active_by_pred.items()):
        if len(nids) > 1:
            for nid in nids:
                static_reported.add(nid)
                _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "duplicate_formal_successor",
                     f"Multiple initial_status='active' nodes supersede {pred}.",
                     file_relpath=rel_by_id[nid], node_id=nid,
                     details={"predecessor_id": pred, "conflicting_node_ids": list(nids)})

    for slot, nids in sorted(
        active_by_slot.items(),
        key=lambda kv: tuple((0, "") if x is None else (1, str(x)) for x in kv[0]),
    ):
        if len(nids) <= 1:
            continue
        ancestors: set[str] = set()
        for nid in nids:
            cur, seen = nodes_by_id[nid].supersedes, set()
            while cur is not None and cur in nodes_by_id and cur not in seen:
                seen.add(cur)
                if cur in nids:
                    ancestors.add(cur)
                cur = nodes_by_id[cur].supersedes
        heads = [nid for nid in nids if nid not in ancestors]
        if len(heads) > 1:
            for nid in heads:
                static_reported.add(nid)
                _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "duplicate_active_slot",
                     f"Multiple active nodes compete for slot {slot}.",
                     file_relpath=rel_by_id[nid], node_id=nid,
                     details={"slot": list(slot), "conflicting_node_ids": list(heads)})
    return cycle_ids, static_reported


def _check_sqlite_version_drift(
    conn: sqlite3.Connection,
    proj: DerivedProjection | None,
    findings: list[DoctorFinding],
) -> None:
    """Compare SQLite derived status/slots against authoritative version projection."""
    sql_slots: dict[tuple[Any, ...], list[tuple[str, str]]] = {}
    rows = conn.execute(
        "SELECT id, file_relpath, capsule_id, entity_ref, binding_scope, slot_key, context_id, "
        "effective_status, ever_activated, superseded_by, privacy_level FROM memory_nodes"
    )
    for row in rows:
        if row["privacy_level"] == "vault_secret":
            continue
        nid, rel = str(row["id"]), str(row["file_relpath"])
        if row["effective_status"] == "active" and row["binding_scope"] in (
            "entity_default",
            "context_override",
        ):
            sk = (row["binding_scope"], row["capsule_id"], row["entity_ref"],
                  row["slot_key"], row["context_id"])
            sql_slots.setdefault(sk, []).append((nid, rel))

        if proj is not None and nid in proj.nodes:
            exp = proj.nodes[nid]
            if (
                row["effective_status"] != exp.effective_status.value
                or int(row["ever_activated"]) != exp.ever_activated
                or row["superseded_by"] != exp.superseded_by
            ):
                _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "derived_version_drift",
                     f"SQLite derived state for node {nid} differs from authoritative projection.",
                     file_relpath=rel, node_id=nid,
                     details={
                         "expected": {
                             "effective_status": exp.effective_status.value,
                             "ever_activated": exp.ever_activated,
                             "superseded_by": exp.superseded_by,
                         },
                         "actual": {
                             "effective_status": row["effective_status"],
                             "ever_activated": int(row["ever_activated"]),
                             "superseded_by": row["superseded_by"],
                         },
                     })

    for sk, members in sorted(
        sql_slots.items(),
        key=lambda kv: tuple((0, "") if x is None else (1, str(x)) for x in kv[0]),
    ):
        if len(members) > 1:
            ids = [m[0] for m in members]
            for nid, rel in members:
                _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "sqlite_duplicate_active_slot",
                     f"SQLite index has multiple active rows for slot {sk}.",
                     file_relpath=rel, node_id=nid, details={"conflicting_node_ids": ids})


def _check_version_chain(
    scan: _VaultScan,
    conn: sqlite3.Connection | None,
    schema_ver: int,
    findings: list[DoctorFinding],
) -> None:
    """Check 2: Detect duplicate active slots, forks, cycles, dangling refs, and SQLite drift."""
    nodes_by_id = {nid: node for nid, (_rel, _sha, node) in scan.nodes.items()}
    rel_by_id = {nid: rel for nid, (rel, _sha, _node) in scan.nodes.items()}

    cycle_ids, static_reported = _check_authoritative_version_graph(nodes_by_id, rel_by_id, findings)
    acyclic_nodes = {nid: n for nid, n in nodes_by_id.items() if nid not in cycle_ids}

    proj: DerivedProjection | None = None
    if scan.state_events_valid:
        try:
            proj = derive_version_projection(acyclic_nodes, scan.state_events)
        except VersionDerivationError as exc:
            _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "version_derivation_error",
                 f"Version derivation failed: {exc}", file_relpath="audit/state_events.jsonl")

    if proj is not None:
        for qnid in sorted(proj.quarantined_node_ids):
            if qnid in static_reported or qnid not in rel_by_id:
                continue
            _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "conflict_quarantined",
                 f"Node {qnid} is conflict_quarantined and requires manual RESOLVE_CONFLICT.",
                 file_relpath=rel_by_id[qnid], node_id=qnid,
                 details={"quarantined_event_ids": list(proj.quarantined_event_ids)})
        if proj.rejected_event_ids:
            _add(findings, DoctorCheckCode.VERSION_CHAIN_ANOMALY, "invalid_state_event",
                 f"Found {len(proj.rejected_event_ids)} invalid state event(s) in audit/state_events.jsonl.",
                 file_relpath="audit/state_events.jsonl",
                 details={"rejected_event_ids": list(proj.rejected_event_ids)})

    if conn is not None and schema_ver == SCHEMA_USER_VERSION:
        _check_sqlite_version_drift(conn, proj, findings)


def _check_strict_provenance(scan: _VaultScan, findings: list[DoctorFinding]) -> None:
    """Check 3: Flag ``factual`` / ``procedural`` nodes in ``strict`` capsules lacking provenance."""
    strict_capsules = {
        cid for cid, (_rel, _sha, meta) in scan.capsules.items()
        if meta.rigor_profile == RigorProfile.STRICT
    }
    for nid, (rel, _sha, node) in sorted(scan.nodes.items()):
        if node.capsule_id in strict_capsules and node.zone in (Zone.FACTUAL, Zone.PROCEDURAL):
            if node.provenance is None:
                _add(findings, DoctorCheckCode.STRICT_MISSING_PROVENANCE, "strict_missing_provenance",
                     f"Strict capsule {node.capsule_id!r} {node.zone.value} node {nid} "
                     "is missing required provenance.",
                     file_relpath=rel, node_id=nid,
                     details={"capsule_id": node.capsule_id, "zone": node.zone.value})


def _resolve_local_ref(raw_ref: str, vault_root: Path, *, require_file_hint: bool) -> Path | None:
    """Resolve a local file reference or return ``None`` for remote/non-file identifiers."""
    ref = raw_ref.strip()
    if not ref:
        return None
    m = _URI_SCHEME_RE.match(ref)
    if m is not None:
        if m.group(1).lower() == "file":
            return Path(unquote(urlparse(ref).path))
        return None
    if require_file_hint and not (ref.startswith(("/", "./", "../")) or "/" in ref or "\\" in ref):
        return None
    cand = Path(ref).expanduser()
    return cand if cand.is_absolute() else (vault_root / cand)


def _check_local_refs_and_hashes(
    config: SynapseConfig, scan: _VaultScan, findings: list[DoctorFinding]
) -> None:
    """Checks 4 & 5: Broken local provenance/attachment links and content_hash/attachment drift."""
    for nid, (rel, _sha, node) in sorted(scan.nodes.items()):
        if node.provenance is not None:
            prov = node.provenance
            is_doc_type = prov.source_type.lower() in _LOCAL_PROVENANCE_TYPES
            local_src = _resolve_local_ref(
                prov.source_id, config.vault_root, require_file_hint=not is_doc_type
            )
            if local_src is None and prov.locator and prov.locator.lower().startswith("file://"):
                local_src = _resolve_local_ref(prov.locator, config.vault_root, require_file_hint=False)

            if local_src is not None:
                if not local_src.exists() or not local_src.is_file():
                    _add(findings, DoctorCheckCode.BROKEN_LOCAL_REFERENCE, "broken_provenance_link",
                         f"Node {nid} provenance references missing local file: {prov.source_id}",
                         file_relpath=rel, node_id=nid,
                         details={"source_id": prov.source_id, "resolved_path": str(local_src)})
                elif prov.content_hash is not None:
                    expected_sha = prov.content_hash.removeprefix("sha256:").lower()
                    actual_sha = compute_sha256_file(local_src)
                    if actual_sha != expected_sha:
                        _add(findings, DoctorCheckCode.SOURCE_CONTENT_HASH_DRIFT, "provenance_hash_drift",
                             f"Source document {prov.source_id} hash drifted for node {nid}.",
                             file_relpath=rel, node_id=nid,
                             details={"source_id": prov.source_id, "resolved_path": str(local_src),
                                      "expected_sha256": expected_sha, "actual_sha256": actual_sha})

        for att in node.modalities:
            local_att = _resolve_local_ref(att.uri, config.vault_root, require_file_hint=False)
            if local_att is None:
                continue
            if not local_att.exists() or not local_att.is_file():
                _add(findings, DoctorCheckCode.BROKEN_LOCAL_REFERENCE, "broken_attachment_link",
                     f"Node {nid} modality attachment missing on disk: {att.uri}",
                     file_relpath=rel, node_id=nid,
                     details={"uri": att.uri, "modality": att.modality.value})
            elif not att.encrypted:
                actual_sha = compute_sha256_file(local_att)
                actual_size = local_att.stat().st_size
                if actual_sha != att.sha256 or (
                    att.size_bytes is not None and actual_size != att.size_bytes
                ):
                    _add(findings, DoctorCheckCode.SOURCE_CONTENT_HASH_DRIFT, "attachment_hash_drift",
                         f"Modality attachment {att.uri} integrity mismatch for node {nid}.",
                         file_relpath=rel, node_id=nid,
                         details={"uri": att.uri, "expected_sha256": att.sha256,
                                  "actual_sha256": actual_sha, "expected_size": att.size_bytes,
                                  "actual_size": actual_size})


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _check_review_inbox(
    config: SynapseConfig,
    *,
    max_inbox_items: int,
    max_inbox_age_hours: float,
    findings: list[DoctorFinding],
) -> int:
    """Check 6: Detect stale, overflowing, or corrupt ``review_inbox/*.yaml`` items."""
    inbox_dir = config.review_inbox_dir
    if not inbox_dir.exists() or inbox_dir.is_symlink() or not inbox_dir.is_dir():
        return 0

    now = datetime.now(timezone.utc)
    yaml_files = sorted(
        p for p in inbox_dir.iterdir()
        if not p.name.startswith(".") and p.suffix.lower() in (".yaml", ".yml")
    )
    valid_items: list[tuple[str, str | None]] = []

    for path in yaml_files:
        rel = path.relative_to(config.vault_root).as_posix()
        if path.is_symlink() or not path.is_file():
            _add(findings, DoctorCheckCode.REVIEW_INBOX_BACKLOG, "review_inbox_corrupt_yaml",
                 f"Refusing symlink or non-file in review_inbox: {rel}", file_relpath=rel)
            continue
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            _add(findings, DoctorCheckCode.REVIEW_INBOX_BACKLOG, "review_inbox_corrupt_yaml",
                 f"Malformed YAML in review_inbox item: {rel}", file_relpath=rel)
            continue
        if not isinstance(data, dict):
            _add(findings, DoctorCheckCode.REVIEW_INBOX_BACKLOG, "review_inbox_corrupt_yaml",
                 f"review_inbox YAML must be a mapping: {rel}", file_relpath=rel)
            continue

        nid = next(
            (data[k].strip() for k in ("node_id", "target_node_id", "candidate_node_id")
             if isinstance(data.get(k), str) and data[k].strip()),
            None,
        )
        valid_items.append((rel, nid))
        item_dt = _parse_iso_utc(data.get("created_at")) or datetime.fromtimestamp(
            path.stat().st_mtime, tz=timezone.utc
        )
        age_hours = max(0.0, (now - item_dt).total_seconds() / 3600.0)
        if age_hours >= max_inbox_age_hours:
            _add(findings, DoctorCheckCode.REVIEW_INBOX_BACKLOG, "review_inbox_stale_item",
                 f"Pending review_inbox item {rel} aged {age_hours:.1f}h "
                 f"(>= {max_inbox_age_hours:.1f}h threshold).",
                 severity=DoctorSeverity.WARNING, file_relpath=rel, node_id=nid,
                 details={"age_hours": round(age_hours, 2), "threshold_hours": max_inbox_age_hours})

    if len(valid_items) > max_inbox_items:
        files = [rel for rel, _ in valid_items]
        nids = [nid for _, nid in valid_items if nid is not None]
        _add(findings, DoctorCheckCode.REVIEW_INBOX_BACKLOG, "review_inbox_count_exceeded",
             f"review_inbox backlog has {len(valid_items)} pending items (max {max_inbox_items}).",
             severity=DoctorSeverity.WARNING, file_relpath="review_inbox",
             node_id=nids[0] if nids else None,
             details={"pending_count": len(valid_items), "max_inbox_items": max_inbox_items,
                      "files": files, "node_ids": nids})
    return len(yaml_files)


def run_health_check(
    config: SynapseConfig,
    *,
    max_inbox_items: int = 5,
    max_inbox_age_hours: float = 72.0,
) -> DoctorReport:
    """Execute all 6 Memory Doctor checks + ``PRAGMA user_version`` strictly read-only."""
    t0 = time.perf_counter()
    vault_root = config.vault_root
    if vault_root.is_symlink():
        raise DoctorError(f"Refusing symlink vault_root: {vault_root}")
    if not vault_root.exists() or not vault_root.is_dir():
        raise DoctorError(f"Vault directory does not exist or is not a directory: {vault_root}")
    if max_inbox_items < 0 or max_inbox_age_hours < 0:
        raise DoctorError("max_inbox_items and max_inbox_age_hours must be non-negative")

    findings: list[DoctorFinding] = []
    scan = _scan_vault_readonly(config, findings)
    conn, schema_ver, db_present = _open_readonly_db(config, findings)
    try:
        _check_hash_desync(config, scan, conn, schema_ver, findings)
        _check_version_chain(scan, conn, schema_ver, findings)
    finally:
        if conn is not None:
            conn.close()

    _check_strict_provenance(scan, findings)
    _check_local_refs_and_hashes(config, scan, findings)
    inbox_count = _check_review_inbox(
        config,
        max_inbox_items=max_inbox_items,
        max_inbox_age_hours=max_inbox_age_hours,
        findings=findings,
    )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return DoctorReport(
        vault_root=vault_root,
        schema_user_version=schema_ver,
        expected_schema_user_version=SCHEMA_USER_VERSION,
        index_db_present=db_present,
        capsules_scanned=len(scan.capsules),
        nodes_scanned=len(scan.nodes) + len(scan.secret_stubs),
        review_inbox_count=inbox_count,
        findings=tuple(findings),
        elapsed_ms=elapsed_ms,
    )


__all__ = [
    "DoctorCheckCode",
    "DoctorError",
    "DoctorFinding",
    "DoctorReport",
    "DoctorSeverity",
    "run_health_check",
]
