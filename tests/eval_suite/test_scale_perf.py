"""Phase 5 / Task 5.5 — 10,000-Node Scale Performance Benchmark & End-to-End Regression Gate.

Implements ``DEVELOPMENT_ROADMAP.md`` Task 5.5 and ``docs/ARCHITECTURE_v2.1.md`` (§5.2):
- Deterministically synthesizes ``N = 10,000`` valid v2.1.2 memory nodes inside an isolated
  ``pytest tmp_path`` Vault using fixed ``random_seed = 20261211`` (never touching formal
  ``Memory-Vault`` and never downsampling ``N``):
    * 200 ``core_self`` verified immune nodes
    * 1,500 multi-version chain nodes (500 chains x 3 versions, incl. 100 append-only rollbacks)
    * 1,600 strong-edge graph cluster nodes (400 clusters x 4 nodes covering all 4 edge types + hop-3 fence)
    * 400 ``frozen`` historical capsule nodes (``cap_scale_frozen``)
    * 6,280 bilingual zh/en + product-model corpus nodes across all 6 cognitive zones & 4 active capsules
    * 20 encrypted ``vault_secret`` envelopes (Per-Record HKDF + AES-256-GCM locked opaque stubs)
- Builds ``.synapse/index.db`` via REAL ``rebuild_index()`` (no fake SQLite shortcuts),
  measures cold & repeat full ``rebuild_index()`` latency, ``Memory Doctor`` cold/warm latency,
  ``>= 100`` fixed hot FTS5 / ``MemoryKernel.search_lexical`` / Explorer ``/nodes`` paginated queries
  (10 warmups discarded + 120 measured), ``>= 100`` 1-2 hop Local Ego-Graph queries (``hops=1`` &
  ``hops=2`` with ``CallerGuard``), and sampled read-only ``+N Days`` decay simulation latency.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import platform
import random
import resource
import sqlite3
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml
from starlette.testclient import TestClient

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.doctor.health_check import run_health_check
from synapse_core.doctor.rebuilder import RebuildReport, rebuild_index
from synapse_core.interfaces.explorer_api import create_explorer_app
from synapse_core.kernel.memory_kernel import MemoryKernel
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    CapsuleStatus,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    Provenance,
    RelationRef,
    RelationType,
    RigorProfile,
    SpaceScope,
    TrustTier,
    Zone,
)
from synapse_core.kernel.security import (
    CallerGuard,
    CallerProfile,
    CallerRegistry,
    VerifiedCaller,
    hash_caller_token,
)
from synapse_core.storage.crypto import (
    InMemoryKeychainBackend,
    VaultKeyManager,
    encrypt_secret_node,
    write_secret_envelope_file,
)
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import serialize_capsule_yaml, serialize_node_markdown

RANDOM_SEED = 20261211
TOTAL_NODES = 10_000
WARMUP_COUNT = 10
HOT_QUERY_COUNT = 120

_CROCKFORD_B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_SECRET_CANARY = "SCALE_VAULT_SECRET_CANARY_998877"
_FROZEN_CANARY = "FROZEN_SCALE_SENTINEL_2025"

_SCALE_TOKENS: dict[str, str] = {
    "scale_owner": "scale55_tok_owner_001",
    "scale_bal_pub": "scale55_tok_bal_pub_002",
}

_BILINGUAL_TOPICS: tuple[tuple[str, str], ...] = (
    ("北欧美金结算", "Nordic USD settlement protocol"),
    ("鹿特丹清关", "Rotterdam customs clearance SOP"),
    ("供应链交付条款", "Supply chain DDP delivery terms"),
    ("延迟抖动排查", "Tail latency jitter diagnostics"),
    ("库存容量规划", "Cluster storage capacity forecast"),
    ("值班告警升级", "Oncall paging escalation ladder"),
    ("数据库冷热备份", "Snapshot backup verification drill"),
    ("缓存淘汰策略", "LRU cache eviction tuning guide"),
    ("多语种检索评测", "Multilingual retrieval benchmark"),
    ("跨境税务合规", "Cross-border VAT compliance rule"),
    ("版本链审计规范", "Immutable version audit checklist"),
    ("密钥轮换演练", "Per-record HKDF key rotation runbook"),
    ("内存峰值压测", "Apple Silicon RSS memory profile"),
    ("前端白盒脱敏", "Zero-CDN white-box UI escaping"),
    ("合同签署审批", "Contract review approval workflow"),
    ("单次特例覆盖", "Context override isolation rule"),
    ("知识图谱扩散", "Controlled 2-hop ego-graph spread"),
    ("长期记忆巩固", "Selective ACT-R retention curve"),
    ("容器调度亲和", "Kubernetes pod affinity topology"),
    ("硬件固件校准", "Sensor firmware tolerance matrix"),
)

_MODEL_CODES: tuple[str, ...] = (
    "M3_H_10",
    "M3-10",
    "2x12S",
    "T3-Pro",
    "T3-Pro-Max",
    "v2.1",
    "v2.10",
    "SRV-9000X",
    "K8S-v1.31",
    "APFS-FSYNC",
    "HKDF-256",
    "DDP-RTM",
    "FOB-SHA",
    "EXW-HAM",
    "NVME-4T-G4",
    "ETH-100G-QSFP",
)

_ALL_ZONES: tuple[Zone, ...] = (
    Zone.WORKING,
    Zone.EPISODIC,
    Zone.FACTUAL,
    Zone.PREFERENCE,
    Zone.SUMMARY,
    Zone.PROCEDURAL,
)


@dataclass(slots=True)
class _ScaleVaultFixture:
    cfg: SynapseConfig
    store: TransactionalStore
    kernel: MemoryKernel
    client: TestClient
    owner_caller: VerifiedCaller
    scoped_caller: VerifiedCaller
    headers: dict[str, dict[str, str]]
    initial_rebuild: RebuildReport
    disk_gen_ms: float
    cluster_centers: list[tuple[str, str, str, str]]  # (c0, c1, c2, c3)
    chain_heads: list[tuple[str, str, str]]  # (v1, v2, v3)
    secret_ids: list[str]
    hot_queries: list[str]
    metrics: dict[str, Any] = field(default_factory=dict)


def _deterministic_ulid(rng: random.Random, timestamp_ms: int) -> str:
    rand_int = rng.getrandbits(80)
    value = (timestamp_ms << 80) | rand_int
    chars = ["0"] * 26
    for i in range(25, -1, -1):
        chars[i] = _CROCKFORD_B32[value & 0x1F]
        value >>= 5
    return "".join(chars)


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def _latency_stats(samples_ms: Sequence[float], *, warmup: int) -> dict[str, Any]:
    if not samples_ms:
        return {"warmup": warmup, "count": 0, "p50_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0, "mean_ms": 0.0}
    return {
        "warmup": warmup,
        "count": len(samples_ms),
        "p50_ms": round(_percentile(samples_ms, 50.0), 3),
        "p95_ms": round(_percentile(samples_ms, 95.0), 3),
        "max_ms": round(max(samples_ms), 3),
        "mean_ms": round(sum(samples_ms) / len(samples_ms), 3),
    }


def _collect_hardware_info() -> dict[str, Any]:
    cpu_brand = platform.processor() or platform.machine()
    mem_bytes: int | None = None
    if platform.system() == "Darwin":
        try:
            brand = subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"], text=True
            ).strip()
            if brand:
                cpu_brand = brand
        except Exception:
            pass
        try:
            mem_bytes = int(subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True).strip())
        except Exception:
            pass
    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu": cpu_brand,
        "cpu_cores": os.cpu_count(),
        "ram_gib": round(mem_bytes / (1024**3), 2) if mem_bytes else None,
        "python_version": platform.python_version(),
        "sqlite_version": sqlite3.sqlite_version,
    }


def _write_node_fast(vault_root: Path, node: MemoryNode) -> None:
    if node.scope == SpaceScope.CORE_SELF:
        dest = vault_root / "core_self" / node.zone.value / f"{node.id}.md"
    else:
        dest = vault_root / "capsules" / node.capsule_id / node.zone.value / f"{node.id}.md"
    dest.write_bytes(serialize_node_markdown(node))


def _write_vault_yaml(cfg: SynapseConfig) -> None:
    vault_yaml = {
        "schema_version": "2.1.2",
        "caller_profiles": [
            {
                "profile_id": "scale_owner",
                "token_sha256": hash_caller_token(_SCALE_TOKENS["scale_owner"]),
                "allowed_capsules": ["*"],
                "max_privacy_level": "vault_secret",
                "allow_write": True,
                "allow_frozen_read": True,
                "allow_secret_unlock": True,
                "is_human": True,
            },
            {
                "profile_id": "scale_bal_pub",
                "token_sha256": hash_caller_token(_SCALE_TOKENS["scale_bal_pub"]),
                "allowed_capsules": ["cap_scale_balanced"],
                "max_privacy_level": "public",
                "allow_write": False,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
        ],
    }
    cfg.vault_config_path.write_text(yaml.safe_dump(vault_yaml, sort_keys=False), encoding="utf-8")


def _generate_10k_authoritative_vault(vault_root: Path) -> tuple[
    SynapseConfig,
    list[tuple[str, str, str, str]],
    list[tuple[str, str, str]],
    list[str],
    list[str],
    float,
]:
    """Programmatically write 10,000 valid authoritative v2.1.2 files (seed=20261211)."""
    t0 = time.perf_counter()
    rng = random.Random(RANDOM_SEED)
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    (vault_root / "frozen_capsules").mkdir(exist_ok=True)

    # Local source documents for strict provenance & Doctor hash integrity checks
    docs_dir = vault_root / "docs"
    docs_dir.mkdir(exist_ok=True)
    doc_policy_bytes = b"# Scale Policy v1\nVerified deterministic policy baseline for 10k benchmark.\n"
    doc_sop_bytes = b"# Scale SOP v1\nVerified deterministic operational procedure baseline.\n"
    (docs_dir / "scale_policy_v1.md").write_bytes(doc_policy_bytes)
    (docs_dir / "scale_sop_v1.md").write_bytes(doc_sop_bytes)
    prov_policy = Provenance(
        source_type="local_file",
        source_id="docs/scale_policy_v1.md",
        locator="section:1",
        content_hash=hashlib.sha256(doc_policy_bytes).hexdigest(),
        captured_at="2026-12-01T00:00:00Z",
        verified_by="owner",
    )
    prov_sop = Provenance(
        source_type="local_file",
        source_id="docs/scale_sop_v1.md",
        locator="section:2",
        content_hash=hashlib.sha256(doc_sop_bytes).hexdigest(),
        captured_at="2026-12-01T00:00:00Z",
        verified_by="owner",
    )

    # Pre-create capsule directories and capsule.yaml files
    capsule_specs = (
        ("cap_scale_strict", RigorProfile.STRICT, CapsuleStatus.ACTIVE, None),
        ("cap_scale_balanced", RigorProfile.BALANCED, CapsuleStatus.ACTIVE, None),
        ("cap_scale_fluid", RigorProfile.FLUID, CapsuleStatus.ACTIVE, None),
        ("cap_scale_ops", RigorProfile.BALANCED, CapsuleStatus.ACTIVE, None),
        ("cap_scale_frozen", RigorProfile.BALANCED, CapsuleStatus.FROZEN, "2026-12-05T00:00:00Z"),
    )
    for z in _ALL_ZONES:
        (vault_root / "core_self" / z.value).mkdir(parents=True, exist_ok=True)
    for cid, rigor, cstat, fat in capsule_specs:
        cap_dir = vault_root / "capsules" / cid
        cap_dir.mkdir(parents=True, exist_ok=True)
        for z in _ALL_ZONES:
            (cap_dir / z.value).mkdir(parents=True, exist_ok=True)
        meta = CapsuleMetadata(
            capsule_id=cid,
            rigor_profile=rigor,
            capsule_status=cstat,
            frozen_at=fat,
            created_at="2026-12-01T00:00:00Z",
        )
        (cap_dir / "capsule.yaml").write_bytes(serialize_capsule_yaml(meta))

    base_dt = datetime(2026, 12, 1, 1, 0, 0, tzinfo=timezone.utc)
    base_ts_ms = int(base_dt.timestamp() * 1000)
    seq = 0

    def next_id_and_ts() -> tuple[str, str]:
        nonlocal seq
        seq += 1
        uid = _deterministic_ulid(rng, base_ts_ms + seq * 10)
        ts = (base_dt + timedelta(seconds=seq)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return uid, ts

    total_written = 0

    # 1) 200 Core Self verified immune nodes
    core_zones = (Zone.PREFERENCE, Zone.PROCEDURAL, Zone.FACTUAL)
    for i in range(200):
        uid, ts = next_id_and_ts()
        zh, en = _BILINGUAL_TOPICS[i % len(_BILINGUAL_TOPICS)]
        node = MemoryNode(
            id=uid,
            capsule_id="core_self",
            zone=core_zones[i % len(core_zones)],
            scope=SpaceScope.CORE_SELF,
            entity_ref=None,
            title=f"核心原则 #{i:03d} {zh}",
            content=f"Core principle {i:03d}: {en} · 保持可验证白盒证据与严格边界。",
            binding_scope=BindingScope.STANDALONE,
            initial_status=InitialStatus.ACTIVE,
            immune=True,
            trust_tier=TrustTier.VERIFIED,
            created_at=ts,
            privacy_level=PrivacyLevel.PUBLIC,
        )
        _write_node_fast(vault_root, node)
        total_written += 1

    # 2) 500 multi-version chains x 3 = 1,500 nodes (100 rollbacks + 400 upgrades -> 1,000 SUPERSEDED_BY edges)
    chain_heads: list[tuple[str, str, str]] = []
    chain_caps = (
        ("cap_scale_strict", "org:ent_", 150),
        ("cap_scale_balanced", "proj:sys_", 200),
        ("cap_scale_ops", "proj:ops_", 150),
    )
    chain_idx = 0
    for cid, ent_prefix, count in chain_caps:
        is_strict = cid == "cap_scale_strict"
        for local_i in range(count):
            ent_ref = f"{ent_prefix}{local_i % 50:03d}"
            slot_key = f"policy_slot_{chain_idx:03d}"
            zh, en = _BILINGUAL_TOPICS[chain_idx % len(_BILINGUAL_TOPICS)]
            model_code = _MODEL_CODES[chain_idx % len(_MODEL_CODES)]
            v1_id, ts1 = next_id_and_ts()
            v2_id, ts2 = next_id_and_ts()
            v3_id, ts3 = next_id_and_ts()
            is_rollback = (chain_idx % 5 == 0)

            for ver_num, (nid, ts, sup, rev) in enumerate(
                (
                    (v1_id, ts1, None, None),
                    (v2_id, ts2, v1_id, None),
                    (v3_id, ts3, v2_id, v1_id if is_rollback else None),
                ),
                start=1,
            ):
                node = MemoryNode(
                    id=nid,
                    capsule_id=cid,
                    zone=Zone.FACTUAL,
                    scope=SpaceScope.ENTITY_SANDBOX,
                    entity_ref=ent_ref,
                    title=f"{zh} 规格 {model_code} v{ver_num} [{slot_key}]",
                    content=f"{en} revision {ver_num} for {ent_ref} slot {slot_key} model {model_code}.",
                    binding_scope=BindingScope.ENTITY_DEFAULT,
                    slot_key=slot_key,
                    initial_status=InitialStatus.ACTIVE,
                    supersedes=sup,
                    reverted_from=rev,
                    immune=True,
                    trust_tier=TrustTier.VERIFIED,
                    provenance=prov_policy if is_strict else None,
                    created_at=ts,
                    privacy_level=PrivacyLevel.PUBLIC,
                )
                _write_node_fast(vault_root, node)
                total_written += 1
            chain_heads.append((v1_id, v2_id, v3_id))
            chain_idx += 1

    # 3) 400 graph clusters x 4 = 1,600 nodes (1,200 explicit strong edges: CAUSED_BY, DERIVED_FROM, BELONGS_TO)
    cluster_centers: list[tuple[str, str, str, str]] = []
    for cl_i in range(400):
        cid = "cap_scale_balanced" if cl_i < 250 else "cap_scale_ops"
        c0_id, ts0 = next_id_and_ts()
        c1_id, ts1 = next_id_and_ts()
        c2_id, ts2 = next_id_and_ts()
        c3_id, ts3 = next_id_and_ts()
        zh, en = _BILINGUAL_TOPICS[cl_i % len(_BILINGUAL_TOPICS)]
        model_code = _MODEL_CODES[cl_i % len(_MODEL_CODES)]

        specs = (
            (c0_id, ts0, Zone.EPISODIC, False, [RelationRef(type=RelationType.CAUSED_BY, target_id=c1_id, weight=0.95)], f"故障簇 C0-{cl_i:03d} {zh}"),
            (c1_id, ts1, Zone.WORKING, False, [RelationRef(type=RelationType.DERIVED_FROM, target_id=c2_id, weight=0.90)], f"草稿簇 C1-{cl_i:03d} {model_code}"),
            (c2_id, ts2, Zone.SUMMARY, True, [RelationRef(type=RelationType.BELONGS_TO, target_id=c3_id, weight=0.85)], f"摘要簇 C2-{cl_i:03d} {zh}"),
            (c3_id, ts3, Zone.FACTUAL, True, [], f"事实簇 C3-{cl_i:03d} Hop3边界 {model_code}"),
        )
        for nid, ts, z, imm, rels, title in specs:
            node = MemoryNode(
                id=nid,
                capsule_id=cid,
                zone=z,
                scope=SpaceScope.CAPSULE,
                title=title,
                content=f"Cluster {cl_i:03d} ({cid}): {en} · 型号 {model_code} · 强边追踪节点。",
                binding_scope=BindingScope.STANDALONE,
                initial_status=InitialStatus.ACTIVE,
                relations=rels,
                immune=imm,
                trust_tier=TrustTier.OBSERVED,
                created_at=ts,
                privacy_level=PrivacyLevel.PUBLIC,
            )
            _write_node_fast(vault_root, node)
            total_written += 1
        cluster_centers.append((c0_id, c1_id, c2_id, c3_id))

    # 4) 400 frozen historical capsule nodes (cap_scale_frozen)
    for fi in range(400):
        uid, ts = next_id_and_ts()
        zh, en = _BILINGUAL_TOPICS[fi % len(_BILINGUAL_TOPICS)]
        node = MemoryNode(
            id=uid,
            capsule_id="cap_scale_frozen",
            zone=_ALL_ZONES[fi % len(_ALL_ZONES)],
            scope=SpaceScope.CAPSULE,
            title=f"封存历史归档 #{fi:03d} {zh}",
            content=f"{_FROZEN_CANARY} archived record {fi:03d}: {en}.",
            binding_scope=BindingScope.STANDALONE,
            initial_status=InitialStatus.ACTIVE,
            immune=(fi % 2 == 0),
            trust_tier=TrustTier.VERIFIED if fi % 2 == 0 else TrustTier.OBSERVED,
            created_at=ts,
            privacy_level=PrivacyLevel.PUBLIC if fi % 3 != 0 else PrivacyLevel.PERSONAL,
        )
        _write_node_fast(vault_root, node)
        total_written += 1

    # 5) 6,280 mixed 6-zone bilingual & exact product-model corpus nodes
    bulk_plan = (
        ("cap_scale_strict", 1500),
        ("cap_scale_balanced", 2000),
        ("cap_scale_fluid", 1500),
        ("cap_scale_ops", 1280),
    )
    hot_queries: list[str] = []
    planted_idx = 0
    bulk_seq = 0
    for cid, count in bulk_plan:
        is_strict = cid == "cap_scale_strict"
        for _ in range(count):
            uid, ts = next_id_and_ts()
            z = _ALL_ZONES[bulk_seq % len(_ALL_ZONES)]
            zh, en = _BILINGUAL_TOPICS[rng.randrange(len(_BILINGUAL_TOPICS))]
            model_code = _MODEL_CODES[rng.randrange(len(_MODEL_CODES))]
            # Plant 120 unique deterministic hot-query anchor tokens in active non-frozen capsules
            anchor = ""
            if planted_idx < HOT_QUERY_COUNT and bulk_seq % 45 == 0:
                if planted_idx % 4 == 0:
                    q_term = f"M3_H_{100 + planted_idx}"
                    anchor = f" 精确型号 {q_term}"
                elif planted_idx % 4 == 1:
                    q_term = f"北欧美金批次{planted_idx:03d}"
                    anchor = f" 业务主题 {q_term}"
                elif planted_idx % 4 == 2:
                    q_term = f"T3-Pro-{planted_idx:03d}"
                    anchor = f" 混合检索 {q_term} {zh}"
                else:
                    q_term = f"rotterdam_{planted_idx:03d}"
                    anchor = f" English tag {q_term} {model_code}"
                hot_queries.append(q_term)
                planted_idx += 1

            prov = None
            if is_strict and z in (Zone.FACTUAL, Zone.PROCEDURAL):
                prov = prov_policy if z == Zone.FACTUAL else prov_sop
            tier = (
                TrustTier.VERIFIED
                if is_strict
                else (TrustTier.OBSERVED if bulk_seq % 3 != 0 else TrustTier.INFERRED)
            )
            node = MemoryNode(
                id=uid,
                capsule_id=cid,
                zone=z,
                scope=SpaceScope.CAPSULE,
                title=f"[{cid}] {zh} {model_code} #{bulk_seq:04d}{anchor}",
                content=(
                    f"Record {bulk_seq:04d} in {cid}/{z.value}: {en}. "
                    f"关键参数 {model_code} · {zh}{anchor}."
                ),
                binding_scope=BindingScope.STANDALONE,
                initial_status=InitialStatus.ACTIVE,
                immune=(z in (Zone.FACTUAL, Zone.PREFERENCE, Zone.PROCEDURAL, Zone.SUMMARY)),
                trust_tier=tier,
                provenance=prov,
                created_at=ts,
                privacy_level=PrivacyLevel.PUBLIC if bulk_seq % 4 != 0 else PrivacyLevel.PERSONAL,
            )
            _write_node_fast(vault_root, node)
            total_written += 1
            bulk_seq += 1

    # 6) 20 encrypted vault_secret envelopes (Per-Record HKDF + AES-256-GCM)
    cfg = SynapseConfig(vault_root=vault_root, code_root=vault_root.parent / "code_scale_10k")
    _write_vault_yaml(cfg)
    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    sec_session = km.unlock_with_keychain()
    secret_ids: list[str] = []
    for si in range(20):
        uid, ts = next_id_and_ts()
        snode = MemoryNode(
            id=uid,
            capsule_id="cap_scale_balanced",
            zone=Zone.FACTUAL,
            scope=SpaceScope.CAPSULE,
            title=f"绝密凭证 #{si:02d}",
            content=f"{_SECRET_CANARY}_{si:02d}",
            binding_scope=BindingScope.STANDALONE,
            initial_status=InitialStatus.ACTIVE,
            immune=True,
            trust_tier=TrustTier.VERIFIED,
            created_at=ts,
            privacy_level=PrivacyLevel.VAULT_SECRET,
            public_alias="[LOCKED SECRET]",
        )
        env = encrypt_secret_node(snode, sec_session)
        write_secret_envelope_file(cfg, env)
        secret_ids.append(uid)
        total_written += 1

    assert total_written == TOTAL_NODES, f"Expected {TOTAL_NODES} nodes, generated {total_written}"
    assert len(hot_queries) == HOT_QUERY_COUNT, f"Expected {HOT_QUERY_COUNT} hot queries, got {len(hot_queries)}"
    disk_gen_ms = (time.perf_counter() - t0) * 1000.0
    return cfg, cluster_centers, chain_heads, secret_ids, hot_queries, disk_gen_ms


@pytest.fixture(scope="module")
def scale_10k_vault(tmp_path_factory: pytest.TempPathFactory) -> _ScaleVaultFixture:
    vault_root = tmp_path_factory.mktemp("synapse_scale_10k") / "vault"
    cfg, cluster_centers, chain_heads, secret_ids, hot_queries, disk_gen_ms = (
        _generate_10k_authoritative_vault(vault_root)
    )
    initial_rebuild = rebuild_index(cfg, wipe_derived_dir=False)
    store = TransactionalStore.open(config=cfg, prefer_fullfsync=False)

    reg = CallerRegistry()
    reg.register_token(
        _SCALE_TOKENS["scale_owner"],
        CallerProfile(
            profile_id="scale_owner",
            allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.VAULT_SECRET,
            allow_write=True,
            allow_frozen_read=True,
            allow_secret_unlock=True,
            is_human=True,
        ),
    )
    reg.register_token(
        _SCALE_TOKENS["scale_bal_pub"],
        CallerProfile(
            profile_id="scale_bal_pub",
            allowed_capsules=frozenset({"cap_scale_balanced"}),
            max_privacy_level=PrivacyLevel.PUBLIC,
            allow_write=False,
            allow_frozen_read=False,
            allow_secret_unlock=False,
            is_human=False,
        ),
    )
    owner_caller = reg.authenticate(_SCALE_TOKENS["scale_owner"])
    scoped_caller = reg.authenticate(_SCALE_TOKENS["scale_bal_pub"])
    kernel = MemoryKernel(store, caller_guard=CallerGuard(), require_caller=True)

    app = create_explorer_app(cfg, allowed_origins=["http://127.0.0.1:8765"])
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    headers = {pid: {"Authorization": f"Bearer {tok}"} for pid, tok in _SCALE_TOKENS.items()}

    return _ScaleVaultFixture(
        cfg=cfg,
        store=store,
        kernel=kernel,
        client=client,
        owner_caller=owner_caller,
        scoped_caller=scoped_caller,
        headers=headers,
        initial_rebuild=initial_rebuild,
        disk_gen_ms=disk_gen_ms,
        cluster_centers=cluster_centers,
        chain_heads=chain_heads,
        secret_ids=secret_ids,
        hot_queries=hot_queries,
    )


# ---------------------------------------------------------------------------
# 1. 10,000-Node Rebuild-Index Consistency & Memory Doctor Cold/Warm Latency
# ---------------------------------------------------------------------------


def test_scale_10k_rebuild_index_consistency_and_doctor_health(
    scale_10k_vault: _ScaleVaultFixture,
) -> None:
    fx = scale_10k_vault
    r1 = fx.initial_rebuild
    assert r1.nodes_rebuilt == TOTAL_NODES
    assert r1.secret_stubs_rebuilt == 20
    assert r1.capsules_rebuilt == 5
    assert r1.edges_rebuilt == 2_200  # 1,000 SUPERSEDED_BY + 1,200 explicit strong edges
    assert r1.quarantined_event_ids == ()
    assert r1.quarantined_node_ids == ()

    # Verify all 4 strong edge types & version chain counts in SQLite
    with fx.store.repository.sqlite.connect() as conn:
        edge_counts = {
            str(row["edge_type"]): int(row["cnt"])
            for row in conn.execute(
                "SELECT edge_type, COUNT(*) AS cnt FROM memory_edges GROUP BY edge_type"
            ).fetchall()
        }
        status_counts = {
            str(row["effective_status"]): int(row["cnt"])
            for row in conn.execute(
                "SELECT effective_status, COUNT(*) AS cnt FROM memory_nodes GROUP BY effective_status"
            ).fetchall()
        }
        rollback_cnt = int(
            conn.execute("SELECT COUNT(*) FROM memory_nodes WHERE reverted_from IS NOT NULL").fetchone()[0]
        )
        fts_secret_cnt = int(
            conn.execute(
                "SELECT COUNT(*) FROM memory_fts WHERE node_id IN ("
                "SELECT id FROM memory_nodes WHERE privacy_level = 'vault_secret')"
            ).fetchone()[0]
        )

    assert edge_counts == {
        "BELONGS_TO": 400,
        "CAUSED_BY": 400,
        "DERIVED_FROM": 400,
        "SUPERSEDED_BY": 1_000,
    }
    assert status_counts["superseded"] == 1_000
    assert status_counts["locked_opaque"] == 20
    assert status_counts["active"] == TOTAL_NODES - 1_000 - 20
    assert rollback_cnt == 100
    assert fts_secret_cnt == 0

    # Repeat full wipe + rebuild to prove determinism, zero crash, zero deadlock
    r2 = rebuild_index(fx.cfg, wipe_derived_dir=True)
    assert r2.nodes_rebuilt == r1.nodes_rebuilt == TOTAL_NODES
    assert r2.edges_rebuilt == r1.edges_rebuilt == 2_200
    assert r2.secret_stubs_rebuilt == r1.secret_stubs_rebuilt == 20
    assert r2.capsules_rebuilt == r1.capsules_rebuilt == 5

    # Memory Doctor full 10,000-node health check (cold + warm)
    doc_cold = run_health_check(fx.cfg)
    assert doc_cold.healthy is True, f"Doctor findings: {[f.to_dict() for f in doc_cold.findings[:5]]}"
    assert doc_cold.error_count == 0 and doc_cold.warning_count == 0
    assert doc_cold.nodes_scanned == TOTAL_NODES
    assert doc_cold.capsules_scanned == 5

    doc_warm = run_health_check(fx.cfg)
    assert doc_warm.healthy is True and doc_warm.nodes_scanned == TOTAL_NODES

    index_size_mib = fx.cfg.index_db_path.stat().st_size / (1024 * 1024)
    fx.metrics["rebuild_index"] = {
        "disk_generation_ms": round(fx.disk_gen_ms, 2),
        "cold_rebuild_ms": round(r1.elapsed_ms, 2),
        "repeat_wipe_rebuild_ms": round(r2.elapsed_ms, 2),
        "index_db_size_mib": round(index_size_mib, 2),
        "nodes_rebuilt": r2.nodes_rebuilt,
        "edges_rebuilt": r2.edges_rebuilt,
        "secret_stubs_rebuilt": r2.secret_stubs_rebuilt,
    }
    fx.metrics["memory_doctor"] = {
        "cold_ms": round(doc_cold.elapsed_ms, 2),
        "warm_ms": round(doc_warm.elapsed_ms, 2),
        "nodes_scanned": doc_warm.nodes_scanned,
        "healthy": doc_warm.healthy,
        "error_count": doc_warm.error_count,
    }


# ---------------------------------------------------------------------------
# 2. FTS5 Lexical & Explorer /v1/explorer/nodes Pagination Latency (>= 100 Hot Queries)
# ---------------------------------------------------------------------------


def test_scale_10k_fts5_lexical_and_explorer_nodes_pagination_p95(
    scale_10k_vault: _ScaleVaultFixture,
) -> None:
    fx = scale_10k_vault
    secret_set = set(fx.secret_ids)

    # A) Direct SQLite FTS5 search_fts (10 warmups + 120 measured)
    for q in fx.hot_queries[:WARMUP_COUNT]:
        fx.store.repository.sqlite.search_fts(q, limit=20)
    fts_samples: list[float] = []
    for q in fx.hot_queries:
        t0 = time.perf_counter()
        hits = fx.store.repository.sqlite.search_fts(q, limit=20)
        fts_samples.append((time.perf_counter() - t0) * 1000.0)
        assert len(hits) >= 1, f"Direct FTS5 missed planted anchor query {q!r}"
        assert all(h.node_id not in secret_set for h in hits)

    # B) Governed MemoryKernel.search_lexical with CallerGuard & Frozen filter (10 warmups + 120 measured)
    for q in fx.hot_queries[:WARMUP_COUNT]:
        fx.kernel.search_lexical(q, limit=20, caller=fx.owner_caller)
    kernel_lex_samples: list[float] = []
    for q in fx.hot_queries:
        t0 = time.perf_counter()
        hits = fx.kernel.search_lexical(q, limit=20, caller=fx.owner_caller)
        kernel_lex_samples.append((time.perf_counter() - t0) * 1000.0)
        assert len(hits) >= 1, f"MemoryKernel.search_lexical missed planted anchor query {q!r}"
        assert all(h.capsule_id != "cap_scale_frozen" for h in hits)
        assert all(h.node_id not in secret_set for h in hits)

    # Negative check: frozen canary & secret canary return 0 hits under normal lexical search
    assert fx.kernel.search_lexical(_FROZEN_CANARY, limit=10, caller=fx.owner_caller) == []
    assert fx.kernel.search_lexical(_SECRET_CANARY, limit=10, caller=fx.owner_caller) == []

    # C) Explorer /v1/explorer/nodes pagination (10 warmups + 120 measured)
    page_urls = [
        f"/v1/explorer/nodes?capsule_id={('cap_scale_balanced', 'cap_scale_strict', 'cap_scale_fluid', 'cap_scale_ops')[i % 4]}"
        f"&zone={_ALL_ZONES[i % len(_ALL_ZONES)].value}&effective_status=active&limit=20&offset={(i % 5) * 20}"
        for i in range(HOT_QUERY_COUNT)
    ]
    for url in page_urls[:WARMUP_COUNT]:
        r = fx.client.get(url, headers=fx.headers["scale_owner"])
        assert r.status_code == 200
    explorer_nodes_samples: list[float] = []
    for url in page_urls:
        t0 = time.perf_counter()
        r = fx.client.get(url, headers=fx.headers["scale_owner"])
        explorer_nodes_samples.append((time.perf_counter() - t0) * 1000.0)
        assert r.status_code == 200
        body = r.json()
        assert body["limit"] == 20
        assert len(body["nodes"]) <= 20
        assert all(not n.get("locked") for n in body["nodes"])

    fx.metrics["fts5_direct"] = _latency_stats(fts_samples, warmup=WARMUP_COUNT)
    fx.metrics["kernel_search_lexical"] = _latency_stats(kernel_lex_samples, warmup=WARMUP_COUNT)
    fx.metrics["explorer_nodes_pagination"] = _latency_stats(
        explorer_nodes_samples, warmup=WARMUP_COUNT
    )


# ---------------------------------------------------------------------------
# 3. 1-2 Hop Local Ego-Graph & Sampled Read-Only +N Days Decay Latency
# ---------------------------------------------------------------------------


def test_scale_10k_ego_graph_1_2_hop_and_decay_simulate_p95(
    scale_10k_vault: _ScaleVaultFixture,
) -> None:
    fx = scale_10k_vault

    # Security smoke at 10k scale: vault_secret & cross-capsule scoped caller blocked (403)
    assert fx.client.get(
        f"/v1/explorer/graph?center_node_id={fx.secret_ids[0]}&hops=1",
        headers=fx.headers["scale_owner"],
    ).status_code == 403
    ops_center = fx.cluster_centers[300][0]  # belongs to cap_scale_ops
    assert fx.client.get(
        f"/v1/explorer/graph?center_node_id={ops_center}&hops=1",
        headers=fx.headers["scale_bal_pub"],
    ).status_code == 403

    # Warmup (10 discarded)
    for i in range(WARMUP_COUNT):
        c0 = fx.cluster_centers[i][0]
        r = fx.client.get(f"/v1/explorer/graph?center_node_id={c0}&hops=2", headers=fx.headers["scale_owner"])
        assert r.status_code == 200

    # 60 measured hops=1 queries + 60 measured hops=2 queries = 120 hot Ego-Graph queries
    hop1_samples: list[float] = []
    hop2_samples: list[float] = []
    for i in range(60):
        c0, c1, c2, c3 = fx.cluster_centers[i]
        caller_hdr = fx.headers["scale_bal_pub"] if i % 2 == 0 else fx.headers["scale_owner"]

        t0 = time.perf_counter()
        r1 = fx.client.get(f"/v1/explorer/graph?center_node_id={c0}&hops=1", headers=caller_hdr)
        hop1_samples.append((time.perf_counter() - t0) * 1000.0)
        assert r1.status_code == 200
        g1 = r1.json()
        assert {n["id"] for n in g1["nodes"]} == {c0, c1}

        t1 = time.perf_counter()
        r2 = fx.client.get(f"/v1/explorer/graph?center_node_id={c0}&hops=2", headers=caller_hdr)
        hop2_samples.append((time.perf_counter() - t1) * 1000.0)
        assert r2.status_code == 200
        g2 = r2.json()
        ids2 = {n["id"] for n in g2["nodes"]}
        assert ids2 == {c0, c1, c2}
        assert c3 not in ids2, "Hop-3 node leaked into 2-hop Ego-Graph at 10k scale!"

    # Sampled read-only +N days decay simulation (10 warmups + 30 measured at limit=50 & limit=200)
    decay_payload_50 = {
        "simulated_offset_days": 90,
        "capsule_ids": ["cap_scale_balanced"],
        "limit": 50,
        "now": "2026-12-15T00:00:00Z",
    }
    decay_payload_200 = {
        "simulated_offset_days": 90,
        "capsule_ids": ["cap_scale_balanced"],
        "limit": 200,
        "now": "2026-12-15T00:00:00Z",
    }
    for _ in range(WARMUP_COUNT):
        assert fx.client.post(
            "/v1/explorer/decay/simulate", json=decay_payload_50, headers=fx.headers["scale_owner"]
        ).status_code == 200

    decay_50_samples: list[float] = []
    decay_200_samples: list[float] = []
    for _ in range(30):
        t0 = time.perf_counter()
        rd50 = fx.client.post(
            "/v1/explorer/decay/simulate", json=decay_payload_50, headers=fx.headers["scale_owner"]
        )
        decay_50_samples.append((time.perf_counter() - t0) * 1000.0)
        assert rd50.status_code == 200
        b50 = rd50.json()
        assert b50["read_only"] is True and b50["total_simulated"] == 50

        t1 = time.perf_counter()
        rd200 = fx.client.post(
            "/v1/explorer/decay/simulate", json=decay_payload_200, headers=fx.headers["scale_owner"]
        )
        decay_200_samples.append((time.perf_counter() - t1) * 1000.0)
        assert rd200.status_code == 200
        b200 = rd200.json()
        assert b200["read_only"] is True and b200["total_simulated"] == 200
        assert all(n["retention"] == 1.0 for n in b200["nodes"] if n["immune"])
        assert any(n["retention"] < 1.0 for n in b200["nodes"] if not n["immune"])

    fx.metrics["ego_graph_hops_1"] = _latency_stats(hop1_samples, warmup=WARMUP_COUNT)
    fx.metrics["ego_graph_hops_2"] = _latency_stats(hop2_samples, warmup=WARMUP_COUNT)
    fx.metrics["ego_graph_combined"] = _latency_stats(
        [*hop1_samples, *hop2_samples], warmup=WARMUP_COUNT
    )
    fx.metrics["decay_simulate_limit_50"] = _latency_stats(decay_50_samples, warmup=WARMUP_COUNT)
    fx.metrics["decay_simulate_limit_200"] = _latency_stats(decay_200_samples, warmup=WARMUP_COUNT)


# ---------------------------------------------------------------------------
# 4. Structured Benchmark Report Emission & Final Read-Only Vault Integrity
# ---------------------------------------------------------------------------


def test_scale_10k_report_summary_and_readonly_vault_integrity(
    scale_10k_vault: _ScaleVaultFixture,
) -> None:
    fx = scale_10k_vault
    ru = resource.getrusage(resource.RUSAGE_SELF)
    # macOS ru_maxrss is in bytes; Linux is in KiB
    peak_rss_mib = (
        ru.ru_maxrss / (1024 * 1024) if platform.system() == "Darwin" else ru.ru_maxrss / 1024.0
    )

    final_doc = run_health_check(fx.cfg)
    assert final_doc.healthy is True and final_doc.error_count == 0
    assert final_doc.nodes_scanned == TOTAL_NODES

    report = {
        "task": "Phase 5 / Task 5.5 — 10,000-Node Scale Benchmark",
        "schema_version": "2.1.2",
        "random_seed": RANDOM_SEED,
        "total_nodes": TOTAL_NODES,
        "hardware": _collect_hardware_info(),
        "peak_rss_mib": round(peak_rss_mib, 2),
        "metrics": fx.metrics,
    }
    print("\n=== SYNAPSE_SCALE_10K_REPORT_JSON_BEGIN ===")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print("=== SYNAPSE_SCALE_10K_REPORT_JSON_END ===")

    for required_key in (
        "rebuild_index",
        "memory_doctor",
        "fts5_direct",
        "kernel_search_lexical",
        "explorer_nodes_pagination",
        "ego_graph_hops_1",
        "ego_graph_hops_2",
        "ego_graph_combined",
        "decay_simulate_limit_50",
        "decay_simulate_limit_200",
    ):
        assert required_key in fx.metrics, f"Missing benchmark metric section: {required_key}"
