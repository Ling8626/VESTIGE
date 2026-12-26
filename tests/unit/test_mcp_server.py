"""Unit tests for Phase 4 / Task 4.5 — Standard MCP Server (startup-bound Caller Profile)
and Read-Only External Adapter (``adapters/generic_jsonl_importer.py``).
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import anyio
import pytest
import yaml
from mcp import ClientSession
from mcp.shared.memory import create_client_server_memory_streams

from adapters.generic_jsonl_importer import import_jsonl_via_sdk
from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.consolidation.embed_worker import AsyncEmbeddingWorker
from synapse_core.interfaces.mcp_server import (
    FORBIDDEN_MCP_FIELDS,
    MCP_TOOL_NAMES,
    SynapseMCPService,
    build_arg_parser,
    create_mcp_server,
)
from synapse_core.interfaces.sdk import MemoryOS
from synapse_core.kernel.models import (
    BindingScope,
    ContextTrigger,
    MemoryNode,
    PrivacyLevel,
    RigorProfile,
    SpaceScope,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.kernel.security import CallerAuthError, hash_caller_token
from synapse_core.kernel.spaces import SpaceTopologyEngine
from synapse_core.retrieval.hybrid_search import ScoringConfig
from synapse_core.storage.crypto import (
    InMemoryKeychainBackend,
    VaultKeyManager,
    encrypt_secret_node,
    verify_locked_secret_envelope,
    write_secret_envelope_file,
)
from synapse_core.storage.embedder import (
    MODEL_SPECS,
    HashEmbeddingProvider,
    HotSwappableEmbedder,
    ModelProfile,
    SqliteVecStore,
)
from synapse_core.storage.transactional_store import TransactionalStore


def _make_mcp_vault(tmp_path: Path, name: str) -> tuple[SynapseConfig, TransactionalStore, dict[str, MemoryNode]]:
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / f"code_{name}")
    store = TransactionalStore.open(config=cfg)

    vault_yaml = {
        "schema_version": "2.1.2",
        "caller_profiles": [
            {
                "profile_id": "owner",
                "token_sha256": hash_caller_token("tok_mcp_owner"),
                "allowed_capsules": ["*"],
                "max_privacy_level": "vault_secret",
                "allow_write": True,
                "allow_frozen_read": True,
                "allow_secret_unlock": True,
                "is_human": True,
            },
            {
                "profile_id": "pub_a",
                "token_sha256": hash_caller_token("tok_mcp_pub_a"),
                "allowed_capsules": ["cap_a"],
                "max_privacy_level": "public",
                "allow_write": True,
                "allow_frozen_read": False,
                "allow_secret_unlock": False,
                "is_human": False,
            },
        ],
    }
    cfg.vault_config_path.write_text(yaml.safe_dump(vault_yaml, sort_keys=False), encoding="utf-8")

    spaces = SpaceTopologyEngine(store)
    spaces.register_capsule("cap_a", rigor_profile=RigorProfile.BALANCED)
    spaces.register_capsule("cap_b", rigor_profile=RigorProfile.BALANCED)
    spaces.register_capsule("cap_frozen", rigor_profile=RigorProfile.BALANCED)

    n_a_pub = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:nordic", binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="incoterms",
        title="Nordic 公开贸易条款", content="Nordic 长期默认采用 DDP 交付。",
        trust_tier=TrustTier.VERIFIED, privacy_level=PrivacyLevel.PUBLIC,
        context_triggers=(ContextTrigger(intents=("quote",), keywords=("Nordic",), priority=85),),
        created_at="2026-12-15T00:00:00Z",
    )
    n_a_priv = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="CapA 私人备忘", content="仅个人可见内部底价。",
        privacy_level=PrivacyLevel.PERSONAL, created_at="2026-12-15T00:01:00Z",
    )
    n_b_pub = MemoryNode(
        id=generate_ulid(), capsule_id="cap_b", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="CapB 资料", content="独立舱 CapB 内容。",
        privacy_level=PrivacyLevel.PUBLIC, created_at="2026-12-15T00:02:00Z",
    )
    n_frz = MemoryNode(
        id=generate_ulid(), capsule_id="cap_frozen", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="Nordic 封存档案", content="Nordic 历史封存记录。",
        privacy_level=PrivacyLevel.PUBLIC, created_at="2026-12-15T00:03:00Z",
    )
    for node in (n_a_pub, n_a_priv, n_b_pub, n_frz):
        store.save_node(node)
    spaces.begin_distillation("cap_frozen")
    spaces.freeze_capsule("cap_frozen")

    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    sess = km.unlock_with_keychain()
    n_sec = MemoryNode(
        id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
        title="绝密口令", content="MCP_SECRET_TOKEN_9911",
        privacy_level=PrivacyLevel.VAULT_SECRET, created_at="2026-12-15T00:04:00Z",
    )
    env = encrypt_secret_node(n_sec, sess)
    write_secret_envelope_file(cfg, env)
    store.repository.sqlite.upsert_secret_stub(
        verify_locked_secret_envelope(env.raw_bytes, f"vault_secrets/{n_sec.id}.md")
    )
    return cfg, store, {
        "a_pub": n_a_pub, "a_priv": n_a_priv, "b_pub": n_b_pub, "frozen": n_frz, "secret": n_sec
    }


def _collect_schema_keys(schema: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(schema, dict):
        props = schema.get("properties")
        if isinstance(props, dict):
            for k, v in props.items():
                found.add(str(k).lower())
                found.update(_collect_schema_keys(v))
        for k, v in schema.items():
            if k != "properties":
                found.update(_collect_schema_keys(v))
    elif isinstance(schema, list):
        for item in schema:
            found.update(_collect_schema_keys(item))
    return found


# ---------------------------------------------------------------------------
# 1. Tool Schemas: Exact 6 Primitives & Zero Privilege Parameters Exposed
# ---------------------------------------------------------------------------


def test_mcp_tool_schemas_expose_all_six_primitives_with_zero_privilege_fields(tmp_path: Path) -> None:
    cfg, _store, _nodes = _make_mcp_vault(tmp_path, "mcp_schema")
    expected = {
        "memory_digest",
        "memory_retain",
        "memory_recall",
        "memory_feedback",
        "memory_inspect_entity",
        "memory_doctor",
        "memory_sleep_prepare",
        "memory_sleep_commit",
    }
    assert set(MCP_TOOL_NAMES) == expected

    server = create_mcp_server(cfg, caller_profile="pub_a")

    async def _list_via_protocol() -> list[Any]:
        found: list[Any] = []
        async with create_client_server_memory_streams() as (client_streams, server_streams):
            c_read, c_write = client_streams
            s_read, s_write = server_streams
            init_opts = server.create_initialization_options()
            async with anyio.create_task_group() as tg:
                tg.start_soon(server.run, s_read, s_write, init_opts)
                async with ClientSession(c_read, c_write) as session:
                    await session.initialize()
                    res = await session.list_tools()
                    found = list(res.tools)
                    tg.cancel_scope.cancel()
        return found

    tools = anyio.run(_list_via_protocol)
    assert {t.name for t in tools} == expected
    for tool in tools:
        dumped = tool.model_dump(by_alias=True)
        schema = dumped["inputSchema"]
        assert schema.get("type") == "object"
        assert schema.get("additionalProperties") is False, f"{tool.name} must forbid additionalProperties"
        keys = _collect_schema_keys(schema)
        leaked = keys & FORBIDDEN_MCP_FIELDS
        assert not leaked, f"Tool {tool.name} schema leaked forbidden privilege fields: {leaked}"


# ---------------------------------------------------------------------------
# 2. Startup Binding (--caller-profile) & Runtime Privilege Injection Firewall
# ---------------------------------------------------------------------------


def test_mcp_startup_binding_rejects_unknown_or_missing_profile_and_privilege_injection(
    tmp_path: Path,
) -> None:
    cfg, _store, nodes = _make_mcp_vault(tmp_path, "mcp_bind")

    # CLI arg parser strictly requires --caller-profile
    parser = build_arg_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["--vault", str(cfg.vault_root)])
    parsed = parser.parse_args(["--vault", str(cfg.vault_root), "--caller-profile", "pub_a"])
    assert parsed.caller_profile == "pub_a"

    # Unknown caller_profile MUST fail-closed
    with pytest.raises(CallerAuthError):
        SynapseMCPService.from_config(cfg, caller_profile="nonexistent_admin")

    svc = SynapseMCPService.from_config(cfg, caller_profile="pub_a")
    assert svc.profile_id == "pub_a"

    # Runtime injection of privilege fields (top-level & nested) or unknown extra args -> rejected!
    attacks = [
        ("memory_recall", {"query": "Nordic", "allow_frozen_read": True}),
        ("memory_recall", {"query": "Nordic", "allowed_capsules": ["*"]}),
        ("memory_recall", {"query": "Nordic", "caller": {"profile_id": "owner"}}),
        ("memory_recall", {"query": "Nordic", "unknown_extra_flag": 1}),
        ("memory_digest", {"max_tokens": 200, "max_privacy_level": "vault_secret"}),
        (
            "memory_retain",
            {
                "capsule_id": "cap_a", "zone": "factual", "scope": "capsule",
                "title": "t", "content": "c", "human_confirmed": True,
            },
        ),
        (
            "memory_feedback",
            {"target_node_id": nodes["a_pub"].id, "feedback_type": "adopt", "actor": "owner"},
        ),
        ("memory_doctor", {"allow_write": True}),
    ]
    for tool_name, args in attacks:
        payload, is_err = svc.dispatch_tool(tool_name, args)
        assert is_err is True, f"Attack on {tool_name} should fail: {args}"
        assert payload["ok"] is False
        assert payload["error"] in ("forbidden", "bad_request")


# ---------------------------------------------------------------------------
# 3. End-to-End MCP Protocol Session Across All 6 Primitives + Security Gates
# ---------------------------------------------------------------------------


def test_mcp_e2e_protocol_session_retain_recall_digest_feedback_inspect_doctor(tmp_path: Path) -> None:
    cfg, _store, nodes = _make_mcp_vault(tmp_path, "mcp_e2e")
    embedder = HotSwappableEmbedder(
        HashEmbeddingProvider(MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL])
    )
    vec_store = SqliteVecStore(cfg)
    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=vec_store, batch_size=32)
    worker.enqueue_missing_nodes()
    while worker.process_batch().claimed > 0:
        pass
    sc = ScoringConfig(
        scoring_config_version="test-mcp-v1", dataset_version="1.0.0",
        model_gen_id=embedder.model_gen_id, theta_hybrid=0.05,
    )

    pub_server = create_mcp_server(
        cfg, caller_profile="pub_a", embedder=embedder, vec_store=vec_store, scoring_config=sc
    )
    owner_server = create_mcp_server(
        cfg, caller_profile="owner", embedder=embedder, vec_store=vec_store, scoring_config=sc
    )

    async def _run_client(server: Any, calls: list[tuple[str, dict[str, Any]]]) -> list[tuple[dict[str, Any], bool]]:
        out: list[tuple[dict[str, Any], bool]] = []
        async with create_client_server_memory_streams() as (client_streams, server_streams):
            c_read, c_write = client_streams
            s_read, s_write = server_streams
            init_opts = server.create_initialization_options()
            async with anyio.create_task_group() as tg:
                tg.start_soon(server.run, s_read, s_write, init_opts)
                async with ClientSession(c_read, c_write) as session:
                    await session.initialize()
                    for name, args in calls:
                        res = await session.call_tool(name, args)
                        text = res.content[0].text
                        out.append((json.loads(text), bool(res.is_error)))
                    tg.cancel_scope.cancel()
        return out

    # pub_a session: retain -> recall -> digest -> inspect_entity -> feedback(wrong) -> denied doctor/secret/cred
    raw_api_key = "sk-live-McpSecretKeyTestValue1234567"
    pub_results = anyio.run(
        _run_client,
        pub_server,
        [
            (
                "memory_retain",
                {
                    "capsule_id": "cap_a", "zone": "factual", "scope": "capsule",
                    "title": "MCP_E2E_551 校验", "content": "MCP_E2E_551 公开交付核对。",
                    "privacy_level": "public",
                },
            ),
            ("memory_recall", {"query": "MCP_E2E_551", "limit": 5}),
            ("memory_digest", {"max_tokens": 300, "opening_text": "Nordic"}),
            ("memory_inspect_entity", {"capsule_id": "cap_a", "entity_ref": "org:nordic"}),
            ("memory_doctor", {}),  # scoped caller denied!
            (
                "memory_retain",
                {
                    "capsule_id": "cap_a", "zone": "factual", "scope": "capsule",
                    "title": "Secret over MCP", "content": "SECRET_MCP_BLOCK_888",
                    "privacy_level": "vault_secret",
                },
            ),
            (
                "memory_retain",
                {
                    "capsule_id": "cap_a", "zone": "factual", "scope": "capsule",
                    "title": "Leaked key", "content": f"Bearer key {raw_api_key}",
                    "privacy_level": "public",
                },
            ),
        ],
    )
    ret_data, ret_err = pub_results[0]
    assert ret_err is False and ret_data["ok"] is True
    created_id = ret_data["node_id"]

    rec_data, rec_err = pub_results[1]
    assert rec_err is False and created_id in {h["node_id"] for h in rec_data["results"]}

    dig_data, dig_err = pub_results[2]
    assert dig_err is False and dig_data["used_tokens"] <= 300
    assert nodes["a_pub"].id in dig_data["triggered_node_ids"]
    assert "MCP_SECRET_TOKEN_9911" not in dig_data["rendered_text"]

    ent_data, ent_err = pub_results[3]
    assert ent_err is False and [r["id"] for r in ent_data["entity_defaults"]] == [nodes["a_pub"].id]

    doc_pub, doc_pub_err = pub_results[4]
    assert doc_pub_err is True and doc_pub["error"] == "forbidden"

    sec_pub, sec_pub_err = pub_results[5]
    assert sec_pub_err is True and sec_pub["error"] == "forbidden"
    assert "SECRET_MCP_BLOCK_888" not in json.dumps(sec_pub)

    fw_pub, fw_pub_err = pub_results[6]
    assert fw_pub_err is True and fw_pub["error"] == "credential_firewall"
    assert raw_api_key not in json.dumps(fw_pub)

    # Feedback(wrong) + owner doctor over protocol
    owner_results = anyio.run(
        _run_client,
        owner_server,
        [
            ("memory_feedback", {"target_node_id": created_id, "feedback_type": "wrong", "reason": "stale"}),
            ("memory_recall", {"query": "MCP_E2E_551", "limit": 5}),
            ("memory_doctor", {}),
        ],
    )
    assert owner_results[0][1] is False and owner_results[0][0]["stopped_from_recall"] is True
    assert created_id not in {h["node_id"] for h in owner_results[1][0]["results"]}
    assert owner_results[2][1] is False and owner_results[2][0]["index_db_present"] is True


# ---------------------------------------------------------------------------
# 4. External Read-Only JSONL Adapter Security & Public-Interface Discipline
# ---------------------------------------------------------------------------


def test_generic_jsonl_importer_reads_safely_via_sdk_blocks_symlinks_secrets_and_credentials(
    tmp_path: Path,
) -> None:
    # AST boundary check: adapter MUST NOT import synapse_core.storage or sqlite3 directly!
    importer_path = Path(__file__).resolve().parents[2] / "adapters" / "generic_jsonl_importer.py"
    readme_path = Path(__file__).resolve().parents[2] / "adapters" / "README.md"
    assert readme_path.is_file() and readme_path.stat().st_size > 200
    tree = ast.parse(importer_path.read_text(encoding="utf-8"))
    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module)
    for forbidden_prefix in ("synapse_core.storage", "sqlite3", "apsw"):
        assert not any(m == forbidden_prefix or m.startswith(f"{forbidden_prefix}.") for m in imported_modules)

    cfg, _store, _nodes = _make_mcp_vault(tmp_path, "adapter_vault")
    sdk = MemoryOS.open(cfg.vault_root, caller_token="tok_mcp_pub_a", code_root=cfg.code_root)

    # Symlink JSONL input MUST be refused
    real_jsonl = tmp_path / "external_notes.jsonl"
    raw_secret_key = "sk-live-AdapterLeakGuardTest99887766"
    lines = [
        json.dumps(
            {
                "capsule_id": "cap_a", "zone": "factual", "scope": "capsule",
                "title": "外部导入条目一", "content": "从外部日志只读导入的合法事实记录。",
                "privacy_level": "public",
            },
            ensure_ascii=False,
        ),
        json.dumps(
            {
                "capsule_id": "cap_a", "zone": "factual", "scope": "capsule",
                "title": "禁止明文导入绝密", "content": "TOP_SECRET_LINE",
                "privacy_level": "vault_secret",
            },
            ensure_ascii=False,
        ),
        json.dumps(
            {
                "capsule_id": "cap_a", "zone": "factual", "scope": "capsule",
                "title": "含凭据行", "content": f"key={raw_secret_key}",
                "privacy_level": "public",
            },
            ensure_ascii=False,
        ),
    ]
    real_jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")

    symlink_jsonl = tmp_path / "link_notes.jsonl"
    symlink_jsonl.symlink_to(real_jsonl)
    with pytest.raises(ValueError, match="symlink"):
        import_jsonl_via_sdk(sdk, symlink_jsonl)

    # First import: 1 valid imported, 2 blocked (vault_secret + credential firewall), ZERO raw key echo!
    rep1 = import_jsonl_via_sdk(sdk, real_jsonl)
    assert rep1.total_lines == 3
    assert rep1.imported_count == 1
    assert rep1.failed_count == 2
    assert all(raw_secret_key not in err and "TOP_SECRET_LINE" not in err for err in rep1.errors)

    # Idempotent re-import produces zero duplicate nodes
    rep2 = import_jsonl_via_sdk(sdk, real_jsonl)
    assert rep2.imported_count == 1 and rep2.failed_count == 2
    hits = sdk.recall("外部导入条目一", limit=10).results
    assert len(hits) == 1


# ---------------------------------------------------------------------------
# 5. CLI Short Commands Zero Cold-Load for MCP, Web & ML Stacks
# ---------------------------------------------------------------------------


def test_cli_short_commands_remain_zero_cold_load_for_mcp_web_and_ml(tmp_path: Path) -> None:
    vault_root = tmp_path / "cli_zeroload_45"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / "code_cli45")
    store = TransactionalStore.open(config=cfg)
    spaces = SpaceTopologyEngine(store)
    spaces.register_capsule("cap_a", rigor_profile=RigorProfile.BALANCED)
    store.save_node(
        MemoryNode(
            id=generate_ulid(), capsule_id="cap_a", zone=Zone.FACTUAL, scope=SpaceScope.CAPSULE,
            title="CLI 零冷加载节点", content="验证 doctor/rebuild-index 不导入 mcp/starlette/ML。",
            privacy_level=PrivacyLevel.PUBLIC, created_at="2026-12-15T00:00:00Z",
        )
    )

    for subcmd in ("doctor", "rebuild-index"):
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; from synapse_core.interfaces.cli import main; "
                    f"rc = main([{subcmd!r}, '--vault', {str(cfg.vault_root)!r}, '--json']); "
                    "heavy = [m for m in ('mcp','starlette','uvicorn','httpx','onnxruntime','tokenizers','numpy','sqlite_vec','apsw') if m in sys.modules]; "
                    "assert not heavy, f'cold-loaded forbidden modules: {heavy}'; "
                    "assert rc == 0"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"{subcmd} failed: {proc.stderr} {proc.stdout}"
