"""Unit & security攻防 tests for Phase 3 / Task 3.4 — CallerGuard, Credential Firewall,
Per-Record HKDF-SHA256 + AES-256-GCM, Keychain/Recovery Key, Locked Rebuild & Logical Sanitization.
"""

from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path

import pytest
import yaml
from cryptography.exceptions import InvalidTag

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.doctor.rebuilder import (
    RebuildError,
    rebuild_index,
    rebuild_unlocked_secret_context,
)
from synapse_core.kernel.conflict import ReviewDecision
from synapse_core.kernel.memory_kernel import MemoryKernel
from synapse_core.kernel.models import (
    BindingScope,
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
    generate_ulid,
)
from synapse_core.kernel.rigor import WriteSource
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerGuard,
    CallerPermissionError,
    CallerProfile,
    CallerRegistry,
    CredentialFirewallError,
    VerifiedCaller,
    check_node_credentials,
)
from synapse_core.kernel.spaces import CapsuleReadOnlyError
from synapse_core.storage.backup import (
    create_vault_snapshot,
    restore_vault_snapshot,
)
from synapse_core.storage.crypto import (
    CRYPTO_ALGORITHM,
    DEK_ROTATION_THRESHOLD,
    PLAINTEXT_ENVELOPE_WHITELIST,
    EnvelopeDecryptionError,
    EnvelopeIntegrityError,
    InMemoryKeychainBackend,
    SystemKeychainBackend,
    VaultKeyManager,
    decrypt_secret_envelope,
    derive_record_key,
    encode_hkdf_info,
    encrypt_secret_node,
    upgrade_plaintext_node_to_secret,
    verify_locked_secret_envelope,
)
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import compute_sha256_file


def _make_vault(tmp_path: Path, name: str = "sec_vault") -> tuple[SynapseConfig, TransactionalStore]:
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / f"code_{name}")
    store = TransactionalStore.open(config=cfg)
    return cfg, store


def _make_secret_node(
    *,
    capsule_id: str = "cap_private_finance",
    title: str = "Top Secret Tax Account",
    content: str = "Account secret payload SENSITIVE_ALPHA_999",
    binding_scope: BindingScope = BindingScope.STANDALONE,
    slot_key: str | None = None,
    relations: tuple[RelationRef, ...] = (),
    public_alias: str | None = None,
    extra_secret: str | None = "hidden-ext-marker-777",
) -> MemoryNode:
    kwargs: dict = {
        "id": generate_ulid(),
        "capsule_id": capsule_id,
        "zone": Zone.FACTUAL,
        "scope": SpaceScope.CAPSULE,
        "title": title,
        "content": content,
        "binding_scope": binding_scope,
        "slot_key": slot_key,
        "initial_status": InitialStatus.ACTIVE,
        "trust_tier": TrustTier.VERIFIED,
        "relations": relations,
        "created_at": "2026-12-14T10:00:00Z",
        "privacy_level": PrivacyLevel.VAULT_SECRET,
    }
    if public_alias is not None:
        kwargs["public_alias"] = public_alias
    if extra_secret is not None:
        kwargs["custom_secret_field"] = extra_secret
    return MemoryNode(**kwargs)


# ---------------------------------------------------------------------------
# 1. CallerGuard, Unforgeable VerifiedCaller, Triple Gate & Credential Firewall
# ---------------------------------------------------------------------------


def test_caller_guard_unforgeable_token_auth_acl_and_triple_gate() -> None:
    profile_limited = CallerProfile(
        profile_id="agent_public",
        allowed_capsules=frozenset({"cap_a"}),
        max_privacy_level=PrivacyLevel.PUBLIC,
        allow_write=False,
        allow_frozen_read=False,
        allow_secret_unlock=False,
    )
    profile_owner = CallerProfile(
        profile_id="owner_full",
        allowed_capsules=frozenset({"*"}),
        max_privacy_level=PrivacyLevel.VAULT_SECRET,
        allow_write=True,
        allow_frozen_read=True,
        allow_secret_unlock=True,
        is_human=True,
    )

    # Forging VerifiedCaller directly without module-private sentinel MUST fail
    with pytest.raises(CallerAuthError):
        VerifiedCaller(profile=profile_owner)

    registry = CallerRegistry()
    registry.register_token("tok_public_123456", profile_limited)
    registry.register_token("tok_owner_987654", profile_owner)

    with pytest.raises(CallerAuthError):
        registry.authenticate("wrong_token")

    caller_pub = registry.authenticate("tok_public_123456")
    caller_owner = registry.authenticate("tok_owner_987654")
    guard = CallerGuard()

    # Privacy ceiling, capsule ACL, write permission, and frozen triple gate
    guard.assert_can_read(
        caller_pub, capsule_id="cap_a", privacy_level=PrivacyLevel.PUBLIC, capsule_status=CapsuleStatus.ACTIVE
    )
    with pytest.raises(CallerPermissionError):
        guard.assert_can_read(
            caller_pub, capsule_id="cap_a", privacy_level=PrivacyLevel.PERSONAL, capsule_status=CapsuleStatus.ACTIVE
        )
    with pytest.raises(CallerPermissionError):
        guard.assert_can_read(
            caller_pub, capsule_id="cap_b", privacy_level=PrivacyLevel.PUBLIC, capsule_status=CapsuleStatus.ACTIVE
        )
    with pytest.raises(CallerPermissionError):
        guard.assert_can_write(caller_pub, capsule_id="cap_a", privacy_level=PrivacyLevel.PUBLIC)
    with pytest.raises(CallerPermissionError):
        guard.assert_can_read(
            caller_pub,
            capsule_id="cap_a",
            privacy_level=PrivacyLevel.PUBLIC,
            capsule_status=CapsuleStatus.FROZEN,
            include_frozen=True,
        )

    # Owner with triple gate passes frozen & secret unlock
    guard.assert_can_read(
        caller_owner,
        capsule_id="cap_b",
        privacy_level=PrivacyLevel.VAULT_SECRET,
        capsule_status=CapsuleStatus.FROZEN,
        include_frozen=True,
    )
    # Without explicit include_frozen=True, even owner cannot read frozen
    with pytest.raises(CallerPermissionError):
        guard.assert_can_read(
            caller_owner,
            capsule_id="cap_b",
            privacy_level=PrivacyLevel.PERSONAL,
            capsule_status=CapsuleStatus.FROZEN,
            include_frozen=False,
        )


def test_credential_firewall_blocks_plaintext_secrets_without_echoing_and_allows_vault_secret() -> None:
    leaked_tokens = [
        "sk-proj-1234567890abcdefghijklmnop",
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA",
        "password = super_secret_password_999",
    ]
    for secret_str in leaked_tokens:
        plain_node = MemoryNode(
            id=generate_ulid(),
            capsule_id="cap_work",
            zone=Zone.FACTUAL,
            scope=SpaceScope.CAPSULE,
            title="Config note",
            content=f"Here is the credential: {secret_str}",
            created_at="2026-12-14T10:00:00Z",
            privacy_level=PrivacyLevel.PERSONAL,
        )
        with pytest.raises(CredentialFirewallError) as exc_info:
            check_node_credentials(plain_node)
        # Firewall error MUST NEVER echo raw credential material
        assert secret_str not in str(exc_info.value)

    # Born-Secret vault_secret node passes firewall (goes straight to AES-GCM encryption)
    born_secret = _make_secret_node(content=f"Vault stored key: {leaked_tokens[0]}")
    check_node_credentials(born_secret)


# ---------------------------------------------------------------------------
# 2. Per-Record HKDF-SHA256 + AES-256-GCM + P-01 Whitelist + AAD Tamper
# ---------------------------------------------------------------------------


def test_hkdf_info_length_prefix_p01_whitelist_and_every_aad_field_tamper_fails(
    tmp_path: Path,
) -> None:
    assert DEK_ROTATION_THRESHOLD == (1 << 24)
    # Length-prefixed binary encoding eliminates delimiter collision ambiguity
    info_a = encode_hkdf_info("2.1.2", "synapse-node-record-key", "node:a", "dek_1")
    info_b = encode_hkdf_info("2.1.2", "synapse-node-record-key", "node", "a:dek_1")
    assert info_a != info_b

    cfg, _store = _make_vault(tmp_path)
    kc = InMemoryKeychainBackend()
    km = VaultKeyManager(cfg, keychain=kc)
    init_res = km.initialize_vault_keys()
    session = km.unlock_with_keychain()

    # Semantic capsule_id MUST be omitted from plaintext header; opaque cap_... IS permitted
    node_sem = _make_secret_node(capsule_id="cap_private_finance")
    env_sem = encrypt_secret_node(node_sem, session)

    fm_end = env_sem.raw_bytes.find(b"\n---\n", 3)
    header = yaml.safe_load(env_sem.raw_bytes[4 : fm_end + 1].decode("utf-8"))
    assert set(header.keys()).issubset(PLAINTEXT_ENVELOPE_WHITELIST)
    assert "capsule_id" not in header  # semantic name omitted!
    assert header["public_alias"] == "[LOCKED SECRET]"
    assert header["crypto"]["alg"] == CRYPTO_ALGORITHM

    # Forbidden metadata & unknown extension field MUST NOT appear in raw file bytes
    raw_text = env_sem.raw_bytes.decode("utf-8")
    for forbidden in (
        "cap_private_finance",
        "Top Secret Tax Account",
        "SENSITIVE_ALPHA_999",
        "custom_secret_field",
        "hidden-ext-marker-777",
        "zone",
        "trust_tier",
        "binding_scope",
        "created_at",
        "supersedes",
    ):
        assert forbidden not in raw_text

    # Round-trip decrypt restores EVERY field including unknown extra field
    restored = decrypt_secret_envelope(env_sem.raw_bytes, session)
    assert restored.id == node_sem.id
    assert restored.capsule_id == "cap_private_finance"
    assert restored.content == node_sem.content
    assert restored.model_extra["custom_secret_field"] == "hidden-ext-marker-777"

    # Opaque capsule_id IS included in header & AAD
    node_opaque = _make_secret_node(capsule_id="cap_0123456789abcdef")
    env_op = encrypt_secret_node(node_opaque, session)
    op_fm_end = env_op.raw_bytes.find(b"\n---\n", 3)
    op_header = yaml.safe_load(env_op.raw_bytes[4 : op_fm_end + 1].decode("utf-8"))
    op_body = env_op.raw_bytes[op_fm_end + 5 :]
    assert op_header["capsule_id"] == "cap_0123456789abcdef"

    # Tampering EVERY SINGLE AAD field MUST raise EnvelopeDecryptionError wrapping InvalidTag!
    tamper_mutations = [
        ("id", generate_ulid()),
        ("schema_version", "2.1.1"),
        ("privacy_level", "personal"),
        ("capsule_id", "cap_fedcba9876543210"),
        ("public_alias", "TAMPERED ALIAS"),
        ("crypto.protocol_version", "9.9.9"),
        ("crypto.alg", "AES-128-GCM"),
        ("crypto.dek_id", init_res.active_dek_id + "_x"),
        ("crypto.msg_salt_b64", base64.b64encode(os.urandom(32)).decode("ascii")),
        ("crypto.nonce_b64", base64.b64encode(os.urandom(12)).decode("ascii")),
    ]
    for field_path, new_val in tamper_mutations:
        mut = json.loads(json.dumps(op_header))
        if field_path.startswith("crypto."):
            mut["crypto"][field_path.split(".", 1)[1]] = new_val
        else:
            mut[field_path] = new_val
        mut_yaml = yaml.safe_dump(mut, sort_keys=False).encode("utf-8")
        tampered_bytes = b"---\n" + mut_yaml + b"---\n" + op_body
        with pytest.raises(EnvelopeDecryptionError) as exc_info:
            decrypt_secret_envelope(tampered_bytes, session)
        assert isinstance(exc_info.value.__cause__, InvalidTag) or "InvalidTag" in str(exc_info.value)


# ---------------------------------------------------------------------------
# 3. Single-Use record_key, Post-Restore DEK Rotation, O(1) KEK, Recovery Key
# ---------------------------------------------------------------------------


def test_single_use_record_key_post_restore_rotate_reencrypt_kek_and_recovery_drill(
    tmp_path: Path,
) -> None:
    cfg, store = _make_vault(tmp_path, "src_crypto")
    kc = InMemoryKeychainBackend()
    km = VaultKeyManager(cfg, keychain=kc, dek_rotation_threshold=3)
    init = km.initialize_vault_keys()
    recovery_key = init.recovery_key
    session = km.unlock_with_keychain()

    # 1. Multiple encryptions (incl. retry of same node) NEVER reuse msg_salt or derived record_key
    n1 = _make_secret_node(title="Secret 1", content="Secret payload 1")
    e1a = encrypt_secret_node(n1, session)
    e1b = encrypt_secret_node(n1, session)  # simulated failed-write retry!
    assert e1a.msg_salt_b64 != e1b.msg_salt_b64
    assert e1a.nonce_b64 != e1b.nonce_b64
    rk_a = derive_record_key(
        session.get_dek(e1a.dek_id),
        msg_salt=base64.b64decode(e1a.msg_salt_b64),
        node_id=n1.id,
        dek_id=e1a.dek_id,
    )
    rk_b = derive_record_key(
        session.get_dek(e1b.dek_id),
        msg_salt=base64.b64decode(e1b.msg_salt_b64),
        node_id=n1.id,
        dek_id=e1b.dek_id,
    )
    assert bytes(rk_a) != bytes(rk_b)

    # Persist secret via MemoryKernel with authorized caller
    reg = CallerRegistry()
    owner_prof = CallerProfile(
        profile_id="owner",
        allowed_capsules=frozenset({"*"}),
        max_privacy_level=PrivacyLevel.VAULT_SECRET,
        allow_write=True,
        allow_frozen_read=True,
        allow_secret_unlock=True,
        is_human=True,
    )
    reg.register_token("owner_tok", owner_prof)
    owner = reg.authenticate("owner_tok")

    kernel = MemoryKernel(store, caller_guard=CallerGuard(), key_manager=km)
    kernel.spaces.register_capsule("cap_0123456789abcdef", rigor_profile=RigorProfile.BALANCED)
    s1 = _make_secret_node(capsule_id="cap_0123456789abcdef", content="Original secret S1")
    kernel.retain(s1, caller=owner, crypto_session=session, human_confirmed=True)

    s1_file = cfg.vault_root / "vault_secrets" / f"{s1.id}.md"
    assert s1_file.exists()
    assert stat.S_IMODE(s1_file.stat().st_mode) == 0o600

    # 2. Backup snapshot -> restore to clean dir with real post-restore DEK rotation hook!
    snap = create_vault_snapshot(cfg)
    assert stat.S_IMODE(snap.archive_path.stat().st_mode) == 0o600
    dst_vault = tmp_path / "restored_crypto"
    dst_kc = InMemoryKeychainBackend()

    def _real_post_restore_hook(restored_cfg: SynapseConfig) -> str:
        dst_km = VaultKeyManager(restored_cfg, keychain=dst_kc)
        dst_km.recover_keychain_from_recovery_key(recovery_key)
        dst_session = dst_km.unlock_with_keychain()
        return dst_km.post_restore_rotate_dek(dst_session)

    res_rep = restore_vault_snapshot(
        snap.archive_path,
        dst_vault,
        code_root=tmp_path / "code_dst",
        rebuild=True,
        run_doctor=False,
        post_restore_rotate_dek=_real_post_restore_hook,
    )
    assert res_rep.dek_rotation_triggered is True
    assert res_rep.new_active_dek_id is not None
    assert res_rep.new_active_dek_id != init.active_dek_id

    # Verify old DEK downgraded to decrypt_only & old secret still decrypts & new write uses new DEK
    dst_cfg = SynapseConfig(vault_root=dst_vault, code_root=tmp_path / "code_dst")
    dst_km = VaultKeyManager(dst_cfg, keychain=dst_kc)
    key_doc = json.loads(dst_cfg.vault_keys_path.read_text(encoding="utf-8"))
    assert key_doc["deks"][init.active_dek_id]["status"] == "decrypt_only"
    assert key_doc["deks"][res_rep.new_active_dek_id]["status"] == "active"

    dst_session = dst_km.unlock_with_keychain()
    assert decrypt_secret_envelope((dst_vault / "vault_secrets" / f"{s1.id}.md").read_bytes(), dst_session).content == "Original secret S1"

    # 3. O(1) KEK rotation does NOT modify secret .md file hashes
    before_sha = compute_sha256_file(dst_vault / "vault_secrets" / f"{s1.id}.md")
    dst_km.rotate_kek_keychain(dst_session)
    assert compute_sha256_file(dst_vault / "vault_secrets" / f"{s1.id}.md") == before_sha
    assert decrypt_secret_envelope((dst_vault / "vault_secrets" / f"{s1.id}.md").read_bytes(), dst_km.unlock_with_keychain()).content == "Original secret S1"

    # 4. Emergency rotate-dek --reencrypt mints new DEK + fresh msg_salt and retires old DEK
    reenc_rep = dst_km.reencrypt_all_secret_nodes(dst_km.unlock_with_keychain())
    assert reenc_rep.nodes_reencrypted == 1
    assert reenc_rep.new_active_dek_id != res_rep.new_active_dek_id
    assert compute_sha256_file(dst_vault / "vault_secrets" / f"{s1.id}.md") != before_sha

    # 5. Clear Keychain completely -> 100% recovery using offline Recovery Key!
    dst_kc.clear()
    with pytest.raises(Exception):
        dst_km.unlock_with_keychain()
    recovered_session = dst_km.unlock_with_recovery_key(recovery_key)
    assert decrypt_secret_envelope((dst_vault / "vault_secrets" / f"{s1.id}.md").read_bytes(), recovered_session).content == "Original secret S1"
    dst_km.recover_keychain_from_recovery_key(recovery_key)
    assert decrypt_secret_envelope((dst_vault / "vault_secrets" / f"{s1.id}.md").read_bytes(), dst_km.unlock_with_keychain()).content == "Original secret S1"

    # 6. DEK derivation threshold auto-rotation (threshold=3 triggers fresh active_dek_id on 4th encryption)
    auto_env_4 = encrypt_secret_node(n1, session)
    assert auto_env_4.dek_id != init.active_dek_id
    src_key_doc = json.loads(cfg.vault_keys_path.read_text(encoding="utf-8"))
    assert src_key_doc["deks"][init.active_dek_id]["status"] == "decrypt_only"
    assert decrypt_secret_envelope(e1a.raw_bytes, session).content == "Secret payload 1"
    assert decrypt_secret_envelope(auto_env_4.raw_bytes, session).content == "Secret payload 1"


# ---------------------------------------------------------------------------
# 4. Locked-Mode vs Unlocked-Mode Rebuild, Logical Sanitization & D-3 Slot Check
# ---------------------------------------------------------------------------


def test_locked_vs_unlocked_rebuild_logical_sanitization_and_d3_unlocked_slot(
    tmp_path: Path,
) -> None:
    cfg, store = _make_vault(tmp_path, "rebuild_sec")
    kc = InMemoryKeychainBackend()
    km = VaultKeyManager(cfg, keychain=kc)
    km.initialize_vault_keys()
    session = km.unlock_with_keychain()

    reg = CallerRegistry()
    owner_prof = CallerProfile(
        profile_id="owner",
        allowed_capsules=frozenset({"*"}),
        max_privacy_level=PrivacyLevel.VAULT_SECRET,
        allow_write=True,
        allow_frozen_read=True,
        allow_secret_unlock=True,
        is_human=True,
    )
    reg.register_token("owner_tok", owner_prof)
    owner = reg.authenticate("owner_tok")

    kernel = MemoryKernel(store, caller_guard=CallerGuard(), key_manager=km)
    kernel.spaces.register_capsule("cap_0123456789abcdef", rigor_profile=RigorProfile.BALANCED)

    # Save 1 plaintext node that will later be upgraded to vault_secret
    plain = MemoryNode(
        id=generate_ulid(),
        capsule_id="cap_0123456789abcdef",
        zone=Zone.FACTUAL,
        scope=SpaceScope.CAPSULE,
        title="Soon secret title",
        content="PLAINTEXT_TO_BE_PURGED_XYZ987",
        created_at="2026-12-14T10:00:00Z",
        privacy_level=PrivacyLevel.PERSONAL,
    )
    kernel.retain(plain, caller=owner, human_confirmed=True)

    # Save 1 secret node with a secret semantic relation targeting plain.id + slot
    sec_rel = _make_secret_node(
        capsule_id="cap_0123456789abcdef",
        title="Secret With Relation",
        content="Secret relation body SECRET_REL_BODY_555",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="bank_pin",
        relations=(RelationRef(type=RelationType.DERIVED_FROM, target_id=plain.id, weight=0.9),),
    )
    kernel.retain(sec_rel, caller=owner, crypto_session=session, human_confirmed=True)

    # D-3 Scheme 2: duplicate active slot for vault_secret blocked inside unlocked session!
    sec_dup_slot = _make_secret_node(
        capsule_id="cap_0123456789abcdef",
        title="Duplicate slot secret",
        content="Should be blocked by unlocked D-3 slot check",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="bank_pin",
    )
    with pytest.raises(ValueError, match="slot"):
        kernel.retain(sec_dup_slot, caller=owner, crypto_session=session, human_confirmed=True)

    # 1. Locked-mode rebuild (ZERO decryption, kc cleared!)
    kc.clear()
    rb = rebuild_index(cfg, wipe_derived_dir=True)
    assert rb.secret_stubs_rebuilt == 1
    with store.repository.sqlite.connect() as conn:
        srow = dict(conn.execute("SELECT * FROM memory_nodes WHERE id = ?", (sec_rel.id,)).fetchone())
        assert srow["privacy_level"] == "vault_secret"
        assert srow["effective_status"] == "locked_opaque"
        assert srow["title"] is None and srow["content"] is None and srow["zone"] is None
        assert srow["slot_key"] is None and srow["trust_tier"] is None
        # ZERO FTS5 rows & ZERO leaked secret semantic edges in regular SQLite tables!
        assert conn.execute("SELECT COUNT(*) FROM memory_fts WHERE node_id = ?", (sec_rel.id,)).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM memory_edges WHERE source_id = ?", (sec_rel.id,)).fetchone()[0] == 0

    # 2. Unlocked-mode context rebuild recovers secret node & relation strictly in-memory
    unlocked_ctx = rebuild_unlocked_secret_context(cfg, session)
    assert sec_rel.id in unlocked_ctx.nodes
    assert any(e.source_id == sec_rel.id and e.target_id == plain.id for e in unlocked_ctx.edges)
    # Regular SQLite memory_edges STILL has 0 secret edges!
    with store.repository.sqlite.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM memory_edges WHERE source_id = ?", (sec_rel.id,)).fetchone()[0] == 0

    # 2b. MemoryKernel.read_secret_node & search_lexical enforce CallerGuard ACL/privacy ceiling
    pub_prof = CallerProfile(
        profile_id="public_reader",
        allowed_capsules=frozenset({"cap_0123456789abcdef"}),
        max_privacy_level=PrivacyLevel.PUBLIC,
        allow_write=False,
        allow_frozen_read=False,
        allow_secret_unlock=False,
    )
    reg.register_token("pub_tok", pub_prof)
    pub_caller = reg.authenticate("pub_tok")
    assert kernel.read_secret_node(sec_rel.id, caller=owner, crypto_session=session).content == "Secret relation body SECRET_REL_BODY_555"
    with pytest.raises(CallerPermissionError):
        kernel.read_secret_node(sec_rel.id, caller=pub_caller, crypto_session=session)
    with pytest.raises(ValueError, match="Invalid secret node_id"):
        kernel.read_secret_node("../vault_keys", caller=owner, crypto_session=session)
    assert kernel.search_lexical("PLAINTEXT_TO_BE_PURGED_XYZ987", caller=pub_caller) == []
    assert len(kernel.search_lexical("PLAINTEXT_TO_BE_PURGED_XYZ987", caller=owner)) == 1

    # 3. Tampered ciphertext & P-01 forbidden plaintext key fail locked-mode verification immediately
    sec_path = cfg.vault_root / "vault_secrets" / f"{sec_rel.id}.md"
    orig_sec_bytes = sec_path.read_bytes()
    forged_header_bytes = orig_sec_bytes.replace(b"privacy_level: vault_secret\n", b"privacy_level: vault_secret\nzone: factual\n", 1)
    with pytest.raises(EnvelopeIntegrityError):
        verify_locked_secret_envelope(forged_header_bytes, f"vault_secrets/{sec_rel.id}.md")
    sec_path.write_bytes(orig_sec_bytes[:-4] + b"AAAA")
    with pytest.raises((RebuildError, EnvelopeIntegrityError)):
        rebuild_index(cfg, wipe_derived_dir=True)
    sec_path.write_bytes(orig_sec_bytes)
    rebuild_index(cfg, wipe_derived_dir=True)

    # 4. Plaintext -> vault_secret logical sanitization purges active DB + emits residual warnings
    san_rep = upgrade_plaintext_node_to_secret(store, session, plain.id)
    assert san_rep.upgraded_node_id == plain.id
    assert set(san_rep.residual_risk_warnings) >= {
        "git_history",
        "backup_archives",
        "macos_apfs_snapshots",
        "ssd_wear_leveling",
    }
    # Active SQLite DB file contains ZERO plaintext bytes of purged secret & 0 FTS hits!
    assert b"PLAINTEXT_TO_BE_PURGED_XYZ987" not in cfg.index_db_path.read_bytes()
    assert store.search_lexical("PLAINTEXT_TO_BE_PURGED_XYZ987") == []


def test_task33_p2_closures_and_real_macos_keychain_probe(tmp_path: Path) -> None:
    cfg, store = _make_vault(tmp_path, "p2_closure")
    kernel = MemoryKernel(store)
    kernel.spaces.register_capsule("cap_strict", rigor_profile=RigorProfile.STRICT)

    doc = cfg.vault_root / "docs" / "p.md"
    doc.parent.mkdir(parents=True, exist_ok=True)
    doc.write_text("proof", encoding="utf-8")
    prov = Provenance(
        source_type="document",
        source_id="docs/p.md",
        content_hash=compute_sha256_file(doc),
        captured_at="2026-12-14T00:00:00Z",
        verified_by="human",
    )
    v1 = MemoryNode(
        id=generate_ulid(), capsule_id="cap_strict", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:one", binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="k",
        title="V1", content="Base V1", initial_status=InitialStatus.ACTIVE,
        trust_tier=TrustTier.VERIFIED, provenance=prov, created_at="2026-12-14T00:00:00Z",
    )
    kernel.retain(v1, source=WriteSource.HUMAN, human_confirmed=True)

    # P2 closure #1: idempotent retain replay MUST NOT create duplicate review_inbox cards
    v2 = MemoryNode(
        id=generate_ulid(), capsule_id="cap_strict", zone=Zone.FACTUAL, scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:one", binding_scope=BindingScope.ENTITY_DEFAULT, slot_key="k",
        title="V2", content="Proposed V2", initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED, provenance=prov, created_at="2026-12-14T01:00:00Z",
    )
    r1 = kernel.retain(v2, source=WriteSource.AI_CONVERSATION, idempotency_key="idem-rev-1")
    r2 = kernel.retain(v2, source=WriteSource.AI_CONVERSATION, idempotency_key="idem-rev-1")
    assert len(kernel.list_pending_reviews()) == 1
    assert r1.review_item is not None and r2.review_item is not None
    assert r1.review_item.review_id == r2.review_item.review_id

    # P2 closure #2: adjudicate_review blocked when capsule is distilling/frozen
    kernel.spaces.begin_distillation("cap_strict")
    with pytest.raises(CapsuleReadOnlyError):
        kernel.adjudicate_review(
            r1.review_item.review_id, decision=ReviewDecision.APPROVE_OVERRIDE, actor="human"
        )

    # Real macOS Keychain backend probe (non-destructive check; records actual host availability)
    sys_kc = SystemKeychainBackend(service_name="synapse-core-test-probe")
    assert sys_kc.backend_name()


def test_require_caller_enforced_across_all_kernel_entry_points(tmp_path: Path) -> None:
    cfg, store = _make_vault(tmp_path, "req_caller")
    reg = CallerRegistry()
    owner_prof = CallerProfile(
        profile_id="owner",
        allowed_capsules=frozenset({"*"}),
        max_privacy_level=PrivacyLevel.VAULT_SECRET,
        allow_write=True,
        allow_frozen_read=True,
        allow_secret_unlock=True,
        is_human=True,
    )
    ro_prof = CallerProfile(
        profile_id="readonly_cap_a",
        allowed_capsules=frozenset({"cap_req"}),
        max_privacy_level=PrivacyLevel.PUBLIC,
        allow_write=False,
        allow_frozen_read=False,
        allow_secret_unlock=False,
    )
    reg.register_token("owner_tok_req", owner_prof)
    reg.register_token("ro_tok_req", ro_prof)
    owner = reg.authenticate("owner_tok_req")
    readonly_caller = reg.authenticate("ro_tok_req")

    class _ForgedCaller:
        profile = owner_prof
        _issuer_token = object()

    forged = _ForgedCaller()

    # Case A: require_caller=True WITHOUT explicit caller_guard MUST still enforce CallerGuard!
    kernel_auto_guard = MemoryKernel(store, require_caller=True)
    assert kernel_auto_guard.caller_guard is not None
    kernel_auto_guard.spaces.register_capsule("cap_req", rigor_profile=RigorProfile.STRICT)

    doc = cfg.vault_root / "docs" / "req.md"
    doc.parent.mkdir(parents=True, exist_ok=True)
    doc.write_text("proof", encoding="utf-8")
    prov = Provenance(
        source_type="document",
        source_id="docs/req.md",
        content_hash=compute_sha256_file(doc),
        captured_at="2026-12-14T00:00:00Z",
        verified_by="human",
    )
    v1 = MemoryNode(
        id=generate_ulid(),
        capsule_id="cap_req",
        zone=Zone.FACTUAL,
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:req",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="terms",
        title="Personal terms V1",
        content="SECRET_PERSONAL_TOKEN_123 terms V1",
        initial_status=InitialStatus.ACTIVE,
        trust_tier=TrustTier.VERIFIED,
        provenance=prov,
        created_at="2026-12-14T00:00:00Z",
        privacy_level=PrivacyLevel.PERSONAL,
    )

    # 1. Anonymous retain blocked even when caller_guard was omitted
    with pytest.raises(CallerAuthError):
        kernel_auto_guard.retain(v1, caller=None, human_confirmed=True)
    # Forged caller blocked
    with pytest.raises(CallerAuthError):
        kernel_auto_guard.retain(v1, caller=forged, human_confirmed=True)  # type: ignore[arg-type]
    # Read-only caller blocked
    with pytest.raises(CallerPermissionError):
        kernel_auto_guard.retain(v1, caller=readonly_caller, human_confirmed=True)

    # Authorized owner writes V1 and queues candidate V2 into review_inbox
    kernel_auto_guard.retain(v1, caller=owner, human_confirmed=True)
    v2_cand = MemoryNode(
        id=generate_ulid(),
        capsule_id="cap_req",
        zone=Zone.FACTUAL,
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:req",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="terms",
        title="Personal terms V2",
        content="SECRET_PERSONAL_TOKEN_123 terms V2",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        provenance=prov,
        created_at="2026-12-14T01:00:00Z",
        privacy_level=PrivacyLevel.PERSONAL,
    )
    r_cand = kernel_auto_guard.retain(v2_cand, source=WriteSource.AI_CONVERSATION, caller=owner)
    assert r_cand.review_item is not None

    # 2. Case B: explicit caller_guard + require_caller=True blocks caller=None & forged on ALL reads/mutations
    kernel_explicit = MemoryKernel(store, caller_guard=CallerGuard(), require_caller=True)
    for k in (kernel_auto_guard, kernel_explicit):
        with pytest.raises(CallerAuthError):
            k.search_lexical("SECRET_PERSONAL_TOKEN_123", caller=None)
        with pytest.raises(CallerAuthError):
            k.search_lexical("SECRET_PERSONAL_TOKEN_123", caller=forged)  # type: ignore[arg-type]
        with pytest.raises(CallerAuthError):
            k.list_pending_reviews(caller=None)
        # adjudicate_review MUST check caller BEFORE looking up review_id (even for nonexistent ID)
        with pytest.raises(CallerAuthError):
            k.adjudicate_review("nonexistent-rev", decision=ReviewDecision.REJECT, actor="x", caller=None)
        with pytest.raises(CallerAuthError):
            k.adjudicate_review("nonexistent-rev", decision=ReviewDecision.REJECT, actor="x", caller=forged)  # type: ignore[arg-type]
        with pytest.raises(CallerPermissionError):
            k.adjudicate_review("nonexistent-rev", decision=ReviewDecision.REJECT, actor="x", caller=readonly_caller)
        with pytest.raises(CallerAuthError):
            k.rollback(current_head_id=v1.id, target_historical_id=v1.id, caller=None)
        with pytest.raises(CallerAuthError):
            k.rollback(current_head_id=v1.id, target_historical_id=v1.id, caller=forged)  # type: ignore[arg-type]
        with pytest.raises(CallerPermissionError):
            k.rollback(current_head_id=v1.id, target_historical_id=v1.id, caller=readonly_caller)
        with pytest.raises(CallerAuthError):
            k.get_slot_state("cap_req", "terms", entity_ref="org:req", caller=None)
        with pytest.raises(CallerAuthError):
            k.get_version_chain(v1.id, caller=None)

    # 3. Privacy & ACL checks for valid readonly_caller vs owner
    assert kernel_explicit.search_lexical("SECRET_PERSONAL_TOKEN_123", caller=readonly_caller) == []
    assert len(kernel_explicit.search_lexical("SECRET_PERSONAL_TOKEN_123", caller=owner)) == 1
    assert len(kernel_explicit.list_pending_reviews(caller=owner)) == 1

    # Owner adjudicates review -> V2 active, then rolls back to V1 with caller=owner
    kernel_explicit.adjudicate_review(
        r_cand.review_item.review_id,
        decision=ReviewDecision.APPROVE_OVERRIDE,
        actor="owner",
        caller=owner,
    )
    slot_view = kernel_explicit.get_slot_state("cap_req", "terms", entity_ref="org:req", caller=owner)
    assert slot_view.entity_default is not None and slot_view.entity_default["id"] == v2_cand.id
    chain = kernel_explicit.get_version_chain(v2_cand.id, caller=owner)
    assert [row["id"] for row in chain] == [v1.id, v2_cand.id]

    rb_node, _rb_res = kernel_explicit.rollback(
        current_head_id=v2_cand.id,
        target_historical_id=v1.id,
        caller=owner,
    )
    assert rb_node.reverted_from == v1.id
    assert rb_node.supersedes == v2_cand.id


def test_vault_secret_stubs_and_embedding_jobs_survive_normal_writes_approvals_and_rollbacks(
    tmp_path: Path,
) -> None:
    """Pre-5.1 micro-patch regression: non-secret writes, approvals, and rollbacks must NOT
    wipe ``vault_secret`` locked stubs, trigger false catch-up rebuilds, or cascade-delete
    existing non-secret ``embedding_jobs`` rows.
    """
    from synapse_core.consolidation.embed_worker import AsyncEmbeddingWorker
    from synapse_core.storage.embedder import (
        MODEL_SPECS,
        HashEmbeddingProvider,
        HotSwappableEmbedder,
        ModelProfile,
        SqliteVecStore,
    )

    vault_root = tmp_path / "secret_stub_preserve_vault"
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root, code_root=tmp_path / "code_stub")
    store = TransactionalStore.open(config=cfg, prefer_fullfsync=False)
    km = VaultKeyManager(cfg, keychain=InMemoryKeychainBackend())
    km.initialize_vault_keys()
    sess = km.unlock_with_keychain()

    reg = CallerRegistry()
    reg.register_token(
        "tok_stub_owner",
        CallerProfile(
            profile_id="owner",
            allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.VAULT_SECRET,
            allow_write=True,
            allow_frozen_read=True,
            allow_secret_unlock=True,
            is_human=True,
        ),
    )
    owner = reg.authenticate("tok_stub_owner")
    kernel = MemoryKernel(store, caller_guard=CallerGuard(), key_manager=km, require_caller=True)
    kernel.spaces.register_capsule("cap_mix", rigor_profile=RigorProfile.STRICT)

    prov = Provenance(
        source_type="local_doc",
        source_id="doc-stub",
        locator="docs/stub.md",
        content_hash="a" * 64,
        captured_at="2026-12-25T00:00:00Z",
    )
    v1 = MemoryNode(
        id=generate_ulid(),
        capsule_id="cap_mix",
        zone=Zone.FACTUAL,
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:mix",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="terms",
        title="Mix Terms V1",
        content="Initial active terms V1.",
        trust_tier=TrustTier.VERIFIED,
        provenance=prov,
        created_at="2026-12-25T00:00:00Z",
    )
    kernel.retain(v1, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)

    # Enqueue embedding_jobs for v1 so any accidental DELETE FROM memory_nodes would cascade-delete it
    embedder = HotSwappableEmbedder(
        HashEmbeddingProvider(MODEL_SPECS[ModelProfile.LIGHTWEIGHT_MULTILINGUAL])
    )
    worker = AsyncEmbeddingWorker(cfg, embedder=embedder, vec_store=SqliteVecStore(cfg))
    assert worker.enqueue_node(v1.id) is not None

    # Write 2 Born-Secret nodes -> creates 2 locked_opaque stubs in memory_nodes
    sec_ids: list[str] = []
    for i in range(2):
        s_node = MemoryNode(
            id=generate_ulid(),
            capsule_id="cap_mix",
            zone=Zone.FACTUAL,
            scope=SpaceScope.CAPSULE,
            title=f"Secret {i}",
            content=f"SECRET_STUB_PRESERVE_{i}",
            privacy_level=PrivacyLevel.VAULT_SECRET,
            provenance=prov,
            created_at=f"2026-12-25T00:0{i + 1}:00Z",
        )
        kernel.retain(s_node, caller=owner, crypto_session=sess, human_confirmed=True)
        sec_ids.append(s_node.id)

    def _assert_stubs_and_jobs_intact() -> None:
        catchup = store.verify_and_catch_up_projection()
        assert catchup.was_lagging is False
        with store.repository.sqlite.connect() as conn:
            found_secs = {
                str(r[0])
                for r in conn.execute(
                    "SELECT id FROM memory_nodes WHERE privacy_level = 'vault_secret'"
                ).fetchall()
            }
            v1_jobs = conn.execute(
                "SELECT COUNT(*) FROM embedding_jobs WHERE node_id = ?", (v1.id,)
            ).fetchone()[0]
        assert found_secs == set(sec_ids)
        assert v1_jobs == 1

    # 1. Immediately after writing secrets
    _assert_stubs_and_jobs_intact()

    # 2. After a normal non-secret standalone write
    extra = MemoryNode(
        id=generate_ulid(),
        capsule_id="cap_mix",
        zone=Zone.EPISODIC,
        scope=SpaceScope.CAPSULE,
        title="Normal episodic event",
        content="Routine operation note after secret writes.",
        created_at="2026-12-25T00:05:00Z",
    )
    kernel.retain(extra, source=WriteSource.HUMAN, human_confirmed=True, caller=owner)
    _assert_stubs_and_jobs_intact()

    # 3. After routing a candidate to review_inbox & approving it (APPROVE_OVERRIDE)
    v2_cand = MemoryNode(
        id=generate_ulid(),
        capsule_id="cap_mix",
        zone=Zone.FACTUAL,
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:mix",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="terms",
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.OBSERVED,
        title="Mix Terms V2 Candidate",
        content="Proposed update terms V2.",
        provenance=prov,
        created_at="2026-12-25T00:06:00Z",
    )
    ret = kernel.retain(v2_cand, source=WriteSource.AI_CONVERSATION, human_confirmed=False, caller=owner)
    assert ret.review_item is not None
    _assert_stubs_and_jobs_intact()

    kernel.adjudicate_review(
        ret.review_item.review_id,
        decision=ReviewDecision.APPROVE_OVERRIDE,
        actor="owner",
        caller=owner,
    )
    _assert_stubs_and_jobs_intact()

    # 4. After append-only rollback V2 -> V1
    rb_node, _rb_res = kernel.rollback(
        current_head_id=v2_cand.id,
        target_historical_id=v1.id,
        caller=owner,
    )
    assert rb_node.reverted_from == v1.id
    _assert_stubs_and_jobs_intact()
