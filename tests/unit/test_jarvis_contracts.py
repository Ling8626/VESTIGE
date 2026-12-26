"""Phase 6 / Task 6.4: Jarvis Evolution Reserve Contracts (Multimodal Envelopes & Trigger Simulator).

Verifies ``DEVELOPMENT_ROADMAP.md`` Task 6.4 and ``docs/ARCHITECTURE_v2.1.md`` (§1.1, §3.1, §4.2):
1. Multimodal ``ModalityAttachment`` integrity verification (relative & ``file://`` URIs,
   remote skip, byte tamper -> ``hash_mismatch``, declared size drift -> ``size_mismatch``,
   missing file -> ``missing``, symlink & traversal escape -> ``unsafe_path``) plus
   end-to-end linkage with ``Memory Doctor`` (Check 4 ``broken_attachment_link`` &
   Check 5 ``attachment_hash_drift``).
2. Pure-logic ``context_triggers`` matching & noise-suppression simulator (zero real desktop
   notifications/GUI/network): ASCII word-boundary & CJK matching, deterministic priority
   sorting, ``cooldown_sec`` suppression & expiry recovery, daytime + overnight cross-midnight
   ``quiet_hours`` (UTC & explicit timezone offset), and ``max_daily_fires`` daily cap with
   midnight reset.
3. Strict ``CallerGuard`` enforcement (cross-capsule, privacy ceiling, Frozen triple gate,
   100% exclusion of ``vault_secret`` & non-active nodes, ``CallerAuthError`` on None/forged)
   and 100% read-only zero-disk-write invariant (recursive Vault SHA-256 unchanged).
4. AST hygiene (<= 150 lines/func, zero ``fault_hook``, zero GUI/network/push/ML imports)
   and CLI short-command zero-cold-load guarantee.
"""

from __future__ import annotations

import ast
import hashlib
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from synapse_core.config import SynapseConfig, VaultPathGuard
from synapse_core.doctor.health_check import DoctorCheckCode, run_health_check
from synapse_core.kernel.memory_kernel import MemoryKernel
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleMetadata,
    CapsuleStatus,
    ContextTrigger,
    InitialStatus,
    MemoryNode,
    ModalityAttachment,
    ModalityType,
    PrivacyLevel,
    RigorProfile,
    SpaceScope,
    StateEvent,
    StateEventType,
    TrustTier,
    Zone,
    generate_ulid,
)
from synapse_core.kernel.rigor import WriteSource
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerGuard,
    CallerProfile,
    CallerRegistry,
)
from synapse_core.retrieval.trigger_matcher import (
    AttachmentAuditReport,
    AttachmentCheckStatus,
    SuppressionReason,
    TriggerDecisionStatus,
    TriggerEvent,
    TriggerMatcherSimulator,
    is_within_quiet_hours,
    verify_attachment,
    verify_node_modalities,
    verify_vault_attachments,
)
from synapse_core.storage.crypto import InMemoryKeychainBackend, VaultKeyManager
from synapse_core.storage.transactional_store import TransactionalStore

_AUTHORITATIVE_ENTRIES: tuple[str, ...] = (
    "core_self",
    "capsules",
    "vault_secrets",
    "audit",
    "review_inbox",
    "vault.yaml",
    "vault_keys.json",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _snapshot_authoritative_hashes(vault_root: Path) -> dict[str, str]:
    snapshot: dict[str, str] = {}
    for entry in _AUTHORITATIVE_ENTRIES:
        target = vault_root / entry
        if not target.exists():
            continue
        if target.is_file():
            snapshot[entry] = _sha256_file(target)
        elif target.is_dir():
            for child in sorted(target.rglob("*"), key=lambda p: p.as_posix()):
                if child.is_file():
                    snapshot[child.relative_to(vault_root).as_posix()] = _sha256_file(child)
    return snapshot


def _init_vault(tmp_path: Path, name: str) -> tuple[SynapseConfig, TransactionalStore, MemoryKernel]:
    vault_root = tmp_path / name
    VaultPathGuard.assert_not_formal_vault(vault_root)
    VaultPathGuard.initialize_vault_skeleton(vault_root)
    cfg = SynapseConfig(vault_root=vault_root)
    store = TransactionalStore.open(config=cfg)
    kernel = MemoryKernel(store, require_caller=False)
    return cfg, store, kernel


def _make_node(
    *,
    capsule_id: str,
    title: str,
    content: str,
    zone: Zone = Zone.PROCEDURAL,
    scope: SpaceScope = SpaceScope.CAPSULE,
    entity_ref: str | None = None,
    binding_scope: BindingScope = BindingScope.STANDALONE,
    slot_key: str | None = None,
    context_id: str | None = None,
    initial_status: InitialStatus = InitialStatus.ACTIVE,
    trust_tier: TrustTier = TrustTier.VERIFIED,
    privacy_level: PrivacyLevel = PrivacyLevel.PERSONAL,
    supersedes: str | None = None,
    modalities: tuple[ModalityAttachment, ...] = (),
    context_triggers: tuple[ContextTrigger, ...] = (),
    created_at: str = "2026-12-26T00:00:00Z",
) -> MemoryNode:
    return MemoryNode(
        id=generate_ulid(),
        schema_version="2.1.2",
        capsule_id=capsule_id,
        scope=scope,
        entity_ref=entity_ref,
        zone=zone,
        title=title,
        content=content,
        binding_scope=binding_scope,
        slot_key=slot_key,
        context_id=context_id,
        initial_status=initial_status,
        trust_tier=trust_tier,
        privacy_level=privacy_level,
        supersedes=supersedes,
        modalities=modalities,
        context_triggers=context_triggers,
        created_at=created_at,
    )


def _issue_callers() -> dict[str, object]:
    reg = CallerRegistry()
    reg.register_token(
        "tok-owner",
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
    reg.register_token(
        "tok-scoped-public",
        CallerProfile(
            profile_id="scoped_public",
            allowed_capsules=frozenset({"cap_a"}),
            max_privacy_level=PrivacyLevel.PUBLIC,
            allow_write=False,
            allow_frozen_read=False,
            allow_secret_unlock=False,
            is_human=False,
        ),
    )
    reg.register_token(
        "tok-personal-nofrozen",
        CallerProfile(
            profile_id="personal_nofrozen",
            allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.PERSONAL,
            allow_write=False,
            allow_frozen_read=False,
            allow_secret_unlock=False,
            is_human=False,
        ),
    )
    return {
        "owner": reg.authenticate("tok-owner"),
        "scoped_public": reg.authenticate("tok-scoped-public"),
        "personal_nofrozen": reg.authenticate("tok-personal-nofrozen"),
    }


# ---------------------------------------------------------------------------
# Test 1: Multimodal envelope integrity, path safety & Memory Doctor linkage
# ---------------------------------------------------------------------------


def test_multimodal_attachment_integrity_security_and_doctor_linkage(tmp_path: Path) -> None:
    cfg, store, kernel = _init_vault(tmp_path, "vault_jarvis_modalities")
    callers = _issue_callers()
    kernel.spaces.register_capsule("cap_eng", rigor_profile=RigorProfile.BALANCED)

    assets_dir = cfg.vault_root / "capsules" / "cap_eng" / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)

    img_bytes = b"\x89PNG\r\n\x1a\nSYNAPSE_TEST_IMAGE_PAYLOAD_V1"
    img_path = assets_dir / "laser_diagram.png"
    img_path.write_bytes(img_bytes)

    audio_bytes = b"RIFF0000WAVEfmt_SYNAPSE_VOICE_NOTE_V1"
    audio_path = assets_dir / "voice_memo.wav"
    audio_path.write_bytes(audio_bytes)

    enc_bytes = b"OPAQUE_ENCRYPTED_ATTACHMENT_CIPHERTEXT_BLOCK"
    enc_path = assets_dir / "sealed_blob.bin"
    enc_path.write_bytes(enc_bytes)

    att_rel = ModalityAttachment(
        modality=ModalityType.IMAGE,
        uri="capsules/cap_eng/assets/laser_diagram.png",
        mime_type="image/png",
        sha256=_sha256_bytes(img_bytes),
        size_bytes=len(img_bytes),
        encrypted=False,
    )
    att_file_uri = ModalityAttachment(
        modality=ModalityType.AUDIO,
        uri=audio_path.as_uri(),
        mime_type="audio/wav",
        sha256=_sha256_bytes(audio_bytes),
        size_bytes=len(audio_bytes),
        encrypted=False,
    )
    att_remote = ModalityAttachment(
        modality=ModalityType.DOCUMENT,
        uri="https://example.invalid/spec/manual-v2.pdf",
        mime_type="application/pdf",
        sha256=_sha256_bytes(b"remote-digest-placeholder"),
        size_bytes=2048,
        encrypted=False,
    )
    att_encrypted = ModalityAttachment(
        modality=ModalityType.BINARY,
        uri="capsules/cap_eng/assets/sealed_blob.bin",
        mime_type="application/octet-stream",
        sha256=_sha256_bytes(b"plaintext-pre-encryption-hash"),
        size_bytes=len(enc_bytes),
        encrypted=True,
    )

    node = _make_node(
        capsule_id="cap_eng",
        title="Laser fixture drawing and audio memo",
        content="Attached verified local image, file:// audio, remote manual ref, and encrypted blob.",
        modalities=(att_rel, att_file_uri, att_remote, att_encrypted),
    )
    kernel.retain(node, source=WriteSource.HUMAN, human_confirmed=True)

    # 1. Baseline: all attachments valid + Memory Doctor healthy
    node_report = verify_node_modalities(cfg.vault_root, node)
    assert isinstance(node_report, AttachmentAuditReport)
    assert node_report.all_valid is True
    assert node_report.ok_count == 3
    assert node_report.remote_skipped_count == 1
    assert node_report.missing_count == 0
    assert node_report.hash_mismatch_count == 0
    assert node_report.size_mismatch_count == 0
    assert node_report.unsafe_path_count == 0

    vault_report = verify_vault_attachments(store, caller=callers["owner"])  # type: ignore[arg-type]
    assert vault_report.all_valid is True
    assert vault_report.ok_count == 3
    assert vault_report.remote_skipped_count == 1

    doctor_clean = run_health_check(cfg)
    assert doctor_clean.healthy is True
    assert doctor_clean.error_count == 0

    # 2. Tamper attachment bytes (same-length corruption -> hash_mismatch) + Doctor Check 5
    tampered_same_len = b"\x89PNG\r\n\x1a\nSYNAPSE_TEST_IMAGE_PAYLOAD_X9"
    assert len(tampered_same_len) == len(img_bytes)
    img_path.write_bytes(tampered_same_len)

    tamper_res = verify_attachment(cfg.vault_root, att_rel, node_id=node.id)
    assert tamper_res.status == AttachmentCheckStatus.HASH_MISMATCH
    assert tamper_res.hash_matched is False
    assert tamper_res.size_matched is True
    assert tamper_res.actual_sha256 == _sha256_bytes(tampered_same_len)

    vault_tampered = verify_vault_attachments(store, caller=callers["owner"])  # type: ignore[arg-type]
    assert vault_tampered.all_valid is False
    assert vault_tampered.hash_mismatch_count == 1

    doc_tamper = run_health_check(cfg)
    assert doc_tamper.healthy is False
    assert any(
        f.check == DoctorCheckCode.SOURCE_CONTENT_HASH_DRIFT
        and f.code == "attachment_hash_drift"
        and f.node_id == node.id
        for f in doc_tamper.findings
    )

    # Restore valid image bytes
    img_path.write_bytes(img_bytes)
    assert verify_attachment(cfg.vault_root, att_rel).status == AttachmentCheckStatus.OK

    # 3. Declared size_bytes drift while SHA-256 matches -> size_mismatch + Doctor Check 5
    att_bad_size = ModalityAttachment(
        modality=ModalityType.IMAGE,
        uri="capsules/cap_eng/assets/laser_diagram.png",
        mime_type="image/png",
        sha256=_sha256_bytes(img_bytes),
        size_bytes=len(img_bytes) + 17,
        encrypted=False,
    )
    size_res = verify_attachment(cfg.vault_root, att_bad_size)
    assert size_res.status == AttachmentCheckStatus.SIZE_MISMATCH
    assert size_res.hash_matched is True
    assert size_res.size_matched is False
    assert size_res.actual_size_bytes == len(img_bytes)

    node_size_drift = _make_node(
        capsule_id="cap_eng",
        title="Node with declared size mismatch",
        content="Attachment sha256 matches but size_bytes metadata drifted.",
        modalities=(att_bad_size,),
    )
    kernel.retain(node_size_drift, source=WriteSource.HUMAN, human_confirmed=True)
    doc_size = run_health_check(cfg)
    assert any(
        f.check == DoctorCheckCode.SOURCE_CONTENT_HASH_DRIFT
        and f.code == "attachment_hash_drift"
        and f.node_id == node_size_drift.id
        for f in doc_size.findings
    )

    # 4. Delete local attachment -> missing + Doctor Check 4 (broken_attachment_link)
    audio_path.unlink()
    missing_res = verify_attachment(cfg.vault_root, att_file_uri, node_id=node.id)
    assert missing_res.status == AttachmentCheckStatus.MISSING
    doc_missing = run_health_check(cfg)
    assert any(
        f.check == DoctorCheckCode.BROKEN_LOCAL_REFERENCE
        and f.code == "broken_attachment_link"
        and f.node_id == node.id
        for f in doc_missing.findings
    )

    # 5. Path safety: external escape, symlinks (external, internal, parent-dir), remote file host, frozen_capsules
    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_bytes(b"outside-vault-secret")

    ext_symlink = assets_dir / "ext_link.png"
    ext_symlink.symlink_to(outside_file)

    int_symlink = assets_dir / "int_link.png"
    int_symlink.symlink_to(img_path)

    link_dir = cfg.vault_root / "capsules" / "cap_eng" / "linked_dir"
    link_dir.symlink_to(assets_dir)

    broken_symlink = assets_dir / "broken_link.png"
    broken_symlink.symlink_to(tmp_path / "does_not_exist.png")

    unsafe_uris = [
        "../outside_secret.txt",
        "capsules/cap_eng/../../../../etc/passwd",
        outside_file.as_uri(),
        "file://evil.example.com/etc/passwd",
        "capsules/cap_eng/assets/ext_link.png",
        "capsules/cap_eng/assets/int_link.png",
        "capsules/cap_eng/assets/broken_link.png",
        "capsules/cap_eng/linked_dir/laser_diagram.png",
        "capsules/cap_eng/assets",
        "frozen_capsules/forbidden.png",
    ]
    for bad_uri in unsafe_uris:
        bad_att = ModalityAttachment(
            modality=ModalityType.BINARY,
            uri=bad_uri,
            mime_type="application/octet-stream",
            sha256=_sha256_bytes(b"anything"),
        )
        res = verify_attachment(cfg.vault_root, bad_att)
        assert res.status == AttachmentCheckStatus.UNSAFE_PATH, f"Expected unsafe_path for {bad_uri!r}, got {res}"


# ---------------------------------------------------------------------------
# Test 2: Trigger matching, priority, cooldown_sec, quiet_hours & max_daily_fires
# ---------------------------------------------------------------------------


def test_trigger_matcher_matching_priority_cooldown_quiet_hours_and_daily_cap(
    tmp_path: Path,
) -> None:
    cfg, store, kernel = _init_vault(tmp_path, "vault_jarvis_triggers")
    callers = _issue_callers()
    owner = callers["owner"]
    kernel.spaces.register_capsule("cap_ops", rigor_profile=RigorProfile.FLUID)

    # Node A: priority=90, ASCII boundary keywords ('AI', 'M3_H_10') + CJK ('清关'), cooldown_sec=300
    node_high = _make_node(
        capsule_id="cap_ops",
        title="High priority laser customs checklist",
        content="Verify M3_H_10 calibration and customs docs.",
        context_triggers=(
            ContextTrigger(
                intents=("customs_audit",),
                keywords=("AI", "M3_H_10", "清关"),
                priority=90,
                cooldown_sec=300,
            ),
        ),
    )
    # Node B: priority=50, daytime quiet_hours ("09:00", "12:00")
    node_day_quiet = _make_node(
        capsule_id="cap_ops",
        title="Mid priority daytime quiet reminder",
        content="Do not disturb during morning deep work 09:00-12:00.",
        context_triggers=(
            ContextTrigger(
                intents=("deep_work_ping",),
                keywords=("focus",),
                priority=50,
                quiet_hours=("09:00", "12:00"),
            ),
        ),
    )
    # Node C: priority=80, overnight cross-midnight quiet_hours ("22:00", "08:00") + max_daily_fires=2
    node_night_cap = _make_node(
        capsule_id="cap_ops",
        title="Overnight quiet & daily-cap reminder",
        content="Never fire between 22:00 and 08:00 local time; max 2 times per day.",
        context_triggers=(
            ContextTrigger(
                intents=("daily_check",),
                keywords=("日报",),
                priority=80,
                quiet_hours=("22:00", "08:00"),
                max_daily_fires=2,
            ),
        ),
    )
    # Node D: priority=10, shares intent 'customs_audit' with node_high to verify priority ordering
    node_low = _make_node(
        capsule_id="cap_ops",
        title="Low priority supplemental note",
        content="Secondary customs reminder.",
        context_triggers=(
            ContextTrigger(
                intents=("customs_audit",),
                priority=10,
            ),
        ),
    )
    for nd in (node_high, node_day_quiet, node_night_cap, node_low):
        kernel.retain(nd, source=WriteSource.HUMAN, human_confirmed=True)

    sim = TriggerMatcherSimulator(store)

    # 1. ASCII word-boundary protection: 'email detail main M3_H_100' MUST NOT match 'AI' or 'M3_H_10'
    no_false = sim.evaluate(
        TriggerEvent(
            now="2026-12-26T10:00:00Z",
            text="Please check email detail main domain M3_H_100 and XM3_H_10 status.",
        ),
        caller=owner,  # type: ignore[arg-type]
    )
    assert no_false.fired == ()
    assert no_false.suppressed == ()

    # 2. CJK + ASCII word-boundary match + deterministic priority descending sort (90 -> 10)
    t0 = datetime(2026, 12, 26, 10, 0, 0, tzinfo=timezone.utc)
    r_prio = sim.evaluate(
        TriggerEvent(
            now=t0,
            text="使用AI工具核对 M3_H_10 清关单据",
            intents=("customs_audit",),
        ),
        caller=owner,  # type: ignore[arg-type]
    )
    assert [item.node_id for item in r_prio.fired] == [node_high.id, node_low.id]
    assert [item.priority for item in r_prio.fired] == [90, 10]
    assert set(r_prio.fired[0].matched_keywords) == {"AI", "M3_H_10", "清关"}
    assert r_prio.fired[0].matched_intents == ("customs_audit",)

    # 3. Rule 1: cooldown_sec=300 suppression and exact boundary recovery
    # t0 + 1s -> suppressed_cooldown (remaining 299s)
    r_cd1 = sim.evaluate(
        TriggerEvent(now=t0 + timedelta(seconds=1), keywords=("M3_H_10",)),
        caller=owner,  # type: ignore[arg-type]
    )
    assert r_cd1.fired == ()
    assert len(r_cd1.suppressed) == 1
    assert r_cd1.suppressed[0].node_id == node_high.id
    assert r_cd1.suppressed[0].suppression_reason == SuppressionReason.COOLDOWN
    assert r_cd1.suppressed[0].remaining_cooldown_sec == pytest.approx(299.0)

    # t0 + 299s -> still suppressed (1s remaining; earlier suppressed tick did NOT reset timer!)
    r_cd299 = sim.evaluate(
        TriggerEvent(now=t0 + timedelta(seconds=299), keywords=("M3_H_10",)),
        caller=owner,  # type: ignore[arg-type]
    )
    assert r_cd299.fired == ()
    assert r_cd299.suppressed[0].suppression_reason == SuppressionReason.COOLDOWN
    assert r_cd299.suppressed[0].remaining_cooldown_sec == pytest.approx(1.0)

    # t0 + 300s (exact expiry) -> recovers and FIRES!
    r_cd300 = sim.evaluate(
        TriggerEvent(now=t0 + timedelta(seconds=300), keywords=("M3_H_10",)),
        caller=owner,  # type: ignore[arg-type]
    )
    assert len(r_cd300.fired) == 1
    assert r_cd300.fired[0].node_id == node_high.id
    assert r_cd300.fired[0].status == TriggerDecisionStatus.FIRED

    # 4. Rule 2a: Daytime quiet_hours ("09:00", "12:00") in UTC
    assert is_within_quiet_hours(datetime(2026, 12, 26, 8, 59, 59, tzinfo=timezone.utc), ("09:00", "12:00")) is False
    assert is_within_quiet_hours(datetime(2026, 12, 26, 9, 0, 0, tzinfo=timezone.utc), ("09:00", "12:00")) is True
    assert is_within_quiet_hours(datetime(2026, 12, 26, 11, 59, 59, tzinfo=timezone.utc), ("09:00", "12:00")) is True
    assert is_within_quiet_hours(datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc), ("09:00", "12:00")) is False

    day_seq = sim.simulate_sequence(
        [
            TriggerEvent(now="2026-12-26T08:59:59Z", intents=("deep_work_ping",)),
            TriggerEvent(now="2026-12-26T09:00:00Z", intents=("deep_work_ping",)),
            TriggerEvent(now="2026-12-26T11:59:59Z", intents=("deep_work_ping",)),
            TriggerEvent(now="2026-12-26T12:00:00Z", intents=("deep_work_ping",)),
        ],
        caller=owner,  # type: ignore[arg-type]
    )
    assert [len(r.fired) for r in day_seq] == [1, 0, 0, 1]
    assert day_seq[1].suppressed[0].suppression_reason == SuppressionReason.QUIET_HOURS
    assert day_seq[2].suppressed[0].suppression_reason == SuppressionReason.QUIET_HOURS

    # 5. Rule 2b & Rule 3: Cross-midnight quiet_hours ("22:00", "08:00") + max_daily_fires=2 in UTC+08:00
    tz_bj = timezone(timedelta(hours=8))
    sim.reset()

    # Quiet window boundaries in +08:00 (22:00, 23:59:59, 00:00:00, 03:30:00, 07:59:59) -> 100% suppressed!
    quiet_times_bj = [
        datetime(2026, 12, 26, 22, 0, 0, tzinfo=tz_bj),
        datetime(2026, 12, 26, 23, 59, 59, tzinfo=tz_bj),
        datetime(2026, 12, 27, 0, 0, 0, tzinfo=tz_bj),
        datetime(2026, 12, 27, 3, 30, 0, tzinfo=tz_bj),
        datetime(2026, 12, 27, 7, 59, 59, tzinfo=tz_bj),
    ]
    for qt in quiet_times_bj:
        res_q = sim.evaluate(
            TriggerEvent(now=qt.astimezone(timezone.utc), text="提交日报", local_tz=tz_bj),
            caller=owner,  # type: ignore[arg-type]
        )
        assert res_q.fired == (), f"Expected quiet suppression at local {qt.isoformat()}"
        assert res_q.suppressed[0].suppression_reason == SuppressionReason.QUIET_HOURS
    # Verify quiet suppressions consumed ZERO daily quota
    assert sim.get_fire_count(node_night_cap.id, "2026-12-26") == 0
    assert sim.get_fire_count(node_night_cap.id, "2026-12-27") == 0

    # Active hours on 2026-12-27 (+08:00): 08:00:00 fires (#1), 21:59:59 fires (#2),
    # 21:59:59.5 -> suppressed_daily_cap, next day 2026-12-28 08:00:00 -> quota resets & fires (#1)!
    cap_seq = sim.simulate_sequence(
        [
            TriggerEvent(
                now=datetime(2026, 12, 27, 8, 0, 0, tzinfo=tz_bj).astimezone(timezone.utc),
                intents=("daily_check",),
                local_tz=tz_bj,
            ),
            TriggerEvent(
                now=datetime(2026, 12, 27, 15, 0, 0, tzinfo=tz_bj).astimezone(timezone.utc),
                intents=("daily_check",),
                local_tz=tz_bj,
            ),
            TriggerEvent(
                now=datetime(2026, 12, 27, 21, 59, 59, tzinfo=tz_bj).astimezone(timezone.utc),
                intents=("daily_check",),
                local_tz=tz_bj,
            ),
            TriggerEvent(
                now=datetime(2026, 12, 28, 8, 0, 0, tzinfo=tz_bj).astimezone(timezone.utc),
                intents=("daily_check",),
                local_tz=tz_bj,
            ),
        ],
        caller=owner,  # type: ignore[arg-type]
    )
    assert [len(r.fired) for r in cap_seq] == [1, 1, 0, 1]
    assert cap_seq[0].fired[0].daily_fires_used == 1
    assert cap_seq[1].fired[0].daily_fires_used == 2
    assert cap_seq[2].suppressed[0].suppression_reason == SuppressionReason.DAILY_CAP
    assert cap_seq[2].suppressed[0].daily_fires_used == 2
    assert cap_seq[3].evaluated_local_day == "2026-12-28"
    assert cap_seq[3].fired[0].daily_fires_used == 1

    # 6. Dry-run record_fires=False does not mutate fire count
    dry = sim.evaluate(
        TriggerEvent(
            now=datetime(2026, 12, 28, 9, 0, 0, tzinfo=tz_bj).astimezone(timezone.utc),
            intents=("daily_check",),
            local_tz=tz_bj,
        ),
        caller=owner,  # type: ignore[arg-type]
        record_fires=False,
    )
    assert len(dry.fired) == 1
    assert sim.get_fire_count(node_night_cap.id, "2026-12-28") == 1

    # 7. Naive timestamps rejected cleanly (zero silent OS timezone fallback)
    with pytest.raises(ValueError):
        sim.evaluate(
            TriggerEvent(now=datetime(2026, 12, 28, 9, 0, 0), intents=("daily_check",)),
            caller=owner,  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError):
        sim.evaluate(
            TriggerEvent(now="2026-12-28T09:00:00", intents=("daily_check",)),
            caller=owner,  # type: ignore[arg-type]
        )

    # 8. Explicit ISO offset string ('+08:00') respects embedded timezone directly
    res_offset_str = sim.evaluate(
        TriggerEvent(now="2026-12-28T23:15:00+08:00", intents=("daily_check",)),
        caller=owner,  # type: ignore[arg-type]
    )
    assert res_offset_str.fired == ()
    assert res_offset_str.evaluated_local_day == "2026-12-28"
    assert res_offset_str.suppressed[0].suppression_reason == SuppressionReason.QUIET_HOURS


# ---------------------------------------------------------------------------
# Test 3: CallerGuard visibility, zero vault_secret/non-active, zero disk writes
# ---------------------------------------------------------------------------


def test_trigger_matcher_caller_guard_visibility_secret_exclusion_and_zero_disk_writes(
    tmp_path: Path,
) -> None:
    cfg, store, kernel = _init_vault(tmp_path, "vault_jarvis_acl")
    keychain = InMemoryKeychainBackend()
    key_mgr = VaultKeyManager(cfg, keychain=keychain)
    key_mgr.initialize_vault_keys()
    kernel_sec = MemoryKernel(store, caller_guard=CallerGuard(), key_manager=key_mgr, require_caller=True)

    callers = _issue_callers()
    owner = callers["owner"]
    scoped_public = callers["scoped_public"]
    personal_nofrozen = callers["personal_nofrozen"]

    kernel.spaces.register_capsule("cap_a", rigor_profile=RigorProfile.FLUID)
    kernel.spaces.register_capsule("cap_b", rigor_profile=RigorProfile.FLUID)
    kernel.spaces.register_capsule("cap_frozen", rigor_profile=RigorProfile.BALANCED)

    shared_trig = (ContextTrigger(intents=("ping_all",), keywords=("trigger_probe",), priority=50),)

    # 1. Public active in cap_a (visible to scoped_public & owner)
    n_pub_a = _make_node(
        capsule_id="cap_a",
        title="Public node in cap_a",
        content="Allowed public reminder.",
        privacy_level=PrivacyLevel.PUBLIC,
        context_triggers=shared_trig,
    )
    # 2. Personal active in cap_a (blocked for public-only caller)
    n_pers_a = _make_node(
        capsule_id="cap_a",
        title="Personal node in cap_a",
        content="Personal reminder.",
        privacy_level=PrivacyLevel.PERSONAL,
        context_triggers=shared_trig,
    )
    # 3. Public active in cap_b (blocked for cap_a-scoped caller)
    n_pub_b = _make_node(
        capsule_id="cap_b",
        title="Public node in cap_b",
        content="Cross-capsule reminder.",
        privacy_level=PrivacyLevel.PUBLIC,
        context_triggers=shared_trig,
    )
    # 4. Frozen capsule node (requires include_frozen=True + allow_frozen_read)
    n_frozen = _make_node(
        capsule_id="cap_frozen",
        title="Frozen capsule node",
        content="Historical frozen reminder.",
        privacy_level=PrivacyLevel.PUBLIC,
        context_triggers=shared_trig,
    )
    # 5. Candidate (non-active) node in cap_a -> MUST NEVER fire
    n_cand = _make_node(
        capsule_id="cap_a",
        title="Candidate node in cap_a",
        content="Unapproved candidate.",
        privacy_level=PrivacyLevel.PUBLIC,
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.INFERRED,
        context_triggers=shared_trig,
    )
    # 6. Rejected node in cap_a -> MUST NEVER fire
    n_rej = _make_node(
        capsule_id="cap_a",
        title="Rejected node in cap_a",
        content="Rejected rule.",
        privacy_level=PrivacyLevel.PUBLIC,
        initial_status=InitialStatus.CANDIDATE,
        trust_tier=TrustTier.INFERRED,
        context_triggers=shared_trig,
    )
    # 7. Superseded predecessor in cap_a -> MUST NEVER fire
    n_old = _make_node(
        capsule_id="cap_a",
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:delta",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="greeting",
        title="Superseded V1",
        content="Old greeting.",
        privacy_level=PrivacyLevel.PUBLIC,
        context_triggers=shared_trig,
    )
    # 8. Context override node bound to ctx-special
    n_ovr = _make_node(
        capsule_id="cap_a",
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:delta",
        binding_scope=BindingScope.CONTEXT_OVERRIDE,
        slot_key="greeting",
        context_id="ctx-special",
        title="Special context override",
        content="One-off override greeting.",
        privacy_level=PrivacyLevel.PUBLIC,
        context_triggers=shared_trig,
    )

    for nd in (n_pub_a, n_pers_a, n_pub_b, n_frozen, n_cand, n_rej, n_old, n_ovr):
        kernel.retain(nd, source=WriteSource.HUMAN, human_confirmed=True)

    # Supersede n_old with n_new (without trigger) so n_old becomes effective_status='superseded'
    n_new = _make_node(
        capsule_id="cap_a",
        scope=SpaceScope.ENTITY_SANDBOX,
        entity_ref="org:delta",
        binding_scope=BindingScope.ENTITY_DEFAULT,
        slot_key="greeting",
        supersedes=n_old.id,
        title="Active V2 without trigger",
        content="New greeting.",
        privacy_level=PrivacyLevel.PUBLIC,
    )
    kernel.retain(n_new, source=WriteSource.HUMAN, human_confirmed=True)

    # Reject n_rej via state event
    store.append_state_event(
        StateEvent(
            event_id=generate_ulid(),
            event_type=StateEventType.REJECT,
            target_node_id=n_rej.id,
            actor="owner",
            created_at="2026-12-26T00:05:00Z",
            reason="Rejected in test",
        )
    )

    # Freeze cap_frozen in-place (D-2)
    store.save_capsule(
        CapsuleMetadata(
            capsule_id="cap_frozen",
            schema_version="2.1.2",
            rigor_profile=RigorProfile.BALANCED,
            capsule_status=CapsuleStatus.FROZEN,
            created_at="2026-12-26T00:00:00Z",
            frozen_at="2026-12-26T00:06:00Z",
        )
    )

    # 9. Genuine AES-256-GCM encrypted vault_secret node with trigger -> MUST NEVER fire!
    sec_node = _make_node(
        capsule_id="cap_a",
        title="Top secret vault_secret trigger node",
        content="Encrypted secret body that must never leak via trigger matcher.",
        privacy_level=PrivacyLevel.VAULT_SECRET,
        context_triggers=shared_trig,
    )
    crypto_session = key_mgr.unlock_with_keychain()
    try:
        kernel_sec.retain(
            sec_node,
            source=WriteSource.HUMAN,
            human_confirmed=True,
            caller=owner,  # type: ignore[arg-type]
            crypto_session=crypto_session,
        )
    finally:
        crypto_session.close()

    before_hashes = _snapshot_authoritative_hashes(cfg.vault_root)
    sim = TriggerMatcherSimulator(store)

    # A. Unauthenticated / forged caller rejected with CallerAuthError
    evt_base = TriggerEvent(now="2026-12-26T10:00:00Z", intents=("ping_all",))
    with pytest.raises(CallerAuthError):
        sim.evaluate(evt_base, caller=None)  # type: ignore[arg-type]

    class _ForgedCaller:
        profile = CallerProfile(
            profile_id="forged",
            allowed_capsules=frozenset({"*"}),
            max_privacy_level=PrivacyLevel.VAULT_SECRET,
            allow_write=True,
            allow_frozen_read=True,
            allow_secret_unlock=True,
            is_human=True,
        )
        _issuer_token = object()

    with pytest.raises(CallerAuthError):
        sim.evaluate(evt_base, caller=_ForgedCaller())  # type: ignore[arg-type]
    with pytest.raises(CallerAuthError):
        verify_vault_attachments(store, caller=None)  # type: ignore[arg-type]
    with pytest.raises(CallerAuthError):
        verify_vault_attachments(store, caller=_ForgedCaller())  # type: ignore[arg-type]

    # B. Scoped public-only caller (even requesting include_frozen=True) sees ONLY n_pub_a
    res_scoped = sim.evaluate(
        TriggerEvent(now="2026-12-26T10:00:00Z", intents=("ping_all",), include_frozen=True),
        caller=scoped_public,  # type: ignore[arg-type]
        record_fires=False,
    )
    assert {item.node_id for item in res_scoped.fired} == {n_pub_a.id}

    # C. Full-vault personal caller without allow_frozen_read (even with include_frozen=True):
    # sees n_pub_a, n_pers_a, n_pub_b; ZERO frozen, ZERO non-active, ZERO override, ZERO secret
    res_nofrozen = sim.evaluate(
        TriggerEvent(now="2026-12-26T10:00:00Z", intents=("ping_all",), include_frozen=True),
        caller=personal_nofrozen,  # type: ignore[arg-type]
        record_fires=False,
    )
    assert {item.node_id for item in res_nofrozen.fired} == {n_pub_a.id, n_pers_a.id, n_pub_b.id}

    # D. Owner with allow_frozen_read=True:
    # - include_frozen=False -> excludes n_frozen AND excludes vault_secret
    res_owner_active = sim.evaluate(
        TriggerEvent(now="2026-12-26T10:00:00Z", intents=("ping_all",), include_frozen=False),
        caller=owner,  # type: ignore[arg-type]
        record_fires=False,
    )
    assert {item.node_id for item in res_owner_active.fired} == {
        n_pub_a.id,
        n_pers_a.id,
        n_pub_b.id,
    }
    assert sec_node.id not in {item.node_id for item in res_owner_active.all_matches}

    # - include_frozen=True + context_id="ctx-special" -> includes n_frozen & n_ovr, STILL 0 secret & 0 non-active
    res_owner_frozen = sim.evaluate(
        TriggerEvent(
            now="2026-12-26T10:00:00Z",
            intents=("ping_all",),
            include_frozen=True,
            context_id="ctx-special",
        ),
        caller=owner,  # type: ignore[arg-type]
        record_fires=False,
    )
    assert {item.node_id for item in res_owner_frozen.fired} == {
        n_pub_a.id,
        n_pers_a.id,
        n_pub_b.id,
        n_frozen.id,
        n_ovr.id,
    }
    forbidden_ids = {n_cand.id, n_rej.id, n_old.id, sec_node.id}
    assert forbidden_ids.isdisjoint({item.node_id for item in res_owner_frozen.all_matches})

    # E. Zero disk mutation invariant (100% recursive authoritative SHA-256 unchanged & Doctor healthy)
    after_hashes = _snapshot_authoritative_hashes(cfg.vault_root)
    assert after_hashes == before_hashes
    assert run_health_check(cfg).healthy is True


# ---------------------------------------------------------------------------
# Test 4: AST hygiene, zero GUI/push/network/ML imports & CLI zero-cold-load
# ---------------------------------------------------------------------------


def test_jarvis_contracts_ast_hygiene_zero_push_dependencies_and_cli_zero_cold_load(
    tmp_path: Path,
) -> None:
    src_path = Path(__file__).resolve().parents[2] / "synapse_core/retrieval/trigger_matcher.py"
    src_text = src_path.read_text(encoding="utf-8")
    assert "fault_hook" not in src_text

    tree = ast.parse(src_text)
    forbidden_roots = {
        "subprocess",
        "socket",
        "http",
        "httpx",
        "requests",
        "aiohttp",
        "tkinter",
        "AppKit",
        "Foundation",
        "onnxruntime",
        "tokenizers",
        "numpy",
        "apsw",
        "sqlite_vec",
        "starlette",
        "uvicorn",
        "mcp",
    }
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            span = (node.end_lineno or node.lineno) - node.lineno + 1
            assert span <= 150, f"Function {node.name} exceeds 150 lines ({span})"
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_roots
                assert alias.name != "urllib.request"
        if isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in forbidden_roots
            assert node.module != "urllib.request"

    # CLI short commands (doctor / rebuild-index) remain zero-cold-load
    cfg, _store, _kernel = _init_vault(tmp_path, "vault_cli_probe")
    probe_code = (
        "import sys; "
        "from synapse_core.interfaces.cli import main; "
        f"rc1 = main(['doctor', '--vault', {str(cfg.vault_root)!r}]); "
        f"rc2 = main(['rebuild-index', '--vault', {str(cfg.vault_root)!r}]); "
        "loaded = [m for m in ('synapse_core.retrieval.trigger_matcher', 'onnxruntime', "
        "'tokenizers', 'apsw', 'sqlite_vec', 'starlette', 'uvicorn', 'mcp') if m in sys.modules]; "
        "assert rc1 == 0 and rc2 == 0, (rc1, rc2); "
        "assert not loaded, f'Unexpected cold-loaded modules: {loaded}'; "
        "print('ZERO_COLD_LOAD_OK')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        cwd=str(Path(__file__).resolve().parents[2]),
        capture_output=True,
        text=True,
        timeout=30.0,
        check=False,
    )
    assert proc.returncode == 0, f"CLI zero-cold-load check failed:\n{proc.stdout}\n{proc.stderr}"
    assert "ZERO_COLD_LOAD_OK" in proc.stdout
