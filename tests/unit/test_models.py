"""Unit tests for Task 1.2: Synapse-Core v2.1.2 core Pydantic v2 data models.

Reads synthetic fixtures from ``tests/fixtures/sample_nodes.json`` and runs
strict boundary/invariant/privacy/migration checks purely in memory without
touching the formal Memory-Vault directory.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, TypeAdapter, ValidationError

from synapse_core.kernel.models import (
    CURRENT_SCHEMA_VERSION,
    DEFAULT_SECRET_PUBLIC_ALIAS,
    BindingScope,
    CapsuleMetadata,
    CapsuleStatus,
    ContextTrigger,
    EdgeType,
    FeedbackEvent,
    FeedbackType,
    InitialStatus,
    MemoryEdge,
    MemoryNode,
    ModalityAttachment,
    ModalityType,
    PrivacyLevel,
    Provenance,
    RelationRef,
    RelationType,
    RigorProfile,
    SchemaMigrationError,
    SecretExposureError,
    SpaceScope,
    StateEvent,
    StateEventType,
    TrustTier,
    Zone,
    generate_ulid,
    is_opaque_capsule_id,
    migrate_node_payload,
)

FIXTURE_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "sample_nodes.json"
VALID_SHA256 = "0" * 64


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _base_node_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": "01JEXX90000000000000000001",
        "schema_version": "2.1.2",
        "capsule_id": "cap_alpha_01",
        "zone": "factual",
        "scope": "capsule",
        "entity_ref": None,
        "title": "Synthetic factual record",
        "content": "Structured baseline memory body.",
        "binding_scope": "standalone",
        "slot_key": None,
        "context_id": None,
        "initial_status": "active",
        "supersedes": None,
        "reverted_from": None,
        "relations": [],
        "trust_tier": "observed",
        "provenance": None,
        "created_at": "2026-12-11T10:00:00Z",
        "privacy_level": "personal",
        "public_alias": None,
        "modalities": [],
        "context_triggers": [],
    }
    payload.update(overrides)
    return payload


# ---------------------------------------------------------------------------
# 1. Fixture loading, defaults, round-trip serialization, unknown extension fields
# ---------------------------------------------------------------------------


def test_fixture_models_validate_and_round_trip() -> None:
    data = _load_fixture()
    assert data["dataset_version"] == "1.0.0"
    assert data["schema_version"] == CURRENT_SCHEMA_VERSION
    assert data["random_seed"] == 20261211

    capsules = [CapsuleMetadata.model_validate(c) for c in data["capsules"]]
    assert len(capsules) == 3
    assert capsules[0].rigor_profile == RigorProfile.STRICT
    assert capsules[2].capsule_status == CapsuleStatus.FROZEN
    assert capsules[2].frozen_at is not None

    nodes = [MemoryNode.model_validate(n) for n in data["nodes"]]
    assert len(nodes) == 8

    # Zone-based immune defaults (§2.2): factual/preference/summary/procedural -> True; episodic -> False
    assert nodes[0].zone == Zone.PREFERENCE and nodes[0].immune is True
    assert nodes[1].zone == Zone.PROCEDURAL and nodes[1].immune is True
    assert nodes[2].zone == Zone.SUMMARY and nodes[2].immune is True
    assert nodes[3].zone == Zone.FACTUAL and nodes[3].immune is True
    assert nodes[7].zone == Zone.EPISODIC and nodes[7].immune is False

    # Unknown extension field preserved on MemoryNode (§3.1)
    summary_node = nodes[2]
    assert summary_node.model_extra == {"x_future_extension_field": "preserve-me-v212"}
    dumped = summary_node.model_dump(mode="json")
    assert dumped["x_future_extension_field"] == "preserve-me-v212"
    assert dumped["created_at"] == "2026-12-11T08:15:00.250000Z"

    # Full JSON round-trip for non-secret nodes
    rehydrated = MemoryNode.model_validate_json(summary_node.model_dump_json())
    assert rehydrated == summary_node
    assert rehydrated.model_extra == {"x_future_extension_field": "preserve-me-v212"}

    # Strong edges, state events, feedback events
    edges = [MemoryEdge.model_validate(e) for e in data["edges"]]
    assert len(edges) == 2
    assert edges[1].edge_type == EdgeType.SUPERSEDED_BY and edges[1].derived is True

    state_events = [StateEvent.model_validate(e) for e in data["state_events"]]
    assert len(state_events) == 2
    assert state_events[0].event_type == StateEventType.APPROVE
    assert state_events[1].event_type == StateEventType.RESOLVE_CONFLICT

    feedback_events = [FeedbackEvent.model_validate(e) for e in data["feedback_events"]]
    assert len(feedback_events) == 2
    assert feedback_events[0].feedback_type == FeedbackType.ADOPT
    assert feedback_events[1].feedback_type == FeedbackType.WRONG


def test_zone_immune_defaults_and_explicit_override() -> None:
    for zone_name, expected_immune in [
        ("working", False),
        ("episodic", False),
        ("factual", True),
        ("preference", True),
        ("summary", True),
        ("procedural", True),
    ]:
        node = MemoryNode.model_validate(_base_node_payload(zone=zone_name))
        assert node.immune is expected_immune

    # Explicit boolean override works; explicit None or non-bool rejected
    explicit_false = MemoryNode.model_validate(_base_node_payload(zone="factual", immune=False))
    assert explicit_false.immune is False

    for bad_immune in [None, 1, 0, "true", "false"]:
        with pytest.raises(ValidationError):
            MemoryNode.model_validate(_base_node_payload(zone="factual", immune=bad_immune))


# ---------------------------------------------------------------------------
# 2. Required fields, strict non-coercion, empty strings, invalid enums
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "missing_field",
    ["id", "capsule_id", "zone", "scope", "title", "content", "created_at"],
)
def test_missing_required_fields_rejected(missing_field: str) -> None:
    payload = _base_node_payload()
    del payload[missing_field]
    with pytest.raises(ValidationError):
        MemoryNode.model_validate(payload)


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [
        ("id", ""),
        ("id", "   "),
        ("id", "not-a-ulid"),
        ("id", "81JEXX90000000000000000001"),  # ULID overflow first char > 7
        ("id", "01JEXX9000000000000000000I"),  # Crockford excludes I/L/O/U
        ("id", 123456),
        ("schema_version", ""),
        ("schema_version", "2.1"),
        ("schema_version", "1.0.0"),
        ("schema_version", "3.0.0"),
        ("schema_version", 2.1),
        ("capsule_id", ""),
        ("capsule_id", "   "),
        ("capsule_id", "../escape"),
        ("capsule_id", "Cap Upper"),
        ("zone", "unknown_zone"),
        ("zone", "FACTUAL"),
        ("zone", 1),
        ("scope", "global"),
        ("binding_scope", "custom_slot"),
        ("initial_status", "superseded"),
        ("initial_status", "archived"),
        ("initial_status", "rejected"),
        ("trust_tier", "gold"),
        ("privacy_level", "top_secret"),
        ("title", ""),
        ("title", "   \t\n  "),
        ("title", 42),
        ("content", ""),
        ("content", "   "),
        ("public_alias", ""),
        ("public_alias", "   "),
    ],
)
def test_invalid_field_values_and_no_lax_coercion(field_name: str, bad_value: Any) -> None:
    with pytest.raises(ValidationError):
        MemoryNode.model_validate(_base_node_payload(**{field_name: bad_value}))


def test_generate_ulid_is_valid_and_unique() -> None:
    u1 = generate_ulid()
    u2 = generate_ulid()
    assert u1 != u2
    node = MemoryNode.model_validate(_base_node_payload(id=u1))
    assert node.id == u1


# ---------------------------------------------------------------------------
# 3. Strict UTC ISO-8601 ('Z') timestamp contract
# ---------------------------------------------------------------------------


def test_utc_timestamp_strict_acceptance_and_rejection() -> None:
    # Valid Z strings and UTC-aware datetime
    n1 = MemoryNode.model_validate(_base_node_payload(created_at="2026-12-11T15:30:00Z"))
    assert n1.created_at.tzinfo == timezone.utc
    assert n1.model_dump(mode="json")["created_at"] == "2026-12-11T15:30:00Z"

    utc_dt = datetime(2026, 12, 11, 15, 30, 5, tzinfo=timezone.utc)
    n2 = MemoryNode.model_validate(_base_node_payload(created_at=utc_dt))
    assert n2.model_dump(mode="json")["created_at"] == "2026-12-11T15:30:05Z"

    # Reject non-UTC, naive, non-Z +00:00, date-only, impossible calendar date, numeric epoch
    invalid_timestamps: list[Any] = [
        "2026-12-11",
        "2026-12-11T15:30:00",
        "2026-12-11T23:30:00+08:00",
        "2026-12-11T10:30:00-05:00",
        "2026-12-11T15:30:00+00:00",
        "2026-02-30T00:00:00Z",
        datetime(2026, 12, 11, 15, 30, 0),  # naive
        datetime(2026, 12, 11, 23, 30, 0, tzinfo=timezone(timedelta(hours=8))),
        1796999999,
        1796999999.5,
        "",
    ]
    for bad_ts in invalid_timestamps:
        with pytest.raises(ValidationError):
            MemoryNode.model_validate(_base_node_payload(created_at=bad_ts))


# ---------------------------------------------------------------------------
# 4. Table A & Table B single-row cross-field invariants (§2.4)
# ---------------------------------------------------------------------------


def test_table_a_core_self_invariants() -> None:
    # Valid active verified Core Self with entity_default
    ok = MemoryNode.model_validate(
        _base_node_payload(
            scope="core_self",
            capsule_id="core_self",
            entity_ref=None,
            binding_scope="entity_default",
            slot_key="pref.format",
            initial_status="active",
            trust_tier="verified",
        )
    )
    assert ok.scope == SpaceScope.CORE_SELF

    # Valid candidate inferred Core Self
    cand = MemoryNode.model_validate(
        _base_node_payload(
            scope="core_self",
            capsule_id="core_self",
            entity_ref=None,
            binding_scope="standalone",
            initial_status="candidate",
            trust_tier="inferred",
        )
    )
    assert cand.initial_status == InitialStatus.CANDIDATE

    # Reject core_self with wrong capsule_id
    with pytest.raises(ValidationError, match="capsule_id == 'core_self'"):
        MemoryNode.model_validate(
            _base_node_payload(
                scope="core_self",
                capsule_id="cap_other",
                initial_status="active",
                trust_tier="verified",
            )
        )

    # Reject core_self with entity_ref
    with pytest.raises(ValidationError, match="entity_ref to be None"):
        MemoryNode.model_validate(
            _base_node_payload(
                scope="core_self",
                capsule_id="core_self",
                entity_ref="person:alice",
                initial_status="active",
                trust_tier="verified",
            )
        )

    # Reject core_self with context_override
    with pytest.raises(ValidationError, match="context_override"):
        MemoryNode.model_validate(
            _base_node_payload(
                scope="core_self",
                capsule_id="core_self",
                binding_scope="context_override",
                slot_key="pref.format",
                context_id="ctx_1",
                initial_status="active",
                trust_tier="verified",
            )
        )

    # Reject core_self active with observed or inferred
    for bad_tier in ("observed", "inferred"):
        with pytest.raises(ValidationError, match="trust_tier='verified'"):
            MemoryNode.model_validate(
                _base_node_payload(
                    scope="core_self",
                    capsule_id="core_self",
                    initial_status="active",
                    trust_tier=bad_tier,
                )
            )


def test_table_a_capsule_and_entity_sandbox_invariants() -> None:
    # scope=capsule cannot use capsule_id='core_self' or set entity_ref
    with pytest.raises(ValidationError, match="capsule_id != 'core_self'"):
        MemoryNode.model_validate(_base_node_payload(scope="capsule", capsule_id="core_self"))

    with pytest.raises(ValidationError, match="entity_ref to be None"):
        MemoryNode.model_validate(
            _base_node_payload(scope="capsule", capsule_id="cap_a", entity_ref="org:acme")
        )

    # scope=entity_sandbox requires capsule_id != 'core_self' and valid '<type>:<slug>'
    with pytest.raises(ValidationError, match="capsule_id != 'core_self'"):
        MemoryNode.model_validate(
            _base_node_payload(
                scope="entity_sandbox", capsule_id="core_self", entity_ref="org:acme"
            )
        )

    with pytest.raises(ValidationError, match="non-null entity_ref"):
        MemoryNode.model_validate(
            _base_node_payload(scope="entity_sandbox", capsule_id="cap_a", entity_ref=None)
        )

    for bad_ref in [
        "",
        "   ",
        "acme",
        ":acme",
        "org:",
        "Org:acme",
        "org:a:b",
        "org:../escape",
        "org:with space",
    ]:
        with pytest.raises(ValidationError):
            MemoryNode.model_validate(
                _base_node_payload(scope="entity_sandbox", capsule_id="cap_a", entity_ref=bad_ref)
            )


def test_table_a_slot_binding_and_global_candidate_verified_forbidden() -> None:
    # standalone forbids slot_key and context_id
    with pytest.raises(ValidationError):
        MemoryNode.model_validate(_base_node_payload(binding_scope="standalone", slot_key="k"))
    with pytest.raises(ValidationError):
        MemoryNode.model_validate(_base_node_payload(binding_scope="standalone", context_id="c"))

    # entity_default requires slot_key, forbids context_id
    with pytest.raises(ValidationError):
        MemoryNode.model_validate(_base_node_payload(binding_scope="entity_default", slot_key=None))
    with pytest.raises(ValidationError):
        MemoryNode.model_validate(
            _base_node_payload(binding_scope="entity_default", slot_key="k", context_id="c")
        )

    # context_override requires both slot_key and context_id
    with pytest.raises(ValidationError):
        MemoryNode.model_validate(
            _base_node_payload(binding_scope="context_override", slot_key="k", context_id=None)
        )
    with pytest.raises(ValidationError):
        MemoryNode.model_validate(
            _base_node_payload(binding_scope="context_override", slot_key=None, context_id="c")
        )

    # Global forbidden (candidate, verified)
    with pytest.raises(ValidationError, match="candidate.*verified"):
        MemoryNode.model_validate(
            _base_node_payload(initial_status="candidate", trust_tier="verified")
        )

    # Post-construction direct mutation blocked (frozen=True) and model_copy re-validates
    cand = MemoryNode.model_validate(
        _base_node_payload(initial_status="candidate", trust_tier="inferred")
    )
    with pytest.raises(ValidationError, match="frozen"):
        cand.trust_tier = TrustTier.VERIFIED  # type: ignore[misc]
    with pytest.raises(ValidationError, match="candidate.*verified"):
        cand.model_copy(update={"trust_tier": TrustTier.VERIFIED})


# ---------------------------------------------------------------------------
# 5. Version chain, RelationRef, MemoryEdge, StateEvent, FeedbackEvent, CapsuleMetadata
# ---------------------------------------------------------------------------


def test_version_chain_and_relation_edge_invariants() -> None:
    node_id = "01JEXX90000000000000000010"
    pred_id = "01JEXX90000000000000000009"

    # Self-supersede rejected
    with pytest.raises(ValidationError, match="supersedes cannot reference self.id"):
        MemoryNode.model_validate(_base_node_payload(id=node_id, supersedes=node_id))

    # reverted_from without supersedes rejected
    with pytest.raises(ValidationError, match="reverted_from requires supersedes"):
        MemoryNode.model_validate(_base_node_payload(id=node_id, reverted_from=pred_id))

    # reverted_from == self.id or reverted_from == supersedes rejected
    with pytest.raises(ValidationError, match="reverted_from cannot reference self.id"):
        MemoryNode.model_validate(
            _base_node_payload(id=node_id, supersedes=pred_id, reverted_from=node_id)
        )
    with pytest.raises(ValidationError, match="reverted_from must differ from supersedes"):
        MemoryNode.model_validate(
            _base_node_payload(id=node_id, supersedes=pred_id, reverted_from=pred_id)
        )

    # RelationRef forbids SUPERSEDED_BY and invalid weights; self-loop relation rejected
    with pytest.raises(ValidationError):
        RelationRef.model_validate({"type": "SUPERSEDED_BY", "target_id": pred_id, "weight": 1.0})
    for bad_w in [0.0, -0.5, 1.5, float("nan"), float("inf"), True, "0.5"]:
        with pytest.raises(ValidationError):
            RelationRef.model_validate({"type": "CAUSED_BY", "target_id": pred_id, "weight": bad_w})

    with pytest.raises(ValidationError, match="self-loop"):
        MemoryNode.model_validate(
            _base_node_payload(
                id=node_id,
                relations=[{"type": "BELONGS_TO", "target_id": node_id, "weight": 1.0}],
            )
        )

    # MemoryEdge rejects self-loop and non-derived SUPERSEDED_BY
    with pytest.raises(ValidationError, match="self-loop"):
        MemoryEdge(source_id=node_id, target_id=node_id, edge_type=EdgeType.CAUSED_BY)

    with pytest.raises(ValidationError, match="derived=True"):
        MemoryEdge(
            source_id=pred_id,
            target_id=node_id,
            edge_type=EdgeType.SUPERSEDED_BY,
            derived=False,
        )


def test_state_event_feedback_capsule_provenance_trigger_constraints() -> None:
    eid = "01JEXX91000000000000000001"
    nid = "01JEXX91000000000000000002"
    cid = "01JEXX91000000000000000003"

    # StateEvent: expected_predecessor_id == target_node_id rejected
    with pytest.raises(ValidationError):
        StateEvent(
            event_id=eid,
            event_type=StateEventType.APPROVE,
            target_node_id=nid,
            actor="human:owner",
            created_at="2026-12-11T10:00:00Z",
            expected_predecessor_id=nid,
        )

    # RESOLVE_CONFLICT requires non-empty resolved_conflict_event_ids & reason
    with pytest.raises(ValidationError, match="conflicted event_id"):
        StateEvent(
            event_id=eid,
            event_type=StateEventType.RESOLVE_CONFLICT,
            target_node_id=nid,
            actor="human:owner",
            created_at="2026-12-11T10:00:00Z",
            resolved_conflict_event_ids=[],
            reason="manual pick",
        )
    with pytest.raises(ValidationError, match="reason"):
        StateEvent(
            event_id=eid,
            event_type=StateEventType.RESOLVE_CONFLICT,
            target_node_id=nid,
            actor="human:owner",
            created_at="2026-12-11T10:00:00Z",
            resolved_conflict_event_ids=[cid],
            reason=None,
        )
    # Non-RESOLVE_CONFLICT cannot carry resolved_conflict_event_ids
    with pytest.raises(ValidationError, match="only allowed for RESOLVE_CONFLICT"):
        StateEvent(
            event_id=eid,
            event_type=StateEventType.APPROVE,
            target_node_id=nid,
            actor="human:owner",
            created_at="2026-12-11T10:00:00Z",
            resolved_conflict_event_ids=[cid],
        )
    # Invalid prev_event_hash rejected
    with pytest.raises(ValidationError):
        StateEvent(
            event_id=eid,
            event_type=StateEventType.ARCHIVE,
            target_node_id=nid,
            actor="human:owner",
            created_at="2026-12-11T10:00:00Z",
            prev_event_hash="not-a-sha256",
        )

    # CapsuleMetadata constraints
    with pytest.raises(ValidationError, match="reserved"):
        CapsuleMetadata(
            capsule_id="core_self",
            rigor_profile=RigorProfile.STRICT,
            created_at="2026-12-11T10:00:00Z",
        )
    with pytest.raises(ValidationError, match="frozen_at is required"):
        CapsuleMetadata(
            capsule_id="cap_test_01",
            rigor_profile=RigorProfile.BALANCED,
            capsule_status=CapsuleStatus.FROZEN,
            frozen_at=None,
            created_at="2026-12-11T10:00:00Z",
        )
    with pytest.raises(ValidationError, match="frozen_at must be None"):
        CapsuleMetadata(
            capsule_id="cap_test_01",
            rigor_profile=RigorProfile.BALANCED,
            capsule_status=CapsuleStatus.ACTIVE,
            frozen_at="2026-12-11T11:00:00Z",
            created_at="2026-12-11T10:00:00Z",
        )

    # ContextTrigger constraints
    with pytest.raises(ValidationError, match="at least one intent or keyword"):
        ContextTrigger(intents=[], keywords=[])
    with pytest.raises(ValidationError, match="HH:MM"):
        ContextTrigger(keywords=["alpha"], quiet_hours=("25:00", "07:00"))
    with pytest.raises(ValidationError, match="must differ"):
        ContextTrigger(keywords=["alpha"], quiet_hours=("22:00", "22:00"))
    with pytest.raises(ValidationError):
        ContextTrigger(keywords=["alpha"], priority="10")  # no string->int coercion

    # Provenance & ModalityAttachment strict checks
    with pytest.raises(ValidationError):
        Provenance(
            source_type="file",
            source_id="src_1",
            content_hash="UPPERCASE" + "a" * 55,
            captured_at="2026-12-11T10:00:00Z",
        )
    with pytest.raises(ValidationError):
        ModalityAttachment(
            modality=ModalityType.IMAGE,
            uri="assets/img.png",
            mime_type="invalid_mime",
            sha256=VALID_SHA256,
        )


# ---------------------------------------------------------------------------
# 6. P-01 Minimal-Exposure vault_secret privacy & anti-leakage safeguards
# ---------------------------------------------------------------------------


def test_vault_secret_redacts_default_dumps_repr_str_and_respects_opaque_capsule() -> None:
    data = _load_fixture()
    opaque_secret = MemoryNode.model_validate(data["nodes"][6])
    semantic_secret = MemoryNode.model_validate(data["nodes"][7])

    assert opaque_secret.privacy_level == PrivacyLevel.VAULT_SECRET
    assert opaque_secret.public_alias == DEFAULT_SECRET_PUBLIC_ALIAS
    assert is_opaque_capsule_id(opaque_secret.capsule_id) is True
    assert is_opaque_capsule_id(semantic_secret.capsule_id) is False

    # 1. Default model_dump() / model_dump_json() expose ONLY P-01 closed whitelist
    dumped_opaque = opaque_secret.model_dump()
    assert set(dumped_opaque.keys()) == {
        "id",
        "schema_version",
        "privacy_level",
        "public_alias",
        "capsule_id",
    }
    assert dumped_opaque["capsule_id"] == "cap_9f3a1c02b8e4"
    assert dumped_opaque["public_alias"] == DEFAULT_SECRET_PUBLIC_ALIAS

    # Semantic capsule_id MUST NOT appear in redacted plaintext envelope (P-01)
    dumped_semantic = semantic_secret.model_dump()
    assert set(dumped_semantic.keys()) == {
        "id",
        "schema_version",
        "privacy_level",
        "public_alias",
    }
    assert "capsule_id" not in dumped_semantic
    assert dumped_semantic["public_alias"] == "User-Declared-Public-Label"

    # 2. Zero leakage across default JSON, repr(), and str()
    for rendered in [
        opaque_secret.model_dump_json(),
        repr(opaque_secret),
        str(opaque_secret),
    ]:
        assert "SYNTHETIC_SECRET_TITLE_DO_NOT_LEAK" not in rendered
        assert "SYNTHETIC_SECRET_BODY_TOKEN_99999" not in rendered
        assert "SYNTHETIC_SECRET_EXTRA_DO_NOT_LEAK" not in rendered
        assert "factual" not in rendered
        assert "2026-12-11T08:35:00Z" not in rendered

    for rendered in [
        semantic_secret.model_dump_json(),
        repr(semantic_secret),
        str(semantic_secret),
    ]:
        assert "cap_semantic_name" not in rendered
        assert "SEMANTIC_CAPSULE_SECRET_TITLE" not in rendered
        assert "SEMANTIC_CAPSULE_SECRET_CONTENT" not in rendered
        assert "episodic" not in rendered

    # 3. Explicit plaintext export guard
    with pytest.raises(SecretExposureError):
        opaque_secret.export_secret_payload()

    full_payload = opaque_secret.export_secret_payload(allow_secret_plaintext=True)
    assert full_payload["title"] == "SYNTHETIC_SECRET_TITLE_DO_NOT_LEAK"
    assert full_payload["x_secret_extra"] == "SYNTHETIC_SECRET_EXTRA_DO_NOT_LEAK"
    reconstructed = MemoryNode.model_validate(full_payload)
    assert reconstructed == opaque_secret

    # 4. Unencrypted attachment on vault_secret must be rejected (§4.2 P-01)
    with pytest.raises(ValidationError, match="encrypted=True"):
        MemoryNode.model_validate(
            _base_node_payload(
                privacy_level="vault_secret",
                modalities=[
                    {
                        "modality": "document",
                        "uri": "vault/plain.pdf",
                        "mime_type": "application/pdf",
                        "sha256": VALID_SHA256,
                        "encrypted": False,
                    }
                ],
            )
        )


# ---------------------------------------------------------------------------
# 7. Forward schema_version migration chain & unknown extension preservation
# ---------------------------------------------------------------------------


def test_schema_version_forward_migration_preserves_unknown_extras() -> None:
    data = _load_fixture()
    legacy_raw = data["legacy_v210_node"]

    migrated_node = MemoryNode.from_raw_dict(legacy_raw)
    assert migrated_node.schema_version == CURRENT_SCHEMA_VERSION
    assert migrated_node.initial_status == InitialStatus.CANDIDATE
    assert migrated_node.zone == Zone.WORKING
    assert migrated_node.immune is False
    assert migrated_node.model_extra == {"legacy_custom_meta": {"origin": "v210_fixture"}}

    # 2.1.1 -> 2.1.2 migration
    v211_raw = _base_node_payload(schema_version="2.1.1", x_v211_ext=123)
    node_211 = MemoryNode.from_raw_dict(v211_raw)
    assert node_211.schema_version == "2.1.2"
    assert node_211.model_extra == {"x_v211_ext": 123}

    # Tolerant future 2.1.x pass-through
    v213_raw = _base_node_payload(schema_version="2.1.3", x_future="ok")
    node_213 = MemoryNode.from_raw_dict(v213_raw)
    assert node_213.schema_version == "2.1.3"
    assert node_213.model_extra == {"x_future": "ok"}

    # Unsupported major/minor or malformed payloads raise SchemaMigrationError
    for bad in [
        "not-a-dict",
        {},
        {"schema_version": "bad"},
        {"schema_version": "1.0.0"},
        {"schema_version": "3.0.0"},
    ]:
        with pytest.raises(SchemaMigrationError):
            migrate_node_payload(bad)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 8. Adversarial audit regressions (Task 1.2 independent self-review)
# ---------------------------------------------------------------------------


def test_trailing_newline_injection_rejected_across_all_regex_fields() -> None:
    for field_name, bad_val, extra in [
        ("id", "01JEXX90000000000000000001\n", {}),
        ("capsule_id", "cap_alpha\n", {}),
        ("schema_version", "2.1.2\n", {}),
        ("entity_ref", "org:acme\n", {"scope": "entity_sandbox"}),
        ("created_at", "2026-12-11T10:00:00Z\n", {}),
    ]:
        with pytest.raises(ValidationError):
            MemoryNode.model_validate(_base_node_payload(**extra, **{field_name: bad_val}))

    with pytest.raises(ValidationError):
        ContextTrigger(keywords=["ok"], quiet_hours=("22:00\n", "07:00"))

    with pytest.raises(ValidationError):
        ModalityAttachment(
            modality=ModalityType.IMAGE,
            uri="assets/a.png",
            mime_type="image/png\n",
            sha256=VALID_SHA256,
        )

    with pytest.raises(ValidationError):
        ModalityAttachment(
            modality=ModalityType.IMAGE,
            uri="assets/a.png",
            mime_type="image/png",
            sha256=VALID_SHA256 + "\n",
        )

    assert is_opaque_capsule_id("cap_9f3a1c02b8e4\n") is False


def test_leading_zero_semver_and_null_bytes_rejected() -> None:
    with pytest.raises(ValidationError):
        MemoryNode.model_validate(_base_node_payload(schema_version="02.01.02"))

    with pytest.raises(SchemaMigrationError):
        migrate_node_payload(_base_node_payload(schema_version="02.01.02"))

    with pytest.raises(ValidationError):
        MemoryNode.model_validate(_base_node_payload(title="ok\x00hidden"))

    with pytest.raises(ValidationError):
        MemoryNode.model_validate(_base_node_payload(content="body\x00null"))

    with pytest.raises(ValidationError):
        Provenance(
            source_type="file",
            source_id="src_1",
            locator="line\x001",
            captured_at="2026-12-11T10:00:00Z",
        )

    with pytest.raises(ValidationError):
        MemoryNode.model_validate(
            _base_node_payload(binding_scope="entity_default", slot_key="bad\x7fkey")
        )


def test_immutability_and_immutable_containers_block_indirect_mutation() -> None:
    target_other = "01JEXX90000000000000000002"
    raw = _base_node_payload(
        relations=[{"type": "CAUSED_BY", "target_id": target_other, "weight": 0.9}],
        context_triggers=[{"intents": ["open"], "keywords": ["alpha"]}],
        x_nested={"k": [1, 2]},
    )
    node = MemoryNode.model_validate(raw)

    # All container fields must be immutable tuples (no .append / .clear)
    assert isinstance(node.relations, tuple)
    assert isinstance(node.modalities, tuple)
    assert isinstance(node.context_triggers, tuple)
    assert isinstance(node.context_triggers[0].intents, tuple)
    assert isinstance(node.context_triggers[0].keywords, tuple)
    assert not hasattr(node.relations, "append")
    assert not hasattr(node.context_triggers[0].keywords, "clear")

    # Direct assignment on parent, nested child, and extra attr blocked (frozen=True)
    with pytest.raises(ValidationError):
        node.title = "mutated"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        node.relations[0].target_id = node.id  # type: ignore[misc]
    with pytest.raises(ValidationError):
        node.x_nested = {"k": [999]}  # type: ignore[misc]

    # Caller input aliasing must not mutate constructed node's model_extra
    raw["x_nested"]["k"].append(999)
    assert node.model_extra == {"x_nested": {"k": (1, 2)}}
    assert node.model_dump()["x_nested"] == {"k": [1, 2]}

    # model_copy(update=...) must re-validate invariants
    with pytest.raises(ValidationError, match="candidate.*verified"):
        node.model_copy(update={"initial_status": InitialStatus.CANDIDATE, "trust_tier": TrustTier.VERIFIED})
    with pytest.raises(ValidationError, match="supersedes cannot reference self.id"):
        node.model_copy(update={"supersedes": node.id})

    # StateEvent container is immutable tuple & frozen
    evt = StateEvent(
        event_id="01JEXX10000000000000000001",
        event_type=StateEventType.APPROVE,
        target_node_id=node.id,
        actor="human:owner",
        created_at="2026-12-11T10:00:00Z",
    )
    assert isinstance(evt.resolved_conflict_event_ids, tuple)
    assert not hasattr(evt.resolved_conflict_event_ids, "append")
    with pytest.raises(ValidationError):
        evt.actor = "attacker"  # type: ignore[misc]

    # Sequence fields must reject string/dict coercion into tuples
    with pytest.raises(ValidationError):
        ContextTrigger(keywords="hello")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        ContextTrigger(keywords={"a": 1})  # type: ignore[arg-type]


def test_vault_secret_no_leak_in_nested_models_typeadapter_dict_validation_error_and_copy() -> None:
    secret_tokens = [
        "SUPER_SECRET_PIN_987654",
        "SUPER_SECRET_PASSWORD_XYZ",
        "EXTRA_SECRET_TOKEN_777",
        "cap_secret_salary_bank",
        "SECRET_SLOT_LEADING_SPACE",
        "SECRET_EMAIL_MSG_ID",
    ]
    sec = MemoryNode.model_validate(
        _base_node_payload(
            capsule_id="cap_secret_salary_bank",
            privacy_level="vault_secret",
            title="SUPER_SECRET_PIN_987654",
            content="SUPER_SECRET_PASSWORD_XYZ",
            modalities=[
                {
                    "modality": "binary",
                    "uri": "vault/blob.enc",
                    "mime_type": "application/octet-stream",
                    "sha256": VALID_SHA256,
                    "encrypted": True,
                }
            ],
            x_extra_secret="EXTRA_SECRET_TOKEN_777",
        )
    )

    # Nested modality attachment is frozen (cannot flip encrypted=False)
    with pytest.raises(ValidationError):
        sec.modalities[0].encrypted = False  # type: ignore[misc]

    # Nested Pydantic response model & TypeAdapter MUST redact vault_secret via @model_serializer
    class ResponseEnvelope(BaseModel):
        nodes: list[MemoryNode]

    envelope = ResponseEnvelope(nodes=[sec])
    nested_outputs = [
        envelope.model_dump_json(),
        str(envelope.model_dump()),
        TypeAdapter(list[MemoryNode]).dump_json([sec]).decode("utf-8"),
        str(TypeAdapter(list[MemoryNode]).dump_python([sec])),
        str(dict(sec)),
    ]
    for rendered in nested_outputs:
        for tok in secret_tokens:
            assert tok not in rendered

    assert set(dict(sec).keys()) == {"id", "schema_version", "privacy_level", "public_alias"}

    # Downgrading vault_secret via model_copy must be blocked
    with pytest.raises(SecretExposureError):
        sec.model_copy(update={"privacy_level": PrivacyLevel.PUBLIC})

    # ValidationError on vault_secret inputs MUST NOT leak secrets in str(), repr(), errors(), or json()
    bad_secret_cases = [
        _base_node_payload(
            privacy_level="vault_secret",
            capsule_id="cap_secret_salary_bank",
            title="SUPER_SECRET_PIN_987654",
            content="SUPER_SECRET_PASSWORD_XYZ",
            binding_scope="entity_default",
            slot_key=" SECRET_SLOT_LEADING_SPACE ",
        ),
        _base_node_payload(
            privacy_level="vault_secret",
            capsule_id="cap_secret_salary_bank",
            title="SUPER_SECRET_PIN_987654",
            content="SUPER_SECRET_PASSWORD_XYZ",
            initial_status="candidate",
            trust_tier="verified",
        ),
        _base_node_payload(
            privacy_level="vault_secret",
            capsule_id="cap_secret_salary_bank",
            title="SUPER_SECRET_PIN_987654",
            content="SUPER_SECRET_PASSWORD_XYZ",
            provenance={
                "source_type": "email",
                "source_id": "SECRET_EMAIL_MSG_ID",
                "captured_at": "2026-12-11T10:00:00+08:00",
            },
        ),
    ]
    for bad_payload in bad_secret_cases:
        with pytest.raises(ValidationError) as exc_info:
            MemoryNode.model_validate(bad_payload)
        err_surfaces = [
            str(exc_info.value),
            repr(exc_info.value),
            str(exc_info.value.errors()),
            exc_info.value.json(),
        ]
        for surface in err_surfaces:
            for tok in secret_tokens:
                assert tok not in surface

    # Also verify model_validate_json, __init__, include={'title'}, and upgrade-to-secret error redaction
    bad_json = json.dumps(bad_secret_cases[0])
    with pytest.raises(ValidationError) as exc_info_json:
        MemoryNode.model_validate_json(bad_json)
    for surface in [str(exc_info_json.value), exc_info_json.value.json()]:
        for tok in secret_tokens:
            assert tok not in surface

    with pytest.raises(ValidationError) as exc_info_init:
        MemoryNode(**bad_secret_cases[0])
    for surface in [str(exc_info_init.value), exc_info_init.value.json()]:
        for tok in secret_tokens:
            assert tok not in surface

    assert "SUPER_SECRET_PIN_987654" not in str(sec.model_dump(include={"title", "content"}))
    assert "SUPER_SECRET_PIN_987654" not in sec.model_dump_json(include={"title", "content"})

    # Upgrading personal node with unencrypted modality to vault_secret must fail AND redact secrets
    personal_with_plain = MemoryNode.model_validate(
        _base_node_payload(
            privacy_level="personal",
            title="SUPER_SECRET_PIN_987654",
            modalities=[
                {
                    "modality": "document",
                    "uri": "assets/plain.pdf",
                    "mime_type": "application/pdf",
                    "sha256": VALID_SHA256,
                    "encrypted": False,
                }
            ],
        )
    )
    with pytest.raises(ValidationError, match="encrypted=True") as exc_info_upgrade:
        personal_with_plain.model_copy(update={"privacy_level": PrivacyLevel.VAULT_SECRET})
    assert "SUPER_SECRET_PIN_987654" not in exc_info_upgrade.value.json()


def test_migration_conflicting_legacy_status_and_deepcopy_isolation() -> None:
    # Conflicting status + initial_status in 2.1.0 must fail explicitly
    with pytest.raises(SchemaMigrationError, match="conflicting"):
        migrate_node_payload(
            _base_node_payload(schema_version="2.1.0", initial_status="active", status="candidate")
        )

    # Identical redundant legacy status is cleaned cleanly without leftover extra
    cleaned = migrate_node_payload(
        _base_node_payload(schema_version="2.1.0", initial_status="active", status="active")
    )
    assert "status" not in cleaned
    assert cleaned["initial_status"] == "active"
    assert cleaned["schema_version"] == CURRENT_SCHEMA_VERSION

    # Deep copy isolation: mutating migrated nested extra does not mutate caller's raw dict
    orig = _base_node_payload(schema_version="2.1.1", nested_ext={"k": [1, 2]})
    migrated = migrate_node_payload(orig)
    migrated["nested_ext"]["k"].append(999)
    assert orig["nested_ext"]["k"] == [1, 2]


def test_duplicate_relations_capsule_frozen_time_and_cross_enum_rejected() -> None:
    other = "01JEXX90000000000000000002"
    with pytest.raises(ValidationError, match="duplicate"):
        MemoryNode.model_validate(
            _base_node_payload(
                relations=[
                    {"type": "DERIVED_FROM", "target_id": other, "weight": 0.5},
                    {"type": "DERIVED_FROM", "target_id": other, "weight": 0.9},
                ]
            )
        )

    # Different edge types to the same target_id remain valid
    ok_multi = MemoryNode.model_validate(
        _base_node_payload(
            relations=[
                {"type": "DERIVED_FROM", "target_id": other, "weight": 0.5},
                {"type": "CAUSED_BY", "target_id": other, "weight": 0.9},
            ]
        )
    )
    assert len(ok_multi.relations) == 2

    # CapsuleMetadata frozen_at < created_at must be rejected
    with pytest.raises(ValidationError, match="frozen_at"):
        CapsuleMetadata(
            capsule_id="cap_time_01",
            rigor_profile=RigorProfile.STRICT,
            capsule_status=CapsuleStatus.FROZEN,
            created_at="2026-12-11T10:00:00Z",
            frozen_at="2025-01-01T00:00:00Z",
        )

    # Cross-enum member with identical string value must be rejected
    with pytest.raises(ValidationError):
        MemoryNode.model_validate(_base_node_payload(initial_status=CapsuleStatus.ACTIVE))


def test_model_extra_deep_immutability_all_six_attacks() -> None:
    def _make_source() -> dict[str, Any]:
        return {"items": ["original"], "nested": {"level": 1}}

    expected_serialized = {"items": ["original"], "nested": {"level": 1}}
    source = _make_source()
    node = MemoryNode.model_validate(_base_node_payload(custom_data=source))

    # Attack 5: mutating original caller source dict/list must NOT affect node
    source["items"].append("external-modification")
    source["nested"]["level"] = 999
    assert node.model_dump()["custom_data"] == expected_serialized

    # Attack 1: direct assignment into node.model_extra must fail
    with pytest.raises(TypeError):
        node.model_extra["custom_data"] = {"items": ["tampered"]}  # type: ignore[index]

    # Attack 2: mutating nested dict via node.model_extra must fail
    with pytest.raises(TypeError):
        node.model_extra["custom_data"]["nested"]["level"] = 999  # type: ignore[index]

    # Attack 3: mutating nested list via node.model_extra must fail
    with pytest.raises((AttributeError, TypeError)):
        node.model_extra["custom_data"]["items"].append("tampered")  # type: ignore[index]

    # Attack 4: mutating via reference obtained from node.model_extra or attribute access must fail
    extra_ref = node.model_extra
    with pytest.raises((AttributeError, TypeError)):
        extra_ref["custom_data"]["items"].clear()  # type: ignore[index]
    with pytest.raises((AttributeError, TypeError)):
        node.custom_data["items"].append("via-attr")
    with pytest.raises(TypeError):
        node.custom_data["nested"]["level"] = 888

    # Injecting into an empty model_extra must also fail
    plain_node = MemoryNode.model_validate(_base_node_payload())
    with pytest.raises(TypeError):
        plain_node.model_extra["injected"] = "nope"  # type: ignore[index]

    # Attack 6: serialization, model_copy, and copy.deepcopy boundaries
    dumped = node.model_dump()
    assert dumped["custom_data"] == expected_serialized
    dumped["custom_data"]["items"].append("via-dump")
    dumped["custom_data"]["nested"]["level"] = 777
    assert node.model_dump()["custom_data"] == expected_serialized

    dumped_json = node.model_dump_json()
    rehydrated = MemoryNode.model_validate_json(dumped_json)
    assert rehydrated == node
    assert rehydrated.model_dump()["custom_data"] == expected_serialized

    copied = node.model_copy()
    assert copied == node
    with pytest.raises((AttributeError, TypeError)):
        copied.model_extra["custom_data"]["items"].append("via-copy")  # type: ignore[index]
    with pytest.raises(TypeError):
        copied.model_extra["custom_data"]["nested"]["level"] = 666  # type: ignore[index]
    assert node.model_dump()["custom_data"] == expected_serialized

    import copy as _copy

    deep_copied = _copy.deepcopy(node)
    assert deep_copied == node
    with pytest.raises((AttributeError, TypeError)):
        deep_copied.model_extra["custom_data"]["items"].append("via-deepcopy")  # type: ignore[index]
    assert node.model_dump()["custom_data"] == expected_serialized

    # Re-passing frozen extra value into a new node or model_copy(update=...) stays serializable & deepcopy-safe
    rebuilt = node.model_copy(update={"title": "Cloned title", "custom_data": node.custom_data})
    assert rebuilt.model_dump()["custom_data"] == expected_serialized
    assert json.loads(rebuilt.model_dump_json())["custom_data"] == expected_serialized
    assert _copy.deepcopy(rebuilt) == rebuilt

    # CapsuleMetadata (also extra="allow") must enforce the exact same deep immutability
    cap = CapsuleMetadata(
        capsule_id="cap_extra_01",
        rigor_profile=RigorProfile.STRICT,
        created_at="2026-12-11T10:00:00Z",
        custom_data=_make_source(),
    )
    with pytest.raises(TypeError):
        cap.model_extra["custom_data"]["nested"]["level"] = 999  # type: ignore[index]
    with pytest.raises((AttributeError, TypeError)):
        cap.custom_data["items"].append("tampered")
    assert cap.model_dump()["custom_data"] == expected_serialized
    assert _copy.deepcopy(cap) == cap
