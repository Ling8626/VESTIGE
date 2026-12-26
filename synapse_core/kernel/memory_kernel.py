"""Explicit fixed-pipeline MemoryKernel for Synapse-Core v2.1.2 (Phase 3 / Task 3.3).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§1.2, §2.1–§2.4) and
``DEVELOPMENT_ROADMAP.md`` Task 3.3:
- Explicit, fixed linear write pipeline (ZERO dynamic hooks):
  1. CallerGuard slot (Phase 3.4 extension point)
  2. CredentialFirewall slot (Phase 3.4 extension point)
  3. SpaceTopology guards (Core Self / active Capsule / Entity Sandbox)
  4. Rigor & ConflictRouter (Table B + ``entity_default`` vs ``context_override`` + ``review_inbox/``)
  5. CryptoEnvelope slot (Phase 3.4 extension point; blocks plaintext ``vault_secret``)
  6. ``TransactionalStore`` durable persistence
- Explicit read/adjudication helpers: ``get_slot_state``, ``get_version_chain``,
  ``list_pending_reviews``, ``adjudicate_review``, ``rollback``, and ``search_lexical``.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from synapse_core.config import VaultPathGuard
from synapse_core.kernel.conflict import (
    AdjudicationResult,
    ReviewDecision,
    ReviewInboxStore,
    ReviewItem,
    adjudicate_review_item,
    find_active_slot_owner,
    prepare_node_for_routing,
)
from synapse_core.kernel.models import (
    BindingScope,
    CapsuleStatus,
    InitialStatus,
    MemoryNode,
    PrivacyLevel,
    RigorProfile,
    SecretExposureError,
    SpaceScope,
    generate_ulid,
)
from synapse_core.kernel.rigor import WriteSource, validate_node_rigor
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerGuard,
    CallerPermissionError,
    VerifiedCaller,
    check_node_credentials,
    privacy_rank,
)
from synapse_core.kernel.spaces import (
    CapsuleNotFoundError,
    SpaceSearchHit,
    SpaceTopologyEngine,
    validate_capsule_writable,
    validate_core_self_write,
    validate_entity_sandbox_links,
)
from synapse_core.storage.crypto import (
    VAULT_SECRETS_DIR_NAME,
    VaultCryptoSession,
    VaultKeyManager,
    decrypt_secret_envelope,
    encrypt_secret_node,
    write_secret_envelope_file,
)
from synapse_core.storage.sqlite_store import SecretStubInput
from synapse_core.storage.transactional_store import TransactionalStore
from synapse_core.storage.vault_files import WriteResult


class RetainAction(StrEnum):
    SAVED = "saved"
    SUPERSEDED_EXISTING = "superseded_existing"
    ROUTED_TO_REVIEW_INBOX = "routed_to_review_inbox"


@dataclass(frozen=True, slots=True)
class RetainResult:
    """Outcome of running ``MemoryKernel.retain()`` through the fixed write pipeline."""

    action: RetainAction
    node: MemoryNode
    write_result: WriteResult
    existing_active_id: str | None = None
    review_item: ReviewItem | None = None
    required_badge: str | None = None


@dataclass(frozen=True, slots=True)
class SlotStateView:
    """Separated view of a slot's long-term ``entity_default`` and optional ``context_override``."""

    capsule_id: str
    slot_key: str
    entity_ref: str | None
    context_id: str | None
    entity_default: dict[str, Any] | None
    context_override: dict[str, Any] | None


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class MemoryKernel:
    """Explicit fixed-order cognitive governance kernel (zero dynamic hooks)."""

    def __init__(
        self,
        store: TransactionalStore,
        *,
        caller_guard: CallerGuard | None = None,
        key_manager: VaultKeyManager | None = None,
        require_caller: bool = False,
    ) -> None:
        store.assert_ready_for_service()
        self._store = store
        self._spaces = SpaceTopologyEngine(store)
        self._inbox = ReviewInboxStore(store.config)
        self._require_caller = require_caller
        self._caller_guard = (
            caller_guard if caller_guard is not None else (CallerGuard() if require_caller else None)
        )
        self._key_manager = key_manager

    @property
    def caller_guard(self) -> CallerGuard | None:
        return self._caller_guard

    @property
    def key_manager(self) -> VaultKeyManager | None:
        return self._key_manager

    @property
    def store(self) -> TransactionalStore:
        return self._store

    @property
    def spaces(self) -> SpaceTopologyEngine:
        return self._spaces

    @property
    def review_inbox(self) -> ReviewInboxStore:
        return self._inbox

    def _check_unlocked_secret_slot_conflict(
        self,
        node: MemoryNode,
        crypto_session: VaultCryptoSession,
    ) -> None:
        """D-3 Scheme 2: enforce active slot uniqueness for ``vault_secret`` inside unlocked session."""
        if node.binding_scope == BindingScope.STANDALONE or node.slot_key is None:
            return
        secrets_dir = self._store.config.vault_root / VAULT_SECRETS_DIR_NAME
        if not secrets_dir.exists() or secrets_dir.is_symlink() or not secrets_dir.is_dir():
            return
        decrypted: list[MemoryNode] = []
        for path in sorted(secrets_dir.glob("*.md"), key=lambda p: p.name):
            if path.name.startswith(".") or path.is_symlink() or not path.is_file():
                continue
            decrypted.append(decrypt_secret_envelope(path.read_bytes(), crypto_session))
        superseded_ids = {n.supersedes for n in decrypted if n.supersedes is not None}
        if node.supersedes is not None:
            superseded_ids.add(node.supersedes)
        target_slot = (
            node.capsule_id,
            node.entity_ref,
            node.binding_scope,
            node.context_id,
            node.slot_key,
        )
        for existing in decrypted:
            if existing.id == node.id or existing.id in superseded_ids:
                continue
            existing_slot = (
                existing.capsule_id,
                existing.entity_ref,
                existing.binding_scope,
                existing.context_id,
                existing.slot_key,
            )
            if existing_slot == target_slot:
                raise ValueError(
                    f"Active slot conflict for vault_secret slot_key={node.slot_key!r} (D-3 Scheme 2)."
                )

    def _persist_secret_node(
        self,
        node: MemoryNode,
        crypto_session: VaultCryptoSession,
        *,
        required_badge: str | None,
    ) -> RetainResult:
        with self._store.repository.files.vault_lock():
            self._check_unlocked_secret_slot_conflict(node, crypto_session)
            env = encrypt_secret_node(node, crypto_session)
            dest = write_secret_envelope_file(self._store.config, env)
            relpath = f"{VAULT_SECRETS_DIR_NAME}/{node.id}.md"
            stub = SecretStubInput(
                id=node.id,
                schema_version=node.schema_version,
                capsule_id=env.stub_capsule_id,
                public_alias=env.public_alias,
                file_relpath=relpath,
                file_sha256=env.file_sha256,
                crypto_header=env.crypto_header,
            )
            self._store.repository.sqlite.upsert_secret_stub(stub)

        write_res = WriteResult(
            path=dest,
            relpath=relpath,
            sha256=env.file_sha256,
            size_bytes=len(env.raw_bytes),
            tx_id=f"sec_{generate_ulid()}",
            idempotent_replay=False,
            file_sync=None,
            dir_sync=None,
            journal_status="COMMITTED",
        )
        return RetainResult(
            action=RetainAction.SAVED,
            node=node,
            write_result=write_res,
            required_badge=required_badge,
        )

    def _find_pending_review_for_node(self, node_id: str) -> ReviewItem | None:
        for existing_item in self._inbox.list_pending():
            if existing_item.node_id == node_id:
                return existing_item
        return None

    def _resolve_caller(
        self,
        caller: VerifiedCaller | None,
        *,
        force_required: bool = False,
    ) -> tuple[CallerGuard, VerifiedCaller] | None:
        """Enforce ``require_caller`` and verify any supplied caller before touching Vault state."""
        if caller is None:
            if self._require_caller or force_required:
                raise CallerAuthError("VerifiedCaller is required for this MemoryKernel operation.")
            return None
        guard = self._caller_guard or CallerGuard()
        verified = guard.assert_verified_caller(caller)
        return guard, verified

    def _capsule_status_for(self, capsule_id: str) -> CapsuleStatus:
        if capsule_id == SpaceScope.CORE_SELF.value:
            return CapsuleStatus.ACTIVE
        cap = self._spaces.get_capsule(capsule_id)
        return cap.capsule_status if cap is not None else CapsuleStatus.ACTIVE

    def _authorize_write_caller(
        self,
        node: MemoryNode,
        caller: VerifiedCaller | None,
    ) -> None:
        resolved = self._resolve_caller(
            caller,
            force_required=(
                self._caller_guard is not None and node.privacy_level == PrivacyLevel.VAULT_SECRET
            ),
        )
        if resolved is not None:
            guard, verified = resolved
            guard.assert_can_write(
                verified, capsule_id=node.capsule_id, privacy_level=node.privacy_level
            )

    def _retain_secret(
        self,
        node: MemoryNode,
        *,
        rigor_profile: RigorProfile | None,
        source: WriteSource,
        human_confirmed: bool,
        crypto_session: VaultCryptoSession | None,
    ) -> RetainResult:
        if crypto_session is None:
            raise SecretExposureError(
                "vault_secret writes require an unlocked VaultCryptoSession."
            )
        if node.scope == SpaceScope.CORE_SELF:
            validate_core_self_write(node, human_confirmed=human_confirmed)
        rigor_decision = validate_node_rigor(
            node,
            rigor_profile=rigor_profile,
            source=source,
            is_slot_override_of_existing=False,
        )
        return self._persist_secret_node(
            node, crypto_session, required_badge=rigor_decision.required_badge
        )

    def _ensure_review_item(
        self,
        prepared: MemoryNode,
        *,
        existing_id: str | None,
        reason: str,
        idempotent_replay: bool,
    ) -> ReviewItem:
        if idempotent_replay:
            existing_review = self._find_pending_review_for_node(prepared.id)
            if existing_review is not None:
                return existing_review
        review_id = f"rev_{generate_ulid()}"
        item = ReviewItem(
            review_id=review_id,
            node_id=prepared.id,
            existing_active_node_id=existing_id,
            capsule_id=prepared.capsule_id,
            scope=prepared.scope.value,
            entity_ref=prepared.entity_ref,
            slot_key=prepared.slot_key,
            reason=reason,
            created_at=_utc_now_z(),
            file_relpath=f"review_inbox/{review_id}.yaml",
        )
        self._inbox.write(item)
        return item

    # --- Explicit Fixed Linear Write Pipeline (§1.2) ---

    def retain(
        self,
        node: MemoryNode,
        *,
        source: WriteSource = WriteSource.HUMAN,
        human_confirmed: bool = False,
        ambiguous_conflict: bool = False,
        reason: str | None = None,
        idempotency_key: str | None = None,
        caller: VerifiedCaller | None = None,
        crypto_session: VaultCryptoSession | None = None,
    ) -> RetainResult:
        """Persist a memory node through the fixed linear governance pipeline."""
        # Step 1 & 2: Trusted CallerGuard + Born-Secret Credential Firewall
        self._authorize_write_caller(node, caller)
        check_node_credentials(node)

        # Step 3: Space Topology & Capsule Write Gate
        rigor_profile: RigorProfile | None = None
        if node.scope != SpaceScope.CORE_SELF:
            capsule = self._spaces.get_capsule(node.capsule_id)
            if capsule is None:
                raise CapsuleNotFoundError(f"Capsule {node.capsule_id!r} is not registered")
            validate_capsule_writable(capsule)
            validate_entity_sandbox_links(node, capsule, self._store.get_node_record)
            rigor_profile = capsule.rigor_profile

        # Step 4a & 5a: vault_secret encrypted persistence path (never plaintext, zero FTS5)
        if node.privacy_level == PrivacyLevel.VAULT_SECRET:
            return self._retain_secret(
                node,
                rigor_profile=rigor_profile,
                source=source,
                human_confirmed=human_confirmed,
                crypto_session=crypto_session,
            )

        # Step 4b: Conflict Router + Table B Rigor Policy Validation (non-secret)
        existing = find_active_slot_owner(self._store, node)
        existing_id = str(existing["id"]) if existing is not None else None
        route_to_inbox, prepared, route_reason = prepare_node_for_routing(
            node,
            rigor_profile=rigor_profile,
            existing_active_id=existing_id,
            source=source,
            human_confirmed=human_confirmed,
            ambiguous_conflict=ambiguous_conflict,
        )
        if prepared.scope == SpaceScope.CORE_SELF:
            validate_core_self_write(prepared, human_confirmed=human_confirmed)
        rigor_decision = validate_node_rigor(
            prepared,
            rigor_profile=rigor_profile,
            source=source,
            is_slot_override_of_existing=(existing_id is not None),
        )

        # Step 5b: Durable persistence via TransactionalStore (7-step protocol)
        write_res = self._store.save_node(prepared, idempotency_key=idempotency_key)
        review_item: ReviewItem | None = None
        if route_to_inbox:
            review_item = self._ensure_review_item(
                prepared,
                existing_id=existing_id,
                reason=reason or route_reason,
                idempotent_replay=write_res.idempotent_replay,
            )
            action = RetainAction.ROUTED_TO_REVIEW_INBOX
        elif existing_id is not None and prepared.supersedes == existing_id:
            action = RetainAction.SUPERSEDED_EXISTING
        else:
            action = RetainAction.SAVED

        return RetainResult(
            action=action,
            node=prepared,
            write_result=write_res,
            existing_active_id=existing_id,
            review_item=review_item,
            required_badge=rigor_decision.required_badge,
        )

    # --- Human Adjudication & Append-Only Rollback ---

    def list_pending_reviews(
        self,
        *,
        caller: VerifiedCaller | None = None,
    ) -> list[ReviewItem]:
        resolved = self._resolve_caller(caller)
        items = self._inbox.list_pending()
        if resolved is None:
            return items
        guard, verified = resolved
        allowed = guard.effective_allowed_capsules(verified)
        if allowed is None:
            return items
        return [it for it in items if it.capsule_id in allowed]

    def adjudicate_review(
        self,
        review_id: str,
        *,
        decision: ReviewDecision,
        actor: str,
        context_id: str | None = None,
        reason: str | None = None,
        idempotency_key: str | None = None,
        caller: VerifiedCaller | None = None,
    ) -> AdjudicationResult:
        resolved = self._resolve_caller(caller)
        if resolved is not None and not resolved[1].profile.allow_write:
            raise CallerPermissionError(
                f"Caller {resolved[1].profile.profile_id!r} is read-only (allow_write=False)."
            )
        item = self._inbox.get(review_id)
        if item is not None:
            if resolved is not None:
                guard, verified = resolved
                cand_rec = self._store.get_node_record(item.node_id)
                cand_privacy = (
                    PrivacyLevel(str(cand_rec["privacy_level"]))
                    if cand_rec is not None
                    else PrivacyLevel.PERSONAL
                )
                guard.assert_can_write(
                    verified, capsule_id=item.capsule_id, privacy_level=cand_privacy
                )
            if item.scope != SpaceScope.CORE_SELF.value and item.capsule_id:
                capsule = self._spaces.get_capsule(item.capsule_id)
                if capsule is not None:
                    validate_capsule_writable(capsule)
        return adjudicate_review_item(
            self._store,
            self._inbox,
            review_id,
            decision=decision,
            actor=actor,
            context_id=context_id,
            reason=reason,
            idempotency_key=idempotency_key,
        )

    def read_secret_node(
        self,
        node_id: str,
        *,
        caller: VerifiedCaller,
        crypto_session: VaultCryptoSession,
        include_frozen: bool = False,
    ) -> MemoryNode:
        """Decrypt and return a ``vault_secret`` node after enforcing CallerGuard ACL + triple gate."""
        guard = self._caller_guard or CallerGuard()
        verified = guard.assert_verified_caller(caller)
        if (
            not verified.profile.allow_secret_unlock
            or privacy_rank(verified.profile.max_privacy_level)
            < privacy_rank(PrivacyLevel.VAULT_SECRET)
        ):
            raise CallerPermissionError(
                f"Caller {verified.profile.profile_id!r} lacks secret unlock privilege."
            )
        if not node_id or "/" in node_id or "\\" in node_id or ".." in node_id:
            raise ValueError("Invalid secret node_id.")
        sec_path = VaultPathGuard.assert_safe_write_path(
            self._store.config.vault_root,
            f"{VAULT_SECRETS_DIR_NAME}/{node_id}.md",
        )
        if sec_path.is_symlink() or not sec_path.is_file():
            raise FileNotFoundError(f"Secret envelope not found or unsafe for node {node_id!r}")
        node = decrypt_secret_envelope(sec_path.read_bytes(), crypto_session)
        cap_status = CapsuleStatus.ACTIVE
        if node.scope != SpaceScope.CORE_SELF:
            cap = self._spaces.get_capsule(node.capsule_id)
            if cap is not None:
                cap_status = cap.capsule_status
        guard.assert_can_read(
            verified,
            capsule_id=node.capsule_id,
            privacy_level=node.privacy_level,
            capsule_status=cap_status,
            include_frozen=include_frozen,
        )
        return node

    def rollback(
        self,
        *,
        current_head_id: str,
        target_historical_id: str,
        initial_status: InitialStatus = InitialStatus.ACTIVE,
        idempotency_key: str | None = None,
        caller: VerifiedCaller | None = None,
    ) -> tuple[MemoryNode, WriteResult]:
        resolved = self._resolve_caller(caller)
        if resolved is not None and not resolved[1].profile.allow_write:
            raise CallerPermissionError(
                f"Caller {resolved[1].profile.profile_id!r} is read-only (allow_write=False)."
            )
        head_rec = self._store.get_node_record(current_head_id)
        if head_rec is not None:
            if resolved is not None:
                guard, verified = resolved
                guard.assert_can_write(
                    verified,
                    capsule_id=str(head_rec["capsule_id"]),
                    privacy_level=PrivacyLevel(str(head_rec["privacy_level"])),
                )
                target_rec = self._store.get_node_record(target_historical_id)
                if target_rec is not None:
                    guard.assert_can_write(
                        verified,
                        capsule_id=str(target_rec["capsule_id"]),
                        privacy_level=PrivacyLevel(str(target_rec["privacy_level"])),
                    )
            if head_rec["scope"] != SpaceScope.CORE_SELF.value:
                capsule = self._spaces.get_capsule(str(head_rec["capsule_id"]))
                if capsule is not None:
                    validate_capsule_writable(capsule)
        return self._store.create_rollback_node(
            current_head_id=current_head_id,
            target_historical_id=target_historical_id,
            initial_status=initial_status,
            idempotency_key=idempotency_key,
        )

    # --- Explicit Slot State, Bidirectional Version Chain & Hard-Filtered Search ---

    def get_slot_state(
        self,
        capsule_id: str,
        slot_key: str,
        *,
        entity_ref: str | None = None,
        context_id: str | None = None,
        caller: VerifiedCaller | None = None,
        include_frozen: bool = False,
    ) -> SlotStateView:
        """Return separated active ``entity_default`` and optional ``context_override`` for a slot."""
        resolved = self._resolve_caller(caller)
        max_rank: int | None = None
        if resolved is not None:
            guard, verified = resolved
            guard.assert_can_read(
                verified,
                capsule_id=capsule_id,
                privacy_level=PrivacyLevel.PUBLIC,
                capsule_status=self._capsule_status_for(capsule_id),
                include_frozen=include_frozen,
            )
            max_rank = privacy_rank(verified.profile.max_privacy_level)

        ent_clause = "entity_ref IS NULL" if entity_ref is None else "entity_ref = ?"
        base_params: list[Any] = [capsule_id, slot_key]
        if entity_ref is not None:
            base_params.append(entity_ref)

        with self._store.repository.sqlite.connect() as conn:
            def_row = conn.execute(
                f"SELECT * FROM memory_nodes WHERE capsule_id = ? AND slot_key = ? "
                f"AND {ent_clause} AND binding_scope = 'entity_default' "
                "AND context_id IS NULL AND effective_status = 'active' LIMIT 1",
                base_params,
            ).fetchone()
            ovr_row = None
            if context_id is not None:
                ovr_row = conn.execute(
                    f"SELECT * FROM memory_nodes WHERE capsule_id = ? AND slot_key = ? "
                    f"AND {ent_clause} AND binding_scope = 'context_override' "
                    "AND context_id = ? AND effective_status = 'active' LIMIT 1",
                    [*base_params, context_id],
                ).fetchone()

        def_dict = dict(def_row) if def_row is not None else None
        ovr_dict = dict(ovr_row) if ovr_row is not None else None
        if max_rank is not None:
            if def_dict is not None and privacy_rank(PrivacyLevel(str(def_dict["privacy_level"]))) > max_rank:
                def_dict = None
            if ovr_dict is not None and privacy_rank(PrivacyLevel(str(ovr_dict["privacy_level"]))) > max_rank:
                ovr_dict = None

        return SlotStateView(
            capsule_id=capsule_id,
            slot_key=slot_key,
            entity_ref=entity_ref,
            context_id=context_id,
            entity_default=def_dict,
            context_override=ovr_dict,
        )

    def get_version_chain(
        self,
        node_id: str,
        *,
        caller: VerifiedCaller | None = None,
        include_frozen: bool = False,
    ) -> list[dict[str, Any]]:
        """Return the ordered bidirectional version chain (oldest root -> latest head)."""
        resolved = self._resolve_caller(caller)
        start = self._store.get_node_record(node_id)
        if start is None:
            return []
        if resolved is not None:
            guard, verified = resolved
            cap_id = str(start["capsule_id"] or "")
            guard.assert_can_read(
                verified,
                capsule_id=cap_id,
                privacy_level=PrivacyLevel(str(start["privacy_level"])),
                capsule_status=self._capsule_status_for(cap_id),
                include_frozen=include_frozen,
            )

        # Walk backward via supersedes to root
        root = start
        seen_back: set[str] = {str(root["id"])}
        while root.get("supersedes"):
            pred = self._store.get_node_record(str(root["supersedes"]))
            if pred is None or str(pred["id"]) in seen_back:
                break
            seen_back.add(str(pred["id"]))
            root = pred

        # Walk forward via derived superseded_by to latest head
        chain: list[dict[str, Any]] = [root]
        seen_fwd: set[str] = {str(root["id"])}
        cur = root
        while cur.get("superseded_by"):
            nxt = self._store.get_node_record(str(cur["superseded_by"]))
            if nxt is None or str(nxt["id"]) in seen_fwd:
                break
            seen_fwd.add(str(nxt["id"]))
            chain.append(nxt)
            cur = nxt
        if resolved is not None:
            max_rank = privacy_rank(resolved[1].profile.max_privacy_level)
            chain = [
                row
                for row in chain
                if privacy_rank(PrivacyLevel(str(row["privacy_level"]))) <= max_rank
            ]
        return chain

    def search_lexical(
        self,
        query: str,
        *,
        limit: int = 5,
        theta_lexical: float = 0.0,
        exact_model_only: bool = False,
        capsule_ids: Collection[str] | None = None,
        entity_ref: str | None = None,
        include_frozen: bool = False,
        allow_frozen_read: bool = False,
        allowed_capsules: Collection[str] | None = None,
        caller: VerifiedCaller | None = None,
    ) -> list[SpaceSearchHit]:
        resolved = self._resolve_caller(caller)
        eff_allowed = allowed_capsules
        eff_allow_frozen = allow_frozen_read
        max_rank: int | None = None
        if resolved is not None:
            guard, verified = resolved
            eff_allowed = guard.effective_allowed_capsules(verified, allowed_capsules)
            eff_allow_frozen = guard.can_penetrate_frozen(verified, include_frozen=include_frozen)
            max_rank = privacy_rank(verified.profile.max_privacy_level)

        fetch_limit = max(limit * 5, 50) if max_rank is not None else limit
        hits = self._spaces.search_lexical(
            query,
            limit=fetch_limit,
            theta_lexical=theta_lexical,
            exact_model_only=exact_model_only,
            capsule_ids=capsule_ids,
            entity_ref=entity_ref,
            include_frozen=include_frozen,
            allow_frozen_read=eff_allow_frozen,
            allowed_capsules=eff_allowed,
        )
        if max_rank is None:
            return hits
        filtered: list[SpaceSearchHit] = []
        for hit in hits:
            rec = self._store.get_node_record(hit.node_id)
            if rec is None:
                continue
            if privacy_rank(PrivacyLevel(str(rec["privacy_level"]))) <= max_rank:
                filtered.append(hit)
                if len(filtered) >= limit:
                    break
        return filtered


__all__ = [
    "MemoryKernel",
    "RetainAction",
    "RetainResult",
    "SlotStateView",
]
