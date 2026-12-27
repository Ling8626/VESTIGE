"""Unit tests for Task 1.1: package import, SynapseConfig, and VaultPathGuard.

All tests run exclusively inside pytest's ``tmp_path`` and never mutate
the formal Memory-Vault directory.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import synapse_core
from synapse_core import (
    ARCHITECTURE_VERSION,
    AUTHORITATIVE_VAULT_DIRS,
    DEFAULT_VAULT_ROOT,
    LEGACY_FROZEN_DIR_NAME,
    PHASE0_EMPTY_SKELETON_DIRS,
    SCHEMA_VERSION,
    DirectoryConflictError,
    LegacyPlaceholderWriteError,
    PathBoundaryViolationError,
    SynapseConfig,
    VaultPathGuard,
)


def test_package_import_metadata_and_no_side_effects() -> None:
    assert synapse_core.__version__ == "2.2.0"
    assert ARCHITECTURE_VERSION == "2.1.2"
    assert SCHEMA_VERSION == "2.1.2"


def test_config_paths_and_separation(tmp_path: Path) -> None:
    code_root = tmp_path / "code"
    vault_root = tmp_path / "vault"
    VaultPathGuard.assert_not_formal_vault(vault_root)

    cfg = SynapseConfig(vault_root=vault_root, code_root=code_root)
    # Instantiating SynapseConfig must not create directories on disk.
    assert not vault_root.exists()
    assert not code_root.exists()

    assert cfg.core_self_dir == vault_root.resolve() / "core_self"
    assert cfg.capsules_dir == vault_root.resolve() / "capsules"
    assert cfg.review_inbox_dir == vault_root.resolve() / "review_inbox"
    assert cfg.backups_dir == vault_root.resolve() / "backups"
    assert cfg.audit_dir == vault_root.resolve() / "audit"
    assert cfg.state_events_path == vault_root.resolve() / "audit" / "state_events.jsonl"
    assert cfg.feedback_log_path == vault_root.resolve() / "audit" / "feedback.jsonl"
    assert cfg.vault_config_path == vault_root.resolve() / "vault.yaml"
    assert cfg.vault_keys_path == vault_root.resolve() / "vault_keys.json"
    assert cfg.legacy_frozen_capsules_dir == vault_root.resolve() / LEGACY_FROZEN_DIR_NAME
    assert cfg.derived_dir == vault_root.resolve() / ".synapse"
    assert cfg.index_db_path == vault_root.resolve() / ".synapse" / "index.db"
    assert cfg.tx_journal_path == vault_root.resolve() / ".synapse" / "tx_journal.jsonl"
    assert cfg.vault_lock_path == vault_root.resolve() / ".synapse" / "vault.lock"
    assert cfg.models_dir == vault_root.resolve() / ".synapse" / "models"


def test_config_rejects_same_or_nested_code_and_vault(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    with pytest.raises(PathBoundaryViolationError):
        SynapseConfig(vault_root=shared, code_root=shared)

    with pytest.raises(PathBoundaryViolationError):
        SynapseConfig(vault_root=shared / "vault", code_root=shared)

    with pytest.raises(PathBoundaryViolationError):
        SynapseConfig(vault_root=shared, code_root=shared / "code")


def test_config_from_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code_root = tmp_path / "env_code"
    vault_root = tmp_path / "env_vault"
    monkeypatch.setenv("SYNAPSE_CODE_ROOT", str(code_root))
    monkeypatch.setenv("SYNAPSE_VAULT_PATH", str(vault_root))

    cfg = SynapseConfig.from_env()
    assert cfg.code_root == code_root.resolve()
    assert cfg.vault_root == vault_root.resolve()


def test_guard_blocks_existing_non_empty_directory_without_mutation(tmp_path: Path) -> None:
    target = tmp_path / "existing_vault"
    target.mkdir()
    sentinel = target / "existing_note.md"
    sentinel.write_text("precious user memory", encoding="utf-8")

    with pytest.raises(DirectoryConflictError, match="non-empty"):
        VaultPathGuard.assert_safe_to_initialize(target)

    with pytest.raises(DirectoryConflictError, match="non-empty"):
        VaultPathGuard.initialize_vault_skeleton(target, allow_existing_empty=True)

    # Confirm zero modification or deletion occurred.
    assert sentinel.exists()
    assert sentinel.read_text(encoding="utf-8") == "precious user memory"
    assert sorted(p.name for p in target.iterdir()) == ["existing_note.md"]


def test_guard_blocks_hidden_file_in_existing_directory(tmp_path: Path) -> None:
    target = tmp_path / "hidden_entry_vault"
    target.mkdir()
    (target / ".synapse").mkdir()

    with pytest.raises(DirectoryConflictError, match="non-empty"):
        VaultPathGuard.assert_safe_to_initialize(target, allow_existing_empty=True)


def test_guard_empty_directory_policy(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty_dir"
    empty_dir.mkdir()

    with pytest.raises(DirectoryConflictError, match="empty"):
        VaultPathGuard.assert_safe_to_initialize(empty_dir, allow_existing_empty=False)

    info = VaultPathGuard.assert_safe_to_initialize(empty_dir, allow_existing_empty=True)
    assert info.exists is True
    assert info.is_dir is True
    assert info.is_empty is True
    assert info.is_writable is True


def test_guard_blocks_existing_file_and_symlinks(tmp_path: Path) -> None:
    file_target = tmp_path / "regular_file"
    file_target.write_text("hello", encoding="utf-8")
    with pytest.raises(DirectoryConflictError, match="not a directory"):
        VaultPathGuard.assert_safe_to_initialize(file_target)

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    dir_symlink = tmp_path / "dir_link"
    dir_symlink.symlink_to(real_dir)
    with pytest.raises(DirectoryConflictError, match="symlink"):
        VaultPathGuard.assert_safe_to_initialize(dir_symlink, allow_existing_empty=True)

    broken_symlink = tmp_path / "broken_link"
    broken_symlink.symlink_to(tmp_path / "does_not_exist")
    with pytest.raises(DirectoryConflictError, match="symlink"):
        VaultPathGuard.assert_safe_to_initialize(broken_symlink, allow_existing_empty=True)


def test_guard_blocks_unwritable_parent(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root bypasses POSIX write permission bits")

    readonly_parent = tmp_path / "readonly_parent"
    readonly_parent.mkdir()
    readonly_parent.chmod(0o555)
    try:
        candidate = readonly_parent / "new_vault"
        with pytest.raises(DirectoryConflictError, match="not writable"):
            VaultPathGuard.assert_safe_to_initialize(candidate)
    finally:
        readonly_parent.chmod(0o755)


def test_guard_phase0_empty_skeleton_validation(tmp_path: Path) -> None:
    vault = tmp_path / "phase0_vault"
    vault.mkdir()
    for name in PHASE0_EMPTY_SKELETON_DIRS:
        (vault / name).mkdir()

    # Strict default still blocks non-empty root.
    with pytest.raises(DirectoryConflictError):
        VaultPathGuard.assert_vault_safe_to_initialize(vault, allow_phase0_empty_skeleton=False)

    # Explicit Phase 0 skeleton opt-in succeeds only when all 5 subdirs are completely empty.
    info = VaultPathGuard.assert_vault_safe_to_initialize(vault, allow_phase0_empty_skeleton=True)
    assert set(info.entries) == PHASE0_EMPTY_SKELETON_DIRS

    # Adding even a single file inside any subdir immediately triggers conflict.
    (vault / "capsules" / "note.md").write_text("data", encoding="utf-8")
    with pytest.raises(DirectoryConflictError, match="non-empty subdirs"):
        VaultPathGuard.assert_vault_safe_to_initialize(vault, allow_phase0_empty_skeleton=True)

    # Removing the file and adding an unexpected root directory also triggers conflict.
    (vault / "capsules" / "note.md").unlink()
    (vault / "unexpected_dir").mkdir()
    with pytest.raises(DirectoryConflictError, match="unexpected entries"):
        VaultPathGuard.assert_vault_safe_to_initialize(vault, allow_phase0_empty_skeleton=True)


def test_initialize_vault_skeleton_creates_only_empty_authoritative_dirs(tmp_path: Path) -> None:
    new_vault = tmp_path / "fresh_vault"
    VaultPathGuard.assert_not_formal_vault(new_vault)

    created = VaultPathGuard.initialize_vault_skeleton(new_vault)
    assert created == new_vault.resolve()
    assert sorted(p.name for p in new_vault.iterdir()) == sorted(AUTHORITATIVE_VAULT_DIRS)
    assert not (new_vault / LEGACY_FROZEN_DIR_NAME).exists()
    assert not (new_vault / ".synapse").exists()
    assert [p for p in new_vault.rglob("*") if p.is_file()] == []


def test_safe_write_path_blocks_traversal_symlink_escape_and_legacy_frozen(tmp_path: Path) -> None:
    code_root = tmp_path / "code"
    vault_root = tmp_path / "vault"
    vault_root.mkdir()
    (vault_root / "capsules").mkdir()
    (vault_root / LEGACY_FROZEN_DIR_NAME).mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    cfg = SynapseConfig(vault_root=vault_root, code_root=code_root)

    valid = cfg.resolve_write_path(Path("capsules/cap_01/node.md"))
    assert valid == (vault_root / "capsules" / "cap_01" / "node.md").resolve()

    # Path traversal outside vault_root
    with pytest.raises(PathBoundaryViolationError):
        cfg.resolve_write_path(Path("../outside/escape.md"))

    # Absolute path outside vault_root
    with pytest.raises(PathBoundaryViolationError):
        cfg.resolve_write_path(outside / "escape.md")

    # Vault root itself
    with pytest.raises(PathBoundaryViolationError):
        cfg.resolve_write_path(vault_root)

    # Symlink escaping vault_root
    escape_link = vault_root / "capsules" / "escape_link"
    escape_link.symlink_to(outside)
    with pytest.raises(PathBoundaryViolationError):
        cfg.resolve_write_path(escape_link / "evil.md")

    # D-2: writing directly into legacy frozen_capsules/ is forbidden
    with pytest.raises(LegacyPlaceholderWriteError):
        cfg.resolve_write_path(Path(LEGACY_FROZEN_DIR_NAME))

    with pytest.raises(LegacyPlaceholderWriteError):
        cfg.resolve_write_path(Path(LEGACY_FROZEN_DIR_NAME) / "moved_capsule" / "a.md")

    # Symlink redirecting into frozen_capsules/ is also blocked
    frozen_link = vault_root / "capsules" / "sneaky_frozen"
    frozen_link.symlink_to(vault_root / LEGACY_FROZEN_DIR_NAME)
    with pytest.raises(LegacyPlaceholderWriteError):
        cfg.resolve_write_path(frozen_link / "a.md")


def test_formal_vault_test_isolation_guard(tmp_path: Path) -> None:
    VaultPathGuard.assert_not_formal_vault(tmp_path / "safe_vault")

    with pytest.raises(PathBoundaryViolationError):
        VaultPathGuard.assert_not_formal_vault(DEFAULT_VAULT_ROOT)

    with pytest.raises(PathBoundaryViolationError):
        VaultPathGuard.assert_not_formal_vault(DEFAULT_VAULT_ROOT / "capsules" / "x.md")


def test_config_rejects_terminal_symlink_vault_root_before_resolve(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SynapseConfig.__post_init__ MUST check raw vault_root.is_symlink() BEFORE resolve()."""
    code_root = tmp_path / "code"
    real_vault = tmp_path / "real_vault"
    real_vault.mkdir()
    VaultPathGuard.assert_not_formal_vault(real_vault)

    # Normal real directory succeeds
    cfg_real = SynapseConfig(vault_root=real_vault, code_root=code_root)
    assert cfg_real.vault_root == real_vault.resolve()

    # Non-existent normal directory succeeds without creating anything
    missing_vault = tmp_path / "missing_normal_vault"
    cfg_missing = SynapseConfig(vault_root=missing_vault, code_root=code_root)
    assert cfg_missing.vault_root == missing_vault.resolve(strict=False)
    assert not missing_vault.exists()

    # Terminal symlink to a real directory MUST be rejected before resolve()
    dir_symlink = tmp_path / "vault_symlink"
    dir_symlink.symlink_to(real_vault, target_is_directory=True)
    with pytest.raises(PathBoundaryViolationError, match="symlink"):
        SynapseConfig(vault_root=dir_symlink, code_root=code_root)
    assert not (real_vault / ".synapse").exists()

    # Terminal broken symlink MUST also be rejected
    broken_symlink = tmp_path / "broken_vault_symlink"
    broken_symlink.symlink_to(tmp_path / "does_not_exist_target", target_is_directory=True)
    with pytest.raises(PathBoundaryViolationError, match="symlink"):
        SynapseConfig(vault_root=broken_symlink, code_root=code_root)

    # Symlink passed via SYNAPSE_VAULT_PATH env var MUST also be rejected
    monkeypatch.setenv("SYNAPSE_CODE_ROOT", str(code_root))
    monkeypatch.setenv("SYNAPSE_VAULT_PATH", str(dir_symlink))
    with pytest.raises(PathBoundaryViolationError, match="symlink"):
        SynapseConfig.from_env()
