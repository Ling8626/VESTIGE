"""Configuration and anti-overwrite path safety guards for Synapse-Core v2.1.2.

Enforces:
- Physical separation between engine code root and long-term Memory-Vault root.
- Stop-on-conflict initialization checks (never overwrites, deletes, cleans, or
  migrates existing user directories or files).
- Write boundary containment inside vault_root and hard prohibition against
  writing into the legacy empty placeholder directory ``frozen_capsules/`` (D-2).
- Test-isolation guard preventing synthetic tests from touching the formal
  Memory-Vault path.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_CODE_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_VAULT_ROOT = Path.home() / "Synapse-Memory-Vault"

ENV_CODE_ROOT = "SYNAPSE_CODE_ROOT"
ENV_VAULT_PATH = "SYNAPSE_VAULT_PATH"

LEGACY_FROZEN_DIR_NAME = "frozen_capsules"

# Authoritative top-level subdirectories created for a freshly initialized vault
# (D-2: frozen_capsules/ is NOT used at runtime and is only preserved empty if
# already present as a Phase 0 legacy placeholder).
AUTHORITATIVE_VAULT_DIRS: tuple[str, ...] = (
    "core_self",
    "capsules",
    "review_inbox",
    "backups",
    "audit",
)

# Exact empty subdirectories created during Phase 0 directory pre-initialization.
PHASE0_EMPTY_SKELETON_DIRS: frozenset[str] = frozenset(
    {
        "backups",
        "capsules",
        "core_self",
        "frozen_capsules",
        "review_inbox",
    }
)


class PathSafetyError(RuntimeError):
    """Base exception for all Synapse-Core path and directory safety violations."""


class DirectoryConflictError(PathSafetyError):
    """Raised when a target initialization path conflicts with existing data or permissions."""


class LegacyPlaceholderWriteError(PathSafetyError):
    """Raised when an operation attempts to write into legacy ``frozen_capsules/`` (D-2)."""


class PathBoundaryViolationError(PathSafetyError):
    """Raised when a path escapes vault_root, mixes code/vault roots, or touches formal vault in tests."""


@dataclass(frozen=True, slots=True)
class DirectoryInspection:
    """Read-only inspection snapshot for a candidate directory path."""

    path: Path
    exists: bool
    is_dir: bool
    is_file: bool
    is_symlink: bool
    is_empty: bool | None
    is_writable: bool
    entries: tuple[str, ...]


def _nearest_existing_ancestor(path: Path) -> Path | None:
    for parent in path.parents:
        if parent.exists():
            return parent
    return None


class VaultPathGuard:
    """Stateless path inspection and anti-overwrite safety guard."""

    @staticmethod
    def inspect_directory(target: Path) -> DirectoryInspection:
        """Inspect ``target`` without mutating the filesystem."""
        raw = Path(target).expanduser()
        is_symlink = raw.is_symlink()
        exists = raw.exists()
        is_dir = raw.is_dir() if exists else False
        is_file = raw.is_file() if exists else False

        entries: tuple[str, ...] = ()
        is_empty: bool | None = None
        if exists and is_dir:
            entries = tuple(sorted(p.name for p in raw.iterdir()))
            is_empty = len(entries) == 0
            is_writable = os.access(raw, os.W_OK | os.X_OK)
        elif exists:
            is_writable = False
        else:
            ancestor = _nearest_existing_ancestor(raw.resolve(strict=False))
            is_writable = bool(
                ancestor is not None
                and ancestor.is_dir()
                and os.access(ancestor, os.W_OK | os.X_OK)
            )

        return DirectoryInspection(
            path=raw,
            exists=exists,
            is_dir=is_dir,
            is_file=is_file,
            is_symlink=is_symlink,
            is_empty=is_empty,
            is_writable=is_writable,
            entries=entries,
        )

    @classmethod
    def assert_safe_to_initialize(
        cls,
        target: Path,
        *,
        allow_existing_empty: bool = False,
    ) -> DirectoryInspection:
        """Verify ``target`` can be safely initialized without overwriting anything.

        Raises ``DirectoryConflictError`` if:
        - ``target`` is a symlink (including broken symlinks);
        - ``target`` exists as a file or non-directory;
        - ``target`` exists as a non-empty directory;
        - ``target`` exists as an empty directory and ``allow_existing_empty`` is False;
        - ``target`` (or its nearest existing ancestor) is not writable.
        """
        info = cls.inspect_directory(target)

        if info.is_symlink:
            raise DirectoryConflictError(
                f"Initialization blocked: target path is a symlink: {info.path}"
            )
        if info.exists and not info.is_dir:
            raise DirectoryConflictError(
                f"Initialization blocked: target path exists and is not a directory: {info.path}"
            )
        if info.exists and info.is_dir:
            if not info.is_empty:
                preview = ", ".join(info.entries[:10])
                suffix = " ..." if len(info.entries) > 10 else ""
                raise DirectoryConflictError(
                    f"Initialization blocked: target directory already exists and is non-empty "
                    f"({len(info.entries)} entries: {preview}{suffix}): {info.path}"
                )
            if not allow_existing_empty:
                raise DirectoryConflictError(
                    f"Initialization blocked: target directory already exists (empty): {info.path}"
                )
        if not info.is_writable:
            raise DirectoryConflictError(
                f"Initialization blocked: target path or parent directory is not writable: {info.path}"
            )
        return info

    @classmethod
    def assert_vault_safe_to_initialize(
        cls,
        vault_root: Path,
        *,
        allow_existing_empty: bool = False,
        allow_phase0_empty_skeleton: bool = False,
    ) -> DirectoryInspection:
        """Strict vault pre-initialization check with optional Phase 0 empty-skeleton awareness.

        When ``allow_phase0_empty_skeleton=True``, an existing vault directory is
        permitted ONLY if it is writable, not a symlink, contains zero files at
        any depth, and its only entries are empty subdirectories from
        ``PHASE0_EMPTY_SKELETON_DIRS``. Any unexpected file or directory triggers
        ``DirectoryConflictError``.
        """
        info = cls.inspect_directory(vault_root)
        if not (allow_phase0_empty_skeleton and info.exists and info.is_dir and not info.is_symlink):
            return cls.assert_safe_to_initialize(
                vault_root, allow_existing_empty=allow_existing_empty
            )

        if not info.is_writable:
            raise DirectoryConflictError(
                f"Initialization blocked: vault directory is not writable: {info.path}"
            )

        unexpected: list[str] = []
        non_empty_subdirs: list[str] = []
        for entry_name in info.entries:
            child = info.path / entry_name
            if child.is_symlink() or not child.is_dir() or entry_name not in PHASE0_EMPTY_SKELETON_DIRS:
                unexpected.append(entry_name)
                continue
            if any(child.iterdir()):
                non_empty_subdirs.append(entry_name)

        if unexpected or non_empty_subdirs:
            reasons: list[str] = []
            if unexpected:
                reasons.append(f"unexpected entries={unexpected}")
            if non_empty_subdirs:
                reasons.append(f"non-empty subdirs={non_empty_subdirs}")
            raise DirectoryConflictError(
                f"Initialization blocked: vault directory is not a clean Phase 0 empty skeleton "
                f"({'; '.join(reasons)}): {info.path}"
            )
        return info

    @staticmethod
    def assert_code_vault_separated(code_root: Path, vault_root: Path) -> None:
        """Ensure code root and vault root are physically distinct and non-nested."""
        resolved_code = Path(code_root).expanduser().resolve(strict=False)
        resolved_vault = Path(vault_root).expanduser().resolve(strict=False)

        if (
            resolved_code == resolved_vault
            or resolved_vault.is_relative_to(resolved_code)
            or resolved_code.is_relative_to(resolved_vault)
        ):
            raise PathBoundaryViolationError(
                f"Code root ({resolved_code}) and Memory-Vault root ({resolved_vault}) "
                f"must be physically separated and non-nested."
            )

    @staticmethod
    def assert_not_formal_vault(
        target: Path,
        *,
        formal_vault_root: Path = DEFAULT_VAULT_ROOT,
    ) -> None:
        """Guard for synthetic test suites: block any path inside the formal Memory-Vault."""
        resolved_target = Path(target).expanduser().resolve(strict=False)
        resolved_formal = Path(formal_vault_root).expanduser().resolve(strict=False)
        if resolved_target == resolved_formal or resolved_target.is_relative_to(resolved_formal):
            raise PathBoundaryViolationError(
                f"Test isolation violation: target path {resolved_target} points to or inside "
                f"formal Memory-Vault ({resolved_formal})."
            )

    @staticmethod
    def assert_safe_write_path(vault_root: Path, candidate: Path) -> Path:
        """Validate that a write destination stays inside ``vault_root`` and never touches ``frozen_capsules/``."""
        resolved_vault = Path(vault_root).expanduser().resolve(strict=False)
        cand = Path(candidate).expanduser()
        raw_target = cand if cand.is_absolute() else (resolved_vault / cand)
        resolved_target = raw_target.resolve(strict=False)

        if resolved_target == resolved_vault or not resolved_target.is_relative_to(resolved_vault):
            raise PathBoundaryViolationError(
                f"Write boundary violation: {candidate} resolves to {resolved_target}, "
                f"outside vault root {resolved_vault}."
            )

        legacy_frozen = (resolved_vault / LEGACY_FROZEN_DIR_NAME).resolve(strict=False)
        if resolved_target == legacy_frozen or resolved_target.is_relative_to(legacy_frozen):
            raise LegacyPlaceholderWriteError(
                f"D-2 violation: runtime writes into legacy empty placeholder directory "
                f"'{LEGACY_FROZEN_DIR_NAME}/' are forbidden ({resolved_target})."
            )

        return resolved_target

    @classmethod
    def initialize_vault_skeleton(
        cls,
        vault_root: Path,
        *,
        allow_existing_empty: bool = False,
        allow_phase0_empty_skeleton: bool = False,
    ) -> Path:
        """Safely create empty authoritative vault subdirectories after conflict checks pass.

        Does NOT create databases, keys, indexes, or business records.
        """
        cls.assert_vault_safe_to_initialize(
            vault_root,
            allow_existing_empty=allow_existing_empty,
            allow_phase0_empty_skeleton=allow_phase0_empty_skeleton,
        )
        root = Path(vault_root).expanduser()
        root.mkdir(parents=True, exist_ok=True)
        for dirname in AUTHORITATIVE_VAULT_DIRS:
            (root / dirname).mkdir(exist_ok=True)
        return root.resolve(strict=False)


@dataclass(frozen=True, slots=True)
class SynapseConfig:
    """Immutable runtime path configuration for Synapse-Core v2.1.2."""

    vault_root: Path
    code_root: Path = DEFAULT_CODE_ROOT
    enforce_separation: bool = True

    def __post_init__(self) -> None:
        raw_vault = Path(self.vault_root).expanduser()
        if raw_vault.is_symlink():
            raise PathBoundaryViolationError(
                f"Refusing symlink vault_root before path resolution: {raw_vault}"
            )
        resolved_vault = raw_vault.resolve(strict=False)
        resolved_code = Path(self.code_root).expanduser().resolve(strict=False)
        object.__setattr__(self, "vault_root", resolved_vault)
        object.__setattr__(self, "code_root", resolved_code)
        if self.enforce_separation:
            VaultPathGuard.assert_code_vault_separated(resolved_code, resolved_vault)

    @classmethod
    def from_env(
        cls,
        *,
        vault_root: Path | str | None = None,
        code_root: Path | str | None = None,
        enforce_separation: bool = True,
    ) -> SynapseConfig:
        """Construct configuration from explicit args, environment variables, or defaults."""
        resolved_vault = (
            Path(vault_root)
            if vault_root is not None
            else Path(os.environ.get(ENV_VAULT_PATH, str(DEFAULT_VAULT_ROOT)))
        )
        resolved_code = (
            Path(code_root)
            if code_root is not None
            else Path(os.environ.get(ENV_CODE_ROOT, str(DEFAULT_CODE_ROOT)))
        )
        return cls(
            vault_root=resolved_vault,
            code_root=resolved_code,
            enforce_separation=enforce_separation,
        )

    # --- Authoritative source-of-truth paths ---
    @property
    def core_self_dir(self) -> Path:
        return self.vault_root / "core_self"

    @property
    def capsules_dir(self) -> Path:
        return self.vault_root / "capsules"

    @property
    def review_inbox_dir(self) -> Path:
        return self.vault_root / "review_inbox"

    @property
    def backups_dir(self) -> Path:
        return self.vault_root / "backups"

    @property
    def audit_dir(self) -> Path:
        return self.vault_root / "audit"

    @property
    def state_events_path(self) -> Path:
        return self.audit_dir / "state_events.jsonl"

    @property
    def feedback_log_path(self) -> Path:
        return self.audit_dir / "feedback.jsonl"

    @property
    def vault_config_path(self) -> Path:
        return self.vault_root / "vault.yaml"

    @property
    def vault_keys_path(self) -> Path:
        return self.vault_root / "vault_keys.json"

    @property
    def legacy_frozen_capsules_dir(self) -> Path:
        return self.vault_root / LEGACY_FROZEN_DIR_NAME

    # --- Disposable derived paths (.synapse/) ---
    @property
    def derived_dir(self) -> Path:
        return self.vault_root / ".synapse"

    @property
    def index_db_path(self) -> Path:
        return self.derived_dir / "index.db"

    @property
    def tx_journal_path(self) -> Path:
        return self.derived_dir / "tx_journal.jsonl"

    @property
    def vault_lock_path(self) -> Path:
        return self.derived_dir / "vault.lock"

    @property
    def models_dir(self) -> Path:
        return self.derived_dir / "models"

    def resolve_write_path(self, candidate: Path | str) -> Path:
        """Resolve and validate a write path within this config's vault_root."""
        return VaultPathGuard.assert_safe_write_path(self.vault_root, Path(candidate))
