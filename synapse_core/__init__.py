"""Synapse-Core v2.1.2 package root.

Importing this package performs zero filesystem mutations and never touches
the formal Memory-Vault directory.
"""

from __future__ import annotations

from synapse_core.config import (
    AUTHORITATIVE_VAULT_DIRS,
    DEFAULT_CODE_ROOT,
    DEFAULT_VAULT_ROOT,
    LEGACY_FROZEN_DIR_NAME,
    PHASE0_EMPTY_SKELETON_DIRS,
    DirectoryConflictError,
    DirectoryInspection,
    LegacyPlaceholderWriteError,
    PathBoundaryViolationError,
    PathSafetyError,
    SynapseConfig,
    VaultPathGuard,
)

__version__ = "2.2.0"
ARCHITECTURE_VERSION = "2.1.2"
SCHEMA_VERSION = "2.1.2"

__all__ = [
    "__version__",
    "ARCHITECTURE_VERSION",
    "SCHEMA_VERSION",
    "AUTHORITATIVE_VAULT_DIRS",
    "DEFAULT_CODE_ROOT",
    "DEFAULT_VAULT_ROOT",
    "LEGACY_FROZEN_DIR_NAME",
    "PHASE0_EMPTY_SKELETON_DIRS",
    "DirectoryConflictError",
    "DirectoryInspection",
    "LegacyPlaceholderWriteError",
    "PathBoundaryViolationError",
    "PathSafetyError",
    "SynapseConfig",
    "VaultPathGuard",
]
