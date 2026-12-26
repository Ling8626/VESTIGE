"""Reference read-only external JSONL importer for Synapse-Core v2.1.2 (Phase 4 / Task 4.5).

Demonstrates compliant external adapter design under ``adapters/README.md``:
- Strictly uses the public ``MemoryOS`` SDK only (NEVER imports ``synapse_core.storage``,
  ``sqlite3``, or ``apsw`` and NEVER writes directly to ``Memory-Vault`` files).
- Refuses symlinks (``is_symlink()`` + ``O_NOFOLLOW``), non-regular files, and oversized inputs.
- Blocks plaintext ``vault_secret`` lines and lets ``MemoryKernel`` Credential Firewall +
  ``CallerGuard`` enforce security boundaries without echoing secrets or raw keys in errors.
- Derives deterministic ULIDs and idempotency keys so re-importing the same file creates zero
  duplicate nodes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from synapse_core.interfaces.sdk import MemoryOS
from synapse_core.kernel.memory_kernel import RetainAction
from synapse_core.kernel.models import MemoryNode, PrivacyLevel
from synapse_core.kernel.rigor import RigorPolicyError, WriteSource
from synapse_core.kernel.security import (
    CallerAuthError,
    CallerPermissionError,
    CredentialFirewallError,
)

MAX_JSONL_BYTES = 16 * 1024 * 1024  # 16 MiB
DEFAULT_IMPORT_CREATED_AT = "2026-01-01T00:00:00Z"
_CROCKFORD_B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_FORBIDDEN_INPUT_KEYS: frozenset[str] = frozenset(
    {"caller", "verified_caller", "caller_token", "human_confirmed", "actor", "crypto_session"}
)


@dataclass(frozen=True, slots=True)
class ImportReport:
    """Sanitized summary of a read-only JSONL import batch (zero secret/credential echoes)."""

    total_lines: int
    imported_count: int
    routed_to_inbox_count: int
    skipped_count: int
    failed_count: int
    errors: tuple[str, ...]


def _deterministic_ulid(line_no: int, line_sha256: str) -> str:
    """Derive a valid 26-char Crockford Base32 ULID deterministically from line identity."""
    digest = hashlib.sha256(f"synapse-jsonl-ulid:{line_no}:{line_sha256}".encode("utf-8")).digest()
    value = int.from_bytes(digest[:16], "big")
    chars = ["0"] * 26
    for i in range(25, -1, -1):
        chars[i] = _CROCKFORD_B32[value & 0x1F]
        value >>= 5
    return "".join(chars)


def _read_safe_jsonl_lines(jsonl_path: Path | str) -> list[str]:
    path = Path(jsonl_path)
    if path.is_symlink():
        raise ValueError(f"Refusing symlink JSONL input: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        raise ValueError(f"Unable to open JSONL input safely (symlink or missing file): {path}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular JSONL input file: {path}")
        if st.st_size > MAX_JSONL_BYTES:
            raise ValueError(f"JSONL input exceeds maximum allowed size ({MAX_JSONL_BYTES} bytes).")
        with os.fdopen(fd, "rb", closefd=True) as fh:
            fd = -1
            raw_bytes = fh.read(MAX_JSONL_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw_bytes) > MAX_JSONL_BYTES:
        raise ValueError(f"JSONL input exceeds maximum allowed size ({MAX_JSONL_BYTES} bytes).")
    return raw_bytes.decode("utf-8").splitlines()


def _import_single_line(sdk: MemoryOS, line_no: int, raw_line: str) -> RetainAction:
    line_sha = hashlib.sha256(raw_line.encode("utf-8")).hexdigest()
    parsed: Any = json.loads(raw_line)
    if not isinstance(parsed, dict):
        raise ValueError("JSONL line must be a JSON object.")
    if any(str(k).strip().lower() in _FORBIDDEN_INPUT_KEYS for k in parsed):
        raise CallerPermissionError("Privilege or identity override field forbidden in JSONL input.")
    if str(parsed.get("privacy_level") or "").strip().lower() == PrivacyLevel.VAULT_SECRET.value:
        raise CallerPermissionError("Plaintext vault_secret import is forbidden via external adapter.")

    payload = dict(parsed)
    payload.setdefault("id", _deterministic_ulid(line_no, line_sha))
    payload.setdefault("created_at", DEFAULT_IMPORT_CREATED_AT)
    node = MemoryNode.model_validate(payload)
    result = sdk.retain(
        node,
        source=WriteSource.AI_CONVERSATION,
        human_confirmed=False,
        idempotency_key=f"jsonl-import:{line_no}:{line_sha[:32]}",
    )
    return result.action


def import_jsonl_via_sdk(
    sdk: MemoryOS,
    jsonl_path: Path | str,
    *,
    fail_fast: bool = False,
) -> ImportReport:
    """Import records from a local JSONL file strictly via ``MemoryOS.retain()``."""
    lines = _read_safe_jsonl_lines(jsonl_path)
    total = 0
    imported = 0
    routed = 0
    skipped = 0
    failed = 0
    errors: list[str] = []

    for line_no, raw_line in enumerate(lines, start=1):
        if not raw_line.strip():
            skipped += 1
            continue
        total += 1
        try:
            action = _import_single_line(sdk, line_no, raw_line)
            imported += 1
            if action == RetainAction.ROUTED_TO_REVIEW_INBOX:
                routed += 1
        except CredentialFirewallError as exc:
            failed += 1
            errors.append(
                f"line {line_no}: blocked by Credential Firewall (rules={list(exc.matched_rules)})"
            )
            if fail_fast:
                break
        except (
            CallerPermissionError,
            CallerAuthError,
            ValidationError,
            RigorPolicyError,
            json.JSONDecodeError,
            ValueError,
        ) as exc:
            failed += 1
            errors.append(f"line {line_no}: rejected ({type(exc).__name__})")
            if fail_fast:
                break

    return ImportReport(
        total_lines=total,
        imported_count=imported,
        routed_to_inbox_count=routed,
        skipped_count=skipped,
        failed_count=failed,
        errors=tuple(errors),
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="synapse-jsonl-importer",
        description="Read-only external JSONL importer for Synapse-Core (via MemoryOS SDK).",
    )
    parser.add_argument("--vault", type=Path, required=True, help="Target Memory-Vault path.")
    parser.add_argument("--input", type=Path, required=True, help="Local JSONL file to read.")
    parser.add_argument(
        "--token-env",
        default="SYNAPSE_CALLER_TOKEN",
        help="Environment variable holding the caller token (never pass tokens as CLI args).",
    )
    parser.add_argument("--fail-fast", action="store_true", help="Stop on first rejected line.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    token = os.environ.get(args.token_env, "")
    if not token.strip():
        print(f"Error: environment variable {args.token_env!r} is empty or unset.", file=sys.stderr)
        return 2
    sdk = MemoryOS.open(args.vault, caller_token=token)
    report = import_jsonl_via_sdk(sdk, args.input, fail_fast=args.fail_fast)
    print(
        json.dumps(
            {
                "total_lines": report.total_lines,
                "imported_count": report.imported_count,
                "routed_to_inbox_count": report.routed_to_inbox_count,
                "skipped_count": report.skipped_count,
                "failed_count": report.failed_count,
                "errors": list(report.errors),
            },
            ensure_ascii=False,
        )
    )
    return 0 if report.failed_count == 0 else 1


__all__ = ["ImportReport", "MAX_JSONL_BYTES", "build_arg_parser", "import_jsonl_via_sdk", "main"]

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
