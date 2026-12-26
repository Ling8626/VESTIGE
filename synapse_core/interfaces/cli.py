"""Minimal lightweight CLI for Synapse-Core v2.1.2 (Tasks 1.6 & 2.4).

Provides ``rebuild-index`` and ``doctor`` using standard library ``argparse`` with
zero heavy ML or vector imports (strictly honoring the zero-cold-load CLI rule).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from synapse_core.config import ENV_VAULT_PATH, SynapseConfig
from synapse_core.doctor.health_check import DoctorError, run_health_check
from synapse_core.doctor.rebuilder import RebuildError, rebuild_index


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="synapse",
        description="Synapse-Core v2.1.2 local memory kernel CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_rebuild = sub.add_parser(
        "rebuild-index",
        help="Deterministically rebuild disposable .synapse/index.db from authoritative Vault files.",
    )
    p_rebuild.add_argument(
        "--vault",
        type=Path,
        default=None,
        help="Path to Memory-Vault directory (defaults to SYNAPSE_VAULT_PATH or project default).",
    )
    p_rebuild.add_argument(
        "--code-root",
        type=Path,
        default=None,
        help="Path to Synapse-Core code directory (defaults to SYNAPSE_CODE_ROOT or project default).",
    )
    p_rebuild.add_argument(
        "--wipe-derived",
        action="store_true",
        help="Delete the entire disposable .synapse/ directory before rebuilding.",
    )
    p_rebuild.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit deterministic JSON rebuild report to stdout.",
    )

    p_doctor = sub.add_parser(
        "doctor",
        help="Run read-only Memory Doctor 6-point health check and PRAGMA user_version check.",
    )
    p_doctor.add_argument(
        "--vault",
        type=Path,
        default=None,
        help="Path to Memory-Vault directory (defaults to SYNAPSE_VAULT_PATH or project default).",
    )
    p_doctor.add_argument(
        "--code-root",
        type=Path,
        default=None,
        help="Path to Synapse-Core code directory (defaults to SYNAPSE_CODE_ROOT or project default).",
    )
    p_doctor.add_argument(
        "--max-inbox-items",
        type=int,
        default=5,
        help="Maximum pending review_inbox YAML items before emitting a backlog warning (default: 5).",
    )
    p_doctor.add_argument(
        "--max-inbox-age-hours",
        type=float,
        default=72.0,
        help="Maximum age in hours for a pending review_inbox item before warning (default: 72).",
    )
    p_doctor.add_argument(
        "--strict",
        action="store_true",
        help="Return non-zero exit code when warnings are present in addition to errors.",
    )
    p_doctor.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit deterministic JSON health report to stdout.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if args.command == "rebuild-index":
        try:
            raw_vault = (
                Path(args.vault).expanduser()
                if args.vault is not None
                else (
                    Path(os.environ[ENV_VAULT_PATH]).expanduser()
                    if ENV_VAULT_PATH in os.environ
                    else None
                )
            )
            if raw_vault is not None and raw_vault.is_symlink():
                raise RebuildError(f"Refusing symlink vault path: {raw_vault}")
            cfg = SynapseConfig.from_env(
                vault_root=args.vault,
                code_root=args.code_root,
            )
            report = rebuild_index(cfg, wipe_derived_dir=bool(args.wipe_derived))
        except Exception as exc:
            print(f"ERROR: rebuild-index failed: {exc}", file=sys.stderr)
            return 1

        if args.as_json:
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(
                f"rebuild-index OK: vault={report.vault_root} "
                f"schema={report.previous_user_version}->{report.current_user_version} "
                f"capsules={report.capsules_rebuilt} nodes={report.nodes_rebuilt} "
                f"edges={report.edges_rebuilt} events={report.events_processed} "
                f"quarantined_events={len(report.quarantined_event_ids)} "
                f"elapsed_ms={report.elapsed_ms:.2f}"
            )
        return 0

    if args.command == "doctor":
        try:
            raw_vault = (
                Path(args.vault).expanduser()
                if args.vault is not None
                else (
                    Path(os.environ[ENV_VAULT_PATH]).expanduser()
                    if ENV_VAULT_PATH in os.environ
                    else None
                )
            )
            if raw_vault is not None and raw_vault.is_symlink():
                raise DoctorError(f"Refusing symlink vault path: {raw_vault}")
            cfg = SynapseConfig.from_env(
                vault_root=args.vault,
                code_root=args.code_root,
            )
            report = run_health_check(
                cfg,
                max_inbox_items=int(args.max_inbox_items),
                max_inbox_age_hours=float(args.max_inbox_age_hours),
            )
        except Exception as exc:
            print(f"ERROR: doctor failed: {exc}", file=sys.stderr)
            return 1

        if args.as_json:
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        else:
            status = "OK" if report.healthy else ("WARN" if report.error_count == 0 else "FAIL")
            print(
                f"doctor {status}: vault={report.vault_root} "
                f"schema={report.schema_user_version}/{report.expected_schema_user_version} "
                f"capsules={report.capsules_scanned} nodes={report.nodes_scanned} "
                f"inbox={report.review_inbox_count} "
                f"errors={report.error_count} warnings={report.warning_count} "
                f"elapsed_ms={report.elapsed_ms:.2f}"
            )
            for finding in report.findings:
                loc = finding.file_relpath or "-"
                nid = f" node={finding.node_id}" if finding.node_id else ""
                print(
                    f"  [{finding.severity.value.upper()}] {finding.check.value}/{finding.code} "
                    f"file={loc}{nid}: {finding.message}"
                )

        if report.error_count > 0 or (args.strict and report.warning_count > 0):
            return 1
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
