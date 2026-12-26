# Contributing to VESTIGE (Synapse-Core)

Thank you for your interest in contributing to **VESTIGE** (*What remains of who we were.*), powered by the **Synapse-Core v2.1.2** kernel.

## Development Setup

Python **3.12+** is required (tested on Python 3.12–3.14). Node.js (v20+) is used for JavaScript syntax and sandbox UI verification.

```bash
git clone https://github.com/Ling8626/VESTIGE.git
cd VESTIGE
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"
```

## Running Verification Suites

Before opening a pull request, ensure every check below passes cleanly:

```bash
# 1. JavaScript & launcher script syntax checks
node --check web_explorer/inbox.js web_explorer/explorer.js web_explorer/graph.js
bash -n install.command && bash -n start_explorer.command

# 2. Full unit test suite
pytest -q tests/unit/

# 3. Deterministic Memory Evaluation gates (Eval-1..4b + offline Eval-6)
pytest -q \
  tests/eval_suite/test_eval_phase1.py \
  tests/eval_suite/test_eval_phase2.py \
  tests/eval_suite/test_eval_phase3.py \
  tests/eval_suite/test_eval_phase4_acl.py \
  tests/eval_suite/test_eval_phase4_ir.py

# 4. CLI entrypoint check independent of working directory
(cd /tmp && synapse --help && synapse-mcp --help && synapse-explorer --help)
```

*(Optional local stress suites: `tests/eval_suite/test_scale_perf.py` and `tests/eval_suite/test_multi_agent_and_migration.py` run N=10,000 scale and multi-process spawn stress tests locally.)*

## Core Engineering Rules

Please adhere to [`AGENTS.md`](./AGENTS.md) and [`docs/ARCHITECTURE_v2.1.md`](./docs/ARCHITECTURE_v2.1.md):

1. **Domain-Agnostic Kernel**: Do not introduce industry- or profession-specific rules into `synapse_core/`. All tests and fixtures must remain synthetic and domain-agnostic.
2. **Authoritative Files First**: Never mutate authoritative Markdown/YAML/JSONL files to work around a derived SQLite bug. Everything under `.synapse/` must remain rebuildable via `synapse rebuild-index`.
3. **Global Lock Order**: Always acquire `VaultFileLock` before `SQLite BEGIN IMMEDIATE`.
4. **Zero Test Pollution**: All tests must run exclusively inside `pytest tmp_path` and never touch any real user vault.
5. **Web Explorer Security Hygiene**:
   - Zero external CDNs, fonts, scripts, or image URLs.
   - Zero `.innerHTML`, `.outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, or `new Function` (use `textContent` and `createElement` / `createElementNS`).
   - Zero `localStorage` or `sessionStorage` persistence.
6. **Zero Cold-Load CLI**: Keep `synapse doctor` and `synapse rebuild-index` lightweight—do not add top-level imports of `starlette`, `uvicorn`, `mcp`, `onnxruntime`, `tokenizers`, `numpy`, or `apsw` along the CLI path.
7. **Engineering Honesty**: Do not claim benchmarks, metrics, or security guarantees that are not backed by automated tests.

## Pull Request Checklist

- [ ] New behavior includes unit tests (and Eval tests for security/storage invariants).
- [ ] All unit tests, deterministic Eval tests, JS checks, and shell syntax checks pass.
- [ ] No real tokens, `vault.yaml`, `.db` files, model weights, or personal absolute home paths are committed.
- [ ] `CHANGELOG.md` updated if user-facing behavior changes.
