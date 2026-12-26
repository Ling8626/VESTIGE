"""FTS5 Chinese pre-tokenizer and collision-free model normalizer (Synapse-Core v2.1.2).

Implements ``docs/ARCHITECTURE_v2.1.md`` (§4.3, §5.2, M-03, P-03, P-04):
- Collision-free model separator normalization strictly scoped to the supported
  separator set: ``_``, ``-``, ``*`` / ``×`` / digit-sandwiched ASCII ``x``/``X``,
  ``.``, ``/`` (explicitly NOT claiming lossless encoding across arbitrary Unicode).
- Shared normalization function invoked identically on BOTH indexing and querying.
- Three-column FTS5 tokenization:
  * ``fts_model_exact``: complete normalized model/spec tokens ONLY (no isolated
    numbers, single characters, dates, or plain prose words/fragments).
  * ``fts_title_tokens`` / ``fts_body_tokens``: CJK overlapping 2-grams +
    normalized ASCII/model tokens separated by ``__seg__`` across paragraph,
    newline, and clause/sentence boundaries to block cross-boundary phrase matches.
- Fixed global lexical score mapping ``s_lex(d) = max(0, -bm25(d)) / (1 + max(0, -bm25(d)))``
  (strictly forbidding per-query dynamic Min-Max normalization).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

SCORING_CONFIG_VERSION = "lexical-v2.1.2-1"
SEGMENT_BOUNDARY_TOKEN = "__seg__"

# Supported model separator set per ARCHITECTURE §4.3 P-03.
SUPPORTED_MODEL_SEPARATORS: tuple[str, ...] = ("_", "-", "*", "×", "x", ".", "/")

# Column BM25 weights: (node_id UNINDEXED, fts_model_exact, fts_title_tokens, fts_body_tokens)
CUSTOM_BM25_WEIGHTS: tuple[float, float, float, float] = (0.0, 5.0, 2.0, 1.0)
# Native trigram BM25 weights: (node_id UNINDEXED, title, body)
TRIGRAM_BM25_WEIGHTS: tuple[float, float, float] = (0.0, 2.0, 1.0)

# Boundary split: newlines, CJK/ASCII clause punctuation, or sentence-ending ASCII dot.
_SEGMENT_SPLIT_RE = re.compile(
    r"(?:[\r\n。！？；，,;!?：:（）()【】\[\]「」《》“”\"'、—…·]+|\.(?=\s|$))"
)

# Contiguous CJK Han runs OR contiguous ASCII/× alphanumeric-separator runs
# (allowing repeated literal underscores such as MOD__01 while still splitting '--').
_TOKEN_RUN_RE = re.compile(
    r"[\u4e00-\u9fff\u3400-\u4dbf]+|[A-Za-z0-9]+(?:(?:[-.*×/]|_+)[A-Za-z0-9]+)*"
)

_CJK_RUN_RE = re.compile(r"\A[\u4e00-\u9fff\u3400-\u4dbf]+\Z")
_ASCII_TOKEN_RE = re.compile(r"\A[A-Za-z0-9]+(?:(?:[-.*×/]|_+)[A-Za-z0-9]+)*\Z")
_DIGIT_SANDWICH_X_RE = re.compile(r"(\d+)[xX](\d+[a-z]*)")
_PURE_DIGITS_RE = re.compile(r"\A\d+\Z")
_PURE_DECIMAL_RE = re.compile(r"\A\d+\.\d+\Z")
_PURE_ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
_PURE_ALPHA_RE = re.compile(r"\A[A-Za-z]+\Z")
_HAS_MODEL_SEP_RE = re.compile(r"[-_.*×/]")
_HAS_ALPHA_RE = re.compile(r"[A-Za-z]")
_HAS_DIGIT_RE = re.compile(r"\d")


@dataclass(frozen=True, slots=True)
class TokenizedDocument:
    """Pre-tokenized 3-column FTS5 payload for a single non-secret document."""

    fts_model_exact: str
    fts_title_tokens: str
    fts_body_tokens: str


def bm25_to_lexical_score(raw_bm25: float) -> float:
    """Map SQLite FTS5 ``bm25()`` (more negative = better) to fixed global ``[0, 1)``.

    Implements ARCHITECTURE §5.2 P-04:
        s_lex(d) = max(0, -bm25(d)) / (1 + max(0, -bm25(d)))
    Never performs per-query Min-Max normalization.
    """
    pos = max(0.0, -float(raw_bm25))
    return pos / (1.0 + pos)


def normalize_model_token(raw_token: str) -> str:
    """Normalize an ASCII/model token using collision-free supported-separator encoding.

    Scope (P-03): collision-free ONLY across the project-supported separator set
    (``_``, ``-``, ``*``/``×``/digit-sandwiched ``x``, ``.``, ``/``).

    Encoding rules (applied in strict order on lowercased input):
    1. Literal ``_`` -> ``__`` (prevents collision between ``M3_H_10`` and ``M3-10``)
    2. ``-`` -> ``_h_``
    3. ``*`` / ``×`` -> ``_x_``
    4. Digit-sandwiched ASCII ``x`` (``\\d+[xX]\\d+[a-z]*``) -> ``_x_``
       (unifies ``2x12S`` == ``2*12S`` == ``2×12S`` without mutating ``X7`` / ``EXW``)
    5. ``.`` -> ``_d_`` (keeps ``v2.1`` distinct from ``v2.10``)
    6. ``/`` -> ``_s_`` (e.g. ``12/142`` -> ``12_s_142``)
    """
    s = raw_token.strip().lower()
    if not s:
        return ""
    # Step 1: Escape literal underscores FIRST before introducing single-underscore tags.
    s = s.replace("_", "__")
    # Step 2-3 & 5-6: Independent tags per supported separator.
    s = s.replace("-", "_h_")
    s = s.replace("*", "_x_")
    s = s.replace("×", "_x_")
    s = s.replace(".", "_d_")
    s = s.replace("/", "_s_")
    # Step 4: Unify digit-sandwiched ASCII 'x' (iterated to handle chained dims like 10x20x30).
    while True:
        updated = _DIGIT_SANDWICH_X_RE.sub(r"\1_x_\2", s)
        if updated == s:
            break
        s = updated
    return s


def is_model_token(raw_token: str) -> bool:
    """Return True iff ``raw_token`` qualifies as a structured model/spec token for ``fts_model_exact``.

    Explicitly rejects:
    - single characters (e.g. ``a``, ``X``, ``7``)
    - isolated integers (e.g. ``120``, ``2026``)
    - plain decimal quantities (e.g. ``3.50``, ``0.85``)
    - plain ISO dates (e.g. ``2026-12-11``)
    - pure alphabetic prose words/acronyms without model separators (e.g. ``EXW``, ``DDP``, ``Pro``)
    """
    tok = raw_token.strip()
    if len(tok) < 2 or not _ASCII_TOKEN_RE.fullmatch(tok):
        return False
    if _PURE_DIGITS_RE.fullmatch(tok):
        return False
    if _PURE_DECIMAL_RE.fullmatch(tok):
        return False
    if _PURE_ISO_DATE_RE.fullmatch(tok):
        return False
    if _PURE_ALPHA_RE.fullmatch(tok):
        return False
    if _HAS_MODEL_SEP_RE.search(tok):
        return True
    if _DIGIT_SANDWICH_X_RE.search(tok.lower()):
        return True
    # Compact alphanumeric model code containing both ASCII letters and digits (e.g. X7, K12, H100).
    return bool(_HAS_ALPHA_RE.search(tok) and _HAS_DIGIT_RE.search(tok))


def _cjk_ngrams(run: str) -> list[str]:
    if len(run) <= 1:
        return [run]
    return [run[i : i + 2] for i in range(len(run) - 1)]


def tokenize_text_field(text: str) -> tuple[str, list[str]]:
    """Tokenize a text field into ``(space_joined_tokens_with_seg, normalized_exact_models)``."""
    if not text:
        return "", []

    segment_strings: list[str] = []
    exact_models: list[str] = []

    for raw_seg in _SEGMENT_SPLIT_RE.split(text):
        seg_tokens: list[str] = []
        for match in _TOKEN_RUN_RE.finditer(raw_seg):
            run = match.group(0)
            if _CJK_RUN_RE.fullmatch(run):
                seg_tokens.extend(_cjk_ngrams(run))
            else:
                norm = normalize_model_token(run)
                if not norm:
                    continue
                seg_tokens.append(norm)
                if is_model_token(run):
                    exact_models.append(norm)
        if seg_tokens:
            segment_strings.append(" ".join(seg_tokens))

    joined = f" {SEGMENT_BOUNDARY_TOKEN} ".join(segment_strings)
    return joined, exact_models


def extract_normalized_models(text: str) -> list[str]:
    """Extract deduplicated normalized exact model tokens from ``text`` in appearance order."""
    _tokens, models = tokenize_text_field(text)
    return list(dict.fromkeys(models))


def tokenize_document(title: str, content: str) -> TokenizedDocument:
    """Produce the 3-column FTS5 payload for a non-secret node's title and content."""
    title_tokens, title_models = tokenize_text_field(title)
    body_tokens, body_models = tokenize_text_field(content)
    dedup_models = list(dict.fromkeys([*title_models, *body_models]))
    return TokenizedDocument(
        fts_model_exact=" ".join(dedup_models),
        fts_title_tokens=title_tokens,
        fts_body_tokens=body_tokens,
    )


def _quote_fts5_term(term: str) -> str:
    escaped = term.replace('"', '""')
    return f'"{escaped}"'


def build_custom_fts5_query(query: str, *, exact_model_only: bool = False) -> str | None:
    """Compile a user query into a safe FTS5 MATCH expression for the custom 3-column index.

    Uses the exact same segmentation, CJK 2-gram phrase, and ``normalize_model_token``
    pipeline as document indexing:
    - Each contiguous whitespace-free chunk (including CJK runs >= 3 chars and mixed
      no-space strings like ``采用DDP条款`` or ``车型T3-Pro配置``) compiles into a single
      adjacent FTS5 phrase so tokens scattered across fields/paragraphs cannot falsely match.
    - Distinct whitespace-separated chunks join with ``AND``.
    - Model tokens compile to exact normalized tokens (never prefixes or split fragments);
      when ``exact_model_only=True``, queries strictly target ``fts_model_exact`` and
      return ``None`` if no valid model token is present.
    """
    if not query or not query.strip():
        return None

    clauses: list[str] = []
    seen: set[str] = set()

    def _add(clause: str) -> None:
        if clause not in seen:
            seen.add(clause)
            clauses.append(clause)

    for raw_seg in _SEGMENT_SPLIT_RE.split(query):
        for chunk in raw_seg.split():
            chunk_tokens: list[str] = []
            chunk_models: list[str] = []
            for match in _TOKEN_RUN_RE.finditer(chunk):
                run = match.group(0)
                if _CJK_RUN_RE.fullmatch(run):
                    if exact_model_only:
                        continue
                    chunk_tokens.extend(_cjk_ngrams(run))
                else:
                    norm = normalize_model_token(run)
                    if not norm:
                        continue
                    if is_model_token(run):
                        chunk_models.append(norm)
                        if not exact_model_only:
                            chunk_tokens.append(norm)
                    else:
                        if exact_model_only:
                            continue
                        chunk_tokens.append(norm)

            if exact_model_only:
                for m in chunk_models:
                    _add(f"fts_model_exact : {_quote_fts5_term(m)}")
            else:
                if chunk_tokens:
                    _add(_quote_fts5_term(" ".join(chunk_tokens)))
                if len(chunk_tokens) > 1:
                    for m in chunk_models:
                        _add(f"fts_model_exact : {_quote_fts5_term(m)}")

    if not clauses:
        return None
    return " AND ".join(clauses)


def build_trigram_fts5_query(query: str) -> str | None:
    """Compile a user query into a safe FTS5 MATCH expression for native ``trigram``."""
    stripped = query.strip()
    if not stripped:
        return None
    parts = [p for p in stripped.split() if p]
    if not parts:
        return None
    return " AND ".join(_quote_fts5_term(part) for part in parts)


__all__ = [
    "CUSTOM_BM25_WEIGHTS",
    "SCORING_CONFIG_VERSION",
    "SEGMENT_BOUNDARY_TOKEN",
    "SUPPORTED_MODEL_SEPARATORS",
    "TRIGRAM_BM25_WEIGHTS",
    "TokenizedDocument",
    "bm25_to_lexical_score",
    "build_custom_fts5_query",
    "build_trigram_fts5_query",
    "extract_normalized_models",
    "is_model_token",
    "normalize_model_token",
    "tokenize_document",
    "tokenize_text_field",
]
