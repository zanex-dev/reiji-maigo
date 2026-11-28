"""Mixed CJK Bigram + ASCII identifier tokenizer and safe FTS5 query builder."""

from __future__ import annotations

import re
import unicodedata

# Match contiguous CJK/Hangul runs OR Unicode word runs outside that bigram range.
_SEGMENT_RE = re.compile(
    r"(?P<cjk>[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af]+)"
    r"|(?P<word>[^\W\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af]+)"
)


def _normalize_text(text: str) -> str:
    """Fold Unicode combining accents via NFKD->strip->NFKC while preserving Kana voiced marks."""
    decomposed = unicodedata.normalize("NFKD", text)
    stripped = "".join(
        ch
        for ch in decomposed
        if not unicodedata.combining(ch) or ch in ("\u3099", "\u309a")
    )
    return unicodedata.normalize("NFKC", stripped)


def _cjk_bigrams(run: str) -> list[str]:
    """Slice a contiguous CJK run into overlapping 2-char bigrams, keeping single chars."""
    if len(run) <= 1:
        return [run]
    return [run[i : i + 2] for i in range(len(run) - 1)]


def tokenize_for_fts(text: str, *, include_unigrams: bool = False) -> str:
    """Tokenize mixed CJK/English text into space-separated tokens for unicode61 FTS5.

    - Contiguous CJK runs of length >= 2 are sliced into overlapping 2-character bigrams.
    - Single CJK characters (length == 1) are preserved as-is so single-char queries still work.
    - ASCII alphanumeric/underscore identifiers are preserved in lowercase.
    - When ``include_unigrams=True``, deduplicated single CJK characters from runs of length >= 2
      are appended at the end so bigram phrase adjacency stays intact while single-char CJK
      queries hit the FTS5 index directly.
    """
    if not text:
        return ""

    normalized = _normalize_text(text)
    tokens: list[str] = []
    unigrams: list[str] = []
    seen_single_chars: set[str] = set()

    for match in _SEGMENT_RE.finditer(normalized):
        cjk = match.group("cjk")
        if cjk is not None:
            tokens.extend(_cjk_bigrams(cjk))
            if include_unigrams:
                if len(cjk) == 1:
                    seen_single_chars.add(cjk)
                else:
                    for ch in cjk:
                        if ch not in seen_single_chars:
                            seen_single_chars.add(ch)
                            unigrams.append(ch)
        else:
            word = match.group("word")
            if word:
                tokens.append(word.lower())

    if unigrams:
        tokens.extend(unigrams)
    return " ".join(tokens)


def extract_single_cjk_fallback_terms(query: str) -> list[str]:
    """Return deduplicated query terms when query contains a single-char CJK segment.

    Returns an empty list when no single-char CJK segment is present so non-unigram
    queries never trigger a LIKE fallback scan.
    """
    if not query or not query.strip():
        return []

    normalized = _normalize_text(query)
    terms: list[str] = []
    seen: set[str] = set()
    has_single_cjk = False

    for match in _SEGMENT_RE.finditer(normalized):
        cjk = match.group("cjk")
        if cjk is not None:
            if len(cjk) == 1:
                has_single_cjk = True
            term = cjk
        else:
            word = match.group("word")
            if not word:
                continue
            term = word.lower()

        if term not in seen:
            seen.add(term)
            terms.append(term)

    return terms if has_single_cjk else []


def build_fts_query(query: str) -> str:
    """Safely escape user input into an FTS5 MATCH boolean phrase expression.

    Every extracted segment is double-quoted so FTS5 operators (AND/OR/NOT/NEAR),
    wildcards (*), column prefixes (:), and unbalanced quotes cannot inject syntax errors.
    Contiguous CJK runs become exact bigram phrases (e.g. "配额问题" -> '"配额 额问 问题"'),
    while 2-char CJK words directly hit the Bigram FTS5 index (e.g. "配额" -> '"配额"').
    """
    if not query or not query.strip():
        return ""

    normalized = _normalize_text(query)
    clauses: list[str] = []
    seen: set[str] = set()

    for match in _SEGMENT_RE.finditer(normalized):
        cjk = match.group("cjk")
        if cjk is not None:
            bigrams = _cjk_bigrams(cjk)
            phrase = " ".join(bigrams)
            clause = f'"{phrase}"'
        else:
            word = match.group("word")
            if not word:
                continue
            escaped = word.lower().replace('"', '""')
            clause = f'"{escaped}"'

        if clause not in seen:
            seen.add(clause)
            clauses.append(clause)

    return " AND ".join(clauses)
