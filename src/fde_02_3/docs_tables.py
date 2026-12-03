"""Deterministic lookup over PDF, table, and OCR-scanned document excerpts."""

from __future__ import annotations

import math
import re

from fde_02_3.schemas import DocumentExcerpt, ExcerptMatch, _require_non_blank


def _tokens(text: str) -> set[str]:
    """Extract lowercase alphanumeric/underscore tokens."""
    return set(re.findall(r"[a-z0-9_]+", text.lower()))


def search_document_excerpts(
    query: str,
    excerpts: list[DocumentExcerpt],
    top_k: int = 5,
    min_ocr_confidence: float = 0.75,
) -> list[ExcerptMatch]:
    """Rank matching document/OCR excerpts and flag low OCR confidence."""
    _require_non_blank(query, "query")
    if top_k < 1:
        raise ValueError("top_k must be at least 1")
    if not math.isfinite(min_ocr_confidence) or not (0.0 <= min_ocr_confidence <= 1.0):
        raise ValueError("min_ocr_confidence must be finite and within [0.0, 1.0]")

    q_toks = _tokens(query)
    if not q_toks or not excerpts:
        return []

    matches: list[ExcerptMatch] = []
    for exc in excerpts:
        e_toks = _tokens(exc.text)
        overlap = len(q_toks.intersection(e_toks))
        if overlap == 0:
            continue
        score = overlap / math.sqrt(len(e_toks) if e_toks else 1)
        matches.append(
            ExcerptMatch(
                excerpt_id=exc.excerpt_id,
                source_name=exc.source_name,
                page_number=exc.page_number,
                score=score,
                ocr_confidence=exc.ocr_confidence,
                low_ocr_warning=(exc.ocr_confidence < min_ocr_confidence),
                text=exc.text,
            )
        )

    matches.sort(key=lambda item: (-item.score, item.excerpt_id))
    return matches[:top_k]
