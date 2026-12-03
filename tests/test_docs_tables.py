"""Tests for PDF, table, and OCR-scanned document excerpt search."""

import pytest
from pydantic import ValidationError

from fde_02_3.docs_tables import search_document_excerpts
from fde_02_3.schemas import DocumentExcerpt


def test_search_document_excerpts_flags_low_ocr_confidence() -> None:
    excerpts = [
        DocumentExcerpt(
            excerpt_id="scan-1",
            source_name="Customs_Manifest_Scan.pdf",
            page_number=3,
            text="Container seal 88412 verified at customs inspection gate.",
            ocr_confidence=0.58,
        ),
        DocumentExcerpt(
            excerpt_id="pdf-1",
            source_name="Rate_Card_2026.pdf",
            page_number=1,
            text="Express freight surcharge applies to priority customs clearance.",
            ocr_confidence=0.96,
        ),
    ]

    results = search_document_excerpts("customs", excerpts, top_k=2, min_ocr_confidence=0.75)
    assert len(results) == 2
    by_id = {r.excerpt_id: r for r in results}
    assert by_id["scan-1"].low_ocr_warning is True
    assert by_id["scan-1"].page_number == 3
    assert by_id["pdf-1"].low_ocr_warning is False


def test_document_excerpt_schema_rejects_invalid_ocr_confidence() -> None:
    with pytest.raises(ValidationError):
        DocumentExcerpt(
            excerpt_id="e-1",
            source_name="Doc.pdf",
            page_number=1,
            text="Valid text",
            ocr_confidence=1.5,
        )
