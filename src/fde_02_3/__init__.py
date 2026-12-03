"""Module 02.3: Tables, PDFs, Scanned Docs & Text-to-SQL."""

from fde_02_3.docs_tables import search_document_excerpts
from fde_02_3.schemas import DocumentExcerpt, ExcerptMatch, QueryExecutionResult
from fde_02_3.sql_guard import execute_safe_read_only_query, validate_read_only_sql

__all__ = [
    "DocumentExcerpt",
    "ExcerptMatch",
    "QueryExecutionResult",
    "execute_safe_read_only_query",
    "search_document_excerpts",
    "validate_read_only_sql",
]
