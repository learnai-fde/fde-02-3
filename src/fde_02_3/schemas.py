"""Pydantic schemas for pre-extracted PDF/OCR excerpts, table rows, and SQL results."""

from __future__ import annotations

import math
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def _require_finite(value: float, field_name: str) -> float:
    """Reject NaN and infinite floating-point values."""
    if not math.isfinite(value):
        raise ValueError(f"{field_name} must be finite")
    return value


def _require_non_blank(value: str, field_name: str) -> str:
    """Reject strings containing only whitespace."""
    if not value.strip():
        raise ValueError(f"{field_name} must not be blank")
    return value


class DocumentExcerpt(BaseModel):
    """Pre-extracted text excerpt from a PDF, table, or OCR-scanned document."""

    model_config = ConfigDict(extra="forbid", strict=True)

    excerpt_id: str = Field(min_length=1)
    source_name: str = Field(min_length=1)
    page_number: int = Field(ge=1)
    text: str = Field(min_length=1)
    ocr_confidence: float = Field(default=1.0, ge=0.0, le=1.0)

    @field_validator("excerpt_id", "source_name", "text")
    @classmethod
    def _validate_non_blank_str(cls, value: str, info) -> str:
        return _require_non_blank(value, info.field_name)

    @field_validator("ocr_confidence")
    @classmethod
    def _validate_finite_ocr(cls, value: float) -> float:
        return _require_finite(value, "ocr_confidence")


class TableRow(BaseModel):
    """Represents one row from a pre-extracted or relational table."""

    model_config = ConfigDict(extra="forbid", strict=True)

    table_name: str = Field(min_length=1)
    row_index: int = Field(ge=0)
    values: dict[str, Any]

    @field_validator("table_name")
    @classmethod
    def _validate_table_name(cls, value: str) -> str:
        return _require_non_blank(value, "table_name")

    @field_validator("values")
    @classmethod
    def _validate_scalar_values(cls, values: dict[str, Any]) -> dict[str, Any]:
        for column, value in values.items():
            _require_non_blank(column, "column name")
            if value is None or isinstance(value, bool):
                continue
            if isinstance(value, int):
                continue
            if isinstance(value, float):
                _require_finite(value, f"Column '{column}'")
                continue
            if isinstance(value, str):
                continue
            raise ValueError(
                f"Column '{column}' must contain a JSON-compatible scalar value"
            )
        return values


class ExcerptMatch(BaseModel):
    """Ranked document or OCR excerpt match with provenance and confidence flag."""

    model_config = ConfigDict(extra="forbid", strict=True)

    excerpt_id: str = Field(min_length=1)
    source_name: str = Field(min_length=1)
    page_number: int = Field(ge=1)
    score: float
    ocr_confidence: float = Field(ge=0.0, le=1.0)
    low_ocr_warning: bool
    text: str = Field(min_length=1)

    @field_validator("score", "ocr_confidence")
    @classmethod
    def _validate_finite_floats(cls, value: float, info) -> float:
        return _require_finite(value, info.field_name)


class QueryExecutionResult(BaseModel):
    """Validated result set returned by a safe read-only SQL query."""

    model_config = ConfigDict(extra="forbid", strict=True)

    sql: str = Field(min_length=1)
    row_count: int = Field(ge=0)
    columns: list[str]
    rows: list[dict[str, Any]]
    truncated: bool

    @field_validator("sql")
    @classmethod
    def _validate_sql_non_blank(cls, value: str) -> str:
        return _require_non_blank(value, "sql")

    @model_validator(mode="after")
    def _validate_result_consistency(self) -> "QueryExecutionResult":
        if self.row_count != len(self.rows):
            raise ValueError("row_count must match len(rows)")
        if len(self.columns) != len(set(self.columns)):
            raise ValueError("columns must contain unique names")
        expected_cols = set(self.columns)
        for row in self.rows:
            if set(row.keys()) != expected_cols:
                raise ValueError("Each row must contain the exact declared columns")
        return self
