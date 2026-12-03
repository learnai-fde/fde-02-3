# fde-02-3: Tables, PDFs, Scanned Docs & Text-to-SQL

Companion repository for LearnAI.dev: FDE Roadmap, Module 02.3.

## What This Project Demonstrates

- PDF, table, and OCR excerpt lookup: Searches document excerpts with page provenance and flags low-confidence OCR scans.
- Read-only SQL guardrails: Rejects write/DDL statements, stacked queries, and disallowed tables before execution.
- Safe SQLite query execution: Runs parameterized read-only queries with explicit row limits and truncation tracking.

## Project Structure

```text
fde-02-3/
├── .github/
│   └── workflows/
│       └── pytest.yml
├── .env.example
├── .gitignore
├── pyproject.toml
├── README.md
├── src/
│   └── fde_02_3/
│       ├── __init__.py
│       ├── docs_tables.py
│       ├── schemas.py
│       └── sql_guard.py
└── tests/
    ├── test_docs_tables.py
    └── test_sql_guard.py
