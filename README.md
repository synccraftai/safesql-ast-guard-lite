# safesql-ast-guard-lite

Lightweight, zero-dependency Python read-only SQL whitelist & mandatory `tenant_id` isolation guard for LLM NL2SQL pipelines.

- Blocks DDL/DML (`DROP`, `DELETE`, `UPDATE`, `INSERT`, `PRAGMA`, `UNION`), comments (`--`, `/* */`), stacked multi-statements, `SELECT *`, tautologies (`OR 1=1`), nested subqueries, and system tables.
- Automatically injects parameterized `tenant_id = ?` scoping and caps `LIMIT <= 500`.

## Quick Start

```bash
pytest -v
python -m safesql_lite.cli --sql "SELECT order_id, amount_usd FROM orders WHERE status = 'paid'" --tenant acme
```

## Free Browser Lab & Full Pro Kit

- Try SQL on local CSV/JSON files with zero uploads: [CSV & JSON SQL Query Lab](https://synccraftai.xyz/csv-sql-lab/)
- Browse self-hosted Python & automation kits: [SyncCraftAI Store](https://synccraftai.xyz/store/)
- Maintainer: Alex Lin (`hello@synccraftai.xyz`) · MIT License
