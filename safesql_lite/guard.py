"""Read-only SQL lexical/whitelist guard with mandatory tenant_id scoping & LIMIT enforcement."""

from __future__ import annotations

import re
from typing import Dict, Set, Tuple


class SQLSecurityError(ValueError):
    """Raised when SQL fails read-only or whitelist security checks."""


FORBIDDEN_WORDS: Set[str] = {
    "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "REPLACE", "TRUNCATE",
    "ATTACH", "DETACH", "PRAGMA", "VACUUM", "UNION", "INTO", "EXEC", "EXECUTE",
    "LOAD_EXTENSION", "EXPLAIN",
}
SYSTEM_TABLES: Set[str] = {"sqlite_master", "sqlite_schema", "information_schema", "pg_catalog"}


def validate_and_scope_sql(
    raw_sql: str,
    allowed_tables: Dict[str, Set[str]],
    tenant_id: str,
    max_limit: int = 500,
) -> Tuple[str, Tuple[str, ...]]:
    s = raw_sql.strip()
    if not s:
        raise SQLSecurityError("Empty SQL statement.")
    if s.endswith(";"):
        s = s[:-1].strip()
    if ";" in s:
        raise SQLSecurityError("Stacked multi-statements are blocked.")
    if "--" in s or "/*" in s or "*/" in s:
        raise SQLSecurityError("SQL comments are blocked.")
    if not re.match(r"^SELECT\s+", s, re.I):
        raise SQLSecurityError("Only single read-only SELECT statements are allowed.")
    if re.search(r"\bSELECT\s+\*\b", s, re.I) or re.search(r"^SELECT\s+\*", s, re.I):
        raise SQLSecurityError("Wildcard SELECT * is blocked; specify explicit columns.")

    upper = s.upper()
    for kw in FORBIDDEN_WORDS:
        if re.search(rf"\b{kw}\b", upper):
            raise SQLSecurityError(f"Forbidden SQL keyword blocked: {kw}")
    low = s.lower()
    for st in SYSTEM_TABLES:
        if st in low:
            raise SQLSecurityError(f"System table probe blocked: {st}")
    if re.search(r"\bOR\s+1\s*=\s*1\b", upper) or re.search(r"\bOR\s+TRUE\b", upper):
        raise SQLSecurityError("Tautology injection pattern blocked.")
    if len(re.findall(r"\bSELECT\b", upper)) > 1:
        raise SQLSecurityError("Nested subqueries are restricted.")

    tbl_match = re.findall(r"\b(?:FROM|JOIN)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+(?:AS\s+)?([A-Za-z_][A-Za-z0-9_]*))?", s, re.I)
    if not tbl_match:
        raise SQLSecurityError("Missing FROM table reference.")
    allowed_low = {k.lower(): {c.lower() for c in v} for k, v in allowed_tables.items()}
    stop = {"WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "INNER", "LEFT", "JOIN", "ON"}
    preds = []
    params = []
    for tbl, alias in tbl_match:
        tlow = tbl.lower()
        if tlow not in allowed_low:
            raise SQLSecurityError(f"Unauthorized table: {tbl}")
        a = alias if alias and alias.upper() not in stop else tbl
        preds.append(f"{a}.tenant_id = ?")
        params.append(tenant_id)

    m_lim = re.search(r"\bLIMIT\s+(\d+)\s*$", s, re.I)
    limit = max_limit
    if m_lim:
        limit = min(max(1, int(m_lim.group(1))), max_limit)
        s = s[: m_lim.start()].strip()

    m_tail = re.search(r"\b(GROUP\s+BY|HAVING|ORDER\s+BY)\b", s, re.I)
    head, tail = (s[: m_tail.start()].strip(), s[m_tail.start() :].strip()) if m_tail else (s, "")
    scope = " AND ".join(preds)
    if re.search(r"\bWHERE\b", head, re.I):
        m_w = re.search(r"\bWHERE\b", head, re.I)
        head = f"{head[:m_w.end()]} ({scope}) AND ({head[m_w.end():].strip()})"
    else:
        head = f"{head} WHERE ({scope})"
    return f"{head} {tail} LIMIT {limit}".replace("  ", " ").strip(), tuple(params)
