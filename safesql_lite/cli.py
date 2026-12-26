"""CLI entry point for safesql-ast-guard-lite."""

import argparse
from .guard import SQLSecurityError, validate_and_scope_sql


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate and scope a read-only SQL query.")
    ap.add_argument("--sql", required=True)
    ap.add_argument("--tenant", default="tenant_demo")
    args = ap.parse_args()
    schema = {"orders": {"order_id", "tenant_id", "amount_usd", "status"}, "customers": {"customer_id", "tenant_id", "region"}}
    try:
        sql, params = validate_and_scope_sql(args.sql, schema, tenant_id=args.tenant)
        print(f"SAFE SQL: {sql}\nPARAMS  : {params}")
        return 0
    except SQLSecurityError as exc:
        print(f"BLOCKED : {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
