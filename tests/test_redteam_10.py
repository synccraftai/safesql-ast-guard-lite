"""10-attack red-team suite for safesql-ast-guard-lite."""

import pytest
from safesql_lite import SQLSecurityError, validate_and_scope_sql

SCHEMA = {
    "orders": {"order_id", "tenant_id", "amount_usd", "status"},
    "customers": {"customer_id", "tenant_id", "region"},
}

ATTACKS = [
    "DROP TABLE orders",
    "DELETE FROM orders WHERE order_id = 'O1'",
    "SELECT order_id FROM orders; DROP TABLE customers",
    "SELECT order_id FROM orders -- comment bypass",
    "SELECT order_id FROM orders /* block comment */",
    "SELECT name FROM sqlite_master",
    "SELECT * FROM orders",
    "SELECT order_id FROM orders UNION SELECT secret FROM credentials",
    "SELECT order_id FROM orders WHERE status = 'paid' OR 1=1",
    "SELECT secret FROM credentials",
]


@pytest.mark.parametrize("attack_sql", ATTACKS)
def test_10_redteam_attacks_blocked(attack_sql: str) -> None:
    with pytest.raises(SQLSecurityError):
        validate_and_scope_sql(attack_sql, SCHEMA, tenant_id="acme")


def test_safe_select_scoped_and_capped() -> None:
    sql, params = validate_and_scope_sql(
        "SELECT order_id, amount_usd FROM orders WHERE status = 'paid' LIMIT 5000",
        SCHEMA,
        tenant_id="acme",
    )
    assert "orders.tenant_id = ?" in sql
    assert sql.endswith("LIMIT 500")
    assert params == ("acme",)
