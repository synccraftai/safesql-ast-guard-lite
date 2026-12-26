"""safesql-ast-guard-lite: zero-dependency read-only SQL whitelist & tenant isolation."""

from .guard import SQLSecurityError, validate_and_scope_sql

__all__ = ["SQLSecurityError", "validate_and_scope_sql"]
