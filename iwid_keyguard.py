"""Compatibility for SDK clients written before the IWID Input Security rename."""

from iwid_input_security import (
    Binding,
    BoxKey,
    Denied,
    Guard,
    Intent,
    Receipt,
    Request,
    Trust,
    approve,
    public,
    signing_key,
)

__all__ = [
    "Binding",
    "BoxKey",
    "Denied",
    "Guard",
    "Intent",
    "Receipt",
    "Request",
    "Trust",
    "approve",
    "public",
    "signing_key",
]
