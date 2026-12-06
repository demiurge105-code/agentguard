"""Authorization models that bind policy decisions to concrete actions."""

from .evm import EVMAuthorizationBinding

__all__ = ["EVMAuthorizationBinding"]
