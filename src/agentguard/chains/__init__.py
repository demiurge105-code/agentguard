"""Chain-specific identifiers, transaction models, and address handling.

The first supported namespace is EVM (CAIP-2 eip155).
"""

from .identifiers import normalize_chain_id
from .evm import normalize_evm_address
from .recipients import normalize_recipient
from .transactions import EVMTransaction
from .reorg import ReorgEvidenceResult, ReorgOutcome
from .rpc import (
    ChainStateVerifier,
    JSONRPCConfig,
    JSONRPCProvider,
    ProviderIdentity,
    RPCBlock,
    RPCBlockTransaction,
    RPCBlockTransactions,
    RPCProvider,
    RPCErrorCode,
    RPCProviderError,
    RPCReceipt,
    RPCTransaction,
    VerifiedChainState,
    VerifierConfig,
    SEPOLIA_CHAIN_ID,
    parse_quantity,
)

__all__ = [
    "EVMTransaction",
    "ReorgEvidenceResult",
    "ReorgOutcome",
    "ChainStateVerifier",
    "JSONRPCConfig",
    "JSONRPCProvider",
    "ProviderIdentity",
    "RPCBlock",
    "RPCBlockTransaction",
    "RPCBlockTransactions",
    "RPCProvider",
    "RPCErrorCode",
    "RPCProviderError",
    "RPCReceipt",
    "RPCTransaction",
    "VerifiedChainState",
    "VerifierConfig",
    "SEPOLIA_CHAIN_ID",
    "parse_quantity",
    "normalize_chain_id",
    "normalize_evm_address",
    "normalize_recipient",
]
