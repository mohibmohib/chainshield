import hashlib
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from web3 import Web3
from web3.exceptions import ContractLogicError, Web3Exception

from app.core.config import get_settings

AUDIT_REGISTRY_ABI: list[dict[str, Any]] = [
    {
        "inputs": [
            {"internalType": "bytes32", "name": "auditId", "type": "bytes32"},
            {"internalType": "bytes32", "name": "reportHash", "type": "bytes32"},
            {"internalType": "bytes32", "name": "sourceHash", "type": "bytes32"},
        ],
        "name": "registerAudit",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "auditId", "type": "bytes32"},
            {"internalType": "bytes32", "name": "suppliedReportHash", "type": "bytes32"},
        ],
        "name": "verifyAudit",
        "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "auditId", "type": "bytes32"}],
        "name": "getAudit",
        "outputs": [
            {
                "components": [
                    {"internalType": "bytes32", "name": "reportHash", "type": "bytes32"},
                    {"internalType": "bytes32", "name": "sourceHash", "type": "bytes32"},
                    {"internalType": "address", "name": "issuer", "type": "address"},
                    {"internalType": "uint64", "name": "registeredAt", "type": "uint64"},
                    {"internalType": "bool", "name": "revoked", "type": "bool"},
                    {"internalType": "bool", "name": "exists", "type": "bool"},
                ],
                "internalType": "struct AuditRegistry.AuditRecord",
                "name": "",
                "type": "tuple",
            }
        ],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "auditId", "type": "bytes32"}],
        "name": "revokeAudit",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
]


class BlockchainError(RuntimeError):
    """Raised when on-chain registration, revocation, or verification fails."""


@dataclass(slots=True)
class RegistrationReceipt:
    audit_id_hex: str
    transaction_hash: str
    contract_address: str
    network: str


@dataclass(slots=True)
class OnChainAuditRecord:
    audit_id_hex: str
    report_hash_hex: str
    source_hash_hex: str
    issuer: str
    registered_at: int
    revoked: bool
    exists: bool


def derive_onchain_audit_id(report_id: uuid.UUID) -> str:
    """Deterministically derive a 0x-prefixed bytes32 auditId from a report UUID."""
    digest = hashlib.sha256(f"chainshield-audit:{report_id}".encode()).hexdigest()
    return f"0x{digest}"


def _to_bytes32(hex_str: str) -> bytes:
    cleaned = hex_str.removeprefix("0x").strip()
    if len(cleaned) != 64:
        raise ValueError(f"Expected 64-char hex bytes32, got length {len(cleaned)}")
    return bytes.fromhex(cleaned)


class AuditRegistryClient(ABC):
    """Abstraction over on-chain AuditRegistry interactions."""

    @abstractmethod
    def register_audit(
        self, *, audit_id_hex: str, report_hash_hex: str, source_hash_hex: str
    ) -> RegistrationReceipt:
        """Register an audit fingerprint on-chain and wait for confirmation."""

    @abstractmethod
    def revoke_audit(self, *, audit_id_hex: str) -> str:
        """Revoke an existing on-chain audit record and return the tx hash."""

    @abstractmethod
    def verify_audit(self, *, audit_id_hex: str, supplied_report_hash_hex: str) -> bool:
        """Check whether an audit record exists, is not revoked, and matches the report hash."""

    @abstractmethod
    def get_audit(self, *, audit_id_hex: str) -> OnChainAuditRecord | None:
        """Fetch public on-chain metadata for an audit ID."""


class MockAuditRegistryClient(AuditRegistryClient):
    """In-memory mock registry for local development and automated testing."""

    def __init__(self) -> None:
        self._records: dict[str, OnChainAuditRecord] = {}
        self.contract_address = "0x000000000000000000000000000000000000dEaD"
        self.issuer_address = "0x1111111111111111111111111111111111111111"

    def register_audit(
        self, *, audit_id_hex: str, report_hash_hex: str, source_hash_hex: str
    ) -> RegistrationReceipt:
        if audit_id_hex in self._records:
            raise BlockchainError(f"Audit {audit_id_hex} already exists")
        self._records[audit_id_hex] = OnChainAuditRecord(
            audit_id_hex=audit_id_hex,
            report_hash_hex=report_hash_hex.removeprefix("0x").lower(),
            source_hash_hex=source_hash_hex.removeprefix("0x").lower(),
            issuer=self.issuer_address,
            registered_at=int(datetime.now(UTC).timestamp()),
            revoked=False,
            exists=True,
        )
        tx_hash = "0x" + hashlib.sha256(f"tx:{audit_id_hex}".encode()).hexdigest()
        return RegistrationReceipt(
            audit_id_hex=audit_id_hex,
            transaction_hash=tx_hash,
            contract_address=self.contract_address,
            network="sepolia-mock",
        )

    def revoke_audit(self, *, audit_id_hex: str) -> str:
        rec = self._records.get(audit_id_hex)
        if rec is None:
            raise BlockchainError(f"Audit {audit_id_hex} not found")
        if rec.revoked:
            raise BlockchainError(f"Audit {audit_id_hex} already revoked")
        rec.revoked = True
        return "0x" + hashlib.sha256(f"revoke:{audit_id_hex}".encode()).hexdigest()

    def verify_audit(self, *, audit_id_hex: str, supplied_report_hash_hex: str) -> bool:
        rec = self._records.get(audit_id_hex)
        if rec is None or not rec.exists or rec.revoked:
            return False
        return rec.report_hash_hex == supplied_report_hash_hex.removeprefix("0x").lower()

    def get_audit(self, *, audit_id_hex: str) -> OnChainAuditRecord | None:
        return self._records.get(audit_id_hex)


class Web3AuditRegistryClient(AuditRegistryClient):
    """Ethereum Sepolia web3.py client for AuditRegistry."""

    def __init__(
        self,
        *,
        rpc_url: str,
        contract_address: str,
        issuer_private_key: str,
        chain_id: int = 11155111,
        confirmations: int = 1,
    ) -> None:
        if not rpc_url or not contract_address:
            raise BlockchainError("SEPOLIA_RPC_URL and AUDIT_REGISTRY_ADDRESS must be configured.")
        self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 20}))
        self.contract_address = Web3.to_checksum_address(contract_address)
        self.contract = self.w3.eth.contract(
            address=self.contract_address, abi=AUDIT_REGISTRY_ABI
        )
        self.issuer_private_key = issuer_private_key
        self.chain_id = chain_id
        self.confirmations = confirmations

    def _send_tx(self, fn_call: Any) -> str:
        if not self.issuer_private_key:
            raise BlockchainError("ISSUER_PRIVATE_KEY is not configured.")
        account = self.w3.eth.account.from_key(self.issuer_private_key)
        nonce = self.w3.eth.get_transaction_count(account.address)
        tx = fn_call.build_transaction(
            {
                "from": account.address,
                "nonce": nonce,
                "chainId": self.chain_id,
            }
        )
        signed = self.w3.eth.account.sign_transaction(tx, private_key=self.issuer_private_key)
        tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
        if receipt.status != 1:
            raise BlockchainError(f"Transaction {tx_hash.hex()} reverted on-chain.")
        return tx_hash.hex()

    def register_audit(
        self, *, audit_id_hex: str, report_hash_hex: str, source_hash_hex: str
    ) -> RegistrationReceipt:
        try:
            fn = self.contract.functions.registerAudit(
                _to_bytes32(audit_id_hex),
                _to_bytes32(report_hash_hex),
                _to_bytes32(source_hash_hex),
            )
            tx_hash = self._send_tx(fn)
            return RegistrationReceipt(
                audit_id_hex=audit_id_hex,
                transaction_hash=tx_hash,
                contract_address=self.contract_address,
                network="sepolia",
            )
        except Exception as exc:
            raise BlockchainError(f"Sepolia registerAudit failed: {exc}") from exc

    def revoke_audit(self, *, audit_id_hex: str) -> str:
        try:
            fn = self.contract.functions.revokeAudit(_to_bytes32(audit_id_hex))
            return self._send_tx(fn)
        except Exception as exc:
            raise BlockchainError(f"Sepolia revokeAudit failed: {exc}") from exc

    def verify_audit(self, *, audit_id_hex: str, supplied_report_hash_hex: str) -> bool:
        try:
            return bool(
                self.contract.functions.verifyAudit(
                    _to_bytes32(audit_id_hex),
                    _to_bytes32(supplied_report_hash_hex),
                ).call()
            )
        except Exception as exc:
            raise BlockchainError(f"Sepolia verifyAudit failed: {exc}") from exc

    def get_audit(self, *, audit_id_hex: str) -> OnChainAuditRecord | None:
        try:
            rec = self.contract.functions.getAudit(_to_bytes32(audit_id_hex)).call()
            return OnChainAuditRecord(
                audit_id_hex=audit_id_hex,
                report_hash_hex=rec[0].hex(),
                source_hash_hex=rec[1].hex(),
                issuer=rec[2],
                registered_at=int(rec[3]),
                revoked=bool(rec[4]),
                exists=bool(rec[5]),
            )
        except (ContractLogicError, Web3Exception, ValueError):
            return None


_mock_singleton = MockAuditRegistryClient()


def get_registry_client() -> AuditRegistryClient:
    """Return Sepolia Web3 client when configured, otherwise the local mock client."""
    settings = get_settings()
    if settings.SEPOLIA_RPC_URL and settings.AUDIT_REGISTRY_ADDRESS:
        return Web3AuditRegistryClient(
            rpc_url=settings.SEPOLIA_RPC_URL,
            contract_address=settings.AUDIT_REGISTRY_ADDRESS,
            issuer_private_key=settings.ISSUER_PRIVATE_KEY,
            chain_id=settings.SEPOLIA_CHAIN_ID,
            confirmations=settings.TX_CONFIRMATIONS_REQUIRED,
        )
    return _mock_singleton
