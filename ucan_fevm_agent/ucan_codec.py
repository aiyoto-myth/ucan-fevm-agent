"""Canonical EIP-712 & WebAuthn Varsig codec for UCAN Delegation, Invocation & Receipt.

Conforms to:
- ChainAgnostic Varsig v1.0.1 (prefix 0x34, version 0x01, ECDSA 0xEC, secp256k1 0xE7 / P-256 0x1200)
- EIP-712 typed structured data signing (domain-separated, MetaMask eth_signTypedData_v4 compatible)
- UCAN 1.0 Delegation (`ucan/dlg@1.0.0`), Invocation (`ucan/inv@1.0.0`), and Receipt (`ucan/rcpt@1.0.0`)
- Filecoin Mainnet (chainId 314) and Calibration Testnet (chainId 314159) Filecoin Pay + USDFC defaults
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any, Dict, List, Tuple, Union

from .crypto_primitives import (
    decode_uvarint,
    ecrecover_secp256k1_digest,
    encode_uvarint,
    keccak256,
    normalize_address,
    sign_p256_webauthn,
    sign_secp256k1_digest,
    to_checksum_address,
    verify_p256_webauthn,
)

# ---------------------------------------------------------------------------
# Varsig v1.0.1 multicodec constants
# ---------------------------------------------------------------------------

VARSIG_PREFIX = 0x34
VARSIG_VERSION_1 = 0x01
VARSIG_ALG_ECDSA = 0xEC
VARSIG_CURVE_SECP256K1 = 0xE7
VARSIG_CURVE_P256 = 0x1200
VARSIG_HASH_KECCAK256 = 0x1B
VARSIG_HASH_SHA256 = 0x12

# Draft payload-encoding multicodecs proposed for RFP 3 (EIP-712 & WebAuthn)
VARSIG_ENCODING_EIP712 = 0xE712
VARSIG_ENCODING_WEBAUTHN = 0xF1D0


def build_varsig_header(
    alg: int, curve: int, hash_alg: int, payload_encoding: int
) -> bytes:
    """Encode a canonical Varsig v1.0.1 header as concatenated LEB128 uvarints."""
    return b"".join(
        encode_uvarint(code)
        for code in (
            VARSIG_PREFIX,
            VARSIG_VERSION_1,
            alg,
            curve,
            hash_alg,
            payload_encoding,
        )
    )


EIP712_VARSIG_HEADER = build_varsig_header(
    VARSIG_ALG_ECDSA,
    VARSIG_CURVE_SECP256K1,
    VARSIG_HASH_KECCAK256,
    VARSIG_ENCODING_EIP712,
)

WEBAUTHN_P256_VARSIG_HEADER = build_varsig_header(
    VARSIG_ALG_ECDSA,
    VARSIG_CURVE_P256,
    VARSIG_HASH_SHA256,
    VARSIG_ENCODING_WEBAUTHN,
)

# ---------------------------------------------------------------------------
# Official Filecoin Mainnet & Calibration FEVM Contract Constants
# ---------------------------------------------------------------------------

FILECOIN_MAINNET_CHAIN_ID = 314
FILECOIN_MAINNET_PAY_CONTRACT = "0x23b1e018F08BB982348b15a86ee926eEBf7F4DAa"
FILECOIN_MAINNET_USDFC_TOKEN = "0x80B98d3aa09ffff255c3ba4A241111Ff1262F045"

FILECOIN_CALIBRATION_CHAIN_ID = 314159
FILECOIN_CALIBRATION_PAY_CONTRACT = "0x09a0fDc2723fAd1A7b8e3e00eE5DF73841df55a0"
FILECOIN_CALIBRATION_USDFC_TOKEN = "0xb3042734b608a1B16e9e86B374A3f3e389B4cDf0"

ZERO_BYTES32 = "0x" + ("00" * 32)

# ---------------------------------------------------------------------------
# EIP-712 Type Strings & Typehashes (Exact Solidity Parity)
# ---------------------------------------------------------------------------

EIP712_DOMAIN_TYPE = (
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
EIP712_DOMAIN_TYPEHASH = keccak256(EIP712_DOMAIN_TYPE.encode("ascii"))

UCAN_DELEGATION_TYPE = (
    "UcanDelegation("
    "bytes varsigHeader,"
    "string spec,"
    "string iss,"
    "string aud,"
    "string sub,"
    "string cmd,"
    "address token,"
    "uint256 maxAmountPerTx,"
    "uint256 maxTotalAmount,"
    "address[] allowedRecipients,"
    "uint64 notBefore,"
    "uint64 expiresAt,"
    "bytes32 nonce,"
    "bytes32 parentDigest)"
)
UCAN_DELEGATION_TYPEHASH = keccak256(UCAN_DELEGATION_TYPE.encode("ascii"))

UCAN_INVOCATION_TYPE = (
    "UcanInvocation("
    "bytes varsigHeader,"
    "string spec,"
    "string iss,"
    "string aud,"
    "string sub,"
    "string cmd,"
    "address token,"
    "address recipient,"
    "uint256 amount,"
    "uint64 issuedAt,"
    "uint64 expiresAt,"
    "bytes32 nonce,"
    "bytes32[] proofDigests)"
)
UCAN_INVOCATION_TYPEHASH = keccak256(UCAN_INVOCATION_TYPE.encode("ascii"))

UCAN_RECEIPT_TYPE = (
    "UcanReceipt("
    "bytes varsigHeader,"
    "string spec,"
    "string executor,"
    "bytes32 invocationDigest,"
    "string status,"
    "address token,"
    "address recipient,"
    "uint256 amountSettled,"
    "bytes32 settlementRef,"
    "uint64 executedAt,"
    "bytes32 nonce)"
)
UCAN_RECEIPT_TYPEHASH = keccak256(UCAN_RECEIPT_TYPE.encode("ascii"))

SPEC_DELEGATION = "ucan/dlg@1.0.0"
SPEC_INVOCATION = "ucan/inv@1.0.0"
SPEC_RECEIPT = "ucan/rcpt@1.0.0"


class UcanCodecError(ValueError):
    """Raised when a UCAN Varsig envelope fails canonical parsing or verification."""


def parse_varsig_header(header: bytes) -> Dict[str, int]:
    """Decode and validate a 6-segment Varsig v1.0.1 ECDSA header."""
    pos = 0
    segments: List[int] = []
    while pos < len(header):
        val, pos = decode_uvarint(header, pos)
        segments.append(val)
    if len(segments) != 6:
        raise UcanCodecError(
            f"Expected 6 Varsig v1 ECDSA segments, got {len(segments)}"
        )
    prefix, version, alg, curve, hash_alg, encoding = segments
    if prefix != VARSIG_PREFIX:
        raise UcanCodecError(f"Invalid Varsig prefix: {hex(prefix)}")
    if version != VARSIG_VERSION_1:
        raise UcanCodecError(f"Unsupported Varsig version: {hex(version)}")
    if alg != VARSIG_ALG_ECDSA:
        raise UcanCodecError(f"Unsupported Varsig algorithm: {hex(alg)}")
    return {
        "prefix": prefix,
        "version": version,
        "algorithm": alg,
        "curve": curve,
        "hash": hash_alg,
        "payload_encoding": encoding,
    }


def _hex_to_bytes32(value: str, field_name: str) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x") or len(value) != 66:
        raise UcanCodecError(f"{field_name} must be 0x-prefixed 32-byte hex, got {value!r}")
    try:
        return bytes.fromhex(value[2:])
    except ValueError as exc:
        raise UcanCodecError(f"Invalid hex in {field_name}: {value!r}") from exc


def _encode_uint(val: int, bits: int = 256) -> bytes:
    if not isinstance(val, int) or isinstance(val, bool) or val < 0 or val >= (1 << bits):
        raise UcanCodecError(f"Integer {val!r} out of range for uint{bits}")
    return val.to_bytes(32, "big")


def _encode_address(addr: str) -> bytes:
    return b"\x00" * 12 + normalize_address(addr)


def _encode_string(text: str) -> bytes:
    if not isinstance(text, str):
        raise UcanCodecError(f"Expected string, got {type(text).__name__}")
    return keccak256(text.encode("utf-8"))


def _encode_bytes(raw: bytes) -> bytes:
    if not isinstance(raw, (bytes, bytearray)):
        raise UcanCodecError(f"Expected bytes, got {type(raw).__name__}")
    return keccak256(bytes(raw))


def _encode_address_array(addrs: List[str]) -> bytes:
    return keccak256(b"".join(_encode_address(a) for a in addrs))


def _encode_bytes32_array(items: List[str]) -> bytes:
    return keccak256(b"".join(_hex_to_bytes32(h, "bytes32[] element") for h in items))


def did_pkh_from_address(address: str, chain_id: int = FILECOIN_MAINNET_CHAIN_ID) -> str:
    """Format CAIP-10 / did:pkh identifier for an EVM/FEVM address."""
    return f"did:pkh:eip155:{chain_id}:{to_checksum_address(address)}"


def address_from_did_pkh(did: str, expected_chain_id: int | None = None) -> str:
    """Parse and validate a did:pkh:eip155:<chainId>:<0xAddress> principal."""
    parts = did.split(":")
    if len(parts) != 5 or parts[0] != "did" or parts[1] != "pkh" or parts[2] != "eip155":
        raise UcanCodecError(f"Invalid did:pkh format: {did!r}")
    try:
        chain_id = int(parts[3])
    except ValueError as exc:
        raise UcanCodecError(f"Invalid chainId in DID: {did!r}") from exc
    if expected_chain_id is not None and chain_id != expected_chain_id:
        raise UcanCodecError(
            f"DID chainId mismatch: expected {expected_chain_id}, got {chain_id}"
        )
    return to_checksum_address(parts[4])


# ---------------------------------------------------------------------------
# EIP-712 Domain & UCAN Payload Dataclasses
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EIP712Domain:
    name: str = "UCAN-FilecoinPay"
    version: str = "1"
    chain_id: int = FILECOIN_MAINNET_CHAIN_ID
    verifying_contract: str = FILECOIN_MAINNET_PAY_CONTRACT

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "verifying_contract", to_checksum_address(self.verifying_contract)
        )

    def domain_separator(self) -> bytes:
        return keccak256(
            EIP712_DOMAIN_TYPEHASH
            + _encode_string(self.name)
            + _encode_string(self.version)
            + _encode_uint(self.chain_id, 256)
            + _encode_address(self.verifying_contract)
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "chainId": self.chain_id,
            "verifyingContract": self.verifying_contract,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EIP712Domain":
        return cls(
            name=data["name"],
            version=data["version"],
            chain_id=int(data["chainId"]),
            verifying_contract=data["verifyingContract"],
        )


@dataclass(frozen=True)
class UcanDelegation:
    iss: str
    aud: str
    sub: str
    cmd: str
    token: str
    max_amount_per_tx: int
    max_total_amount: int
    allowed_recipients: Tuple[str, ...]
    not_before: int
    expires_at: int
    nonce: str
    parent_digest: str = ZERO_BYTES32
    spec: str = SPEC_DELEGATION
    varsig_header: bytes = EIP712_VARSIG_HEADER

    def __post_init__(self) -> None:
        if self.spec != SPEC_DELEGATION:
            raise UcanCodecError(f"Invalid delegation spec tag: {self.spec!r}")
        object.__setattr__(self, "token", to_checksum_address(self.token))
        normalized_recipients = tuple(
            to_checksum_address(r) for r in self.allowed_recipients
        )
        object.__setattr__(self, "allowed_recipients", normalized_recipients)
        _hex_to_bytes32(self.nonce, "nonce")
        _hex_to_bytes32(self.parent_digest, "parent_digest")

    def struct_hash(self) -> bytes:
        return keccak256(
            UCAN_DELEGATION_TYPEHASH
            + _encode_bytes(self.varsig_header)
            + _encode_string(self.spec)
            + _encode_string(self.iss)
            + _encode_string(self.aud)
            + _encode_string(self.sub)
            + _encode_string(self.cmd)
            + _encode_address(self.token)
            + _encode_uint(self.max_amount_per_tx, 256)
            + _encode_uint(self.max_total_amount, 256)
            + _encode_address_array(list(self.allowed_recipients))
            + _encode_uint(self.not_before, 64)
            + _encode_uint(self.expires_at, 64)
            + _hex_to_bytes32(self.nonce, "nonce")
            + _hex_to_bytes32(self.parent_digest, "parent_digest")
        )

    def eip712_digest(self, domain: EIP712Domain) -> bytes:
        return keccak256(b"\x19\x01" + domain.domain_separator() + self.struct_hash())

    def to_typed_data(self, domain: EIP712Domain) -> Dict[str, Any]:
        """Return MetaMask eth_signTypedData_v4 / EIP-712 JSON object."""
        return {
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"},
                ],
                "UcanDelegation": [
                    {"name": "varsigHeader", "type": "bytes"},
                    {"name": "spec", "type": "string"},
                    {"name": "iss", "type": "string"},
                    {"name": "aud", "type": "string"},
                    {"name": "sub", "type": "string"},
                    {"name": "cmd", "type": "string"},
                    {"name": "token", "type": "address"},
                    {"name": "maxAmountPerTx", "type": "uint256"},
                    {"name": "maxTotalAmount", "type": "uint256"},
                    {"name": "allowedRecipients", "type": "address[]"},
                    {"name": "notBefore", "type": "uint64"},
                    {"name": "expiresAt", "type": "uint64"},
                    {"name": "nonce", "type": "bytes32"},
                    {"name": "parentDigest", "type": "bytes32"},
                ],
            },
            "primaryType": "UcanDelegation",
            "domain": domain.to_dict(),
            "message": {
                "varsigHeader": "0x" + self.varsig_header.hex(),
                "spec": self.spec,
                "iss": self.iss,
                "aud": self.aud,
                "sub": self.sub,
                "cmd": self.cmd,
                "token": self.token,
                "maxAmountPerTx": self.max_amount_per_tx,
                "maxTotalAmount": self.max_total_amount,
                "allowedRecipients": list(self.allowed_recipients),
                "notBefore": self.not_before,
                "expiresAt": self.expires_at,
                "nonce": self.nonce,
                "parentDigest": self.parent_digest,
            },
        }

    @classmethod
    def from_message_dict(cls, msg: Dict[str, Any]) -> "UcanDelegation":
        vsig_hex = msg["varsigHeader"]
        if not isinstance(vsig_hex, str) or not vsig_hex.startswith("0x"):
            raise UcanCodecError("varsigHeader must be 0x-prefixed hex")
        return cls(
            varsig_header=bytes.fromhex(vsig_hex[2:]),
            spec=msg["spec"],
            iss=msg["iss"],
            aud=msg["aud"],
            sub=msg["sub"],
            cmd=msg["cmd"],
            token=msg["token"],
            max_amount_per_tx=int(msg["maxAmountPerTx"]),
            max_total_amount=int(msg["maxTotalAmount"]),
            allowed_recipients=tuple(msg["allowedRecipients"]),
            not_before=int(msg["notBefore"]),
            expires_at=int(msg["expiresAt"]),
            nonce=msg["nonce"],
            parent_digest=msg["parentDigest"],
        )


@dataclass(frozen=True)
class UcanInvocation:
    iss: str
    aud: str
    sub: str
    cmd: str
    token: str
    recipient: str
    amount: int
    issued_at: int
    expires_at: int
    nonce: str
    proof_digests: Tuple[str, ...]
    spec: str = SPEC_INVOCATION
    varsig_header: bytes = EIP712_VARSIG_HEADER

    def __post_init__(self) -> None:
        if self.spec != SPEC_INVOCATION:
            raise UcanCodecError(f"Invalid invocation spec tag: {self.spec!r}")
        object.__setattr__(self, "token", to_checksum_address(self.token))
        object.__setattr__(self, "recipient", to_checksum_address(self.recipient))
        _hex_to_bytes32(self.nonce, "nonce")
        for p in self.proof_digests:
            _hex_to_bytes32(p, "proofDigest")

    def struct_hash(self) -> bytes:
        return keccak256(
            UCAN_INVOCATION_TYPEHASH
            + _encode_bytes(self.varsig_header)
            + _encode_string(self.spec)
            + _encode_string(self.iss)
            + _encode_string(self.aud)
            + _encode_string(self.sub)
            + _encode_string(self.cmd)
            + _encode_address(self.token)
            + _encode_address(self.recipient)
            + _encode_uint(self.amount, 256)
            + _encode_uint(self.issued_at, 64)
            + _encode_uint(self.expires_at, 64)
            + _hex_to_bytes32(self.nonce, "nonce")
            + _encode_bytes32_array(list(self.proof_digests))
        )

    def eip712_digest(self, domain: EIP712Domain) -> bytes:
        return keccak256(b"\x19\x01" + domain.domain_separator() + self.struct_hash())

    def to_typed_data(self, domain: EIP712Domain) -> Dict[str, Any]:
        return {
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"},
                ],
                "UcanInvocation": [
                    {"name": "varsigHeader", "type": "bytes"},
                    {"name": "spec", "type": "string"},
                    {"name": "iss", "type": "string"},
                    {"name": "aud", "type": "string"},
                    {"name": "sub", "type": "string"},
                    {"name": "cmd", "type": "string"},
                    {"name": "token", "type": "address"},
                    {"name": "recipient", "type": "address"},
                    {"name": "amount", "type": "uint256"},
                    {"name": "issuedAt", "type": "uint64"},
                    {"name": "expiresAt", "type": "uint64"},
                    {"name": "nonce", "type": "bytes32"},
                    {"name": "proofDigests", "type": "bytes32[]"},
                ],
            },
            "primaryType": "UcanInvocation",
            "domain": domain.to_dict(),
            "message": {
                "varsigHeader": "0x" + self.varsig_header.hex(),
                "spec": self.spec,
                "iss": self.iss,
                "aud": self.aud,
                "sub": self.sub,
                "cmd": self.cmd,
                "token": self.token,
                "recipient": self.recipient,
                "amount": self.amount,
                "issuedAt": self.issued_at,
                "expiresAt": self.expires_at,
                "nonce": self.nonce,
                "proofDigests": list(self.proof_digests),
            },
        }

    @classmethod
    def from_message_dict(cls, msg: Dict[str, Any]) -> "UcanInvocation":
        vsig_hex = msg["varsigHeader"]
        if not isinstance(vsig_hex, str) or not vsig_hex.startswith("0x"):
            raise UcanCodecError("varsigHeader must be 0x-prefixed hex")
        return cls(
            varsig_header=bytes.fromhex(vsig_hex[2:]),
            spec=msg["spec"],
            iss=msg["iss"],
            aud=msg["aud"],
            sub=msg["sub"],
            cmd=msg["cmd"],
            token=msg["token"],
            recipient=msg["recipient"],
            amount=int(msg["amount"]),
            issued_at=int(msg["issuedAt"]),
            expires_at=int(msg["expiresAt"]),
            nonce=msg["nonce"],
            proof_digests=tuple(msg["proofDigests"]),
        )


@dataclass(frozen=True)
class UcanReceipt:
    executor: str
    invocation_digest: str
    status: str
    token: str
    recipient: str
    amount_settled: int
    settlement_ref: str
    executed_at: int
    nonce: str
    spec: str = SPEC_RECEIPT
    varsig_header: bytes = EIP712_VARSIG_HEADER

    def __post_init__(self) -> None:
        if self.spec != SPEC_RECEIPT:
            raise UcanCodecError(f"Invalid receipt spec tag: {self.spec!r}")
        if self.status not in ("ok", "error", "reverted"):
            raise UcanCodecError(f"Invalid receipt status: {self.status!r}")
        object.__setattr__(self, "token", to_checksum_address(self.token))
        object.__setattr__(self, "recipient", to_checksum_address(self.recipient))
        _hex_to_bytes32(self.invocation_digest, "invocation_digest")
        _hex_to_bytes32(self.settlement_ref, "settlement_ref")
        _hex_to_bytes32(self.nonce, "nonce")

    def struct_hash(self) -> bytes:
        return keccak256(
            UCAN_RECEIPT_TYPEHASH
            + _encode_bytes(self.varsig_header)
            + _encode_string(self.spec)
            + _encode_string(self.executor)
            + _hex_to_bytes32(self.invocation_digest, "invocation_digest")
            + _encode_string(self.status)
            + _encode_address(self.token)
            + _encode_address(self.recipient)
            + _encode_uint(self.amount_settled, 256)
            + _hex_to_bytes32(self.settlement_ref, "settlement_ref")
            + _encode_uint(self.executed_at, 64)
            + _hex_to_bytes32(self.nonce, "nonce")
        )

    def eip712_digest(self, domain: EIP712Domain) -> bytes:
        return keccak256(b"\x19\x01" + domain.domain_separator() + self.struct_hash())

    def to_typed_data(self, domain: EIP712Domain) -> Dict[str, Any]:
        return {
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"},
                ],
                "UcanReceipt": [
                    {"name": "varsigHeader", "type": "bytes"},
                    {"name": "spec", "type": "string"},
                    {"name": "executor", "type": "string"},
                    {"name": "invocationDigest", "type": "bytes32"},
                    {"name": "status", "type": "string"},
                    {"name": "token", "type": "address"},
                    {"name": "recipient", "type": "address"},
                    {"name": "amountSettled", "type": "uint256"},
                    {"name": "settlementRef", "type": "bytes32"},
                    {"name": "executedAt", "type": "uint64"},
                    {"name": "nonce", "type": "bytes32"},
                ],
            },
            "primaryType": "UcanReceipt",
            "domain": domain.to_dict(),
            "message": {
                "varsigHeader": "0x" + self.varsig_header.hex(),
                "spec": self.spec,
                "executor": self.executor,
                "invocationDigest": self.invocation_digest,
                "status": self.status,
                "token": self.token,
                "recipient": self.recipient,
                "amountSettled": self.amount_settled,
                "settlementRef": self.settlement_ref,
                "executedAt": self.executed_at,
                "nonce": self.nonce,
            },
        }

    @classmethod
    def from_message_dict(cls, msg: Dict[str, Any]) -> "UcanReceipt":
        vsig_hex = msg["varsigHeader"]
        if not isinstance(vsig_hex, str) or not vsig_hex.startswith("0x"):
            raise UcanCodecError("varsigHeader must be 0x-prefixed hex")
        return cls(
            varsig_header=bytes.fromhex(vsig_hex[2:]),
            spec=msg["spec"],
            executor=msg["executor"],
            invocation_digest=msg["invocationDigest"],
            status=msg["status"],
            token=msg["token"],
            recipient=msg["recipient"],
            amount_settled=int(msg["amountSettled"]),
            settlement_ref=msg["settlementRef"],
            executed_at=int(msg["executedAt"]),
            nonce=msg["nonce"],
        )


UcanPayload = Union[UcanDelegation, UcanInvocation, UcanReceipt]


# ---------------------------------------------------------------------------
# Signed EIP-712 Varsig Envelope
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SignedUcanEnvelope:
    """Canonical UCAN 1.0 + Varsig v1.0.1 EIP-712 signed envelope."""

    domain: EIP712Domain
    payload: UcanPayload
    varsig_header: bytes
    signature: bytes  # 65 bytes r || s || v (canonical low-S)
    digest: str  # 0x-prefixed 32-byte EIP-712 signing digest

    def envelope_cid_hex(self) -> str:
        """Deterministic SHA-256 content digest over (varsigHeader || signature || digest)."""
        h = hashlib.sha256(
            self.varsig_header + self.signature + bytes.fromhex(self.digest[2:])
        ).hexdigest()
        return "0x" + h

    def to_dict(self) -> Dict[str, Any]:
        typed_data = self.payload.to_typed_data(self.domain)
        return {
            "varsigHeader": "0x" + self.varsig_header.hex(),
            "primaryType": typed_data["primaryType"],
            "domain": typed_data["domain"],
            "message": typed_data["message"],
            "digest": self.digest,
            "signature": "0x" + self.signature.hex(),
            "envelopeId": self.envelope_cid_hex(),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SignedUcanEnvelope":
        domain = EIP712Domain.from_dict(data["domain"])
        primary_type = data["primaryType"]
        msg = data["message"]
        if primary_type == "UcanDelegation":
            payload: UcanPayload = UcanDelegation.from_message_dict(msg)
        elif primary_type == "UcanInvocation":
            payload = UcanInvocation.from_message_dict(msg)
        elif primary_type == "UcanReceipt":
            payload = UcanReceipt.from_message_dict(msg)
        else:
            raise UcanCodecError(f"Unsupported primaryType: {primary_type!r}")

        vsig_hex = data["varsigHeader"]
        sig_hex = data["signature"]
        if not vsig_hex.startswith("0x") or not sig_hex.startswith("0x"):
            raise UcanCodecError("varsigHeader and signature must be 0x-prefixed hex")
        return cls(
            domain=domain,
            payload=payload,
            varsig_header=bytes.fromhex(vsig_hex[2:]),
            signature=bytes.fromhex(sig_hex[2:]),
            digest=data["digest"],
        )

    @classmethod
    def from_json(cls, raw: str) -> "SignedUcanEnvelope":
        """Parse JSON strictly rejecting duplicate object keys (Varsig canonicalization safety)."""

        def _no_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
            result: Dict[str, Any] = {}
            for k, v in pairs:
                if k in result:
                    raise UcanCodecError(f"Duplicate JSON key rejected: {k!r}")
                result[k] = v
            return result

        data = json.loads(raw, object_pairs_hook=_no_duplicates)
        return cls.from_dict(data)


def _sign_payload_eip712(
    payload: UcanPayload, domain: EIP712Domain, private_key: bytes | str
) -> SignedUcanEnvelope:
    if payload.varsig_header != EIP712_VARSIG_HEADER:
        raise UcanCodecError("Payload varsig_header must match EIP712_VARSIG_HEADER")
    digest_bytes = payload.eip712_digest(domain)
    sig = sign_secp256k1_digest(digest_bytes, private_key)
    env = SignedUcanEnvelope(
        domain=domain,
        payload=payload,
        varsig_header=EIP712_VARSIG_HEADER,
        signature=sig,
        digest="0x" + digest_bytes.hex(),
    )
    # Self-verify immediately so signing with the wrong issuer key fails fast
    verify_eip712_envelope(env, expected_domain=domain)
    return env


def sign_delegation_eip712(
    delegation: UcanDelegation, domain: EIP712Domain, private_key: bytes | str
) -> SignedUcanEnvelope:
    return _sign_payload_eip712(delegation, domain, private_key)


def sign_invocation_eip712(
    invocation: UcanInvocation, domain: EIP712Domain, private_key: bytes | str
) -> SignedUcanEnvelope:
    return _sign_payload_eip712(invocation, domain, private_key)


def sign_receipt_eip712(
    receipt: UcanReceipt, domain: EIP712Domain, private_key: bytes | str
) -> SignedUcanEnvelope:
    return _sign_payload_eip712(receipt, domain, private_key)


def verify_eip712_envelope(
    envelope: SignedUcanEnvelope,
    expected_domain: EIP712Domain | None = None,
) -> str:
    """Verify Varsig header, EIP-712 domain & digest, low-S signature, and signer DID binding.

    Returns the recovered EIP-55 signer address.
    """
    # 1. Verify Varsig header matches both outer envelope and inner signed payload
    if envelope.varsig_header != EIP712_VARSIG_HEADER:
        raise UcanCodecError("Unsupported or mismatched outer EIP-712 Varsig header")
    if envelope.payload.varsig_header != envelope.varsig_header:
        raise UcanCodecError("Inner payload varsigHeader does not match outer envelope")
    parsed = parse_varsig_header(envelope.varsig_header)
    if (
        parsed["curve"] != VARSIG_CURVE_SECP256K1
        or parsed["hash"] != VARSIG_HASH_KECCAK256
        or parsed["payload_encoding"] != VARSIG_ENCODING_EIP712
    ):
        raise UcanCodecError("Varsig header does not declare secp256k1/keccak256/EIP-712")

    # 2. Domain check (prevents cross-chain / cross-contract replay)
    if expected_domain is not None and envelope.domain != expected_domain:
        raise UcanCodecError(
            f"EIP-712 domain mismatch: got {envelope.domain.to_dict()}, "
            f"expected {expected_domain.to_dict()}"
        )

    # 3. Recompute EIP-712 digest from payload and compare to claimed digest
    computed_digest = envelope.payload.eip712_digest(envelope.domain)
    claimed_digest = _hex_to_bytes32(envelope.digest, "digest")
    if computed_digest != claimed_digest:
        raise UcanCodecError(
            f"Digest mismatch (tampered payload or digest): "
            f"computed 0x{computed_digest.hex()} != claimed {envelope.digest}"
        )

    # 4. Recover signer with strict low-S / canonical v checks
    try:
        recovered_addr = ecrecover_secp256k1_digest(computed_digest, envelope.signature)
    except ValueError as exc:
        raise UcanCodecError(f"Invalid EIP-712 signature: {exc}") from exc

    # 5. Bind recovered EVM address to the payload's issuer / executor DID
    if isinstance(envelope.payload, (UcanDelegation, UcanInvocation)):
        expected_addr = address_from_did_pkh(
            envelope.payload.iss, expected_chain_id=envelope.domain.chain_id
        )
    elif isinstance(envelope.payload, UcanReceipt):
        expected_addr = address_from_did_pkh(
            envelope.payload.executor, expected_chain_id=envelope.domain.chain_id
        )
    else:
        raise UcanCodecError("Unknown UCAN payload type")

    if recovered_addr != expected_addr:
        raise UcanCodecError(
            f"Recovered signer {recovered_addr} does not match expected issuer {expected_addr}"
        )
    return recovered_addr


# ---------------------------------------------------------------------------
# WebAuthn P-256 (Passkey) Varsig Envelope
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class WebAuthnAssertion:
    authenticator_data: bytes
    client_data_json: bytes
    public_key: bytes  # 65-byte uncompressed P-256 point
    rp_id: str
    origin: str


@dataclass(frozen=True)
class WebAuthnUcanEnvelope:
    """UCAN Delegation signed via WebAuthn Passkey (P-256 / ES256) Varsig codec."""

    domain: EIP712Domain
    payload: UcanDelegation
    varsig_header: bytes
    signature: bytes  # 64-byte canonical low-S r || s
    digest: str  # 0x-prefixed 32-byte payload digest used as WebAuthn challenge
    assertion: WebAuthnAssertion

    def to_dict(self) -> Dict[str, Any]:
        typed = self.payload.to_typed_data(self.domain)
        return {
            "varsigHeader": "0x" + self.varsig_header.hex(),
            "primaryType": typed["primaryType"],
            "domain": typed["domain"],
            "message": typed["message"],
            "digest": self.digest,
            "signature": "0x" + self.signature.hex(),
            "webauthn": {
                "authenticatorData": "0x" + self.assertion.authenticator_data.hex(),
                "clientDataJSON": self.assertion.client_data_json.decode("utf-8"),
                "publicKey": "0x" + self.assertion.public_key.hex(),
                "rpId": self.assertion.rp_id,
                "origin": self.assertion.origin,
            },
        }


def sign_delegation_webauthn(
    delegation: UcanDelegation,
    domain: EIP712Domain,
    p256_private_scalar32: bytes,
    p256_public_key65: bytes,
    rp_id: str,
    origin: str,
    sign_count: int = 1,
) -> WebAuthnUcanEnvelope:
    """Sign a UCAN delegation with a WebAuthn P-256 passkey using Varsig v1.0.1."""
    if delegation.varsig_header != WEBAUTHN_P256_VARSIG_HEADER:
        raise UcanCodecError(
            "Delegation varsig_header must match WEBAUTHN_P256_VARSIG_HEADER"
        )
    digest_bytes = delegation.eip712_digest(domain)
    sig64, auth_data, client_data_json = sign_p256_webauthn(
        challenge_bytes=digest_bytes,
        private_scalar32=p256_private_scalar32,
        rp_id=rp_id,
        origin=origin,
        sign_count=sign_count,
    )
    env = WebAuthnUcanEnvelope(
        domain=domain,
        payload=delegation,
        varsig_header=WEBAUTHN_P256_VARSIG_HEADER,
        signature=sig64,
        digest="0x" + digest_bytes.hex(),
        assertion=WebAuthnAssertion(
            authenticator_data=auth_data,
            client_data_json=client_data_json,
            public_key=p256_public_key65,
            rp_id=rp_id,
            origin=origin,
        ),
    )
    verify_webauthn_envelope(env, expected_domain=domain, expected_rp_id=rp_id, expected_origin=origin)
    return env


def verify_webauthn_envelope(
    envelope: WebAuthnUcanEnvelope,
    expected_domain: EIP712Domain | None = None,
    expected_rp_id: str | None = None,
    expected_origin: str | None = None,
) -> bool:
    """Verify a WebAuthn P-256 Varsig UCAN envelope."""
    if envelope.varsig_header != WEBAUTHN_P256_VARSIG_HEADER:
        raise UcanCodecError("Outer varsigHeader does not match WEBAUTHN_P256_VARSIG_HEADER")
    if envelope.payload.varsig_header != envelope.varsig_header:
        raise UcanCodecError("Inner payload varsigHeader does not match outer envelope")
    parsed = parse_varsig_header(envelope.varsig_header)
    if (
        parsed["curve"] != VARSIG_CURVE_P256
        or parsed["hash"] != VARSIG_HASH_SHA256
        or parsed["payload_encoding"] != VARSIG_ENCODING_WEBAUTHN
    ):
        raise UcanCodecError("Varsig header does not declare P-256/SHA2-256/WebAuthn")

    if expected_domain is not None and envelope.domain != expected_domain:
        raise UcanCodecError("Domain mismatch in WebAuthn UCAN envelope")

    computed_digest = envelope.payload.eip712_digest(envelope.domain)
    claimed_digest = _hex_to_bytes32(envelope.digest, "digest")
    if computed_digest != claimed_digest:
        raise UcanCodecError("WebAuthn UCAN payload digest mismatch")

    rp_id = expected_rp_id or envelope.assertion.rp_id
    origin = expected_origin or envelope.assertion.origin
    try:
        return verify_p256_webauthn(
            expected_challenge=computed_digest,
            public_key_uncompressed65=envelope.assertion.public_key,
            signature64=envelope.signature,
            authenticator_data=envelope.assertion.authenticator_data,
            client_data_json=envelope.assertion.client_data_json,
            expected_rp_id=rp_id,
            expected_origin=origin,
            require_user_verified=True,
        )
    except ValueError as exc:
        raise UcanCodecError(f"WebAuthn verification failed: {exc}") from exc
