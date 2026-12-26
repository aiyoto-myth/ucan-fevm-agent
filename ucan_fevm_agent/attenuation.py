"""Scoped capability attenuation engine & off-chain Filecoin Pay / USDFC verifier.

Enforces monotonic capability attenuation across delegation chains:
    Wallet Owner (root) -> AI Agent -> [optional Sub-Agent ...] -> Filecoin Pay Executor

Security invariants enforced:
1. Cryptographic signature & Varsig EIP-712 domain verification on every hop & invocation
2. Principal continuity (parent.aud == child.iss, invariant subject sub, root.iss == root.sub)
3. Command namespace prefix monotonicity (segment-boundary safe, no widening)
4. Token binding invariance (USDFC address immutable down chain)
5. Spend-cap monotonicity (per-tx <= parent per-tx, total <= parent total, per-tx <= total)
6. Temporal monotonicity (notBefore >= parent.notBefore, expiresAt <= parent.expiresAt, active at `now`)
7. Recipient allowlist subset proof (cannot widen allowlist or drop restrictions to wildcard)
8. Cumulative spend accounting across EVERY ancestor delegation digest (blocks split-delegation bypass)
9. Invocation nonce replay protection & delegation revocation list
10. Signed UCAN Receipt (`ucan/rcpt@1.0.0`) attestation binding invocation -> settlement outcome
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .crypto_primitives import to_checksum_address
from .ucan_codec import (
    EIP712Domain,
    SignedUcanEnvelope,
    UcanCodecError,
    UcanDelegation,
    UcanInvocation,
    UcanReceipt,
    ZERO_BYTES32,
    sign_receipt_eip712,
    verify_eip712_envelope,
)


class AttenuationError(ValueError):
    """Raised when a delegation chain or invocation violates attenuation or safety rules."""


@dataclass(frozen=True)
class AttenuationProof:
    """Verified effective capability envelope derived from a monotonic delegation chain."""

    root_subject: str
    leaf_delegate: str
    effective_cmd: str
    token: str
    effective_max_per_tx: int
    effective_max_total: int
    effective_recipients: Tuple[str, ...]  # empty only if entire chain explicitly wildcard
    effective_not_before: int
    effective_expires_at: int
    chain_digests: Tuple[str, ...]


def _is_cmd_attenuation(parent_cmd: str, child_cmd: str) -> bool:
    """Return True iff child_cmd is equal to or a strict slash-delimited sub-command of parent_cmd."""
    if not parent_cmd.startswith("/") or not child_cmd.startswith("/"):
        return False
    if ".." in child_cmd.split("/") or "//" in child_cmd:
        return False
    if parent_cmd == "/":
        return True
    p = parent_cmd.rstrip("/")
    c = child_cmd.rstrip("/")
    if c == p:
        return True
    return c.startswith(p + "/")


def verify_attenuation_chain(
    delegations: Sequence[SignedUcanEnvelope],
    expected_domain: EIP712Domain,
    now: int,
    revoked_digests: Optional[Set[str]] = None,
) -> AttenuationProof:
    """Verify a root-to-leaf delegation chain and return its monotonic AttenuationProof."""
    if not delegations:
        raise AttenuationError("Delegation chain must not be empty")

    revoked = {d.lower() for d in (revoked_digests or set())}
    seen_digests: Set[str] = set()
    chain_digests: List[str] = []

    prev_dlg: Optional[UcanDelegation] = None
    prev_digest: Optional[str] = None

    for idx, env in enumerate(delegations):
        if not isinstance(env.payload, UcanDelegation):
            raise AttenuationError(f"Chain element {idx} is not a UcanDelegation")

        try:
            verify_eip712_envelope(env, expected_domain=expected_domain)
        except UcanCodecError as exc:
            raise AttenuationError(
                f"Delegation {idx} cryptographic verification failed: {exc}"
            ) from exc

        dlg = env.payload
        digest_l = env.digest.lower()

        if digest_l in revoked:
            raise AttenuationError(f"Delegation {idx} ({env.digest}) has been revoked")
        if digest_l in seen_digests:
            raise AttenuationError(f"Cycle or duplicate delegation detected at index {idx}")
        seen_digests.add(digest_l)

        # Basic bounds sanity
        if dlg.max_amount_per_tx <= 0 or dlg.max_total_amount <= 0:
            raise AttenuationError(f"Delegation {idx} spend caps must be strictly positive")
        if dlg.max_amount_per_tx > dlg.max_total_amount:
            raise AttenuationError(
                f"Delegation {idx} maxAmountPerTx ({dlg.max_amount_per_tx}) exceeds "
                f"maxTotalAmount ({dlg.max_total_amount})"
            )
        if dlg.not_before >= dlg.expires_at:
            raise AttenuationError(
                f"Delegation {idx} has invalid validity window: "
                f"notBefore ({dlg.not_before}) >= expiresAt ({dlg.expires_at})"
            )
        if now < dlg.not_before:
            raise AttenuationError(
                f"Delegation {idx} not yet valid (now={now} < notBefore={dlg.not_before})"
            )
        if now >= dlg.expires_at:
            raise AttenuationError(
                f"Delegation {idx} expired (now={now} >= expiresAt={dlg.expires_at})"
            )

        if idx == 0:
            # Root delegation invariants
            if dlg.parent_digest != ZERO_BYTES32:
                raise AttenuationError("Root delegation parentDigest must be zero bytes32")
            if dlg.iss != dlg.sub:
                raise AttenuationError(
                    f"Root delegation issuer ({dlg.iss}) must equal subject ({dlg.sub})"
                )
        else:
            assert prev_dlg is not None and prev_digest is not None
            # 1. Parent digest linkage
            if dlg.parent_digest.lower() != prev_digest.lower():
                raise AttenuationError(
                    f"Broken parentDigest link at hop {idx}: "
                    f"{dlg.parent_digest} != {prev_digest}"
                )
            # 2. Principal continuity & subject immutability
            if dlg.iss != prev_dlg.aud:
                raise AttenuationError(
                    f"Principal discontinuity at hop {idx}: "
                    f"child.iss ({dlg.iss}) != parent.aud ({prev_dlg.aud})"
                )
            if dlg.sub != prev_dlg.sub:
                raise AttenuationError(
                    f"Subject mismatch at hop {idx}: {dlg.sub} != {prev_dlg.sub}"
                )
            # 3. Command namespace monotonicity
            if not _is_cmd_attenuation(prev_dlg.cmd, dlg.cmd):
                raise AttenuationError(
                    f"Command escalation at hop {idx}: {dlg.cmd!r} is not attenuated from {prev_dlg.cmd!r}"
                )
            # 4. Token immutability
            if dlg.token != prev_dlg.token:
                raise AttenuationError(
                    f"Token escalation at hop {idx}: {dlg.token} != {prev_dlg.token}"
                )
            # 5. Spend-cap monotonicity
            if dlg.max_amount_per_tx > prev_dlg.max_amount_per_tx:
                raise AttenuationError(
                    f"Per-tx spend cap escalation at hop {idx}: "
                    f"{dlg.max_amount_per_tx} > {prev_dlg.max_amount_per_tx}"
                )
            if dlg.max_total_amount > prev_dlg.max_total_amount:
                raise AttenuationError(
                    f"Total spend cap escalation at hop {idx}: "
                    f"{dlg.max_total_amount} > {prev_dlg.max_total_amount}"
                )
            # 6. Temporal window monotonicity
            if dlg.not_before < prev_dlg.not_before:
                raise AttenuationError(
                    f"notBefore escalation at hop {idx}: "
                    f"{dlg.not_before} < {prev_dlg.not_before}"
                )
            if dlg.expires_at > prev_dlg.expires_at:
                raise AttenuationError(
                    f"Expiry escalation at hop {idx}: "
                    f"{dlg.expires_at} > {prev_dlg.expires_at}"
                )
            # 7. Recipient allowlist subset proof
            if prev_dlg.allowed_recipients:
                if not dlg.allowed_recipients:
                    raise AttenuationError(
                        f"Recipient allowlist wildcard escalation at hop {idx}: "
                        "child cannot clear parent allowlist"
                    )
                parent_set = set(prev_dlg.allowed_recipients)
                child_set = set(dlg.allowed_recipients)
                if not child_set.issubset(parent_set):
                    extras = sorted(child_set - parent_set)
                    raise AttenuationError(
                        f"Recipient allowlist escalation at hop {idx}: "
                        f"unauthorized recipients {extras}"
                    )

        chain_digests.append(env.digest)
        prev_dlg = dlg
        prev_digest = env.digest

    assert prev_dlg is not None
    return AttenuationProof(
        root_subject=prev_dlg.sub,
        leaf_delegate=prev_dlg.aud,
        effective_cmd=prev_dlg.cmd,
        token=prev_dlg.token,
        effective_max_per_tx=prev_dlg.max_amount_per_tx,
        effective_max_total=prev_dlg.max_total_amount,
        effective_recipients=prev_dlg.allowed_recipients,
        effective_not_before=prev_dlg.not_before,
        effective_expires_at=prev_dlg.expires_at,
        chain_digests=tuple(chain_digests),
    )


class SpendLedgerVerifier:
    """Off-chain Filecoin Pay / USDFC executor verifying UCAN invocations & issuing Receipts.

    Enforces:
    - Monotonic attenuation chain proof
    - Per-delegation cumulative spend tracking (prevents split-branch budget bypass)
    - Invocation nonce replay protection
    - Delegation revocation
    - Cryptographically signed UCAN Receipt (`ucan/rcpt@1.0.0`) emission
    """

    def __init__(
        self,
        domain: EIP712Domain,
        executor_did: str,
        executor_private_key: bytes | str,
    ) -> None:
        self.domain = domain
        self.executor_did = executor_did
        self._executor_private_key = executor_private_key
        self._spent_by_delegation: Dict[str, int] = {}
        self._used_invocation_nonces: Set[Tuple[str, str]] = set()
        self._revoked_digests: Set[str] = set()
        self._receipts: List[SignedUcanEnvelope] = []

    def revoke_delegation(self, delegation_digest: str) -> None:
        self._revoked_digests.add(delegation_digest.lower())

    def spent_for_delegation(self, delegation_digest: str) -> int:
        return self._spent_by_delegation.get(delegation_digest.lower(), 0)

    @property
    def receipts(self) -> Tuple[SignedUcanEnvelope, ...]:
        return tuple(self._receipts)

    def execute_invocation(
        self,
        invocation_env: SignedUcanEnvelope,
        delegation_chain: Sequence[SignedUcanEnvelope],
        now: int,
        settlement_ref: Optional[str] = None,
    ) -> SignedUcanEnvelope:
        """Validate invocation + delegation chain off-chain, record spend, and return signed Receipt."""
        if not isinstance(invocation_env.payload, UcanInvocation):
            raise AttenuationError("Expected a signed UcanInvocation envelope")

        # 1. Verify invocation signature & domain
        try:
            verify_eip712_envelope(invocation_env, expected_domain=self.domain)
        except UcanCodecError as exc:
            raise AttenuationError(f"Invocation cryptographic verification failed: {exc}") from exc

        inv = invocation_env.payload

        # 2. Check audience (intended executor), temporal validity, positive amount
        if inv.aud != self.executor_did:
            raise AttenuationError(
                f"Invocation audience mismatch: got {inv.aud}, expected {self.executor_did}"
            )
        if inv.issued_at >= inv.expires_at:
            raise AttenuationError("Invocation issuedAt must be strictly less than expiresAt")
        if now < inv.issued_at:
            raise AttenuationError(
                f"Invocation not yet valid (now={now} < issuedAt={inv.issued_at})"
            )
        if now >= inv.expires_at:
            raise AttenuationError(
                f"Invocation expired (now={now} >= expiresAt={inv.expires_at})"
            )
        if inv.amount <= 0:
            raise AttenuationError("Invocation amount must be strictly positive")

        # 3. Replay protection on (invoker_did, nonce)
        nonce_key = (inv.iss, inv.nonce.lower())
        if nonce_key in self._used_invocation_nonces:
            raise AttenuationError(
                f"Replay attack detected: nonce {inv.nonce} already consumed for {inv.iss}"
            )

        # 4. Verify delegation chain & monotonic attenuation
        proof = verify_attenuation_chain(
            delegations=delegation_chain,
            expected_domain=self.domain,
            now=now,
            revoked_digests=self._revoked_digests,
        )

        # 5. Bind invocation proofs exactly to verified delegation chain
        expected_proofs = tuple(d.lower() for d in proof.chain_digests)
        claimed_proofs = tuple(d.lower() for d in inv.proof_digests)
        if claimed_proofs != expected_proofs:
            raise AttenuationError(
                "Invocation proofDigests do not match the supplied delegation chain"
            )

        # 6. Bind invoker, subject, command, token, recipient, and spend limits
        if inv.iss != proof.leaf_delegate:
            raise AttenuationError(
                f"Invoker {inv.iss} is not the leaf delegate {proof.leaf_delegate}"
            )
        if inv.sub != proof.root_subject:
            raise AttenuationError(
                f"Invocation subject {inv.sub} != delegation subject {proof.root_subject}"
            )
        if not _is_cmd_attenuation(proof.effective_cmd, inv.cmd):
            raise AttenuationError(
                f"Invocation command {inv.cmd!r} exceeds delegated command {proof.effective_cmd!r}"
            )
        if inv.token != proof.token:
            raise AttenuationError(
                f"Invocation token {inv.token} != delegated token {proof.token}"
            )
        recipient_cs = to_checksum_address(inv.recipient)
        if proof.effective_recipients and recipient_cs not in proof.effective_recipients:
            raise AttenuationError(
                f"Recipient {recipient_cs} is not in allowedRecipients {proof.effective_recipients}"
            )
        if inv.amount > proof.effective_max_per_tx:
            raise AttenuationError(
                f"Invocation amount {inv.amount} exceeds per-tx cap {proof.effective_max_per_tx}"
            )

        # 7. Cumulative budget check across EVERY delegation in the chain (blocks split-branch bypass)
        for env in delegation_chain:
            assert isinstance(env.payload, UcanDelegation)
            d_key = env.digest.lower()
            already_spent = self._spent_by_delegation.get(d_key, 0)
            if already_spent + inv.amount > env.payload.max_total_amount:
                raise AttenuationError(
                    f"Cumulative spend cap exceeded on delegation {env.digest}: "
                    f"{already_spent} + {inv.amount} > {env.payload.max_total_amount}"
                )

        # 8. Commit state atomically
        self._used_invocation_nonces.add(nonce_key)
        for env in delegation_chain:
            d_key = env.digest.lower()
            self._spent_by_delegation[d_key] = (
                self._spent_by_delegation.get(d_key, 0) + inv.amount
            )

        # 9. Emit cryptographically signed UCAN Receipt (ucan/rcpt@1.0.0)
        if settlement_ref is None:
            ref_bytes = hashlib.sha256(
                b"filecoin-pay-settle:"
                + bytes.fromhex(invocation_env.digest[2:])
                + now.to_bytes(8, "big")
            ).digest()
            settlement_ref = "0x" + ref_bytes.hex()

        rcpt_nonce = "0x" + hashlib.sha256(
            b"ucan-rcpt-nonce:"
            + bytes.fromhex(invocation_env.digest[2:])
            + len(self._receipts).to_bytes(8, "big")
        ).hexdigest()

        receipt = UcanReceipt(
            executor=self.executor_did,
            invocation_digest=invocation_env.digest,
            status="ok",
            token=inv.token,
            recipient=recipient_cs,
            amount_settled=inv.amount,
            settlement_ref=settlement_ref,
            executed_at=now,
            nonce=rcpt_nonce,
        )
        signed_receipt = sign_receipt_eip712(
            receipt=receipt,
            domain=self.domain,
            private_key=self._executor_private_key,
        )
        self._receipts.append(signed_receipt)
        return signed_receipt
