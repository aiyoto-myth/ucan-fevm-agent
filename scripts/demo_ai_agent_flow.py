#!/usr/bin/env python3
"""End-to-end Filecoin Pay / USDFC AI-Agent UCAN Reference Flow Demo.

Demonstrates the exact RFP 3 AI-agent reference flow:
1. Wallet Owner delegates a narrow capability (spend up to 200 USDFC on Filecoin Pay
   over 7 days, max 50 USDFC/tx, restricted to 2 storage provider addresses) via
   EIP-712 Varsig (`ucan/dlg@1.0.0`).
2. Primary AI Agent monotonically attenuates authority to a Storage Sub-Agent
   (80 USDFC total, 30 USDFC/tx, 3 days, 1 SP recipient, narrowed command).
3. Storage Sub-Agent invokes a 30 USDFC payment (`ucan/inv@1.0.0`).
4. Off-chain Filecoin Pay Verifier Service validates the chain, enforces cumulative
   spend caps & replay protection, and emits a cryptographically signed UCAN Receipt
   (`ucan/rcpt@1.0.0`).
5. An independent auditor verifies the Receipt end-to-end.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ucan_fevm_agent import (
    AttenuationError,
    EIP712Domain,
    FILECOIN_MAINNET_CHAIN_ID,
    FILECOIN_MAINNET_PAY_CONTRACT,
    FILECOIN_MAINNET_USDFC_TOKEN,
    SpendLedgerVerifier,
    UcanDelegation,
    UcanInvocation,
    ZERO_BYTES32,
    did_pkh_from_address,
    keccak256,
    private_key_to_address,
    sign_delegation_eip712,
    sign_invocation_eip712,
    verify_eip712_envelope,
)

USDFC = 10**18


def main() -> None:
    domain = EIP712Domain(
        name="UCAN-FilecoinPay",
        version="1",
        chain_id=FILECOIN_MAINNET_CHAIN_ID,
        verifying_contract=FILECOIN_MAINNET_PAY_CONTRACT,
    )

    owner_pk = "0x1111111111111111111111111111111111111111111111111111111111111111"
    agent_pk = "0x2222222222222222222222222222222222222222222222222222222222222222"
    sub_pk = "0x3333333333333333333333333333333333333333333333333333333333333333"
    exec_pk = "0x4444444444444444444444444444444444444444444444444444444444444444"

    owner_did = did_pkh_from_address(private_key_to_address(owner_pk))
    agent_did = did_pkh_from_address(private_key_to_address(agent_pk))
    sub_did = did_pkh_from_address(private_key_to_address(sub_pk))
    exec_did = did_pkh_from_address(private_key_to_address(exec_pk))

    sp1 = "0x1000000000000000000000000000000000000001"
    sp2 = "0x2000000000000000000000000000000000000002"
    now = 1798243320

    # Step 1: Root delegation (Owner -> Primary AI Agent)
    root_env = sign_delegation_eip712(
        UcanDelegation(
            iss=owner_did,
            aud=agent_did,
            sub=owner_did,
            cmd="/filecoin/pay/usdfc/spend",
            token=FILECOIN_MAINNET_USDFC_TOKEN,
            max_amount_per_tx=50 * USDFC,
            max_total_amount=200 * USDFC,
            allowed_recipients=(sp1, sp2),
            not_before=now - 120,
            expires_at=now + 7 * 86400,
            nonce="0x" + keccak256(b"demo-root-1").hex(),
            parent_digest=ZERO_BYTES32,
        ),
        domain,
        owner_pk,
    )

    # Step 2: Sub-delegation (Primary AI Agent -> Storage Sub-Agent, narrowed scope)
    sub_env = sign_delegation_eip712(
        UcanDelegation(
            iss=agent_did,
            aud=sub_did,
            sub=owner_did,
            cmd="/filecoin/pay/usdfc/spend/storage",
            token=FILECOIN_MAINNET_USDFC_TOKEN,
            max_amount_per_tx=30 * USDFC,
            max_total_amount=80 * USDFC,
            allowed_recipients=(sp1,),
            not_before=now - 60,
            expires_at=now + 3 * 86400,
            nonce="0x" + keccak256(b"demo-sub-1").hex(),
            parent_digest=root_env.digest,
        ),
        domain,
        agent_pk,
    )

    # Step 3: Invocation (Storage Sub-Agent pays 30 USDFC to SP1)
    inv_env = sign_invocation_eip712(
        UcanInvocation(
            iss=sub_did,
            aud=exec_did,
            sub=owner_did,
            cmd="/filecoin/pay/usdfc/spend/storage",
            token=FILECOIN_MAINNET_USDFC_TOKEN,
            recipient=sp1,
            amount=30 * USDFC,
            issued_at=now - 10,
            expires_at=now + 300,
            nonce="0x" + keccak256(b"demo-inv-1").hex(),
            proof_digests=(root_env.digest, sub_env.digest),
        ),
        domain,
        sub_pk,
    )

    # Step 4: Off-chain Filecoin Pay Verifier validates & emits signed UCAN Receipt
    verifier = SpendLedgerVerifier(domain, exec_did, exec_pk)
    receipt_env = verifier.execute_invocation(inv_env, [root_env, sub_env], now=now)

    # Step 5: Independent audit verification of Receipt + replay rejection check
    recovered_executor = verify_eip712_envelope(receipt_env, expected_domain=domain)
    replay_blocked = False
    try:
        verifier.execute_invocation(inv_env, [root_env, sub_env], now=now + 1)
    except AttenuationError:
        replay_blocked = True

    summary = {
        "chainId": domain.chain_id,
        "verifyingContract": domain.verifying_contract,
        "rootDelegationDigest": root_env.digest,
        "subDelegationDigest": sub_env.digest,
        "invocationDigest": inv_env.digest,
        "receiptDigest": receipt_env.digest,
        "receiptStatus": receipt_env.payload.status,
        "amountSettledUSDFC": receipt_env.payload.amount_settled // USDFC,
        "verifiedReceiptExecutor": recovered_executor,
        "rootCumulativeSpentUSDFC": verifier.spent_for_delegation(root_env.digest) // USDFC,
        "replayAttackBlocked": replay_blocked,
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
