"""Deterministic cross-language test vector generator for EIP-712 & WebAuthn Varsig UCANs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .attenuation import SpendLedgerVerifier, verify_attenuation_chain
from .crypto_primitives import (
    SECP256K1_N,
    generate_p256_keypair,
    keccak256,
    private_key_to_address,
)
from .ucan_codec import (
    EIP712Domain,
    EIP712_DOMAIN_TYPE,
    EIP712_DOMAIN_TYPEHASH,
    EIP712_VARSIG_HEADER,
    FILECOIN_CALIBRATION_CHAIN_ID,
    FILECOIN_CALIBRATION_PAY_CONTRACT,
    FILECOIN_MAINNET_CHAIN_ID,
    FILECOIN_MAINNET_PAY_CONTRACT,
    FILECOIN_MAINNET_USDFC_TOKEN,
    UCAN_DELEGATION_TYPE,
    UCAN_DELEGATION_TYPEHASH,
    UCAN_INVOCATION_TYPE,
    UCAN_INVOCATION_TYPEHASH,
    UCAN_RECEIPT_TYPE,
    UCAN_RECEIPT_TYPEHASH,
    UcanDelegation,
    UcanInvocation,
    WEBAUTHN_P256_VARSIG_HEADER,
    ZERO_BYTES32,
    did_pkh_from_address,
    sign_delegation_eip712,
    sign_delegation_webauthn,
    sign_invocation_eip712,
)

# Deterministic public test keys (FOR TEST VECTORS ONLY — NEVER USE WITH REAL FUNDS)
TEST_KEYS = {
    "wallet_owner": "0x1111111111111111111111111111111111111111111111111111111111111111",
    "primary_agent": "0x2222222222222222222222222222222222222222222222222222222222222222",
    "sub_agent": "0x3333333333333333333333333333333333333333333333333333333333333333",
    "executor": "0x4444444444444444444444444444444444444444444444444444444444444444",
    "attacker": "0x5555555555555555555555555555555555555555555555555555555555555555",
}

USDFC_UNIT = 10**18  # 18 decimals

# Fixed Filecoin SP recipient addresses (checksummed)
SP_RECIPIENT_1 = "0x1000000000000000000000000000000000000001"
SP_RECIPIENT_2 = "0x2000000000000000000000000000000000000002"
UNAUTHORIZED_RECIPIENT = "0x9999999999999999999999999999999999999999"

BASE_TIME = 1798243200  # 2026-12-26T00:00:00Z
SEVEN_DAYS = 7 * 24 * 3600
THREE_DAYS = 3 * 24 * 3600


def _nonce(label: str) -> str:
    return "0x" + keccak256(f"ucan-rfp3-vector:{label}".encode("utf-8")).hex()


def generate_all_vectors() -> Dict[str, Any]:
    domain = EIP712Domain(
        name="UCAN-FilecoinPay",
        version="1",
        chain_id=FILECOIN_MAINNET_CHAIN_ID,
        verifying_contract=FILECOIN_MAINNET_PAY_CONTRACT,
    )
    calib_domain = EIP712Domain(
        name="UCAN-FilecoinPay",
        version="1",
        chain_id=FILECOIN_CALIBRATION_CHAIN_ID,
        verifying_contract=FILECOIN_CALIBRATION_PAY_CONTRACT,
    )

    addrs = {k: private_key_to_address(v) for k, v in TEST_KEYS.items()}
    dids = {k: did_pkh_from_address(addr, FILECOIN_MAINNET_CHAIN_ID) for k, addr in addrs.items()}

    # ------------------------------------------------------------------
    # Vector 1: Valid single-hop delegation + invocation + signed receipt
    # ------------------------------------------------------------------
    root_dlg = UcanDelegation(
        iss=dids["wallet_owner"],
        aud=dids["primary_agent"],
        sub=dids["wallet_owner"],
        cmd="/filecoin/pay/usdfc/spend",
        token=FILECOIN_MAINNET_USDFC_TOKEN,
        max_amount_per_tx=50 * USDFC_UNIT,
        max_total_amount=200 * USDFC_UNIT,
        allowed_recipients=(SP_RECIPIENT_1, SP_RECIPIENT_2),
        not_before=BASE_TIME,
        expires_at=BASE_TIME + SEVEN_DAYS,
        nonce=_nonce("root_dlg_1"),
        parent_digest=ZERO_BYTES32,
    )
    root_dlg_env = sign_delegation_eip712(root_dlg, domain, TEST_KEYS["wallet_owner"])

    inv_1 = UcanInvocation(
        iss=dids["primary_agent"],
        aud=dids["executor"],
        sub=dids["wallet_owner"],
        cmd="/filecoin/pay/usdfc/spend",
        token=FILECOIN_MAINNET_USDFC_TOKEN,
        recipient=SP_RECIPIENT_1,
        amount=25 * USDFC_UNIT,
        issued_at=BASE_TIME + 60,
        expires_at=BASE_TIME + 660,
        nonce=_nonce("inv_1"),
        proof_digests=(root_dlg_env.digest,),
    )
    inv_1_env = sign_invocation_eip712(inv_1, domain, TEST_KEYS["primary_agent"])

    verifier_1 = SpendLedgerVerifier(domain, dids["executor"], TEST_KEYS["executor"])
    rcpt_1_env = verifier_1.execute_invocation(
        inv_1_env, [root_dlg_env], now=BASE_TIME + 120
    )

    # ------------------------------------------------------------------
    # Vector 2: Valid two-hop monotonically attenuated chain + invocation + receipt
    # ------------------------------------------------------------------
    sub_dlg = UcanDelegation(
        iss=dids["primary_agent"],
        aud=dids["sub_agent"],
        sub=dids["wallet_owner"],
        cmd="/filecoin/pay/usdfc/spend/storage",
        token=FILECOIN_MAINNET_USDFC_TOKEN,
        max_amount_per_tx=30 * USDFC_UNIT,
        max_total_amount=80 * USDFC_UNIT,
        allowed_recipients=(SP_RECIPIENT_1,),
        not_before=BASE_TIME + 60,
        expires_at=BASE_TIME + THREE_DAYS,
        nonce=_nonce("sub_dlg_1"),
        parent_digest=root_dlg_env.digest,
    )
    sub_dlg_env = sign_delegation_eip712(sub_dlg, domain, TEST_KEYS["primary_agent"])
    verify_attenuation_chain([root_dlg_env, sub_dlg_env], domain, now=BASE_TIME + 120)

    inv_2 = UcanInvocation(
        iss=dids["sub_agent"],
        aud=dids["executor"],
        sub=dids["wallet_owner"],
        cmd="/filecoin/pay/usdfc/spend/storage",
        token=FILECOIN_MAINNET_USDFC_TOKEN,
        recipient=SP_RECIPIENT_1,
        amount=30 * USDFC_UNIT,
        issued_at=BASE_TIME + 120,
        expires_at=BASE_TIME + 720,
        nonce=_nonce("inv_2"),
        proof_digests=(root_dlg_env.digest, sub_dlg_env.digest),
    )
    inv_2_env = sign_invocation_eip712(inv_2, domain, TEST_KEYS["sub_agent"])

    verifier_2 = SpendLedgerVerifier(domain, dids["executor"], TEST_KEYS["executor"])
    rcpt_2_env = verifier_2.execute_invocation(
        inv_2_env, [root_dlg_env, sub_dlg_env], now=BASE_TIME + 180
    )

    # ------------------------------------------------------------------
    # Vector 3: Valid WebAuthn P-256 (Passkey) Varsig delegation
    # ------------------------------------------------------------------
    p256_seed = keccak256(b"ucan-rfp3-p256-passkey-seed-v1")
    p256_priv, p256_pub = generate_p256_keypair(seed32=p256_seed)
    webauthn_dlg = UcanDelegation(
        iss=f"did:key:p256:{p256_pub.hex()}",
        aud=dids["primary_agent"],
        sub=f"did:key:p256:{p256_pub.hex()}",
        cmd="/filecoin/pay/usdfc/spend",
        token=FILECOIN_MAINNET_USDFC_TOKEN,
        max_amount_per_tx=10 * USDFC_UNIT,
        max_total_amount=50 * USDFC_UNIT,
        allowed_recipients=(SP_RECIPIENT_1,),
        not_before=BASE_TIME,
        expires_at=BASE_TIME + THREE_DAYS,
        nonce=_nonce("webauthn_dlg_1"),
        parent_digest=ZERO_BYTES32,
        varsig_header=WEBAUTHN_P256_VARSIG_HEADER,
    )
    webauthn_env = sign_delegation_webauthn(
        delegation=webauthn_dlg,
        domain=domain,
        p256_private_scalar32=p256_priv,
        p256_public_key65=p256_pub,
        rp_id="pay.filecoin.io",
        origin="https://pay.filecoin.io",
        sign_count=42,
    )

    # ------------------------------------------------------------------
    # Negative / Adversarial Vectors
    # ------------------------------------------------------------------
    # N1: Malleated high-S signature (s' = n - s, v' = flipped)
    orig_sig = root_dlg_env.signature
    r_bytes = orig_sig[0:32]
    s_int = int.from_bytes(orig_sig[32:64], "big")
    high_s_int = SECP256K1_N - s_int
    flipped_v = 28 if orig_sig[64] == 27 else 27
    malleated_sig = r_bytes + high_s_int.to_bytes(32, "big") + bytes([flipped_v])
    n1_high_s = root_dlg_env.to_dict()
    n1_high_s["signature"] = "0x" + malleated_sig.hex()

    # N2: Tampered payload amount with original signature & digest
    n2_tampered = root_dlg_env.to_dict()
    n2_tampered["message"] = dict(n2_tampered["message"])
    n2_tampered["message"]["maxAmountPerTx"] = 5000 * USDFC_UNIT

    # N3: Cross-chain domain replay (signed for Calibration 314159, presented to Mainnet 314)
    calib_owner_did = did_pkh_from_address(addrs["wallet_owner"], FILECOIN_CALIBRATION_CHAIN_ID)
    calib_agent_did = did_pkh_from_address(addrs["primary_agent"], FILECOIN_CALIBRATION_CHAIN_ID)
    calib_dlg = UcanDelegation(
        iss=calib_owner_did,
        aud=calib_agent_did,
        sub=calib_owner_did,
        cmd="/filecoin/pay/usdfc/spend",
        token=FILECOIN_MAINNET_USDFC_TOKEN,
        max_amount_per_tx=50 * USDFC_UNIT,
        max_total_amount=200 * USDFC_UNIT,
        allowed_recipients=(SP_RECIPIENT_1,),
        not_before=BASE_TIME,
        expires_at=BASE_TIME + SEVEN_DAYS,
        nonce=_nonce("calib_dlg_1"),
        parent_digest=ZERO_BYTES32,
    )
    calib_dlg_env = sign_delegation_eip712(calib_dlg, calib_domain, TEST_KEYS["wallet_owner"])

    # N4: Spend cap escalation in sub-delegation (maxTotalAmount 250 > parent 200)
    esc_spend_dlg = UcanDelegation(
        iss=dids["primary_agent"],
        aud=dids["sub_agent"],
        sub=dids["wallet_owner"],
        cmd="/filecoin/pay/usdfc/spend",
        token=FILECOIN_MAINNET_USDFC_TOKEN,
        max_amount_per_tx=50 * USDFC_UNIT,
        max_total_amount=250 * USDFC_UNIT,
        allowed_recipients=(SP_RECIPIENT_1,),
        not_before=BASE_TIME,
        expires_at=BASE_TIME + THREE_DAYS,
        nonce=_nonce("esc_spend"),
        parent_digest=root_dlg_env.digest,
    )
    esc_spend_env = sign_delegation_eip712(esc_spend_dlg, domain, TEST_KEYS["primary_agent"])

    # N5: Recipient allowlist escalation in sub-delegation
    esc_recip_dlg = UcanDelegation(
        iss=dids["primary_agent"],
        aud=dids["sub_agent"],
        sub=dids["wallet_owner"],
        cmd="/filecoin/pay/usdfc/spend",
        token=FILECOIN_MAINNET_USDFC_TOKEN,
        max_amount_per_tx=20 * USDFC_UNIT,
        max_total_amount=50 * USDFC_UNIT,
        allowed_recipients=(SP_RECIPIENT_1, UNAUTHORIZED_RECIPIENT),
        not_before=BASE_TIME,
        expires_at=BASE_TIME + THREE_DAYS,
        nonce=_nonce("esc_recip"),
        parent_digest=root_dlg_env.digest,
    )
    esc_recip_env = sign_delegation_eip712(esc_recip_dlg, domain, TEST_KEYS["primary_agent"])

    # N6: Command namespace widening in sub-delegation
    esc_cmd_dlg = UcanDelegation(
        iss=dids["primary_agent"],
        aud=dids["sub_agent"],
        sub=dids["wallet_owner"],
        cmd="/filecoin/pay",
        token=FILECOIN_MAINNET_USDFC_TOKEN,
        max_amount_per_tx=20 * USDFC_UNIT,
        max_total_amount=50 * USDFC_UNIT,
        allowed_recipients=(SP_RECIPIENT_1,),
        not_before=BASE_TIME,
        expires_at=BASE_TIME + THREE_DAYS,
        nonce=_nonce("esc_cmd"),
        parent_digest=root_dlg_env.digest,
    )
    esc_cmd_env = sign_delegation_eip712(esc_cmd_dlg, domain, TEST_KEYS["primary_agent"])

    return {
        "schemaVersion": "0.1.0",
        "rfp": "Filecoin ProPGF R&D RFP 3: Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents",
        "constants": {
            "varsigEip712Header": "0x" + EIP712_VARSIG_HEADER.hex(),
            "varsigWebauthnP256Header": "0x" + WEBAUTHN_P256_VARSIG_HEADER.hex(),
            "eip712DomainType": EIP712_DOMAIN_TYPE,
            "eip712DomainTypehash": "0x" + EIP712_DOMAIN_TYPEHASH.hex(),
            "ucanDelegationType": UCAN_DELEGATION_TYPE,
            "ucanDelegationTypehash": "0x" + UCAN_DELEGATION_TYPEHASH.hex(),
            "ucanInvocationType": UCAN_INVOCATION_TYPE,
            "ucanInvocationTypehash": "0x" + UCAN_INVOCATION_TYPEHASH.hex(),
            "ucanReceiptType": UCAN_RECEIPT_TYPE,
            "ucanReceiptTypehash": "0x" + UCAN_RECEIPT_TYPEHASH.hex(),
            "filecoinMainnetDomain": domain.to_dict(),
            "filecoinMainnetDomainSeparator": "0x" + domain.domain_separator().hex(),
            "filecoinMainnetUsdfc": FILECOIN_MAINNET_USDFC_TOKEN,
        },
        "testPrincipals": {
            role: {"address": addrs[role], "did": dids[role]} for role in addrs
        },
        "validVectors": [
            {
                "id": "V1_single_hop_delegation_invocation_receipt",
                "description": "Wallet owner delegates 200 USDFC (50/tx, 7 days) to AI agent; agent spends 25 USDFC to SP1; executor emits signed UCAN Receipt.",
                "verificationTime": BASE_TIME + 120,
                "delegationChain": [root_dlg_env.to_dict()],
                "invocation": inv_1_env.to_dict(),
                "receipt": rcpt_1_env.to_dict(),
                "expectedStructHashes": {
                    "rootDelegation": "0x" + root_dlg.struct_hash().hex(),
                    "invocation": "0x" + inv_1.struct_hash().hex(),
                    "receipt": "0x" + rcpt_1_env.payload.struct_hash().hex(),
                },
            },
            {
                "id": "V2_two_hop_monotonic_attenuation_and_receipt",
                "description": "Two-hop monotonic attenuation: Owner -> Primary Agent -> Sub-Agent (narrowed cmd, 80 total / 30 per tx, 3 days, SP1 only).",
                "verificationTime": BASE_TIME + 180,
                "delegationChain": [root_dlg_env.to_dict(), sub_dlg_env.to_dict()],
                "invocation": inv_2_env.to_dict(),
                "receipt": rcpt_2_env.to_dict(),
                "expectedStructHashes": {
                    "rootDelegation": "0x" + root_dlg.struct_hash().hex(),
                    "subDelegation": "0x" + sub_dlg.struct_hash().hex(),
                    "invocation": "0x" + inv_2.struct_hash().hex(),
                    "receipt": "0x" + rcpt_2_env.payload.struct_hash().hex(),
                },
            },
            {
                "id": "V3_webauthn_p256_varsig_delegation",
                "description": "Passkey / WebAuthn P-256 (ES256) Varsig v1.0.1 delegation binding EIP-712 digest as WebAuthn challenge.",
                "verificationTime": BASE_TIME + 60,
                "envelope": webauthn_env.to_dict(),
                "expectedStructHash": "0x" + webauthn_dlg.struct_hash().hex(),
            },
        ],
        "invalidVectors": [
            {
                "id": "N1_high_s_malleated_signature",
                "expectedError": "Non-canonical high-S signature rejected (Varsig / BIP-146)",
                "envelope": n1_high_s,
            },
            {
                "id": "N2_tampered_amount_digest_mismatch",
                "expectedError": "Digest mismatch (tampered payload)",
                "envelope": n2_tampered,
            },
            {
                "id": "N3_wrong_domain_chain_id",
                "expectedError": "EIP-712 domain mismatch (Calibration 314159 vs Mainnet 314)",
                "expectedDomain": domain.to_dict(),
                "envelope": calib_dlg_env.to_dict(),
            },
            {
                "id": "N4_expired_delegation",
                "expectedError": "Delegation expired (now >= expiresAt)",
                "verificationTime": BASE_TIME + SEVEN_DAYS + 1,
                "delegationChain": [root_dlg_env.to_dict()],
            },
            {
                "id": "N5_not_yet_valid_delegation",
                "expectedError": "Delegation not yet valid (now < notBefore)",
                "verificationTime": BASE_TIME - 1,
                "delegationChain": [root_dlg_env.to_dict()],
            },
            {
                "id": "N6_spend_cap_escalation",
                "expectedError": "Total spend cap escalation (250 USDFC > parent 200 USDFC)",
                "verificationTime": BASE_TIME + 120,
                "delegationChain": [root_dlg_env.to_dict(), esc_spend_env.to_dict()],
            },
            {
                "id": "N7_recipient_allowlist_escalation",
                "expectedError": "Recipient allowlist escalation (unauthorized recipient added)",
                "verificationTime": BASE_TIME + 120,
                "delegationChain": [root_dlg_env.to_dict(), esc_recip_env.to_dict()],
            },
            {
                "id": "N8_command_namespace_escalation",
                "expectedError": "Command escalation (/filecoin/pay wider than /filecoin/pay/usdfc/spend)",
                "verificationTime": BASE_TIME + 120,
                "delegationChain": [root_dlg_env.to_dict(), esc_cmd_env.to_dict()],
            },
            {
                "id": "N9_replay_invocation_nonce",
                "expectedError": "Replay attack detected (invocation nonce already consumed)",
                "verificationTime": BASE_TIME + 120,
                "delegationChain": [root_dlg_env.to_dict()],
                "invocation": inv_1_env.to_dict(),
            },
        ],
    }


def write_vectors(output_path: Path) -> Path:
    vectors = generate_all_vectors()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
    return output_path


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    out = write_vectors(root / "test_vectors" / "eip712_varsig_vectors.json")
    print(f"Wrote {out}")
