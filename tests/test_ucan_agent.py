"""Unit and adversarial security test suite for ucan_fevm_agent."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import unittest

from ucan_fevm_agent import (
    AttenuationError,
    EIP712Domain,
    EIP712_VARSIG_HEADER,
    FILECOIN_CALIBRATION_CHAIN_ID,
    FILECOIN_CALIBRATION_PAY_CONTRACT,
    FILECOIN_MAINNET_CHAIN_ID,
    FILECOIN_MAINNET_PAY_CONTRACT,
    FILECOIN_MAINNET_USDFC_TOKEN,
    P256_N,
    SECP256K1_N,
    SECP256K1_N_HALF,
    SpendLedgerVerifier,
    UcanCodecError,
    UcanDelegation,
    UcanInvocation,
    UcanReceipt,
    WEBAUTHN_P256_VARSIG_HEADER,
    WebAuthnAssertion,
    WebAuthnUcanEnvelope,
    ZERO_BYTES32,
    decode_uvarint,
    did_pkh_from_address,
    ecrecover_secp256k1_digest,
    encode_uvarint,
    generate_p256_keypair,
    keccak256,
    parse_varsig_header,
    private_key_to_address,
    sign_delegation_eip712,
    sign_delegation_webauthn,
    sign_invocation_eip712,
    sign_secp256k1_digest,
    to_checksum_address,
    verify_attenuation_chain,
    verify_eip712_envelope,
    verify_webauthn_envelope,
)
from ucan_fevm_agent.ucan_codec import SignedUcanEnvelope

USDFC = 10**18
BASE_TIME = 1798243200
DAY = 86400

OWNER_PK = "0x1111111111111111111111111111111111111111111111111111111111111111"
AGENT_PK = "0x2222222222222222222222222222222222222222222222222222222222222222"
SUB_PK = "0x3333333333333333333333333333333333333333333333333333333333333333"
EXEC_PK = "0x4444444444444444444444444444444444444444444444444444444444444444"
ATTACKER_PK = "0x5555555555555555555555555555555555555555555555555555555555555555"

SP1 = "0x1000000000000000000000000000000000000001"
SP2 = "0x2000000000000000000000000000000000000002"
EVIL_RECIPIENT = "0x9999999999999999999999999999999999999999"
FAKE_TOKEN = "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF"


def _nonce(tag: str) -> str:
    return "0x" + keccak256(f"test:{tag}".encode("utf-8")).hex()


class TestCryptoPrimitives(unittest.TestCase):
    def test_keccak256_known_vectors(self) -> None:
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )
        # ERC-20 transfer selector
        self.assertEqual(
            keccak256(b"transfer(address,uint256)")[:4].hex(),
            "a9059cbb",
        )

    def test_uvarint_roundtrip_and_overlong_rejection(self) -> None:
        for val in (0, 1, 0x34, 0x7F, 0x80, 0xEC, 0xE7, 0x1200, 0xE712, 0xF1D0, 1 << 28):
            enc = encode_uvarint(val)
            dec, end = decode_uvarint(enc, 0)
            self.assertEqual(dec, val)
            self.assertEqual(end, len(enc))
        # Reject non-canonical overlong varint (0x80 0x00)
        with self.assertRaises(ValueError):
            decode_uvarint(b"\x80\x00", 0)
        # Reject truncated varint
        with self.assertRaises(ValueError):
            decode_uvarint(b"\x81", 0)

    def test_eip55_checksum_and_secp256k1_recovery(self) -> None:
        addr = private_key_to_address(OWNER_PK)
        self.assertEqual(addr, to_checksum_address(addr.lower()))
        digest = keccak256(b"ucan-secp256k1-check")
        sig = sign_secp256k1_digest(digest, OWNER_PK)
        self.assertEqual(len(sig), 65)
        s = int.from_bytes(sig[32:64], "big")
        self.assertLessEqual(s, SECP256K1_N_HALF)
        self.assertIn(sig[64], (27, 28))
        self.assertEqual(ecrecover_secp256k1_digest(digest, sig), addr)

    def test_reject_high_s_malleation_and_bad_v(self) -> None:
        digest = keccak256(b"malleability-target")
        sig = sign_secp256k1_digest(digest, OWNER_PK)
        r = sig[:32]
        s_high = SECP256K1_N - int.from_bytes(sig[32:64], "big")
        v_flip = 28 if sig[64] == 27 else 27
        malleated = r + s_high.to_bytes(32, "big") + bytes([v_flip])
        with self.assertRaisesRegex(ValueError, "high-S"):
            ecrecover_secp256k1_digest(digest, malleated)

        # Non-canonical v (0 or 1 instead of 27/28)
        bad_v_sig = sig[:64] + bytes([sig[64] - 27])
        with self.assertRaisesRegex(ValueError, "recovery byte"):
            ecrecover_secp256k1_digest(digest, bad_v_sig)

    def test_eth_account_byte_for_byte_parity_if_available(self) -> None:
        """Cross-validate EIP-712 digest & signature byte-for-byte with eth_account."""
        try:
            from eth_account import Account
            from eth_account.messages import encode_typed_data
        except ImportError:
            self.skipTest("eth_account not installed in this interpreter")

        domain = EIP712Domain()
        owner_addr = private_key_to_address(OWNER_PK)
        agent_addr = private_key_to_address(AGENT_PK)
        self.assertEqual(owner_addr, Account.from_key(OWNER_PK).address)

        dlg = UcanDelegation(
            iss=did_pkh_from_address(owner_addr),
            aud=did_pkh_from_address(agent_addr),
            sub=did_pkh_from_address(owner_addr),
            cmd="/filecoin/pay/usdfc/spend",
            token=FILECOIN_MAINNET_USDFC_TOKEN,
            max_amount_per_tx=50 * USDFC,
            max_total_amount=200 * USDFC,
            allowed_recipients=(SP1, SP2),
            not_before=BASE_TIME,
            expires_at=BASE_TIME + 7 * DAY,
            nonce=_nonce("eth-account-parity"),
            parent_digest=ZERO_BYTES32,
        )
        typed_data = dlg.to_typed_data(domain)
        # eth_account expects bytes for `bytes` fields and bytes32 hex/bytes
        msg_for_eth = dict(typed_data["message"])
        msg_for_eth["varsigHeader"] = bytes.fromhex(msg_for_eth["varsigHeader"][2:])
        msg_for_eth["nonce"] = bytes.fromhex(msg_for_eth["nonce"][2:])
        msg_for_eth["parentDigest"] = bytes.fromhex(msg_for_eth["parentDigest"][2:])
        typed_for_eth = {
            "types": typed_data["types"],
            "primaryType": typed_data["primaryType"],
            "domain": typed_data["domain"],
            "message": msg_for_eth,
        }

        signable = encode_typed_data(full_message=typed_for_eth)
        eth_digest = keccak256(b"\x19\x01" + signable.header + signable.body)
        our_env = sign_delegation_eip712(dlg, domain, OWNER_PK)

        # Exact EIP-712 digest parity
        self.assertEqual("0x" + eth_digest.hex(), our_env.digest)
        # eth_account recovers our signature to the exact owner address
        recovered = Account._recover_hash(eth_digest, signature=our_env.signature)
        self.assertEqual(recovered, owner_addr)


class TestUcanCodecAndSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.domain = EIP712Domain(
            name="UCAN-FilecoinPay",
            version="1",
            chain_id=FILECOIN_MAINNET_CHAIN_ID,
            verifying_contract=FILECOIN_MAINNET_PAY_CONTRACT,
        )
        self.owner_addr = private_key_to_address(OWNER_PK)
        self.agent_addr = private_key_to_address(AGENT_PK)
        self.sub_addr = private_key_to_address(SUB_PK)
        self.exec_addr = private_key_to_address(EXEC_PK)
        self.attacker_addr = private_key_to_address(ATTACKER_PK)

        self.owner_did = did_pkh_from_address(self.owner_addr)
        self.agent_did = did_pkh_from_address(self.agent_addr)
        self.sub_did = did_pkh_from_address(self.sub_addr)
        self.exec_did = did_pkh_from_address(self.exec_addr)
        self.attacker_did = did_pkh_from_address(self.attacker_addr)

    def _make_root_delegation(self, **overrides) -> SignedUcanEnvelope:
        kwargs = dict(
            iss=self.owner_did,
            aud=self.agent_did,
            sub=self.owner_did,
            cmd="/filecoin/pay/usdfc/spend",
            token=FILECOIN_MAINNET_USDFC_TOKEN,
            max_amount_per_tx=50 * USDFC,
            max_total_amount=200 * USDFC,
            allowed_recipients=(SP1, SP2),
            not_before=BASE_TIME,
            expires_at=BASE_TIME + 7 * DAY,
            nonce=_nonce("root"),
            parent_digest=ZERO_BYTES32,
        )
        kwargs.update(overrides)
        return sign_delegation_eip712(UcanDelegation(**kwargs), self.domain, OWNER_PK)

    def test_varsig_header_parse_and_rejection(self) -> None:
        parsed = parse_varsig_header(EIP712_VARSIG_HEADER)
        self.assertEqual(parsed["prefix"], 0x34)
        self.assertEqual(parsed["version"], 0x01)
        self.assertEqual(parsed["algorithm"], 0xEC)
        self.assertEqual(parsed["curve"], 0xE7)
        self.assertEqual(parsed["hash"], 0x1B)
        self.assertEqual(parsed["payload_encoding"], 0xE712)

        with self.assertRaises(UcanCodecError):
            parse_varsig_header(b"\x35\x01\xec\x01\xe7\x01\x1b\x92\xce\x03")
        with self.assertRaises(UcanCodecError):
            parse_varsig_header(b"\x34\x02\xec\x01\xe7\x01\x1b\x92\xce\x03")

    def test_json_roundtrip_and_duplicate_key_canonicalization_attack(self) -> None:
        env = self._make_root_delegation()
        raw_json = env.to_json()
        parsed = SignedUcanEnvelope.from_json(raw_json)
        self.assertEqual(verify_eip712_envelope(parsed, self.domain), self.owner_addr)

        # Duplicate JSON key attack (Varsig v1.0.1 canonicalization threat model)
        evil_json = raw_json.replace(
            '"primaryType":"UcanDelegation"',
            '"primaryType":"UcanDelegation","primaryType":"UcanDelegation"',
        )
        with self.assertRaisesRegex(UcanCodecError, "Duplicate JSON key"):
            SignedUcanEnvelope.from_json(evil_json)

    def test_tampered_payload_digest_and_signature_rejected(self) -> None:
        env = self._make_root_delegation()

        # 1. Tamper payload amount without updating digest
        tampered_payload = replace(env.payload, max_amount_per_tx=999 * USDFC)
        tampered_env = replace(env, payload=tampered_payload)
        with self.assertRaisesRegex(UcanCodecError, "Digest mismatch"):
            verify_eip712_envelope(tampered_env, self.domain)

        # 2. Tamper both payload & digest (forged digest, original sig -> wrong signer)
        new_digest = "0x" + tampered_payload.eip712_digest(self.domain).hex()
        tampered_both = replace(env, payload=tampered_payload, digest=new_digest)
        with self.assertRaisesRegex(UcanCodecError, "does not match expected issuer"):
            verify_eip712_envelope(tampered_both, self.domain)

        # 3. Flip a single bit in signature
        bad_sig = bytearray(env.signature)
        bad_sig[10] ^= 0x01
        with self.assertRaises(UcanCodecError):
            verify_eip712_envelope(replace(env, signature=bytes(bad_sig)), self.domain)

        # 4. Wrong domain (Calibration 314159 vs Mainnet 314)
        calib_domain = EIP712Domain(
            chain_id=FILECOIN_CALIBRATION_CHAIN_ID,
            verifying_contract=FILECOIN_CALIBRATION_PAY_CONTRACT,
        )
        with self.assertRaisesRegex(UcanCodecError, "domain mismatch"):
            verify_eip712_envelope(env, expected_domain=calib_domain)

    def test_webauthn_p256_varsig_passkey_and_adversarial_checks(self) -> None:
        priv, pub = generate_p256_keypair(seed32=keccak256(b"passkey-test-seed"))
        dlg = UcanDelegation(
            iss=f"did:key:p256:{pub.hex()}",
            aud=self.agent_did,
            sub=f"did:key:p256:{pub.hex()}",
            cmd="/filecoin/pay/usdfc/spend",
            token=FILECOIN_MAINNET_USDFC_TOKEN,
            max_amount_per_tx=10 * USDFC,
            max_total_amount=50 * USDFC,
            allowed_recipients=(SP1,),
            not_before=BASE_TIME,
            expires_at=BASE_TIME + 3 * DAY,
            nonce=_nonce("webauthn"),
            parent_digest=ZERO_BYTES32,
            varsig_header=WEBAUTHN_P256_VARSIG_HEADER,
        )
        env = sign_delegation_webauthn(
            delegation=dlg,
            domain=self.domain,
            p256_private_scalar32=priv,
            p256_public_key65=pub,
            rp_id="pay.filecoin.io",
            origin="https://pay.filecoin.io",
        )
        self.assertTrue(
            verify_webauthn_envelope(
                env,
                expected_domain=self.domain,
                expected_rp_id="pay.filecoin.io",
                expected_origin="https://pay.filecoin.io",
            )
        )

        # Reject wrong origin (phishing domain)
        with self.assertRaisesRegex(UcanCodecError, "origin mismatch"):
            verify_webauthn_envelope(
                env,
                expected_domain=self.domain,
                expected_rp_id="pay.filecoin.io",
                expected_origin="https://evil.phish.example",
            )

        # Reject wrong rpId
        with self.assertRaisesRegex(UcanCodecError, "rpIdHash mismatch"):
            verify_webauthn_envelope(
                env,
                expected_domain=self.domain,
                expected_rp_id="evil.example",
                expected_origin="https://pay.filecoin.io",
            )

        # Reject P-256 high-S malleation
        r_b = env.signature[:32]
        s_high = P256_N - int.from_bytes(env.signature[32:64], "big")
        malleated_env = replace(env, signature=r_b + s_high.to_bytes(32, "big"))
        with self.assertRaisesRegex(UcanCodecError, "high-S"):
            verify_webauthn_envelope(malleated_env, expected_domain=self.domain)

        # Reject cleared UV flag (User Verified = 0)
        bad_auth = bytearray(env.assertion.authenticator_data)
        bad_auth[32] &= ~0x04
        bad_assertion = WebAuthnAssertion(
            authenticator_data=bytes(bad_auth),
            client_data_json=env.assertion.client_data_json,
            public_key=env.assertion.public_key,
            rp_id=env.assertion.rp_id,
            origin=env.assertion.origin,
        )
        with self.assertRaisesRegex(UcanCodecError, "UV"):
            verify_webauthn_envelope(replace(env, assertion=bad_assertion), expected_domain=self.domain)


class TestAttenuationAndAdversarialAttacks(unittest.TestCase):
    def setUp(self) -> None:
        self.domain = EIP712Domain()
        self.owner_did = did_pkh_from_address(private_key_to_address(OWNER_PK))
        self.agent_did = did_pkh_from_address(private_key_to_address(AGENT_PK))
        self.sub_did = did_pkh_from_address(private_key_to_address(SUB_PK))
        self.exec_did = did_pkh_from_address(private_key_to_address(EXEC_PK))
        self.attacker_did = did_pkh_from_address(private_key_to_address(ATTACKER_PK))

        self.root_env = sign_delegation_eip712(
            UcanDelegation(
                iss=self.owner_did,
                aud=self.agent_did,
                sub=self.owner_did,
                cmd="/filecoin/pay/usdfc/spend",
                token=FILECOIN_MAINNET_USDFC_TOKEN,
                max_amount_per_tx=50 * USDFC,
                max_total_amount=200 * USDFC,
                allowed_recipients=(SP1, SP2),
                not_before=BASE_TIME,
                expires_at=BASE_TIME + 7 * DAY,
                nonce=_nonce("att-root"),
                parent_digest=ZERO_BYTES32,
            ),
            self.domain,
            OWNER_PK,
        )

    def _sub_delegation(self, pk=AGENT_PK, **overrides) -> SignedUcanEnvelope:
        kwargs = dict(
            iss=self.agent_did,
            aud=self.sub_did,
            sub=self.owner_did,
            cmd="/filecoin/pay/usdfc/spend/storage",
            token=FILECOIN_MAINNET_USDFC_TOKEN,
            max_amount_per_tx=30 * USDFC,
            max_total_amount=100 * USDFC,
            allowed_recipients=(SP1,),
            not_before=BASE_TIME + 60,
            expires_at=BASE_TIME + 3 * DAY,
            nonce=_nonce("att-sub"),
            parent_digest=self.root_env.digest,
        )
        kwargs.update(overrides)
        return sign_delegation_eip712(UcanDelegation(**kwargs), self.domain, pk)

    def test_valid_two_hop_chain_execution_and_receipt_audit(self) -> None:
        sub_env = self._sub_delegation()
        proof = verify_attenuation_chain([self.root_env, sub_env], self.domain, now=BASE_TIME + 120)
        self.assertEqual(proof.effective_max_per_tx, 30 * USDFC)
        self.assertEqual(proof.effective_max_total, 100 * USDFC)
        self.assertEqual(proof.effective_recipients, (SP1,))

        inv_env = sign_invocation_eip712(
            UcanInvocation(
                iss=self.sub_did,
                aud=self.exec_did,
                sub=self.owner_did,
                cmd="/filecoin/pay/usdfc/spend/storage",
                token=FILECOIN_MAINNET_USDFC_TOKEN,
                recipient=SP1,
                amount=30 * USDFC,
                issued_at=BASE_TIME + 100,
                expires_at=BASE_TIME + 400,
                nonce=_nonce("inv-valid"),
                proof_digests=(self.root_env.digest, sub_env.digest),
            ),
            self.domain,
            SUB_PK,
        )
        verifier = SpendLedgerVerifier(self.domain, self.exec_did, EXEC_PK)
        rcpt = verifier.execute_invocation(inv_env, [self.root_env, sub_env], now=BASE_TIME + 120)
        self.assertEqual(verify_eip712_envelope(rcpt, self.domain), private_key_to_address(EXEC_PK))
        self.assertIsInstance(rcpt.payload, UcanReceipt)
        self.assertEqual(rcpt.payload.invocation_digest, inv_env.digest)
        self.assertEqual(rcpt.payload.amount_settled, 30 * USDFC)
        self.assertEqual(verifier.spent_for_delegation(self.root_env.digest), 30 * USDFC)
        self.assertEqual(verifier.spent_for_delegation(sub_env.digest), 30 * USDFC)

    def test_attenuation_escalation_attacks_rejected(self) -> None:
        now = BASE_TIME + 120
        cases = [
            ("Per-tx spend cap escalation", dict(max_amount_per_tx=51 * USDFC)),
            ("Total spend cap escalation", dict(max_total_amount=201 * USDFC)),
            ("Expiry escalation", dict(expires_at=BASE_TIME + 7 * DAY + 1)),
            ("notBefore escalation", dict(not_before=BASE_TIME - 1)),
            ("Recipient allowlist escalation", dict(allowed_recipients=(SP1, EVIL_RECIPIENT))),
            ("Recipient allowlist wildcard escalation", dict(allowed_recipients=())),
            ("Command escalation", dict(cmd="/filecoin/pay")),
            ("Command escalation", dict(cmd="/filecoin/pay/usdfc/spend2")),
            ("Token escalation", dict(token=FAKE_TOKEN)),
            ("Subject mismatch", dict(sub=self.agent_did)),
            ("Broken parentDigest", dict(parent_digest=_nonce("wrong-parent"))),
        ]
        for expected_regex, override in cases:
            with self.subTest(case=expected_regex, override=override):
                bad_sub = self._sub_delegation(**override)
                with self.assertRaisesRegex(AttenuationError, expected_regex):
                    verify_attenuation_chain([self.root_env, bad_sub], self.domain, now=now)

    def test_principal_discontinuity_rejected(self) -> None:
        bad_sub = self._sub_delegation(pk=ATTACKER_PK, iss=self.attacker_did)
        with self.assertRaisesRegex(AttenuationError, "Principal discontinuity"):
            verify_attenuation_chain([self.root_env, bad_sub], self.domain, now=BASE_TIME + 120)

    def test_expired_and_not_yet_valid_tokens_rejected(self) -> None:
        with self.assertRaisesRegex(AttenuationError, "expired"):
            verify_attenuation_chain(
                [self.root_env], self.domain, now=BASE_TIME + 7 * DAY
            )
        with self.assertRaisesRegex(AttenuationError, "not yet valid"):
            verify_attenuation_chain([self.root_env], self.domain, now=BASE_TIME - 1)

    def test_replay_nonce_attack_rejected(self) -> None:
        verifier = SpendLedgerVerifier(self.domain, self.exec_did, EXEC_PK)
        inv = sign_invocation_eip712(
            UcanInvocation(
                iss=self.agent_did,
                aud=self.exec_did,
                sub=self.owner_did,
                cmd="/filecoin/pay/usdfc/spend",
                token=FILECOIN_MAINNET_USDFC_TOKEN,
                recipient=SP1,
                amount=10 * USDFC,
                issued_at=BASE_TIME + 10,
                expires_at=BASE_TIME + 600,
                nonce=_nonce("replay-target"),
                proof_digests=(self.root_env.digest,),
            ),
            self.domain,
            AGENT_PK,
        )
        verifier.execute_invocation(inv, [self.root_env], now=BASE_TIME + 20)
        with self.assertRaisesRegex(AttenuationError, "Replay attack"):
            verifier.execute_invocation(inv, [self.root_env], now=BASE_TIME + 25)

    def test_split_delegation_cumulative_budget_bypass_blocked(self) -> None:
        """Primary agent creates two 120 USDFC sub-delegations under a 200 USDFC root.

        Spending 120 on branch A succeeds; spending 100 on branch B MUST fail because
        cumulative spend on the shared root reaches 220 > 200 USDFC.
        """
        sub_a = self._sub_delegation(
            max_amount_per_tx=50 * USDFC,
            max_total_amount=120 * USDFC,
            nonce=_nonce("branch-a"),
        )
        sub_b = self._sub_delegation(
            max_amount_per_tx=50 * USDFC,
            max_total_amount=120 * USDFC,
            nonce=_nonce("branch-b"),
        )
        verifier = SpendLedgerVerifier(self.domain, self.exec_did, EXEC_PK)
        now = BASE_TIME + 200

        # Spend 50 + 50 + 20 = 120 USDFC on branch A
        for idx, amt in enumerate((50 * USDFC, 50 * USDFC, 20 * USDFC)):
            inv = sign_invocation_eip712(
                UcanInvocation(
                    iss=self.sub_did,
                    aud=self.exec_did,
                    sub=self.owner_did,
                    cmd="/filecoin/pay/usdfc/spend/storage",
                    token=FILECOIN_MAINNET_USDFC_TOKEN,
                    recipient=SP1,
                    amount=amt,
                    issued_at=now - 10,
                    expires_at=now + 300,
                    nonce=_nonce(f"branch-a-inv-{idx}"),
                    proof_digests=(self.root_env.digest, sub_a.digest),
                ),
                self.domain,
                SUB_PK,
            )
            verifier.execute_invocation(inv, [self.root_env, sub_a], now=now)

        # Spend 50 USDFC on branch B (total root = 170 <= 200 -> OK)
        inv_b1 = sign_invocation_eip712(
            UcanInvocation(
                iss=self.sub_did,
                aud=self.exec_did,
                sub=self.owner_did,
                cmd="/filecoin/pay/usdfc/spend/storage",
                token=FILECOIN_MAINNET_USDFC_TOKEN,
                recipient=SP1,
                amount=50 * USDFC,
                issued_at=now - 10,
                expires_at=now + 300,
                nonce=_nonce("branch-b-inv-1"),
                proof_digests=(self.root_env.digest, sub_b.digest),
            ),
            self.domain,
            SUB_PK,
        )
        verifier.execute_invocation(inv_b1, [self.root_env, sub_b], now=now)

        # Try another 31 USDFC on branch B (branch B = 81 <= 120, BUT root = 201 > 200 -> MUST FAIL!)
        inv_b2 = sign_invocation_eip712(
            UcanInvocation(
                iss=self.sub_did,
                aud=self.exec_did,
                sub=self.owner_did,
                cmd="/filecoin/pay/usdfc/spend/storage",
                token=FILECOIN_MAINNET_USDFC_TOKEN,
                recipient=SP1,
                amount=31 * USDFC,
                issued_at=now - 10,
                expires_at=now + 300,
                nonce=_nonce("branch-b-inv-2"),
                proof_digests=(self.root_env.digest, sub_b.digest),
            ),
            self.domain,
            SUB_PK,
        )
        with self.assertRaisesRegex(AttenuationError, "Cumulative spend cap exceeded"):
            verifier.execute_invocation(inv_b2, [self.root_env, sub_b], now=now)

    def test_revocation_blocks_downstream_sub_agent(self) -> None:
        sub_env = self._sub_delegation()
        verifier = SpendLedgerVerifier(self.domain, self.exec_did, EXEC_PK)
        verifier.revoke_delegation(self.root_env.digest)

        inv = sign_invocation_eip712(
            UcanInvocation(
                iss=self.sub_did,
                aud=self.exec_did,
                sub=self.owner_did,
                cmd="/filecoin/pay/usdfc/spend/storage",
                token=FILECOIN_MAINNET_USDFC_TOKEN,
                recipient=SP1,
                amount=10 * USDFC,
                issued_at=BASE_TIME + 100,
                expires_at=BASE_TIME + 400,
                nonce=_nonce("revoked-inv"),
                proof_digests=(self.root_env.digest, sub_env.digest),
            ),
            self.domain,
            SUB_PK,
        )
        with self.assertRaisesRegex(AttenuationError, "revoked"):
            verifier.execute_invocation(inv, [self.root_env, sub_env], now=BASE_TIME + 120)

    def test_unauthorized_recipient_in_invocation_rejected(self) -> None:
        verifier = SpendLedgerVerifier(self.domain, self.exec_did, EXEC_PK)
        inv = sign_invocation_eip712(
            UcanInvocation(
                iss=self.agent_did,
                aud=self.exec_did,
                sub=self.owner_did,
                cmd="/filecoin/pay/usdfc/spend",
                token=FILECOIN_MAINNET_USDFC_TOKEN,
                recipient=EVIL_RECIPIENT,
                amount=10 * USDFC,
                issued_at=BASE_TIME + 10,
                expires_at=BASE_TIME + 400,
                nonce=_nonce("evil-recip-inv"),
                proof_digests=(self.root_env.digest,),
            ),
            self.domain,
            AGENT_PK,
        )
        with self.assertRaisesRegex(AttenuationError, "not in allowedRecipients"):
            verifier.execute_invocation(inv, [self.root_env], now=BASE_TIME + 20)


class TestCrossLanguageJsonVectors(unittest.TestCase):
    def test_all_published_json_vectors_match_runtime(self) -> None:
        vec_path = (
            Path(__file__).resolve().parent.parent
            / "test_vectors"
            / "eip712_varsig_vectors.json"
        )
        self.assertTrue(vec_path.exists(), f"Missing {vec_path}")
        data = json.loads(vec_path.read_text(encoding="utf-8"))
        domain = EIP712Domain.from_dict(data["constants"]["filecoinMainnetDomain"])

        # Validate all valid vectors
        for vec in data["validVectors"]:
            vid = vec["id"]
            if vid.startswith(("V1_", "V2_")):
                chain = [SignedUcanEnvelope.from_dict(d) for d in vec["delegationChain"]]
                inv = SignedUcanEnvelope.from_dict(vec["invocation"])
                rcpt = SignedUcanEnvelope.from_dict(vec["receipt"])
                verify_attenuation_chain(chain, domain, now=vec["verificationTime"])
                verify_eip712_envelope(inv, expected_domain=domain)
                verify_eip712_envelope(rcpt, expected_domain=domain)
                self.assertEqual(rcpt.payload.invocation_digest, inv.digest)
            elif vid.startswith("V3_"):
                e = vec["envelope"]
                wa = e["webauthn"]
                env = WebAuthnUcanEnvelope(
                    domain=EIP712Domain.from_dict(e["domain"]),
                    payload=UcanDelegation.from_message_dict(e["message"]),
                    varsig_header=bytes.fromhex(e["varsigHeader"][2:]),
                    signature=bytes.fromhex(e["signature"][2:]),
                    digest=e["digest"],
                    assertion=WebAuthnAssertion(
                        authenticator_data=bytes.fromhex(wa["authenticatorData"][2:]),
                        client_data_json=wa["clientDataJSON"].encode("utf-8"),
                        public_key=bytes.fromhex(wa["publicKey"][2:]),
                        rp_id=wa["rpId"],
                        origin=wa["origin"],
                    ),
                )
                self.assertTrue(verify_webauthn_envelope(env, expected_domain=domain))

        # Validate all 9 negative vectors are rejected
        for nvec in data["invalidVectors"]:
            nid = nvec["id"]
            with self.subTest(negative_vector=nid):
                if nid in ("N1_high_s_malleated_signature", "N2_tampered_amount_digest_mismatch"):
                    env = SignedUcanEnvelope.from_dict(nvec["envelope"])
                    with self.assertRaises(UcanCodecError):
                        verify_eip712_envelope(env, expected_domain=domain)
                elif nid == "N3_wrong_domain_chain_id":
                    env = SignedUcanEnvelope.from_dict(nvec["envelope"])
                    exp_dom = EIP712Domain.from_dict(nvec["expectedDomain"])
                    with self.assertRaises(UcanCodecError):
                        verify_eip712_envelope(env, expected_domain=exp_dom)
                elif nid in (
                    "N4_expired_delegation",
                    "N5_not_yet_valid_delegation",
                    "N6_spend_cap_escalation",
                    "N7_recipient_allowlist_escalation",
                    "N8_command_namespace_escalation",
                ):
                    chain = [SignedUcanEnvelope.from_dict(d) for d in nvec["delegationChain"]]
                    with self.assertRaises(AttenuationError):
                        verify_attenuation_chain(chain, domain, now=nvec["verificationTime"])
                elif nid == "N9_replay_invocation_nonce":
                    chain = [SignedUcanEnvelope.from_dict(d) for d in nvec["delegationChain"]]
                    inv = SignedUcanEnvelope.from_dict(nvec["invocation"])
                    exec_did = did_pkh_from_address(private_key_to_address(EXEC_PK))
                    verifier = SpendLedgerVerifier(domain, exec_did, EXEC_PK)
                    verifier.execute_invocation(inv, chain, now=nvec["verificationTime"])
                    with self.assertRaisesRegex(AttenuationError, "Replay attack"):
                        verifier.execute_invocation(inv, chain, now=nvec["verificationTime"] + 1)
                else:
                    self.fail(f"Unhandled negative vector {nid}")


if __name__ == "__main__":
    unittest.main()
