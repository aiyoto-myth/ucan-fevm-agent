# `ucan-fevm-agent` (v0.1 PoC)

**Canonical EIP-712 & WebAuthn `varsig` UCAN Codec, Scoped Attenuation Engine, Cross-Language Interop Vectors, and Filecoin Pay / USDFC AI-Agent Reference Flow.**

Built as a working, zero-mock v0.1 proof-of-concept responding to **Filecoin ProPGF R&D RFP 3: _Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents_** (Karma GAP Program `#1505`).

---

## Why This Exists

AI agents interacting with **Filecoin Pay** and **USDFC** today typically rely on either raw private keys or unbounded ERC-20 token approvals. UCAN 1.0 solves this with capability-based, time-bound, monotonically attenuable delegation — but three gaps have blocked mainstream EVM adoption:

1. **Wallet readability (`varsig` + EIP-712 / WebAuthn):** Users cannot sign UCANs as human-readable EIP-712 typed data in MetaMask or hardware passkeys (WebAuthn P-256).
2. **Incomplete audit loop (`ucan/rcpt@1.0.0`):** Without a finalized Receipt envelope binding each Invocation digest to its settlement outcome, autonomous agent actions cannot be audited end-to-end.
3. **Cross-language drift:** Python, JS/TS, Rust, and Go implementations lack shared positive & adversarial test vectors covering canonical low-S enforcement, duplicate-key JSON canonicalization attacks, attenuation escalation, and replay protection.

---

## Architecture & Repository Layout

```text
ucan-fevm-agent/
├── ucan_fevm_agent/
│   ├── crypto_primitives.py   # Zero-dep Keccak-256, RFC 6979 secp256k1 & P-256, BIP-146 low-S, LEB128 uvarint, EIP-55
│   ├── ucan_codec.py          # Varsig v1.0.1 EIP-712 & WebAuthn codecs for ucan/dlg@1.0.0, ucan/inv@1.0.0, ucan/rcpt@1.0.0
│   ├── attenuation.py         # Monotonic attenuation verifier, cumulative spend ledger, nonce replay & revocation, Receipt emitter
│   └── generate_vectors.py    # Deterministic generator for cross-language JSON test vectors
├── test_vectors/
│   └── eip712_varsig_vectors.json   # 3 valid + 9 adversarial negative vectors (EIP-712 + WebAuthn P-256)
├── contracts/
│   └── UcanSpendVerifier.sol        # EIP-712 digest-parity reference fixture (NOT for on-chain deployment; see Scope Note)
├── scripts/
│   ├── verify_vectors_node.mjs      # Zero-dep Node.js >= 18 cross-language verifier over all 12 shared JSON vectors (3 valid + 9 negative)
│   └── demo_ai_agent_flow.py        # End-to-end Filecoin Pay / USDFC AI-agent delegation -> invocation -> Receipt demo
├── tests/
│   └── test_ucan_agent.py           # 18 unit, adversarial security, eth_account parity & JSON vector tests
└── FILECOIN_PROPGF_PROPOSAL.md      # Public technical architecture & milestone specification (Filecoin ProPGF R&D RFP 3)
```

> **RFP 3 Scope Note:** Per Filecoin ProPGF R&D RFP 3, all funded UCAN verification and Receipt auditing runs **off-chain**. `contracts/UcanSpendVerifier.sol` is included strictly as a non-funded EIP-712 typed-data digest-parity reference fixture for cross-checking `keccak256(abi.encode(...))` and `ecrecover` parity across wallet/SDK implementations.

---

## Wire Format Summary

### Varsig v1.0.1 Headers (LEB128 uvarints)

| Profile | Multicodec Segments | Canonical Hex |
| :--- | :--- | :--- |
| **EIP-712 secp256k1** | `0x34` (varsig) · `0x01` (v1) · `0xEC` (ECDSA) · `0xE7` (secp256k1) · `0x1B` (Keccak-256) · `0xE712` (EIP-712 draft) | `0x3401ec01e7011b92ce03` |
| **WebAuthn P-256** | `0x34` (varsig) · `0x01` (v1) · `0xEC` (ECDSA) · `0x1200` (P-256) · `0x12` (SHA2-256) · `0xF1D0` (WebAuthn draft) | `0x3401ec01802412d0e303` |

### Official Filecoin FEVM Defaults

- **Filecoin Mainnet (`chainId = 314`):**
  - Filecoin Pay: `0x23b1e018F08BB982348b15a86ee926eEBf7F4DAa`
  - USDFC Token: `0x80B98d3aa09ffff255c3ba4A241111Ff1262F045`
- **Filecoin Calibration (`chainId = 314159`):**
  - Filecoin Pay: `0x09a0fDc2723fAd1A7b8e3e00eE5DF73841df55a0`
  - USDFC Token: `0xb3042734b608a1B16e9e86B374A3f3e389B4cDf0`

---

## Quickstart & Verification (Zero External Dependencies)

```bash
# 1. Run Python unit & adversarial security suite (stdlib-only Python 3.12+)
python3 -m unittest discover -s tests -v

# 2. (Optional) With eth_account installed in your Python environment, the same command also verifies byte-for-byte EIP-712 parity
# pip install eth-account && python3 -m unittest discover -s tests -v

# 3. Run independent zero-dependency Node.js >= 18 cross-language vector verifier (3 valid + 9 negative vectors)
node scripts/verify_vectors_node.mjs

# 4. Run end-to-end Filecoin Pay / USDFC AI-agent delegation -> invocation -> Receipt demo
python3 scripts/demo_ai_agent_flow.py
```

### Security Invariants Verified by Automated Tests

- **Canonical low-S enforcement (Varsig v1.0.1 / BIP-146):** Rejects high-S malleated secp256k1 & P-256 signatures and non-canonical recovery bytes (`v ∉ {27, 28}`).
- **JSON canonicalization hardening:** Rejects duplicate-key JSON payloads prior to signature verification.
- **Domain separation:** Rejects cross-chain (`314159` vs `314`) and cross-contract replay.
- **Monotonic attenuation:** Rejects per-tx spend cap escalation, total spend cap escalation, expiry extension, `notBefore` backdating, recipient allowlist addition/wildcard clearing, command namespace widening (including segment-boundary bypasses), token substitution, principal discontinuity, and subject hijacking.
- **Split-delegation budget accounting:** Tracks cumulative spend across **every ancestor delegation digest** in the proof chain, blocking split-branch budget bypasses.
- **Replay & revocation:** Rejects replayed `(invoker, nonce)` invocations and any chain containing a revoked ancestor digest.
- **WebAuthn passkey hardening:** Enforces `rpIdHash`, `UP`/`UV` flags, exact `origin`, `crossOrigin == false`, challenge binding to payload digest, and low-S P-256 verification.
