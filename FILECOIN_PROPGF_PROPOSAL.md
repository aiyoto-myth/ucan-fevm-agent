# Technical Architecture & Milestone Specification — Filecoin ProPGF R&D RFP 3

**Program:** Filecoin ProPGF — R&D (`https://filpgf.io/rnd/`, Karma GAP Program `#1505`)  
**RFP:** RFP 3 — _Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents_  
**Project:** UCAN Varsig EIP-712 & WebAuthn Bridge for Filecoin Pay AI Agents  
**Repository:** `https://github.com/aiyoto-myth/ucan-fevm-agent`  
**License:** MIT (see [`LICENSE`](./LICENSE))  
**Scope & Timeline:** 12 weeks (3 milestones: M1 `$8,000` / M2 `$9,000` / M3 `$8,000`; total `$25,000 USDC`)

---

## 1. Executive Summary

`ucan-fevm-agent` delivers the cryptographic bridge, finalized Receipt specification, cross-language conformance suite, and Filecoin Pay / USDFC AI-agent reference flow required to make UCAN 1.0 practical with mainstream EVM wallets and passkeys — directly closing every in-scope gap named in Filecoin ProPGF R&D RFP 3.

Today, letting an AI agent pay for Filecoin storage or interact with Filecoin Pay using USDFC forces users into an unacceptable tradeoff: either hand over a hot private key or grant an unbounded ERC-20 allowance. UCAN 1.0 provides capability-based, time-bound, monotonically attenuable delegation, but three concrete gaps block adoption:

1. **Wallet friction:** ChainAgnostic Varsig v1.0.1 defines raw/DAG-CBOR/DAG-JSON/EIP-191 codecs, but lacks standardized EIP-712 typed-data and WebAuthn P-256 payload codecs, so MetaMask and passkey users cannot inspect or sign UCAN delegations/invocations.
2. **Incomplete execution audit loop:** The UCAN Receipt specification remains an unfinished draft, preventing end-to-end non-repudiable auditing of what an AI agent actually settled.
3. **Cross-language drift:** JS/TS, Rust, and Go UCAN libraries lack shared positive and adversarial test vectors (especially for canonical low-S enforcement, duplicate-key canonicalization attacks, domain separation, and attenuation escalation).

### Deliverables

- A finalized **EIP-712 varsig codec specification** (multicodec header + human-readable typed-data schemas for `ucan/dlg@1.0.0`, `ucan/inv@1.0.0`, and `ucan/rcpt@1.0.0`) and **WebAuthn P-256 (ES256) varsig codec specification**, submitted upstream to `ChainAgnostic/varsig` and `ucan-wg`.
- A finalized **UCAN Receipt v1.0.0 specification** binding invocation digests to settlement outcomes, status codes, executor DIDs, and replay-safe nonces.
- Editorial and technical refinement PRs to the core UCAN 1.0 spec resolving canonicalization, domain-separation, attenuation monotonicity, and replay-semantics ambiguities.
- A **shared JSON interoperability and adversarial security test-vector suite** validated in CI across JavaScript/TypeScript, Rust, and Go UCAN implementations (plus our zero-dependency Python reference).
- An open-source **Filecoin Pay / USDFC AI-agent reference demo** (targeting Filecoin Mainnet `chainId = 314` and Calibration `314159` contracts) where a wallet owner delegates a narrow capability (e.g., spend up to 200 USDFC over 7 days, max 50 USDFC/tx, restricted to allowlisted storage providers), an agent optionally sub-delegates a narrower scope, invokes payment, an off-chain Filecoin Pay verifier validates the full chain and cumulative budget, and emits a cryptographically verifiable UCAN Receipt.

> **Strict RFP 3 Scope Compliance:** Consistent with RFP 3 Out-of-Scope boundaries, this project funds **ZERO** on-chain UCAN verification, **ZERO** on-chain storage of UCAN artifacts, **NO** production agent framework or wallet product, and **NO** signature schemes beyond EIP-712 and WebAuthn. All UCAN verification and Receipt auditing occurs strictly off-chain.

---

## 2. Technical Approach

Our approach is spec-first, test-vector-driven, and strictly grounded in existing UCAN 1.0 (`ucan-wg/spec`, `ucan-wg/delegation`, `ucan-wg/invocation`) and `ChainAgnostic/varsig` v1.0.1 primitives rather than inventing a parallel authorization stack.

1. **Varsig v1.0.1 Extensions:** We extend Varsig v1.0.1 cleanly with two self-describing LEB128 payload-encoding profiles — EIP-712 secp256k1 (`0x34 0x01 0xEC01 0xE701 0x1B 0x92CE03`) and WebAuthn P-256 (`0x34 0x01 0xEC01 0x8024 0x12 0xD0E303`) — and sign over `varsigHeader` inside every EIP-712 struct to eliminate encoding-downgrade and canonicalization attacks. Every UCAN Delegation (`ucan/dlg@1.0.0`), Invocation (`ucan/inv@1.0.0`), and Receipt (`ucan/rcpt@1.0.0`) maps to flat, human-readable EIP-712 typed data compatible with MetaMask `eth_signTypedData_v4`, while WebAuthn binds the exact 32-byte EIP-712 digest as the base64url challenge inside `clientDataJSON` with strict `rpIdHash`, `UP`/`UV` flag, and `origin` checks. Both profiles mandate BIP-146 / Varsig canonical low-S ECDSA encoding so signature malleation cannot forge duplicate CIDs or bypass replay/revocation registries.
2. **Finalized Receipt Loop:** We finalize the UCAN Receipt specification by tying each Receipt cryptographically to its `invocationDigest`, executor DID, settled amount, external `settlementRef` (e.g., Filecoin Pay rail/tx reference), execution timestamp, and nonce — completing the verifiable audit loop off-chain without storing any UCAN data on-chain.
3. **Conformance-First Interoperability:** Earlier interoperability efforts stalled because each language library maintained bespoke unit tests without a canonical wire fixture. We invert this by making a language-agnostic JSON test-vector suite the single source of truth from Day 1. Our v0.1 PoC already proves byte-for-byte EIP-712 and WebAuthn P-256 parity across Python (stdlib + `eth_account`) and Node.js (`>= 18`), validating all 3 valid vectors and all 9 adversarial negative vectors independently in both runtimes.
4. **Filecoin Pay / USDFC Reference Flow:** We deliver a runnable Filecoin Pay / USDFC AI-agent reference flow using official Filecoin Mainnet (`chainId = 314`) and Calibration (`314159`) addresses, proving that wallet owners can safely delegate scoped, revocable USDFC spending authority to autonomous agents with complete off-chain verification and signed Receipt auditing.

---

## 3. Milestones & Acceptance Criteria

### Milestone 1: EIP-712 & WebAuthn Varsig Specifications + Finalized UCAN Receipt v1.0.0 Spec + Core Spec PRs
- **Budget:** `$8,000 USDC`
- **Timeline:** Weeks 1–4 (Month 1)
- **Deliverables:**
  1. **EIP-712 Varsig Codec Specification (`specs/varsig-eip712.md`)** + upstream PR/issue to `ChainAgnostic/varsig` and multicodec table registration proposal: formal ABNF, LEB128 header definition, EIP-712 domain separation rules (`chainId`, `verifyingContract`), canonical typed-data schemas for `ucan/dlg@1.0.0`, `ucan/inv@1.0.0`, and `ucan/rcpt@1.0.0`, BIP-146 low-S + `v ∈ {27, 28}` requirements, and MetaMask `eth_signTypedData_v4` UX guidelines.
  2. **WebAuthn P-256 Varsig Codec Specification (`specs/varsig-webauthn.md`)** + upstream PR: authenticatorData `rpIdHash`/`UP`/`UV` validation rules, `clientDataJSON` challenge binding, `crossOrigin: false` policy, and canonical 64-byte low-S P-256 encoding.
  3. **Finalized UCAN Receipt v1.0.0 Specification (`specs/ucan-receipt-1.0.md`)** + upstream PR to `ucan-wg/receipt`: complete schema, status transitions (`ok`/`error`/`reverted`), invocation-digest binding, settlement reference semantics, causal chaining, and off-chain audit verification algorithm.
  4. **Core UCAN Spec Editorial & Technical Refinement PRs (`ucan-wg/spec`, `ucan-wg/delegation`, `ucan-wg/invocation`):** resolving ambiguities in duplicate-key canonicalization safety, monotonic policy attenuation boundaries, replay/nonce uniqueness, and `did:pkh:eip155` principal binding.
- **Verification / Acceptance Criteria:** Public markdown specs + open upstream PR links + v0.2 Python reference codec updated to match final spec byte-for-byte with 100% CI test pass.

### Milestone 2: Cross-Language Interoperability & Adversarial Test-Vector Suite (JS/TS, Rust, Go)
- **Budget:** `$9,000 USDC`
- **Timeline:** Weeks 5–8 (Month 2)
- **Deliverables:**
  1. **Comprehensive Conformance Test-Vector Suite (`test_vectors/`):** ≥40 deterministic JSON test vectors covering:
     - Single-hop and multi-hop (2-hop, 3-hop) EIP-712 delegation chains, invocations, and receipts.
     - WebAuthn P-256 passkey delegations and edge cases (`signCount`, flags, origin/RP mismatches, high-S P-256).
     - Temporal boundaries (`notBefore`, `expiresAt`, exact boundary equality `now == expiresAt`).
     - Cryptographic & canonicalization attacks (BIP-146 high-S malleation, non-canonical `v`, overlong LEB128 varints, duplicate JSON keys, tampered fields/digests, cross-chain domain replay between Filecoin Mainnet `314` and Calibration `314159`).
     - Capability attenuation escalation attacks (per-tx/total spend cap widening, expiry extension, `notBefore` backdating, allowlist addition/wildcard clearing, command prefix/segment-boundary escalation, token substitution, principal/subject hijacking, split-delegation cumulative budget bypass, nonce replay, ancestor revocation).
  2. **Cross-Language CI Verification Harnesses:** Automated GitHub Actions matrix validating the exact same JSON test vectors against:
     - **JavaScript / TypeScript** (`@ucanto/*` / `viem` or zero-dep Node runner + EIP-712 browser signer fixture)
     - **Rust** (`rs-ucan` / `alloy-sol-types` + `k256`/`p256` verifier harness)
     - **Go** (`go-ucan` / `go-ethereum` EIP-712 + `crypto/ecdsa` verifier harness)
     - **Python** (zero-dependency reference + `eth_account` byte-for-byte parity)
  3. **Conformance Matrix & Drift Report (`INTEROP_REPORT.md`):** Public compatibility matrix documenting any discrepancies discovered in existing JS/Rust/Go libraries and upstream bugfix PRs opened for each.
- **Verification / Acceptance Criteria:** Green GitHub Actions CI run across JS/TS, Rust, Go, and Python runners showing 100% pass on all valid vectors and 100% rejection on all negative/adversarial vectors.

### Milestone 3: Filecoin Pay / USDFC AI-Agent Reference Flow, Off-Chain Verifier Service & Developer Kit
- **Budget:** `$8,000 USDC`
- **Timeline:** Weeks 9–12 (Month 3)
- **Deliverables:**
  1. **End-to-End Filecoin Pay / USDFC AI-Agent Reference Demo:** Complete runnable demo (CLI + lightweight browser EIP-712 / WebAuthn passkey signing page for MetaMask & passkey signing) demonstrating the exact RFP 3 user journey against Filecoin Calibration Testnet (`chainId = 314159`, Filecoin Pay `0x09a0fDc2723fAd1A7b8e3e00eE5DF73841df55a0`, USDFC `0xb3042734b608a1B16e9e86B374A3f3e389B4cDf0`) and Mainnet (`chainId = 314`, Filecoin Pay `0x23b1e018F08BB982348b15a86ee926eEBf7F4DAa`, USDFC `0x80B98d3aa09ffff255c3ba4A241111Ff1262F045`):
     - Wallet owner signs a human-readable EIP-712 (or passkey WebAuthn) UCAN delegating e.g. `<= 200 USDFC` over 7 days (`<= 50 USDFC/tx`) to an AI agent restricted to allowlisted storage provider recipients.
     - AI agent optionally attenuates authority to a task sub-agent and signs a `ucan/inv@1.0.0` invocation.
     - Receiving service validates the full delegation chain, monotonic attenuation, revocation list, replay nonce, and cumulative spend cap **strictly off-chain**, executes the payment rail step, and emits a signed `ucan/rcpt@1.0.0` Receipt.
     - Independent Receipt auditor verifies the complete audit trail from root wallet signature to final settlement Receipt.
  2. **Adversarial Red-Team Harness & Fuzzing Report:** Automated security test report verifying all 15+ attack classes fail safely with deterministic error codes.
  3. **Integration Guide & Developer Docs:** Concise documentation enabling Filecoin Onchain Cloud, Filecoin Pay, Storacha/web3.storage, and AI-agent teams to adopt EIP-712/WebAuthn Varsig UCANs in under 30 minutes.
- **Verification / Acceptance Criteria:** Reproducible open-source demo runnable locally and against Filecoin Calibration Testnet, complete end-to-end audit receipt logs, green CI, and published integration docs.

---

## 4. Ecosystem Impact

- **Filecoin Onchain Cloud & Filecoin Pay Builders:** Gain a standardized, wallet-native authorization layer so users and enterprises can safely fund autonomous storage-renewal and payment agents with USDFC without exposing hot keys or granting unlimited token allowances.
- **UCAN Working Group (`ucan-wg`) & `ChainAgnostic/varsig` Maintainers:** Receive finalized EIP-712 and WebAuthn P-256 Varsig codec specs, a finalized UCAN Receipt v1.0.0 spec, core spec clarification PRs, and a shared cross-language conformance vector suite usable across JS/TS (`@ucanto`), Rust (`rs-ucan`), and Go (`go-ucan`).
- **Storage Providers & AI-Agent Developers on Filecoin:** Can adopt off-chain UCAN delegation verification and signed UCAN Receipts for non-repudiable billing and auditability of agent-initiated USDFC payments.
- **End-User EVM Wallet & Passkey Holders:** Can inspect exact spend caps, expiry dates, and recipient allowlists directly in their wallet signing prompt before delegating authority to any app or AI agent.

---

## 5. Verified v0.1 Proof-of-Concept Artifacts (Included in Repository)

Rather than a paper-only specification, this repository already includes a working, zero-mock v0.1 reference implementation under the MIT License:

1. **Canonical EIP-712 & WebAuthn P-256 Varsig Codec (`ucan_fevm_agent/ucan_codec.py` & `crypto_primitives.py`):**
   - Pure-Python, zero-external-dependency implementation of Ethereum Keccak-256, RFC 6979 deterministic secp256k1 & P-256 ECDSA, BIP-146/Varsig canonical low-S enforcement, LEB128 uvarint Varsig headers (`0x3401ec01e7011b92ce03` for EIP-712; `0x3401ec01802412d0e303` for WebAuthn P-256), and duplicate-key JSON canonicalization attack rejection.
   - Verified byte-for-byte EIP-712 digest and signature recovery parity against `eth_account.messages.encode_typed_data` / `Account._recover_hash`.
2. **Scoped Capability Attenuation Engine & Off-Chain Verifier (`ucan_fevm_agent/attenuation.py`):**
   - Enforces monotonic narrowing across multi-hop chains (`Owner -> Primary Agent -> Sub-Agent -> Off-Chain Executor`) for per-tx cap, total cap, validity window (`notBefore`/`expiresAt`), command namespace prefix boundaries, token immutability, recipient allowlist subsets, split-delegation cumulative budget tracking across all ancestor digests, invocation nonce replay protection, ancestor revocation, and signed `ucan/rcpt@1.0.0` Receipt emission.
3. **Cross-Language Test Vectors & Independent Node.js Verification (`test_vectors/eip712_varsig_vectors.json`, `scripts/verify_vectors_node.mjs`):**
   - 12 deterministic vectors (3 valid chains/passkeys + 9 adversarial negative vectors `N1`–`N9`).
   - Verified 100% PASS across:
     - `python3 -m unittest discover -s tests -v`: 18 unit, adversarial security, and `eth_account` parity tests.
     - `node scripts/verify_vectors_node.mjs` (Node.js `>= 18`): independent JS Keccak-256, LEB128 Varsig, EIP-712 digest, low-S, monotonic attenuation, replay protection, and native `node:crypto` WebAuthn P-256 verification across all 3 valid + all 9 negative vectors.
     - `python3 scripts/demo_ai_agent_flow.py`: full 2-hop Filecoin Pay / USDFC delegation -> invocation -> off-chain verification -> signed Receipt -> replay-rejection walkthrough.
4. **EIP-712 Digest-Parity Reference Fixture (`contracts/UcanSpendVerifier.sol`):**
   - Included strictly as a non-funded Solidity reference fixture for cross-checking `keccak256(abi.encode(...))`, canonical low-S `ecrecover`, and monotonic attenuation parity with EVM tooling. No on-chain UCAN verification or storage is proposed or funded in any milestone.
