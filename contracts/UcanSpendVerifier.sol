// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title UcanSpendVerifier (EIP-712 Digest-Parity Reference Fixture)
/// @notice Reference Solidity implementation of the EIP-712 Varsig UCAN Delegation,
///         Invocation, and Receipt typehashes, struct hashes, canonical low-S ecrecover,
///         monotonic attenuation checks, and replay/spend-cap accounting for Filecoin Pay / USDFC.
/// @dev NOTE ON FILECOIN PROPGF R&D RFP 3 SCOPE:
///      RFP 3 explicitly places on-chain UCAN verification and on-chain storage of UCAN
///      delegations/invocations/receipts OUT OF SCOPE for grant funding. This contract is
///      provided solely as a non-funded EIP-712 digest-parity reference fixture so JS, Rust,
///      Go, and Python off-chain implementations can verify byte-for-byte parity with EVM
///      `ecrecover` and MetaMask `eth_signTypedData_v4`.
contract UcanSpendVerifier {
    // -------------------------------------------------------------------------
    // Constants
    // -------------------------------------------------------------------------

    /// @dev BIP-146 / EIP-2 / Varsig v1.0.1 secp256k1 low-S upper bound (n / 2)
    uint256 public constant SECP256K1_N_HALF =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @dev Canonical Varsig v1.0.1 header: 0x34 (varsig) | 0x01 (v1) | 0xEC01 (ECDSA)
    ///      | 0xE701 (secp256k1) | 0x1B (Keccak-256) | 0x92CE03 (0xE712 EIP-712 draft codec)
    bytes public constant EIP712_VARSIG_HEADER = hex"3401ec01e7011b92ce03";

    bytes32 public constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );

    bytes32 public constant UCAN_DELEGATION_TYPEHASH = keccak256(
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
    );

    bytes32 public constant UCAN_INVOCATION_TYPEHASH = keccak256(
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
    );

    bytes32 public constant UCAN_RECEIPT_TYPEHASH = keccak256(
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
    );

    uint256 public immutable CHAIN_ID;
    bytes32 public immutable DOMAIN_SEPARATOR;

    // -------------------------------------------------------------------------
    // Structs (field order matches EIP-712 type strings exactly)
    // -------------------------------------------------------------------------

    struct UcanDelegation {
        bytes varsigHeader;
        string spec;
        string iss;
        string aud;
        string sub;
        string cmd;
        address token;
        uint256 maxAmountPerTx;
        uint256 maxTotalAmount;
        address[] allowedRecipients;
        uint64 notBefore;
        uint64 expiresAt;
        bytes32 nonce;
        bytes32 parentDigest;
    }

    struct UcanInvocation {
        bytes varsigHeader;
        string spec;
        string iss;
        string aud;
        string sub;
        string cmd;
        address token;
        address recipient;
        uint256 amount;
        uint64 issuedAt;
        uint64 expiresAt;
        bytes32 nonce;
        bytes32[] proofDigests;
    }

    struct UcanReceipt {
        bytes varsigHeader;
        string spec;
        string executor;
        bytes32 invocationDigest;
        string status;
        address token;
        address recipient;
        uint256 amountSettled;
        bytes32 settlementRef;
        uint64 executedAt;
        bytes32 nonce;
    }

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error InvalidVarsigHeader();
    error InvalidSignatureLength();
    error NonCanonicalHighS();
    error InvalidRecoveryByte();
    error InvalidRecoveredSigner();
    error InvalidPrincipalDid();
    error PrincipalDiscontinuity();
    error SubjectMismatch();
    error CommandEscalation();
    error InvalidProofDigests();
    error DelegationExpired();
    error DelegationNotYetValid();
    error InvalidValidityWindow();
    error InvalidParentLink();
    error SpendCapEscalation();
    error WindowEscalation();
    error TokenMismatch();
    error RecipientNotAllowed();
    error NonceAlreadyUsed();
    error CumulativeCapExceeded();

    // -------------------------------------------------------------------------
    // Reference State (used only for parity tests; not for mainnet deployment)
    // -------------------------------------------------------------------------

    mapping(address => mapping(bytes32 => bool)) public usedInvocationNonces;
    mapping(bytes32 => uint256) public spentByDelegation;

    constructor(string memory name, string memory version, uint256 chainId, address verifyingContract) {
        CHAIN_ID = chainId;
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                chainId,
                verifyingContract
            )
        );
    }

    // -------------------------------------------------------------------------
    // EIP-712 Hashing (exact byte-for-byte parity with Python/JS/Rust/Go)
    // -------------------------------------------------------------------------

    function _hashAddressArray(address[] calldata addrs) internal pure returns (bytes32) {
        bytes32[] memory words = new bytes32[](addrs.length);
        for (uint256 i = 0; i < addrs.length; ++i) {
            words[i] = bytes32(uint256(uint160(addrs[i])));
        }
        return keccak256(abi.encodePacked(words));
    }

    function hashDelegation(UcanDelegation calldata d) public pure returns (bytes32) {
        bytes memory encoded = abi.encodePacked(
            UCAN_DELEGATION_TYPEHASH,
            keccak256(d.varsigHeader),
            keccak256(bytes(d.spec)),
            keccak256(bytes(d.iss)),
            keccak256(bytes(d.aud)),
            keccak256(bytes(d.sub)),
            keccak256(bytes(d.cmd)),
            bytes32(uint256(uint160(d.token))),
            d.maxAmountPerTx,
            d.maxTotalAmount,
            _hashAddressArray(d.allowedRecipients),
            uint256(d.notBefore),
            uint256(d.expiresAt),
            d.nonce,
            d.parentDigest
        );
        return keccak256(encoded);
    }

    function hashInvocation(UcanInvocation calldata inv) public pure returns (bytes32) {
        bytes memory encoded = abi.encodePacked(
            UCAN_INVOCATION_TYPEHASH,
            keccak256(inv.varsigHeader),
            keccak256(bytes(inv.spec)),
            keccak256(bytes(inv.iss)),
            keccak256(bytes(inv.aud)),
            keccak256(bytes(inv.sub)),
            keccak256(bytes(inv.cmd)),
            bytes32(uint256(uint160(inv.token))),
            bytes32(uint256(uint160(inv.recipient))),
            inv.amount,
            uint256(inv.issuedAt),
            uint256(inv.expiresAt),
            inv.nonce,
            keccak256(abi.encodePacked(inv.proofDigests))
        );
        return keccak256(encoded);
    }

    function hashReceipt(UcanReceipt calldata r) public pure returns (bytes32) {
        bytes memory encoded = abi.encodePacked(
            UCAN_RECEIPT_TYPEHASH,
            keccak256(r.varsigHeader),
            keccak256(bytes(r.spec)),
            keccak256(bytes(r.executor)),
            r.invocationDigest,
            keccak256(bytes(r.status)),
            bytes32(uint256(uint160(r.token))),
            bytes32(uint256(uint160(r.recipient))),
            r.amountSettled,
            r.settlementRef,
            uint256(r.executedAt),
            r.nonce
        );
        return keccak256(encoded);
    }

    function toTypedDataHash(bytes32 structHash) public view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
    }

    // -------------------------------------------------------------------------
    // Canonical Low-S ECDSA Recovery (Varsig v1.0.1 / EIP-2)
    // -------------------------------------------------------------------------

    function recoverCanonicalSigner(bytes32 digest, bytes calldata signature)
        public
        pure
        returns (address signer)
    {
        if (signature.length != 65) revert InvalidSignatureLength();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        if (uint256(s) == 0 || uint256(s) > SECP256K1_N_HALF) revert NonCanonicalHighS();
        if (v != 27 && v != 28) revert InvalidRecoveryByte();

        signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert InvalidRecoveredSigner();
    }

    // -------------------------------------------------------------------------
    // Principal DID Binding & Monotonic Command Attenuation Helpers
    // -------------------------------------------------------------------------

    function _hexNibble(bytes1 c) internal pure returns (uint8 val, bool ok) {
        if (c >= bytes1("0") && c <= bytes1("9")) return (uint8(c) - uint8(bytes1("0")), true);
        if (c >= bytes1("a") && c <= bytes1("f")) return (uint8(c) - uint8(bytes1("a")) + 10, true);
        if (c >= bytes1("A") && c <= bytes1("F")) return (uint8(c) - uint8(bytes1("A")) + 10, true);
        return (0, false);
    }

    function _uintToDecimal(uint256 value) internal pure returns (bytes memory) {
        if (value == 0) return bytes("0");
        uint256 temp = value;
        uint256 digits;
        while (temp != 0) {
            ++digits;
            temp /= 10;
        }
        bytes memory buf = new bytes(digits);
        while (value != 0) {
            digits -= 1;
            buf[digits] = bytes1(uint8(48 + (value % 10)));
            value /= 10;
        }
        return buf;
    }

    /// @notice Verify `did` has exact `did:pkh:eip155:<CHAIN_ID>:0x<40-hex>` format bound to `expected`.
    function _didMatchesAddress(string calldata did, address expected) internal view returns (bool) {
        bytes memory prefix = abi.encodePacked("did:pkh:eip155:", _uintToDecimal(CHAIN_ID), ":0x");
        bytes calldata b = bytes(did);
        if (b.length != prefix.length + 40) return false;
        for (uint256 i = 0; i < prefix.length; ++i) {
            if (b[i] != prefix[i]) return false;
        }
        uint160 parsed = 0;
        for (uint256 i = 0; i < 40; ++i) {
            (uint8 nib, bool ok) = _hexNibble(b[prefix.length + i]);
            if (!ok) return false;
            parsed = (parsed << 4) | uint160(nib);
        }
        return address(parsed) == expected;
    }

    /// @notice Return true iff `childCmd` is equal to or a strict slash-delimited sub-command of `parentCmd`.
    ///         Mirrors `ucan_fevm_agent/attenuation.py::_is_cmd_attenuation` byte-for-byte.
    function _isCmdAttenuation(string calldata parentCmd, string calldata childCmd)
        public
        pure
        returns (bool)
    {
        bytes calldata p = bytes(parentCmd);
        bytes calldata c = bytes(childCmd);
        if (p.length == 0 || c.length == 0) return false;
        if (p[0] != bytes1("/") || c[0] != bytes1("/")) return false;

        // Reject "//" double slashes and ".." path-traversal segments in childCmd
        for (uint256 i = 0; i < c.length; ++i) {
            if (i + 1 < c.length && c[i] == bytes1("/") && c[i + 1] == bytes1("/")) {
                return false;
            }
            if (c[i] == bytes1("/")) {
                uint256 segStart = i + 1;
                uint256 segEnd = segStart;
                while (segEnd < c.length && c[segEnd] != bytes1("/")) {
                    ++segEnd;
                }
                if (segEnd - segStart == 2 && c[segStart] == bytes1(".") && c[segStart + 1] == bytes1(".")) {
                    return false;
                }
            }
        }

        // Root command "/" permits any well-formed child command
        if (p.length == 1) return true;

        // Trim trailing slashes (for non-root paths)
        uint256 pLen = p.length;
        while (pLen > 1 && p[pLen - 1] == bytes1("/")) {
            --pLen;
        }
        uint256 cLen = c.length;
        while (cLen > 1 && c[cLen - 1] == bytes1("/")) {
            --cLen;
        }

        if (cLen < pLen) return false;
        for (uint256 i = 0; i < pLen; ++i) {
            if (c[i] != p[i]) return false;
        }
        if (cLen == pLen) return true;
        return c[pLen] == bytes1("/");
    }

    function verifyDelegationSignature(
        UcanDelegation calldata d,
        bytes calldata signature,
        address expectedIssuer
    ) public view returns (bytes32 digest) {
        if (keccak256(d.varsigHeader) != keccak256(EIP712_VARSIG_HEADER)) {
            revert InvalidVarsigHeader();
        }
        if (!_didMatchesAddress(d.iss, expectedIssuer)) {
            revert InvalidPrincipalDid();
        }
        digest = toTypedDataHash(hashDelegation(d));
        address recovered = recoverCanonicalSigner(digest, signature);
        if (recovered != expectedIssuer) revert InvalidRecoveredSigner();
    }

    function _isRecipientAllowed(address[] calldata list, address target)
        internal
        pure
        returns (bool)
    {
        if (list.length == 0) return true;
        for (uint256 i = 0; i < list.length; ++i) {
            if (list[i] == target) return true;
        }
        return false;
    }

    function _verifyHopAttenuation(
        UcanDelegation calldata p,
        UcanDelegation calldata d
    ) internal pure {
        if (keccak256(bytes(d.iss)) != keccak256(bytes(p.aud))) {
            revert PrincipalDiscontinuity();
        }
        if (keccak256(bytes(d.sub)) != keccak256(bytes(p.sub))) {
            revert SubjectMismatch();
        }
        if (!_isCmdAttenuation(p.cmd, d.cmd)) {
            revert CommandEscalation();
        }
        if (d.token != p.token) revert TokenMismatch();
        if (d.maxAmountPerTx > p.maxAmountPerTx || d.maxTotalAmount > p.maxTotalAmount) {
            revert SpendCapEscalation();
        }
        if (d.notBefore < p.notBefore || d.expiresAt > p.expiresAt) {
            revert WindowEscalation();
        }
        if (p.allowedRecipients.length > 0) {
            if (d.allowedRecipients.length == 0) revert RecipientNotAllowed();
            for (uint256 j = 0; j < d.allowedRecipients.length; ++j) {
                if (!_isRecipientAllowed(p.allowedRecipients, d.allowedRecipients[j])) {
                    revert RecipientNotAllowed();
                }
            }
        }
    }

    function _verifyInvocationAgainstLeaf(
        UcanDelegation calldata leaf,
        UcanInvocation calldata inv
    ) internal pure {
        if (keccak256(bytes(inv.iss)) != keccak256(bytes(leaf.aud))) {
            revert PrincipalDiscontinuity();
        }
        if (keccak256(bytes(inv.sub)) != keccak256(bytes(leaf.sub))) {
            revert SubjectMismatch();
        }
        if (!_isCmdAttenuation(leaf.cmd, inv.cmd)) {
            revert CommandEscalation();
        }
        if (inv.token != leaf.token) revert TokenMismatch();
        if (inv.amount == 0 || inv.amount > leaf.maxAmountPerTx) revert SpendCapEscalation();
        if (!_isRecipientAllowed(leaf.allowedRecipients, inv.recipient)) revert RecipientNotAllowed();
    }

    /// @notice Verify a 1-hop or multi-hop monotonically attenuated delegation chain
    ///         against an invocation (full parity with Python & JS reference verifiers).
    function verifyAttenuatedSpend(
        UcanDelegation[] calldata chain,
        bytes[] calldata chainSigs,
        address[] calldata chainIssuers,
        UcanInvocation calldata inv,
        bytes calldata invSig,
        address invoker
    ) external returns (bytes32 invDigest) {
        require(
            chain.length > 0 && chain.length == chainSigs.length && chain.length == chainIssuers.length,
            "bad chain"
        );
        if (keccak256(inv.varsigHeader) != keccak256(EIP712_VARSIG_HEADER)) {
            revert InvalidVarsigHeader();
        }
        if (!_didMatchesAddress(inv.iss, invoker)) {
            revert InvalidPrincipalDid();
        }
        if (usedInvocationNonces[invoker][inv.nonce]) revert NonceAlreadyUsed();
        if (inv.issuedAt >= inv.expiresAt) revert InvalidValidityWindow();
        if (block.timestamp < inv.issuedAt) revert DelegationNotYetValid();
        if (block.timestamp >= inv.expiresAt) revert DelegationExpired();
        if (inv.proofDigests.length != chain.length) revert InvalidProofDigests();

        bytes32[] memory chainDigests = new bytes32[](chain.length);
        bytes32 prevDigest = bytes32(0);

        for (uint256 i = 0; i < chain.length; ++i) {
            UcanDelegation calldata d = chain[i];
            bytes32 dDigest = verifyDelegationSignature(d, chainSigs[i], chainIssuers[i]);
            if (d.parentDigest != prevDigest) revert InvalidParentLink();
            if (inv.proofDigests[i] != dDigest) revert InvalidProofDigests();
            if (d.notBefore >= d.expiresAt) revert InvalidValidityWindow();
            if (block.timestamp < d.notBefore) revert DelegationNotYetValid();
            if (block.timestamp >= d.expiresAt) revert DelegationExpired();
            if (d.maxAmountPerTx == 0 || d.maxAmountPerTx > d.maxTotalAmount) revert SpendCapEscalation();

            if (i == 0) {
                if (keccak256(bytes(d.iss)) != keccak256(bytes(d.sub))) {
                    revert SubjectMismatch();
                }
            } else {
                _verifyHopAttenuation(chain[i - 1], d);
            }

            if (spentByDelegation[dDigest] + inv.amount > d.maxTotalAmount) {
                revert CumulativeCapExceeded();
            }
            chainDigests[i] = dDigest;
            prevDigest = dDigest;
        }

        _verifyInvocationAgainstLeaf(chain[chain.length - 1], inv);

        invDigest = toTypedDataHash(hashInvocation(inv));
        if (recoverCanonicalSigner(invDigest, invSig) != invoker) revert InvalidRecoveredSigner();

        usedInvocationNonces[invoker][inv.nonce] = true;
        for (uint256 i = 0; i < chain.length; ++i) {
            spentByDelegation[chainDigests[i]] += inv.amount;
        }
    }
}
