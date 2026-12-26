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
    error DelegationExpired();
    error DelegationNotYetValid();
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

    function verifyDelegationSignature(
        UcanDelegation calldata d,
        bytes calldata signature,
        address expectedIssuer
    ) public view returns (bytes32 digest) {
        if (keccak256(d.varsigHeader) != keccak256(EIP712_VARSIG_HEADER)) {
            revert InvalidVarsigHeader();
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

    /// @notice Verify a 1-hop or multi-hop monotonically attenuated delegation chain
    ///         against an invocation (reference parity logic).
    function verifyAttenuatedSpend(
        UcanDelegation[] calldata chain,
        bytes[] calldata chainSigs,
        address[] calldata chainIssuers,
        UcanInvocation calldata inv,
        bytes calldata invSig,
        address invoker
    ) external returns (bytes32 invDigest) {
        require(chain.length > 0 && chain.length == chainSigs.length && chain.length == chainIssuers.length, "bad chain");
        if (usedInvocationNonces[invoker][inv.nonce]) revert NonceAlreadyUsed();
        if (block.timestamp < inv.issuedAt) revert DelegationNotYetValid();
        if (block.timestamp >= inv.expiresAt) revert DelegationExpired();

        bytes32 prevDigest = bytes32(0);
        for (uint256 i = 0; i < chain.length; ++i) {
            UcanDelegation calldata d = chain[i];
            bytes32 dDigest = verifyDelegationSignature(d, chainSigs[i], chainIssuers[i]);
            if (d.parentDigest != prevDigest) revert InvalidParentLink();
            if (block.timestamp < d.notBefore) revert DelegationNotYetValid();
            if (block.timestamp >= d.expiresAt) revert DelegationExpired();
            if (d.maxAmountPerTx == 0 || d.maxAmountPerTx > d.maxTotalAmount) revert SpendCapEscalation();

            if (i > 0) {
                UcanDelegation calldata p = chain[i - 1];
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

            if (spentByDelegation[dDigest] + inv.amount > d.maxTotalAmount) {
                revert CumulativeCapExceeded();
            }
            prevDigest = dDigest;
        }

        UcanDelegation calldata leaf = chain[chain.length - 1];
        if (inv.token != leaf.token) revert TokenMismatch();
        if (inv.amount == 0 || inv.amount > leaf.maxAmountPerTx) revert SpendCapEscalation();
        if (!_isRecipientAllowed(leaf.allowedRecipients, inv.recipient)) revert RecipientNotAllowed();

        invDigest = toTypedDataHash(hashInvocation(inv));
        if (recoverCanonicalSigner(invDigest, invSig) != invoker) revert InvalidRecoveredSigner();

        usedInvocationNonces[invoker][inv.nonce] = true;
        for (uint256 i = 0; i < chain.length; ++i) {
            bytes32 dDigest = toTypedDataHash(hashDelegation(chain[i]));
            spentByDelegation[dDigest] += inv.amount;
        }
    }
}
