"""Zero-mock cryptographic primitives for EIP-712 & WebAuthn Varsig UCANs.

Implements:
- Standard Ethereum Keccak-256 (original Keccak padding 0x01, NOT NIST SHA3-256)
- Deterministic RFC 6979 secp256k1 ECDSA signing & ecrecover with BIP-146 / Varsig low-S
- EIP-55 checksummed addresses
- Unsigned LEB128 varint encoding/decoding (multiformats / Varsig v1.0.1)
- WebAuthn P-256 (ES256 / secp256r1) signing & verification with canonical low-S
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
from typing import Tuple

# ---------------------------------------------------------------------------
# Keccak-256 (original Ethereum padding 0x01)
# ---------------------------------------------------------------------------

_MASK64 = (1 << 64) - 1

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rotl64(x: int, n: int) -> int:
    if n == 0:
        return x
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for round_idx in range(24):
        # Theta
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            for y in range(0, 25, 5):
                state[x + y] ^= dx

        # Rho & Pi
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                new_x = y
                new_y = (2 * x + 3 * y) % 5
                b[new_x + 5 * new_y] = _rotl64(state[x + 5 * y], _ROT[x][y])

        # Chi
        for y in range(0, 25, 5):
            b0, b1, b2, b3, b4 = b[y], b[y + 1], b[y + 2], b[y + 3], b[y + 4]
            state[y] = b0 ^ ((~b1 & _MASK64) & b2)
            state[y + 1] = b1 ^ ((~b2 & _MASK64) & b3)
            state[y + 2] = b2 ^ ((~b3 & _MASK64) & b4)
            state[y + 3] = b3 ^ ((~b4 & _MASK64) & b0)
            state[y + 4] = b4 ^ ((~b0 & _MASK64) & b1)

        # Iota
        state[0] ^= _RC[round_idx]


def keccak256(data: bytes) -> bytes:
    """Compute Ethereum-standard Keccak-256 digest (32 bytes)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("keccak256 expects bytes-like input")
    buf = bytes(data)
    rate = 136  # 1088 bits
    state = [0] * 25

    # Pad with 0x01 ... 0x80 (Keccak, not SHA-3 0x06)
    pad_len = rate - (len(buf) % rate)
    if pad_len == 1:
        padded = buf + b"\x81"
    else:
        padded = buf + b"\x01" + (b"\x00" * (pad_len - 2)) + b"\x80"

    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        lanes = struct.unpack("<17Q", block)
        for i in range(17):
            state[i] ^= lanes[i]
        _keccak_f1600(state)

    return struct.pack("<4Q", state[0], state[1], state[2], state[3])


# ---------------------------------------------------------------------------
# Unsigned LEB128 varint (Multiformats / Varsig)
# ---------------------------------------------------------------------------

def encode_uvarint(value: int) -> bytes:
    """Encode a non-negative integer as canonical unsigned LEB128 varint."""
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"uvarint requires non-negative int, got {value!r}")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def decode_uvarint(buf: bytes, offset: int = 0) -> Tuple[int, int]:
    """Decode canonical unsigned LEB128 varint starting at offset.

    Rejects overlong encodings and truncated inputs. Returns (value, next_offset).
    """
    value = 0
    shift = 0
    pos = offset
    while pos < len(buf):
        byte = buf[pos]
        pos += 1
        # Enforce minimal encoding: trailing 0x00 byte in multi-byte varint is invalid
        if shift > 0 and byte == 0:
            raise ValueError("Non-canonical overlong uvarint encoding")
        value |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return value, pos
        shift += 7
        if shift > 63:
            raise ValueError("uvarint exceeds 64-bit limit")
    raise ValueError("Truncated uvarint encoding")


# ---------------------------------------------------------------------------
# secp256k1 Elliptic Curve + RFC 6979 Deterministic ECDSA + ecrecover
# ---------------------------------------------------------------------------

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_N_HALF = SECP256K1_N // 2
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP256K1_G = (SECP256K1_GX, SECP256K1_GY)

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_N_HALF = P256_N // 2


def _point_add(
    p1: Tuple[int, int] | None, p2: Tuple[int, int] | None
) -> Tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP256K1_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, SECP256K1_P)) % SECP256K1_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, SECP256K1_P)) % SECP256K1_P
    x3 = (lam * lam - x1 - x2) % SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)


def _point_mul(k: int, point: Tuple[int, int] = SECP256K1_G) -> Tuple[int, int] | None:
    k = k % SECP256K1_N
    if k == 0 or point is None:
        return None
    result = None
    addend: Tuple[int, int] | None = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _rfc6979_generate_k(privkey_int: int, digest32: bytes) -> int:
    """RFC 6979 deterministic nonce generation using HMAC-SHA256 for secp256k1."""
    x = privkey_int.to_bytes(32, "big")
    h1_int = int.from_bytes(digest32, "big")
    if h1_int >= SECP256K1_N:
        h1_int -= SECP256K1_N
    h1 = h1_int.to_bytes(32, "big")

    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()

    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < SECP256K1_N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def to_checksum_address(addr: str | bytes) -> str:
    """Return EIP-55 checksummed 0x-prefixed Ethereum/FEVM address."""
    if isinstance(addr, bytes):
        if len(addr) != 20:
            raise ValueError("Address bytes must be exactly 20 bytes")
        hex_addr = addr.hex()
    elif isinstance(addr, str):
        s = addr[2:] if addr.startswith(("0x", "0X")) else addr
        if len(s) != 40:
            raise ValueError(f"Invalid EVM address length: {addr!r}")
        try:
            int(s, 16)
        except ValueError as exc:
            raise ValueError(f"Invalid hex in EVM address: {addr!r}") from exc
        hex_addr = s.lower()
    else:
        raise TypeError("Address must be str or 20-byte bytes")

    addr_hash = keccak256(hex_addr.encode("ascii")).hex()
    checksummed = "".join(
        ch.upper() if int(addr_hash[i], 16) >= 8 else ch
        for i, ch in enumerate(hex_addr)
    )
    return "0x" + checksummed


def normalize_address(addr: str) -> bytes:
    """Validate and decode an EVM address to 20 raw bytes."""
    checksummed = to_checksum_address(addr)
    return bytes.fromhex(checksummed[2:])


def _privkey_to_int(private_key: bytes | str) -> int:
    if isinstance(private_key, str):
        s = private_key[2:] if private_key.startswith(("0x", "0X")) else private_key
        raw = bytes.fromhex(s)
    else:
        raw = bytes(private_key)
    if len(raw) != 32:
        raise ValueError("secp256k1 private key must be 32 bytes")
    val = int.from_bytes(raw, "big")
    if not (1 <= val < SECP256K1_N):
        raise ValueError("secp256k1 private key out of range")
    return val


def private_key_to_address(private_key: bytes | str) -> str:
    """Derive EIP-55 checksummed EVM address from a 32-byte secp256k1 private key."""
    d = _privkey_to_int(private_key)
    pub = _point_mul(d, SECP256K1_G)
    assert pub is not None
    pub_bytes = pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big")
    return to_checksum_address(keccak256(pub_bytes)[-20:])


def sign_secp256k1_digest(digest32: bytes, private_key: bytes | str) -> bytes:
    """Sign a 32-byte digest with RFC 6979 secp256k1, returning canonical 65-byte r||s||v.

    Enforces BIP-146 / Varsig v1.0.1 low-S canonical form and v in {27, 28}.
    """
    if len(digest32) != 32:
        raise ValueError("Digest must be 32 bytes")
    d = _privkey_to_int(private_key)
    z = int.from_bytes(digest32, "big")
    k = _rfc6979_generate_k(d, digest32)

    r_point = _point_mul(k, SECP256K1_G)
    assert r_point is not None
    rx, ry = r_point
    r = rx % SECP256K1_N
    if r == 0:
        raise RuntimeError("Degenerate r == 0")
    s = (pow(k, -1, SECP256K1_N) * (z + r * d)) % SECP256K1_N
    if s == 0:
        raise RuntimeError("Degenerate s == 0")

    rec_id = (ry & 1) | (2 if rx >= SECP256K1_N else 0)
    if s > SECP256K1_N_HALF:
        s = SECP256K1_N - s
        rec_id ^= 1

    if rec_id not in (0, 1):
        raise RuntimeError("Unexpected recovery id >= 2")

    v = 27 + rec_id
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])


def ecrecover_secp256k1_digest(digest32: bytes, signature65: bytes) -> str:
    """Recover EIP-55 signer address from 32-byte digest and canonical 65-byte r||s||v.

    Strictly rejects:
    - wrong signature length
    - non-canonical high-S signatures (s > SECP256K1_N_HALF) per Varsig v1.0.1 / EIP-2
    - out-of-range r, s, or v not in {27, 28}
    """
    if len(digest32) != 32:
        raise ValueError("Digest must be 32 bytes")
    if len(signature65) != 65:
        raise ValueError(f"Expected 65-byte recoverable signature, got {len(signature65)}")

    r = int.from_bytes(signature65[0:32], "big")
    s = int.from_bytes(signature65[32:64], "big")
    v = signature65[64]

    if not (1 <= r < SECP256K1_N):
        raise ValueError("Signature r out of range")
    if not (1 <= s <= SECP256K1_N_HALF):
        raise ValueError("Non-canonical high-S or zero s signature rejected (Varsig / BIP-146)")
    if v not in (27, 28):
        raise ValueError(f"Non-canonical recovery byte v={v}; expected 27 or 28")

    rec_id = v - 27
    x = r
    if x >= SECP256K1_P:
        raise ValueError("Signature x >= field prime")

    y_sq = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    # Since SECP256K1_P % 4 == 3, modular square root is y_sq^((p+1)/4) mod p
    y = pow(y_sq, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if (y * y) % SECP256K1_P != y_sq:
        raise ValueError("Signature r is not a valid secp256k1 x-coordinate")
    if (y & 1) != rec_id:
        y = SECP256K1_P - y

    r_point = (x, y)
    z = int.from_bytes(digest32, "big")
    r_inv = pow(r, -1, SECP256K1_N)
    u1 = (-z * r_inv) % SECP256K1_N
    u2 = (s * r_inv) % SECP256K1_N

    q_point = _point_add(_point_mul(u1, SECP256K1_G), _point_mul(u2, r_point))
    if q_point is None:
        raise ValueError("Recovered point at infinity")

    pub_bytes = q_point[0].to_bytes(32, "big") + q_point[1].to_bytes(32, "big")
    return to_checksum_address(keccak256(pub_bytes)[-20:])


# ---------------------------------------------------------------------------
# WebAuthn P-256 (ES256 / secp256r1) — Pure-Python RFC 6979 + Varsig low-S
# ---------------------------------------------------------------------------

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = (P256_P - 3) % P256_P
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
P256_G = (P256_GX, P256_GY)


def _p256_is_on_curve(point: Tuple[int, int] | None) -> bool:
    if point is None:
        return False
    x, y = point
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    return (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P == 0


def _p256_add(
    p1: Tuple[int, int] | None, p2: Tuple[int, int] | None
) -> Tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None
        lam = ((3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P)) % P256_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, P256_P)) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return (x3, y3)


def _p256_mul(k: int, point: Tuple[int, int] = P256_G) -> Tuple[int, int] | None:
    k = k % P256_N
    if k == 0 or point is None:
        return None
    result = None
    addend: Tuple[int, int] | None = point
    while k:
        if k & 1:
            result = _p256_add(result, addend)
        addend = _p256_add(addend, addend)
        k >>= 1
    return result


def _rfc6979_generate_k_p256(privkey_int: int, digest32: bytes) -> int:
    """RFC 6979 deterministic nonce generation using HMAC-SHA256 for NIST P-256."""
    x = privkey_int.to_bytes(32, "big")
    h1_int = int.from_bytes(digest32, "big")
    if h1_int >= P256_N:
        h1_int -= P256_N
    h1 = h1_int.to_bytes(32, "big")

    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()

    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < P256_N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def generate_p256_keypair(seed32: bytes | None = None) -> Tuple[bytes, bytes]:
    """Return (private_scalar_32B, uncompressed_pubkey_65B) for NIST P-256 (zero external deps)."""
    import os

    if seed32 is None:
        seed32 = os.urandom(32)
    if len(seed32) != 32:
        raise ValueError("P-256 private scalar seed must be 32 bytes")
    priv_int = (int.from_bytes(seed32, "big") % (P256_N - 1)) + 1
    pub = _p256_mul(priv_int, P256_G)
    assert pub is not None
    pub_bytes = b"\x04" + pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big")
    return priv_int.to_bytes(32, "big"), pub_bytes


def build_webauthn_authenticator_data(
    rp_id: str,
    user_present: bool = True,
    user_verified: bool = True,
    sign_count: int = 1,
) -> bytes:
    """Build standard 37-byte WebAuthn authenticatorData: rpIdHash || flags || signCount."""
    rp_id_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    flags = (0x01 if user_present else 0x00) | (0x04 if user_verified else 0x00)
    return rp_id_hash + bytes([flags]) + struct.pack(">I", sign_count)


def build_webauthn_client_data_json(challenge_bytes: bytes, origin: str) -> bytes:
    """Build standard WebAuthn clientDataJSON binding the UCAN digest as base64url challenge."""
    obj = {
        "type": "webauthn.get",
        "challenge": _b64url_encode(challenge_bytes),
        "origin": origin,
        "crossOrigin": False,
    }
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def sign_p256_webauthn(
    challenge_bytes: bytes,
    private_scalar32: bytes,
    rp_id: str,
    origin: str,
    sign_count: int = 1,
) -> Tuple[bytes, bytes, bytes]:
    """Sign WebAuthn assertion over challenge_bytes with deterministic RFC 6979 P-256 (ES256).

    Returns (signature64_low_s, authenticator_data, client_data_json).
    """
    if len(private_scalar32) != 32:
        raise ValueError("P-256 private scalar must be 32 bytes")
    d = int.from_bytes(private_scalar32, "big")
    if not (1 <= d < P256_N):
        raise ValueError("P-256 private scalar out of range")

    auth_data = build_webauthn_authenticator_data(rp_id, True, True, sign_count)
    client_data_json = build_webauthn_client_data_json(challenge_bytes, origin)
    client_data_hash = hashlib.sha256(client_data_json).digest()
    digest32 = hashlib.sha256(auth_data + client_data_hash).digest()
    z = int.from_bytes(digest32, "big")

    k = _rfc6979_generate_k_p256(d, digest32)
    r_point = _p256_mul(k, P256_G)
    assert r_point is not None
    r = r_point[0] % P256_N
    if r == 0:
        raise RuntimeError("Degenerate P-256 r == 0")
    s = (pow(k, -1, P256_N) * (z + r * d)) % P256_N
    if s == 0:
        raise RuntimeError("Degenerate P-256 s == 0")
    if s > P256_N_HALF:
        s = P256_N - s

    sig64 = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return sig64, auth_data, client_data_json


def verify_p256_webauthn(
    expected_challenge: bytes,
    public_key_uncompressed65: bytes,
    signature64: bytes,
    authenticator_data: bytes,
    client_data_json: bytes,
    expected_rp_id: str,
    expected_origin: str,
    require_user_verified: bool = True,
) -> bool:
    """Verify WebAuthn P-256 assertion with Varsig canonical low-S and RP/origin/challenge checks."""
    if len(signature64) != 64:
        raise ValueError(f"Expected 64-byte raw P-256 signature (r||s), got {len(signature64)}")
    if len(authenticator_data) < 37:
        raise ValueError("authenticatorData too short (< 37 bytes)")
    if len(public_key_uncompressed65) != 65 or public_key_uncompressed65[0] != 0x04:
        raise ValueError("Expected 65-byte uncompressed P-256 public key (0x04 || X || Y)")

    pub_point = (
        int.from_bytes(public_key_uncompressed65[1:33], "big"),
        int.from_bytes(public_key_uncompressed65[33:65], "big"),
    )
    if not _p256_is_on_curve(pub_point):
        raise ValueError("P-256 public key point is not on secp256r1 curve")

    r = int.from_bytes(signature64[0:32], "big")
    s = int.from_bytes(signature64[32:64], "big")
    if not (1 <= r < P256_N):
        raise ValueError("P-256 signature r out of range")
    if not (1 <= s <= P256_N_HALF):
        raise ValueError("Non-canonical high-S P-256 signature rejected (Varsig / BIP-146)")

    # 1. Verify rpIdHash and UP/UV flags
    expected_rp_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    if authenticator_data[:32] != expected_rp_hash:
        raise ValueError("WebAuthn rpIdHash mismatch")
    flags = authenticator_data[32]
    if (flags & 0x01) == 0:
        raise ValueError("WebAuthn UP (User Present) flag not set")
    if require_user_verified and (flags & 0x04) == 0:
        raise ValueError("WebAuthn UV (User Verified) flag not set")

    # 2. Verify clientDataJSON fields and challenge binding
    try:
        client_data = json.loads(client_data_json.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Invalid clientDataJSON: {exc}") from exc

    if client_data.get("type") != "webauthn.get":
        raise ValueError(f"Invalid WebAuthn type: {client_data.get('type')!r}")
    if client_data.get("origin") != expected_origin:
        raise ValueError(
            f"WebAuthn origin mismatch: {client_data.get('origin')!r} != {expected_origin!r}"
        )
    if client_data.get("crossOrigin") is True:
        raise ValueError("Cross-origin WebAuthn assertion rejected")
    challenge_got = _b64url_decode(client_data.get("challenge", ""))
    if challenge_got != expected_challenge:
        raise ValueError("WebAuthn challenge does not match UCAN payload digest")

    # 3. Verify P-256 ECDSA over SHA256(authenticatorData || SHA256(clientDataJSON))
    digest32 = hashlib.sha256(
        authenticator_data + hashlib.sha256(client_data_json).digest()
    ).digest()
    z = int.from_bytes(digest32, "big")
    w = pow(s, -1, P256_N)
    u1 = (z * w) % P256_N
    u2 = (r * w) % P256_N
    pt = _p256_add(_p256_mul(u1, P256_G), _p256_mul(u2, pub_point))
    if pt is None or (pt[0] % P256_N) != r:
        raise ValueError("Invalid WebAuthn P-256 ECDSA signature")
    return True
