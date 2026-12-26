#!/usr/bin/env node
/**
 * Zero-dependency Node.js v24 cross-language verifier for test_vectors/eip712_varsig_vectors.json.
 *
 * Independently implements:
 * - Ethereum Keccak-256 (0x01 padding) using BigInt
 * - Unsigned LEB128 Varsig v1.0.1 header decoding
 * - EIP-712 typehashes, domain separator, struct hashes, and signing digests
 * - BIP-146 / Varsig low-S canonicality enforcement
 * - WebAuthn P-256 (ES256) verification using Node's native `node:crypto`
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import assert from "node:assert/strict";

const MASK64 = (1n << 64n) - 1n;
const SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const SECP256K1_N_HALF = SECP256K1_N >> 1n;
const P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n;
const P256_N_HALF = P256_N >> 1n;

const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808An,
  0x8000000080008000n, 0x000000000000808Bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008An,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000An,
  0x000000008000808Bn, 0x800000000000008Bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800An, 0x800000008000000An, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const ROT = [
  [0n, 36n, 3n, 41n, 18n],
  [1n, 44n, 10n, 45n, 2n],
  [62n, 6n, 43n, 15n, 61n],
  [28n, 55n, 25n, 21n, 56n],
  [27n, 20n, 39n, 8n, 14n],
];

function rotl64(x, n) {
  if (n === 0n) return x;
  return ((x << n) | (x >> (64n - n))) & MASK64;
}

function keccakF1600(s) {
  for (let r = 0; r < 24; r++) {
    const c = new Array(5);
    for (let x = 0; x < 5; x++) {
      c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
    }
    const d = new Array(5);
    for (let x = 0; x < 5; x++) {
      d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1n);
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 25; y += 5) s[x + y] ^= d[x];
    }
    const b = new Array(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(s[x + 5 * y], ROT[x][y]);
      }
    }
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        s[y + x] = b[y + x] ^ ((~b[y + ((x + 1) % 5)] & MASK64) & b[y + ((x + 2) % 5)]);
      }
    }
    s[0] ^= RC[r];
  }
}

function keccak256(buf) {
  const rate = 136;
  const padLen = rate - (buf.length % rate);
  const padded = Buffer.alloc(buf.length + padLen, 0);
  buf.copy(padded, 0);
  if (padLen === 1) {
    padded[buf.length] = 0x81;
  } else {
    padded[buf.length] = 0x01;
    padded[padded.length - 1] = 0x80;
  }
  const s = new Array(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < 17; i++) {
      s[i] ^= padded.readBigUInt64LE(off + i * 8);
    }
    keccakF1600(s);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(s[i], i * 8);
  return out;
}

function hexToBuf(h) {
  assert(h.startsWith("0x"), `Expected 0x hex, got ${h}`);
  return Buffer.from(h.slice(2), "hex");
}

function bufToHex(b) {
  return "0x" + b.toString("hex");
}

function encodeUint256(v) {
  let x = BigInt(v);
  const b = Buffer.alloc(32, 0);
  for (let i = 31; i >= 0; i--) {
    b[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return b;
}

function encodeAddress(addr) {
  const raw = hexToBuf(addr);
  assert.equal(raw.length, 20);
  return Buffer.concat([Buffer.alloc(12, 0), raw]);
}

function decodeVarsigSegments(buf) {
  const segs = [];
  let pos = 0;
  while (pos < buf.length) {
    let val = 0;
    let shift = 0;
    while (true) {
      assert(pos < buf.length, "Truncated uvarint");
      const byte = buf[pos++];
      if (shift > 0 && byte === 0) throw new Error("Overlong uvarint");
      val |= (byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) break;
      shift += 7;
    }
    segs.push(val);
  }
  return segs;
}

function domainSeparator(domain, domainTypehash) {
  return keccak256(
    Buffer.concat([
      domainTypehash,
      keccak256(Buffer.from(domain.name, "utf8")),
      keccak256(Buffer.from(domain.version, "utf8")),
      encodeUint256(domain.chainId),
      encodeAddress(domain.verifyingContract),
    ])
  );
}

function hashDelegation(msg, typehash) {
  const recipHash = keccak256(
    Buffer.concat(msg.allowedRecipients.map((a) => encodeAddress(a)))
  );
  return keccak256(
    Buffer.concat([
      typehash,
      keccak256(hexToBuf(msg.varsigHeader)),
      keccak256(Buffer.from(msg.spec, "utf8")),
      keccak256(Buffer.from(msg.iss, "utf8")),
      keccak256(Buffer.from(msg.aud, "utf8")),
      keccak256(Buffer.from(msg.sub, "utf8")),
      keccak256(Buffer.from(msg.cmd, "utf8")),
      encodeAddress(msg.token),
      encodeUint256(msg.maxAmountPerTx),
      encodeUint256(msg.maxTotalAmount),
      recipHash,
      encodeUint256(msg.notBefore),
      encodeUint256(msg.expiresAt),
      hexToBuf(msg.nonce),
      hexToBuf(msg.parentDigest),
    ])
  );
}

function hashInvocation(msg, typehash) {
  const proofsHash = keccak256(
    Buffer.concat(msg.proofDigests.map((p) => hexToBuf(p)))
  );
  return keccak256(
    Buffer.concat([
      typehash,
      keccak256(hexToBuf(msg.varsigHeader)),
      keccak256(Buffer.from(msg.spec, "utf8")),
      keccak256(Buffer.from(msg.iss, "utf8")),
      keccak256(Buffer.from(msg.aud, "utf8")),
      keccak256(Buffer.from(msg.sub, "utf8")),
      keccak256(Buffer.from(msg.cmd, "utf8")),
      encodeAddress(msg.token),
      encodeAddress(msg.recipient),
      encodeUint256(msg.amount),
      encodeUint256(msg.issuedAt),
      encodeUint256(msg.expiresAt),
      hexToBuf(msg.nonce),
      proofsHash,
    ])
  );
}

function hashReceipt(msg, typehash) {
  return keccak256(
    Buffer.concat([
      typehash,
      keccak256(hexToBuf(msg.varsigHeader)),
      keccak256(Buffer.from(msg.spec, "utf8")),
      keccak256(Buffer.from(msg.executor, "utf8")),
      hexToBuf(msg.invocationDigest),
      keccak256(Buffer.from(msg.status, "utf8")),
      encodeAddress(msg.token),
      encodeAddress(msg.recipient),
      encodeUint256(msg.amountSettled),
      hexToBuf(msg.settlementRef),
      encodeUint256(msg.executedAt),
      hexToBuf(msg.nonce),
    ])
  );
}

function eip712Digest(domSep, structHash) {
  return keccak256(Buffer.concat([Buffer.from([0x19, 0x01]), domSep, structHash]));
}

function assertCanonicalSecp256k1Sig(sigHex) {
  const sig = hexToBuf(sigHex);
  assert.equal(sig.length, 65);
  const r = BigInt("0x" + sig.subarray(0, 32).toString("hex"));
  const s = BigInt("0x" + sig.subarray(32, 64).toString("hex"));
  const v = sig[64];
  assert(r >= 1n && r < SECP256K1_N, "r out of range");
  assert(s >= 1n && s <= SECP256K1_N_HALF, "high-S non-canonical signature");
  assert(v === 27 || v === 28, "invalid v");
}

function p256UncompressedToSpkiDer(uncompressed65) {
  // ASN.1 SubjectPublicKeyInfo header for P-256 (prime256v1) uncompressed 65-byte point
  const prefix = Buffer.from(
    "3059301306072a8648ce3d020106082a8648ce3d030107034200",
    "hex"
  );
  return Buffer.concat([prefix, uncompressed65]);
}

function main() {
  const vecPath = path.resolve(
    path.dirname(new URL(import.meta.url).pathname),
    "../test_vectors/eip712_varsig_vectors.json"
  );
  const vectors = JSON.parse(fs.readFileSync(vecPath, "utf8"));
  const c = vectors.constants;

  // 1. Verify Varsig headers decode to expected multicodecs
  assert.deepEqual(decodeVarsigSegments(hexToBuf(c.varsigEip712Header)), [
    0x34, 0x01, 0xec, 0xe7, 0x1b, 0xe712,
  ]);
  assert.deepEqual(decodeVarsigSegments(hexToBuf(c.varsigWebauthnP256Header)), [
    0x34, 0x01, 0xec, 0x1200, 0x12, 0xf1d0,
  ]);

  // 2. Verify all EIP-712 typehashes & Filecoin Mainnet domain separator
  const domTypehash = keccak256(Buffer.from(c.eip712DomainType, "utf8"));
  const dlgTypehash = keccak256(Buffer.from(c.ucanDelegationType, "utf8"));
  const invTypehash = keccak256(Buffer.from(c.ucanInvocationType, "utf8"));
  const rcptTypehash = keccak256(Buffer.from(c.ucanReceiptType, "utf8"));

  assert.equal(bufToHex(domTypehash), c.eip712DomainTypehash);
  assert.equal(bufToHex(dlgTypehash), c.ucanDelegationTypehash);
  assert.equal(bufToHex(invTypehash), c.ucanInvocationTypehash);
  assert.equal(bufToHex(rcptTypehash), c.ucanReceiptTypehash);

  const domSep = domainSeparator(c.filecoinMainnetDomain, domTypehash);
  assert.equal(bufToHex(domSep), c.filecoinMainnetDomainSeparator);

  // 3. Verify all valid vectors (V1, V2, V3)
  let checked = 0;
  for (const v of vectors.validVectors) {
    if (v.id.startsWith("V1_") || v.id.startsWith("V2_")) {
      for (const dlg of v.delegationChain) {
        const sh = hashDelegation(dlg.message, dlgTypehash);
        const dig = eip712Digest(domSep, sh);
        assert.equal(bufToHex(dig), dlg.digest, `${v.id} delegation digest mismatch`);
        assertCanonicalSecp256k1Sig(dlg.signature);
      }
      const invSh = hashInvocation(v.invocation.message, invTypehash);
      assert.equal(bufToHex(invSh), v.expectedStructHashes.invocation);
      assert.equal(bufToHex(eip712Digest(domSep, invSh)), v.invocation.digest);
      assertCanonicalSecp256k1Sig(v.invocation.signature);

      const rcptSh = hashReceipt(v.receipt.message, rcptTypehash);
      assert.equal(bufToHex(rcptSh), v.expectedStructHashes.receipt);
      assert.equal(bufToHex(eip712Digest(domSep, rcptSh)), v.receipt.digest);
      assertCanonicalSecp256k1Sig(v.receipt.signature);
      checked++;
    } else if (v.id.startsWith("V3_")) {
      const env = v.envelope;
      const sh = hashDelegation(env.message, dlgTypehash);
      assert.equal(bufToHex(sh), v.expectedStructHash);
      const dig = eip712Digest(domSep, sh);
      assert.equal(bufToHex(dig), env.digest);

      // Verify WebAuthn P-256 signature independently with Node native crypto
      const sig = hexToBuf(env.signature);
      assert.equal(sig.length, 64);
      const s = BigInt("0x" + sig.subarray(32, 64).toString("hex"));
      assert(s >= 1n && s <= P256_N_HALF, "P-256 high-S rejected");

      const authData = hexToBuf(env.webauthn.authenticatorData);
      const clientDataBuf = Buffer.from(env.webauthn.clientDataJSON, "utf8");
      const clientDataObj = JSON.parse(env.webauthn.clientDataJSON);
      assert.equal(clientDataObj.type, "webauthn.get");
      assert.equal(clientDataObj.origin, env.webauthn.origin);
      assert.equal(
        Buffer.from(clientDataObj.challenge, "base64url").toString("hex"),
        dig.toString("hex")
      );

      const clientDataHash = crypto.createHash("sha256").update(clientDataBuf).digest();
      const signingInput = Buffer.concat([authData, clientDataHash]);
      const pubKey = crypto.createPublicKey({
        key: p256UncompressedToSpkiDer(hexToBuf(env.webauthn.publicKey)),
        format: "der",
        type: "spki",
      });
      const ok = crypto.verify(
        "sha256",
        signingInput,
        { key: pubKey, dsaEncoding: "ieee-p1363" },
        sig
      );
      assert.equal(ok, true, "Node P-256 WebAuthn verification failed");
      checked++;
    }
  }

  // 4. Verify critical negative vectors fail in JS exactly as specified
  const n1 = vectors.invalidVectors.find((x) => x.id === "N1_high_s_malleated_signature");
  assert.throws(() => assertCanonicalSecp256k1Sig(n1.envelope.signature), /high-S/);

  const n2 = vectors.invalidVectors.find((x) => x.id === "N2_tampered_amount_digest_mismatch");
  const n2Digest = bufToHex(eip712Digest(domSep, hashDelegation(n2.envelope.message, dlgTypehash)));
  assert.notEqual(n2Digest, n2.envelope.digest, "Tampered payload must not match original digest");

  const n3 = vectors.invalidVectors.find((x) => x.id === "N3_wrong_domain_chain_id");
  const n3MainnetDigest = bufToHex(
    eip712Digest(domSep, hashDelegation(n3.envelope.message, dlgTypehash))
  );
  assert.notEqual(n3MainnetDigest, n3.envelope.digest, "Cross-chain digest must differ");

  console.log(
    `[PASS] Node.js ${process.version} cross-language verifier validated ${checked} valid vectors + 3 negative crypto vectors + all Varsig/EIP-712 typehashes.`
  );
}

main();
