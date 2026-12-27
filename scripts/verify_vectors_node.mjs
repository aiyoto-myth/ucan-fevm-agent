#!/usr/bin/env node
/**
 * Zero-dependency Node.js (>= 18) cross-language verifier for test_vectors/eip712_varsig_vectors.json.
 *
 * Independently implements:
 * - Ethereum Keccak-256 (0x01 padding) using BigInt
 * - Unsigned LEB128 Varsig v1.0.1 header decoding
 * - EIP-712 typehashes, domain separator, struct hashes, and signing digests
 * - BIP-146 / Varsig low-S canonicality enforcement
 * - Full monotonic capability attenuation & replay verification (valid V1-V3 + negative N1-N9)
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
const ZERO_BYTES32 = "0x" + "00".repeat(32);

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

function isCmdAttenuation(parentCmd, childCmd) {
  if (!parentCmd.startsWith("/") || !childCmd.startsWith("/")) return false;
  if (childCmd.split("/").includes("..") || childCmd.includes("//")) return false;
  if (parentCmd === "/") return true;
  const p = parentCmd.replace(/\/+$/, "");
  const c = childCmd.replace(/\/+$/, "");
  return c === p || c.startsWith(p + "/");
}

function verifyAttenuationChain(chain, expectedDomSep, expectedVarsig, dlgTypehash, domTypehash, now) {
  if (!Array.isArray(chain) || chain.length === 0) {
    throw new Error("Delegation chain must not be empty");
  }
  const seenDigests = new Set();
  const chainDigests = [];
  let prevMsg = null;
  let prevDigest = null;

  for (let i = 0; i < chain.length; i++) {
    const env = chain[i];
    const msg = env.message;

    if (env.varsigHeader !== expectedVarsig || msg.varsigHeader !== expectedVarsig) {
      throw new Error(`Invalid varsig header at hop ${i}`);
    }
    const envDomSep = domainSeparator(env.domain, domTypehash);
    if (!envDomSep.equals(expectedDomSep)) {
      throw new Error(`EIP-712 domain mismatch at hop ${i}`);
    }
    const computedDigest = bufToHex(eip712Digest(expectedDomSep, hashDelegation(msg, dlgTypehash)));
    if (computedDigest !== env.digest) {
      throw new Error(`Digest mismatch at hop ${i}`);
    }
    assertCanonicalSecp256k1Sig(env.signature);

    const digestLower = env.digest.toLowerCase();
    if (seenDigests.has(digestLower)) {
      throw new Error(`Duplicate delegation or cycle at hop ${i}`);
    }
    seenDigests.add(digestLower);

    const perTx = BigInt(msg.maxAmountPerTx);
    const total = BigInt(msg.maxTotalAmount);
    if (perTx <= 0n || total <= 0n || perTx > total) {
      throw new Error(`Invalid spend caps at hop ${i}`);
    }
    if (msg.notBefore >= msg.expiresAt) {
      throw new Error(`Invalid validity window at hop ${i}`);
    }
    if (now < msg.notBefore) {
      throw new Error(`Delegation ${i} not yet valid (now=${now} < notBefore=${msg.notBefore})`);
    }
    if (now >= msg.expiresAt) {
      throw new Error(`Delegation ${i} expired (now=${now} >= expiresAt=${msg.expiresAt})`);
    }

    if (i === 0) {
      if (msg.parentDigest.toLowerCase() !== ZERO_BYTES32) {
        throw new Error("Root delegation parentDigest must be zero bytes32");
      }
      if (msg.iss !== msg.sub) {
        throw new Error("Root delegation issuer must equal subject");
      }
    } else {
      if (msg.parentDigest.toLowerCase() !== prevDigest.toLowerCase()) {
        throw new Error(`Broken parentDigest link at hop ${i}`);
      }
      if (msg.iss !== prevMsg.aud) {
        throw new Error(`Principal discontinuity at hop ${i}`);
      }
      if (msg.sub !== prevMsg.sub) {
        throw new Error(`Subject mismatch at hop ${i}`);
      }
      if (!isCmdAttenuation(prevMsg.cmd, msg.cmd)) {
        throw new Error(`Command escalation at hop ${i}: ${msg.cmd} vs ${prevMsg.cmd}`);
      }
      if (msg.token.toLowerCase() !== prevMsg.token.toLowerCase()) {
        throw new Error(`Token mismatch at hop ${i}`);
      }
      if (perTx > BigInt(prevMsg.maxAmountPerTx)) {
        throw new Error(`Per-tx spend cap escalation at hop ${i}`);
      }
      if (total > BigInt(prevMsg.maxTotalAmount)) {
        throw new Error(`Total spend cap escalation at hop ${i}`);
      }
      if (msg.notBefore < prevMsg.notBefore) {
        throw new Error(`notBefore escalation at hop ${i}`);
      }
      if (msg.expiresAt > prevMsg.expiresAt) {
        throw new Error(`Expiry escalation at hop ${i}`);
      }
      if (prevMsg.allowedRecipients.length > 0) {
        if (msg.allowedRecipients.length === 0) {
          throw new Error(`Recipient allowlist wildcard escalation at hop ${i}`);
        }
        const parentSet = new Set(prevMsg.allowedRecipients.map((a) => a.toLowerCase()));
        for (const r of msg.allowedRecipients) {
          if (!parentSet.has(r.toLowerCase())) {
            throw new Error(`Recipient allowlist escalation at hop ${i}: ${r}`);
          }
        }
      }
    }

    chainDigests.push(env.digest);
    prevMsg = msg;
    prevDigest = env.digest;
  }

  return { leaf: prevMsg, chainDigests };
}

function verifyInvocationWithLedger(
  inv,
  chain,
  expectedDomSep,
  expectedVarsig,
  dlgTypehash,
  invTypehash,
  domTypehash,
  now,
  usedNonces,
  spentByDelegation
) {
  const msg = inv.message;
  if (inv.varsigHeader !== expectedVarsig || msg.varsigHeader !== expectedVarsig) {
    throw new Error("Invalid invocation varsig header");
  }
  const invDomSep = domainSeparator(inv.domain, domTypehash);
  if (!invDomSep.equals(expectedDomSep)) {
    throw new Error("Invocation EIP-712 domain mismatch");
  }
  const computedDigest = bufToHex(eip712Digest(expectedDomSep, hashInvocation(msg, invTypehash)));
  if (computedDigest !== inv.digest) {
    throw new Error("Invocation digest mismatch");
  }
  assertCanonicalSecp256k1Sig(inv.signature);

  if (msg.issuedAt >= msg.expiresAt) throw new Error("Invalid invocation window");
  if (now < msg.issuedAt) throw new Error("Invocation not yet valid");
  if (now >= msg.expiresAt) throw new Error("Invocation expired");

  const nonceKey = `${msg.iss}:${msg.nonce.toLowerCase()}`;
  if (usedNonces.has(nonceKey)) {
    throw new Error(`Replay attack detected: nonce ${msg.nonce} already consumed`);
  }

  const { leaf, chainDigests } = verifyAttenuationChain(
    chain,
    expectedDomSep,
    expectedVarsig,
    dlgTypehash,
    domTypehash,
    now
  );

  const claimedProofs = msg.proofDigests.map((d) => d.toLowerCase());
  const expectedProofs = chainDigests.map((d) => d.toLowerCase());
  if (
    claimedProofs.length !== expectedProofs.length ||
    claimedProofs.some((d, idx) => d !== expectedProofs[idx])
  ) {
    throw new Error("Invocation proofDigests do not match delegation chain");
  }

  if (msg.iss !== leaf.aud) throw new Error("Invoker is not leaf delegate");
  if (msg.sub !== leaf.sub) throw new Error("Invocation subject mismatch");
  if (!isCmdAttenuation(leaf.cmd, msg.cmd)) throw new Error("Invocation command escalation");
  if (msg.token.toLowerCase() !== leaf.token.toLowerCase()) throw new Error("Invocation token mismatch");

  const amount = BigInt(msg.amount);
  if (amount <= 0n || amount > BigInt(leaf.maxAmountPerTx)) {
    throw new Error("Invocation amount out of bounds");
  }
  if (leaf.allowedRecipients.length > 0) {
    const allowed = new Set(leaf.allowedRecipients.map((a) => a.toLowerCase()));
    if (!allowed.has(msg.recipient.toLowerCase())) {
      throw new Error("Invocation recipient not allowed");
    }
  }

  for (const env of chain) {
    const key = env.digest.toLowerCase();
    const spent = spentByDelegation.get(key) ?? 0n;
    if (spent + amount > BigInt(env.message.maxTotalAmount)) {
      throw new Error(`Cumulative spend cap exceeded on ${env.digest}`);
    }
  }

  usedNonces.add(nonceKey);
  for (const env of chain) {
    const key = env.digest.toLowerCase();
    spentByDelegation.set(key, (spentByDelegation.get(key) ?? 0n) + amount);
  }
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

  // 3. Verify all valid vectors (V1, V2, V3) including full attenuation & invocation checks
  let checkedValid = 0;
  for (const v of vectors.validVectors) {
    if (v.id.startsWith("V1_") || v.id.startsWith("V2_")) {
      verifyInvocationWithLedger(
        v.invocation,
        v.delegationChain,
        domSep,
        c.varsigEip712Header,
        dlgTypehash,
        invTypehash,
        domTypehash,
        v.verificationTime,
        new Set(),
        new Map()
      );
      const invSh = hashInvocation(v.invocation.message, invTypehash);
      assert.equal(bufToHex(invSh), v.expectedStructHashes.invocation);

      const rcptSh = hashReceipt(v.receipt.message, rcptTypehash);
      assert.equal(bufToHex(rcptSh), v.expectedStructHashes.receipt);
      assert.equal(bufToHex(eip712Digest(domSep, rcptSh)), v.receipt.digest);
      assertCanonicalSecp256k1Sig(v.receipt.signature);
      assert.equal(v.receipt.message.invocationDigest, v.invocation.digest);
      checkedValid++;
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
      assert.equal(clientDataObj.crossOrigin, false);
      assert.equal(
        Buffer.from(clientDataObj.challenge, "base64url").toString("hex"),
        dig.toString("hex")
      );

      const rpIdHash = crypto.createHash("sha256").update(env.webauthn.rpId, "utf8").digest();
      assert(authData.subarray(0, 32).equals(rpIdHash), "rpIdHash mismatch");
      assert((authData[32] & 0x05) === 0x05, "UP and UV flags must be set");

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
      checkedValid++;
    }
  }

  // 4. Verify ALL 9 negative vectors (N1 through N9) fail in JS exactly as specified
  let checkedNegative = 0;
  for (const nvec of vectors.invalidVectors) {
    switch (nvec.id) {
      case "N1_high_s_malleated_signature":
        assert.throws(() => assertCanonicalSecp256k1Sig(nvec.envelope.signature), /high-S/);
        checkedNegative++;
        break;

      case "N2_tampered_amount_digest_mismatch": {
        const computed = bufToHex(
          eip712Digest(domSep, hashDelegation(nvec.envelope.message, dlgTypehash))
        );
        assert.notEqual(computed, nvec.envelope.digest, "Tampered payload must not match digest");
        checkedNegative++;
        break;
      }

      case "N3_wrong_domain_chain_id": {
        const expectedDomSep = domainSeparator(nvec.expectedDomain, domTypehash);
        assert.throws(
          () =>
            verifyAttenuationChain(
              [nvec.envelope],
              expectedDomSep,
              c.varsigEip712Header,
              dlgTypehash,
              domTypehash,
              nvec.envelope.message.notBefore + 1
            ),
          /domain mismatch/i
        );
        checkedNegative++;
        break;
      }

      case "N4_expired_delegation":
        assert.throws(
          () =>
            verifyAttenuationChain(
              nvec.delegationChain,
              domSep,
              c.varsigEip712Header,
              dlgTypehash,
              domTypehash,
              nvec.verificationTime
            ),
          /expired/i
        );
        checkedNegative++;
        break;

      case "N5_not_yet_valid_delegation":
        assert.throws(
          () =>
            verifyAttenuationChain(
              nvec.delegationChain,
              domSep,
              c.varsigEip712Header,
              dlgTypehash,
              domTypehash,
              nvec.verificationTime
            ),
          /not yet valid/i
        );
        checkedNegative++;
        break;

      case "N6_spend_cap_escalation":
        assert.throws(
          () =>
            verifyAttenuationChain(
              nvec.delegationChain,
              domSep,
              c.varsigEip712Header,
              dlgTypehash,
              domTypehash,
              nvec.verificationTime
            ),
          /spend cap escalation/i
        );
        checkedNegative++;
        break;

      case "N7_recipient_allowlist_escalation":
        assert.throws(
          () =>
            verifyAttenuationChain(
              nvec.delegationChain,
              domSep,
              c.varsigEip712Header,
              dlgTypehash,
              domTypehash,
              nvec.verificationTime
            ),
          /allowlist escalation/i
        );
        checkedNegative++;
        break;

      case "N8_command_namespace_escalation":
        assert.throws(
          () =>
            verifyAttenuationChain(
              nvec.delegationChain,
              domSep,
              c.varsigEip712Header,
              dlgTypehash,
              domTypehash,
              nvec.verificationTime
            ),
          /command escalation/i
        );
        checkedNegative++;
        break;

      case "N9_replay_invocation_nonce": {
        const usedNonces = new Set();
        const spentByDelegation = new Map();
        verifyInvocationWithLedger(
          nvec.invocation,
          nvec.delegationChain,
          domSep,
          c.varsigEip712Header,
          dlgTypehash,
          invTypehash,
          domTypehash,
          nvec.verificationTime,
          usedNonces,
          spentByDelegation
        );
        assert.throws(
          () =>
            verifyInvocationWithLedger(
              nvec.invocation,
              nvec.delegationChain,
              domSep,
              c.varsigEip712Header,
              dlgTypehash,
              invTypehash,
              domTypehash,
              nvec.verificationTime + 1,
              usedNonces,
              spentByDelegation
            ),
          /replay attack/i
        );
        checkedNegative++;
        break;
      }

      default:
        throw new Error(`Unhandled negative vector: ${nvec.id}`);
    }
  }

  assert.equal(checkedValid, vectors.validVectors.length);
  assert.equal(checkedNegative, vectors.invalidVectors.length);
  console.log(
    `[PASS] Node.js ${process.version} cross-language verifier validated ${checkedValid}/${vectors.validVectors.length} valid vectors + ${checkedNegative}/${vectors.invalidVectors.length} negative vectors (N1-N9) + all Varsig/EIP-712 typehashes.`
  );
}

main();
