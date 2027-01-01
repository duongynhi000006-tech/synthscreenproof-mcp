// SynthScreenProof-MCP v1.0.0 - Pure Web-Standard Crypto, RFC 6962 Merkle & Synthetic Sequence-Screening Primitives

const UTF8_ENC = new TextEncoder();

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

const SHA256_H0 = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
]);

export const DOMAIN_PREFIX = "SYNTHSCREEN_AUDIT_V1:";
export const KMER_DOMAIN_PREFIX = "SYNTHSCREEN_KMER_V1:";

export const STANDARD_CODON_TABLE = Object.freeze({
  TTT: "F", TTC: "F", TTA: "L", TTG: "L",
  CTT: "L", CTC: "L", CTA: "L", CTG: "L",
  ATT: "I", ATC: "I", ATA: "I", ATG: "M",
  GTT: "V", GTC: "V", GTA: "V", GTG: "V",
  TCT: "S", TCC: "S", TCA: "S", TCG: "S",
  CCT: "P", CCC: "P", CCA: "P", CCG: "P",
  ACT: "T", ACC: "T", ACA: "T", ACG: "T",
  GCT: "A", GCC: "A", GCA: "A", GCG: "A",
  TAT: "Y", TAC: "Y", TAA: "*", TAG: "*",
  CAT: "H", CAC: "H", CAA: "Q", CAG: "Q",
  AAT: "N", AAC: "N", AAA: "K", AAG: "K",
  GAT: "D", GAC: "D", GAA: "E", GAG: "E",
  TGT: "C", TGC: "C", TGA: "*", TGG: "W",
  CGT: "R", CGC: "R", CGA: "R", CGG: "R",
  AGT: "S", AGC: "S", AGA: "R", AGG: "R",
  GGT: "G", GGC: "G", GGA: "G", GGG: "G"
});

export function utf8ToBytes(str) {
  return UTF8_ENC.encode(String(str));
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("INVALID_HEX");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

export function sha256Bytes(input) {
  const msg = input instanceof Uint8Array ? input : utf8ToBytes(input);
  const bitLen = BigInt(msg.length) * 8n;
  const rem = (msg.length + 9) % 64;
  const padZeroLen = rem === 0 ? 0 : 64 - rem;
  const padded = new Uint8Array(msg.length + 1 + padZeroLen + 8);
  padded.set(msg, 0);
  padded[msg.length] = 0x80;
  const dv = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  dv.setUint32(padded.length - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
  dv.setUint32(padded.length - 4, Number(bitLen & 0xffffffffn), false);

  let h0 = SHA256_H0[0], h1 = SHA256_H0[1], h2 = SHA256_H0[2], h3 = SHA256_H0[3];
  let h4 = SHA256_H0[4], h5 = SHA256_H0[5], h6 = SHA256_H0[6], h7 = SHA256_H0[7];
  const w = new Uint32Array(64);

  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = dv.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false); odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false); odv.setUint32(20, h5, false);
  odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

export function hmacSha256Hex(key, message) {
  const keyBytesRaw = key instanceof Uint8Array ? key : utf8ToBytes(key);
  const msgBytes = message instanceof Uint8Array ? message : utf8ToBytes(message);
  let keyBlock = new Uint8Array(64);
  if (keyBytesRaw.length > 64) {
    keyBlock.set(sha256Bytes(keyBytesRaw), 0);
  } else {
    keyBlock.set(keyBytesRaw, 0);
  }
  const ipad = new Uint8Array(64);
  const opad = new Uint8Array(64);
  for (let i = 0; i < 64; i++) {
    ipad[i] = keyBlock[i] ^ 0x36;
    opad[i] = keyBlock[i] ^ 0x5c;
  }
  const inner = sha256Bytes(concatBytes(ipad, msgBytes));
  return bytesToHex(sha256Bytes(concatBytes(opad, inner)));
}

export function constantTimeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const la = a.toLowerCase();
  const lb = b.toLowerCase();
  if (la.length !== lb.length || la.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < la.length; i++) {
    diff |= la.charCodeAt(i) ^ lb.charCodeAt(i);
  }
  return diff === 0;
}

export function canonicalJson(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) return "null";
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  }
  if (t === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const k of keys) {
      if (value[k] === undefined) continue;
      parts.push(JSON.stringify(k) + ":" + canonicalJson(value[k]));
    }
    return "{" + parts.join(",") + "}";
  }
  return "null";
}

const DOMAIN_BYTES = utf8ToBytes(DOMAIN_PREFIX);
const ZERO_BYTE = new Uint8Array([0x00]);
const ONE_BYTE = new Uint8Array([0x01]);
const HEX64_RE = /^[0-9a-fA-F]{64}$/;

export function merkleLeafHash(leafValue) {
  const leafBytes = leafValue instanceof Uint8Array ? leafValue : utf8ToBytes(String(leafValue));
  return bytesToHex(sha256Bytes(concatBytes(DOMAIN_BYTES, ZERO_BYTE, leafBytes)));
}

export function merkleNodeHash(leftHex, rightHex) {
  if (!HEX64_RE.test(leftHex) || !HEX64_RE.test(rightHex)) {
    throw new Error("INVALID_MERKLE_NODE_HEX");
  }
  return bytesToHex(sha256Bytes(concatBytes(DOMAIN_BYTES, ONE_BYTE, hexToBytes(leftHex), hexToBytes(rightHex))));
}

export function merkleBuildTree(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0) {
    throw new Error("EMPTY_MERKLE_LEAVES");
  }
  const leafHashes = leaves.map((v) => merkleLeafHash(v));
  const levels = [leafHashes];
  let cur = leafHashes;
  while (cur.length > 1) {
    const next = [];
    for (let i = 0; i < cur.length; i += 2) {
      if (i + 1 < cur.length) {
        next.push(merkleNodeHash(cur[i], cur[i + 1]));
      } else {
        next.push(cur[i]);
      }
    }
    levels.push(next);
    cur = next;
  }
  return { root: cur[0], leafHashes, levels };
}

export function merkleGenerateProof(leaves, index) {
  if (!Number.isInteger(index) || index < 0 || !Array.isArray(leaves) || index >= leaves.length) {
    throw new Error("INVALID_MERKLE_INDEX");
  }
  const tree = merkleBuildTree(leaves);
  const siblings = [];
  let idx = index;
  for (let lvl = 0; lvl < tree.levels.length - 1; lvl++) {
    const row = tree.levels[lvl];
    if (idx % 2 === 0) {
      if (idx + 1 < row.length) {
        siblings.push({ side: "R", hash: row[idx + 1] });
      }
    } else {
      siblings.push({ side: "L", hash: row[idx - 1] });
    }
    idx = Math.floor(idx / 2);
  }
  return {
    leafIndex: index,
    leafCount: leaves.length,
    leafHash: tree.leafHashes[index],
    root: tree.root,
    siblings
  };
}

export function merkleVerifyInclusionProof(leafValue, proof) {
  if (!proof || typeof proof !== "object" || Array.isArray(proof)) {
    return { valid: false, computedRoot: null, expectedRoot: null, reason: "MISSING_PROOF" };
  }
  const expectedRoot = typeof proof.root === "string" ? proof.root.toLowerCase() : "";
  if (!HEX64_RE.test(expectedRoot)) {
    return { valid: false, computedRoot: null, expectedRoot: null, reason: "INVALID_EXPECTED_ROOT" };
  }
  if (!Array.isArray(proof.siblings)) {
    return { valid: false, computedRoot: null, expectedRoot, reason: "INVALID_SIBLINGS" };
  }
  if (typeof proof.leafIndex !== "number" || !Number.isInteger(proof.leafIndex) || proof.leafIndex < 0) {
    return { valid: false, computedRoot: null, expectedRoot, reason: "INVALID_LEAF_INDEX" };
  }
  if (typeof proof.leafCount !== "number" || !Number.isInteger(proof.leafCount) || proof.leafCount < 1 || proof.leafIndex >= proof.leafCount) {
    return { valid: false, computedRoot: null, expectedRoot, reason: "INVALID_LEAF_COUNT" };
  }
  // Verify exact expected sibling count and positional side at each level
  const expectedSides = [];
  let simIdx = proof.leafIndex;
  let simLen = proof.leafCount;
  while (simLen > 1) {
    if (simIdx % 2 === 0) {
      if (simIdx + 1 < simLen) expectedSides.push("R");
    } else {
      expectedSides.push("L");
    }
    simIdx = Math.floor(simIdx / 2);
    simLen = Math.ceil(simLen / 2);
  }
  if (proof.siblings.length !== expectedSides.length) {
    return { valid: false, computedRoot: null, expectedRoot, reason: "SIBLING_COUNT_MISMATCH" };
  }

  let cur = merkleLeafHash(leafValue);
  if (proof.leafHash !== undefined && (typeof proof.leafHash !== "string" || !constantTimeEqualHex(cur, proof.leafHash))) {
    return { valid: false, computedRoot: null, expectedRoot, reason: "LEAF_HASH_MISMATCH" };
  }
  for (let i = 0; i < proof.siblings.length; i++) {
    const step = proof.siblings[i];
    if (!step || typeof step !== "object" || Array.isArray(step) || step.side !== expectedSides[i] || typeof step.hash !== "string" || !HEX64_RE.test(step.hash)) {
      return { valid: false, computedRoot: null, expectedRoot, reason: "INVALID_SIBLING_STEP" };
    }
    cur = step.side === "L" ? merkleNodeHash(step.hash, cur) : merkleNodeHash(cur, step.hash);
  }
  const ok = constantTimeEqualHex(cur, expectedRoot);
  return { valid: ok, computedRoot: cur, expectedRoot, reason: ok ? "OK" : "ROOT_MISMATCH" };
}

// First-Principles Synthetic Sequence-Screening Primitives (Strictly Non-Biological Calibration Math)

export function normalizeNucleotide(seq) {
  if (typeof seq !== "string") throw new Error("INVALID_SEQUENCE_TYPE");
  const cleaned = seq.trim().toUpperCase().replace(/U/g, "T");
  if (cleaned.length === 0 || !/^[ACGT]+$/.test(cleaned)) {
    throw new Error("INVALID_NUCLEOTIDE_ALPHABET");
  }
  return cleaned;
}

export function reverseComplement(seq) {
  const dna = normalizeNucleotide(seq);
  const comp = { A: "T", T: "A", C: "G", G: "C" };
  let out = "";
  for (let i = dna.length - 1; i >= 0; i--) {
    out += comp[dna[i]];
  }
  return out;
}

export function translateFrame(seq, offset = 0) {
  if (!Number.isInteger(offset) || offset < 0 || offset > 2) {
    throw new Error("INVALID_READING_FRAME");
  }
  const dna = normalizeNucleotide(seq);
  let aa = "";
  for (let i = offset; i + 3 <= dna.length; i += 3) {
    const codon = dna.slice(i, i + 3);
    aa += STANDARD_CODON_TABLE[codon];
  }
  return aa;
}

export function translateSixFrames(seq) {
  const dna = normalizeNucleotide(seq);
  const rc = reverseComplement(dna);
  return {
    f0: translateFrame(dna, 0),
    f1: translateFrame(dna, 1),
    f2: translateFrame(dna, 2),
    r0: translateFrame(rc, 0),
    r1: translateFrame(rc, 1),
    r2: translateFrame(rc, 2)
  };
}

export function canonicalKmerHash(kmer) {
  const dna = normalizeNucleotide(kmer);
  const rc = reverseComplement(dna);
  const canon = dna <= rc ? dna : rc;
  return sha256Hex(KMER_DOMAIN_PREFIX + canon);
}

export function extractCanonicalKmerHashes(seq, k = 15) {
  if (!Number.isInteger(k) || k < 6 || k > 60) {
    throw new Error("INVALID_KMER_SIZE");
  }
  const dna = normalizeNucleotide(seq);
  if (dna.length < k) return [];
  const seen = new Set();
  for (let i = 0; i <= dna.length - k; i++) {
    seen.add(canonicalKmerHash(dna.slice(i, i + k)));
  }
  return Array.from(seen).sort();
}

export function detectFragmentStitchOverlap(fragments, targetKmerHashes, k = 15) {
  if (!Array.isArray(fragments) || fragments.length === 0) {
    return { individualHits: 0, junctionStitchHits: 0, totalUniqueHits: 0 };
  }
  const targetSet = new Set(Array.isArray(targetKmerHashes) ? targetKmerHashes.map((h) => String(h).toLowerCase()) : []);
  const normFrags = fragments.map((f) => normalizeNucleotide(f));
  const indivSet = new Set();
  for (const f of normFrags) {
    for (const h of extractCanonicalKmerHashes(f, k)) {
      if (targetSet.has(h)) indivSet.add(h);
    }
  }
  const stitchSet = new Set();
  for (let i = 0; i < normFrags.length; i++) {
    const a = normFrags[i];
    const aRc = reverseComplement(a);
    for (let j = i + 1; j < normFrags.length; j++) {
      const b = normFrags[j];
      const bRc = reverseComplement(b);
      for (const left of [a, aRc]) {
        const leftTail = left.slice(Math.max(0, left.length - (k - 1)));
        for (const right of [b, bRc]) {
          const rightHead = right.slice(0, Math.min(right.length, k - 1));
          const seam = leftTail + rightHead;
          if (seam.length < k) continue;
          for (const h of extractCanonicalKmerHashes(seam, k)) {
            if (targetSet.has(h) && !indivSet.has(h)) {
              stitchSet.add(h);
            }
          }
        }
      }
    }
  }
  const totalSet = new Set([...indivSet, ...stitchSet]);
  return {
    individualHits: indivSet.size,
    junctionStitchHits: stitchSet.size,
    totalUniqueHits: totalSet.size
  };
}

export function checkSynonymousRecoding(dnaA, dnaB) {
  const a = normalizeNucleotide(dnaA);
  const b = normalizeNucleotide(dnaB);
  if (a.length !== b.length || a.length < 15 || a.length % 3 !== 0) {
    return { valid: false, ntDiffs: 0, aaMatch: false, aminoAcidLength: 0 };
  }
  let ntDiffs = 0;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) ntDiffs++;
  }
  const aaA = translateFrame(a, 0);
  const aaB = translateFrame(b, 0);
  const aaMatch = aaA.length > 0 && aaA === aaB;
  return {
    valid: ntDiffs > 0 && aaMatch,
    ntDiffs,
    aaMatch,
    aminoAcidLength: aaA.length
  };
}

export function parseStrictNonNegativeInt(val) {
  if (typeof val === "bigint") {
    return val >= 0n ? val : null;
  }
  if (typeof val === "number") {
    if (!Number.isInteger(val) || !Number.isSafeInteger(val) || val < 0) return null;
    return BigInt(val);
  }
  if (typeof val === "string") {
    if (!/^[0-9]+$/.test(val)) return null;
    return BigInt(val);
  }
  return null;
}

export function parseStrictSignedMicroInt(val) {
  if (typeof val === "bigint") return val;
  if (typeof val === "number") {
    if (!Number.isInteger(val) || !Number.isSafeInteger(val)) return null;
    return BigInt(val);
  }
  if (typeof val === "string") {
    if (!/^-?[0-9]+$/.test(val)) return null;
    return BigInt(val);
  }
  return null;
}
