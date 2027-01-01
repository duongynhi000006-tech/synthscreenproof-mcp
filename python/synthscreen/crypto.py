"""SynthScreenProof-MCP v1.0.0 - Pure Python 3.10+ Stdlib Crypto, RFC 6962 Merkle & Synthetic Sequence-Screening Primitives."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from typing import Any, Dict, List, Optional, Sequence, Union

DOMAIN_PREFIX = "SYNTHSCREEN_AUDIT_V1:"
KMER_DOMAIN_PREFIX = "SYNTHSCREEN_KMER_V1:"

STANDARD_CODON_TABLE: Dict[str, str] = {
    "TTT": "F", "TTC": "F", "TTA": "L", "TTG": "L",
    "CTT": "L", "CTC": "L", "CTA": "L", "CTG": "L",
    "ATT": "I", "ATC": "I", "ATA": "I", "ATG": "M",
    "GTT": "V", "GTC": "V", "GTA": "V", "GTG": "V",
    "TCT": "S", "TCC": "S", "TCA": "S", "TCG": "S",
    "CCT": "P", "CCC": "P", "CCA": "P", "CCG": "P",
    "ACT": "T", "ACC": "T", "ACA": "T", "ACG": "T",
    "GCT": "A", "GCC": "A", "GCA": "A", "GCG": "A",
    "TAT": "Y", "TAC": "Y", "TAA": "*", "TAG": "*",
    "CAT": "H", "CAC": "H", "CAA": "Q", "CAG": "Q",
    "AAT": "N", "AAC": "N", "AAA": "K", "AAG": "K",
    "GAT": "D", "GAC": "D", "GAA": "E", "GAG": "E",
    "TGT": "C", "TGC": "C", "TGA": "*", "TGG": "W",
    "CGT": "R", "CGC": "R", "CGA": "R", "CGG": "R",
    "AGT": "S", "AGC": "S", "AGA": "R", "AGG": "R",
    "GGT": "G", "GGC": "G", "GGA": "G", "GGG": "G",
}

_HEX64_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_DNA_RE = re.compile(r"\A[ACGT]+\Z")
_NONNEG_INT_RE = re.compile(r"\A[0-9]+\Z")
_SIGNED_INT_RE = re.compile(r"\A-?[0-9]+\Z")
_MAX_JS_SAFE_INT = 9007199254740991


def _to_bytes(val: Union[bytes, bytearray, str]) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    return str(val).encode("utf-8")


def sha256_hex(data: Union[bytes, bytearray, str]) -> str:
    return hashlib.sha256(_to_bytes(data)).hexdigest()


def hmac_sha256_hex(key: Union[bytes, bytearray, str], message: Union[bytes, bytearray, str]) -> str:
    return hmac.new(_to_bytes(key), _to_bytes(message), hashlib.sha256).hexdigest()


def constant_time_equal_hex(a: Any, b: Any) -> bool:
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    la = a.lower()
    lb = b.lower()
    if len(la) == 0 or len(la) != len(lb):
        return False
    return hmac.compare_digest(la.encode("utf-8"), lb.encode("utf-8"))


def canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return "null"
        if value == 0.0:
            return "0"
        if value.is_integer():
            return str(int(value))
        return json.dumps(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(v) for v in value) + "]"
    if isinstance(value, dict):
        parts: List[str] = []
        for k in sorted(value.keys()):
            parts.append(json.dumps(str(k), ensure_ascii=False) + ":" + canonical_json(value[k]))
        return "{" + ",".join(parts) + "}"
    return "null"


_DOMAIN_BYTES = DOMAIN_PREFIX.encode("utf-8")


def merkle_leaf_hash(leaf_value: Union[bytes, bytearray, str]) -> str:
    return hashlib.sha256(_DOMAIN_BYTES + b"\x00" + _to_bytes(leaf_value)).hexdigest()


def merkle_node_hash(left_hex: str, right_hex: str) -> str:
    if not isinstance(left_hex, str) or not isinstance(right_hex, str) or not _HEX64_RE.match(left_hex) or not _HEX64_RE.match(right_hex):
        raise ValueError("INVALID_MERKLE_NODE_HEX")
    return hashlib.sha256(_DOMAIN_BYTES + b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


def merkle_build_tree(leaves: Sequence[Union[bytes, bytearray, str]]) -> Dict[str, Any]:
    if not isinstance(leaves, (list, tuple)) or len(leaves) == 0:
        raise ValueError("EMPTY_MERKLE_LEAVES")
    leaf_hashes = [merkle_leaf_hash(v) for v in leaves]
    levels: List[List[str]] = [leaf_hashes]
    cur = leaf_hashes
    while len(cur) > 1:
        nxt: List[str] = []
        for i in range(0, len(cur), 2):
            if i + 1 < len(cur):
                nxt.append(merkle_node_hash(cur[i], cur[i + 1]))
            else:
                nxt.append(cur[i])
        levels.append(nxt)
        cur = nxt
    return {"root": cur[0], "leafHashes": leaf_hashes, "levels": levels}


def merkle_generate_proof(leaves: Sequence[Union[bytes, bytearray, str]], index: int) -> Dict[str, Any]:
    if isinstance(index, bool) or not isinstance(index, int) or index < 0 or not isinstance(leaves, (list, tuple)) or index >= len(leaves):
        raise ValueError("INVALID_MERKLE_INDEX")
    tree = merkle_build_tree(leaves)
    siblings: List[Dict[str, str]] = []
    idx = index
    for lvl in range(len(tree["levels"]) - 1):
        row = tree["levels"][lvl]
        if idx % 2 == 0:
            if idx + 1 < len(row):
                siblings.append({"side": "R", "hash": row[idx + 1]})
        else:
            siblings.append({"side": "L", "hash": row[idx - 1]})
        idx //= 2
    return {
        "leafIndex": index,
        "leafCount": len(leaves),
        "leafHash": tree["leafHashes"][index],
        "root": tree["root"],
        "siblings": siblings,
    }


def merkle_verify_inclusion_proof(leaf_value: Union[bytes, bytearray, str], proof: Any) -> Dict[str, Any]:
    if not isinstance(proof, dict):
        return {"valid": False, "computedRoot": None, "expectedRoot": None, "reason": "MISSING_PROOF"}
    raw_root = proof.get("root")
    expected_root = raw_root.lower() if isinstance(raw_root, str) else ""
    if not _HEX64_RE.match(expected_root):
        return {"valid": False, "computedRoot": None, "expectedRoot": None, "reason": "INVALID_EXPECTED_ROOT"}
    siblings = proof.get("siblings")
    if not isinstance(siblings, list):
        return {"valid": False, "computedRoot": None, "expectedRoot": expected_root, "reason": "INVALID_SIBLINGS"}
    leaf_index = proof.get("leafIndex")
    if isinstance(leaf_index, bool) or not isinstance(leaf_index, int) or leaf_index < 0:
        return {"valid": False, "computedRoot": None, "expectedRoot": expected_root, "reason": "INVALID_LEAF_INDEX"}
    leaf_count = proof.get("leafCount")
    if isinstance(leaf_count, bool) or not isinstance(leaf_count, int) or leaf_count < 1 or leaf_index >= leaf_count:
        return {"valid": False, "computedRoot": None, "expectedRoot": expected_root, "reason": "INVALID_LEAF_COUNT"}

    expected_sides: List[str] = []
    sim_idx = leaf_index
    sim_len = leaf_count
    while sim_len > 1:
        if sim_idx % 2 == 0:
            if sim_idx + 1 < sim_len:
                expected_sides.append("R")
        else:
            expected_sides.append("L")
        sim_idx //= 2
        sim_len = (sim_len + 1) // 2
    if len(siblings) != len(expected_sides):
        return {"valid": False, "computedRoot": None, "expectedRoot": expected_root, "reason": "SIBLING_COUNT_MISMATCH"}

    cur = merkle_leaf_hash(leaf_value)
    if "leafHash" in proof:
        leaf_hash = proof["leafHash"]
        if not isinstance(leaf_hash, str) or not constant_time_equal_hex(cur, leaf_hash):
            return {"valid": False, "computedRoot": None, "expectedRoot": expected_root, "reason": "LEAF_HASH_MISMATCH"}
    for idx_s, step in enumerate(siblings):
        if not isinstance(step, dict):
            return {"valid": False, "computedRoot": None, "expectedRoot": expected_root, "reason": "INVALID_SIBLING_STEP"}
        side = step.get("side")
        shash = step.get("hash")
        if side != expected_sides[idx_s] or not isinstance(shash, str) or not _HEX64_RE.match(shash):
            return {"valid": False, "computedRoot": None, "expectedRoot": expected_root, "reason": "INVALID_SIBLING_STEP"}
        cur = merkle_node_hash(shash, cur) if side == "L" else merkle_node_hash(cur, shash)
    ok = constant_time_equal_hex(cur, expected_root)
    return {"valid": ok, "computedRoot": cur, "expectedRoot": expected_root, "reason": "OK" if ok else "ROOT_MISMATCH"}


def normalize_nucleotide(seq: Any) -> str:
    if not isinstance(seq, str):
        raise ValueError("INVALID_SEQUENCE_TYPE")
    cleaned = seq.strip().upper().replace("U", "T")
    if len(cleaned) == 0 or not _DNA_RE.match(cleaned):
        raise ValueError("INVALID_NUCLEOTIDE_ALPHABET")
    return cleaned


_COMP = {"A": "T", "T": "A", "C": "G", "G": "C"}


def reverse_complement(seq: Any) -> str:
    dna = normalize_nucleotide(seq)
    return "".join(_COMP[ch] for ch in reversed(dna))


def translate_frame(seq: Any, offset: int = 0) -> str:
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0 or offset > 2:
        raise ValueError("INVALID_READING_FRAME")
    dna = normalize_nucleotide(seq)
    out: List[str] = []
    for i in range(offset, len(dna) - 2, 3):
        out.append(STANDARD_CODON_TABLE[dna[i : i + 3]])
    return "".join(out)


def translate_six_frames(seq: Any) -> Dict[str, str]:
    dna = normalize_nucleotide(seq)
    rc = reverse_complement(dna)
    return {
        "f0": translate_frame(dna, 0),
        "f1": translate_frame(dna, 1),
        "f2": translate_frame(dna, 2),
        "r0": translate_frame(rc, 0),
        "r1": translate_frame(rc, 1),
        "r2": translate_frame(rc, 2),
    }


def canonical_kmer_hash(kmer: Any) -> str:
    dna = normalize_nucleotide(kmer)
    rc = reverse_complement(dna)
    canon = dna if dna <= rc else rc
    return sha256_hex(KMER_DOMAIN_PREFIX + canon)


def extract_canonical_kmer_hashes(seq: Any, k: int = 15) -> List[str]:
    if isinstance(k, bool) or not isinstance(k, int) or k < 6 or k > 60:
        raise ValueError("INVALID_KMER_SIZE")
    dna = normalize_nucleotide(seq)
    if len(dna) < k:
        return []
    seen = set()
    for i in range(0, len(dna) - k + 1):
        seen.add(canonical_kmer_hash(dna[i : i + k]))
    return sorted(seen)


def detect_fragment_stitch_overlap(fragments: Any, target_kmer_hashes: Any, k: int = 15) -> Dict[str, int]:
    if not isinstance(fragments, list) or len(fragments) == 0:
        return {"individualHits": 0, "junctionStitchHits": 0, "totalUniqueHits": 0}
    target_set = set(str(h).lower() for h in target_kmer_hashes) if isinstance(target_kmer_hashes, list) else set()
    norm_frags = [normalize_nucleotide(f) for f in fragments]
    indiv_set = set()
    for f in norm_frags:
        for h in extract_canonical_kmer_hashes(f, k):
            if h in target_set:
                indiv_set.add(h)
    stitch_set = set()
    for i in range(len(norm_frags)):
        a = norm_frags[i]
        a_rc = reverse_complement(a)
        for j in range(i + 1, len(norm_frags)):
            b = norm_frags[j]
            b_rc = reverse_complement(b)
            for left in (a, a_rc):
                left_tail = left[max(0, len(left) - (k - 1)) :]
                for right in (b, b_rc):
                    right_head = right[: min(len(right), k - 1)]
                    seam = left_tail + right_head
                    if len(seam) < k:
                        continue
                    for h in extract_canonical_kmer_hashes(seam, k):
                        if h in target_set and h not in indiv_set:
                            stitch_set.add(h)
    total_set = indiv_set | stitch_set
    return {
        "individualHits": len(indiv_set),
        "junctionStitchHits": len(stitch_set),
        "totalUniqueHits": len(total_set),
    }


def check_synonymous_recoding(dna_a: Any, dna_b: Any) -> Dict[str, Any]:
    a = normalize_nucleotide(dna_a)
    b = normalize_nucleotide(dna_b)
    if len(a) != len(b) or len(a) < 15 or len(a) % 3 != 0:
        return {"valid": False, "ntDiffs": 0, "aaMatch": False, "aminoAcidLength": 0}
    nt_diffs = sum(1 for i in range(len(a)) if a[i] != b[i])
    aa_a = translate_frame(a, 0)
    aa_b = translate_frame(b, 0)
    aa_match = len(aa_a) > 0 and aa_a == aa_b
    return {
        "valid": nt_diffs > 0 and aa_match,
        "ntDiffs": nt_diffs,
        "aaMatch": aa_match,
        "aminoAcidLength": len(aa_a),
    }


def parse_strict_non_negative_int(val: Any) -> Optional[int]:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        if val < 0 or val > _MAX_JS_SAFE_INT:
            return None
        return val
    if isinstance(val, str):
        if not _NONNEG_INT_RE.match(val):
            return None
        return int(val)
    return None


def parse_strict_signed_micro_int(val: Any) -> Optional[int]:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        if abs(val) > _MAX_JS_SAFE_INT:
            return None
        return val
    if isinstance(val, str):
        if not _SIGNED_INT_RE.match(val):
            return None
        return int(val)
    return None
