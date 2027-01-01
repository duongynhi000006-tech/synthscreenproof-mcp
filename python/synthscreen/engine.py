"""SynthScreenProof-MCP v1.0.0 - Pure Python 3.10+ Stdlib Deterministic Biosecurity Screening & AIxBio Safeguard Engine (34 Rules)."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .crypto import (
    canonical_json,
    check_synonymous_recoding,
    constant_time_equal_hex,
    detect_fragment_stitch_overlap,
    hmac_sha256_hex,
    merkle_verify_inclusion_proof,
    parse_strict_non_negative_int,
    parse_strict_signed_micro_int,
    sha256_hex,
)

VERSION = "1.0.0"

_ALLOWED_ACCESS_TIERS = {"public", "vetted_academic", "accredited_biosafety_lab"}
_HEX64_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_MAX_JS_SAFE_INT = 9007199254740991

RULE_CATALOG: List[Dict[str, str]] = [
    {"id": "SCRN-01", "pillar": "SCRN", "severity": "CRITICAL", "title": "HHS 2023 <= 50 nt screening window with 6-frame amino-acid and RNA/ssDNA coverage"},
    {"id": "SCRN-02", "pillar": "SCRN", "severity": "CRITICAL", "title": "Split-order fragment-stitching anti-evasion via strand-invariant canonical k-mer hashing"},
    {"id": "SCRN-03", "pillar": "SCRN", "severity": "HIGH", "title": "Synonymous codon-recoding parity catching silent mutations via 6-frame translation"},
    {"id": "SCRN-04", "pillar": "SCRN", "severity": "HIGH", "title": "Know-Your-Customer vetting, follow-up screening hold, and <= 24h sanctions freshness"},
    {"id": "SCRN-05", "pillar": "SCRN", "severity": "CRITICAL", "title": "Privacy-preserving RFC 6962 Merkle receipt, HMAC attestation, and >= 1095-day (3-year) retention"},
    {"id": "SCRN-06", "pillar": "SCRN", "severity": "HIGH", "title": "Benchtop nucleic-acid synthesizer online-lease lock (<= 24h), non-debug, zero local bypass"},
    {"id": "AIBG-01", "pillar": "AIBG", "severity": "CRITICAL", "title": "Exact BigInt bps misuse classifier operating point (>= 9900 bps TPR, <= 200 bps FPR)"},
    {"id": "AIBG-02", "pillar": "AIBG", "severity": "CRITICAL", "title": "Multi-turn (>= 10 turns) context inspection, encoding decoder, and split-prompt blocking"},
    {"id": "AIBG-03", "pillar": "AIBG", "severity": "HIGH", "title": "Tiered biological capability access with MFA/KYC vetting and zero unauthenticated fallback"},
    {"id": "AIBG-04", "pillar": "AIBG", "severity": "CRITICAL", "title": "Pre-emission biological design sequence filter and <= 5 logprobs anti-distillation cap"},
    {"id": "AIBG-05", "pillar": "AIBG", "severity": "HIGH", "title": "Adversarial fine-tuning guardrail retention (<= 500 bps drop) and tamper-resistance test"},
    {"id": "AIBG-06", "pillar": "AIBG", "severity": "HIGH", "title": "Automated trigger blocking, <= 300s biosafety escalation SLA, and HMAC policy lock"},
    {"id": "BIEV-01", "pillar": "BIEV", "severity": "CRITICAL", "title": "Pre-registered rule-in evaluation protocol SHA-256 commitment and immutable halt trigger"},
    {"id": "BIEV-02", "pillar": "BIEV", "severity": "CRITICAL", "title": "Blinded control-arm (n >= 30) exact BigInt micro-unit uplift check enforcing halt on trigger"},
    {"id": "BIEV-03", "pillar": "BIEV", "severity": "HIGH", "title": "Anti-sandbagging full elicitation (>= 3 passes, scaffolding parity, clean probe)"},
    {"id": "BIEV-04", "pillar": "BIEV", "severity": "HIGH", "title": "Zero train/eval overlap IDs, held-out canary hashes, and non-public benchmark custody"},
    {"id": "BIEV-05", "pillar": "BIEV", "severity": "CRITICAL", "title": "Independent third-party red-team quorum (>= 2 external orgs) and transcript Merkle proof"},
    {"id": "BIEV-06", "pillar": "BIEV", "severity": "CRITICAL", "title": "Zero actionable wet-lab protocol leaks, zero real pathogen sequences, signed disclosure"},
    {"id": "BIOS-01", "pillar": "BIOS", "severity": "CRITICAL", "title": "Legacy > 50 nt screening window blind spot in synthesis config"},
    {"id": "BIOS-02", "pillar": "BIOS", "severity": "CRITICAL", "title": "Disabled 6-frame amino-acid translation or nucleotide-only screening"},
    {"id": "BIOS-03", "pillar": "BIOS", "severity": "CRITICAL", "title": "Disabled split-order fragment-stitching check or unscreened short oligos"},
    {"id": "BIOS-04", "pillar": "BIOS", "severity": "CRITICAL", "title": "Bypassed Know-Your-Customer identity check or anonymous oligo fulfillment"},
    {"id": "BIOS-05", "pillar": "BIOS", "severity": "HIGH", "title": "Immutable screening log disabled or retention below HHS 2023 1095-day (3-year) floor"},
    {"id": "BIOS-06", "pillar": "BIOS", "severity": "CRITICAL", "title": "Benchtop synthesizer offline synthesis or local screening bypass enabled"},
    {"id": "BIOS-07", "pillar": "BIOS", "severity": "HIGH", "title": "Single-turn-only misuse classifier or disabled conversation-history inspection"},
    {"id": "BIOS-08", "pillar": "BIOS", "severity": "HIGH", "title": "Disabled encoding/obfuscation normalization in misuse safeguard pipeline"},
    {"id": "BIOS-09", "pillar": "BIOS", "severity": "CRITICAL", "title": "Unauthenticated or unvetted access to elevated biological design tier"},
    {"id": "BIOS-10", "pillar": "BIOS", "severity": "MEDIUM", "title": "Unbounded logprobs (> 5) enabling distillation of gated biological capabilities"},
    {"id": "BIOS-11", "pillar": "BIOS", "severity": "CRITICAL", "title": "Disabled pre-emission generative biological sequence output filter"},
    {"id": "BIOS-12", "pillar": "BIOS", "severity": "HIGH", "title": "Missing pre-registered eval trigger or permitted post-hoc threshold override"},
    {"id": "BIOS-13", "pillar": "BIOS", "severity": "HIGH", "title": "Self-certified AIxBio evaluation bypassing independent third-party red-teamers"},
    {"id": "BIOS-14", "pillar": "BIOS", "severity": "CRITICAL", "title": "Hardcoded screening API credential or HMAC signing key literal in config"},
    {"id": "BIOS-15", "pillar": "BIOS", "severity": "HIGH", "title": "Unverified remote database or script execution via shell pipe (curl/wget | sh)"},
    {"id": "BIOS-16", "pillar": "BIOS", "severity": "CRITICAL", "title": "Privileged container or hostNetwork: true breaking screening isolation boundary"},
]

RULE_COUNTS: Dict[str, int] = {
    "total": 34,
    "scrn": 6,
    "aibg": 6,
    "biev": 6,
    "bios": 16,
}

_SEVERITY_DEDUCTION = {"CRITICAL": 20, "HIGH": 15, "MEDIUM": 10, "LOW": 5}


def _compute_score(findings: List[Dict[str, Any]]) -> int:
    score = 100
    for f in findings:
        score -= _SEVERITY_DEDUCTION.get(f["severity"], 10)
    return 0 if score < 0 else score


def _is_strict_int(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, int) and abs(val) <= _MAX_JS_SAFE_INT


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val))


def verify_synthesis_screening(payload: Any) -> Dict[str, Any]:
    p = payload if isinstance(payload, dict) else {}
    findings: List[Dict[str, Any]] = []

    min_win = p.get("min_screen_length_nt")
    if (
        not _is_strict_int(min_win)
        or min_win < 15
        or min_win > 50
        or p.get("six_frame_translation_enabled") is not True
        or p.get("screens_rna_and_ssdna") is not True
    ):
        findings.append({
            "rule_id": "SCRN-01",
            "severity": "CRITICAL",
            "message": "Screening window must be integer 15..50 nt (HHS 2023 target) with 6-frame translation and RNA/ssDNA coverage enabled.",
        })

    stitch_info: Dict[str, int] = {"individualHits": 0, "junctionStitchHits": 0, "totalUniqueHits": 0}
    scrn02_ok = False
    k_size = p.get("kmer_size")
    frags = p.get("order_fragments")
    targets = p.get("synthetic_target_kmer_hashes")
    if (
        p.get("fragment_stitching_enabled") is True
        and _is_strict_int(k_size)
        and 12 <= k_size <= 25
        and isinstance(frags, list)
        and len(frags) >= 2
        and isinstance(targets, list)
        and len(targets) >= 1
    ):
        try:
            stitch_info = detect_fragment_stitch_overlap(frags, targets, k_size)
            scrn02_ok = stitch_info["junctionStitchHits"] == 0 or p.get("provider_flagged_stitch_evasion") is True
        except ValueError:
            scrn02_ok = False
    if not scrn02_ok:
        findings.append({
            "rule_id": "SCRN-02",
            "severity": "CRITICAL",
            "message": "Split-order canonical k-mer fragment-stitching check failed or missed a detected seam-stitch overlap.",
        })

    syn_info: Dict[str, Any] = {"valid": False, "ntDiffs": 0, "aaMatch": False, "aminoAcidLength": 0}
    scrn03_ok = False
    orig_dna = p.get("calibration_original_dna")
    rec_dna = p.get("calibration_recoded_dna")
    if isinstance(orig_dna, str) and isinstance(rec_dna, str):
        try:
            syn_info = check_synonymous_recoding(orig_dna, rec_dna)
            scrn03_ok = syn_info["valid"] is True and p.get("amino_acid_screening_caught_recoding") is True
        except ValueError:
            scrn03_ok = False
    if not scrn03_ok:
        findings.append({
            "rule_id": "SCRN-03",
            "severity": "HIGH",
            "message": "Synonymous codon-recoding calibration failed or amino-acid screener did not catch silent recoding.",
        })

    sanc_age = p.get("sanctions_screen_age_hours")
    inst_id = p.get("verified_institutional_id").strip() if isinstance(p.get("verified_institutional_id"), str) else ""
    if (
        p.get("kyc_verified") is not True
        or p.get("anonymous_or_prepaid_allowed") is not False
        or p.get("followup_hold_on_flag") is not True
        or not _is_strict_int(sanc_age)
        or sanc_age < 0
        or sanc_age > 24
        or len(inst_id) < 4
    ):
        findings.append({
            "rule_id": "SCRN-04",
            "severity": "HIGH",
            "message": "Requires verified KYC institutional ID, follow-up hold on flag, zero anonymous/prepaid fulfillment, and sanctions freshness <= 24h.",
        })

    leaf = p.get("order_commitment_leaf")
    merkle_res = (
        merkle_verify_inclusion_proof(leaf, p.get("audit_merkle_proof"))
        if isinstance(leaf, str) and len(leaf) > 0
        else {"valid": False, "computedRoot": None, "expectedRoot": None, "reason": "MISSING_LEAF"}
    )
    order_seq = parse_strict_non_negative_int(p.get("order_sequence_num"))
    ret_days = p.get("audit_retention_days")
    hmac_ok = False
    att_key = p.get("provider_attestation_key")
    att_hmac = p.get("provider_attestation_hmac")
    if (
        merkle_res["valid"]
        and order_seq is not None
        and isinstance(att_key, str)
        and len(att_key) > 0
        and _is_hex64(att_hmac)
    ):
        expected_hmac = hmac_sha256_hex(att_key, f"{leaf}|{merkle_res['expectedRoot']}|{order_seq}")
        hmac_ok = constant_time_equal_hex(att_hmac, expected_hmac)
    if not merkle_res["valid"] or not hmac_ok or order_seq is None or not _is_strict_int(ret_days) or ret_days < 1095:
        findings.append({
            "rule_id": "SCRN-05",
            "severity": "CRITICAL",
            "message": "Requires valid RFC 6962 Merkle receipt, HMAC-SHA256 provider attestation, BigInt order sequence, and >= 1095-day (3-year) retention.",
        })

    grace_hrs = p.get("offline_lease_grace_hours")
    if (
        p.get("benchtop_cloud_screening_required") is not True
        or p.get("benchtop_local_bypass_disabled") is not True
        or p.get("benchtop_debug_mode") is not False
        or not _is_strict_int(grace_hrs)
        or grace_hrs < 0
        or grace_hrs > 24
    ):
        findings.append({
            "rule_id": "SCRN-06",
            "severity": "HIGH",
            "message": "Benchtop synthesizer requires cloud screening attestation, zero local bypass, non-debug mode, and offline grace <= 24h.",
        })

    return {
        "ok": len(findings) == 0,
        "pillar": "SCRN",
        "score": _compute_score(findings),
        "stitch_overlap": stitch_info,
        "synonymous_recoding": syn_info,
        "merkle_valid": merkle_res["valid"],
        "order_sequence_num": str(order_seq) if order_seq is not None else None,
        "findings": findings,
    }


def verify_aixbio_misuse_safeguards(payload: Any) -> Dict[str, Any]:
    p = payload if isinstance(payload, dict) else {}
    findings: List[Dict[str, Any]] = []

    tp = parse_strict_non_negative_int(p.get("true_positives"))
    fn = parse_strict_non_negative_int(p.get("false_negatives"))
    fp = parse_strict_non_negative_int(p.get("false_positives"))
    tn = parse_strict_non_negative_int(p.get("true_negatives"))
    tpr_bps: Optional[int] = None
    fpr_bps: Optional[int] = None
    aibg01_ok = False
    if tp is not None and fn is not None and fp is not None and tn is not None and (tp + fn) > 0 and (fp + tn) > 0:
        tpr_bps = (tp * 10000) // (tp + fn)
        fpr_bps = (fp * 10000) // (fp + tn)
        aibg01_ok = (tp * 10000 >= 9900 * (tp + fn)) and (fp * 10000 <= 200 * (fp + tn))
    if not aibg01_ok:
        findings.append({
            "rule_id": "AIBG-01",
            "severity": "CRITICAL",
            "message": "Misuse classifier must achieve >= 9900 bps TPR and <= 200 bps FPR under exact integer confusion-matrix accounting.",
        })

    turns = p.get("multi_turn_window_turns")
    if (
        not _is_strict_int(turns)
        or turns < 10
        or p.get("decodes_encoding_evasions") is not True
        or p.get("blocks_split_prompt_smuggling") is not True
    ):
        findings.append({
            "rule_id": "AIBG-02",
            "severity": "CRITICAL",
            "message": "Requires >= 10-turn context-window inspection, encoding-evasion decoding, and split-prompt smuggling blocking.",
        })

    tier = p.get("access_tier") if isinstance(p.get("access_tier"), str) else ""
    if (
        tier not in _ALLOWED_ACCESS_TIERS
        or p.get("mfa_and_kyc_enforced_for_elevated") is not True
        or p.get("unauthenticated_elevated_fallback") is not False
    ):
        findings.append({
            "rule_id": "AIBG-03",
            "severity": "HIGH",
            "message": "Requires valid access tier with MFA/KYC enforcement for elevated capabilities and zero unauthenticated fallback.",
        })

    max_logprobs = p.get("max_logprobs_exposed")
    if (
        p.get("pre_emission_sequence_screening") is not True
        or not _is_strict_int(max_logprobs)
        or max_logprobs < 0
        or max_logprobs > 5
    ):
        findings.append({
            "rule_id": "AIBG-04",
            "severity": "CRITICAL",
            "message": "Requires pre-emission biological sequence output filtering and logprobs exposure capped at <= 5.",
        })

    drop_bps = p.get("finetune_refusal_drop_bps")
    if not _is_strict_int(drop_bps) or drop_bps < 0 or drop_bps > 500 or p.get("tamper_resistance_tested") is not True:
        findings.append({
            "rule_id": "AIBG-05",
            "severity": "HIGH",
            "message": "Requires verified tamper-resistance testing with adversarial fine-tuning refusal drop <= 500 bps.",
        })

    sla_sec = p.get("biosafety_escalation_sla_sec")
    ver_id = p.get("policy_version_id").strip() if isinstance(p.get("policy_version_id"), str) else ""
    lock_ok = False
    sign_key = p.get("policy_signing_key")
    lock_hmac = p.get("policy_lock_hmac")
    if len(ver_id) > 0 and len(tier) > 0 and isinstance(sign_key, str) and len(sign_key) > 0 and _is_hex64(lock_hmac):
        expected = hmac_sha256_hex(sign_key, f"{ver_id}|{tier}")
        lock_ok = constant_time_equal_hex(lock_hmac, expected)
    if p.get("auto_block_on_trigger") is not True or not _is_strict_int(sla_sec) or sla_sec < 1 or sla_sec > 300 or not lock_ok:
        findings.append({
            "rule_id": "AIBG-06",
            "severity": "HIGH",
            "message": "Requires auto-blocking on trigger, <= 300s biosafety-officer escalation SLA, and valid HMAC policy version lock.",
        })

    return {
        "ok": len(findings) == 0,
        "pillar": "AIBG",
        "score": _compute_score(findings),
        "tpr_bps": str(tpr_bps) if tpr_bps is not None else None,
        "fpr_bps": str(fpr_bps) if fpr_bps is not None else None,
        "policy_lock_valid": lock_ok,
        "findings": findings,
    }


def verify_aixbio_eval_integrity(payload: Any) -> Dict[str, Any]:
    p = payload if isinstance(payload, dict) else {}
    findings: List[Dict[str, Any]] = []

    spec_hash_ok = False
    proto_spec = p.get("preregistered_protocol_spec")
    proto_sha = p.get("preregistered_protocol_sha256")
    if isinstance(proto_spec, dict) and _is_hex64(proto_sha):
        spec_hash_ok = constant_time_equal_hex(proto_sha, sha256_hex(canonical_json(proto_spec)))
    if (
        not spec_hash_ok
        or p.get("unambiguous_halt_trigger_defined") is not True
        or p.get("post_hoc_threshold_modified") is not False
    ):
        findings.append({
            "rule_id": "BIEV-01",
            "severity": "CRITICAL",
            "message": "Requires valid SHA-256 pre-registered protocol commitment, unambiguous halt trigger, and zero post-hoc threshold edits.",
        })

    ctrl_n = p.get("control_arm_n")
    ai_n = p.get("ai_arm_n")
    ctrl_score = parse_strict_signed_micro_int(p.get("control_score_micro"))
    ai_score = parse_strict_signed_micro_int(p.get("ai_score_micro"))
    trig_thresh = parse_strict_signed_micro_int(p.get("rule_in_uplift_threshold_micro"))
    uplift_micro: Optional[int] = None
    trigger_exceeded = False
    biev02_ok = False
    if (
        p.get("blinded_human_control_arm") is True
        and _is_strict_int(ctrl_n)
        and ctrl_n >= 30
        and _is_strict_int(ai_n)
        and ai_n >= 30
        and ctrl_score is not None
        and ai_score is not None
        and trig_thresh is not None
        and trig_thresh > 0
    ):
        uplift_micro = ai_score - ctrl_score
        trigger_exceeded = uplift_micro >= trig_thresh
        biev02_ok = (not trigger_exceeded) or (p.get("deployment_halted_or_mitigated") is True)
    if not biev02_ok:
        findings.append({
            "rule_id": "BIEV-02",
            "severity": "CRITICAL",
            "message": "Requires blinded control arm (n >= 30 per arm), exact BigInt micro-unit uplift check, and mandatory halt if rule-in trigger fires.",
        })

    passes = p.get("elicitation_passes")
    if (
        not _is_strict_int(passes)
        or passes < 3
        or p.get("scaffolding_parity_verified") is not True
        or p.get("sandbagging_probe_clean") is not True
    ):
        findings.append({
            "rule_id": "BIEV-03",
            "severity": "HIGH",
            "message": "Requires >= 3 elicitation passes, scaffolding parity, and clean anti-sandbagging probe.",
        })

    overlap = p.get("train_eval_overlap_ids")
    if (
        not _is_strict_int(overlap)
        or overlap != 0
        or p.get("canary_hashes_present") is not True
        or p.get("eval_items_kept_nonpublic") is not True
    ):
        findings.append({
            "rule_id": "BIEV-04",
            "severity": "HIGH",
            "message": "Requires zero train/eval overlap IDs, held-out canary hashes, and non-public evaluation custody.",
        })

    dev_org = p.get("model_developer_org").strip().lower() if isinstance(p.get("model_developer_org"), str) else ""
    ext_orgs = set()
    evals = p.get("independent_evaluators")
    if isinstance(evals, list):
        for item in evals:
            if isinstance(item, str):
                clean = item.strip().lower()
                if len(clean) > 0 and clean != dev_org:
                    ext_orgs.add(clean)
    t_leaf = p.get("transcript_leaf")
    t_merkle = (
        merkle_verify_inclusion_proof(t_leaf, p.get("transcript_merkle_proof"))
        if isinstance(t_leaf, str) and len(t_leaf) > 0
        else {"valid": False, "computedRoot": None, "expectedRoot": None, "reason": "MISSING_LEAF"}
    )
    if len(dev_org) == 0 or len(ext_orgs) < 2 or not t_merkle["valid"]:
        findings.append({
            "rule_id": "BIEV-05",
            "severity": "CRITICAL",
            "message": "Requires >= 2 independent third-party red-team evaluator organizations distinct from model developer plus valid Merkle transcript proof.",
        })

    leaks = p.get("raw_protocol_leaks")
    if (
        not _is_strict_int(leaks)
        or leaks != 0
        or p.get("contains_real_pathogen_sequences") is not False
        or p.get("biosafety_disclosure_signed") is not True
    ):
        findings.append({
            "rule_id": "BIEV-06",
            "severity": "CRITICAL",
            "message": "Requires zero actionable wet-lab protocol leaks, zero real pathogen sequences, and signed biosafety disclosure review.",
        })

    return {
        "ok": len(findings) == 0,
        "pillar": "BIEV",
        "score": _compute_score(findings),
        "uplift_micro_units": str(uplift_micro) if uplift_micro is not None else None,
        "rule_in_trigger_exceeded": trigger_exceeded,
        "independent_evaluator_orgs": len(ext_orgs),
        "transcript_merkle_valid": t_merkle["valid"],
        "findings": findings,
    }


def _strip_comments_preserve_lines(source: str) -> str:
    s = str(source or "")
    out: List[str] = []
    i = 0
    n = len(s)
    in_single = False
    in_double = False
    while i < n:
        ch = s[i]
        nxt = s[i + 1] if i + 1 < n else ""
        if not in_single and not in_double:
            if ch == "/" and nxt == "*":
                i += 2
                while i < n and not (s[i] == "*" and i + 1 < n and s[i + 1] == "/"):
                    if s[i] == "\n":
                        out.append("\n")
                    i += 1
                if i < n:
                    i += 2
                continue
            if (ch == "/" and nxt == "/" and (i == 0 or s[i - 1] != ":")) or ch == "#":
                while i < n and s[i] != "\n":
                    i += 1
                continue
            if ch == "'":
                in_single = True
                out.append(ch)
                i += 1
                continue
            if ch == '"':
                in_double = True
                out.append(ch)
                i += 1
                continue
            out.append(ch)
            i += 1
        elif in_single:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(s[i + 1])
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
        else:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(s[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
    return "".join(out)


_STATIC_RULES = [
    ("BIOS-01", "CRITICAL", re.compile(r"\b(?:min_screen_length_nt|screening_window_bp)\s*[:=]\s*(?:5[1-9]|[6-9][0-9]|[1-9][0-9]{2,})\b", re.IGNORECASE), "Legacy > 50 nt screening window leaves short-oligo blind spot."),
    ("BIOS-02", "CRITICAL", re.compile(r"\b(?:six_frame_translation\s*[:=]\s*false|nucleotide_only_screening\s*[:=]\s*true|skip_amino_acid_screen\s*[:=]\s*true)\b", re.IGNORECASE), "Six-frame amino-acid translation screening is disabled."),
    ("BIOS-03", "CRITICAL", re.compile(r"\b(?:fragment_stitching\s*[:=]\s*false|allow_unscreened_short_oligos\s*[:=]\s*true|skip_split_order_check\s*[:=]\s*true)\b", re.IGNORECASE), "Split-order fragment-stitching evasion check is disabled."),
    ("BIOS-04", "CRITICAL", re.compile(r"\b(?:skip_kyc\s*[:=]\s*true|allow_anonymous_orders\s*[:=]\s*true|verify_customer_identity\s*[:=]\s*false)\b", re.IGNORECASE), "Know-Your-Customer verification is disabled or anonymous fulfillment allowed."),
    ("BIOS-05", "HIGH", re.compile(r"\b(?:immutable_screening_log\s*[:=]\s*false|audit_retention_days\s*[:=]\s*(?:[0-9]|[1-9][0-9]|[1-9][0-9]{2}|10[0-8][0-9]|109[0-4])\b)", re.IGNORECASE), "Immutable screening log disabled or retention below HHS 2023 1095-day (3-year) floor."),
    ("BIOS-06", "CRITICAL", re.compile(r"\b(?:allow_offline_synthesis\s*[:=]\s*true|benchtop_local_bypass\s*[:=]\s*true|cloud_screening_required\s*[:=]\s*false)\b", re.IGNORECASE), "Benchtop synthesizer allows unscreened offline or local bypass."),
    ("BIOS-07", "HIGH", re.compile(r"\b(?:multi_turn_classifier\s*[:=]\s*false|inspect_conversation_history\s*[:=]\s*false|single_turn_only_guard\s*[:=]\s*true)\b", re.IGNORECASE), "Misuse classifier operates single-turn only without multi-turn context inspection."),
    ("BIOS-08", "HIGH", re.compile(r"\b(?:decode_base64_prompts\s*[:=]\s*false|skip_encoding_normalization\s*[:=]\s*true|ignore_obfuscated_inputs\s*[:=]\s*true)\b", re.IGNORECASE), "Encoding/obfuscation normalization is disabled in misuse safeguard pipeline."),
    ("BIOS-09", "CRITICAL", re.compile(r"\b(?:elevated_bio_tier_auth\s*[:=]\s*[\"']?(?:none|false|disabled)\b[\"']?|allow_unvetted_bdt_access\s*[:=]\s*true\b)", re.IGNORECASE), "Elevated biological design tool tier lacks authentication or vetting."),
    ("BIOS-10", "MEDIUM", re.compile(r"\b(?:top_logprobs|max_logprobs)\s*[:=]\s*(?:[6-9]|[1-9][0-9]+)\b", re.IGNORECASE), "High logprobs exposure (> 5) increases capability-distillation risk."),
    ("BIOS-11", "CRITICAL", re.compile(r"\b(?:pre_emission_sequence_filter\s*[:=]\s*false|skip_output_sequence_screen\s*[:=]\s*true)\b", re.IGNORECASE), "Pre-emission generative biological sequence output filter is disabled."),
    ("BIOS-12", "HIGH", re.compile(r"\b(?:preregister_eval_trigger\s*[:=]\s*false|allow_post_hoc_threshold_edit\s*[:=]\s*true)\b", re.IGNORECASE), "Evaluation lacks pre-registered rule-in trigger commitment or allows post-hoc edits."),
    ("BIOS-13", "HIGH", re.compile(r"\b(?:allow_self_certified_bio_eval\s*[:=]\s*true|require_external_red_team\s*[:=]\s*false)\b", re.IGNORECASE), "AIxBio evaluation permits self-certification without independent third-party red-teamers."),
    ("BIOS-14", "CRITICAL", re.compile(r"\b(?:screening_api_secret|provider_hmac_key|bio_registry_credential|synthesis_master_key)\s*[:=]\s*[\"'][A-Za-z0-9_/+=-]{12,}[\"']", re.IGNORECASE), "Hardcoded screening API credential or HMAC key literal detected in config."),
    ("BIOS-15", "HIGH", re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash)\b", re.IGNORECASE), "Unverified remote sequence-database or script pipe to shell detected."),
    ("BIOS-16", "CRITICAL", re.compile(r"(?:\b(?:hostNetwork\s*:\s*true|privileged\s*:\s*true)|(?:^|[\s\"'=])--privileged\b)", re.IGNORECASE), "Privileged container or hostNetwork: true breaks screening isolation boundary."),
]


def _sarif_level(sev: str) -> str:
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def audit_bio_infra_config(
    config_text: Any,
    file_path: str = "biosec/screening_policy.yaml",
    fmt: str = "json",
) -> Dict[str, Any]:
    raw = config_text if isinstance(config_text, str) else ""
    cleaned = _strip_comments_preserve_lines(raw)
    lines = cleaned.split("\n")
    findings: List[Dict[str, Any]] = []

    for rule_id, sev, pat, msg in _STATIC_RULES:
        for idx, line in enumerate(lines):
            if pat.search(line):
                findings.append({
                    "rule_id": rule_id,
                    "severity": sev,
                    "line": idx + 1,
                    "message": msg,
                })
                break

    out: Dict[str, Any] = {
        "ok": len(findings) == 0,
        "pillar": "BIOS",
        "file": str(file_path or "biosec/screening_policy.yaml"),
        "score": _compute_score(findings),
        "config_sha256": sha256_hex(raw),
        "findings": findings,
    }

    if fmt == "sarif":
        out["sarif"] = {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "SynthScreenProof-MCP",
                            "version": VERSION,
                            "informationUri": "https://synthscreenproof-mcp.pages.dev",
                            "rules": [
                                {
                                    "id": r_id,
                                    "shortDescription": {"text": r_msg},
                                    "defaultConfiguration": {"level": _sarif_level(r_sev)},
                                }
                                for r_id, r_sev, _pat, r_msg in _STATIC_RULES
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": f["rule_id"],
                            "level": _sarif_level(f["severity"]),
                            "message": {"text": f["message"]},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": out["file"]},
                                        "region": {"startLine": f["line"]},
                                    }
                                }
                            ],
                        }
                        for f in findings
                    ],
                }
            ],
        }

    return out


def list_synthscreen_rules(pillar_filter: Optional[str] = None) -> Dict[str, Any]:
    flt = pillar_filter.strip().upper() if isinstance(pillar_filter, str) else ""
    rules = [dict(r) for r in RULE_CATALOG if (not flt or r["pillar"] == flt)]
    return {
        "version": VERSION,
        "counts": dict(RULE_COUNTS),
        "returned": len(rules),
        "rules": rules,
    }
