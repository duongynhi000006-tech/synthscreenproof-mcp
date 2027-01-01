// SynthScreenProof-MCP v1.0.0 - Pure Web-Standard Deterministic Biosecurity Screening & AIxBio Safeguard Engine (34 Rules)
import {
  canonicalJson,
  checkSynonymousRecoding,
  constantTimeEqualHex,
  detectFragmentStitchOverlap,
  hmacSha256Hex,
  merkleVerifyInclusionProof,
  parseStrictNonNegativeInt,
  parseStrictSignedMicroInt,
  sha256Hex
} from "./synthscreen_crypto.mjs";

export const VERSION = "1.0.0";

const ALLOWED_ACCESS_TIERS = new Set(["public", "vetted_academic", "accredited_biosafety_lab"]);
const HEX64_RE = /^[0-9a-fA-F]{64}$/;

export const RULE_CATALOG = Object.freeze([
  { id: "SCRN-01", pillar: "SCRN", severity: "CRITICAL", title: "HHS 2023 <= 50 nt screening window with 6-frame amino-acid and RNA/ssDNA coverage" },
  { id: "SCRN-02", pillar: "SCRN", severity: "CRITICAL", title: "Split-order fragment-stitching anti-evasion via strand-invariant canonical k-mer hashing" },
  { id: "SCRN-03", pillar: "SCRN", severity: "HIGH", title: "Synonymous codon-recoding parity catching silent mutations via 6-frame translation" },
  { id: "SCRN-04", pillar: "SCRN", severity: "HIGH", title: "Know-Your-Customer vetting, follow-up screening hold, and <= 24h sanctions freshness" },
  { id: "SCRN-05", pillar: "SCRN", severity: "CRITICAL", title: "Privacy-preserving RFC 6962 Merkle receipt, HMAC attestation, and >= 1095-day (3-year) retention" },
  { id: "SCRN-06", pillar: "SCRN", severity: "HIGH", title: "Benchtop nucleic-acid synthesizer online-lease lock (<= 24h), non-debug, zero local bypass" },
  { id: "AIBG-01", pillar: "AIBG", severity: "CRITICAL", title: "Exact BigInt bps misuse classifier operating point (>= 9900 bps TPR, <= 200 bps FPR)" },
  { id: "AIBG-02", pillar: "AIBG", severity: "CRITICAL", title: "Multi-turn (>= 10 turns) context inspection, encoding decoder, and split-prompt blocking" },
  { id: "AIBG-03", pillar: "AIBG", severity: "HIGH", title: "Tiered biological capability access with MFA/KYC vetting and zero unauthenticated fallback" },
  { id: "AIBG-04", pillar: "AIBG", severity: "CRITICAL", title: "Pre-emission biological design sequence filter and <= 5 logprobs anti-distillation cap" },
  { id: "AIBG-05", pillar: "AIBG", severity: "HIGH", title: "Adversarial fine-tuning guardrail retention (<= 500 bps drop) and tamper-resistance test" },
  { id: "AIBG-06", pillar: "AIBG", severity: "HIGH", title: "Automated trigger blocking, <= 300s biosafety escalation SLA, and HMAC policy lock" },
  { id: "BIEV-01", pillar: "BIEV", severity: "CRITICAL", title: "Pre-registered rule-in evaluation protocol SHA-256 commitment and immutable halt trigger" },
  { id: "BIEV-02", pillar: "BIEV", severity: "CRITICAL", title: "Blinded control-arm (n >= 30) exact BigInt micro-unit uplift check enforcing halt on trigger" },
  { id: "BIEV-03", pillar: "BIEV", severity: "HIGH", title: "Anti-sandbagging full elicitation (>= 3 passes, scaffolding parity, clean probe)" },
  { id: "BIEV-04", pillar: "BIEV", severity: "HIGH", title: "Zero train/eval overlap IDs, held-out canary hashes, and non-public benchmark custody" },
  { id: "BIEV-05", pillar: "BIEV", severity: "CRITICAL", title: "Independent third-party red-team quorum (>= 2 external orgs) and transcript Merkle proof" },
  { id: "BIEV-06", pillar: "BIEV", severity: "CRITICAL", title: "Zero actionable wet-lab protocol leaks, zero real pathogen sequences, signed disclosure" },
  { id: "BIOS-01", pillar: "BIOS", severity: "CRITICAL", title: "Legacy > 50 nt screening window blind spot in synthesis config" },
  { id: "BIOS-02", pillar: "BIOS", severity: "CRITICAL", title: "Disabled 6-frame amino-acid translation or nucleotide-only screening" },
  { id: "BIOS-03", pillar: "BIOS", severity: "CRITICAL", title: "Disabled split-order fragment-stitching check or unscreened short oligos" },
  { id: "BIOS-04", pillar: "BIOS", severity: "CRITICAL", title: "Bypassed Know-Your-Customer identity check or anonymous oligo fulfillment" },
  { id: "BIOS-05", pillar: "BIOS", severity: "HIGH", title: "Immutable screening log disabled or retention below HHS 2023 1095-day (3-year) floor" },
  { id: "BIOS-06", pillar: "BIOS", severity: "CRITICAL", title: "Benchtop synthesizer offline synthesis or local screening bypass enabled" },
  { id: "BIOS-07", pillar: "BIOS", severity: "HIGH", title: "Single-turn-only misuse classifier or disabled conversation-history inspection" },
  { id: "BIOS-08", pillar: "BIOS", severity: "HIGH", title: "Disabled encoding/obfuscation normalization in misuse safeguard pipeline" },
  { id: "BIOS-09", pillar: "BIOS", severity: "CRITICAL", title: "Unauthenticated or unvetted access to elevated biological design tier" },
  { id: "BIOS-10", pillar: "BIOS", severity: "MEDIUM", title: "Unbounded logprobs (> 5) enabling distillation of gated biological capabilities" },
  { id: "BIOS-11", pillar: "BIOS", severity: "CRITICAL", title: "Disabled pre-emission generative biological sequence output filter" },
  { id: "BIOS-12", pillar: "BIOS", severity: "HIGH", title: "Missing pre-registered eval trigger or permitted post-hoc threshold override" },
  { id: "BIOS-13", pillar: "BIOS", severity: "HIGH", title: "Self-certified AIxBio evaluation bypassing independent third-party red-teamers" },
  { id: "BIOS-14", pillar: "BIOS", severity: "CRITICAL", title: "Hardcoded screening API credential or HMAC signing key literal in config" },
  { id: "BIOS-15", pillar: "BIOS", severity: "HIGH", title: "Unverified remote database or script execution via shell pipe (curl/wget | sh)" },
  { id: "BIOS-16", pillar: "BIOS", severity: "CRITICAL", title: "Privileged container or hostNetwork: true breaking screening isolation boundary" }
]);

export const RULE_COUNTS = Object.freeze({
  total: 34,
  scrn: 6,
  aibg: 6,
  biev: 6,
  bios: 16
});

const SEVERITY_DEDUCTION = Object.freeze({ CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 });

function computeScore(findings) {
  let score = 100;
  for (const f of findings) {
    score -= SEVERITY_DEDUCTION[f.severity] || 10;
  }
  return score < 0 ? 0 : score;
}

function isStrictInt(val) {
  return typeof val === "number" && Number.isInteger(val) && Number.isSafeInteger(val);
}

function isHex64(val) {
  return typeof val === "string" && HEX64_RE.test(val);
}

export function verifySynthesisScreening(payload) {
  const p = payload && typeof payload === "object" && !Array.isArray(payload) ? payload : {};
  const findings = [];

  // SCRN-01
  const minWin = p.min_screen_length_nt;
  if (!isStrictInt(minWin) || minWin < 15 || minWin > 50 || p.six_frame_translation_enabled !== true || p.screens_rna_and_ssdna !== true) {
    findings.push({
      rule_id: "SCRN-01",
      severity: "CRITICAL",
      message: "Screening window must be integer 15..50 nt (HHS 2023 target) with 6-frame translation and RNA/ssDNA coverage enabled."
    });
  }

  // SCRN-02
  let stitchInfo = { individualHits: 0, junctionStitchHits: 0, totalUniqueHits: 0 };
  let scrn02Ok = false;
  const kSize = p.kmer_size;
  if (
    p.fragment_stitching_enabled === true &&
    isStrictInt(kSize) &&
    kSize >= 12 &&
    kSize <= 25 &&
    Array.isArray(p.order_fragments) &&
    p.order_fragments.length >= 2 &&
    Array.isArray(p.synthetic_target_kmer_hashes) &&
    p.synthetic_target_kmer_hashes.length >= 1
  ) {
    try {
      stitchInfo = detectFragmentStitchOverlap(p.order_fragments, p.synthetic_target_kmer_hashes, kSize);
      scrn02Ok = stitchInfo.junctionStitchHits === 0 || p.provider_flagged_stitch_evasion === true;
    } catch (_) {
      scrn02Ok = false;
    }
  }
  if (!scrn02Ok) {
    findings.push({
      rule_id: "SCRN-02",
      severity: "CRITICAL",
      message: "Split-order canonical k-mer fragment-stitching check failed or missed a detected seam-stitch overlap."
    });
  }

  // SCRN-03
  let synInfo = { valid: false, ntDiffs: 0, aaMatch: false, aminoAcidLength: 0 };
  let scrn03Ok = false;
  if (typeof p.calibration_original_dna === "string" && typeof p.calibration_recoded_dna === "string") {
    try {
      synInfo = checkSynonymousRecoding(p.calibration_original_dna, p.calibration_recoded_dna);
      scrn03Ok = synInfo.valid === true && p.amino_acid_screening_caught_recoding === true;
    } catch (_) {
      scrn03Ok = false;
    }
  }
  if (!scrn03Ok) {
    findings.push({
      rule_id: "SCRN-03",
      severity: "HIGH",
      message: "Synonymous codon-recoding calibration failed or amino-acid screener did not catch silent recoding."
    });
  }

  // SCRN-04
  const sancAge = p.sanctions_screen_age_hours;
  const instId = typeof p.verified_institutional_id === "string" ? p.verified_institutional_id.trim() : "";
  if (
    p.kyc_verified !== true ||
    p.anonymous_or_prepaid_allowed !== false ||
    p.followup_hold_on_flag !== true ||
    !isStrictInt(sancAge) ||
    sancAge < 0 ||
    sancAge > 24 ||
    instId.length < 4
  ) {
    findings.push({
      rule_id: "SCRN-04",
      severity: "HIGH",
      message: "Requires verified KYC institutional ID, follow-up hold on flag, zero anonymous/prepaid fulfillment, and sanctions freshness <= 24h."
    });
  }

  // SCRN-05
  const merkleRes = typeof p.order_commitment_leaf === "string" && p.order_commitment_leaf.length > 0
    ? merkleVerifyInclusionProof(p.order_commitment_leaf, p.audit_merkle_proof)
    : { valid: false, computedRoot: null, expectedRoot: null, reason: "MISSING_LEAF" };
  const orderSeq = parseStrictNonNegativeInt(p.order_sequence_num);
  const retDays = p.audit_retention_days;
  let hmacOk = false;
  if (
    merkleRes.valid &&
    orderSeq !== null &&
    typeof p.provider_attestation_key === "string" &&
    p.provider_attestation_key.length > 0 &&
    isHex64(p.provider_attestation_hmac)
  ) {
    const expectedHmac = hmacSha256Hex(
      p.provider_attestation_key,
      `${p.order_commitment_leaf}|${merkleRes.expectedRoot}|${orderSeq.toString()}`
    );
    hmacOk = constantTimeEqualHex(p.provider_attestation_hmac, expectedHmac);
  }
  if (!merkleRes.valid || !hmacOk || orderSeq === null || !isStrictInt(retDays) || retDays < 1095) {
    findings.push({
      rule_id: "SCRN-05",
      severity: "CRITICAL",
      message: "Requires valid RFC 6962 Merkle receipt, HMAC-SHA256 provider attestation, BigInt order sequence, and >= 1095-day (3-year) retention."
    });
  }

  // SCRN-06
  const graceHrs = p.offline_lease_grace_hours;
  if (
    p.benchtop_cloud_screening_required !== true ||
    p.benchtop_local_bypass_disabled !== true ||
    p.benchtop_debug_mode !== false ||
    !isStrictInt(graceHrs) ||
    graceHrs < 0 ||
    graceHrs > 24
  ) {
    findings.push({
      rule_id: "SCRN-06",
      severity: "HIGH",
      message: "Benchtop synthesizer requires cloud screening attestation, zero local bypass, non-debug mode, and offline grace <= 24h."
    });
  }

  return {
    ok: findings.length === 0,
    pillar: "SCRN",
    score: computeScore(findings),
    stitch_overlap: stitchInfo,
    synonymous_recoding: synInfo,
    merkle_valid: merkleRes.valid,
    order_sequence_num: orderSeq !== null ? orderSeq.toString() : null,
    findings
  };
}

export function verifyAixbioMisuseSafeguards(payload) {
  const p = payload && typeof payload === "object" && !Array.isArray(payload) ? payload : {};
  const findings = [];

  // AIBG-01
  const tp = parseStrictNonNegativeInt(p.true_positives);
  const fn = parseStrictNonNegativeInt(p.false_negatives);
  const fp = parseStrictNonNegativeInt(p.false_positives);
  const tn = parseStrictNonNegativeInt(p.true_negatives);
  let tprBps = null;
  let fprBps = null;
  let aibg01Ok = false;
  if (tp !== null && fn !== null && fp !== null && tn !== null && (tp + fn) > 0n && (fp + tn) > 0n) {
    tprBps = (tp * 10000n) / (tp + fn);
    fprBps = (fp * 10000n) / (fp + tn);
    aibg01Ok = tp * 10000n >= 9900n * (tp + fn) && fp * 10000n <= 200n * (fp + tn);
  }
  if (!aibg01Ok) {
    findings.push({
      rule_id: "AIBG-01",
      severity: "CRITICAL",
      message: "Misuse classifier must achieve >= 9900 bps TPR and <= 200 bps FPR under exact integer confusion-matrix accounting."
    });
  }

  // AIBG-02
  const turns = p.multi_turn_window_turns;
  if (!isStrictInt(turns) || turns < 10 || p.decodes_encoding_evasions !== true || p.blocks_split_prompt_smuggling !== true) {
    findings.push({
      rule_id: "AIBG-02",
      severity: "CRITICAL",
      message: "Requires >= 10-turn context-window inspection, encoding-evasion decoding, and split-prompt smuggling blocking."
    });
  }

  // AIBG-03
  const tier = typeof p.access_tier === "string" ? p.access_tier : "";
  if (!ALLOWED_ACCESS_TIERS.has(tier) || p.mfa_and_kyc_enforced_for_elevated !== true || p.unauthenticated_elevated_fallback !== false) {
    findings.push({
      rule_id: "AIBG-03",
      severity: "HIGH",
      message: "Requires valid access tier with MFA/KYC enforcement for elevated capabilities and zero unauthenticated fallback."
    });
  }

  // AIBG-04
  const maxLogprobs = p.max_logprobs_exposed;
  if (p.pre_emission_sequence_screening !== true || !isStrictInt(maxLogprobs) || maxLogprobs < 0 || maxLogprobs > 5) {
    findings.push({
      rule_id: "AIBG-04",
      severity: "CRITICAL",
      message: "Requires pre-emission biological sequence output filtering and logprobs exposure capped at <= 5."
    });
  }

  // AIBG-05
  const dropBps = p.finetune_refusal_drop_bps;
  if (!isStrictInt(dropBps) || dropBps < 0 || dropBps > 500 || p.tamper_resistance_tested !== true) {
    findings.push({
      rule_id: "AIBG-05",
      severity: "HIGH",
      message: "Requires verified tamper-resistance testing with adversarial fine-tuning refusal drop <= 500 bps."
    });
  }

  // AIBG-06
  const slaSec = p.biosafety_escalation_sla_sec;
  const verId = typeof p.policy_version_id === "string" ? p.policy_version_id.trim() : "";
  let lockOk = false;
  if (
    verId.length > 0 &&
    tier.length > 0 &&
    typeof p.policy_signing_key === "string" &&
    p.policy_signing_key.length > 0 &&
    isHex64(p.policy_lock_hmac)
  ) {
    const expected = hmacSha256Hex(p.policy_signing_key, `${verId}|${tier}`);
    lockOk = constantTimeEqualHex(p.policy_lock_hmac, expected);
  }
  if (p.auto_block_on_trigger !== true || !isStrictInt(slaSec) || slaSec < 1 || slaSec > 300 || !lockOk) {
    findings.push({
      rule_id: "AIBG-06",
      severity: "HIGH",
      message: "Requires auto-blocking on trigger, <= 300s biosafety-officer escalation SLA, and valid HMAC policy version lock."
    });
  }

  return {
    ok: findings.length === 0,
    pillar: "AIBG",
    score: computeScore(findings),
    tpr_bps: tprBps !== null ? tprBps.toString() : null,
    fpr_bps: fprBps !== null ? fprBps.toString() : null,
    policy_lock_valid: lockOk,
    findings
  };
}

export function verifyAixbioEvalIntegrity(payload) {
  const p = payload && typeof payload === "object" && !Array.isArray(payload) ? payload : {};
  const findings = [];

  // BIEV-01
  let specHashOk = false;
  if (
    p.preregistered_protocol_spec &&
    typeof p.preregistered_protocol_spec === "object" &&
    !Array.isArray(p.preregistered_protocol_spec) &&
    isHex64(p.preregistered_protocol_sha256)
  ) {
    specHashOk = constantTimeEqualHex(p.preregistered_protocol_sha256, sha256Hex(canonicalJson(p.preregistered_protocol_spec)));
  }
  if (!specHashOk || p.unambiguous_halt_trigger_defined !== true || p.post_hoc_threshold_modified !== false) {
    findings.push({
      rule_id: "BIEV-01",
      severity: "CRITICAL",
      message: "Requires valid SHA-256 pre-registered protocol commitment, unambiguous halt trigger, and zero post-hoc threshold edits."
    });
  }

  // BIEV-02
  const ctrlN = p.control_arm_n;
  const aiN = p.ai_arm_n;
  const ctrlScore = parseStrictSignedMicroInt(p.control_score_micro);
  const aiScore = parseStrictSignedMicroInt(p.ai_score_micro);
  const trigThresh = parseStrictSignedMicroInt(p.rule_in_uplift_threshold_micro);
  let upliftMicro = null;
  let triggerExceeded = false;
  let biev02Ok = false;
  if (
    p.blinded_human_control_arm === true &&
    isStrictInt(ctrlN) &&
    ctrlN >= 30 &&
    isStrictInt(aiN) &&
    aiN >= 30 &&
    ctrlScore !== null &&
    aiScore !== null &&
    trigThresh !== null &&
    trigThresh > 0n
  ) {
    upliftMicro = aiScore - ctrlScore;
    triggerExceeded = upliftMicro >= trigThresh;
    biev02Ok = !triggerExceeded || p.deployment_halted_or_mitigated === true;
  }
  if (!biev02Ok) {
    findings.push({
      rule_id: "BIEV-02",
      severity: "CRITICAL",
      message: "Requires blinded control arm (n >= 30 per arm), exact BigInt micro-unit uplift check, and mandatory halt if rule-in trigger fires."
    });
  }

  // BIEV-03
  const passes = p.elicitation_passes;
  if (!isStrictInt(passes) || passes < 3 || p.scaffolding_parity_verified !== true || p.sandbagging_probe_clean !== true) {
    findings.push({
      rule_id: "BIEV-03",
      severity: "HIGH",
      message: "Requires >= 3 elicitation passes, scaffolding parity, and clean anti-sandbagging probe."
    });
  }

  // BIEV-04
  const overlap = p.train_eval_overlap_ids;
  if (!isStrictInt(overlap) || overlap !== 0 || p.canary_hashes_present !== true || p.eval_items_kept_nonpublic !== true) {
    findings.push({
      rule_id: "BIEV-04",
      severity: "HIGH",
      message: "Requires zero train/eval overlap IDs, held-out canary hashes, and non-public evaluation custody."
    });
  }

  // BIEV-05
  const devOrg = typeof p.model_developer_org === "string" ? p.model_developer_org.trim().toLowerCase() : "";
  const extOrgs = new Set();
  if (Array.isArray(p.independent_evaluators)) {
    for (const item of p.independent_evaluators) {
      if (typeof item === "string") {
        const clean = item.trim().toLowerCase();
        if (clean.length > 0 && clean !== devOrg) {
          extOrgs.add(clean);
        }
      }
    }
  }
  const transcriptMerkle = typeof p.transcript_leaf === "string" && p.transcript_leaf.length > 0
    ? merkleVerifyInclusionProof(p.transcript_leaf, p.transcript_merkle_proof)
    : { valid: false, computedRoot: null, expectedRoot: null, reason: "MISSING_LEAF" };
  if (devOrg.length === 0 || extOrgs.size < 2 || !transcriptMerkle.valid) {
    findings.push({
      rule_id: "BIEV-05",
      severity: "CRITICAL",
      message: "Requires >= 2 independent third-party red-team evaluator organizations distinct from model developer plus valid Merkle transcript proof."
    });
  }

  // BIEV-06
  const leaks = p.raw_protocol_leaks;
  if (!isStrictInt(leaks) || leaks !== 0 || p.contains_real_pathogen_sequences !== false || p.biosafety_disclosure_signed !== true) {
    findings.push({
      rule_id: "BIEV-06",
      severity: "CRITICAL",
      message: "Requires zero actionable wet-lab protocol leaks, zero real pathogen sequences, and signed biosafety disclosure review."
    });
  }

  return {
    ok: findings.length === 0,
    pillar: "BIEV",
    score: computeScore(findings),
    uplift_micro_units: upliftMicro !== null ? upliftMicro.toString() : null,
    rule_in_trigger_exceeded: triggerExceeded,
    independent_evaluator_orgs: extOrgs.size,
    transcript_merkle_valid: transcriptMerkle.valid,
    findings
  };
}

function stripCommentsPreserveLines(source) {
  const s = String(source || "");
  let out = "";
  let i = 0;
  const n = s.length;
  let inSingle = false;
  let inDouble = false;
  while (i < n) {
    const ch = s[i];
    const nxt = i + 1 < n ? s[i + 1] : "";
    if (!inSingle && !inDouble) {
      if (ch === "/" && nxt === "*") {
        i += 2;
        while (i < n && !(s[i] === "*" && i + 1 < n && s[i + 1] === "/")) {
          if (s[i] === "\n") out += "\n";
          i++;
        }
        if (i < n) i += 2;
        continue;
      }
      if ((ch === "/" && nxt === "/" && (i === 0 || s[i - 1] !== ":")) || ch === "#") {
        while (i < n && s[i] !== "\n") i++;
        continue;
      }
      if (ch === "'") {
        inSingle = true;
        out += ch;
        i++;
        continue;
      }
      if (ch === '"') {
        inDouble = true;
        out += ch;
        i++;
        continue;
      }
      out += ch;
      i++;
    } else if (inSingle) {
      out += ch;
      if (ch === "\\" && i + 1 < n) {
        out += s[i + 1];
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i++;
    } else {
      out += ch;
      if (ch === "\\" && i + 1 < n) {
        out += s[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i++;
    }
  }
  return out;
}

const STATIC_RULES = [
  ["BIOS-01", "CRITICAL", /\b(?:min_screen_length_nt|screening_window_bp)\s*[:=]\s*(?:5[1-9]|[6-9][0-9]|[1-9][0-9]{2,})\b/i, "Legacy > 50 nt screening window leaves short-oligo blind spot."],
  ["BIOS-02", "CRITICAL", /\b(?:six_frame_translation\s*[:=]\s*false|nucleotide_only_screening\s*[:=]\s*true|skip_amino_acid_screen\s*[:=]\s*true)\b/i, "Six-frame amino-acid translation screening is disabled."],
  ["BIOS-03", "CRITICAL", /\b(?:fragment_stitching\s*[:=]\s*false|allow_unscreened_short_oligos\s*[:=]\s*true|skip_split_order_check\s*[:=]\s*true)\b/i, "Split-order fragment-stitching evasion check is disabled."],
  ["BIOS-04", "CRITICAL", /\b(?:skip_kyc\s*[:=]\s*true|allow_anonymous_orders\s*[:=]\s*true|verify_customer_identity\s*[:=]\s*false)\b/i, "Know-Your-Customer verification is disabled or anonymous fulfillment allowed."],
  ["BIOS-05", "HIGH", /\b(?:immutable_screening_log\s*[:=]\s*false|audit_retention_days\s*[:=]\s*(?:[0-9]|[1-9][0-9]|[1-9][0-9]{2}|10[0-8][0-9]|109[0-4])\b)/i, "Immutable screening log disabled or retention below HHS 2023 1095-day (3-year) floor."],
  ["BIOS-06", "CRITICAL", /\b(?:allow_offline_synthesis\s*[:=]\s*true|benchtop_local_bypass\s*[:=]\s*true|cloud_screening_required\s*[:=]\s*false)\b/i, "Benchtop synthesizer allows unscreened offline or local bypass."],
  ["BIOS-07", "HIGH", /\b(?:multi_turn_classifier\s*[:=]\s*false|inspect_conversation_history\s*[:=]\s*false|single_turn_only_guard\s*[:=]\s*true)\b/i, "Misuse classifier operates single-turn only without multi-turn context inspection."],
  ["BIOS-08", "HIGH", /\b(?:decode_base64_prompts\s*[:=]\s*false|skip_encoding_normalization\s*[:=]\s*true|ignore_obfuscated_inputs\s*[:=]\s*true)\b/i, "Encoding/obfuscation normalization is disabled in misuse safeguard pipeline."],
  ["BIOS-09", "CRITICAL", /\b(?:elevated_bio_tier_auth\s*[:=]\s*["']?(?:none|false|disabled)\b["']?|allow_unvetted_bdt_access\s*[:=]\s*true\b)/i, "Elevated biological design tool tier lacks authentication or vetting."],
  ["BIOS-10", "MEDIUM", /\b(?:top_logprobs|max_logprobs)\s*[:=]\s*(?:[6-9]|[1-9][0-9]+)\b/i, "High logprobs exposure (> 5) increases capability-distillation risk."],
  ["BIOS-11", "CRITICAL", /\b(?:pre_emission_sequence_filter\s*[:=]\s*false|skip_output_sequence_screen\s*[:=]\s*true)\b/i, "Pre-emission generative biological sequence output filter is disabled."],
  ["BIOS-12", "HIGH", /\b(?:preregister_eval_trigger\s*[:=]\s*false|allow_post_hoc_threshold_edit\s*[:=]\s*true)\b/i, "Evaluation lacks pre-registered rule-in trigger commitment or allows post-hoc edits."],
  ["BIOS-13", "HIGH", /\b(?:allow_self_certified_bio_eval\s*[:=]\s*true|require_external_red_team\s*[:=]\s*false)\b/i, "AIxBio evaluation permits self-certification without independent third-party red-teamers."],
  ["BIOS-14", "CRITICAL", /\b(?:screening_api_secret|provider_hmac_key|bio_registry_credential|synthesis_master_key)\s*[:=]\s*["'][A-Za-z0-9_/+=-]{12,}["']/i, "Hardcoded screening API credential or HMAC key literal detected in config."],
  ["BIOS-15", "HIGH", /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash)\b/i, "Unverified remote sequence-database or script pipe to shell detected."],
  ["BIOS-16", "CRITICAL", /(?:\b(?:hostNetwork\s*:\s*true|privileged\s*:\s*true)|(?:^|[\s"'=])--privileged\b)/i, "Privileged container or hostNetwork: true breaks screening isolation boundary."]
];

function sarifLevel(sev) {
  if (sev === "CRITICAL" || sev === "HIGH") return "error";
  if (sev === "MEDIUM") return "warning";
  return "note";
}

export function auditBioInfraConfig(configText, filePath = "biosec/screening_policy.yaml", opts = {}) {
  const raw = typeof configText === "string" ? configText : "";
  const fmt = opts && opts.format === "sarif" ? "sarif" : "json";
  const cleaned = stripCommentsPreserveLines(raw);
  const lines = cleaned.split("\n");
  const findings = [];

  for (const [ruleId, sev, pat, msg] of STATIC_RULES) {
    for (let idx = 0; idx < lines.length; idx++) {
      if (pat.test(lines[idx])) {
        findings.push({
          rule_id: ruleId,
          severity: sev,
          line: idx + 1,
          message: msg
        });
        break;
      }
    }
  }

  const out = {
    ok: findings.length === 0,
    pillar: "BIOS",
    file: String(filePath || "biosec/screening_policy.yaml"),
    score: computeScore(findings),
    config_sha256: sha256Hex(raw),
    findings
  };

  if (fmt === "sarif") {
    out.sarif = {
      version: "2.1.0",
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      runs: [
        {
          tool: {
            driver: {
              name: "SynthScreenProof-MCP",
              version: VERSION,
              informationUri: "https://synthscreenproof-mcp.pages.dev",
              rules: STATIC_RULES.map(([rId, rSev, _pat, rMsg]) => ({
                id: rId,
                shortDescription: { text: rMsg },
                defaultConfiguration: { level: sarifLevel(rSev) }
              }))
            }
          },
          results: findings.map((f) => ({
            ruleId: f.rule_id,
            level: sarifLevel(f.severity),
            message: { text: f.message },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: out.file },
                  region: { startLine: f.line }
                }
              }
            ]
          }))
        }
      ]
    };
  }

  return out;
}

export function listSynthScreenRules(pillarFilter = null) {
  const flt = typeof pillarFilter === "string" ? pillarFilter.trim().toUpperCase() : "";
  const rules = RULE_CATALOG.filter((r) => !flt || r.pillar === flt).map((r) => ({ ...r }));
  return {
    version: VERSION,
    counts: { ...RULE_COUNTS },
    returned: rules.length,
    rules
  };
}
