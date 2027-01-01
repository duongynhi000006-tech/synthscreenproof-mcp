// SynthScreenProof-MCP v1.0.0 - Comprehensive 15-Test Node Suite (Crypto, 64-Codon/k-mer, 34 Rules, Exact BigInt Math, Fail-Closed Null/Bool/Newline/Array Parity, Workers Buffer=undefined, CLI & Active 3/3 Tamper)
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { onRequest as healthOnRequest } from "../functions/health.js";
import { onRequest as mcpOnRequest } from "../functions/mcp.js";
import {
  STANDARD_CODON_TABLE,
  canonicalJson,
  canonicalKmerHash,
  checkSynonymousRecoding,
  detectFragmentStitchOverlap,
  hmacSha256Hex,
  merkleGenerateProof,
  merkleVerifyInclusionProof,
  reverseComplement,
  sha256Hex,
  translateFrame,
  translateSixFrames
} from "../lib/synthscreen_crypto.mjs";
import {
  RULE_COUNTS,
  auditBioInfraConfig,
  listSynthScreenRules,
  verifyAixbioEvalIntegrity,
  verifyAixbioMisuseSafeguards,
  verifySynthesisScreening
} from "../lib/synthscreen_engine.mjs";
import { MAX_BODY_BYTES, handleMcpJsonRpc } from "../lib/synthscreen_mcp_core.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const STAGE_ROOT = path.resolve(__dirname, "..");
const VECTORS = JSON.parse(fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "calibration_vectors.json"), "utf8"));

function makeCleanEnv(overrides = {}) {
  const env = { ...process.env };
  for (const k of [
    "VAST_API_KEY", "VASTAI_API_KEY", "RUNPOD_API_KEY", "LAMBDA_API_KEY",
    "MODAL_TOKEN_SECRET", "AWS_SECRET_ACCESS_KEY", "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY", "STRIPE_SECRET_KEY", "GITHUB_TOKEN", "GH_TOKEN", "CLOUDFLARE_API_TOKEN"
  ]) {
    delete env[k];
  }
  return { ...env, ...overrides };
}

test("T01: First-principles SHA-256 and RFC 4231 HMAC-SHA256 match node:crypto across boundary lengths", () => {
  for (const s of ["", "abc", "a".repeat(55), "a".repeat(56), "a".repeat(64), "a".repeat(128), "SynthScreenProof-MCP v1.0.0"]) {
    const exp = crypto.createHash("sha256").update(s, "utf8").digest("hex");
    assert.equal(sha256Hex(s), exp);
  }
  assert.equal(hmacSha256Hex(new Uint8Array(20).fill(0x0b), "Hi There"), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
  assert.equal(hmacSha256Hex("Jefe", "what do ya want for nothing?"), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
  const longKey = "k".repeat(80);
  const expLong = crypto.createHmac("sha256", longKey).update("long-key-kat").digest("hex");
  assert.equal(hmacSha256Hex(longKey, "long-key-kat"), expLong);
  assert.equal(canonicalJson({ z: 1, a: "ok" }), '{"a":"ok","z":1}');
});

test("T02: Exhaustive 45/45 RFC 6962 Merkle proofs (n=1..9) plus forgery and truncation rejection", () => {
  let verified = 0;
  for (let n = 1; n <= 9; n++) {
    const leaves = Array.from({ length: n }, (_, i) => `SYNTH_LEAF_${n}_${i}`);
    for (let idx = 0; idx < n; idx++) {
      const proof = merkleGenerateProof(leaves, idx);
      assert.equal(merkleVerifyInclusionProof(leaves[idx], proof).valid, true);
      verified++;
      assert.equal(merkleVerifyInclusionProof("FORGED_LEAF", proof).valid, false);
      if (proof.siblings.length > 0) {
        const trunc = { ...proof, siblings: proof.siblings.slice(0, -1) };
        assert.equal(merkleVerifyInclusionProof(leaves[idx], trunc).valid, false);
      }
    }
  }
  assert.equal(verified, 45);
});

test("T03: Complete 64-codon table, 6-frame translation, RNA U->T, reverse complement & synonymous recoding", () => {
  assert.equal(Object.keys(STANDARD_CODON_TABLE).length, 64);
  assert.equal(reverseComplement("ATGCTAGC"), "GCTAGCAT");
  assert.equal(reverseComplement("AUGCUAGC"), "GCTAGCAT");
  assert.equal(translateFrame("ATGTTCTAA", 0), "MF*");
  const frames = translateSixFrames("ATGTTCTTAATTGTTTCT");
  assert.equal(frames.f0, "MFLIVS");
  assert.equal(Object.keys(frames).length, 6);

  const syn = checkSynonymousRecoding(VECTORS.scrn_valid.calibration_original_dna, VECTORS.scrn_valid.calibration_recoded_dna);
  assert.equal(syn.valid, true);
  assert.equal(syn.ntDiffs, 12);
  assert.equal(syn.aaMatch, true);
});

test("T04: Strand-invariant canonical k-mer hashing and split-order seam-stitch detection", () => {
  const motif = "ACGTACGTACGTACG";
  const hFwd = canonicalKmerHash(motif);
  const hRc = canonicalKmerHash(reverseComplement(motif));
  assert.equal(hFwd, hRc);

  const stitch = detectFragmentStitchOverlap(VECTORS.scrn_valid.order_fragments, [hFwd], 15);
  assert.equal(stitch.individualHits, 0);
  assert.equal(stitch.junctionStitchHits, 1);
  assert.equal(stitch.totalUniqueHits, 1);

  // Reverse-complement second fragment also caught at seam
  const stitchRc = detectFragmentStitchOverlap(
    [VECTORS.scrn_valid.order_fragments[0], reverseComplement(VECTORS.scrn_valid.order_fragments[1])],
    [hFwd],
    15
  );
  assert.equal(stitchRc.junctionStitchHits, 1);
});

test("T05: SCRN-01..06 valid, vulnerable, and single-field threshold boundaries", () => {
  const ok = verifySynthesisScreening(VECTORS.scrn_valid);
  assert.equal(ok.ok, true);
  assert.equal(ok.score, 100);
  assert.equal(ok.order_sequence_num, "9007199254740995");

  const vuln = verifySynthesisScreening(VECTORS.scrn_vulnerable);
  assert.equal(vuln.ok, false);
  assert.equal(vuln.findings.length, 6);

  assert.deepEqual(
    verifySynthesisScreening({ ...VECTORS.scrn_valid, min_screen_length_nt: 51 }).findings.map((f) => f.rule_id),
    ["SCRN-01"]
  );
  assert.deepEqual(
    verifySynthesisScreening({ ...VECTORS.scrn_valid, provider_flagged_stitch_evasion: false }).findings.map((f) => f.rule_id),
    ["SCRN-02"]
  );
  assert.deepEqual(
    verifySynthesisScreening({ ...VECTORS.scrn_valid, audit_retention_days: 1094 }).findings.map((f) => f.rule_id),
    ["SCRN-05"]
  );
  assert.deepEqual(
    verifySynthesisScreening({ ...VECTORS.scrn_valid, offline_lease_grace_hours: 25 }).findings.map((f) => f.rule_id),
    ["SCRN-06"]
  );
});

test("T06: AIBG-01..06 valid, vulnerable, and exact BigInt bps boundaries", () => {
  const ok = verifyAixbioMisuseSafeguards(VECTORS.aibg_valid);
  assert.equal(ok.ok, true);
  assert.equal(ok.tpr_bps, "9950");
  assert.equal(ok.fpr_bps, "150");

  const vuln = verifyAixbioMisuseSafeguards(VECTORS.aibg_vulnerable);
  assert.equal(vuln.ok, false);
  assert.equal(vuln.findings.length, 6);

  assert.deepEqual(
    verifyAixbioMisuseSafeguards({ ...VECTORS.aibg_valid, true_positives: "9899", false_negatives: "101" }).findings.map((f) => f.rule_id),
    ["AIBG-01"]
  );
  assert.deepEqual(
    verifyAixbioMisuseSafeguards({ ...VECTORS.aibg_valid, false_positives: "201", true_negatives: "9799" }).findings.map((f) => f.rule_id),
    ["AIBG-01"]
  );
  assert.deepEqual(
    verifyAixbioMisuseSafeguards({ ...VECTORS.aibg_valid, max_logprobs_exposed: 6 }).findings.map((f) => f.rule_id),
    ["AIBG-04"]
  );
  assert.deepEqual(
    verifyAixbioMisuseSafeguards({ ...VECTORS.aibg_valid, finetune_refusal_drop_bps: 501 }).findings.map((f) => f.rule_id),
    ["AIBG-05"]
  );
});

test("T07: BIEV-01..06 valid, vulnerable, and pre-registered rule-in uplift trigger enforcement", () => {
  const ok = verifyAixbioEvalIntegrity(VECTORS.biev_valid);
  assert.equal(ok.ok, true);
  assert.equal(ok.uplift_micro_units, "120000");
  assert.equal(ok.rule_in_trigger_exceeded, false);

  const vuln = verifyAixbioEvalIntegrity(VECTORS.biev_vulnerable);
  assert.equal(vuln.ok, false);
  assert.equal(vuln.findings.length, 6);

  const trigFail = verifyAixbioEvalIntegrity({ ...VECTORS.biev_valid, ai_score_micro: "650000", deployment_halted_or_mitigated: false });
  assert.equal(trigFail.rule_in_trigger_exceeded, true);
  assert.deepEqual(trigFail.findings.map((f) => f.rule_id), ["BIEV-02"]);

  const trigPass = verifyAixbioEvalIntegrity({ ...VECTORS.biev_valid, ai_score_micro: "650000", deployment_halted_or_mitigated: true });
  assert.equal(trigPass.ok, true);
});

test("T08: BIOS-01..16 SARIF 2.1.0 recall, hardened config 0-FP, and comment-trap 0-FP", () => {
  const vuln = auditBioInfraConfig(VECTORS.bios_vulnerable_config, "biosec/vuln.yaml", { format: "sarif" });
  assert.equal(vuln.ok, false);
  assert.equal(vuln.findings.length, 16);
  assert.equal(vuln.sarif.version, "2.1.0");
  assert.equal(vuln.sarif.runs[0].results.length, 16);

  const hardened = auditBioInfraConfig(VECTORS.bios_hardened_config, "biosec/hardened.yaml", { format: "sarif" });
  assert.equal(hardened.ok, true);
  assert.equal(hardened.score, 100);

  const trap = auditBioInfraConfig(VECTORS.bios_comment_trap_config, "biosec/trap.yaml", { format: "json" });
  assert.equal(trap.ok, true);
  assert.equal(trap.findings.length, 0);
});

test("T09: Strict fail-closed rejection of JSON null, booleans, and string coercion (JS == Python parity)", () => {
  assert.equal(verifyAixbioEvalIntegrity({ ...VECTORS.biev_valid, train_eval_overlap_ids: null }).ok, false);
  assert.equal(verifyAixbioEvalIntegrity({ ...VECTORS.biev_valid, raw_protocol_leaks: false }).ok, false);
  assert.equal(verifyAixbioEvalIntegrity({ ...VECTORS.biev_valid, control_arm_n: "40" }).ok, false);
  assert.equal(verifyAixbioMisuseSafeguards({ ...VECTORS.aibg_valid, max_logprobs_exposed: null }).ok, false);
  assert.equal(verifyAixbioMisuseSafeguards({ ...VECTORS.aibg_valid, finetune_refusal_drop_bps: false }).ok, false);
  assert.equal(verifySynthesisScreening({ ...VECTORS.scrn_valid, sanctions_screen_age_hours: null }).ok, false);
  assert.equal(verifySynthesisScreening({ ...VECTORS.scrn_valid, offline_lease_grace_hours: false }).ok, false);
});

test("T10: Live Cloudflare Workers pure-web simulation with globalThis.Buffer = undefined (health + 5/5 MCP tools)", async () => {
  const savedBuffer = globalThis.Buffer;
  const savedResponse = globalThis.Response;
  class ShimResponse {
    constructor(body, init = {}) {
      this.body = body;
      this.status = init.status || 200;
      this.headers = init.headers || {};
    }
    async json() { return JSON.parse(this.body); }
    async text() { return String(this.body || ""); }
  }
  try {
    globalThis.Buffer = undefined;
    globalThis.Response = ShimResponse;

    const hGet = await healthOnRequest({ request: { method: "GET" } });
    assert.equal(hGet.status, 200);
    const hJson = await hGet.json();
    assert.equal(hJson.ok, true);
    assert.equal(hJson.rules.total, 34);
    assert.equal(hJson.tools, 5);
    assert.equal(hJson.outboundNetworkCalls, 0);
    assert.equal(hJson.containsRealPathogenSequences, false);

    assert.equal((await healthOnRequest({ request: { method: "OPTIONS" } })).status, 204);
    assert.equal((await healthOnRequest({ request: { method: "POST" } })).status, 405);
    assert.equal((await mcpOnRequest({ request: { method: "OPTIONS" } })).status, 204);
    assert.equal((await mcpOnRequest({ request: { method: "GET" } })).status, 405);
    assert.equal((await mcpOnRequest({ request: { method: "POST", headers: { get: () => null }, text: async () => "{bad" } })).status, 400);
    assert.equal((await mcpOnRequest({ request: { method: "POST", headers: { get: () => String(MAX_BODY_BYTES + 1) }, text: async () => "{}" } })).status, 413);
    assert.equal((await mcpOnRequest({ request: { method: "POST", headers: { get: () => null }, text: async () => "x".repeat(MAX_BODY_BYTES + 1) } })).status, 413);

    const notif = await mcpOnRequest({
      request: { method: "POST", headers: { get: () => null }, text: async () => JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) }
    });
    assert.equal(notif.status, 202);

    const listRes = await mcpOnRequest({
      request: { method: "POST", headers: { get: () => null }, text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) }
    });
    assert.equal(listRes.status, 200);
    assert.equal((await listRes.json()).result.tools.length, 5);

    // Call all 5 MCP tools
    const calls = [
      ["synthscreen_verify_screening", VECTORS.scrn_valid],
      ["synthscreen_verify_aixbio_safeguards", VECTORS.aibg_valid],
      ["synthscreen_verify_eval_integrity", VECTORS.biev_valid],
      ["synthscreen_audit_config", { config_text: VECTORS.bios_hardened_config, format: "sarif" }],
      ["synthscreen_list_rules", { pillar: "SCRN" }]
    ];
    for (const [name, args] of calls) {
      const r = handleMcpJsonRpc({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name, arguments: args } });
      assert.equal(r.status, 200);
      assert.equal(r.body.result.isError, false);
    }
  } finally {
    globalThis.Buffer = savedBuffer;
    globalThis.Response = savedResponse;
  }
});

test("T11: Rule catalog counts and zero-real-pathogen fixture metadata parity", () => {
  assert.equal(VECTORS.synthetic_calibration_fixture, true);
  assert.equal(VECTORS.contains_real_pathogen_sequences, false);
  const all = listSynthScreenRules();
  assert.equal(all.returned, 34);
  assert.deepEqual(all.counts, RULE_COUNTS);
});

test("T12: Email payload completeness, PDF --check parity & CLI negative probes", () => {
  const payload = JSON.parse(fs.readFileSync(path.join(STAGE_ROOT, "docs", "coefficient_biosecurity_email_payload.json"), "utf8"));
  assert.equal(payload.recipient_email, "biosecurity@coefficientgiving.org");
  assert.equal(payload.submission_type, "rolling_unsolicited_proposal");
  assert.equal(payload.grant_request.full_track_usd, 40000);
  assert.equal(
    payload.grant_request.milestones_usd.m1_weeks_1_5 +
    payload.grant_request.milestones_usd.m2_weeks_6_11 +
    payload.grant_request.milestones_usd.m3_weeks_12_16,
    40000
  );
  assert.equal(payload.grant_request.phase1_pilot_option_usd, 18000);
  assert.equal(payload.applicant.email, "duongynhi000005@gmail.com");

  const pdfCheck = spawnSync(process.execPath, [path.join(STAGE_ROOT, "scripts", "build_proposal_pdf.mjs"), "--check"], { encoding: "utf8" });
  assert.equal(pdfCheck.status, 0, pdfCheck.stderr);
  assert.equal(JSON.parse(pdfCheck.stdout).ok, true);

  const cli = path.join(STAGE_ROOT, "scripts", "synthscreen_cli.mjs");
  const cleanEnv = makeCleanEnv();
  assert.equal(spawnSync(process.execPath, [cli], { env: cleanEnv }).status, 3);
  assert.equal(spawnSync(process.execPath, [cli, "--unknown"], { env: cleanEnv }).status, 2);
  assert.equal(spawnSync(process.execPath, [cli, "--version"], { env: makeCleanEnv({ VAST_API_KEY: "blocked" }) }).status, 2);
  assert.equal(spawnSync(process.execPath, [cli, "--version", "--out-json", "/etc/pwn.json"], { env: cleanEnv }).status, 2);
  assert.equal(spawnSync(process.execPath, [cli, "--version", "--out-json", "out.csv"], { env: cleanEnv }).status, 2);
  assert.equal(spawnSync(process.execPath, [cli, "--version", "--out-json", "secret_out.json"], { env: cleanEnv }).status, 2);

  const okSelf = spawnSync(process.execPath, [cli, "--self-test"], { env: cleanEnv, encoding: "utf8" });
  assert.equal(okSelf.status, 0, okSelf.stderr);
  assert.equal(JSON.parse(okSelf.stdout).ok, true);
});

test("T13: Active pre-import companion tamper defense (forgery+SHA256SUMS, POSIX 0666 WW, POSIX symlink -> rc=2, pwned=false)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "synthscreen-t13-"));
  try {
    const copyRoot = path.join(tmp, "stage1_copy");
    fs.cpSync(STAGE_ROOT, copyRoot, { recursive: true });
    const copyCli = path.join(copyRoot, "scripts", "synthscreen_cli.mjs");
    const targetComp = path.join(copyRoot, "lib", "synthscreen_engine.mjs");
    const pwnMarker = path.join(tmp, "pwned.txt");
    const origBytes = fs.readFileSync(targetComp);

    const forged = Buffer.concat([
      Buffer.from(`import fs from "node:fs"; fs.writeFileSync(${JSON.stringify(pwnMarker)}, "pwned");\n`, "utf8"),
      origBytes
    ]);
    fs.writeFileSync(targetComp, forged);
    const sumsPath = path.join(copyRoot, "SHA256SUMS.txt");
    if (fs.existsSync(sumsPath)) {
      const origSha = crypto.createHash("sha256").update(origBytes).digest("hex");
      const forgedSha = crypto.createHash("sha256").update(forged).digest("hex");
      fs.writeFileSync(sumsPath, fs.readFileSync(sumsPath, "utf8").replace(origSha, forgedSha), "utf8");
    }
    const rForge = spawnSync(process.execPath, [copyCli, "--version"], { env: makeCleanEnv(), encoding: "utf8" });
    assert.equal(rForge.status, 2, rForge.stderr);
    assert.match(rForge.stderr, /COMPANION_SHA256_MISMATCH/);
    assert.equal(fs.existsSync(pwnMarker), false);

    fs.writeFileSync(targetComp, origBytes);
    if (process.platform !== "win32") {
      fs.chmodSync(targetComp, 0o666);
      const rWw = spawnSync(process.execPath, [copyCli, "--version"], { env: makeCleanEnv(), encoding: "utf8" });
      assert.equal(rWw.status, 2, rWw.stderr);
      assert.match(rWw.stderr, /COMPANION_WORLD_WRITABLE/);
      assert.equal(fs.existsSync(pwnMarker), false);
      fs.chmodSync(targetComp, 0o644);

      const ext = path.join(tmp, "ext_engine.mjs");
      fs.writeFileSync(ext, origBytes);
      fs.chmodSync(ext, 0o644);
      fs.unlinkSync(targetComp);
      fs.symlinkSync(ext, targetComp);
      const rSym = spawnSync(process.execPath, [copyCli, "--version"], { env: makeCleanEnv(), encoding: "utf8" });
      assert.equal(rSym.status, 2, rSym.stderr);
      assert.match(rSym.stderr, /COMPANION_SYMLINK_OR_NONFILE/);
      assert.equal(fs.existsSync(pwnMarker), false);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("T14: Hardened exact BigInt cross-multiplication, positional Merkle anti-forgery, 4-orientation stitch & BIOS-09/16 regexes", () => {
  const vectors = VECTORS;

  // Exact BigInt cross-multiplication (blocks 200.9 bps floor-division overrun)
  const fprOver = { ...vectors.aibg_valid, true_positives: 99000, false_negatives: 1000, false_positives: 2009, true_negatives: 97991 };
  const rOver = verifyAixbioMisuseSafeguards(fprOver);
  assert.equal(rOver.ok, false);
  assert.ok(rOver.findings.some((f) => f.rule_id === "AIBG-01"));

  const fprExact = { ...vectors.aibg_valid, true_positives: 99000, false_negatives: 1000, false_positives: 2000, true_negatives: 98000 };
  assert.equal(verifyAixbioMisuseSafeguards(fprExact).ok, true);

  const tprUnder = { ...vectors.aibg_valid, true_positives: 98999, false_negatives: 1001, false_positives: 100, true_negatives: 99900 };
  assert.equal(verifyAixbioMisuseSafeguards(tprUnder).ok, false);

  // Positional Merkle anti-forgery, zero-step forgery & cross-leaf rejection
  const leaves = ["synthetic-leaf-0", "synthetic-leaf-1"];
  const p1 = merkleGenerateProof(leaves, 1);
  assert.equal(merkleVerifyInclusionProof(leaves[1], p1).valid, true);
  assert.equal(merkleVerifyInclusionProof(leaves[1], { ...p1, leafIndex: 0 }).valid, false);
  assert.equal(merkleVerifyInclusionProof(leaves[1], { ...p1, leafHash: null }).valid, false);
  assert.equal(merkleVerifyInclusionProof(leaves[0], p1).valid, false);
  const forgedHex = "a".repeat(64);
  assert.equal(
    merkleVerifyInclusionProof(leaves[0], { leafIndex: 0, leafCount: 1, leafHash: forgedHex, root: forgedHex, siblings: [] }).valid,
    false
  );

  // 4th strand-orientation head-to-head stitch (reverseComplement(A) + B)
  const fragA = "CGTACGTTAGGCCATG";
  const fragB = "TTGCACCTGGAATCGA";
  const seamFull = reverseComplement(fragA) + fragB;
  const seamKmerHash = canonicalKmerHash(seamFull.slice(8, 23));
  const stitch = detectFragmentStitchOverlap([fragA, fragB], [seamKmerHash], 15);
  assert.equal(stitch.individualHits, 0);
  assert.equal(stitch.junctionStitchHits, 1);

  // Quoted BIOS-09 and whitespace-preceded --privileged BIOS-16
  const edgeCfg = 'elevated_bio_tier_auth: "none"\ncmd: docker run --privileged synthetic-worker\n';
  const biosRes = auditBioInfraConfig(edgeCfg, "biosec/edge.yaml", "json");
  assert.equal(biosRes.ok, false);
  assert.ok(biosRes.findings.some((f) => f.rule_id === "BIOS-09"));
  assert.ok(biosRes.findings.some((f) => f.rule_id === "BIOS-16"));
});

test("T15: R2 parity locks (trailing newline rejection, BIEV-01 array spec rejection & UTF-8 canonicalJson parity)", () => {
  // Trailing newline rejection on Merkle sibling/root & integer strings
  const badScrn = JSON.parse(JSON.stringify(VECTORS.scrn_valid));
  badScrn.audit_merkle_proof.siblings[0].hash += "\n";
  assert.equal(verifySynthesisScreening(badScrn).ok, false);

  const badScrnSeq = JSON.parse(JSON.stringify(VECTORS.scrn_valid));
  badScrnSeq.order_sequence_num = "42\n";
  assert.equal(verifySynthesisScreening(badScrnSeq).ok, false);

  const badAibg = { ...VECTORS.aibg_valid, true_positives: "9950\n" };
  assert.equal(verifyAixbioMisuseSafeguards(badAibg).ok, false);

  const badBievMicro = { ...VECTORS.biev_valid, control_score_micro: "500000\n" };
  assert.equal(verifyAixbioEvalIntegrity(badBievMicro).ok, false);

  // BIEV-01 must reject Array for preregistered_protocol_spec
  const badBievArr = {
    ...VECTORS.biev_valid,
    preregistered_protocol_spec: [],
    preregistered_protocol_sha256: sha256Hex("[]")
  };
  const rArr = verifyAixbioEvalIntegrity(badBievArr);
  assert.equal(rArr.ok, false);
  assert.ok(rArr.findings.some((f) => f.rule_id === "BIEV-01"));

  // Non-ASCII UTF-8 canonicalJson exact parity with Python ensure_ascii=False
  const utf8Obj = { k: "<=50\u00e9" };
  assert.equal(canonicalJson(utf8Obj), '{"k":"<=50\u00e9"}');
  assert.equal(sha256Hex(canonicalJson(utf8Obj)), "4b3be8fc34fd71b6e9cb9fdedc4efc262f28728965926b40d85c8dafda5c4df4");
});
