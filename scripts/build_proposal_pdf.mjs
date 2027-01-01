// Deterministic 1-Page Pure-ASCII Letter Proposal PDF Builder (612 x 792 pt, PDF 1.4, Zero Dependencies)
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const STAGE_ROOT = path.resolve(__dirname, "..");
const PDF_PATH = path.join(STAGE_ROOT, "public", "SynthScreenProof_MCP_Coefficient_Biosecurity_40k_Proposal.pdf");

function escPdf(s) {
  return String(s).replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function buildContentStream() {
  const ops = [];
  const text = (font, size, x, y, str, rgb = [0.08, 0.13, 0.18]) => {
    ops.push(`${rgb[0]} ${rgb[1]} ${rgb[2]} rg`);
    ops.push(`BT /${font} ${size} Tf ${x} ${y} Td (${escPdf(str)}) Tj ET`);
  };
  const rectFill = (x, y, w, h, rgb) => {
    ops.push(`${rgb[0]} ${rgb[1]} ${rgb[2]} rg ${x} ${y} ${w} ${h} re f`);
  };
  const rectStroke = (x, y, w, h, rgb, lw = 0.7) => {
    ops.push(`${lw} w ${rgb[0]} ${rgb[1]} ${rgb[2]} RG ${x} ${y} ${w} ${h} re S`);
  };
  const hline = (x1, x2, y, rgb = [0.80, 0.86, 0.91], lw = 0.6) => {
    ops.push(`${lw} w ${rgb[0]} ${rgb[1]} ${rgb[2]} RG ${x1} ${y} m ${x2} ${y} l S`);
  };

  // Top Navy Header Banner
  rectFill(36, 704, 540, 56, [0.06, 0.15, 0.27]);
  text("F2", 16, 48, 738, "SynthScreenProof-MCP v1.0.0", [1, 1, 1]);
  text("F1", 9.2, 48, 723, "Rolling Unsolicited Proposal - Coefficient Giving: Biosecurity & Pandemic Preparedness (Tech Safeguards)", [0.84, 0.91, 0.98]);
  text("F1", 8.2, 48, 711, "Applicant: Nguyen Quang Huy (Independent Engineer, Hanoi, Vietnam)  |  duongynhi000005@gmail.com  |  MIT License", [0.75, 0.85, 0.95]);

  // KPI Strip (4 compact cards)
  const kpis = [
    ["FULL GRANT ASK", "$40,000 USD (16 wks)", "M1 $14k + M2 $14k + M3 $12k"],
    ["PHASE-1 PILOT OPT.", "$18,000 USD (6 wks)", "Fast validation track"],
    ["WORKING ENGINE v1.0", "34 Rules / 5 MCP Tools", "JS ESM == Python 3.10+"],
    ["OPS & SAFETY", "$0/mo | 0 Pathogens", "0% Equity | Synthetic-Only"]
  ];
  for (let i = 0; i < 4; i++) {
    const x = 36 + i * 136.5;
    rectFill(x, 650, 130.5, 46, [0.95, 0.97, 0.99]);
    rectStroke(x, 650, 130.5, 46, [0.78, 0.85, 0.92], 0.6);
    text("F2", 7.2, x + 7, 684, kpis[i][0], [0.09, 0.25, 0.45]);
    text("F2", 10.0, x + 7, 670, kpis[i][1], [0.06, 0.13, 0.20]);
    text("F1", 7.5, x + 7, 657, kpis[i][2], [0.30, 0.38, 0.46]);
  }

  // Section 1: Problem & Focus-Area Fit
  text("F2", 10.5, 36, 632, "1. Rolling Unsolicited Fit: Tech Safeguards & Governance (DNA/RNA Screening + AIxBio)", [0.06, 0.15, 0.27]);
  hline(36, 576, 628);
  const s1Lines = [
    "Submitted out-of-cycle to biosecurity@coefficientgiving.org (distinct from the closed May 2026 EOI cycle),",
    "SynthScreenProof-MCP directly addresses Coefficient Giving's two core AIxBio technical safeguard priorities:",
    "(a) hardening nucleic-acid synthesis screening pipelines against split-order and synonymous-recoding evasion,",
    "and (b) verifying AIxBio misuse classifiers, tiered access controls, and pre-registered 'rule-in' evaluations.",
    "Zero-Infohazard Guarantee: v1.0.0 is strictly defensive compliance verification containing ZERO real pathogen",
    "sequences, ZERO regulated agent databases, and ZERO biological protocols (synthetic_calibration_fixture: true)."
  ];
  let y = 616;
  for (const ln of s1Lines) {
    text("F1", 8.6, 36, y, ln);
    y -= 11.5;
  }

  // Section 2: Four Verification Pillars (34 Rules, 5 Stateless MCP Tools)
  text("F2", 10.5, 36, 536, "2. Working v1.0.0 Verification Architecture (34 Deterministic Rules, 0 Runtime Dependencies)", [0.06, 0.15, 0.27]);
  hline(36, 576, 532);

  // Table header
  rectFill(36, 513, 540, 15, [0.91, 0.94, 0.97]);
  text("F2", 7.8, 42, 518, "Pillar / Rules", [0.06, 0.15, 0.27]);
  text("F2", 7.8, 118, 518, "MCP Tool Endpoint", [0.06, 0.15, 0.27]);
  text("F2", 7.8, 278, 518, "First-Principles Technical Verification Coverage", [0.06, 0.15, 0.27]);

  const rows = [
    ["SCRN-01..06 (6)", "synthscreen_verify_screening", "HHS 2023 <=50nt & 6-frame, k-mer stitch, codon parity, KYC, >=1095d Merkle."],
    ["AIBG-01..06 (6)", "synthscreen_verify_aixbio_safeguards", "Exact BigInt bps TPR>=9900/FPR<=200, >=10-turn guard, tiered KYC, logprobs<=5."],
    ["BIEV-01..06 (6)", "synthscreen_verify_eval_integrity", "Pre-registered SHA-256 rule-in halt, blinded n>=30 uplift, >=2 red-teamers."],
    ["BIOS-01..16 (16)", "synthscreen_audit_config", "Comment-stripped YAML/config static auditor -> OASIS SARIF 2.1.0 (0 FP)."],
    ["Catalog (34)", "synthscreen_list_rules", "34-rule parity across JS ESM (pure Web) == Python 3.10+ stdlib (-O -B -W error)."]
  ];
  let ry = 499;
  for (let i = 0; i < rows.length; i++) {
    if (i % 2 === 1) rectFill(36, ry - 4, 540, 14.5, [0.97, 0.98, 0.99]);
    text("F2", 7.6, 42, ry, rows[i][0], [0.09, 0.25, 0.45]);
    text("F3", 6.8, 118, ry, rows[i][1], [0.12, 0.18, 0.25]);
    text("F1", 7.1, 278, ry, rows[i][2], [0.12, 0.18, 0.25]);
    ry -= 14.5;
  }
  rectStroke(36, 434, 540, 94, [0.78, 0.85, 0.92], 0.5);

  // Section 3: Theory of Change & Cost-Effectiveness
  text("F2", 10.5, 36, 416, "3. Theory of Change, Interoperability & Cost-Effectiveness", [0.06, 0.15, 0.27]);
  hline(36, 576, 412);
  const s3Lines = [
    "- Bridges HHS 2023 Guidance & IBBIS Common Mechanism: Gives synthesis providers, benchtop device makers, and",
    "  AI safety red-teamers a single auditable verifier for short-oligo stitching, synonymous recoding, and 3-year",
    "  (>= 1095-day) RFC 6962 cryptographic screening receipts without exposing proprietary customer sequences.",
    "- Measurable Real-World Outcomes: Every milestone ships open MIT code, deterministic CI/SARIF gates, and",
    "  reproducible benchmarks that any lab or screening operator can self-host offline at $0/month operating cost.",
    "- Capital Efficiency: $40,000 USD total (or $18,000 6-week Phase-1 pilot), $0 prior grant funding, 0% equity."
  ];
  y = 400;
  for (const ln of s3Lines) {
    text("F1", 8.5, 36, y, ln);
    y -= 11.5;
  }

  // Section 4: 16-Week 3-Milestone Roadmap & Budget
  text("F2", 10.5, 36, 318, "4. 16-Week Deliverable Roadmap & Milestone Budget (or 6-Week $18k Pilot)", [0.06, 0.15, 0.27]);
  hline(36, 576, 314);
  rectFill(36, 296, 540, 14, [0.91, 0.94, 0.97]);
  text("F2", 8.0, 42, 300, "Milestone", [0.06, 0.15, 0.27]);
  text("F2", 8.0, 118, 300, "Window", [0.06, 0.15, 0.27]);
  text("F2", 8.0, 174, 300, "Budget", [0.06, 0.15, 0.27]);
  text("F2", 8.0, 232, 300, "Concrete Measurable Deliverables (MIT Open Source)", [0.06, 0.15, 0.27]);

  const miles = [
    ["M1 (Pilot)", "Wks 1-5", "$14,000", "IBBIS Common Mechanism schema adapter, HHS <=50nt split-order/codon red-team suite, CLI."],
    ["M2", "Wks 6-11", "$14,000", "AIxBio multi-turn/encoding classifier verifier, tiered-access & benchtop attestation gates."],
    ["M3", "Wks 12-16", "$12,000", "Pre-registered rule-in eval verifier, SARIF 2.1.0 CI action, external audit & public release."],
    ["Pilot Opt.", "Wks 1-6", "$18,000", "Standalone M1 + AIxBio classifier gate + external provider integration kit (fast validation)."]
  ];
  let my = 282;
  for (let i = 0; i < miles.length; i++) {
    if (i % 2 === 1) rectFill(36, my - 4, 540, 14.5, [0.97, 0.98, 0.99]);
    text("F2", 7.9, 42, my, miles[i][0], [0.09, 0.25, 0.45]);
    text("F1", 7.9, 118, my, miles[i][1]);
    text("F2", 7.9, 174, my, miles[i][2], [0.06, 0.15, 0.27]);
    text("F1", 7.6, 232, my, miles[i][3]);
    my -= 14.5;
  }
  rectStroke(36, 232, 540, 78, [0.78, 0.85, 0.92], 0.5);

  // Section 5: Execution Evidence & Independent Verification
  text("F2", 10.5, 36, 212, "5. Concrete Execution Evidence (Shipped & Audited Today in v1.0.0)", [0.06, 0.15, 0.27]);
  hline(36, 576, 208);
  const s5Lines = [
    "- Public Repository (MIT): https://github.com/duongynhi000006-tech/synthscreenproof-mcp",
    "- Live Stateless MCP Server: https://synthscreenproof-mcp.pages.dev (/health, /mcp, server-card.json)",
    "- Cryptographic & Dual-Runtime Parity: FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256, RFC 6962 Merkle proofs",
    "  (45/45 trees n=1..9), 64-codon 6-frame translation, strand-invariant canonical k-mer seam stitching, and exact",
    "  BigInt bps/micro-unit math verified bit-exact across JS ESM and Python 3.10+ stdlib (-O -B -W error).",
    "- Security & Provenance: Pre-import companion SHA-256 pinning (O_NOFOLLOW + non-world-writable checks),",
    "  zero outbound network calls, 48h CVD policy (SECURITY.md), honest $0 prior grant funding, synthetic fixtures."
  ];
  y = 196;
  for (const ln of s5Lines) {
    text("F1", 8.3, 36, y, ln);
    y -= 11.3;
  }

  // Clean Non-Overlapping Footer
  hline(36, 576, 54, [0.78, 0.85, 0.92], 0.6);
  text("F1", 7.6, 36, 41, "SynthScreenProof-MCP v1.0.0  |  Nguyen Quang Huy  |  duongynhi000005@gmail.com  |  Zero Real Pathogen Sequences", [0.35, 0.42, 0.50]);
  text("F1", 7.6, 534, 41, "Page 1 of 1", [0.35, 0.42, 0.50]);

  return ops.join("\n") + "\n";
}

function buildDeterministicPdf() {
  const streamData = buildContentStream();
  const streamLen = Buffer.byteLength(streamData, "ascii");

  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R >> >> /Contents 7 0 R >>\nendobj\n",
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
    "6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
    `7 0 obj\n<< /Length ${streamLen} >>\nstream\n${streamData}endstream\nendobj\n`
  ];

  let body = "%PDF-1.4\n";
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(body, "ascii"));
    body += obj;
  }
  const xrefPos = Buffer.byteLength(body, "ascii");
  body += `xref\n0 ${objects.length + 1}\n`;
  body += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i++) {
    body += String(offsets[i]).padStart(10, "0") + " 00000 n \n";
  }
  body += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return Buffer.from(body, "ascii");
}

function main() {
  const checkOnly = process.argv.includes("--check");
  const expected = buildDeterministicPdf();
  const expectedSha = crypto.createHash("sha256").update(expected).digest("hex");

  if (checkOnly) {
    if (!fs.existsSync(PDF_PATH)) {
      process.stderr.write(JSON.stringify({ ok: false, error: "PDF_MISSING" }) + "\n");
      process.exit(1);
    }
    const actual = fs.readFileSync(PDF_PATH);
    const actualSha = crypto.createHash("sha256").update(actual).digest("hex");
    const ok = actual.length === expected.length && actualSha === expectedSha;
    process.stdout.write(JSON.stringify({ ok, bytes: actual.length, sha256: actualSha }) + "\n");
    process.exit(ok ? 0 : 1);
  }

  fs.mkdirSync(path.dirname(PDF_PATH), { recursive: true });
  fs.writeFileSync(PDF_PATH, expected);
  process.stdout.write(JSON.stringify({ ok: true, wrote: PDF_PATH, bytes: expected.length, sha256: expectedSha }) + "\n");
}

main();
