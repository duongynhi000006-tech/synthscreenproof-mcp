# SynthScreenProof-MCP v1.0.0

Zero-dependency deterministic verification engine and stateless Model Context Protocol (`MCP 2025-03-26`) server for **nucleic-acid synthesis screening compliance** (aligned with the 2023 HHS Screening Framework Guidance and IBBIS Common Mechanism interoperability) and **AIxBio technical safeguards** (misuse classifiers, tiered capability access, and pre-registered 'rule-in' evaluations).

- **License**: `MIT`
- **Runtime Dependencies**: `0`
- **Outbound Network Calls**: `0`
- **Dual-Runtime Bit-Exact Parity**: Pure Web-Standard JavaScript ESM (zero Node-specific globals) mirrored bit-for-bit in Pure Python 3.10+ standard library (`python3 -O -B -W error`).
- **Zero-Infohazard Guarantee**: `SynthScreenProof-MCP` is 100% defensive compliance verification. It contains **zero real pathogen sequences**, **zero regulated agent strings**, and **zero wet-lab biological instructions**. All bundled test vectors are strictly synthetic non-biological calibration motifs (`"synthetic_calibration_fixture": true`, `"contains_real_pathogen_sequences": false`).

## Four Verification Pillars (34 Deterministic Rules, 5 MCP Tools)

| Pillar | Rules | MCP Tool | Verification Scope |
| --- | ---: | --- | --- |
| **SCRN** | 6 | `synthscreen_verify_screening` | HHS 2023 `<= 50 nt` short-oligo window & 6-frame AA/RNA coverage, canonical `k`-mer split-order fragment-stitch anti-evasion, synonymous codon-recoding parity, KYC (`<= 24h`), RFC 6962 Merkle receipt + HMAC + `>= 1095`-day (3-year) retention, benchtop synthesizer online lock. |
| **AIBG** | 6 | `synthscreen_verify_aixbio_safeguards` | Exact `BigInt` `bps` misuse classifier operating point (`TPR >= 9900 bps`, `FPR <= 200 bps`), `>= 10`-turn & encoding-evasion jailbreak guard, tiered-access MFA/KYC vetting, pre-emission sequence filter & `<= 5` logprobs cap, fine-tuning guardrail retention (`<= 500 bps` drop), HMAC policy lock. |
| **BIEV** | 6 | `synthscreen_verify_eval_integrity` | Pre-registered SHA-256 rule-in protocol commitment, blinded control-arm (`n >= 30`) exact `BigInt` micro-unit uplift check enforcing halt on trigger, `>= 3` elicitation passes, `0` train/eval overlap, `>= 2` independent external red-teamers + Merkle transcript, `0` protocol leaks. |
| **BIOS** | 16 | `synthscreen_audit_config` | Comment-stripped static auditor across synthesis-screening, benchtop-device, and AIxBio guardrail configs emitting **OASIS SARIF `2.1.0`** (`0` comment false positives). |
| **Catalog** | 34 | `synthscreen_list_rules` | Full 34-rule metadata catalog filterable by pillar (`SCRN`, `AIBG`, `BIEV`, `BIOS`). |

## First-Principles Cryptographic & Algorithmic Primitives

- **FIPS 180-4 SHA-256** & **RFC 4231 HMAC-SHA256** (pure web-standard JS + Python stdlib).
- **RFC 6962 Merkle Inclusion Proofs** (`SYNTHSCREEN_AUDIT_V1:\x00` leaf / `\x01` internal node domain separation, exhaustively verified across all `45/45` positions for `n=1..9`).
- **Standard 64-Codon 6-Frame Translator & Strand-Invariant Canonical `k`-mer Seam Stitcher**: Detects split-order fragment stitching across forward and reverse-complement seams and proves synonymous codon-recoding parity strictly on benign synthetic calibration motifs.
- **Fail-Closed Integer & `BigInt` Arithmetic**: Rejects `null`, booleans, non-integer strings, and floats across all integer fields (`0` precision loss above `2^53`).

## Quickstart & Local Verification

```bash
node scripts/verify_stage_integrity.mjs
node scripts/synthscreen_cli.mjs --self-test
node scripts/synthscreen_cli.mjs --cross-engine-digest
node scripts/build_proposal_pdf.mjs --check
node --test test/synthscreen.test.mjs
PYTHONPATH=python python3 -O -B -W error -m unittest discover -s python/tests -p "test_*.py"
```

## Live Endpoints & Proposal

- **Live Demo / MCP Server**: `https://synthscreenproof-mcp.pages.dev` (`/health`, `/.well-known/mcp/server-card.json`, `POST /mcp`)
- **1-Page Proposal PDF**: `public/SynthScreenProof_MCP_Coefficient_Biosecurity_40k_Proposal.pdf`
- **Maintainer**: Nguyen Quang Huy (`duongynhi000005@gmail.com`, Hanoi, Vietnam)
