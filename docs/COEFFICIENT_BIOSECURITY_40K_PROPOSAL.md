# Rolling Unsolicited Proposal: SynthScreenProof-MCP v1.0.0

- **Target Program**: Coefficient Giving - Biosecurity & Pandemic Preparedness (Tech Safeguards & Governance)
- **Intake Channel**: `biosecurity@coefficientgiving.org` (Rolling Unsolicited Out-of-Cycle Proposal; distinct from the closed May 11, 2026 EOI cycle)
- **Applicant**: Nguyen Quang Huy (Independent Open-Source Security Engineer, Hanoi, Vietnam; `duongynhi000005@gmail.com`)
- **Funding Request**: **$40,000 USD** (16-week 3-milestone track: `M1 $14,000` + `M2 $14,000` + `M3 $12,000`) | Optional **$18,000 USD** 6-week Phase-1 Pilot
- **Prior Grant Funding / Equity / Ops**: `$0` prior grant funding, `0%` equity, `$0/month` ongoing static/edge operating cost, `MIT` open-source license
- **Biosecurity Hygiene**: 100% defensive compliance and safeguard verification; **zero real pathogen sequences**, **zero regulated agent strings**, **zero biological wet-lab instructions** (`synthetic_calibration_fixture: true`, `contains_real_pathogen_sequences: false`)

## 1. Problem Statement & Direct Priority Fit

Coefficient Giving's Biosecurity & Pandemic Preparedness Tech Safeguards & Governance pillar prioritizes two concrete technical defenses against AI-accelerated biological risks:

1. **Patching Vulnerabilities in Nucleic-Acid Synthesis Screening & KYC**: Legacy `200 nt` nucleotide-only screening leaves blind spots against split-order oligo stitching (below the 2023 HHS `50 nt` target), synonymous codon recoding, unscreened benchtop synthesizers, and unverifiable screening records.
2. **Hardening AIxBio Misuse Classifiers & Credible 'Rule-In' Evaluations**: Misuse guards must maintain tight TPR/FPR operating points under multi-turn and encoding jailbreaks, enforce tiered access and `<= 5` logprobs anti-distillation caps, and back pre-deployment capability evaluations with pre-registered SHA-256 halt triggers and independent third-party red-team quorums.

`SynthScreenProof-MCP` provides a single, zero-dependency, dual-runtime (`JS ESM == Python 3.10+`) deterministic verifier and `OASIS SARIF 2.1.0` auditor bridging HHS 2023 guidance, IBBIS Common Mechanism interoperability, and AIxBio safeguard verification.

## 2. Theory of Change & Measurable Real-World Outcomes

- **Privacy-Preserving Auditability**: Synthesis providers and benchtop manufacturers can emit RFC 6962 Merkle screening receipts (`>= 1095`-day / 3-year retention per HHS 2023) plus HMAC attestations without exposing proprietary customer sequences.
- **Concrete Real-World Adoption Path**: Ships offline-first CLI/CI gates (Python + JS) and a stateless zero-state MCP server (`34` rules, `5` tools) deployable inside airgapped screening pipelines and red-team harnesses at `$0/month` operational overhead.
- **Zero-Infohazard Design**: All bundled tests and calibration motifs use purely synthetic non-biological sequences so the open-source codebase never becomes a dual-use risk itself.

## 3. 16-Week Milestone Plan & Budget (or 6-Week $18k Pilot)

| Milestone | Window | Budget (USD) | Concrete Measurable Deliverables (MIT Open Source) |
| --- | --- | ---: | --- |
| **M1** | Weeks 1-5 | $14,000 | IBBIS Common Mechanism schema adapter, HHS 2023 `<= 50 nt` split-order & synonymous-codon calibration harness, privacy-preserving Merkle receipt CLI. |
| **M2** | Weeks 6-11 | $14,000 | AIxBio multi-turn/encoding jailbreak verifier, tiered-access KYC/MFA policy auditor, benchtop online-lease attestation suite. |
| **M3** | Weeks 12-16 | $12,000 | Pre-registered rule-in uplift eval verifier, SARIF `2.1.0` GitHub/CI integration kit, independent red-team documentation, public `v1.1` release. |
| **Total (Full)** | **16 Weeks** | **$40,000** | Complete MIT dual-runtime toolkit, benchmarks, CI actions, and provider integration guides (`0%` indirect overhead). |
| **Phase-1 Pilot Opt.** | **6 Weeks** | **$18,000** | Standalone M1 screening verifier + AIxBio classifier operating-point gate + provider pilot adapter for rapid real-world validation. |

## 4. Shipped Execution Evidence (v1.0.0 Live Today)

- **Repository (MIT)**: `https://github.com/duongynhi000006-tech/synthscreenproof-mcp`
- **Stateless MCP Endpoint**: `https://synthscreenproof-mcp.pages.dev` (`/health`, `/.well-known/mcp/server-card.json`, `POST /mcp`)
- **1-Page Proposal PDF**: `https://synthscreenproof-mcp.pages.dev/SynthScreenProof_MCP_Coefficient_Biosecurity_40k_Proposal.pdf`
- **Verified Engineering Quality**: Bit-exact `JS == Python` `10/10` canonical suite digest, `45/45` exhaustive RFC 6962 Merkle proofs, complete 64-codon 6-frame translator & strand-invariant `k`-mer stitch detector, strict fail-closed integer validation, pre-import companion SHA-256 pinning, and `48h` CVD policy (`SECURITY.md`).
