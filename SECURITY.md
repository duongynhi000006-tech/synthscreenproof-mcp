# Security Policy and Coordinated Vulnerability Disclosure (CVD)

## Supported Versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Biosecurity Scope and Non-Dual-Use Guarantee

`SynthScreenProof-MCP` is strictly a **defensive compliance, screening-pipeline verification, and AIxBio safeguard auditing library**.

- It contains **zero real pathogen sequences**, **zero regulated select-agent databases**, and **zero biological synthesis or wet-lab instructions**.
- All bundled test vectors and calibration patterns are strictly synthetic non-biological sequences explicitly tagged `"synthetic_calibration_fixture": true` and `"contains_real_pathogen_sequences": false`.
- The engine performs **zero outbound network requests** and stores **zero customer order data, sequences, or API credentials**.

## Reporting a Vulnerability

Please report security vulnerabilities (bypass of screening-compliance checks, cryptographic verification defects, parser crashes, or sandbox escapes) privately via email:

- **Security Contact**: `duongynhi000005@gmail.com`
- **Subject Prefix**: `[SECURITY][SynthScreenProof-MCP]`
- **Acknowledgment SLA**: Within **48 hours** of receipt.
- **Triage and Remediation Target**: Critical and High defects patched within 7 calendar days; Medium and Low defects within 21 calendar days.

Please do not disclose unpatched vulnerabilities publicly prior to coordinated release.
