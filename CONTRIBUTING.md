# Contributing to SynthScreenProof-MCP

Thank you for helping strengthen open-source biosecurity screening verification and AIxBio safeguard auditing.

## Core Engineering Standards

1. **Zero Runtime Dependencies**: Core JavaScript modules (`lib/*.mjs`, `functions/*.js`) must use pure Web-Standard ECMAScript only with zero external packages and zero runtime-specific globals.
2. **Bit-Exact Dual-Runtime Parity**: Every verification rule and cryptographic primitive in `lib/` must remain bit-exact with its pure Python 3.10+ standard-library mirror in `python/synthscreen/` under `python3 -O -B -W error`.
3. **Strict Defensive Hygiene**: Never commit real pathogen sequences, regulated sequence databases, or actionable biological protocols. Use synthetic non-biological calibration fixtures only.
4. **Pure-ASCII LF & Fail-Closed Validation**: Keep all repository files Pure-ASCII with LF line endings and fail-closed integer/schema validation.

## Local Verification Commands

```bash
node scripts/verify_stage_integrity.mjs
node --test test/synthscreen.test.mjs
node scripts/synthscreen_cli.mjs --self-test
PYTHONPATH=python python3 -O -B -W error -m unittest discover -s python/tests -p "test_*.py"
```
