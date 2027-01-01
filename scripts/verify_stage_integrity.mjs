// Stage 1 Integrity, Purity & Biosecurity Custody Verifier
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const STAGE_ROOT = path.resolve(__dirname, "..");

const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;
const EDGE_IMPURITY_RE = /\bBuffer\b|node:|process\./;

function walkStage(root) {
  const errors = [];
  const files = [];
  let totalBytes = 0;

  function rec(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      const st = fs.lstatSync(full);
      const rel = path.relative(root, full).split(path.sep).join("/");
      if (WINDOWS_RESERVED.test(ent.name)) errors.push(`WRAN_VIOLATION:${rel}`);
      if (st.isSymbolicLink()) {
        errors.push(`SYMLINK_FORBIDDEN:${rel}`);
        continue;
      }
      if (st.isDirectory()) {
        if (ent.name === ".git" || ent.name === "__pycache__" || ent.name === "node_modules") {
          errors.push(`FORBIDDEN_DIR:${rel}`);
          continue;
        }
        rec(full);
      } else if (st.isFile()) {
        const buf = fs.readFileSync(full);
        totalBytes += buf.length;
        const sha = crypto.createHash("sha256").update(buf).digest("hex");
        files.push({ rel, sha, bytes: buf.length, buf });
      }
    }
  }

  rec(root);
  files.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  return { files, totalBytes, errors };
}

function checkAsciiLf(f, errors) {
  for (let i = 0; i < f.buf.length; i++) {
    const b = f.buf[i];
    if (b === 0x0d) {
      errors.push(`CRLF_FOUND:${f.rel}`);
      break;
    }
    if (b > 0x7e || (b < 0x20 && b !== 0x0a && b !== 0x09)) {
      errors.push(`NON_ASCII_BYTE:${f.rel}:offset=${i}:byte=0x${b.toString(16)}`);
      break;
    }
  }
}

function main() {
  const { files, totalBytes, errors } = walkStage(STAGE_ROOT);
  const byRel = new Map();
  for (const f of files) {
    byRel.set(f.rel, f);
    checkAsciiLf(f, errors);
  }

  // Edge runtime purity
  for (const rel of [
    "lib/synthscreen_crypto.mjs",
    "lib/synthscreen_engine.mjs",
    "lib/synthscreen_mcp_core.mjs",
    "functions/health.js",
    "functions/mcp.js"
  ]) {
    const f = byRel.get(rel);
    if (!f) errors.push(`MISSING_EDGE_FILE:${rel}`);
    else if (EDGE_IMPURITY_RE.test(f.buf.toString("utf8"))) errors.push(`EDGE_IMPURITY:${rel}`);
  }

  // Static headers & HTML purity (allow CF Pages catch-all route "/*", forbid // or /* ... */ comments)
  const hdrs = byRel.get("public/_headers");
  if (!hdrs) errors.push("MISSING_HEADERS");
  else {
    const hTxt = hdrs.buf.toString("utf8");
    if (/^\s*\/\//m.test(hTxt) || /\/\*[\s\S]*\*\//.test(hTxt)) {
      errors.push("NON_HASH_COMMENT_IN_HEADERS");
    }
  }

  const idx = byRel.get("public/index.html");
  if (!idx) errors.push("MISSING_INDEX_HTML");
  else {
    const txt = idx.buf.toString("utf8");
    if (/<script\b/i.test(txt)) errors.push("SCRIPT_TAG_IN_INDEX_HTML");
    if (/https?:\/\//i.test(txt)) errors.push("EXTERNAL_URL_IN_INDEX_HTML");
  }

  // Fixtures zero-real-pathogen check
  const fix = byRel.get("fixtures/calibration_vectors.json");
  if (!fix) errors.push("MISSING_FIXTURES");
  else {
    const obj = JSON.parse(fix.buf.toString("utf8"));
    if (obj.synthetic_calibration_fixture !== true || obj.contains_real_pathogen_sequences !== false) {
      errors.push("FIXTURE_PROVENANCE_INVALID");
    }
  }

  // Companion pins inside CLI
  const cli = byRel.get("scripts/synthscreen_cli.mjs");
  if (!cli) errors.push("MISSING_CLI");
  else {
    const cliTxt = cli.buf.toString("utf8");
    for (const rel of ["lib/synthscreen_crypto.mjs", "lib/synthscreen_engine.mjs", "lib/synthscreen_mcp_core.mjs"]) {
      const f = byRel.get(rel);
      if (f && !cliTxt.includes(`"${rel}": "${f.sha}"`)) {
        errors.push(`CLI_COMPANION_PIN_DRIFT:${rel}`);
      }
    }
  }

  // SHA256SUMS.txt custody
  const sums = byRel.get("SHA256SUMS.txt");
  if (!sums) errors.push("SHA256SUMS_MISSING");
  else {
    const tracked = files.filter((f) => f.rel !== "SHA256SUMS.txt");
    const expected = tracked.map((f) => `${f.sha}  ${f.rel}\n`).join("");
    if (sums.buf.toString("utf8") !== expected) errors.push("SHA256SUMS_MISMATCH");
  }

  const inclSha = crypto
    .createHash("sha256")
    .update(Buffer.from(files.map((f) => `${f.sha}  ${f.rel}\n`).join(""), "ascii"))
    .digest("hex");

  const out = {
    ok: errors.length === 0,
    files_total: files.length,
    tracked_files: files.filter((f) => f.rel !== "SHA256SUMS.txt").length,
    total_bytes: totalBytes,
    sha256sums_sha256: sums ? sums.sha : null,
    inclusive_sha256: inclSha,
    errors
  };
  process.stdout.write(JSON.stringify(out, null, 2) + "\n");
  process.exitCode = out.ok ? 0 : 1;
}

main();
