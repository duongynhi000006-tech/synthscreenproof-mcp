// SynthScreenProof-MCP v1.0.0 - Hardened Offline CLI with Pre-Import Companion SHA-256 Pinning
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const STAGE_ROOT = path.resolve(__dirname, "..");

export const COMPANION_SHA256_PINS = Object.freeze({
  "lib/synthscreen_crypto.mjs": "4ff64ffb1247084843003fc781237ee15179e6e32ee7a2227b632785f31eb4a2",
  "lib/synthscreen_engine.mjs": "a766511c9344e8569d06b9eb42bc697834804841b4866e133fbd8ecb99eecd47",
  "lib/synthscreen_mcp_core.mjs": "9a7f88aa2d409e3a175b856ba1727744e031398e981b06aa34f968021a90c286"
});

const FORBIDDEN_ENV_KEYS = [
  "VAST_API_KEY",
  "VASTAI_API_KEY",
  "RUNPOD_API_KEY",
  "LAMBDA_API_KEY",
  "MODAL_TOKEN_SECRET",
  "AWS_SECRET_ACCESS_KEY",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "STRIPE_SECRET_KEY",
  "GITHUB_TOKEN",
  "GH_TOKEN",
  "CLOUDFLARE_API_TOKEN"
];

function failClosed(code, errTag, detail) {
  process.stderr.write(JSON.stringify({ ok: false, error: errTag, detail }) + "\n");
  process.exit(code);
}

function checkForbiddenEnv() {
  for (const k of FORBIDDEN_ENV_KEYS) {
    if (process.env[k] && String(process.env[k]).trim().length > 0) {
      failClosed(2, "FORBIDDEN_SECRET_OR_PAID_GPU_ENV", k);
    }
  }
}

function validateOutJsonPath(outPath) {
  if (typeof outPath !== "string" || outPath.trim().length === 0) {
    failClosed(2, "INVALID_OUT_JSON_PATH", "empty path");
  }
  const norm = outPath.replace(/\\/g, "/");
  const lower = norm.toLowerCase();
  if (!lower.endsWith(".json")) {
    failClosed(2, "OUT_JSON_MUST_END_WITH_JSON", outPath);
  }
  if (/^(\/etc|\/root|\/proc|\/sys|\/boot|\/usr|\/var|c:\/windows|c:\/users)/i.test(norm)) {
    failClosed(2, "OUT_JSON_FORBIDDEN_SYSTEM_PATH", outPath);
  }
  const base = path.basename(lower);
  if (/(secret|passwd|cred|kaggle|env|key)/i.test(base)) {
    failClosed(2, "OUT_JSON_FORBIDDEN_KEYWORD", base);
  }
}

function verifyCompanionFile(relPath, expectedSha) {
  const fullPath = path.join(STAGE_ROOT, ...relPath.split("/"));
  let st;
  try {
    st = fs.lstatSync(fullPath);
  } catch (_) {
    failClosed(2, "COMPANION_MISSING", relPath);
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    failClosed(2, "COMPANION_SYMLINK_OR_NONFILE", relPath);
  }
  if (process.platform !== "win32" && (st.mode & 0o002) !== 0) {
    failClosed(2, "COMPANION_WORLD_WRITABLE", relPath);
  }
  const openFlags = fs.constants.O_RDONLY | (process.platform !== "win32" && fs.constants.O_NOFOLLOW ? fs.constants.O_NOFOLLOW : 0);
  let fd;
  let buf;
  try {
    fd = fs.openSync(fullPath, openFlags);
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) {
      failClosed(2, "COMPANION_SYMLINK_OR_NONFILE", relPath);
    }
    if (process.platform !== "win32" && (fst.mode & 0o002) !== 0) {
      failClosed(2, "COMPANION_WORLD_WRITABLE", relPath);
    }
    buf = fs.readFileSync(fd);
  } catch (err) {
    failClosed(2, "COMPANION_OPEN_FAILED", `${relPath}: ${err.code || err.message}`);
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch (_) {}
    }
  }
  const actualSha = crypto.createHash("sha256").update(buf).digest("hex");
  if (actualSha !== expectedSha) {
    failClosed(2, "COMPANION_SHA256_MISMATCH", `${relPath}: expected=${expectedSha} actual=${actualSha}`);
  }
  return fullPath;
}

function verifyAllCompanionsPreImport() {
  const verified = {};
  for (const [rel, sha] of Object.entries(COMPANION_SHA256_PINS)) {
    verified[rel] = verifyCompanionFile(rel, sha);
  }
  return verified;
}

function emitOutput(obj, outJson) {
  const txt = JSON.stringify(obj, null, 2) + "\n";
  if (outJson) {
    fs.writeFileSync(outJson, txt, "ascii");
  }
  process.stdout.write(txt);
}

async function main() {
  checkForbiddenEnv();

  const argv = process.argv.slice(2);
  if (argv.length === 0) {
    failClosed(3, "ZERO_ARGS_HOLD", "Specify --version, --verify-only, --self-test, or --cross-engine-digest");
  }

  let mode = null;
  let outJson = null;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--out-json") {
      if (i + 1 >= argv.length) failClosed(2, "MISSING_OUT_JSON_VALUE", arg);
      outJson = argv[++i];
      validateOutJsonPath(outJson);
    } else if (arg === "--version" || arg === "--verify-only" || arg === "--self-test" || arg === "--cross-engine-digest") {
      if (mode !== null) failClosed(2, "DUPLICATE_MODE_FLAG", arg);
      mode = arg;
    } else {
      failClosed(2, "UNKNOWN_FLAG", arg);
    }
  }

  if (mode === null) {
    failClosed(2, "MISSING_MODE_FLAG", "No action flag provided");
  }

  const companionPaths = verifyAllCompanionsPreImport();

  if (mode === "--verify-only") {
    emitOutput({ ok: true, mode: "verify-only", companions_verified: Object.keys(companionPaths).length, pins: COMPANION_SHA256_PINS }, outJson);
    return;
  }

  const cryptoMod = await import(pathToFileURL(companionPaths["lib/synthscreen_crypto.mjs"]).href);
  const engineMod = await import(pathToFileURL(companionPaths["lib/synthscreen_engine.mjs"]).href);
  const mcpMod = await import(pathToFileURL(companionPaths["lib/synthscreen_mcp_core.mjs"]).href);

  if (mode === "--version") {
    emitOutput({
      ok: true,
      name: mcpMod.SERVER_INFO.name,
      version: engineMod.VERSION,
      protocolVersion: mcpMod.PROTOCOL_VERSION,
      rules: engineMod.RULE_COUNTS,
      tools: mcpMod.MCP_TOOLS.length,
      contains_real_pathogen_sequences: false
    }, outJson);
    return;
  }

  const vecPath = path.join(STAGE_ROOT, "fixtures", "calibration_vectors.json");
  const vecs = JSON.parse(fs.readFileSync(vecPath, "utf8"));

  const bundle = {
    scrn_valid: engineMod.verifySynthesisScreening(vecs.scrn_valid),
    scrn_vulnerable: engineMod.verifySynthesisScreening(vecs.scrn_vulnerable),
    aibg_valid: engineMod.verifyAixbioMisuseSafeguards(vecs.aibg_valid),
    aibg_vulnerable: engineMod.verifyAixbioMisuseSafeguards(vecs.aibg_vulnerable),
    biev_valid: engineMod.verifyAixbioEvalIntegrity(vecs.biev_valid),
    biev_vulnerable: engineMod.verifyAixbioEvalIntegrity(vecs.biev_vulnerable),
    bios_vulnerable: engineMod.auditBioInfraConfig(vecs.bios_vulnerable_config, "biosec/vuln.yaml", { format: "sarif" }),
    bios_hardened: engineMod.auditBioInfraConfig(vecs.bios_hardened_config, "biosec/hardened.yaml", { format: "sarif" }),
    bios_comment_trap: engineMod.auditBioInfraConfig(vecs.bios_comment_trap_config, "biosec/trap.yaml", { format: "json" }),
    rules: engineMod.listSynthScreenRules()
  };
  const crossDigest = cryptoMod.sha256Hex(cryptoMod.canonicalJson(bundle));

  if (mode === "--cross-engine-digest") {
    emitOutput({
      ok: true,
      synthetic_calibration_fixture: vecs.synthetic_calibration_fixture === true,
      contains_real_pathogen_sequences: vecs.contains_real_pathogen_sequences === false ? false : true,
      sections: Object.keys(bundle).length,
      cross_engine_sha256: crossDigest
    }, outJson);
    return;
  }

  if (mode === "--self-test") {
    const checks = {
      scrn_valid_ok: bundle.scrn_valid.ok === true && bundle.scrn_valid.score === 100,
      scrn_vuln_6: bundle.scrn_vulnerable.findings.length === 6,
      aibg_valid_ok: bundle.aibg_valid.ok === true && bundle.aibg_valid.score === 100,
      aibg_vuln_6: bundle.aibg_vulnerable.findings.length === 6,
      biev_valid_ok: bundle.biev_valid.ok === true && bundle.biev_valid.score === 100,
      biev_vuln_6: bundle.biev_vulnerable.findings.length === 6,
      bios_vuln_16: bundle.bios_vulnerable.findings.length === 16 && bundle.bios_vulnerable.sarif.version === "2.1.0",
      bios_hardened_ok: bundle.bios_hardened.ok === true && bundle.bios_hardened.score === 100,
      bios_comment_trap_0fp: bundle.bios_comment_trap.ok === true && bundle.bios_comment_trap.findings.length === 0,
      rules_34: bundle.rules.returned === 34,
      zero_real_pathogens: vecs.synthetic_calibration_fixture === true && vecs.contains_real_pathogen_sequences === false
    };
    const allPass = Object.values(checks).every(Boolean);
    emitOutput({
      ok: allPass,
      synthetic_calibration_fixture: vecs.synthetic_calibration_fixture === true,
      contains_real_pathogen_sequences: false,
      cross_engine_sha256: crossDigest,
      checks
    }, outJson);
    if (!allPass) process.exit(1);
  }
}

const isEntrypoint = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isEntrypoint) {
  main().catch((err) => {
    failClosed(1, "CLI_RUNTIME_ERROR", err && err.message ? err.message : String(err));
  });
}
