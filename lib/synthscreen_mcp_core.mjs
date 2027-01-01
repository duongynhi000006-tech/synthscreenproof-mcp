// SynthScreenProof-MCP v1.0.0 - Pure Web-Standard MCP 2025-03-26 JSON-RPC 2.0 Core (5 Stateless Tools)
import {
  RULE_COUNTS,
  VERSION,
  auditBioInfraConfig,
  listSynthScreenRules,
  verifyAixbioEvalIntegrity,
  verifyAixbioMisuseSafeguards,
  verifySynthesisScreening
} from "./synthscreen_engine.mjs";

export const PROTOCOL_VERSION = "2025-03-26";
export const MAX_BODY_BYTES = 65536;

export const SERVER_INFO = Object.freeze({
  name: "synthscreenproof-mcp",
  version: VERSION,
  title: "SynthScreenProof-MCP Biosecurity Screening & AIxBio Safeguard Verifier",
  homepage: "https://synthscreenproof-mcp.pages.dev"
});

export const MCP_TOOLS = Object.freeze([
  {
    name: "synthscreen_verify_screening",
    description: "Verify HHS 2023 <= 50 nt nucleic-acid synthesis screening, split-order canonical k-mer stitch detection, synonymous codon-recoding parity, KYC, RFC 6962 Merkle receipt (3-year retention), and benchtop synthesizer online lock (SCRN-01..06).",
    inputSchema: {
      type: "object",
      additionalProperties: true
    }
  },
  {
    name: "synthscreen_verify_aixbio_safeguards",
    description: "Verify AIxBio misuse classifier TPR/FPR operating points (exact integer bps), multi-turn/encoding jailbreak resilience, tiered access, pre-emission sequence gating, fine-tune retention, and HMAC policy lock (AIBG-01..06).",
    inputSchema: {
      type: "object",
      additionalProperties: true
    }
  },
  {
    name: "synthscreen_verify_eval_integrity",
    description: "Verify pre-registered rule-in AIxBio evaluation commitment, blinded control-arm BigInt micro-unit uplift halt trigger, anti-sandbagging elicitation, contamination hygiene, >= 2 independent red-teamers, and info-hazard redaction (BIEV-01..06).",
    inputSchema: {
      type: "object",
      additionalProperties: true
    }
  },
  {
    name: "synthscreen_audit_config",
    description: "Audit synthesis-screening, benchtop-device, and AIxBio guardrail configs across 16 comment-stripped static rules (BIOS-01..16) with OASIS SARIF 2.1.0 output.",
    inputSchema: {
      type: "object",
      properties: {
        config_text: { type: "string" },
        file_path: { type: "string" },
        format: { type: "string", enum: ["json", "sarif"] }
      },
      required: ["config_text"]
    }
  },
  {
    name: "synthscreen_list_rules",
    description: "List all 34 SynthScreenProof-MCP rules (6 SCRN + 6 AIBG + 6 BIEV + 16 BIOS), optionally filtered by pillar.",
    inputSchema: {
      type: "object",
      properties: {
        pillar: { type: "string", enum: ["SCRN", "AIBG", "BIEV", "BIOS"] }
      }
    }
  }
]);

function jsonRpcResult(id, result) {
  return { status: 200, body: { jsonrpc: "2.0", id, result } };
}

function jsonRpcError(id, code, message) {
  return { status: 200, body: { jsonrpc: "2.0", id: id === undefined ? null : id, error: { code, message } } };
}

export function handleMcpJsonRpc(reqObj) {
  if (!reqObj || typeof reqObj !== "object" || Array.isArray(reqObj) || reqObj.jsonrpc !== "2.0" || typeof reqObj.method !== "string") {
    return jsonRpcError(null, -32600, "Invalid JSON-RPC 2.0 request");
  }

  const { id, method, params } = reqObj;

  if (method === "notifications/initialized" || (method.startsWith("notifications/") && id === undefined)) {
    return { status: 202, body: null };
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: { tools: { listChanged: false } },
      serverInfo: SERVER_INFO
    });
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: MCP_TOOLS });
  }

  if (method === "tools/call") {
    if (!params || typeof params !== "object" || typeof params.name !== "string") {
      return jsonRpcError(id, -32602, "Missing tool name");
    }
    const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
    let payload;
    if (params.name === "synthscreen_verify_screening") {
      payload = verifySynthesisScreening(args);
    } else if (params.name === "synthscreen_verify_aixbio_safeguards") {
      payload = verifyAixbioMisuseSafeguards(args);
    } else if (params.name === "synthscreen_verify_eval_integrity") {
      payload = verifyAixbioEvalIntegrity(args);
    } else if (params.name === "synthscreen_audit_config") {
      payload = auditBioInfraConfig(args.config_text || "", args.file_path || "biosec/screening_policy.yaml", {
        format: args.format === "sarif" ? "sarif" : "json"
      });
    } else if (params.name === "synthscreen_list_rules") {
      payload = listSynthScreenRules(args.pillar || null);
    } else {
      return jsonRpcError(id, -32602, `Unknown tool: ${params.name}`);
    }

    return jsonRpcResult(id, {
      content: [{ type: "text", text: JSON.stringify(payload) }],
      structuredContent: payload,
      isError: false
    });
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}

export function buildHealthPayload() {
  return {
    ok: true,
    name: SERVER_INFO.name,
    version: VERSION,
    protocolVersion: PROTOCOL_VERSION,
    rules: { ...RULE_COUNTS },
    tools: MCP_TOOLS.length,
    outboundNetworkCalls: 0,
    zeroSecrets: true,
    containsRealPathogenSequences: false
  };
}
