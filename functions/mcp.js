// SynthScreenProof-MCP v1.0.0 - Cloudflare Pages Stateless MCP JSON-RPC 2.0 Endpoint
import { MAX_BODY_BYTES, handleMcpJsonRpc } from "../lib/synthscreen_mcp_core.mjs";

const UTF8_ENC = new TextEncoder();

const BASE_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "POST, OPTIONS",
  "access-control-allow-headers": "content-type, mcp-session-id",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff"
};

export async function onRequest(context) {
  const req = context && context.request;
  const method = String(req && req.method || "").toUpperCase();
  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: BASE_HEADERS });
  }
  if (method !== "POST") {
    return new Response(JSON.stringify({ ok: false, error: "METHOD_NOT_ALLOWED" }), {
      status: 405,
      headers: { ...BASE_HEADERS, allow: "POST, OPTIONS" }
    });
  }

  const clHeader = req.headers && typeof req.headers.get === "function" ? req.headers.get("content-length") : null;
  if (clHeader !== null && /^[0-9]+$/.test(String(clHeader).trim())) {
    if (Number(clHeader) > MAX_BODY_BYTES) {
      return new Response(JSON.stringify({ ok: false, error: "PAYLOAD_TOO_LARGE", maxBytes: MAX_BODY_BYTES }), {
        status: 413,
        headers: BASE_HEADERS
      });
    }
  }

  const rawText = await req.text();
  if (UTF8_ENC.encode(rawText).length > MAX_BODY_BYTES) {
    return new Response(JSON.stringify({ ok: false, error: "PAYLOAD_TOO_LARGE", maxBytes: MAX_BODY_BYTES }), {
      status: 413,
      headers: BASE_HEADERS
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (_) {
    return new Response(JSON.stringify({ ok: false, error: "INVALID_JSON" }), {
      status: 400,
      headers: BASE_HEADERS
    });
  }

  const out = handleMcpJsonRpc(parsed);
  if (out.status === 202 || out.body === null) {
    return new Response(null, { status: 202, headers: BASE_HEADERS });
  }
  return new Response(JSON.stringify(out.body), { status: out.status, headers: BASE_HEADERS });
}
