// SynthScreenProof-MCP v1.0.0 - Cloudflare Pages Stateless Health Endpoint
import { buildHealthPayload } from "../lib/synthscreen_mcp_core.mjs";

const BASE_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, OPTIONS",
  "access-control-allow-headers": "content-type",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff"
};

export async function onRequest(context) {
  const method = String(context && context.request && context.request.method || "").toUpperCase();
  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: BASE_HEADERS });
  }
  if (method !== "GET") {
    return new Response(JSON.stringify({ ok: false, error: "METHOD_NOT_ALLOWED" }), {
      status: 405,
      headers: { ...BASE_HEADERS, allow: "GET, OPTIONS" }
    });
  }
  return new Response(JSON.stringify(buildHealthPayload()), { status: 200, headers: BASE_HEADERS });
}
