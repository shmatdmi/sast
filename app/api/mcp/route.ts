import { requireApiUser } from "../../lib/auth";
import { handleMcpRequest } from "../../lib/mcp";
import { appVersion } from "../../lib/version";
import { POST as scanSources } from "../scans/json/route";
import { GET as getScans } from "../scans/route";

async function handle(request: Request) {
  const origin = request.headers.get("origin");
  if (origin !== null && origin !== new URL(request.url).origin) {
    return Response.json({ error: "Недопустимый Origin" }, { status: 403, headers: { "cache-control": "no-store" } });
  }
  // MCP accepts bearer credentials only; a browser cookie is not sufficient.
  if (!request.headers.has("authorization")) {
    return Response.json({ error: "Требуется Bearer-токен" }, { status: 401, headers: { "www-authenticate": "Bearer", "cache-control": "no-store" } });
  }
  try {
    const auth = await requireApiUser(request);
    if ("response" in auth) {
      auth.response.headers.set("cache-control", "no-store");
      return auth.response;
    }
    // This server is stateless and does not offer an unsolicited SSE stream.
    if (request.method !== "POST") {
      return new Response(null, { status: 405, headers: { allow: "POST", "cache-control": "no-store" } });
    }
    const response = await handleMcpRequest(request, { scanSources, getScans }, appVersion);
    response.headers.set("cache-control", "no-store");
    return response;
  } catch (error) {
    console.error("MCP request failed", error);
    return Response.json({ error: "MCP временно недоступен" }, { status: 500, headers: { "cache-control": "no-store" } });
  }
}

export const POST = handle;
export const GET = handle;
export const DELETE = handle;
