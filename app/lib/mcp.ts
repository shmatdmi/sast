import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";
import { MAX_ARCHIVE_FILES } from "./archive.ts";
import { MAX_SCAN_JSON_BYTES } from "./scan-json.ts";

type ApiHandler = (request: Request) => Promise<Response>;
type McpApi = { scanSources: ApiHandler; getScans: ApiHandler };

// Requests are dispatched to local handlers, never to a URL supplied by a client.
function apiRequest(path: string, authorization: string, body?: unknown) {
  return new Request(`http://codesentry.internal${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: { authorization, ...(body === undefined ? {} : { "content-type": "application/json" }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}

async function toolResult(response: Response) {
  const data: unknown = await response.json();
  return { content: [{ type: "text" as const, text: JSON.stringify(data) }], ...(response.ok ? {} : { isError: true }) };
}

export function createMcpServer(authorization: string, api: McpApi, version: string) {
  const server = new McpServer({ name: "codesentry-sast", version }, {
    instructions: "Scan supplied source files or inspect saved CodeSentry SAST scans. scan_sources creates a stored scan. Source files are supplied by the client; this server cannot access its filesystem or clone repositories.",
    maxToolInputElements: 5000,
  });

  server.registerTool("scan_sources", {
    title: "Scan source files",
    description: "Analyze source files supplied in the request and save the result to scan history. Does not clone a Git repository or read local files.",
    inputSchema: {
      projectName: z.string().min(1).max(512).describe("Project name"),
      release: z.string().describe("Release: 2–4 Latin letters, a hyphen, and a number from 1 to 9999, for example TEST-1"),
      commitHash: z.string().optional().describe("Optional Git commit hash"),
      files: z.array(z.object({ name: z.string().min(1).max(512), code: z.string() })).min(1).max(MAX_ARCHIVE_FILES).describe("Source files with relative names and UTF-8 code"),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  }, async (args) => toolResult(await api.scanSources(apiRequest("/api/scans/json", authorization, args))));

  server.registerTool("list_scans", {
    title: "List scans",
    description: "List up to 50 recent saved scans; optionally search by project name or release.",
    inputSchema: { query: z.string().max(100).optional().describe("Optional project name or release search") },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, async ({ query }) => {
    const params = new URLSearchParams();
    if (query) params.set("q", query);
    return toolResult(await api.getScans(apiRequest(`/api/scans?${params}`, authorization)));
  });

  server.registerTool("get_scan", {
    title: "Get scan details",
    description: "Get a saved scan and its findings by scan ID.",
    inputSchema: { scanId: z.string().uuid().describe("Scan UUID returned by scan_sources or list_scans") },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  }, async ({ scanId }) => {
    const params = new URLSearchParams({ id: scanId });
    return toolResult(await api.getScans(apiRequest(`/api/scans?${params}`, authorization)));
  });
  return server;
}

export async function handleMcpRequest(request: Request, api: McpApi, version: string) {
  const authorization = request.headers.get("authorization") ?? "";
  const server = createMcpServer(authorization, api, version);
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
    // Leave space for the MCP envelope while preserving the API's own input limit.
    maxRequestBodySize: MAX_SCAN_JSON_BYTES + 128 * 1024,
  });
  try {
    await server.connect(transport);
    return await transport.handleRequest(request);
  } finally {
    await server.close();
  }
}
