import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { handleMcpRequest } from "../app/lib/mcp.ts";

test("an MCP SDK client can discover tools, scan sources, and retrieve the saved result", async () => {
  const scanId = randomUUID();
  const calls = [];
  const api = {
    async scanSources(request) {
      calls.push({ type: "scan", authorization: request.headers.get("authorization"), body: await request.json() });
      return Response.json({ scanId, summary: { total: 1 } }, { status: 201 });
    },
    async getScans(request) {
      const url = new URL(request.url);
      calls.push({ type: "get", authorization: request.headers.get("authorization"), query: url.searchParams.toString() });
      return url.searchParams.has("id")
        ? Response.json({ id: scanId, findings: [{ title: "Test finding" }] })
        : Response.json([{ id: scanId, projectName: "Example" }]);
    },
  };
  const transport = new StreamableHTTPClientTransport(new URL("https://codesentry.test/api/mcp"), {
    requestInit: { headers: { authorization: "Bearer test-token" } },
    fetch: (input, init) => handleMcpRequest(new Request(input, init), api, "1.2.3-test"),
  });
  const client = new Client({ name: "integration-test", version: "1.0.0" });
  try {
    await client.connect(transport);
    assert.equal(client.getServerVersion().version, "1.2.3-test");
    assert.deepEqual((await client.listTools()).tools.map(tool => tool.name).sort(), ["get_scan", "list_scans", "scan_sources"]);
    const scanned = await client.callTool({ name: "scan_sources", arguments: {
      projectName: "Example", release: "TEST-1", files: [{ name: "src/main.js", code: "eval(input)" }],
    } });
    assert.equal(JSON.parse(scanned.content[0].text).scanId, scanId);
    assert.deepEqual(calls[0].body.files, [{ name: "src/main.js", code: "eval(input)" }]);
    const listed = await client.callTool({ name: "list_scans", arguments: { query: "Example & TEST-1" } });
    assert.equal(JSON.parse(listed.content[0].text)[0].id, scanId);
    assert.equal(new URLSearchParams(calls[1].query).get("q"), "Example & TEST-1");
    const details = await client.callTool({ name: "get_scan", arguments: { scanId } });
    assert.equal(JSON.parse(details.content[0].text).findings[0].title, "Test finding");
    assert.equal(new URLSearchParams(calls[2].query).get("id"), scanId);
    assert.ok(calls.every(call => call.authorization === "Bearer test-token"));
    const invalid = await client.callTool({ name: "get_scan", arguments: { scanId: "not-a-uuid" } });
    assert.equal(invalid.isError, true);
    assert.equal(calls.length, 3);
  } finally {
    await client.close();
  }
});

test("MCP tool results preserve API errors without presenting them as successful scans", async () => {
  const api = {
    scanSources: async () => Response.json({ error: "Invalid release" }, { status: 400 }),
    getScans: async () => Response.json({ error: "Scan not found" }, { status: 404 }),
  };
  const transport = new StreamableHTTPClientTransport(new URL("https://codesentry.test/api/mcp"), {
    fetch: (input, init) => handleMcpRequest(new Request(input, init), api, "test"),
  });
  const client = new Client({ name: "error-test", version: "1.0.0" });
  try {
    await client.connect(transport);
    const result = await client.callTool({ name: "scan_sources", arguments: {
      projectName: "Example", release: "invalid", files: [{ name: "app.js", code: "1" }],
    } });
    assert.equal(result.isError, true);
    assert.equal(JSON.parse(result.content[0].text).error, "Invalid release");
  } finally {
    await client.close();
  }
});
