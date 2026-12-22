import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve, join } from "node:path";
import { gzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { setTimeout as delay } from "node:timers/promises";
import postgres from "postgres";
import { zipSync, strToU8 } from "fflate";

const address = new URL(process.env.API_TEST_DATABASE_URL ?? "http://missing-test-database");
assert.equal(address.hostname, "127.0.0.1");
assert.equal(address.pathname, "/sast_test");
const client = postgres(address.toString(), { max: 1, onnotice: () => {} });
const hash = value => createHash("sha256").update(value).digest("hex");
const execute = (file, env) => new Promise((resolveResult, reject) => {
  let output = "";
  const child = spawn(process.execPath, [file], { windowsHide: true, env: { ...process.env, ...env } });
  child.stdout.on("data", chunk => { output += chunk; });
  child.stderr.on("data", chunk => { output += chunk; });
  child.once("error", reject);
  child.once("close", code => resolveResult({ code, output }));
});

test("minimal runtime preserves Drizzle history, transactions, HTTP, authentication, scans and assets", { timeout: 180000 }, async () => {
  const folder = await mkdtemp(join(tmpdir(), "sast-runtime-test-"));
  let server;
  try {
    const first = "CREATE TABLE legacy_runtime (id integer PRIMARY KEY);";
    const second = "INSERT INTO legacy_runtime VALUES (1);\n--> statement-breakpoint\nDO $$ BEGIN IF 'Привет; мир' = '' THEN RAISE EXCEPTION 'bad'; END IF; END $$;";
    await client.unsafe('CREATE SCHEMA drizzle; CREATE TABLE drizzle.__drizzle_migrations (id SERIAL PRIMARY KEY, hash text NOT NULL, created_at bigint);' + first);
    await client`INSERT INTO drizzle.__drizzle_migrations (hash, created_at) VALUES (${hash(first)}, 100)`;
    const statistics = `CREATE TEMP TABLE sast_rule_extension (id integer) ON COMMIT DROP;
INSERT INTO sast_rule_extension SELECT generate_series(1, 1000);
--> statement-breakpoint
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_stats WHERE schemaname LIKE 'pg_temp_%'
    AND tablename = 'sast_rule_extension' AND attname = 'id' AND histogram_bounds IS NOT NULL) THEN
    RAISE EXCEPTION 'Catalog extension statistics are missing before final joins';
  END IF;
END $$;`;
    const secondWithStatistics = second + "\n--> statement-breakpoint\n" + statistics;
    const entries = [{ tag: "first", when: 100, hash: hash(first) }, { tag: "second", when: 200, hash: hash(secondWithStatistics) }];
    // Missing first.gz proves already applied migrations are not loaded again.
    await writeFile(join(folder, "manifest.json"), JSON.stringify({ entries }));
    await writeFile(join(folder, "second.sql.gz"), gzipSync(secondWithStatistics));
    const env = { MIGRATIONS_DIR: folder, DATABASE_URL: address.toString() };
    const migration = resolve("runtime-image/runtime/migrate.mjs");
    const applied = await execute(migration, env);
    assert.equal(applied.code, 0, applied.output);
    assert.deepEqual([...(await client`SELECT hash, created_at::int FROM drizzle.__drizzle_migrations ORDER BY created_at`)], entries.map(entry => ({ hash: entry.hash, created_at: entry.when })));
    assert.equal((await execute(migration, env)).code, 0);
    assert.equal((await client`SELECT count(*)::int AS count FROM legacy_runtime`)[0].count, 1);
    const invalid = "INSERT INTO legacy_runtime VALUES (2);\n--> statement-breakpoint\nSELECT missing_runtime_column FROM legacy_runtime;";
    await writeFile(join(folder, "invalid.sql.gz"), gzipSync(invalid));
    await writeFile(join(folder, "manifest.json"), JSON.stringify({ entries: [...entries, { tag: "invalid", when: 300, hash: hash(invalid) }] }));
    assert.notEqual((await execute(migration, env)).code, 0);
    assert.equal((await client`SELECT count(*)::int AS count FROM legacy_runtime`)[0].count, 1);
    assert.equal((await client`SELECT count(*)::int AS count FROM drizzle.__drizzle_migrations`)[0].count, 2);

    const journal = JSON.parse(await readFile("drizzle/meta/_journal.json", "utf8"));
    for (const entry of journal.entries.filter(entry => entry.idx <= 4 || entry.tag === "0015_scan_metadata")) {
      const sql = await readFile(`drizzle/${entry.tag}.sql`, "utf8");
      await client.begin(async tx => {
        for (const statement of sql.split("--> statement-breakpoint").filter(sql => sql.trim())) await tx.unsafe(statement);
      });
    }
    const probe = createServer();
    await new Promise(resolveListen => probe.listen(0, "127.0.0.1", resolveListen));
    const port = probe.address().port;
    await new Promise(resolveClose => probe.close(resolveClose));
    let logs = "";
    server = spawn(process.execPath, ["runtime/start.mjs", "--hostname", "127.0.0.1", "--port", String(port)], {
      cwd: resolve("runtime-image"), windowsHide: true,
      env: { ...process.env, DATABASE_URL: address.toString(), NODE_ENV: "production", INITIAL_ADMIN_USERNAME: "runtime-admin", INITIAL_ADMIN_PASSWORD: "runtime-test-password", AUTH_COOKIE_SECURE: "false" },
    });
    server.stdout.on("data", chunk => { logs = (logs + chunk).slice(-8000); });
    server.stderr.on("data", chunk => { logs = (logs + chunk).slice(-8000); });
    const origin = `http://127.0.0.1:${port}`;
    let health;
    for (let attempt = 0; attempt < 180; attempt++) {
      try { health = await fetch(`${origin}/api/health`); if (health.status === 200) break; } catch {}
      if (server.exitCode !== null || logs.includes("ERR_UNSUPPORTED_ESM_URL_SCHEME")) break;
      await delay(500);
    }
    assert.equal(health?.status, 200, logs);
    const status = await health.json();
    assert.equal(status.database, "connected");
    const login = await fetch(`${origin}/api/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "runtime-admin", password: "runtime-test-password" }) });
    assert.equal(login.status, 200);
    const { access_token: accessToken } = await login.clone().json();
    const cookie = login.headers.get("set-cookie").split(";")[0];
    const page = await fetch(origin, { headers: { cookie } });
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.ok(html.includes(status.version));
    assert.match(html, /200007/);
    const asset = html.match(/(?:src|href)="([^" ]+\.(?:css|js))"/);
    assert.ok(asset);
    assert.equal((await fetch(new URL(asset[1], origin))).status, 200, asset[1]);
    const instructions = await fetch(`${origin}/instructions`, { headers: { cookie } });
    assert.equal(instructions.status, 200);
    assert.match(await instructions.text(), /Подключите AI-ассистента/);
    const mcp = payload => fetch(`${origin}/api/mcp`, { method: "POST", headers: {
      authorization: `Bearer ${accessToken}`, "content-type": "application/json", accept: "application/json, text/event-stream",
    }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, ...payload }) });
    assert.equal((await fetch(`${origin}/api/mcp`, { headers: { authorization: `Bearer ${accessToken}`, accept: "text/event-stream" } })).status, 405);
    assert.equal((await fetch(`${origin}/api/mcp`, { method: "DELETE", headers: { authorization: `Bearer ${accessToken}` } })).status, 405);
    const initialized = await mcp({ method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "runtime-test", version: "1.0.0" } } });
    assert.equal(initialized.status, 200);
    assert.equal(initialized.headers.get("cache-control"), "no-store");
    assert.equal((await initialized.json()).result.serverInfo.version, status.version);
    const mcpTools = await mcp({ method: "tools/list" });
    assert.deepEqual((await mcpTools.json()).result.tools.map(tool => tool.name).sort(), ["get_scan", "list_scans", "scan_sources"]);
    const mcpScan = await mcp({ method: "tools/call", params: { name: "scan_sources", arguments: {
      projectName: "Runtime MCP", release: "MCP-1", files: [{ name: "app.js", code: "eval(input)" }],
    } } });
    const mcpResult = (await mcpScan.json()).result;
    assert.notEqual(mcpResult.isError, true);
    assert.ok(JSON.parse(mcpResult.content[0].text).scanId);
    const scan = await fetch(`${origin}/api/scans/json`, { method: "POST", headers: { cookie, "content-type": "application/json" }, body: JSON.stringify({ projectName: "Minimal runtime", release: "TEST-200", files: [{ name: "app.php", code: "system(rtrim($_GET['value']))" }] }) });
    assert.equal(scan.status, 201);
    const result = await scan.json();
    assert.ok(result.findings.some(finding => finding.ruleId === "XFORM_HTTPPHP021_rtrim"));
    const saved = await fetch(`${origin}/api/scans?id=${result.scanId}`, { headers: { cookie } });
    assert.equal(saved.status, 200);
    assert.equal((await saved.json()).findings.length, result.findings.length);
    const upload = async (bytes, name) => {
      const form = new FormData();
      form.set("archive", new Blob([bytes], { type: "application/zip" }), name);
      form.set("release", "TEST-12");
      return fetch(`${origin}/api/scans/archive`, { method: "POST", headers: { cookie }, body: form });
    };
    // Exercise real multipart HTTP above the former 10 MiB ZIP / 11 MiB framework limits.
    const largeZip = zipSync({ "src/ok.php": strToU8("<?php echo 'ok';"), "assets/ignored.bin": new Uint8Array(12 * 1024 * 1024) }, { level: 0 });
    const uploaded = await upload(largeZip, "large-project.zip");
    assert.equal(uploaded.status, 201, await uploaded.clone().text());
    const archiveResult = await uploaded.json();
    assert.equal(archiveResult.filesScanned, 1);
    assert.equal((await fetch(`${origin}/api/scans?id=${archiveResult.scanId}`, { headers: { cookie } })).status, 200);
    const oversized = await upload(new Uint8Array(210 * 1024 * 1024 + 1), "oversized.zip");
    assert.equal(oversized.status, 413);
    assert.match((await oversized.json()).error, /210/);
    if (process.env.SAST_ARCHIVE_TEST_FILE) {
      const supplied = await upload(await readFile(process.env.SAST_ARCHIVE_TEST_FILE), "supplied-project.zip");
      assert.equal(supplied.status, 201, await supplied.clone().text());
      const checked = await supplied.json();
      assert.ok(checked.filesScanned > 0);
      console.log(`Supplied archive verified over HTTP: ${checked.filesScanned} files, ${checked.skippedFiles} skipped, status 201.`);
    }
    console.log(`Minimal runtime verified: version ${status.version}, 200007 rules, database connected.`);
  } finally {
    if (server && server.exitCode === null) {
      const stopped = new Promise(resolveStop => server.once("close", resolveStop));
      server.kill();
      await stopped;
    }
    await client.end();
    await rm(folder, { recursive: true, force: true });
  }
});
