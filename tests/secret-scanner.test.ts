import { strict as assert } from "node:assert";
import { test } from "node:test";
import { scanSecrets } from "../app/lib/secret-scanner.ts";

test("detects secrets across files without returning their values", () => {
  const token = "ghp_" + "a".repeat(36);
  const result = scanSecrets([{ name: "src/a.js", code: `const token = '${token}';` }, { name: "b.txt", code: "password = 'strong-value-123'" }]);
  assert.equal(result.filesScanned, 2);
  assert.ok(result.findings.some((finding) => finding.filename === "src/a.js" && finding.line === 1));
  assert.ok(result.findings.some((finding) => finding.filename === "b.txt"));
  assert.ok(!JSON.stringify(result).includes(token));
  assert.ok(!JSON.stringify(result).includes("strong-value-123"));
});

test("does not report an environment lookup as a secret", () => {
  assert.equal(scanSecrets([{ name: "a.js", code: "const password = process.env.PASSWORD;" }]).findings.length, 0);
});

test("detects unquoted environment secrets without reporting placeholders", () => {
  const result = scanSecrets([{ name: "config/.env.local", code: "API_KEY=abc123456789\nPASSWORD=changeme\nTOKEN=$TOKEN" }]);
  assert.ok(result.findings.some((finding) => finding.ruleId === "ENV001" && finding.line === 1));
  assert.ok(!result.findings.some((finding) => finding.line === 2 || finding.line === 3));
});
