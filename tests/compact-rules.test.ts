import assert from "node:assert/strict";
import test from "node:test";
import { getStaticRules, ruleCount, scanCode } from "../app/lib/sast-engine.ts";
import { createTransformRules } from "../app/lib/sast-rules-transforms.ts";
import { createRuleSnapshot } from "../scripts/lib/sast-rule-seed.mjs";

test("compact catalog retains its base and distributes transforms across languages", () => {
  const catalog = getStaticRules();
  const transforms = createTransformRules();
  const selected = transforms.filter((_, i) => (i * 27929) % 70000 < 29964);
  assert.equal(ruleCount, 200007);
  assert.equal(new Set(catalog.map(rule => rule.id)).size, ruleCount);
  assert.equal(createRuleSnapshot(catalog.slice(0, 170036)).contentHash, "a504505b0e101826301e24c2aed1b46026a92bc9fabe28e5d9d8bd8d405c48a6");
  assert.deepEqual(catalog.slice(170036, 200000).map(rule => rule.id), selected.map(rule => rule.id));
  assert.deepEqual(new Set(selected.map(rule => rule.languages[0])), new Set(["javascript", "python", "php", "ruby", "groovy", "perl", "r"]));
  assert.equal(createRuleSnapshot(catalog.slice(0, 200000)).contentHash, "04623cf54aff475f08952bd100f01e3cd58b535d0e5b0cc66b965f8e97bd04bb");
  assert.ok(scanCode("eval(req.query.value)", "app.js").findings.length > 0);
});

test("prototype pollution prefilter retains findings and line positions", () => {
  const code = "// ordinary\r\n// ordinary\r\nobj[req.query.key] = value;\r\nobj[req.query.key] = value;";
  const findings = scanCode(code, "app.js").findings.filter(finding => finding.ruleId === "JS013");
  assert.deepEqual(findings.map(finding => [finding.line, finding.column]), [[3, 1], [4, 1]]);
  assert.ok(!scanCode("x".repeat(20000), "app.js").findings.some(finding => finding.ruleId === "JS013"));
});
