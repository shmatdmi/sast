import assert from "node:assert/strict";
import test from "node:test";
import { strToU8, zipSync } from "fflate";
import { extractZip, MAX_SOURCE_FILE_BYTES } from "../app/lib/archive.ts";
import { parseScanJson } from "../app/lib/scan-json.ts";
import { detectLanguage, MAX_FINDINGS_PER_RULE, MAX_REPORTED_FINDINGS, scanCode, scanFiles } from "../app/lib/sast-engine.ts";
import { createNewLanguageRules } from "../app/lib/sast-rules-new-languages.ts";

test("new language rules distinguish representative risky and safe forms", () => {
  const examples = [
    ["SOL001", "require(tx.origin == owner)", "require(msg.sender == owner)"],
    ["SOL002", "selfdestruct(owner)", "transfer(owner)"],
    ["SOL003", "target.delegatecall(data)", "target.call(data)"],
    ["ZIG001", "@setRuntimeSafety(false)", "@setRuntimeSafety(true)"],
    ["ZIG002", 'std.process.Child.init(&.{ "/bin/sh", "-c", command }, allocator)', 'std.process.Child.init(&.{ "tool", command }, allocator)'],
    ["ZIG003", "@ptrFromInt(0)", "@ptrFromInt(address)"],
    ["NEWLANG001", 'password = "secret123"', 'password = getSecret()'],
  ];
  for (const [id, unsafe, safe] of examples) {
    const rule = createNewLanguageRules().find((item) => item.id === id)!;
    assert.ok(rule.pattern.test(unsafe), id);
    assert.ok(!rule.pattern.test(safe), id);
  }
});

test("new language rules apply to standalone, JSON and ZIP inputs", () => {
  const samples = [
    { name: "Vault.sol", code: "require(tx.origin == owner);", rule: "SOL001", language: "solidity" },
    { name: "main.zig", code: "@setRuntimeSafety(false);", rule: "ZIG001", language: "zig" },
  ];
  const files = samples.map(({ name, code }) => ({ name, code }));
  const zipped = extractZip(zipSync(Object.fromEntries(files.map(({ name, code }) => [name, strToU8(code)]))));
  const json = parseScanJson({ projectName: "test", release: "QA-1", files });
  for (const sample of samples) {
    assert.equal(detectLanguage(sample.name, sample.code), sample.language);
    assert.ok(scanCode(sample.code, sample.name).findings.some((f) => f.ruleId === sample.rule));
    for (const input of [zipped.files, json.files]) assert.ok(scanFiles(input).findings.some((f) => f.ruleId === sample.rule));
  }
  assert.ok(!scanCode("require(msg.sender == owner);", "Vault.sol").findings.some((f) => f.ruleId === "SOL001"));
  assert.ok(!scanCode("@setRuntimeSafety(true);", "main.zig").findings.some((f) => f.ruleId === "ZIG001"));
});

test("100 MiB source survives JSON and ZIP and is scanned to its end", { timeout: 180000 }, () => {
  const suffix = "\neval(input);\n";
  const line = `//${" ".repeat(1021)}\n`;
  const code = line.repeat(Math.floor((MAX_SOURCE_FILE_BYTES - suffix.length) / line.length));
  const full = code + " ".repeat(MAX_SOURCE_FILE_BYTES - code.length - suffix.length) + suffix;
  assert.equal(Buffer.byteLength(full), MAX_SOURCE_FILE_BYTES);
  const json = parseScanJson({ projectName: "large", release: "QA-1", files: [{ name: "large.js", code: full }] });
  const archive = extractZip(zipSync({ "large.js": strToU8(full) }));
  assert.equal(archive.files[0].size, MAX_SOURCE_FILE_BYTES);
  assert.equal(json.files[0].size, MAX_SOURCE_FILE_BYTES);
  const result = scanCode(archive.files[0].code, "large.js");
  assert.ok(result.findings.some((f) => f.ruleId === "JS001" && f.line === result.scannedLines));
  assert.throws(() => parseScanJson({ projectName: "large", release: "QA-1", files: [{ name: "large.js", code: full + "x" }] }), /100 МБ/);
});

test("repeated source retains a finding near the end and caps a dense report", () => {
  const sparse = `${"# comment\n".repeat(1500)}eval(input())\n`;
  const sparseResult = scanCode(sparse, "large.py");
  assert.ok(sparseResult.findings.some((finding) => finding.line === 1501));
  assert.notEqual(sparseResult.findingsTruncated, true);

  const smallResult = scanCode("eval(input())\n".repeat(MAX_FINDINGS_PER_RULE + 5), "small.py");
  assert.ok([...new Set(smallResult.findings.map((finding) => finding.ruleId))].some(
    (id) => smallResult.findings.filter((finding) => finding.ruleId === id).length > MAX_FINDINGS_PER_RULE,
  ));
  assert.notEqual(smallResult.findingsTruncated, true);

  const dense = "eval(input())\npassword = 'secret123'\n# separator\n".repeat(MAX_REPORTED_FINDINGS + 10) + "# filler\n".repeat(120000);
  const denseResult = scanCode(dense, "dense.py");
  assert.ok(denseResult.findings.length <= MAX_REPORTED_FINDINGS);
  assert.ok(new Set(denseResult.findings.map((finding) => finding.ruleId)).size > 1);
  for (const id of new Set(denseResult.findings.map((finding) => finding.ruleId))) {
    assert.ok(denseResult.findings.filter((finding) => finding.ruleId === id).length <= MAX_FINDINGS_PER_RULE);
  }
  assert.equal(denseResult.findingsTruncated, true);
  assert.equal(denseResult.summary.total, denseResult.findings.length);
  const multiResult = scanFiles([{ name: "one.py", code: dense }, { name: "two.py", code: dense }]);
  assert.ok(multiResult.findings.length <= MAX_REPORTED_FINDINGS);
  assert.equal(multiResult.findingsTruncated, true);
  assert.equal(multiResult.filesScanned, 2);
});
