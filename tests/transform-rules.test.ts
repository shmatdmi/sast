import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { zipSync, strToU8 } from "fflate";
import { createTransformRules, getTransformRuleApi, getTransformRuleTokens } from "../app/lib/sast-rules-transforms.ts";
import { createHttpRules } from "../app/lib/sast-rules-http.ts";
import { createFrameworkRules } from "../app/lib/sast-rules-framework.ts";
import { createWave23Rules } from "../app/lib/sast-rules-wave23.ts";
import { getStaticRules, ruleCount, scanCode, scanFiles } from "../app/lib/sast-engine.ts";
import { extractZip } from "../app/lib/archive.ts";
import { parseScanJson } from "../app/lib/scan-json.ts";
import { createRuleSnapshot } from "../scripts/lib/sast-rule-seed.mjs";
import { createRuleExtensionSql } from "../scripts/lib/sast-rule-extension.mjs";

const rules = createTransformRules();
const retainedIds = new Set(getStaticRules().map(rule => rule.id));
const bases = new Map([...createHttpRules(), ...createFrameworkRules(), ...createWave23Rules().filter(rule => !rule.id.startsWith("NORM_"))].map(rule => [rule.id, rule]));
const expected = { javascript: 30000, python: 30000, php: 4000, ruby: 4000, groovy: 800, perl: 800, r: 400 };

test("70000 distinct additions preserve the released 170036-rule catalog", () => {
  assert.equal(ruleCount, 200007);
  assert.equal(rules.length, 70000);
  assert.equal(new Set(rules.map(rule => rule.id)).size, 70000);
  assert.equal(new Set(rules.map(rule => `${rule.languages}:${rule.pattern}`)).size, 70000);
  const all = getStaticRules();
  const signatures = new Set(all.slice(0, 170036).map(rule => `${rule.languages}:${rule.pattern}`));
  for (const rule of rules) assert.ok(!signatures.has(`${rule.languages}:${rule.pattern}`), rule.id);
  const retained = rules.filter((_, index) => (index * 27929) % 70000 < 29964);
  assert.deepEqual(all.slice(170036, 200000).map(rule => rule.id), retained.map(rule => rule.id));
  assert.equal(createRuleSnapshot(all.slice(0, 170036)).contentHash, "a504505b0e101826301e24c2aed1b46026a92bc9fabe28e5d9d8bd8d405c48a6");
});

function example(base: { title: string; languages: string[] }) {
  if (base.title.includes(": HTTP-ввод из ")) {
    const channel = base.title.split(": HTTP-ввод из ")[1];
    return channel.endsWith("()") ? channel.replace(/\(\)$/, "('value')") : `${channel}['value']`;
  }
  const [sample, form] = base.title.split(": недоверенный ввод из ")[1].split(", форма ");
  if (form === "прямой аргумент") return sample;
  if (form === "скобки") return `(${sample})`;
  if (base.languages[0] === "r") return form === "префикс" ? `paste0('prefix', ${sample})` : `paste0(${sample}, 'suffix')`;
  const op = base.languages[0] === "perl" ? "." : "+";
  return form === "префикс" ? `'prefix' ${op} ${sample}` : `${sample} ${op} 'suffix'`;
}

function transform(language: string, key: string, value: string): string {
  if (language === "groovy" && key === "trim") return `(${value}).trim()`;
  if (["String", "str", "ltrim", "rtrim", "String_valueOf", "lc", "uc", "as_character", "trimws"].includes(key)) return `${key.replaceAll("_", ".")}(${value})`;
  return `${value}.${key}${language === "ruby" ? "" : "()"}`;
}

for (const [language, count] of Object.entries(expected)) {
  test(`${language}: every transform matches untrusted input and rejects validation and unrelated calls`, () => {
    const selected = rules.filter(rule => rule.languages[0] === language);
    assert.equal(selected.length, count);
    for (const rule of selected) {
      // HTTP/framework IDs contain no underscores; new language IDs are also simple.
      const separator = rule.id.indexOf("_", 6);
      const base = bases.get(rule.id.slice(6, separator))!;
      assert.ok(base, rule.id);
      const operation = rule.id.slice(separator + 1);
      const api = getTransformRuleApi(rule.id)!;
      const source = example(base);
      const expression = transform(language, operation, source);
      assert.ok(getTransformRuleTokens(rule.id)!.every(token => expression.replace(/\s+/g, "").includes(token)), rule.id);
      assert.ok(rule.pattern.test(`${api}(${expression}, 'other')`), rule.id);
      assert.ok(!rule.pattern.test(`${api}(validate(${expression}))`), rule.id);
      assert.ok(!rule.pattern.test(`${api}(${transform(language, operation, `validate(${source})`)})`), rule.id);
      assert.ok(!rule.pattern.test(`${api}(${transform(language, operation, "'constant'")})`), rule.id);
      assert.ok(!rule.pattern.test(`other.${api}(${expression})`), rule.id);
      assert.ok(!rule.pattern.test(`${api}('constant', ${expression})`), rule.id);
      assert.deepEqual([rule.cwe, rule.severity, rule.confidence, rule.recommendation, rule.references], [base.cwe, base.severity, base.confidence, base.recommendation, base.references]);
    }
  });
}

const files = [
  { name: "app.ts", code: "axios.get(String(req.query['value']))", id: "XFORM_HTTPJS281_String" },
  { name: "app.py", code: "eval(request.args['value'].lower())", id: "XFORM_HTTPPY151_lower" },
  { name: "app.php", code: "system(ltrim($_GET['value']))", id: "XFORM_HTTPPHP021_ltrim" },
  { name: "app.rb", code: "eval(params['value'].rstrip)", id: "XFORM_HTTPRB" },
  { name: "app.groovy", code: "evaluate(String.valueOf(params.value))", id: "XFORM_GRV0001_String_valueOf" },
  { name: "app.pl", code: "system(lc($cgi->param('value')))", id: "XFORM_PERL0041_lc" },
  { name: "app.R", code: "system(trimws(input$value))", id: "XFORM_RLANG0017_trimws" },
];
test("seven languages integrate with scanner coordinates, JSON and archive exclusions", () => {
  for (const file of files) {
    const result = scanCode(`// header\r\n  ${file.code}`, file.name);
    const finding = result.findings.find(finding => finding.ruleId.startsWith(file.id));
    const retained = rules.some(rule => retainedIds.has(rule.id) && rule.id.startsWith(file.id) && rule.pattern.test(file.code));
    assert.equal(Boolean(finding), retained, file.name);
    if (finding) assert.deepEqual([finding.line, finding.column], [2, 3]);
    assert.ok(!scanCode(file.code, "wrong.txt", "unknown").findings.some(finding => finding.ruleId.startsWith("XFORM_")));
  }
  const archive = extractZip(zipSync({ ...Object.fromEntries(files.map(file => [file.name, strToU8(file.code)])), "app/lib/sast-rules-transforms.ts": strToU8(files[0].code) }));
  assert.equal(archive.skippedFiles, 1);
  for (const sources of [archive.files, parseScanJson({ projectName: "Transforms", release: "QA-700", files }).files]) {
    const result = scanFiles(sources);
    assert.equal(result.filesScanned, 7);
    for (const file of files) assert.equal(result.findings.some(finding => finding.filename === file.name && finding.ruleId.startsWith(file.id)), rules.some(rule => retainedIds.has(rule.id) && rule.id.startsWith(file.id) && rule.pattern.test(file.code)), file.name);
  }
  for (const file of files) {
    const expected = rules.some(rule => retainedIds.has(rule.id) && rule.id.startsWith(file.id) && rule.pattern.test(file.code));
    assert.equal(scanCode(file.code, file.name).findings.some(finding => finding.ruleId.startsWith(file.id)), expected);
  }
});

test("migration appends only new definitions and rejects changed historical rules", () => {
  const all = getStaticRules();
  const base = createRuleSnapshot(all.slice(0, 170036));
  const snapshot = createRuleSnapshot([...all.slice(0, 170036), ...rules]);
  const sql = createRuleExtensionSql(base, snapshot);
  assert.equal(readFileSync("drizzle/0013_transforms_catalog_240036.sql", "utf8"), sql);
  const changed = { ...snapshot, entries: [...snapshot.entries] };
  changed.entries[0] = structuredClone(changed.entries[0]);
  changed.entries[0].definition.title += " changed";
  assert.throws(() => createRuleExtensionSql(base, changed), /preserve/);
});

test("safe corpora and malformed input stay within ten seconds", () => {
  const started = performance.now();
  for (const file of files) {
    const code = "ordinary text\n".repeat(5000) + "system(" + " ".repeat(50000) + "validate(input$value))";
    assert.ok(!scanCode(code, file.name).findings.some(finding => finding.ruleId.startsWith("XFORM_")));
  }
  assert.ok(performance.now() - started < 10000);
});
