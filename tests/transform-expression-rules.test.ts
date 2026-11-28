import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { zipSync, strToU8 } from "fflate";
import { createTransformExpressionRules, getTransformExpressionRuleApi, getTransformExpressionRuleTokens } from "../app/lib/sast-rules-transform-expressions.ts";
import { createTransformRules } from "../app/lib/sast-rules-transforms.ts";
import { createHttpRules } from "../app/lib/sast-rules-http.ts";
import { createFrameworkRules } from "../app/lib/sast-rules-framework.ts";
import { createWave23Rules } from "../app/lib/sast-rules-wave23.ts";
import { getStaticRules, ruleCount, scanCode, scanFiles } from "../app/lib/sast-engine.ts";
import { extractZip } from "../app/lib/archive.ts";
import { parseScanJson } from "../app/lib/scan-json.ts";
import { createRuleSnapshot } from "../scripts/lib/sast-rule-seed.mjs";
import { createRuleExtensionSql } from "../scripts/lib/sast-rule-extension.mjs";

// Historical generators remain available for verifying old migrations; these
// composed transforms are no longer part of the active scanner catalog.
const historicalTransforms = createTransformRules();
const all = [...getStaticRules().slice(0, 170036), ...historicalTransforms, ...createTransformExpressionRules(historicalTransforms)];
const rules = all.slice(240036);
const transforms = new Map(all.slice(170036, 240036).map(rule => [rule.id, rule]));
const bases = new Map([...createHttpRules(), ...createFrameworkRules(), ...createWave23Rules().filter(rule => !rule.id.startsWith("NORM_"))].map(rule => [rule.id, rule]));
const expected = { javascript: 60000, python: 60000, php: 8000, ruby: 8000, groovy: 1600, perl: 1600, r: 764 };

test("exactly 380000 rules with 139964 distinct additions preserve the full parent catalog", () => {
  assert.equal(ruleCount, 200000);
  assert.equal(rules.length, 139964);
  assert.equal(new Set(all.map(rule => rule.id)).size, 380000);
  const signatures = new Set(all.slice(0, 240036).map(rule => `${rule.languages}:${rule.pattern}`));
  for (const rule of rules) {
    const signature = `${rule.languages}:${rule.pattern}`;
    assert.ok(!signatures.has(signature), rule.id);
    signatures.add(signature);
  }
  assert.equal(createRuleSnapshot(all.slice(0, 240036)).contentHash, "f091b1ec4aed273efa4591acc42497607d059dbdc38a101c39db3f409b396411");
  assert.equal(rules[0].id, "TX_PREFIX_XFORM_HTTPJS001_trimStart");
  assert.equal(rules.at(-1)!.id, "TX_SUFFIX_XFORM_RLANG0191_trimws");
});

function sourceExample(base: { title: string; languages: string[] }) {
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

function compose(language: string, prefix: boolean, value: string) {
  if (language === "r") return prefix ? `paste0('prefix', ${value})` : `paste0(${value}, 'suffix')`;
  const op = language === "php" || language === "perl" ? "." : "+";
  return prefix ? `'prefix' ${op} ${value}` : `${value} ${op} 'suffix'`;
}

for (const [language, count] of Object.entries(expected)) {
  test(`${language}: every composed transform matches its source and rejects constants, validation and other arguments`, () => {
    const selected = rules.filter(rule => rule.languages[0] === language);
    assert.equal(selected.length, count);
    for (const rule of selected) {
      const prefix = rule.id.startsWith("TX_PREFIX_");
      const parent = transforms.get(rule.id.slice(10))!;
      assert.ok(parent, rule.id);
      const separator = parent.id.indexOf("_", 6);
      const base = bases.get(parent.id.slice(6, separator))!;
      const operation = parent.id.slice(separator + 1);
      const source = sourceExample(base);
      const value = transform(language, operation, source);
      const expression = compose(language, prefix, value);
      const api = getTransformExpressionRuleApi(rule.id)!;
      assert.ok(getTransformExpressionRuleTokens(rule.id)!.every(token => expression.replace(/\s+/g, "").includes(token)), rule.id);
      assert.ok(rule.pattern.test(`${api}(${expression}, 'other')`), rule.id);
      assert.ok(!rule.pattern.test(`${api}(validate(${expression}))`), rule.id);
      assert.ok(!rule.pattern.test(`${api}(${compose(language, prefix, transform(language, operation, `validate(${source})`))})`), rule.id);
      assert.ok(!rule.pattern.test(`${api}(${compose(language, prefix, transform(language, operation, "'constant'"))})`), rule.id);
      assert.ok(!rule.pattern.test(`other.${api}(${expression})`), rule.id);
      assert.ok(!rule.pattern.test(`${api}('constant', ${expression})`), rule.id);
      assert.ok(!rule.pattern.test(`${api}(${compose(language, !prefix, value)})`), rule.id);
      assert.deepEqual([rule.languages, rule.cwe, rule.severity, rule.confidence, rule.recommendation, rule.references], [parent.languages, parent.cwe, parent.severity, parent.confidence, parent.recommendation, parent.references]);
    }
  });
}

const files = [
  { name: "app.ts", code: "axios.get('https://' + String(req.query['value']))", id: "TX_PREFIX_XFORM_HTTPJS281_String" },
  { name: "app.py", code: "eval(request.args['value'].lower() + 'suffix')", id: "TX_SUFFIX_XFORM_HTTPPY151_lower" },
  { name: "app.php", code: "system('cmd ' . ltrim($_GET['value']))", id: "TX_PREFIX_XFORM_HTTPPHP021_ltrim" },
  { name: "app.rb", code: "eval(params['value'].rstrip + 'suffix')", id: "TX_SUFFIX_XFORM_HTTPRB" },
  { name: "app.groovy", code: "evaluate('prefix' + String.valueOf(params.value))", id: "TX_PREFIX_XFORM_GRV0001_String_valueOf" },
  { name: "app.pl", code: "system(lc($cgi->param('value')) . 'suffix')", id: "TX_SUFFIX_XFORM_PERL0041_lc" },
  { name: "app.R", code: "system(paste0('cmd ', trimws(input$value)))", id: "TX_PREFIX_XFORM_RLANG0017_trimws" },
];

test("retired composed transforms remain valid in historical catalogs but are not scanned", () => {
  for (const file of files) {
    const result = scanCode(`// header\r\n  ${file.code}`, file.name);
    const finding = result.findings.find(finding => finding.ruleId.startsWith(file.id));
    assert.equal(finding, undefined, file.name);
    assert.ok(rules.some(rule => rule.id.startsWith(file.id) && rule.pattern.test(file.code)), file.name);
    assert.ok(!scanCode(file.code, "wrong.txt", "unknown").findings.some(finding => finding.ruleId.startsWith("TX_")));
  }
  const archive = extractZip(zipSync({ ...Object.fromEntries(files.map(file => [file.name, strToU8(file.code)])), "app/lib/sast-rules-transform-expressions.ts": strToU8(files[0].code) }));
  assert.equal(archive.skippedFiles, 1);
  for (const sources of [archive.files, parseScanJson({ projectName: "Transform expressions", release: "QA-380", files }).files]) {
    const result = scanFiles(sources);
    assert.equal(result.filesScanned, 7);
    for (const file of files) assert.ok(!result.findings.some(finding => finding.filename === file.name && finding.ruleId.startsWith(file.id)), file.name);
  }
  assert.ok(!scanCode("axios.get( 'https://' + String ( req.query['value'] ) )", "space.ts").findings.some(finding => finding.ruleId === files[0].id));
});

test("migration preserves the 240036-rule parent and contains exactly the new snapshot", () => {
  const base = createRuleSnapshot(all.slice(0, 240036));
  const snapshot = createRuleSnapshot(all);
  assert.equal(readFileSync("drizzle/0014_transform_expressions_catalog_380000.sql", "utf8"), createRuleExtensionSql(base, snapshot, { batchSize: 5000 }));
});

test("safe corpora and long malformed calls stay within ten seconds", () => {
  const started = performance.now();
  for (const file of files) {
    const code = "ordinary text\n".repeat(5000) + "system(" + " ".repeat(50000) + "validate(input$value))";
    assert.ok(!scanCode(code, file.name).findings.some(finding => finding.ruleId.startsWith("TX_")));
  }
  assert.ok(performance.now() - started < 10000);
});

test("batch imports retain absolute positions and reject invalid sizes", () => {
  const base = createRuleSnapshot(all.slice(0, 1));
  const snapshot = createRuleSnapshot(all.slice(0, 4));
  const sql = createRuleExtensionSql(base, snapshot, { batchSize: 2 });
  assert.equal((sql.match(/jsonb_array_elements/g) ?? []).length, 2);
  assert.ok(sql.includes("(1 + ordinality - 1)::integer"));
  assert.ok(sql.includes("(3 + ordinality - 1)::integer"));
  for (const batchSize of [0, -1, 1.5, NaN, Infinity]) {
    assert.throws(() => createRuleExtensionSql(base, snapshot, { batchSize }), /positive integer/);
  }
});
