import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { zipSync, strToU8 } from "fflate";
import { createWave23Rules } from "../app/lib/sast-rules-wave23.ts";
import { getStaticRules, ruleCount, scanCode, scanFiles, detectLanguage, supportedLanguageCount } from "../app/lib/sast-engine.ts";
import { extractZip } from "../app/lib/archive.ts";
import { parseScanJson } from "../app/lib/scan-json.ts";
import { createRuleSnapshot } from "../scripts/lib/sast-rule-seed.mjs";
import { createRuleExtensionSql } from "../scripts/lib/sast-rule-extension.mjs";

const rules = createWave23Rules();
test("exactly 20000 definitions preserve the complete historical 150036 snapshot", () => {
  assert.equal(ruleCount, 200000);
  assert.equal(supportedLanguageCount, 23);
  assert.equal(rules.length, 20000);
  assert.equal(new Set(rules.map(rule => rule.id)).size, 20000);
  assert.equal(new Set(rules.map(rule => `${rule.languages}:${rule.pattern}`)).size, 20000);
  const all = getStaticRules();
  assert.deepEqual(all.slice(150036, 170036).map(rule => rule.id), rules.map(rule => rule.id));
  const parent = createRuleSnapshot(all.slice(0, 150036));
  const oldSql = readFileSync("drizzle/0011_coverage_20_languages.sql", "utf8");
  assert.ok(oldSql.startsWith(`-- Built-in catalog: ${parent.name};`));
  for (const rule of rules) {
    assert.ok(rule.description.length > 50 && rule.recommendation.length > 30);
    assert.match(rule.cwe, /^CWE-\d+$/);
    assert.equal(rule.confidence, "medium");
    assert.ok(rule.references[0].startsWith("https://cwe.mitre.org/"));
  }
});

for (const [language, count] of [["javascript", 7500], ["python", 7500], ["php", 2000], ["ruby", 2000]] as const) {
  test(`${language}: every normalized source/API detects input and rejects validation wrappers`, () => {
    const selected = rules.filter(rule => rule.id.startsWith("NORM_") && rule.languages[0] === language);
    assert.equal(selected.length, count);
    for (const rule of selected) {
      const [api, rest] = rule.title.split(": HTTP-ввод из ");
      const channel = rest.split(" после удаления пробелов")[0];
      const source = channel.endsWith("()") ? channel : `${channel}['value']`;
      const normalize = (value: string) => language === "php" ? `trim(${value})` : `${value}.${language === "javascript" ? "trim()" : language === "ruby" ? "strip" : "strip()"}`;
      assert.ok(rule.pattern.test(`${api}(${normalize(source)})`), rule.id);
      assert.ok(!rule.pattern.test(`${api}(${normalize(`validate(${source})`)})`), rule.id);
      assert.ok(!rule.pattern.test(`${api}(validate(${normalize(source)}))`), rule.id);
      assert.ok(!rule.pattern.test(`${api}('constant')`), rule.id);
      assert.ok(!rule.pattern.test(`unrelated.${api}(${normalize(source)})`), rule.id);
    }
  });
}

// Fixtures are specified independently of the rule factory, including all sources and sinks.
const profiles = [
  { language: "groovy", family: "GRV", filename: "app.groovy",
    apis: ["evaluate", "shell.evaluate", "new GroovyShell().evaluate", "sql.execute", "sql.executeUpdate", "sql.rows", "sql.firstRow", "Runtime.getRuntime().exec", "System.load", "Class.forName"],
    sources: ["params.value", "params['value']", "request.getParameter('value')", "request.getHeader('X-Input')", "request.getQueryString()", "request.getReader().text", "request.inputStream.text", "request.cookies[0].value", "System.getenv('USER_INPUT')", "args[0]"] },
  { language: "perl", family: "PERL", filename: "app.pl",
    apis: ["eval", "system", "exec", "unlink", "chdir", "require", "do", "LWP::Simple::get", "LWP::Simple::getstore", "Storable::thaw"],
    sources: ["$cgi->param('value')", "$cgi->url_param('value')", "$cgi->http('X-Input')", "$ENV{'QUERY_STRING'}", "$ENV{'HTTP_X_INPUT'}", "$ARGV[0]", "$c->param('value')", "$c->req->body", "$c->req->url->query->param('value')", "param('value')"] },
  { language: "r", family: "RLANG", filename: "app.R",
    apis: ["system", "system2", "source", "url", "download.file"],
    sources: ["commandArgs(trailingOnly = TRUE)[1]", "Sys.getenv('USER_INPUT')", "readLines(stdin())[1]", "scan(stdin(), what = character())[1]", "input$value", "input[['value']]", "req$args$value", "req$postBody", "req$HTTP_X_INPUT", "req$QUERY_STRING"] },
];
for (const profile of profiles) {
  test(`${profile.language}: all APIs, sources and four forms match with safe boundaries`, () => {
    let checked = 0;
    for (const [apiIndex, api] of profile.apis.entries()) for (const [sourceIndex, source] of profile.sources.entries()) {
      const operator = profile.language === "perl" ? "." : "+";
      const forms = [source, `(${source})`,
        profile.language === "r" ? `paste0('prefix', ${source})` : `'prefix' ${operator} ${source}`,
        profile.language === "r" ? `paste0(${source}, 'suffix')` : `${source} ${operator} 'suffix'`];
      for (const [formIndex, expression] of forms.entries()) {
        const id = `${profile.family}${String((apiIndex * 10 + sourceIndex) * 4 + formIndex + 1).padStart(4, "0")}`;
        const rule = rules.find(rule => rule.id === id)!;
        assert.ok(rule, id);
        assert.ok(rule.pattern.test(`${api}(${expression}, 'other')`), id);
        assert.ok(!rule.pattern.test(`${api}(validate(${expression}))`), id);
        assert.ok(!rule.pattern.test(`${api}('constant')`), id);
        assert.ok(!rule.pattern.test(`other.${api}(${expression})`), id);
        checked++;
      }
      const code = `// header\r\n  ${api}(${source})`;
      const id = `${profile.family}${String((apiIndex * 10 + sourceIndex) * 4 + 1).padStart(4, "0")}`;
      const finding = scanCode(code, profile.filename).findings.find(finding => finding.ruleId === id);
      assert.ok(finding, id);
      assert.deepEqual([finding.line, finding.column], [2, 3]);
      assert.ok(!scanCode(code, "wrong.txt", "unknown").findings.some(finding => finding.ruleId === id));
    }
    assert.equal(checked, profile.apis.length * 40);
  });
}

test("new extensions, pasted snippets, JSON and ZIP retain language-specific findings", () => {
  const files = [
    { name: "src/app.groovy", code: "evaluate(params.value)", id: "GRV0001" },
    { name: "src/app.pl", code: "system($cgi->param('value'))", id: "PERL0041" },
    { name: "src/app.R", code: "system(input$value)", id: "RLANG0017" },
  ];
  for (const [code, language] of [["use strict;\nsystem($ARGV[0]);", "perl"], ["value <- input$value", "r"], ["new GroovyShell().evaluate(params.value)", "groovy"]]) {
    assert.equal(detectLanguage("snippet.txt", code), language);
  }
  const zip = zipSync({ ...Object.fromEntries(files.map(file => [file.name, strToU8(file.code)])), "app/lib/sast-rules-wave23.ts": strToU8(files[0].code) });
  const extracted = extractZip(zip);
  assert.equal(extracted.skippedFiles, 1);
  const parsed = parseScanJson({ projectName: "Wave 23", release: "TEST-23", files });
  for (const sources of [extracted.files, parsed.files]) {
    const result = scanFiles(sources);
    assert.equal(result.filesScanned, 3);
    assert.equal(result.language, "multiple");
    for (const { id, name } of files) assert.ok(result.findings.some(finding => finding.ruleId === id && finding.filename === name));
  }
});

test("normalized input integrates with the scanner in all four original languages", () => {
  for (const [code, filename, expected] of [
    ["axios.get(req.query.url.trim())", "a.ts", "NORM_HTTPJS281"],
    ["eval(request.args['value'].strip())", "a.py", "NORM_HTTPPY151"],
    ["system(trim($_GET['value']))", "a.php", "NORM_HTTPPHP021"],
    ["eval(params['value'].strip)", "a.rb", "NORM_HTTPRB"],
  ]) {
    assert.ok(scanCode(code, filename).findings.some(finding => finding.ruleId.startsWith(expected)), `${filename}: ${expected}`);
  }
});

test("append-only migration embeds only new definitions and rejects a changed parent", () => {
  const all = getStaticRules();
  const base = createRuleSnapshot(all.slice(0, 150036));
  const snapshot = createRuleSnapshot(all.slice(0, 170036));
  const sql = createRuleExtensionSql(base, snapshot);
  assert.equal(readFileSync("drizzle/0012_wave23_catalog_170036.sql", "utf8"), sql);
  assert.ok(Buffer.byteLength(sql) < 40 * 1024 * 1024);
  const changed = { ...snapshot, entries: [...snapshot.entries] };
  changed.entries[0] = structuredClone(changed.entries[0]);
  changed.entries[0].definition.title += " changed";
  assert.throws(() => createRuleExtensionSql(base, changed), /preserve/);
});

test("large safe inputs and malformed expressions complete within ten seconds", () => {
  const start = performance.now();
  for (const filename of ["a.ts", "a.py", "a.php", "a.rb", "a.groovy", "a.pl", "a.R"]) {
    const code = "ordinary text\n".repeat(5000) + "system(" + " ".repeat(50000) + "validate(input$value))";
    assert.ok(!scanCode(code, filename).findings.some(finding => /^(?:NORM_|GRV|PERL|RLANG)/.test(finding.ruleId)));
  }
  assert.ok(performance.now() - start < 10000);
});
