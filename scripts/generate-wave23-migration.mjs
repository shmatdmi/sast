import { readFileSync, writeFileSync } from "node:fs";
import { getStaticRules } from "../app/lib/sast-engine.ts";
import { createRuleSnapshot } from "./lib/sast-rule-seed.mjs";
import { createRuleExtensionSql } from "./lib/sast-rule-extension.mjs";

const tag = "0012_wave23_catalog_170036";
const rules = getStaticRules().slice(0, 170036);
const base = createRuleSnapshot(rules.slice(0, 150036));
const snapshot = createRuleSnapshot(rules);
if (rules.length !== 170036) throw new Error("Expected exactly 20000 appended rules");
const parent = readFileSync(new URL("../drizzle/0011_coverage_20_languages.sql", import.meta.url), "utf8");
if (!parent.startsWith(`-- Built-in catalog: ${base.name};`)) throw new Error("Historical 150036-rule snapshot changed");
writeFileSync(new URL(`../drizzle/${tag}.sql`, import.meta.url), createRuleExtensionSql(base, snapshot));
const journalPath = new URL("../drizzle/meta/_journal.json", import.meta.url);
const journal = JSON.parse(readFileSync(journalPath, "utf8"));
if (!journal.entries.some(entry => entry.tag === tag)) {
  const previous = journal.entries.at(-1);
  journal.entries.push({ idx: previous.idx + 1, version: "7", when: Math.max(Date.now(), previous.when + 1), tag, breakpoints: true });
  writeFileSync(journalPath, JSON.stringify(journal, null, 2) + "\n");
}
console.log(JSON.stringify({ base: base.name, snapshot: snapshot.name, added: 20000, contentHash: snapshot.contentHash }));
