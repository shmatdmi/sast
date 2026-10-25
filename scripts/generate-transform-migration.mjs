import { readFileSync, writeFileSync } from "node:fs";
import { getStaticRules } from "../app/lib/sast-engine.ts";
import { createRuleSnapshot } from "./lib/sast-rule-seed.mjs";
import { createRuleExtensionSql } from "./lib/sast-rule-extension.mjs";

const tag = "0013_transforms_catalog_240036";
const rules = getStaticRules().slice(0, 240036);
if (rules.length !== 240036) throw new Error("Expected exactly 70000 appended rules");
const base = createRuleSnapshot(rules.slice(0, 170036));
const snapshot = createRuleSnapshot(rules);
const parent = readFileSync(new URL("../drizzle/0012_wave23_catalog_170036.sql", import.meta.url), "utf8");
if (!parent.startsWith(`-- Built-in catalog: ${base.name};`)) throw new Error("Historical 170036-rule snapshot changed");
const sql = createRuleExtensionSql(base, snapshot);
writeFileSync(new URL(`../drizzle/${tag}.sql`, import.meta.url), sql);
const journalPath = new URL("../drizzle/meta/_journal.json", import.meta.url);
const journal = JSON.parse(readFileSync(journalPath, "utf8"));
if (!journal.entries.some(entry => entry.tag === tag)) {
  const previous = journal.entries.at(-1);
  journal.entries.push({ idx: previous.idx + 1, version: "7", when: Math.max(Date.now(), previous.when + 1), tag, breakpoints: true });
  writeFileSync(journalPath, JSON.stringify(journal, null, 2) + "\n");
}
console.log(JSON.stringify({ base: base.name, snapshot: snapshot.name, added: 70000, contentHash: snapshot.contentHash, bytes: Buffer.byteLength(sql) }));
