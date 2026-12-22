import { readFileSync, writeFileSync } from "node:fs";
import { getStaticRules } from "../app/lib/sast-engine.ts";
import { createRuleSnapshot } from "./lib/sast-rule-seed.mjs";
import { createRuleExtensionSql } from "./lib/sast-rule-extension.mjs";

const rules = getStaticRules();
const base = createRuleSnapshot(rules.slice(0, 200000));
const snapshot = createRuleSnapshot(rules);
if (base.contentHash !== "04623cf54aff475f08952bd100f01e3cd58b535d0e5b0cc66b965f8e97bd04bb" || rules.length !== 200007) throw new Error("Unexpected catalog");
const tag = "0017_new_languages";
writeFileSync(new URL(`../drizzle/${tag}.sql`, import.meta.url), createRuleExtensionSql(base, snapshot));
const path = new URL("../drizzle/meta/_journal.json", import.meta.url);
const journal = JSON.parse(readFileSync(path, "utf8"));
if (!journal.entries.some((entry) => entry.tag === tag)) {
  const previous = journal.entries.at(-1);
  journal.entries.push({ idx: previous.idx + 1, version: "7", when: Math.max(Date.now(), previous.when + 1), tag, breakpoints: true });
  writeFileSync(path, JSON.stringify(journal, null, 2) + "\n");
}
