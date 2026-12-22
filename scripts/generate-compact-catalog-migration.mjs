import { writeFileSync } from "node:fs";
import { getStaticRules } from "../app/lib/sast-engine.ts";
import { createRuleSnapshot } from "./lib/sast-rule-seed.mjs";

const snapshot = createRuleSnapshot(getStaticRules().slice(0, 200000));
if (snapshot.entries.length !== 200000) throw new Error("Expected exactly 200000 rules");

const sql = `-- Retain the 170036-rule catalog and a distributed selection of transforms.
SELECT pg_advisory_xact_lock(hashtext('codesentry:sast-rules:seed'));
CREATE TEMP TABLE compact_rule_items ON COMMIT DROP AS
SELECT item.rule_id, item.rule_version_id,
       (row_number() OVER (ORDER BY item.position) - 1)::integer AS position
FROM sast_rules.ruleset_items item
JOIN sast_rules.rulesets ruleset ON ruleset.id = item.ruleset_id
WHERE ruleset.name = 'builtin-380000-38f226d4ec7b' AND ruleset.source = 'builtin'
  AND (item.position < 170036 OR
       (item.position >= 170036 AND item.position < 240036 AND
        ((item.position - 170036)::bigint * 27929) % 70000 < 29964));

DO $$ BEGIN
  IF (SELECT count(*) FROM compact_rule_items) <> 200000 THEN
    RAISE EXCEPTION 'Expected 200000 rules in the original built-in catalog';
  END IF;
END $$;

INSERT INTO sast_rules.rulesets (name, source, content_hash, rule_count)
VALUES ('${snapshot.name}', 'builtin', '${snapshot.contentHash}', 200000)
ON CONFLICT (content_hash) DO NOTHING;
INSERT INTO sast_rules.ruleset_items (ruleset_id, rule_id, rule_version_id, position)
SELECT sets.id, items.rule_id, items.rule_version_id, items.position
FROM compact_rule_items items
JOIN sast_rules.rulesets sets ON sets.content_hash = '${snapshot.contentHash}'
ON CONFLICT (ruleset_id, rule_id) DO NOTHING;

DO $$ BEGIN
  IF (SELECT count(*) FROM sast_rules.ruleset_items items
      JOIN sast_rules.rulesets sets ON sets.id = items.ruleset_id
      WHERE sets.content_hash = '${snapshot.contentHash}') <> 200000 OR EXISTS (
        SELECT 1 FROM compact_rule_items expected
        LEFT JOIN sast_rules.ruleset_items actual
          ON actual.ruleset_id = (SELECT id FROM sast_rules.rulesets WHERE content_hash = '${snapshot.contentHash}')
          AND actual.rule_id = expected.rule_id AND actual.rule_version_id = expected.rule_version_id
          AND actual.position = expected.position
        WHERE actual.rule_id IS NULL
      ) THEN
    RAISE EXCEPTION 'Compact catalog is incomplete';
  END IF;
END $$;

-- Only the two obsolete built-in snapshots are removed. Other snapshots and
-- versions referenced by them, including custom snapshots, remain intact.
CREATE TEMP TABLE compact_obsolete_versions ON COMMIT DROP AS
SELECT DISTINCT items.rule_version_id, items.rule_id
FROM sast_rules.ruleset_items items
JOIN sast_rules.rulesets sets ON sets.id = items.ruleset_id
WHERE sets.source = 'builtin' AND sets.name IN
  ('builtin-240036-f091b1ec4aed', 'builtin-380000-38f226d4ec7b');
-- PostgreSQL must be able to check foreign keys efficiently during pruning.
CREATE INDEX IF NOT EXISTS ruleset_items_version_rule_idx
  ON sast_rules.ruleset_items (rule_version_id, rule_id);
DELETE FROM sast_rules.ruleset_items items USING sast_rules.rulesets sets
WHERE items.ruleset_id = sets.id AND sets.source = 'builtin' AND sets.name IN
  ('builtin-240036-f091b1ec4aed', 'builtin-380000-38f226d4ec7b');
DELETE FROM sast_rules.rulesets WHERE source = 'builtin' AND name IN
  ('builtin-240036-f091b1ec4aed', 'builtin-380000-38f226d4ec7b');
DELETE FROM sast_rules.rule_versions versions USING compact_obsolete_versions obsolete
WHERE versions.id = obsolete.rule_version_id AND NOT EXISTS
  (SELECT 1 FROM sast_rules.ruleset_items items WHERE items.rule_version_id = versions.id);
DELETE FROM sast_rules.rules rules USING compact_obsolete_versions obsolete
WHERE rules.id = obsolete.rule_id AND NOT EXISTS
  (SELECT 1 FROM sast_rules.rule_versions versions WHERE versions.rule_id = rules.id);
`;
writeFileSync("drizzle/0016_compact_rule_catalog_200000.sql", sql);
console.log(`Generated ${snapshot.name} (${snapshot.contentHash})`);
