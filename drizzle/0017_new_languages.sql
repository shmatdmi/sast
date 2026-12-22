-- Built-in catalog: builtin-200007-bd2a6ac3212b; 200007 static rules.
-- Reuse builtin-200000-04623cf54aff and import only 7 appended definitions.
SET LOCAL standard_conforming_strings = on;
SELECT pg_advisory_xact_lock(hashtext('codesentry:sast-rules:seed'));

DO $verify_parent$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM sast_rules.rulesets
                 WHERE content_hash = '04623cf54aff475f08952bd100f01e3cd58b535d0e5b0cc66b965f8e97bd04bb' AND rule_count = 200000)
     OR (SELECT count(*) FROM sast_rules.ruleset_items item
         JOIN sast_rules.rulesets ruleset ON ruleset.id = item.ruleset_id
         WHERE ruleset.content_hash = '04623cf54aff475f08952bd100f01e3cd58b535d0e5b0cc66b965f8e97bd04bb') <> 200000 THEN
    RAISE EXCEPTION 'Parent SAST catalog is missing or incomplete';
  END IF;
END
$verify_parent$;

CREATE TEMP TABLE sast_rule_extension ON COMMIT DROP AS
SELECT entry->>'ruleId' AS rule_id, entry->>'contentHash' AS content_hash,
       entry->'definition' AS definition,
       (200000 + ordinality - 1)::integer AS position
FROM jsonb_array_elements('[{"ruleId":"SOL001","contentHash":"c9606efbb5ff487a108a2fb7bd1aa0dbf7bd117fb76f24cd8112499de467dcff","definition":{"id":"SOL001","languages":["solidity"],"title":"Solidity: сравнение tx.origin","description":"Solidity: сравнение tx.origin: проверьте контекст и применимость находки.","severity":"high","cwe":"CWE-287","owasp":"A03:2021","confidence":"medium","pattern":"\\btx\\.origin\\s*(?:==|!=|===|!==)","patternFlags":"","exclude":null,"excludeFlags":null,"scope":"line","category":"security","recommendation":"Для авторизации проверяйте msg.sender и модель доступа контракта.","references":["https://cwe.mitre.org/data/definitions/287.html"]}},{"ruleId":"SOL002","contentHash":"612dec48b7554e79beb741bd22d60d5ccfa6242907684bc89c46586fd7c291b4","definition":{"id":"SOL002","languages":["solidity"],"title":"Solidity: вызов selfdestruct","description":"Solidity: вызов selfdestruct: проверьте контекст и применимость находки.","severity":"high","cwe":"CWE-284","owasp":"A03:2021","confidence":"medium","pattern":"\\bselfdestruct\\s*\\(","patternFlags":"","exclude":null,"excludeFlags":null,"scope":"line","category":"security","recommendation":"Пересмотрите необходимость selfdestruct и ограничьте доступ к операции.","references":["https://cwe.mitre.org/data/definitions/284.html"]}},{"ruleId":"SOL003","contentHash":"bb961b7a57c2c9580c101a00401f756ef90c20f458983503410fee9c916e15d5","definition":{"id":"SOL003","languages":["solidity"],"title":"Solidity: вызов delegatecall","description":"Solidity: вызов delegatecall: проверьте контекст и применимость находки.","severity":"high","cwe":"CWE-829","owasp":"A03:2021","confidence":"medium","pattern":"\\.delegatecall\\s*(?:\\{|\\()","patternFlags":"","exclude":null,"excludeFlags":null,"scope":"line","category":"security","recommendation":"Проверяйте адрес и доверие к вызываемому контракту; ограничьте возможность изменения адреса.","references":["https://cwe.mitre.org/data/definitions/829.html"]}},{"ruleId":"ZIG001","contentHash":"588b5e3a5736090ec35b0b22a5c5c0ab654a39cf493c33cfff2a95f37c233573","definition":{"id":"ZIG001","languages":["zig"],"title":"Zig: отключены проверки времени выполнения","description":"Zig: отключены проверки времени выполнения: проверьте контекст и применимость находки.","severity":"high","cwe":"CWE-693","owasp":"A03:2021","confidence":"medium","pattern":"@setRuntimeSafety\\s*\\(\\s*false\\s*\\)","patternFlags":"","exclude":null,"excludeFlags":null,"scope":"line","category":"security","recommendation":"Сохраняйте проверки времени выполнения и проверяйте границы явно.","references":["https://cwe.mitre.org/data/definitions/693.html"]}},{"ruleId":"ZIG002","contentHash":"240037455a3ea472575ee9b38fbb71fd6c9fd5681b0bb4b28f6c59508dbe357a","definition":{"id":"ZIG002","languages":["zig"],"title":"Zig: запуск командной оболочки","description":"Zig: запуск командной оболочки: проверьте контекст и применимость находки.","severity":"high","cwe":"CWE-78","owasp":"A03:2021","confidence":"medium","pattern":"\\bstd\\.process\\.Child\\.init\\s*\\([^\\n]*(?:\"\\/bin\\/(?:ba)?sh\"|\"cmd(?:\\.exe)?\")\\s*,\\s*\"(?:-c|\\/c)\"","patternFlags":"i","exclude":null,"excludeFlags":null,"scope":"line","category":"security","recommendation":"Не передавайте недоверенные данные в командную строку оболочки; используйте фиксированный executable и отдельные аргументы.","references":["https://cwe.mitre.org/data/definitions/78.html"]}},{"ruleId":"ZIG003","contentHash":"e690a0ba7e694cd39a59e8f50d8bd3af066a4554145d16d807d615875952bc0f","definition":{"id":"ZIG003","languages":["zig"],"title":"Zig: преобразование нулевого адреса в указатель","description":"Zig: преобразование нулевого адреса в указатель: проверьте контекст и применимость находки.","severity":"high","cwe":"CWE-476","owasp":"A03:2021","confidence":"medium","pattern":"@ptrFromInt\\s*\\(\\s*0\\s*\\)","patternFlags":"","exclude":null,"excludeFlags":null,"scope":"line","category":"security","recommendation":"Не разыменовывайте нулевой адрес; применяйте необязательный указатель и проверяйте его.","references":["https://cwe.mitre.org/data/definitions/476.html"]}},{"ruleId":"NEWLANG001","contentHash":"d90fa62d42e57c5d37ecf9721a2f043e679f9bdf3fdfcba5a35010acf91bfcb7","definition":{"id":"NEWLANG001","languages":["solidity","zig"],"title":"Секрет в исходном коде","description":"Секрет в исходном коде: проверьте контекст и применимость находки.","severity":"high","cwe":"CWE-798","owasp":"A03:2021","confidence":"medium","pattern":"\\b(?:password|secret|api_?key|token)\\s*[:=]\\s*[\"''][^\"''\\r\\n]{6,}[\"'']","patternFlags":"i","exclude":null,"excludeFlags":null,"scope":"line","category":"security","recommendation":"Удалите секрет и смените его; используйте защищённое хранилище.","references":["https://cwe.mitre.org/data/definitions/798.html"]}}]'::jsonb)
WITH ORDINALITY AS data(entry, ordinality);

INSERT INTO sast_rules.rules (id, title, languages, category, cwe, owasp)
SELECT rule_id, definition->>'title', definition->'languages',
       definition->>'category', definition->>'cwe', definition->>'owasp'
FROM sast_rule_extension ON CONFLICT (id) DO NOTHING;

INSERT INTO sast_rules.rule_versions (rule_id, content_hash, definition)
SELECT rule_id, content_hash, definition FROM sast_rule_extension
ON CONFLICT (rule_id, content_hash) DO NOTHING;

INSERT INTO sast_rules.rulesets (name, source, content_hash, rule_count)
VALUES ('builtin-200007-bd2a6ac3212b', 'builtin', 'bd2a6ac3212b19f22df69042773edffc26399c469eb12f565914607534e9f927', 200007)
ON CONFLICT (content_hash) DO NOTHING;

INSERT INTO sast_rules.ruleset_items (ruleset_id, rule_id, rule_version_id, position)
SELECT next.id, item.rule_id, item.rule_version_id, item.position
FROM sast_rules.ruleset_items item
JOIN sast_rules.rulesets parent ON parent.id = item.ruleset_id
CROSS JOIN sast_rules.rulesets next
WHERE parent.content_hash = '04623cf54aff475f08952bd100f01e3cd58b535d0e5b0cc66b965f8e97bd04bb' AND next.content_hash = 'bd2a6ac3212b19f22df69042773edffc26399c469eb12f565914607534e9f927'
UNION ALL
SELECT next.id, seed.rule_id, version.id, seed.position
FROM sast_rule_extension seed
JOIN sast_rules.rule_versions version
  ON version.rule_id = seed.rule_id AND version.content_hash = seed.content_hash
CROSS JOIN sast_rules.rulesets next
WHERE next.content_hash = 'bd2a6ac3212b19f22df69042773edffc26399c469eb12f565914607534e9f927'
ON CONFLICT (ruleset_id, rule_id) DO NOTHING;

DO $verify_extension$
BEGIN
  IF (SELECT count(*) FROM sast_rules.ruleset_items item
      JOIN sast_rules.rulesets ruleset ON ruleset.id = item.ruleset_id
      WHERE ruleset.content_hash = 'bd2a6ac3212b19f22df69042773edffc26399c469eb12f565914607534e9f927') <> 200007
     OR NOT EXISTS (SELECT 1 FROM sast_rules.rulesets
                    WHERE content_hash = 'bd2a6ac3212b19f22df69042773edffc26399c469eb12f565914607534e9f927' AND rule_count = 200007)
     OR EXISTS (
       SELECT 1 FROM sast_rules.ruleset_items original
       JOIN sast_rules.rulesets parent ON parent.id = original.ruleset_id
       LEFT JOIN sast_rules.ruleset_items copied
         ON copied.ruleset_id = (SELECT id FROM sast_rules.rulesets WHERE content_hash = 'bd2a6ac3212b19f22df69042773edffc26399c469eb12f565914607534e9f927')
         AND copied.rule_id = original.rule_id
       WHERE parent.content_hash = '04623cf54aff475f08952bd100f01e3cd58b535d0e5b0cc66b965f8e97bd04bb'
         AND (copied.rule_version_id IS DISTINCT FROM original.rule_version_id
              OR copied.position IS DISTINCT FROM original.position)
     )
     OR EXISTS (
       SELECT 1 FROM sast_rule_extension seed
       LEFT JOIN sast_rules.rule_versions version
         ON version.rule_id = seed.rule_id AND version.content_hash = seed.content_hash
       LEFT JOIN sast_rules.ruleset_items item
         ON item.rule_version_id = version.id AND item.rule_id = seed.rule_id
         AND item.ruleset_id = (SELECT id FROM sast_rules.rulesets WHERE content_hash = 'bd2a6ac3212b19f22df69042773edffc26399c469eb12f565914607534e9f927')
       WHERE version.definition IS DISTINCT FROM seed.definition
          OR item.position IS DISTINCT FROM seed.position
     ) THEN
    RAISE EXCEPTION 'Extended SAST catalog does not match the built-in snapshot';
  END IF;
END
$verify_extension$;
