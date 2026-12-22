import { mkdirSync, writeFileSync } from "node:fs";
import { createExpansionRules } from "../app/lib/sast-rules-expansion.ts";
import { createAdditionalRules } from "../app/lib/sast-rules-additional.ts";
import { createAdvancedRules } from "../app/lib/sast-rules-advanced.ts";
import { createCoverageRules } from "../app/lib/sast-rules-coverage.ts";
import { createHttpCatalogMarkdown } from "./lib/http-rule-catalog.mjs";
import { createFrameworkCatalogMarkdown } from "./lib/framework-rule-catalog.mjs";
import { ruleCount } from "../app/lib/sast-engine.ts";
import { transformExpressionRuleCount } from "../app/lib/sast-rules-transform-expressions.ts";

writeFileSync(new URL("../docs/security-rules-transform-expressions.md", import.meta.url), `# Каталог из ${ruleCount} правил

Новый пакет добавляет ${transformExpressionRuleCount} статических определений к прежним 240036. Это конкретные сочетания API, источника, строкового преобразования и конкатенации, а не новые классы уязвимостей. На момент его добавления охват составлял 23 языка и формата.

Исходник: app/lib/sast-rules-transform-expressions.ts. Стабильные ID: TX_PREFIX_XFORM_* и TX_SUFFIX_XFORM_*. Обнаруживаются строковый префикс или суффикс вокруг преобразованного недоверенного ввода в первом аргументе опасной операции. Используются + в JavaScript/TypeScript, Python, Ruby и Groovy, точка в PHP и Perl, paste0() в R.

Примеры: axios.get('https://' + String(req.query['value'])), eval(request.args['value'].lower() + 'suffix'), system('cmd ' . ltrim($_GET['value'])), system(paste0('cmd ', trimws(input$value))). Конкатенация и изменение регистра или пробелов не заменяют проверку команды, адреса или пути.

| Язык | Новых определений |
| --- | ---: |
| JavaScript/TypeScript | 60000 |
| Python | 60000 |
| PHP | 8000 |
| Ruby | 8000 |
| Groovy | 1600 |
| Perl | 1600 |
| R | 764 |
| Всего | ${transformExpressionRuleCount} |

Для точного общего количества 380000 пакет фиксирует первые ${transformExpressionRuleCount} из 140000 возможных форм в порядке родительского каталога, префикс перед суффиксом. Последние 36 R-вариантов не включены. Состав пакета и его порядок не зависят от времени, случайных чисел или настроек окружения. Все прежние 240036 определений, их ID, порядок, метаданные и SHA-256 сохранены.

Уверенность medium, CWE, OWASP, серьёзность, рекомендации и ссылки наследуются от исходной пары API/источник. Это сигнатуры без AST, разрешения импортов, типов, aliases или межфайлового анализа. Покрывается ограниченная форма первого аргумента; дополнительные аргументы и реальная возможность эксплуатации требуют ручной проверки. Комментарии и примеры в строках могут совпасть. Литералы с экранированием и многострочные выражения не покрываются. Обёртка validate() исключает конкретное совпадение и сама по себе не доказывает безопасность.

Миграция 0014_transform_expressions_catalog_380000 добавляет только новые определения порциями по 5000 в одной транзакции и переносит связи с родительским снимком. История БД сохраняется. Генерация: node --max-old-space-size=4096 scripts/generate-transform-expression-migration.mjs.

Проверки: tests/transform-expression-rules.test.ts — все новые выражения и отрицательные примеры, уникальность, неизменность родителя, координаты CRLF, языки, JSON, ZIP и скорость; npm run test:transform-expressions-db — реальная изолированная PostgreSQL, полный хеш, все определения, повторный импорт и откат. Серверный анализ и сохранение проверяются в tests/api.integration.test.mjs. Интерфейс и API используют общий движок и фактический размер каталога.

Обновление документации: npm run rules:catalog.
`);

const rules = createExpansionRules(["все поддерживаемые языки"]);
const groups = Map.groupBy(rules, (rule) => rule.id.replace(/\d+$/, ""));
let markdown = `# Набор из ${rules.length} дополнительных SAST-правил

Общая база содержит ${ruleCount} статических правил. Этот каталог описывает
app/lib/sast-rules-expansion.ts с ID от 100 в каждой группе.
Обновление каталога: npm run rules:catalog.

Правила используются в браузере и API. Находки содержат CWE, OWASP, риск,
уверенность, координаты и рекомендации, входят в JSON/SARIF и историю.

## Область применения

Высокая уверенность формата секрета не означает действительность credential:
сетевой проверки нет. Для API и конфигураций средняя уверенность требует проверки
происхождения данных, версии библиотеки и условий эксплуатации.

Политики инфраструктуры, например writable root filesystem, token mount,
process namespace и key rotation, отмечают место для проверки production.
Они не доказывают наличие эксплуатируемой уязвимости. Buffer.allocUnsafe безопасен,
если весь буфер заполнен до чтения; HTML, XML и объекты требуют проверки доверия.

Legacy API (create_function, string assert, старые Electron/ASP.NET settings)
нужны для старых проектов. В новых версиях они могут быть удалены или игнорироваться.
Рекомендации следует сверять с версией приложения и библиотеки.

Регулярные выражения не разрешают алиасы и не строят AST. Ограниченные шаблоны
не покрывают все multiline/nested формы; комментарии и строковые примеры могут
совпасть. Safe fixtures проверяют отсутствие конкретной находки, а не общую
безопасность программы. Vue/Svelte анализируются как JavaScript, а
conf/ini/toml/tf/hcl/plist — как конфигурация. ZIP исключает исходники каталога и тесты.

## Распределение

| Группа | Новых правил |
|---|---:|
`;
for (const [group, items] of groups) markdown += `| ${group} | ${items.length} |\n`;
for (const [group, items] of groups) {
  markdown += `\n## ${group}\n\n| ID | Проверка | CWE / OWASP | Риск / уверенность | Рекомендация |\n|---|---|---|---|---|\n`;
  for (const rule of items) {
    const escape = (value) => value.replaceAll("|", "\\|").replaceAll("\n", " ");
    markdown += `| ${rule.id} | ${escape(rule.title)} | [${rule.cwe}](${rule.references[0]}) / ${rule.owasp} | ${rule.severity} / ${rule.confidence} | ${escape(rule.recommendation)} |\n`;
  }
}
markdown += `
## Проверки

tests/rules-expansion.test.ts содержит независимые опасные/безопасные примеры
для всех ${rules.length} правил. Проверяются ID, метаданные, ограничение по языку,
позиции CRLF, несколько файлов, ZIP и скорость больших безопасных сканирований.

## Первичные источники

- [Gitleaks configuration](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml): форматы credentials.
- [Python security](https://docs.python.org/3/library/security_warnings.html): форматы объектов и опасные API.
- [Python logging.config](https://docs.python.org/3/library/logging.config.html): verify сетевой конфигурации.
- [OWASP XML prevention](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html): XML factories, StAX, XSLT.
- [Electron security](https://www.electronjs.org/docs/latest/tutorial/security): renderer и mixed content.
- [Microsoft security rules](https://learn.microsoft.com/en-us/dotnet/fundamentals/code-analysis/quality-rules/security-warnings): XML и .NET settings.
- [PHP Phar metadata](https://www.php.net/manual/en/phar.getmetadata.php): getMetadata и unserializeOptions.
- [Go SSH CertChecker](https://pkg.go.dev/golang.org/x/crypto/ssh#CertChecker): trusted user authority.
- [Rust JWT Validation](https://docs.rs/jsonwebtoken/latest/jsonwebtoken/struct.Validation.html): подпись и claims.
- [Apple trust exceptions](https://developer.apple.com/documentation/security/sectrustsetexceptions(_:_:)): TLS trust exceptions.
- [Kubernetes Pod Security](https://kubernetes.io/docs/concepts/security/pod-security-standards/): ограничения контейнеров.
`;
mkdirSync(new URL("../docs/", import.meta.url), { recursive: true });
writeFileSync(new URL("../docs/security-rules-expansion.md", import.meta.url), markdown);
console.log(`Generated ${rules.length} rules; total ${ruleCount}.`);

function generateSupplement(name, startId, additional) {
  const additionalGroups = Map.groupBy(additional, (rule) => rule.id.replace(/\d+$/, ""));
  const cell = (value) => value.replaceAll("&", "&amp;").replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;").replaceAll("|", "\\|").replaceAll("\n", " ");
  let additionalMarkdown = `# Ещё ${additional.length} SAST-правил

Общая база: **${ruleCount} статических правил** и 6 отдельных source-to-sink проверок.
Этот набор находится в app/lib/sast-rules-${name}.ts, ID начинаются с ${startId}.
Правила подключены к общему движку браузера и API; находки входят в JSON/SARIF и историю.
Обновление каталогов: npm run rules:catalog.

Все проверки эвристические: регулярные выражения не строят AST, не разрешают алиасы
и не доказывают эксплуатацию. Комментарии и строковые примеры также могут совпасть.
Проверки unsafe API требуют анализа доверия к данным; инфраструктурные политики,
аудит и резервные копии требуют оценки production окружения. Legacy API учитываются
для старых проектов. Ограниченные шаблоны вызовов не покрывают все формы записи
вложенных аргументов и переносов строк. Безопасная альтернатива относится к конкретной
проверке и не доказывает безопасность всего приложения.
Сигнатуры токенов проверяют формат без сетевой валидации действительности credential.

## Распределение

| Семейство | Правил |
|---|---:|
`;
  for (const [family, items] of additionalGroups) additionalMarkdown += `| ${family} | ${items.length} |\n`;
  for (const [family, items] of additionalGroups) {
    additionalMarkdown += `\n## ${family}\n\n| ID | Проверка | CWE / OWASP | Риск / уверенность | Рекомендация |\n|---|---|---|---|---|\n`;
    for (const rule of items) {
      additionalMarkdown += `| ${rule.id} | ${cell(rule.title)} | [${rule.cwe}](${rule.references[0]}) / ${rule.owasp} | ${rule.severity} / ${rule.confidence} | ${cell(rule.recommendation)} |\n`;
    }
  }
  additionalMarkdown += `
## Проверки

Для всех ${additional.length} правил в tests/fixtures/${name}-rules.json есть опасный пример
и безопасная альтернатива. tests/${name}-rules.test.ts проверяет находки через общий движок,
метаданные, языки, уникальность ID и сигнатур, координаты CRLF, ZIP и время обработки
больших файлов. Опасные примеры также проверяются на отсутствие находок каталога,
существовавшего перед добавлением этого набора.

## Первичные источники

- [Gitleaks: форматы сервисных credentials](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml)
- [Fastify: untrusted schemas](https://fastify.dev/docs/latest/Reference/Validation-and-Serialization/)
- [Pydantic model_construct](https://docs.pydantic.dev/latest/concepts/models/#creating-models-without-validation)
- [RubyVM binary bytecode](https://docs.ruby-lang.org/en/master/RubyVM/InstructionSequence.html#method-c-load_from_binary)
- [JSON Web Token RSA key size](https://github.com/auth0/node-jsonwebtoken)
- [CloudFront HTTPS](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-https-viewers-to-cloudfront.html)
- [Grafana configuration](https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/)
- [RabbitMQ access control](https://www.rabbitmq.com/docs/access-control)
- [Node.js VM](https://nodejs.org/api/vm.html)
- [DOMPurify](https://github.com/cure53/DOMPurify#can-i-configure-dompurify)
- [WebSocket payload limits](https://github.com/websockets/ws/blob/master/doc/ws.md)
- [Python security](https://docs.python.org/3/library/security_warnings.html)
- [OWASP deserialization](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
- [OWASP SQL injection prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [PHP security](https://www.php.net/manual/en/security.php)
- [Go HTML template](https://pkg.go.dev/html/template)
- [.NET security rules](https://learn.microsoft.com/en-us/dotnet/fundamentals/code-analysis/quality-rules/security-warnings)
- [Rails security](https://guides.rubyonrails.org/security.html)
- [Rust unsafe invariants](https://doc.rust-lang.org/nomicon/working-with-unsafe.html)
- [Apple Security](https://developer.apple.com/documentation/security)
- [Play WS](https://www.playframework.com/documentation/3.0.x/ScalaWS)
- [Docker container runtime](https://docs.docker.com/engine/containers/run/)
- [Kubernetes Pod Security](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [Terraform Cloud SQL](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/sql_database_instance)
`;
  writeFileSync(new URL(`../docs/security-rules-${name}.md`, import.meta.url), additionalMarkdown);
  console.log(`Generated ${additional.length} ${name} rules; total ${ruleCount}.`);
}

generateSupplement("additional", 200, createAdditionalRules());
generateSupplement("advanced", 300, createAdvancedRules());
const coverage = createCoverageRules();
writeFileSync(new URL("../docs/security-rules-coverage.md", import.meta.url), `# Охват 20 языков и форматов

Общий каталог: **${ruleCount} статических правил**. Добавлены C, C++, Dart, Elixir,
Lua и PowerShell: по 5 отдельных проверок для каждого языка и 6 общих проверок
секретов для всех шести языков, всего ${coverage.length} новых определений.

Список групп и расширений находится в app/lib/sast-languages.ts. Его используют
карточка «Охват», выбор языка, загрузка файлов и ZIP, определение языка и API.
Заголовок .h определяется как C++, если в нём есть признаки C++ (например namespace
или std::), иначе как C. Расширение .C считается C++.

Проверки эвристические: они не строят AST, не отслеживают все потоки данных и могут
совпасть в комментариях и строковых примерах. Опасные API требуют проверки
границы доверия; слабый хеш может применяться вне криптографии. Уверенность medium.
Проверка формата секрета не проверяет его действительность по сети.

| ID | Проверка | Языки | CWE | Риск |
|---|---|---|---|---|
${coverage.map((rule) => `| ${rule.id} | ${rule.title} | ${rule.languages.join(", ")} | [${rule.cwe}](${rule.references[0]}) | ${rule.severity} |`).join("\n")}

Опасные и безопасные примеры всех новых правил: tests/fixtures/coverage-rules.json.
Проверки общего движка, CRLF, языков, ZIP, JSON API и неизменности прежнего каталога:
tests/coverage-rules.test.ts. Новые определения добавлены после прежних 150000;
миграция 0011_coverage_20_languages переносит связи родительского снимка в SQL и
импортирует только новые определения. Предыдущие снимки сохраняются.

Первичные источники:
- [CERT C: строки и границы буферов](https://wiki.sei.cmu.edu/confluence/display/c/STR31-C.+Guarantee+that+storage+for+strings+has+sufficient+space+for+character+data+and+the+null+terminator)
- [CERT C: строки формата](https://wiki.sei.cmu.edu/confluence/display/c/FIO30-C.+Exclude+user+input+from+format+strings)
- [Dart: проверка TLS](https://api.dart.dev/dart-io/HttpClient/badCertificateCallback.html)
- [Dart: процессы и shell](https://api.dart.dev/dart-io/Process/run.html)
- [Phoenix: SQL, динамический код и Erlang-термы](https://phoenix.hexdocs.pm/security.html)
- [Lua: стандартные функции](https://www.lua.org/manual/5.4/manual.html)
- [PowerShell: предотвращение script injection](https://learn.microsoft.com/en-us/powershell/scripting/security/preventing-script-injection)

Обновление каталога: npm run rules:catalog.
`);
writeFileSync(new URL("../docs/security-rules-http.md", import.meta.url), createHttpCatalogMarkdown());
writeFileSync(new URL("../docs/security-rules-framework.md", import.meta.url), createFrameworkCatalogMarkdown());

writeFileSync(new URL("../docs/security-rules-composed.md", import.meta.url), `# Составные строки с HTTP-вводом

Общая база: **${ruleCount} определений**. Набор добавляет 50000 эвристических определений: 19000 конкатенаций с префиксом, 19000 с суффиксом, 6000 JavaScript template literals и 6000 Python f-strings. Это варианты существующих API и источников, а не новые классы уязвимостей.

Исходник: app/lib/sast-rules-composed.ts. Прежние 20000 определений и ID сохраняются. Снимок БД: 0009_composed_rule_catalog_70000.

Поддержаны прямой первый аргумент, строковые литералы и цепочки обращений к свойствам/индексам и методы источника без аргументов или с одним строковым аргументом. Вложенные вызовы, экранированные литералы, многострочные строки и aliases не покрываются. Комментарии и примеры в строках могут совпасть; типы, импорты и валидация требуют ручной проверки. Конкатенация с префиксом и суффиксом одновременно может дать две находки.

Метаданные CWE, риск и рекомендации унаследованы от исходных проверок. Уверенность medium. Сканер браузера и API использует индекс обязательных имён API.

Проверки: tests/composed-rules.test.ts. Обновление документации: npm run rules:catalog.
`);

writeFileSync(new URL("../docs/security-rules-expressions.md", import.meta.url), `# Формы выражений с HTTP-вводом

Общая база: **${ruleCount} статических определений** и 6 алгоритмических проверок потоков данных. Набор добавляет 80000 определений: по 19000 для ввода в скобках, конкатенации с префиксом/суффиксом вокруг ввода в скобках и ввода со значением по умолчанию; ещё 4000 — интерполяция исходных HTTP-источников. Это варианты 400 существующих записей API, а не новые классы уязвимостей.

Источники: app/lib/sast-rules-expressions.ts. ID EXPR_*. Прежние 70000 определений, их ID, порядок и метаданные сохранены. Снимок БД: 0010_expression_rule_catalog_150000.

Проверяется прямой первый аргумент. Методы источников допускают ноль аргументов либо один строковый литерал; поддержаны свойства и индексы. Значение по умолчанию: JavaScript/Ruby ||, Python or, PHP ??. Интерполяция: JavaScript template literal, Python f-string, PHP complex curly syntax, Ruby #{...}. Тип исходного значения не устанавливается: коллекции и объекты требуют проверки вручную. Ruby и PHP поддерживают только двойные кавычки для интерполяции.

Нет разрешения импортов, aliases, AST или межфайлового анализа. Вложенные вызовы, экранированные и многострочные литералы не покрываются. Комментарии и примеры могут совпасть. Уверенность medium, метаданные CWE и рекомендации унаследованы. Существующие более общие проверки могут дать дополнительные находки.

Все определения проверяются опасными и отрицательными примерами в отдельных процессах по языкам, чтобы ограничить память компилятора RegExp. Интеграционные проверки: tests/expression-rules.test.ts. Общий тестовый набор ограничен двумя одновременными файлами. Сканер сохраняет индекс обязательного имени API.

Обновление: npm run rules:catalog.
`);

writeFileSync(new URL("../docs/security-rules-transforms.md", import.meta.url), `# Ещё 70000 сигнатур строковых преобразований

Текущий каталог: **${ruleCount} определений**, охват — 25 языков и форматов.
Модуль app/lib/sast-rules-transforms.ts добавляет ровно 70000 уникальных определений после исторических 170036; их порядок, метаданные и хеш сохранены.

| Язык | Преобразования | Добавлено |
| --- | --- | ---: |
| JavaScript/TypeScript | trimStart(), trimEnd(), toString(), String() | 30000 |
| Python | lstrip(), rstrip(), lower(), str() | 30000 |
| PHP | ltrim(), rtrim() | 4000 |
| Ruby | lstrip, rstrip, включая вызов со скобками | 4000 |
| Groovy | String.valueOf(), (выражение).trim() | 800 |
| Perl | lc(), uc() | 800 |
| R | as.character(), trimws() | 400 |
| Всего | | 70000 |

Пример: axios.get(String(req.query['value'])) или system(trimws(input$value)). Преобразование строки само по себе не ограничивает адрес, команду или путь. Наследуются CWE, серьёзность, рекомендация и ссылки исходной пары API/источник. Каждая комбинация API, источника и преобразования имеет отдельный стабильный ID XFORM_; это варианты обнаружения существующих рисков, а не новые классы уязвимостей.

## Ограничения

Проверяются выражения в первом аргументе. Это сигнатуры средней уверенности без AST, анализа типов, импортов и потока данных через переменные. Для Groovy/Perl/R сохранены конкретные исходные ключи value, USER_INPUT и другие из пакета wave23. Настройки API, перегрузки, дополнительные аргументы и реальную возможность эксплуатации нужно проверять вручную. Явные обёртки validate() не совпадают с этими сигнатурами; это не оценка безопасности самой функции validate.

## Миграция и проверки

0013_transforms_catalog_240036 добавляет только 70000 определений, копирует связи родителя и сохраняет историю. Генератор: node scripts/generate-transform-migration.mjs. Старые миграции не изменяются.

tests/transform-rules.test.ts проверяет все 70000 выражений и отрицательные примеры, отсутствие дубликатов, хеш родителя, интеграцию семи языков, JSON/ZIP, координаты и время сканирования. npm run test:transforms-db проверяет реальную изолированную PostgreSQL: отсутствие родителя, полный хеш, все новые определения, повторное применение и откат при несоответствии содержимого.

Описание операций: [JavaScript trimStart](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/String/trimStart), [Python str](https://docs.python.org/3/library/stdtypes.html#text-sequence-type-str), [PHP ltrim](https://www.php.net/ltrim), [R trimws](https://stat.ethz.ch/R-manual/R-devel/library/base/html/trimws.html).
`);

writeFileSync(new URL("../docs/security-rules-wave23.md", import.meta.url), `# Ещё 20000 определений и охват 23 языков и форматов

Текущий каталог содержит **${ruleCount} статических определений**. Модуль app/lib/sast-rules-wave23.ts добавляет ровно 20000 уникальных сигнатур, сохраняя прежние 150036 определений, их порядок, метаданные и content hash.

| Набор | Определений |
|---|---:|
| JavaScript/TypeScript: HTTP-ввод после trim() | 7500 |
| Python: HTTP-ввод после strip() | 7500 |
| PHP: HTTP-ввод внутри trim() | 2000 |
| Ruby: HTTP-ввод после strip | 2000 |
| Groovy: 10 API × 10 входных выражений × 4 формы | 400 |
| Perl: 10 API × 10 входных выражений × 4 формы | 400 |
| R: 5 API × 10 входных выражений × 4 формы | 200 |
| Всего новых определений | 20000 |

Это сочетания опасных операций, источников и синтаксических форм, а не 20000 новых классов уязвимостей. trim/strip удаляют пробелы и не являются проверкой команды, SQL, URL или пути. Нормализованный набор наследует CWE и рекомендации исходных HTTP/FW-пар. ID: NORM_HTTP* и NORM_FW*.

Новые языки: Groovy (.groovy/.gvy/.gy/.gsh), Perl (.pl/.pm/.psgi), R (.r/.R/.rmd). Определение по расширению, подсказкам кода и выбору языка в интерфейсе; загрузка через JSON и ZIP. RMarkdown анализируется как текст, без выделения отдельных code chunks.

Groovy покрывает evaluate, GroovyShell, sql.execute/executeUpdate/rows/firstRow, Runtime.exec, System.load и Class.forName. Perl покрывает eval/system/exec, unlink/chdir, require/do, LWP::Simple и Storable::thaw. R покрывает system/system2, source, url и download.file. Четыре формы нового набора: прямой аргумент, скобки, строковый префикс и суффикс; для R используются paste0. ID: GRV0001–GRV0400, PERL0001–PERL0400, RLANG0001–RLANG0200.

Источники включают параметры и тело HTTP-запроса, заголовки, cookies, аргументы CLI и переменные окружения. Разные формы обращения могут представлять один и тот же канал. В выражениях нового языкового набора фиксированы демонстрационные имена value и USER_INPUT: произвольные имена полей не распознаются этими сигнатурами. Нет AST, разрешения импортов и алиасов или доказательства достижимости. Комментарии и строковые примеры могут совпасть. Проверяются только первый аргумент и ограниченные формы выражения; безопасность дополнительных аргументов требует ручной оценки. Сигнатуры с пользовательским путём или URL показывают потенциально опасную операцию и не доказывают выполнение сетевого запроса или обход каталога. Уверенность medium.

Миграция 0012_wave23_catalog_170036 включает только 20000 новых определений и переносит связи родительского снимка в SQL. Повторное применение не дублирует записи, изменение содержимого импортируемых определений вызывает откат транзакции. Генерация: node scripts/generate-wave23-migration.mjs.

Проверки: tests/wave23-rules.test.ts (все 20000 сигнатур, отрицательные примеры, интеграция, координаты, ZIP/JSON и скорость); tests/wave23-rule-db.test.mjs (реальная PostgreSQL, сохранение родителя, повторный импорт и откат); tests/api.integration.test.mjs (серверный анализ новых языков). Команда безопасного DB-теста: npm run test:wave23-db.

Первичные источники: [GroovyShell](https://docs.groovy-lang.org/latest/html/api/groovy/lang/GroovyShell.html), [Groovy SQL](https://docs.groovy-lang.org/latest/html/api/groovy/sql/Sql.html), [Perl eval](https://perldoc.perl.org/functions/eval), [Perl require](https://perldoc.perl.org/functions/require), [R download.file](https://www.stat.ethz.ch/R-manual/R-patched/library/utils/html/download.file.html).
`);
