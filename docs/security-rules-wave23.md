# Ещё 20000 определений и охват 23 языков и форматов

Текущий каталог содержит **380000 статических определений**. Модуль app/lib/sast-rules-wave23.ts добавляет ровно 20000 уникальных сигнатур, сохраняя прежние 150036 определений, их порядок, метаданные и content hash.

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
