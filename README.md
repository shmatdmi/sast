# CodeSentry Local SAST

Команды модульных и интеграционных тестов и границы отчёта покрытия:
[тестирование](docs/testing.md).

Две крупные SQL-миграции хранятся через Git LFS. Перед клонированием
установите Git LFS (`git lfs install`); для уже клонированного репозитория
выполните `git lfs pull` перед сборкой и запуском миграций.

Локальный анализатор исходного кода. При работе через интерфейс исходники
анализируются в браузере; результаты сохраняются на сервере в истории.
При вызове API исходники передаются на сервер приложения для анализа.

## Требования

- Node.js 22.13 или новее

## Запуск

```bash
npm install
npm run dev
```

Откройте адрес, который появится в терминале.

## Возможности

- загрузка файла до 100 МБ, ZIP-архива проекта до 210 МБ или вставка фрагмента кода;
- локальная распаковка и совместный анализ до 500 исходников из ZIP с путём файла в JSON/SARIF;
- подсчёт физических строк проверенных исходников (включая комментарии и пустые строки)
  с отображением в результатах SAST и истории и сохранением в `scan_runs.scanned_lines`
  после завершения сканирования; пустой файл содержит 0 строк, завершающий перенос
  не добавляет строку, пропущенные файлы ZIP не учитываются;
- 25 групп языков и форматов: JavaScript, TypeScript, Python, Java, PHP, Go, C#, Ruby,
  Kotlin, Rust, Swift, Scala, Shell, C, C++, Dart, Elixir, Lua, PowerShell, Groovy, Perl, R, Solidity, Zig и конфигурационные файлы;
- 200007 статических правил для поиска секретов, SQL/NoSQL/command/template/LDAP-инъекций,
  XSS, SSRF, XXE, path traversal, prototype pollution, небезопасной
  десериализации, слабой криптографии, TLS/JWT/cookie-ошибок и опасных
  container/runtime-настроек;
- проверки XMLDecoder, Newtonsoft.Json TypeNameHandling, обработки DTD,
  экранирования Jinja, SSL-контекстов Python, TLS в PHP cURL, shell в Node.js,
  монтирования Docker socket, опасных capabilities и отключения seccomp;
- сигнатуры токенов AWS, GitHub, GitLab, Slack, npm, Stripe, SendGrid, Google API,
  Azure Storage, JWT, приватных ключей и URI баз данных;
- проверки CSRF в Django/Spring/Rails/ASP.NET, Electron и Android WebView,
  SSH host keys, IAM/S3 policies и GitHub Actions;
  [каталог набора из 86 правил](docs/security-rules.md), [каталог ещё 200 правил](docs/security-rules-expansion.md),
  [каталог следующих 300 правил](docs/security-rules-additional.md)
  и [каталог ещё 300 правил](docs/security-rules-advanced.md);
- загрузка Vue/Svelte и конфигураций `.conf`, `.ini`, `.toml`, `.tf`, `.hcl`, `.plist`;
- загрузка исходников и заголовков C/C++, `.dart`, `.ex`/`.exs`, `.lua`,
  `.ps1`/`.psm1`/`.psd1`; [36 проверок новых языков](docs/security-rules-coverage.md)
  включают секреты, опасные операции с памятью, shell, SQL, TLS и динамическим кодом;
- дополнительные проверки JWT claims/signatures, password hashing, Java XML/JNDI/XSLT,
  Rails/Play/Actix, gRPC, Phar/Psych/Oj и конфигураций Nginx/HAProxy/Redis/MongoDB/Elasticsearch;
- многострочные правила и лёгкий межстрочный source-to-sink анализ потоков
  недоверенных данных;
- привязка находок к CWE и OWASP;
- фильтрация по серьёзности, контекст и рекомендации по исправлению;
- экспорт JSON и SARIF 2.1.0 для GitHub Code Scanning и CI;
- анализ в браузере или на сервере через API, сохранение результатов в PostgreSQL.

## Ограничения

CodeSentry выполняет быстрый эвристический анализ в браузере и не строит полный
AST/CFG проекта. Он может выдавать ложные срабатывания и не видит зависимости
между файлами. Для защиты production-проекта дополняйте его dependency/secret
scanning, компиляторным SAST, DAST, fuzzing и ручным code review.

Из архивов анализируются поддерживаемые текстовые файлы размером до 100 МБ каждый
(не более 200 МБ после распаковки). Каталоги зависимостей и сборки, включая
`node_modules`, `vendor`, `dist` и `build`, пропускаются.

## Проверка

```bash
npm run lint
npm test
```

Автоматический анализ не заменяет ручной аудит, dependency scanning и code review.

## MCP

MCP-сервер доступен по адресу `POST /api/mcp` через Streamable HTTP и требует
Bearer-токен, полученный через `POST /api/auth/login`. Токен действует 12 часов.
Инструменты `scan_sources`, `list_scans` и `get_scan` запускают проверку переданных
файлов, показывают историю и открывают результат. MCP не читает локальные файлы
и не клонирует Git-репозитории: исходники передаёт клиент.

Например, для Codex CLI после получения токена и установки переменных
`BASE_URL` и `SAST_TOKEN`:

```bash
codex mcp add codesentry --url "$BASE_URL/api/mcp" --bearer-token-env-var SAST_TOKEN
```

Запускайте Codex с этой переменной окружения; после истечения срока получите
новый токен. Примеры авторизации и запросов доступны на странице `/instructions`
в приложении.

## API проверки ZIP-архива

Авторизованный пользователь может отправить архив исходного кода в
`POST /api/scans/archive` как `multipart/form-data`. Обязательные поля:

- `archive` — ZIP-архив размером до 210 МБ;
- `release` — идентификатор вида `test-456`.

Поле `projectName` необязательно; без него используется имя архива. Результат
сохраняется в истории и возвращается в ответе вместе с `scanId`, сводкой и
массивом находок.

```bash
curl -c cookies.txt \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"your-password"}' \
  http://localhost/api/auth/login

curl -b cookies.txt \
  -F "archive=@project.zip;type=application/zip" \
  -F "release=TEST-1" \
  -F "projectName=Example project" \
  http://localhost/api/scans/archive
```

## API проверки исходников через JSON

`POST /api/scans/json` запускает SAST-анализ исходников на сервере и сохраняет
результат в истории. Нужна сессия авторизованного пользователя (cookie после
`POST /api/auth/login`, как в примере выше) и `Content-Type: application/json`.
Все три поля обязательны:

```json
{
  "projectName": "Example project",
  "release": "TEST-1",
  "files": [
    { "name": "src/app.js", "code": "eval(req.query.code);\n" },
    { "name": "src/main.py", "code": "print('hello')\n" }
  ]
}
```

Сохраните JSON в `request.json` в UTF-8 и отправьте:

```bash
curl -b cookies.txt \
  -H "Content-Type: application/json" \
  --data-binary @request.json \
  http://localhost/api/scans/json
```

`projectName` — 1–512 символов; `release` — 2–4 латинские буквы, дефис и число
1–9999. `files` — от 1 до 500 файлов; каждый содержит относительный путь `name`
и строку `code` (допускается пустой файл). Язык определяется по имени и коду.
Пути должны быть уникальными, без `..`; поддерживаются те же расширения,
что при загрузке исходников через интерфейс. Все явно переданные файлы
анализируются, включая тесты и файлы из каталогов зависимостей.
Лимиты: 100 МБ UTF-8 на файл, 200 МБ исходников суммарно, 256 МБ на всё тело JSON, включая экранирование.
Символы переноса строки и кавычки в `code` должны быть экранированы по правилам JSON.

Успешный ответ: `201`, поля `scanId`, `createdAt`, `version`, `projectName`,
`release`, `language`, `filesScanned`, `scannedLines`, `durationMs`, `summary`
и `findings`. Результат доступен также через `GET /api/scans?id=<scanId>`.
Ошибки возвращаются как `{ "error": "описание" }`: `400` — некорректный JSON
или поля, `401` — нет сессии, `413` — превышен размер или количество файлов,
`415` — неверный Content-Type, `500` — ошибка анализа или сохранения.

`POST /api/scans` по-прежнему сохраняет уже готовый отчёт; для запуска анализа
используйте `/api/scans/json` или `/api/scans/archive`.

### Время запуска и проверенный коммит

Результаты SAST и Sonar Lite содержат `startedAt` (время запуска в UTC, ISO 8601)
и `commitHash`. Эти значения сохраняются в БД, показываются в результатах и
истории SAST и включаются в JSON/SARIF. Поле `scannedAt` в JSON соответствует
времени запуска, а не времени скачивания отчёта.

При передаче исходников через `/api/scans/json` добавьте необязательное поле
`"commitHash": "<хеш проверенного коммита>"`. Для ZIP передайте текстовое поле:

```bash
curl -b cookies.txt \
  -F "archive=@project.zip;type=application/zip" \
  -F "release=TEST-1" \
  -F "commitHash=$(git rev-parse HEAD)" \
  http://localhost/api/scans/archive
```

Команду `git rev-parse HEAD` выполняйте в репозитории, из которого получены
проверяемые исходники. В интерфейсе хеш указывается в форме запуска.
Допустимы 7–40 или 64 шестнадцатеричных символа; регистр нормализуется.
Если хеш не передан, `commitHash` равен `null`: содержимое файла или ZIP
не позволяет надёжно определить коммит автоматически.

При серверном анализе время фиксируется при получении запроса. При сохранении
готового отчёта (`POST /api/scans` и `POST /api/sonar-scans`) можно передать
`startedAt` с часовым поясом и `commitHash` на верхнем уровне JSON; без времени
используется время получения запроса. У старых записей `startedAt` и
`commitHash` остаются `null`, поскольку эти данные ранее не сохранялись.

## Docker Compose + PostgreSQL

Каталог текущих 200007 SAST-правил также хранится в отдельной схеме `sast_rules`.
Из них 149000 — сочетания 400 записей опасных API со способами доступа к HTTP-вводу
и формами составных строк.
Дополнительные 15000 определений описаны в [каталоге фреймворков](docs/security-rules-framework.md).
Исходный HTTP-набор из 4000 определений покрывает 400 опасных API × 10 источников HTTP-ввода
в JavaScript/TypeScript, Python, PHP и Ruby; ограничения описаны в [каталоге HTTP](docs/security-rules-http.md).
Её создаёт и наполняет миграция; повторный импорт: `npm run rules:seed`.
Структура, версионирование и SQL-запросы: [каталог правил в БД](docs/sast-rule-database.md).
Подключение сканера к этому каталогу пока не выполнено — анализ использует
встроенный набор правил.

Build a new image with a unique application version:

```bash
npm run image:build
```

To build and push `shmatdmi/codesentry-sast:latest` to Docker Hub, use
`npm run image:publish`.

The command generates a version such as `1.1.0+build.20260920T123456789Z` and
passes it to Docker. The deployed version is shown in the UI and returned by
`GET /api/health`. Set the `APP_BUILD_VERSION` build argument to use an explicit
version in CI.

Финальный Docker-образ содержит компактный Node runtime: готовую клиентскую
и серверную сборку, необходимые зависимости и сжатые SQL-миграции. Инструменты
сборки и дубликат данных Sites из `dist/.openai` исключены. Все **200007 правил**
сохранены; миграции читаются потоково, а уже применённые пропускаются по
существующему журналу Drizzle.

Для локальной подготовки этого пакета используйте `npm run build:node`
(результат — `runtime-image/`). Проверка полного пакета с запуском сервера,
миграциями и временной PostgreSQL: `npm run test:runtime` (нужен Docker).
Публикацию релиза выполняйте через `npm run image:publish`.

1. Create the environment file: `Copy-Item .env.example .env` (or `cp .env.example .env` on Linux).
2. Replace `POSTGRES_PASSWORD` and `INITIAL_ADMIN_PASSWORD` in `.env` with long random passwords.
3. Start the stack: `docker compose up -d --build`.
4. Check it: `docker compose ps` and open `http://localhost/api/health`.

PostgreSQL is available only inside the Compose network and does not publish port 5432 on the host, so it does not conflict with another PostgreSQL container on the server. Data is stored in the named volume `codesentry-sast_sast_postgres_data`. Migrations run automatically before the application starts.

For Drizzle commands run outside Compose, set `DATABASE_URL` explicitly to the
intended PostgreSQL connection URI. There is no built-in database password or
fallback connection; percent-encode special characters in URI credentials.

The first login creates the initial administrator from `INITIAL_ADMIN_USERNAME`
and `INITIAL_ADMIN_PASSWORD`. Further accounts are managed in the
**Пользователи** section. When the service is exposed through HTTPS, set
`AUTH_COOKIE_SECURE=true`; leave it `false` only for the current plain-HTTP
deployment.

To expose the application on another host port, set `APP_PORT` in `.env`. Do not delete the database volume unless the stored scan metadata is no longer needed.

Ещё 50000 определений для составных строк описаны в [каталоге](docs/security-rules-composed.md).

Набор до 150000 расширен ещё на 80000 форм выражений: [каталог](docs/security-rules-expressions.md).

Добавлены 20000 определений нормализованного ввода и Groovy/Perl/R: [каталог](docs/security-rules-wave23.md).

Добавлены ещё 70000 сигнатур строковых преобразований: [каталог](docs/security-rules-transforms.md).

В предыдущей версии каталог был расширен до 380000 статических определений: были добавлены 139964 сигнатуры
конкатенации преобразованного ввода с префиксом или суффиксом.
Состав, ограничения и миграция: [каталог](docs/security-rules-transform-expressions.md).

Миграция 0016 сократила каталог до 200000 правил: 170036 базовых и 29964 вариантов преобразований. Миграция 0017 добавляет семь эвристик для Solidity и Zig. Часть прежних сигнатур, включая составные преобразования, больше не выполняется, поэтому результаты отдельных сканирований могут отличаться. Миграция 0016 удаляет два устаревших встроенных снимка и неиспользуемые определения, сохраняя правила, на которые ссылаются другие наборы. После миграции рекомендуется выполнить `VACUUM (ANALYZE)`; обычный VACUUM не гарантирует возврат места операционной системе.
