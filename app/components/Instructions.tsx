"use client";

import { useState } from "react";
import Link from "next/link";
import type { AuthUser } from "../lib/auth";
import { appVersion } from "../lib/version";
import { AlertIcon, CodeIcon, CopyIcon, FileIcon, ScanIcon, ShieldIcon, UserIcon } from "./icons";

const loginExample = `# Укажите адрес вашего экземпляра сервиса и используйте HTTPS.
BASE_URL="https://sast.example.com"
read -rp "Логин: " SAST_USER
read -rsp "Пароль: " SAST_PASSWORD; printf '\\n'
set -o pipefail
SAST_TOKEN=$(SAST_USER="$SAST_USER" SAST_PASSWORD="$SAST_PASSWORD" \\
  jq -n '{username: env.SAST_USER, password: env.SAST_PASSWORD}' | \\
  curl --fail-with-body -sS -H 'Content-Type: application/json' \\
    --data-binary @- "$BASE_URL/api/auth/login" | jq -er '.access_token')
unset SAST_PASSWORD
export SAST_TOKEN`;

const gitExample = `# Выполните в каталоге нужного Git-репозитория.
# Если репозиторий ещё не клонирован, замените адрес и выполните:
# git clone https://github.com/OWNER/REPO.git my-project
# cd my-project
COMMIT_HASH=$(git rev-parse HEAD)
git archive --format=zip -o /tmp/codesentry-project.zip "$COMMIT_HASH"
curl --fail-with-body -sS \\
  -H "Authorization: Bearer $SAST_TOKEN" \\
  -F 'archive=@/tmp/codesentry-project.zip;type=application/zip' \\
  -F 'projectName=my-project' -F 'release=TEST-1' \\
  -F "commitHash=$COMMIT_HASH" \\
  "$BASE_URL/api/scans/archive" | tee scan-result.json | jq .
SCAN_ID=$(jq -er '.scanId' scan-result.json)`;

const jsonExample = `jq -n --rawfile code ./app.js \\
  '{projectName:"my-project", release:"TEST-2", files:[{name:"app.js", code:$code}]}' | \\
  curl --fail-with-body -sS -H "Authorization: Bearer $SAST_TOKEN" \\
    -H 'Content-Type: application/json' --data-binary @- \\
    "$BASE_URL/api/scans/json" | jq .`;

const historyExample = `# Последние проверки; поиск выполняется по проекту или релизу.
curl --fail-with-body -sS -G -H "Authorization: Bearer $SAST_TOKEN" \\
  --data-urlencode 'q=my-project' "$BASE_URL/api/scans" | jq .

# SCAN_ID можно взять из ответа на запуск проверки.
curl --fail-with-body -sS -G -H "Authorization: Bearer $SAST_TOKEN" \\
  --data-urlencode "id=$SCAN_ID" "$BASE_URL/api/scans" | jq .`;

const codexExample = `# Выполните после получения SAST_TOKEN в этом же терминале.
codex mcp add codesentry --url "$BASE_URL/api/mcp" \\
  --bearer-token-env-var SAST_TOKEN
codex mcp list
codex`;

const mcpExample = `# Проверка MCP без специального клиента.
curl --fail-with-body -sS "$BASE_URL/api/mcp" \\
  -H "Authorization: Bearer $SAST_TOKEN" \\
  -H 'Content-Type: application/json' \\
  -H 'Accept: application/json, text/event-stream' \\
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"curl","version":"1.0"}}}' | jq .

curl --fail-with-body -sS "$BASE_URL/api/mcp" \\
  -H "Authorization: Bearer $SAST_TOKEN" \\
  -H 'Content-Type: application/json' \\
  -H 'Accept: application/json, text/event-stream' \\
  -H 'MCP-Protocol-Version: 2025-11-25' \\
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | jq .`;

const mcpScanExample = `# Файл app.js передаётся в инструмент scan_sources.
jq -n --rawfile code ./app.js \\
  '{jsonrpc:"2.0", id:3, method:"tools/call", params:{name:"scan_sources", arguments:{projectName:"my-project", release:"TEST-3", files:[{name:"app.js", code:$code}]}}}' | \\
  curl --fail-with-body -sS "$BASE_URL/api/mcp" \\
    -H "Authorization: Bearer $SAST_TOKEN" \\
    -H 'Content-Type: application/json' \\
    -H 'Accept: application/json, text/event-stream' \\
    -H 'MCP-Protocol-Version: 2025-11-25' --data-binary @- | jq .`;

const finishExample = `# Проверить доступность сервиса и БД.
curl --fail-with-body -sS "$BASE_URL/api/health" | jq .

# Завершить текущую сессию и удалить токен из окружения.
curl --fail-with-body -sS -X POST \\
  -H "Authorization: Bearer $SAST_TOKEN" "$BASE_URL/api/auth/logout"
unset SAST_TOKEN`;

function CodeBlock({ code, label = "Bash" }: { code: string; label?: string }) {
  const [status, setStatus] = useState("");
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setStatus("Скопировано");
    } catch {
      setStatus("Выделите и скопируйте текст вручную");
    }
  };
  return <div className="guide-code"><div className="guide-code-bar"><span>{label}</span><button type="button" onClick={() => void copy()}><CopyIcon size={14} />Копировать</button></div><pre><code>{code}</code></pre><span className="guide-copy-status" role="status">{status}</span></div>;
}

export default function Instructions({ user }: { user: AuthUser }) {
  return (
    <main className="app-shell" id="top">
      <aside className="sidebar" aria-label="Основная навигация">
        <Link className="brand" href="/"><span className="brand-mark"><ShieldIcon size={20} /></span><span>CODE<strong>SENTRY</strong></span></Link>
        <nav>
          <div className="sidebar-heading">Проводник</div>
          <div className="sidebar-project">CODESENTRY <span>РАБОЧАЯ ОБЛАСТЬ</span></div>
          <Link href="/#overview"><ScanIcon size={17} /><span>Обзор</span></Link>
          <Link href="/#scanner"><CodeIcon size={17} /><span>Сканер</span></Link>
          <Link href="/#sonar"><ShieldIcon size={17} /><span>Sonar Lite</span></Link>
          <Link href="/#history"><FileIcon size={17} /><span>История</span></Link>
          <Link href="/#findings"><AlertIcon size={17} /><span>Находки</span></Link>
          <Link href="/#how"><FileIcon size={17} /><span>Справка</span></Link>
          <a className="active" aria-current="page" href="/instructions"><CodeIcon size={17} /><span>Инструкции</span></a>
          {user.role === "admin" && <Link href="/#users"><UserIcon size={17} /><span>Пользователи</span></Link>}
        </nav>
        <div className="sidebar-status"><span className="status-dot" /><div><strong>Движок активен</strong><small>Локальный режим</small></div></div>
        <div className="sidebar-version">v{appVersion}</div>
      </aside>
      <div className="app-main">
        <header className="topbar"><div className="breadcrumbs"><span>CodeSentry</span><i>/</i><strong>Инструкции</strong></div><div className="topbar-actions"><span className="account-name"><UserIcon size={14} />{user.displayName}</span><Link className="guide-back" href="/">Вернуться к сканеру</Link></div></header>
        <div className="dashboard-content guide-page">
          <div className="guide-heading"><span className="eyebrow">РУКОВОДСТВО ПО РАБОТЕ</span><h1>Инструкции</h1><p>Запускайте проверки из Linux, получайте результаты через API и подключайте AI-ассистента к CodeSentry.</p></div>
          <nav className="guide-toc" aria-label="Разделы инструкции"><a href="#service">О сервисе</a><a href="#start">Начало работы</a><a href="#git">Git и ZIP</a><a href="#json">Исходники в JSON</a><a href="#history-api">Результаты</a><a href="#mcp">MCP</a><a href="#limits">Ограничения</a><a href="#help-api">Ошибки и выход</a></nav>
          <div className="guide-layout"><div className="guide-content">
            <section className="guide-section" id="service"><span className="guide-step">О СЕРВИСЕ</span><h2>Как работает CodeSentry</h2><p>На странице сканера можно вставить код или выбрать исходный файл либо ZIP, указать релиз и запустить SAST и Sonar Lite. SAST ищет небезопасные конструкции и показывает серьёзность, CWE, расположение и рекомендации; Sonar Lite проверяет показатели качества кода.</p><p>В истории можно найти сохранённую проверку и открыть её находки. Управление пользователями доступно администратору. Автоматическая проверка помогает найти проблемы, но результаты необходимо оценивать с учётом контекста проекта.</p></section>
            <section className="guide-section" id="start"><span className="guide-step">01 / НАЧАЛО РАБОТЫ</span><h2>Подготовка и авторизация</h2><p>Примеры рассчитаны на Bash в Linux. Понадобятся <code>curl</code>, <code>jq</code> и <code>git</code>. Замените адрес сервиса на свой и выполните команды в одном терминале. Пароль вводится без отображения на экране.</p><CodeBlock code={loginExample} /><p>Токен действует 12 часов. Его нужно передавать в заголовке <code>Authorization: Bearer</code>; после истечения срока войдите заново. Не сохраняйте токен в репозитории и не передавайте его по незащищённому HTTP.</p></section>
            <section className="guide-section" id="git"><span className="guide-step">02 / ПРОВЕРКА РЕПОЗИТОРИЯ</span><h2>Запустите SAST для Git</h2><p>Клонируйте репозиторий обычным способом и перейдите в его каталог. Команда ниже упакует текущий коммит, отправит ZIP на сервер и сохранит ответ в <code>scan-result.json</code>.</p><CodeBlock code={gitExample} /><p><code>git archive</code> включает только файлы выбранного коммита: незакоммиченные и неотслеживаемые изменения, а также содержимое Git submodules в архив не попадут. Сервер не клонирует репозиторий самостоятельно.</p></section>
            <section className="guide-section" id="json"><span className="guide-step">03 / ИСХОДНИКИ</span><h2>Проверьте файл через JSON</h2><p>Для небольших наборов исходников передайте массив <code>files</code>, указав имя и содержимое каждого файла. Пример читает локальный <code>app.js</code>; в ответе будут идентификатор, сводка и находки.</p><CodeBlock code={jsonExample} /></section>
            <section className="guide-section" id="history-api"><span className="guide-step">04 / РЕЗУЛЬТАТЫ</span><h2>Найдите и откройте проверку</h2><p>Результаты автоматически сохраняются в истории. Список возвращает до 50 последних записей, а запрос по идентификатору — подробности с находками.</p><CodeBlock code={historyExample} /><p>Отчёты JSON и SARIF также можно выгрузить из интерфейса после открытия результата в истории.</p></section>
            <section className="guide-section" id="mcp"><span className="guide-step">05 / MCP</span><h2>Подключите AI-ассистента</h2><p>MCP-сервер доступен по адресу <code>/api/mcp</code> и использует Streamable HTTP и тот же Bearer-токен. Клиент должен уметь передавать заголовок авторизации; OAuth и отдельное продление токена не предусмотрены.</p><h3>Например, Codex CLI</h3><p>Получите токен командами выше, затем зарегистрируйте сервер и запустите Codex из того же окружения:</p><CodeBlock code={codexExample} /><p>При истечении токена получите новый и запустите клиент с обновлённой переменной окружения. Можно попросить ассистента проверить переданные ему исходники или показать последние проверки. MCP не имеет доступа к файлам компьютера сам по себе: клиент передаёт исходный код в инструмент.</p><div className="guide-tools"><div><code>scan_sources</code><span>Проверить переданные файлы и сохранить результат.</span></div><div><code>list_scans</code><span>Получить историю, при необходимости отфильтровать по проекту или релизу.</span></div><div><code>get_scan</code><span>Открыть проверку по идентификатору и получить находки.</span></div></div><h3>Проверка подключения через curl</h3><p>Эти запросы показывают согласование протокола и список инструментов. MCP работает без отдельного идентификатора сессии.</p><CodeBlock code={mcpExample} /><h3>Запуск инструмента MCP</h3><p>После подключения можно передать исходник в <code>scan_sources</code>. Проверка сохранится в истории:</p><CodeBlock code={mcpScanExample} /></section>
            <section className="guide-section" id="limits"><span className="guide-step">06 / ПРАВИЛА РАБОТЫ</span><h2>Формат и ограничения</h2><ul><li>Релиз: 2–4 латинские буквы, дефис и число от 1 до 9999, например <code>TEST-1</code>.</li><li>ZIP — до 210 МБ, тело JSON — до 256 МБ; максимум 500 исходных файлов и 200 МБ исходного кода суммарно. Отдельный файл — до 100 МБ.</li><li>Для ZIP неподдерживаемые, бинарные, тестовые и некоторые служебные файлы пропускаются; количество пропущенных файлов возвращается в ответе.</li><li><code>commitHash</code> необязателен. Проверка выполняется синхронно, её результат сохраняется в БД.</li><li>При использовании API и MCP исходники передаются на сервер CodeSentry; не отправляйте материалы, для которых это запрещено.</li></ul></section>
            <section className="guide-section" id="help-api"><span className="guide-step">07 / ДИАГНОСТИКА</span><h2>Ошибки и завершение сеанса</h2><p><code>401</code> означает отсутствие или истечение токена; <code>403</code> — недостаточно прав; <code>400</code> — проверьте поля запроса; <code>413</code> — превышен допустимый размер; <code>503</code> может указывать на недоступность сервиса или БД.</p><CodeBlock code={finishExample} /></section>
          </div><aside className="guide-note"><ShieldIcon size={20} /><strong>Проверки под вашим именем</strong><p>MCP и API используют права вашей учётной записи. Токен даёт доступ к её операциям и истории сервиса.</p><a href="#start">К авторизации ↑</a></aside></div>
          <footer><p>CodeSentry Local SAST · v{appVersion}</p><span>Документация сервиса</span><span className="footer-status"><i />LOCAL</span></footer>
        </div>
      </div>
    </main>
  );
}
