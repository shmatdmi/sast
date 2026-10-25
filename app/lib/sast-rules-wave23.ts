import type { Rule } from "./sast-engine.ts";
import { createHttpRules } from "./sast-rules-http.ts";
import { createFrameworkRules } from "./sast-rules-framework.ts";

const escape = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const literal = `(?:"[^"\\\\\r\n]*"|'[^'\\\\\r\n]*')`;
const tail = `(?:\\s*(?:\\.[A-Za-z_]\\w*|->[A-Za-z_]\\w*|\\[(?:${literal}|\\d{1,10})\\]))*`;
const apis = new Map<string, string>();
export const getWave23RuleApi = (id: string): string | undefined => apis.get(id);

/** Trimming whitespace does not validate a command, query, URL or path. */
function normalizedRules(): Rule[] {
  return [...createHttpRules(), ...createFrameworkRules()].map(base => {
    const [api, channel] = base.title.split(": HTTP-ввод из ");
    const call = channel.endsWith("()");
    const source = `${call ? "(?:await\\s+)?" : ""}${escape(call ? channel.slice(0, -2) : channel)}${call ? `\\s*\\(\\s*(?:${literal})?\\s*\\)` : ""}${tail}`;
    const php = base.languages.includes("php");
    const python = base.languages.includes("python");
    const ruby = base.languages.includes("ruby");
    const expression = php ? `trim\\s*\\(\\s*${source}\\s*\\)`
      : `${source}\\s*\\.${python || ruby ? "strip" : "trim"}${ruby ? "(?:\\s*\\(\\s*\\))?" : "\\s*\\(\\s*\\)"}`;
    const id = `NORM_${base.id}`;
    apis.set(id, api);
    return { ...base, id, title: `${api}: HTTP-ввод из ${channel} после удаления пробелов`,
      description: `В ${api} первым аргументом передан HTTP-ввод из ${channel} после trim/strip. Удаление пробелов не ограничивает команды, SQL, URL или пути. Типы, импорты и предшествующая валидация требуют ручной проверки.`,
      pattern: new RegExp(`(?<![\\w$.:>])${escape(api)}\\s*\\(\\s*${expression}(?=\\s*[,)])`) };
  });
}

type Sink = [api: string, cwe: number];
type Profile = { id: string; language: string; reference: string; sinks: Sink[]; sources: string[] };
const profiles: Profile[] = [
  { id: "GRV", language: "groovy", reference: "https://docs.groovy-lang.org/latest/html/api/groovy/lang/GroovyShell.html",
    sinks: [["evaluate", 95], ["shell.evaluate", 95], ["new GroovyShell().evaluate", 95], ["sql.execute", 89],
      ["sql.executeUpdate", 89], ["sql.rows", 89], ["sql.firstRow", 89], ["Runtime.getRuntime().exec", 78], ["System.load", 22], ["Class.forName", 470]],
    sources: ["params.value", "params['value']", "request.getParameter('value')", "request.getHeader('X-Input')", "request.getQueryString()",
      "request.getReader().text", "request.inputStream.text", "request.cookies[0].value", "System.getenv('USER_INPUT')", "args[0]"] },
  { id: "PERL", language: "perl", reference: "https://perldoc.perl.org/functions/eval",
    sinks: [["eval", 95], ["system", 78], ["exec", 78], ["unlink", 22], ["chdir", 22], ["require", 94], ["do", 94],
      ["LWP::Simple::get", 918], ["LWP::Simple::getstore", 918], ["Storable::thaw", 502]],
    sources: ["$cgi->param('value')", "$cgi->url_param('value')", "$cgi->http('X-Input')", "$ENV{'QUERY_STRING'}", "$ENV{'HTTP_X_INPUT'}",
      "$ARGV[0]", "$c->param('value')", "$c->req->body", "$c->req->url->query->param('value')", "param('value')"] },
  { id: "RLANG", language: "r", reference: "https://www.stat.ethz.ch/R-manual/R-patched/library/utils/html/download.file.html",
    sinks: [["system", 78], ["system2", 78], ["source", 94], ["url", 918], ["download.file", 918]],
    sources: ["commandArgs(trailingOnly = TRUE)[1]", "Sys.getenv('USER_INPUT')", "readLines(stdin())[1]", "scan(stdin(), what = character())[1]",
      "input$value", "input[['value']]", "req$args$value", "req$postBody", "req$HTTP_X_INPUT", "req$QUERY_STRING"] },
];
const categoryFor = (cwe: number) => cwe === 78 ? "command" : cwe === 89 ? "sql" : [94, 95, 470].includes(cwe) ? "execution"
  : cwe === 918 ? "ssrf" : cwe === 502 ? "deserialization" : "path";
const recommendationFor = (cwe: number) => cwe === 78 ? "Используйте фиксированную команду и отдельные аргументы из allowlist; не передавайте пользовательскую строку shell."
  : cwe === 89 ? "Используйте параметризованный SQL с фиксированным текстом запроса."
    : cwe === 918 ? "Проверяйте схему, hostname, разрешённые адреса и перенаправления; блокируйте внутренние сети."
      : cwe === 502 ? "Не десериализуйте недоверенные объекты; используйте данные с явной схемой."
        : cwe === 22 ? "Ограничьте пути разрешённым каталогом и проверяйте канонический путь."
          : "Не исполняйте и не загружайте пользовательский код; выбирайте фиксированные обработчики из allowlist.";

function newLanguageRules(): Rule[] {
  return profiles.flatMap(profile => profile.sinks.flatMap(([api, cwe], apiIndex) => profile.sources.flatMap((sample, sourceIndex) => {
    const source = escape(sample).replace(/ /g, "\\s*");
    const concat = profile.language === "perl" ? "\\." : "\\+";
    const forms = [source, `\\(\\s*${source}\\s*\\)`,
      profile.language === "r" ? `paste0\\s*\\(\\s*${literal}\\s*,\\s*${source}\\s*\\)` : `${literal}\\s*${concat}\\s*${source}`,
      profile.language === "r" ? `paste0\\s*\\(\\s*${source}\\s*,\\s*${literal}\\s*\\)` : `${source}\\s*${concat}\\s*${literal}`];
    return forms.map((expression, formIndex): Rule => {
      const id = `${profile.id}${String((apiIndex * 10 + sourceIndex) * 4 + formIndex + 1).padStart(4, "0")}`;
      apis.set(id, api);
      return { id, languages: [profile.language], title: `${api}: недоверенный ввод из ${sample}, форма ${["прямой аргумент", "скобки", "префикс", "суффикс"][formIndex]}`,
        description: `Первый аргумент ${api} содержит ${sample}. Источник может контролироваться пользователем. Скобки и конкатенация не валидируют значение. Это сигнатура: проверьте типы, импорты, перегрузки, происхождение ввода и дополнительные аргументы.`,
        severity: [78, 89, 94, 95, 502].includes(cwe) ? "critical" : "high", confidence: "medium", cwe: `CWE-${cwe}`,
        owasp: cwe === 502 ? "A08:2021" : cwe === 918 ? "A10:2021" : "A03:2021", category: categoryFor(cwe),
        recommendation: recommendationFor(cwe), references: [`https://cwe.mitre.org/data/definitions/${cwe}.html`, profile.reference],
        pattern: new RegExp(`(?<![\\w$.:>])${escape(api)}\\s*\\(\\s*${expression}(?=\\s*[,)])`) };
    });
  })));
}

/** 19000 normalized HTTP pairs plus 1000 definitions for three new languages. */
export function createWave23Rules(): Rule[] { return [...normalizedRules(), ...newLanguageRules()]; }
