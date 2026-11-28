import type { Rule } from "./sast-engine.ts";
import { createHttpRules } from "./sast-rules-http.ts";
import { createFrameworkRules } from "./sast-rules-framework.ts";
import { createWave23Rules, getWave23RuleApi } from "./sast-rules-wave23.ts";

const escape = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const literal = `(?:"[^"\\\\\r\n]*"|'[^'\\\\\r\n]*')`;
const tail = `(?:\\s*(?:\\.[A-Za-z_]\\w*|->[A-Za-z_]\\w*|\\[(?:${literal}|\\d{1,10})\\]))*`;
const end = "(?=\\s*[,)])";
const apis = new Map<string, string>();
const tokens = new Map<string, readonly string[]>();
export const getTransformRuleApi = (id: string): string | undefined => apis.get(id);
export const getTransformRuleTokens = (id: string): readonly string[] | undefined => tokens.get(id);
type Form = { key: string; expression: string };

function forms(language: string, source: string): Form[] {
  const call = (name: string): Form => ({ key: name, expression: `${escape(name)}\\s*\\(\\s*${source}\\s*\\)` });
  const method = (name: string, ruby = false): Form => ({ key: name,
    expression: `${source}\\s*\\.${name}${ruby ? "(?:\\s*\\(\\s*\\))?" : "\\s*\\(\\s*\\)"}` });
  switch (language) {
    case "javascript": return [method("trimStart"), method("trimEnd"), method("toString"), call("String")];
    case "python": return [method("lstrip"), method("rstrip"), method("lower"), call("str")];
    case "php": return [call("ltrim"), call("rtrim")];
    case "ruby": return [method("lstrip", true), method("rstrip", true)];
    case "groovy": return [call("String.valueOf"), { key: "trim", expression: `\\(\\s*${source}\\s*\\)\\s*\\.trim\\s*\\(\\s*\\)` }];
    case "perl": return [call("lc"), call("uc")];
    case "r": return [call("as.character"), call("trimws")];
    default: throw new Error(`Unsupported transform language: ${language}`);
  }
}

function extend(base: Rule, api: string, source: string, sourceToken: string, include: () => boolean): Rule[] {
  return forms(base.languages[0], source).filter(() => include()).map(({ key, expression }) => {
    const id = `XFORM_${base.id}_${key.replaceAll(".", "_")}`;
    apis.set(id, api);
    tokens.set(id, [sourceToken.replace(/\s+/g, ""), key]);
    return { ...base, id, title: `${base.title}; преобразование ${key}`,
      description: `Первый аргумент ${api} содержит недоверенный ввод после ${key}. Строковое преобразование не заменяет валидацию команд, SQL, URL, шаблонов или путей. Это сигнатура: проверьте типы, импорты, реальные настройки API, происхождение ввода и предшествующую валидацию.`,
      pattern: new RegExp(`(?<![\\w$.:>])${escape(api)}\\s*\\(\\s*${expression}${end}`) };
  });
}

/** 68000 HTTP/framework transforms and 2000 Groovy/Perl/R expression transforms. */
export function createTransformRules(limit = 70000): Rule[] {
  if (!Number.isInteger(limit) || limit < 0 || limit > 70000) throw new RangeError("Transform rule limit must be between 0 and 70000");
  let position = 0;
  // A permutation spreads the selected forms across APIs, channels and languages.
  const include = () => ((position++ * 27929) % 70000) < limit;
  const http = [...createHttpRules(), ...createFrameworkRules()].flatMap(base => {
    const [api, channel] = base.title.split(": HTTP-ввод из ");
    const call = channel.endsWith("()");
    const source = `${call ? "(?:await\\s+)?" : ""}${escape(call ? channel.slice(0, -2) : channel)}${call ? `\\s*\\(\\s*(?:${literal})?\\s*\\)` : ""}${tail}`;
    return extend(base, api, source, call ? channel.slice(0, -2) : channel, include);
  });
  const languages = createWave23Rules().filter(base => !base.id.startsWith("NORM_")).flatMap(base => {
    const api = getWave23RuleApi(base.id)!;
    const prefix = `(?<![\\w$.:>])${escape(api)}\\s*\\(\\s*`;
    if (!base.pattern.source.startsWith(prefix) || !base.pattern.source.endsWith(end)) throw new Error(`Unexpected source pattern: ${base.id}`);
    const sample = base.title.split(": недоверенный ввод из ")[1].split(", форма ")[0];
    return extend(base, api, base.pattern.source.slice(prefix.length, -end.length), sample, include);
  });
  return [...http, ...languages];
}
