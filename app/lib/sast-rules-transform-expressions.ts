import type { Rule } from "./sast-engine.ts";
import { createTransformRules, getTransformRuleApi, getTransformRuleTokens } from "./sast-rules-transforms.ts";

// Freeze the selection in parent-catalog order to reach exactly 380000 definitions.
// Each selected entry is a concrete prefix/suffix expression, with its own stable ID.
export const transformExpressionRuleCount = 139964;
const apis = new Map<string, string>();
const tokens = new Map<string, readonly string[]>();
export const getTransformExpressionRuleApi = (id: string): string | undefined => apis.get(id);
export const getTransformExpressionRuleTokens = (id: string): readonly string[] | undefined => tokens.get(id);
const escape = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const literal = `(?:"[^"\\\\\r\n]*"|'[^'\\\\\r\n]*')`;
const end = "(?=\\s*[,)])";

/** Concatenation does not make a transformed, untrusted source safe for a sink. */
export function createTransformExpressionRules(parent: readonly Rule[] = createTransformRules()): Rule[] {
  const rules: Rule[] = [];
  for (const base of parent) {
    const api = getTransformRuleApi(base.id);
    if (!api) throw new Error(`Missing transform API: ${base.id}`);
    const prefix = `(?<![\\w$.:>])${escape(api)}\\s*\\(\\s*`;
    if (!base.pattern.source.startsWith(prefix) || !base.pattern.source.endsWith(end)) {
      throw new Error(`Unexpected transform pattern: ${base.id}`);
    }
    const value = base.pattern.source.slice(prefix.length, -end.length);
    const language = base.languages[0];
    const operator = language === "php" || language === "perl" ? "\\." : "\\+";
    for (const form of ["PREFIX", "SUFFIX"] as const) {
      const left = form === "PREFIX" ? literal : value;
      const right = form === "PREFIX" ? value : literal;
      const expression = language === "r"
        ? `paste0\\s*\\(\\s*${left}\\s*,\\s*${right}\\s*\\)`
        : `${left}\\s*${operator}\\s*${right}`;
      const id = `TX_${form}_${base.id}`;
      apis.set(id, api);
      const required = getTransformRuleTokens(base.id);
      if (!required) throw new Error(`Missing transform tokens: ${base.id}`);
      tokens.set(id, language === "r" ? [...required, "paste0"] : required);
      const label = form === "PREFIX" ? "строковый префикс" : "строковый суффикс";
      rules.push({ ...base, id, title: `${base.title}; ${label}`,
        description: `Первый аргумент ${api} содержит преобразованный недоверенный ввод и ${label}. Конкатенация и строковое преобразование не проверяют команды, SQL, URL или пути. Сигнатура требует проверки типов, импортов, настроек API, происхождения ввода и предшествующей валидации.`,
        pattern: new RegExp(`${prefix}${expression}${end}`),
      });
      if (rules.length === transformExpressionRuleCount) return rules;
    }
  }
  throw new Error(`Not enough transform expressions: ${rules.length}`);
}
