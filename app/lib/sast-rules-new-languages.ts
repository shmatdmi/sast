import type { Rule } from "./sast-engine.ts";

/** Focused heuristics. Findings require review in the context of the program. */
export function createNewLanguageRules(): Rule[] {
  const specs: Array<[string, string, string, RegExp, string, string]> = [
    ["SOL001", "Solidity: сравнение tx.origin", "solidity", /\btx\.origin\s*(?:==|!=|===|!==)/, "CWE-287", "Для авторизации проверяйте msg.sender и модель доступа контракта."],
    ["SOL002", "Solidity: вызов selfdestruct", "solidity", /\bselfdestruct\s*\(/, "CWE-284", "Пересмотрите необходимость selfdestruct и ограничьте доступ к операции."],
    ["SOL003", "Solidity: вызов delegatecall", "solidity", /\.delegatecall\s*(?:\{|\()/, "CWE-829", "Проверяйте адрес и доверие к вызываемому контракту; ограничьте возможность изменения адреса."],
    ["ZIG001", "Zig: отключены проверки времени выполнения", "zig", /@setRuntimeSafety\s*\(\s*false\s*\)/, "CWE-693", "Сохраняйте проверки времени выполнения и проверяйте границы явно."],
    ["ZIG002", "Zig: запуск командной оболочки", "zig", /\bstd\.process\.Child\.init\s*\([^\n]*(?:"\/bin\/(?:ba)?sh"|"cmd(?:\.exe)?")\s*,\s*"(?:-c|\/c)"/i, "CWE-78", "Не передавайте недоверенные данные в командную строку оболочки; используйте фиксированный executable и отдельные аргументы."],
    ["ZIG003", "Zig: преобразование нулевого адреса в указатель", "zig", /@ptrFromInt\s*\(\s*0\s*\)/, "CWE-476", "Не разыменовывайте нулевой адрес; применяйте необязательный указатель и проверяйте его."],
    ["NEWLANG001", "Секрет в исходном коде", "solidity,zig", /\b(?:password|secret|api_?key|token)\s*[:=]\s*["'][^"'\r\n]{6,}["']/i, "CWE-798", "Удалите секрет и смените его; используйте защищённое хранилище."],
  ];
  return specs.map(([id, title, languages, pattern, cwe, recommendation]) => ({
    id, title, languages: languages.split(","), pattern, cwe, recommendation,
    description: `${title}: проверьте контекст и применимость находки.`,
    severity: "high", confidence: "medium", owasp: "A03:2021", category: "security",
    references: [`https://cwe.mitre.org/data/definitions/${cwe.slice(4)}.html`],
  }));
}
