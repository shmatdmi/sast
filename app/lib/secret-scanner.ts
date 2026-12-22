import { getSecretRules, MAX_REPORTED_FINDINGS } from "./sast-engine.ts";

export type SecretFinding = { ruleId: string; title: string; filename: string; line: number; column: number; recommendation: string };
export type SecretScanResult = { findings: SecretFinding[]; filesScanned: number; truncated: boolean };

// Only locations and guidance leave this scanner; source lines and credentials are never included.
export function scanSecrets(files: Array<{ name: string; code: string }>): SecretScanResult {
  const findings: SecretFinding[] = [];
  let truncated = false;
  const rules = getSecretRules().map((rule) => ({ rule, pattern: new RegExp(rule.pattern.source, rule.pattern.flags.replace(/[gy]/g, "")) }));
  for (const file of files) {
    const lines = file.code.split(/\r\n|\r|\n/);
    for (let index = 0; index < lines.length; index++) {
      const line = lines[index];
      for (const { rule, pattern } of rules) {
        const match = pattern.exec(line);
        if (!match || rule.exclude?.test(line)) continue;
        if (findings.length >= MAX_REPORTED_FINDINGS) { truncated = true; return { findings, filesScanned: files.length, truncated }; }
        findings.push({ ruleId: rule.id, title: rule.title, filename: file.name, line: index + 1, column: match.index + 1, recommendation: rule.recommendation });
      }
      if (/(?:^|[\\/])\.env(?:\.[^\\/]+)?$/i.test(file.name)) {
        const match = /^\s*(?:export\s+)?(?:[\w]*_)?(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_TOKEN|AUTH_TOKEN)\s*=\s*([^\s#'"$][^\s#]*)\s*(?:#.*)?$/i.exec(line);
        if (match && !/^(?:example|sample|placeholder|changeme|your[_-]|<|\*{3,})/i.test(match[1]) && match[1].length >= 6) {
          if (findings.length >= MAX_REPORTED_FINDINGS) return { findings, filesScanned: files.length, truncated: true };
          findings.push({ ruleId: "ENV001", title: "Секрет в файле окружения", filename: file.name, line: index + 1, column: match.index + 1, recommendation: "Удалите секрет из репозитория, смените его и используйте защищённое хранилище." });
        }
      }
    }
  }
  return { findings, filesScanned: files.length, truncated };
}
