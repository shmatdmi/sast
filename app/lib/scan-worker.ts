import { scanCodeQuality } from "./sonar-lite.ts";

self.onmessage = async (event: MessageEvent<{ kind: "sast" | "sonar" | "secrets"; files: Array<{ name: string; code: string }>; language?: string }>) => {
  try {
    const { kind, files, language } = event.data;
    let result;
    if (kind === "sonar") result = scanCodeQuality(files);
    else if (kind === "secrets") {
      const { scanSecrets } = await import("./secret-scanner.ts");
      result = scanSecrets(files);
    } else {
      const { scanCode, scanFiles } = await import("./sast-engine.ts");
      result = files.length === 1 && language && language !== "auto" ? scanCode(files[0].code, files[0].name, language) : scanFiles(files);
    }
    self.postMessage({ result });
  } catch (error) {
    self.postMessage({ error: error instanceof Error ? error.message : "Ошибка анализа" });
  }
};
