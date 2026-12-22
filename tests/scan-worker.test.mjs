import assert from "node:assert/strict";
import test from "node:test";
import { Worker } from "node:worker_threads";

for (const kind of ["sast", "sonar"]) {
  test(`${kind} runs in a worker with a small stack`, { timeout: 90000 }, async () => {
    const worker = new Worker(new URL("./fixtures/scan-worker-node.mjs", import.meta.url), {
      resourceLimits: { stackSizeMb: 0.5 },
      workerData: { kind, files: [{ name: "app.js", code: "eval(input);" }], language: "auto" },
    });
    try {
      const message = await new Promise((resolve, reject) => {
        worker.once("message", resolve);
        worker.once("error", reject);
        worker.once("exit", (code) => { if (code !== 0) reject(new Error(`Worker exited with ${code}`)); });
      });
      assert.equal(message.error, undefined);
      const issues = kind === "sast" ? message.result.findings : message.result.issues;
      assert.ok(issues.some((issue) => (issue.ruleId ?? issue.rule) === (kind === "sast" ? "JS001" : "SL1001")));
    } finally { await worker.terminate(); }
  });
}
