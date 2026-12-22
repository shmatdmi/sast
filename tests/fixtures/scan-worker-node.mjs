import { parentPort, workerData } from "node:worker_threads";

globalThis.self = { postMessage: (message) => parentPort.postMessage(message) };
await import("../../app/lib/scan-worker.ts");
await globalThis.self.onmessage({ data: workerData });
