import type { ScanMetadata } from "./scan-metadata";

export type RecordedScan<T> = T & ScanMetadata & { projectName: string; release: string };

export function buildScanJsonReport<T>(tool: string, version: string, result: RecordedScan<T>) {
  return { tool, version, scannedAt: result.startedAt, file: result.projectName, ...result };
}
