export type ScanMetadata = { startedAt: string | null; commitHash: string | null };

export const COMMIT_HASH_PATTERN = /^(?:[0-9a-f]{7,40}|[0-9a-f]{64})$/i;

export class ScanMetadataError extends Error {}

export function parseCommitHash(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") {
    throw new ScanMetadataError("Хеш коммита должен быть строкой");
  }
  const hash = value.trim();
  if (!hash) return null;
  if (!COMMIT_HASH_PATTERN.test(hash)) {
    throw new ScanMetadataError("Хеш коммита должен содержать 7–40 или 64 шестнадцатеричных символа");
  }
  return hash.toLowerCase();
}

export function parseScanMetadata(payload: { startedAt?: unknown; commitHash?: unknown }, fallbackStartedAt: string) {
  const startedAt = payload.startedAt ?? fallbackStartedAt;
  if (typeof startedAt !== "string"
    || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(startedAt)
    || !Number.isFinite(Date.parse(startedAt))) {
    throw new ScanMetadataError("Время запуска startedAt должно быть датой ISO 8601 с часовым поясом");
  }
  return { startedAt: new Date(startedAt).toISOString(), commitHash: parseCommitHash(payload.commitHash) };
}
