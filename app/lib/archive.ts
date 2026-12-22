import { unzipSync } from "fflate";
import { languageByExtension } from "./sast-languages.ts";

export const acceptedSourceExtensions = [...Object.keys(languageByExtension), "txt"];
const acceptedSourceNames = ["dockerfile", ".env"];
const ignoredDirectories = new Set([
  ".git", "node_modules", "vendor", "dist", "build", ".next", ".vinext", "tmp",
  "test", "tests", "__tests__", "fixtures", "__fixtures__",
]);
const generatedReportPattern = /-sast-report\.json$/i;
const testFilePattern = /(?:^|\.)(?:test|spec)\.[cm]?[jt]sx?$/i;
const internalScannerPattern = /(?:^|\/)app\/lib\/(?:sast-engine|sast-languages|sast-rules(?:-expansion|-additional|-advanced|-http|-framework|-composed|-expressions|-coverage|-wave23|-transforms|-transform-expressions|-new-languages)?|demo-code)\.[cm]?[jt]sx?$/i;

export const MAX_SOURCE_FILE_BYTES = 100 * 1024 * 1024;
export const MAX_ARCHIVE_BYTES = 210 * 1024 * 1024;
export const MAX_ARCHIVE_UNPACKED_BYTES = 200 * 1024 * 1024;
export const MAX_ARCHIVE_FILES = 500;
export type SourceFile = { name: string; code: string; size: number };
export type ArchiveContents = { files: SourceFile[]; skippedFiles: number };
class ArchiveValidationError extends Error {}

export function isSupportedSourceFile(name: string) {
  const basename = name.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  const extension = basename.split(".").pop() ?? "";
  return acceptedSourceExtensions.includes(extension) || acceptedSourceNames.includes(basename) || basename.startsWith(".env.");
}
function isSafeArchivePath(name: string) {
  const normalized = name.replace(/\\/g, "/");
  return !normalized.startsWith("/") && !/^[a-z]:\//i.test(normalized) && !normalized.split("/").includes("..");
}
function isIgnoredPath(name: string) {
  const normalized = name.replace(/\\/g, "/");
  const parts = normalized.split("/");
  const basename = parts.at(-1) ?? "";
  return generatedReportPattern.test(basename)
    || testFilePattern.test(basename)
    || internalScannerPattern.test(normalized)
    || parts.some((part) => ignoredDirectories.has(part.toLowerCase()));
}
function looksBinary(data: Uint8Array) {
  const length = Math.min(data.length, 8_000);
  for (let index = 0; index < length; index += 1) if (data[index] === 0) return true;
  return false;
}

export function extractZip(data: Uint8Array): ArchiveContents {
  if (data.byteLength > MAX_ARCHIVE_BYTES) throw new Error("ZIP-архив больше 210 МБ.");
  let selectedFiles = 0;
  let unpackedBytes = 0;
  let skippedFiles = 0;
  let entries: Record<string, Uint8Array>;
  try {
    entries = unzipSync(data, { filter: (entry) => {
      if (!isSafeArchivePath(entry.name)) throw new ArchiveValidationError(`Небезопасный путь в архиве: ${entry.name}`);
      if (entry.name.endsWith("/") || isIgnoredPath(entry.name) || !isSupportedSourceFile(entry.name)) {
        if (!entry.name.endsWith("/")) skippedFiles += 1;
        return false;
      }
      if (entry.originalSize > MAX_SOURCE_FILE_BYTES) { skippedFiles += 1; return false; }
      selectedFiles += 1;
      unpackedBytes += entry.originalSize;
      if (selectedFiles > MAX_ARCHIVE_FILES) throw new ArchiveValidationError(`В архиве больше ${MAX_ARCHIVE_FILES} поддерживаемых файлов.`);
      if (unpackedBytes > MAX_ARCHIVE_UNPACKED_BYTES) throw new ArchiveValidationError("Распакованные исходники занимают больше 200 МБ.");
      return true;
    }});
  } catch (error) {
    if (error instanceof ArchiveValidationError) throw error;
    throw new Error("Не удалось распаковать ZIP-архив. Возможно, файл повреждён или защищён паролем.");
  }
  const decoder = new TextDecoder("utf-8");
  const files = Object.entries(entries).sort(([left], [right]) => left.localeCompare(right)).flatMap(([name, contents]) => {
    if (looksBinary(contents)) { skippedFiles += 1; return []; }
    return [{ name: name.replace(/\\/g, "/"), code: decoder.decode(contents), size: contents.byteLength }];
  });
  if (!files.length) throw new Error("В ZIP-архиве нет поддерживаемых файлов с исходным кодом.");
  return { files, skippedFiles };
}
