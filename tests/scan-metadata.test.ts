import assert from "node:assert/strict";
import test from "node:test";
import { parseCommitHash, parseScanMetadata, ScanMetadataError } from "../app/lib/scan-metadata.ts";
import { buildScanJsonReport } from "../app/lib/scan-report.ts";

const startedAt = "2026-11-07T09:10:11.123Z";

test("scan metadata accepts optional, abbreviated, SHA-1 and SHA-256 commit hashes", () => {
  for (const hash of [undefined, null, "", "  "]) assert.equal(parseCommitHash(hash), null);
  for (const hash of ["a1b2c3d", "a".repeat(40), "f".repeat(64)]) assert.equal(parseCommitHash(` ${hash.toUpperCase()} `), hash);
  for (const hash of [1, {}, "HEAD", "g".repeat(40), "a".repeat(6), "a".repeat(41), "a".repeat(65)]) {
    assert.throws(() => parseCommitHash(hash), ScanMetadataError);
  }
});

test("scan start defaults to request time and normalizes timezone offsets", () => {
  assert.deepEqual(parseScanMetadata({}, startedAt), { startedAt, commitHash: null });
  assert.deepEqual(parseScanMetadata({ startedAt: "2026-11-07T12:10:11.123+03:00", commitHash: "ABC1234" }, startedAt), {
    startedAt, commitHash: "abc1234",
  });
  for (const value of [0, {}, "", "yesterday", "2026-11-07", "2026-11-07T12:10:11", "2026-99-99T12:10:11Z"]) {
    assert.throws(() => parseScanMetadata({ startedAt: value }, startedAt), ScanMetadataError);
  }
});

test("JSON exports retain the scan's original timestamp and commit on repeated downloads", () => {
  const scan = { startedAt, commitHash: "a".repeat(40), projectName: "project.zip", release: "TEST-1", findings: [] };
  const first = buildScanJsonReport("CodeSentry Local SAST", "test-version", scan);
  const second = buildScanJsonReport("CodeSentry Local SAST", "test-version", scan);
  assert.deepEqual(first, second);
  assert.equal(first.scannedAt, startedAt);
  assert.equal(first.startedAt, startedAt);
  assert.equal(first.commitHash, scan.commitHash);
  assert.equal(first.file, "project.zip");
  assert.equal(first.release, "TEST-1");
  const legacy = buildScanJsonReport("CodeSentry Local SAST", "test-version", { ...scan, startedAt: null, commitHash: null });
  assert.equal(legacy.scannedAt, null);
  assert.equal(legacy.commitHash, null);
});
