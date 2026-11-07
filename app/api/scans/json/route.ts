import { requireApiUser } from "../../../lib/auth";
import { scanFiles } from "../../../lib/sast-engine";
import { saveScanResult } from "../../../lib/save-scan";
import { parseScanJson, readScanJson, ScanInputError } from "../../../lib/scan-json";
import { appVersion } from "../../../lib/version";
import { ScanMetadataError } from "../../../lib/scan-metadata";

export async function POST(request: Request) {
  const startedAt = new Date().toISOString();
  const auth = await requireApiUser(request);
  if ("response" in auth) return auth.response;
  try {
    const { projectName, release, commitHash, files } = parseScanJson(await readScanJson(request));
    const result = scanFiles(files);
    const created = await saveScanResult(projectName, release, result, { startedAt, commitHash });
    return Response.json({
      scanId: created.id,
      createdAt: created.createdAt,
      startedAt: created.startedAt,
      commitHash: created.commitHash,
      version: appVersion,
      projectName,
      release,
      ...result,
    }, { status: 201 });
  } catch (error) {
    if (error instanceof ScanMetadataError) return Response.json({ error: error.message }, { status: 400 });
    if (error instanceof ScanInputError) return Response.json({ error: error.message }, { status: error.status });
    console.error("Failed to scan JSON sources", error);
    return Response.json({ error: "Не удалось проверить исходники" }, { status: 500 });
  }
}
