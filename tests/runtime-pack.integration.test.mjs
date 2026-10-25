import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { readFile, readdir, stat } from "node:fs/promises";
import { join } from "node:path";
import { Writable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { createGunzip } from "node:zlib";

test("compressed runtime preserves every original SQL byte and Drizzle hash and excludes build assets", async () => {
  const manifest = JSON.parse(await readFile("runtime-image/drizzle/manifest.json", "utf8"));
  const boundary = Buffer.from("WITH ORDINALITY AS data(entry, ordinality);\n");
  const inserted = Buffer.concat([boundary, Buffer.from("--> statement-breakpoint\n")]);
  for (const entry of manifest.entries) {
    const original = createHash("sha256");
    await pipeline(createReadStream(`drizzle/${entry.tag}.sql`), original);
    assert.equal(original.digest("hex"), entry.hash, entry.tag);
    const restored = createHash("sha256");
    let tail = Buffer.alloc(0);
    const removeAddedBoundaries = new Transform({
      transform(chunk, encoding, done) {
        const data = Buffer.concat([tail, chunk]);
        let cursor = 0;
        let position;
        while ((position = data.indexOf(inserted, cursor)) !== -1) {
          this.push(data.subarray(cursor, position));
          this.push(boundary);
          cursor = position + inserted.length;
        }
        const remaining = data.subarray(cursor);
        const end = Math.max(0, remaining.length - inserted.length + 1);
        this.push(remaining.subarray(0, end));
        tail = remaining.subarray(end);
        done();
      },
      flush(done) { done(null, tail); },
    });
    await pipeline(createReadStream(`runtime-image/drizzle/${entry.tag}.sql.gz`), createGunzip(), removeAddedBoundaries,
      new Writable({ write(chunk, encoding, done) { restored.update(chunk); done(); } }));
    assert.equal(restored.digest("hex"), entry.hash, `${entry.tag}: exact SQL and Unicode round trip`);
  }
  const size = async folder => {
    let total = 0;
    for (const item of await readdir(folder, { withFileTypes: true })) total += item.isDirectory() ? await size(join(folder, item.name)) : (await stat(join(folder, item.name))).size;
    return total;
  };
  const bytes = await size("runtime-image");
  assert.ok(bytes < 64 * 1024 * 1024, `runtime payload is ${bytes} bytes`);
  for (const path of ["runtime-image/dist/.openai", "runtime-image/node_modules/vite", "runtime-image/node_modules/drizzle-kit"]) {
    await assert.rejects(stat(path), { code: "ENOENT" });
  }
  console.log(`Runtime payload: ${(bytes / 1048576).toFixed(1)} MiB; ${manifest.entries.length} migrations verified.`);
});
