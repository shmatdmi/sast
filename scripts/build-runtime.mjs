import { build } from "esbuild";
import { createReadStream, createWriteStream } from "node:fs";
import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { dirname, relative, resolve, sep } from "node:path";
import { createRequire } from "node:module";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { createGzip } from "node:zlib";
import { StringDecoder } from "node:string_decoder";

const output = resolve("runtime-image");
if (!output.startsWith(resolve(".") + sep)) throw new Error("Runtime output must stay inside the project");
await rm(output, { recursive: true, force: true });
await mkdir(resolve(output, "runtime"), { recursive: true });
const externals = JSON.parse(await readFile("dist/server/vinext-externals.json", "utf8"));
const copied = new Set();
const queue = externals.map(name => ({ name, resolver: createRequire(resolve("package.json")), optional: false }));
for (const { name, resolver, optional } of queue) {
  if (copied.has(name)) continue;
  let path;
  try { path = resolver.resolve(`${name}/package.json`); }
  catch (error) { if (optional) continue; throw error; }
  const metadata = JSON.parse(await readFile(path, "utf8"));
  const packageRoot = dirname(path);
  await cp(packageRoot, resolve(output, "node_modules", name), { recursive: true,
    filter: source => !relative(packageRoot, source).split(/[\\/]/).includes("node_modules"),
  });
  copied.add(name);
  for (const dependency of Object.keys({ ...metadata.dependencies, ...metadata.optionalDependencies })) {
    queue.push({ name: dependency, resolver: createRequire(path), optional: dependency in (metadata.optionalDependencies ?? {}) });
  }
}
await build({
  entryPoints: { start: "scripts/start-server.mjs", migrate: "scripts/migrate-runtime.mjs" },
  outdir: resolve(output, "runtime"), outExtension: { ".js": ".mjs" },
  bundle: true, platform: "node", target: "node22", format: "esm",
  external: [...externals, "sharp"],
  // Vinext 0.0.50 caches Windows paths with backslashes. Keep URL cache keys
  // portable in local runtime tests; Linux production builds use upstream code.
  plugins: process.platform === "win32" ? [{ name: "portable-static-cache", setup(builder) {
    builder.onLoad({ filter: /[\\/]vinext[\\/]dist[\\/]server[\\/]static-file-cache\.js$/ }, async ({ path }) => ({
      contents: (await readFile(path, "utf8")).replace("relativePath: path.relative(base, batch[j]),", 'relativePath: path.relative(base, batch[j]).split(path.sep).join("/"),'),
      loader: "js", resolveDir: dirname(path),
    }));
  } }] : [],
  banner: { js: 'import { createRequire as runtimeCreateRequire } from "node:module"; const require = runtimeCreateRequire(import.meta.url);' },
});
for (const folder of ["client", "server"]) await cp(resolve("dist", folder), resolve(output, "dist", folder), { recursive: true });
await cp("public", resolve(output, "public"), { recursive: true });
const metadata = JSON.parse(await readFile("package.json", "utf8"));
await writeFile(resolve(output, "package.json"), JSON.stringify({ name: metadata.name, version: metadata.version, private: true, type: "module", scripts: { start: "node runtime/start.mjs", "db:migrate": "node runtime/migrate.mjs" } }, null, 2) + "\n");
await mkdir(resolve(output, "drizzle"), { recursive: true });
const journal = JSON.parse(await readFile("drizzle/meta/_journal.json", "utf8"));
// Imports generated in 5000-row batches can be executed separately in one transaction.
// JSON literals encode newlines, so this exact SQL line is outside all literals.
const boundary = "WITH ORDINALITY AS data(entry, ordinality);\n";
const packed = [];
for (const entry of journal.entries) {
  const hash = createHash("sha256");
  const decoder = new StringDecoder("utf8");
  let tail = "";
  const chunks = new Transform({
    transform(chunk, encoding, callback) {
      hash.update(chunk);
      const value = tail + decoder.write(chunk);
      let cursor = 0;
      let match;
      while ((match = value.indexOf(boundary, cursor)) !== -1) {
        this.push(value.slice(cursor, match + boundary.length) + "--> statement-breakpoint\n");
        cursor = match + boundary.length;
      }
      const remaining = value.slice(cursor);
      const retain = boundary.length - 1;
      this.push(remaining.slice(0, Math.max(0, remaining.length - retain)));
      tail = remaining.slice(-retain);
      callback();
    },
    flush(callback) { callback(null, (tail + decoder.end()).replaceAll(boundary, `${boundary}--> statement-breakpoint\n`)); },
  });
  await pipeline(createReadStream(resolve("drizzle", `${entry.tag}.sql`)), chunks, createGzip(), createWriteStream(resolve(output, "drizzle", `${entry.tag}.sql.gz`)));
  packed.push({ tag: entry.tag, when: entry.when, hash: hash.digest("hex") });
}
await writeFile(resolve(output, "drizzle", "manifest.json"), JSON.stringify({ entries: packed }, null, 2) + "\n");
console.log(`Production runtime prepared with ${packed.length} compressed migrations; build dependencies and Sites metadata excluded.`);
