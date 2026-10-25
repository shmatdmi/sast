import { createReadStream } from "node:fs";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { createGunzip } from "node:zlib";
import { createInterface } from "node:readline";
import postgres from "postgres";

const folder = resolve(process.env.MIGRATIONS_DIR ?? "drizzle");
const journal = JSON.parse(await readFile(resolve(folder, "manifest.json"), "utf8"));
if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required for migrations");
const client = postgres(process.env.DATABASE_URL, { max: 1, connect_timeout: 15, onnotice: () => {} });
try {
  await client.unsafe('CREATE SCHEMA IF NOT EXISTS "drizzle"');
  await client.unsafe('CREATE TABLE IF NOT EXISTS "drizzle"."__drizzle_migrations" (id SERIAL PRIMARY KEY, hash text NOT NULL, created_at bigint)');
  await client.begin(async tx => {
    await tx`SELECT pg_advisory_xact_lock(hashtext('codesentry:app:migrations'))`;
    const [last] = await tx.unsafe('SELECT created_at FROM "drizzle"."__drizzle_migrations" ORDER BY created_at DESC LIMIT 1');
    const pending = journal.entries.filter(entry => !last || Number(last.created_at) < entry.when);
    for (const entry of pending) {
      console.log(`Applying ${entry.tag}`);
      const input = createReadStream(resolve(folder, `${entry.tag}.sql.gz`));
      const decompressed = input.pipe(createGunzip());
      input.on("error", error => decompressed.destroy(error));
      const lines = createInterface({ input: decompressed, crlfDelay: Infinity });
      let statement = [];
      const execute = async () => {
        const query = statement.join("\n").trim();
        statement = [];
        if (query) await tx.unsafe(query);
      };
      try {
        for await (const line of lines) {
          if (line.trim() === "--> statement-breakpoint") await execute();
          else statement.push(line);
        }
        // Catalog batches populate a temporary table. PostgreSQL cannot
        // auto-analyze it, and its final joins need the actual row statistics.
        const [extension] = await tx`SELECT to_regclass('pg_temp.sast_rule_extension') IS NOT NULL AS present`;
        if (extension.present) await tx.unsafe('ANALYZE pg_temp.sast_rule_extension');
        await execute();
      } finally {
        lines.close();
        input.destroy();
        decompressed.destroy();
      }
      // The hash is that of the unchanged source SQL, matching Drizzle's journal.
      await tx.unsafe('INSERT INTO "drizzle"."__drizzle_migrations" (hash, created_at) VALUES ($1, $2)', [entry.hash, entry.when]);
    }
    console.log(`Migrations complete: ${pending.length} applied`);
  });
} finally { await client.end(); }
