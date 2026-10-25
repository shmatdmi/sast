import { parseArgs } from "node:util";
import { resolve } from "node:path";
import { startProdServer } from "vinext/server/prod-server";

const { values } = parseArgs({ options: { hostname: { type: "string" }, port: { type: "string" } }, strict: true });
await startProdServer({
  host: values.hostname ?? process.env.HOSTNAME ?? "0.0.0.0",
  port: Number(values.port ?? process.env.PORT ?? 3000),
  outDir: resolve("dist"),
});
