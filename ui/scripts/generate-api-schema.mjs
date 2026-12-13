import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const uiRoot = fileURLToPath(new URL("../", import.meta.url));
const source = new URL("../../docs/openapi/v1.json", import.meta.url);
const target = new URL("../lib/api-schema.generated.ts", import.meta.url);
const original = readFileSync(source);
const result = spawnSync(process.execPath, [
  "--import", "./scripts/minimatch-compat.mjs",
  "node_modules/openapi-typescript/bin/cli.js", fileURLToPath(source),
], { cwd: uiRoot, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
if (result.error) throw result.error;
if (result.status !== 0) {
  process.stderr.write(result.stderr ?? "API schema generation failed\n");
  process.exit(result.status ?? 1);
}
if (!readFileSync(source).equals(original)) throw new Error("OpenAPI changed during generation; run codegen again");
const digest = createHash("sha256").update(original).digest("hex");
const generated = `// Source SHA256: ${digest}\n${result.stdout}`;
if (process.argv.includes("--check")) {
  if (readFileSync(target, "utf8") !== generated) {
    console.error("API types are stale; run npm run codegen:api-schema");
    process.exit(1);
  }
} else {
  writeFileSync(target, generated);
}
