import { readdirSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";

const MAX_CHUNK_BYTES = 1_000_000;
const assetsDir = fileURLToPath(new URL("../dist/assets/", import.meta.url));
const chunks = readdirSync(assetsDir)
  .filter((name) => name.endsWith(".js"))
  .map((name) => ({
    name,
    bytes: statSync(new URL(`../dist/assets/${name}`, import.meta.url)).size,
  }))
  .sort((left, right) => right.bytes - left.bytes);

if (!chunks.length) {
  throw new Error("bundle budget check found no JavaScript assets");
}

const oversized = chunks.filter((chunk) => chunk.bytes > MAX_CHUNK_BYTES);
if (oversized.length) {
  const detail = oversized
    .map((chunk) => `${chunk.name}=${(chunk.bytes / 1000).toFixed(1)} kB`)
    .join(", ");
  throw new Error(`bundle budget exceeded (${MAX_CHUNK_BYTES} bytes): ${detail}`);
}

const largest = chunks[0];
console.log(
  `bundle budget check passed: ${chunks.length} JS chunks; largest ${largest.name} ` +
    `${(largest.bytes / 1000).toFixed(1)} kB`,
);
