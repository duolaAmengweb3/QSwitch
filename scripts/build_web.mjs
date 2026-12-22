import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const SRC = path.join(ROOT, "deployments", "testnet-proof.json");
const DEST_DIR = path.join(ROOT, "web", "data");
fs.mkdirSync(DEST_DIR, { recursive: true });

if (fs.existsSync(SRC)) {
  fs.copyFileSync(SRC, path.join(DEST_DIR, "testnet-proof.json"));
  console.log("Synced deployments/testnet-proof.json -> web/data/testnet-proof.json");
} else {
  console.warn("Warning: deployments/testnet-proof.json not found yet.");
}

for (const f of ["index.html", "styles.css", "app.js"]) {
  const p = path.join(ROOT, "web", f);
  if (!fs.existsSync(p)) throw new Error(`Missing web asset: ${p}`);
}
console.log("web/ build verified (zero-bundler static assets ready).");
