// Builds everything the site needs: the WASM module, the shared transport code,
// and the vendored terminal. `wrangler deploy` serves `www/` as static assets, so
// there is no bundler in the loop — just copies.

import { cp, mkdir, rm } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL(".", import.meta.url));
const www = join(root, "www");
const vendor = join(www, "vendor");

const step = (text) => console.log(`\x1b[2m→\x1b[0m ${text}`);

step("wasm: the pinned WTP core, the page's transport");
execFileSync(process.execPath, [join(root, "fetch-wtp.mjs")], { stdio: "inherit" });

step("wasm: wasm-pack build --target web");
execFileSync(
  "wasm-pack",
  ["build", "--target", "web", "--release", "--out-dir", "../www/pkg", "--features", "wasm"],
  { cwd: join(root, "rust"), stdio: "inherit", shell: process.platform === "win32" },
);

step("copy: shared transport into www/shared");
await rm(join(www, "shared"), { recursive: true, force: true });
await mkdir(join(www, "shared"), { recursive: true });
await cp(join(root, "shared"), join(www, "shared"), { recursive: true });

step("copy: xterm into www/vendor");
await mkdir(vendor, { recursive: true });
const modules = join(root, "node_modules");
await cp(join(modules, "@xterm/xterm/lib/xterm.js"), join(vendor, "xterm.js"));
await cp(join(modules, "@xterm/xterm/css/xterm.css"), join(vendor, "xterm.css"));
await cp(join(modules, "@xterm/addon-fit/lib/addon-fit.js"), join(vendor, "addon-fit.js"));

console.log("\nbuilt. `npx wrangler dev` for the Worker, `node local/dev.js` for Node.");
