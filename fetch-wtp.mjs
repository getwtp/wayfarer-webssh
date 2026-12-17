// The WTP core comes from its own repository — getwtp/translator — as a pinned
// release asset, the same file getwtp/wayfarer's browser path loads. The page
// host needs it for resumption: `waf_attach` and the per-carrier feed and drain
// are exports of the core, and a JavaScript client cannot offer them.
//
//   node fetch-wtp.mjs           // downloads www/wtp.wasm if absent
//   node fetch-wtp.mjs --force   // after a version bump

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
// The same pin getwtp/wayfarer's browser host loads, and v1.10.1 specifically:
// it is the release that refuses a `HELLO` whose wrapped length runs past the
// frame, which is the difference between the hostile-relay control answering a
// code and the module trapping.
const VERSION = process.env.WTP_VERSION ?? "v1.10.1";
const OUT = path.join(HERE, "www", "wtp.wasm");
const URL = `https://github.com/getwtp/translator/releases/download/${VERSION}/wtp.wasm`;

if (fs.existsSync(OUT) && !process.argv.includes("--force")) {
  console.log(`wtp.wasm present (${VERSION})`);
  process.exit(0);
}

const response = await fetch(URL);
if (!response.ok) {
  console.error(`translator ${VERSION}: ${response.status} from ${URL}`);
  process.exit(1);
}
const bytes = new Uint8Array(await response.arrayBuffer());
const digest = crypto.createHash("sha256").update(bytes).digest("hex");
fs.writeFileSync(OUT, bytes);
console.log(`wtp.wasm ${(bytes.length / 1024).toFixed(1)} KiB from ${VERSION}, sha256 ${digest}`);
