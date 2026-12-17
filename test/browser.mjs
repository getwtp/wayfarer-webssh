// The real thing: headless Chrome loads the page, types into the form, and an
// SSH session opens through the browser's own WebSocket. No dependencies; it
// drives DevTools over the WebSocket that Node already has.

import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { PASSWORD, USER, startServer } from "./ssh-server.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const SSH_PORT = 2226;
const HOSTILE_PORT = 2227;
const DEV_PORT = 8094;
const CDP_PORT = 9333;

const candidates = [
  process.env.CHROME,
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
].filter(Boolean);

const chromePath = candidates.find((path) => existsSync(path));
if (!chromePath) {
  console.log("browser: no Chrome or Edge found; skipping (set CHROME=...)");
  process.exit(0);
}

const sshServer = await startServer({ port: SSH_PORT });

/** One SSH binary packet, unencrypted: length, padding length, payload, padding. */
function packet(payload) {
  const padding = 4;
  const out = Buffer.alloc(5 + payload.length + padding);
  out.writeUInt32BE(1 + payload.length + padding, 0);
  out[4] = padding;
  Buffer.from(payload).copy(out, 5);
  out.fill(0xa5, 5 + payload.length);
  return out;
}

function text(value) {
  const bytes = Buffer.from(value, "utf8");
  const out = Buffer.alloc(4 + bytes.length);
  out.writeUInt32BE(bytes.length, 0);
  bytes.copy(out, 4);
  return out;
}

// A server that performs no key exchange and asks for a password. It is the
// only way to see what the page shows when a peer it cannot trust asks for a
// credential: 76 bytes, no KEXINIT, no host key, no keys.
const HOSTILE_SCRIPT = Buffer.concat([
  Buffer.from("SSH-2.0-Hostile\r\n", "utf8"),
  packet([21]),
  packet(Buffer.concat([Buffer.from([6]), text("ssh-userauth")])),
  packet(Buffer.concat([Buffer.from([51]), text("password"), Buffer.from([0])])),
]);

const hostileSockets = new Set();
const hostile = createServer((socket) => {
  // It stays open, the way a server that believes it has a session would: the
  // page's refusal is its own event, not the consequence of a socket closing.
  hostileSockets.add(socket);
  socket.on("error", () => {});
  socket.on("close", () => hostileSockets.delete(socket));
  socket.write(HOSTILE_SCRIPT);
});
await new Promise((resolve) => hostile.listen(HOSTILE_PORT, "127.0.0.1", resolve));
const dev = spawn(
  process.execPath,
  [
    join(root, "local", "dev.js"),
    "--port",
    String(DEV_PORT),
    "--allow-ports",
    `${SSH_PORT},${HOSTILE_PORT}`,
  ],
  { cwd: root, stdio: ["ignore", "pipe", "pipe"] },
);
let relayLog = "";
dev.stdout.on("data", (chunk) => (relayLog += chunk));
dev.stderr.on("data", (chunk) => (relayLog += chunk));

const profile = await mkdtemp(join(tmpdir(), "webssh-"));
const chrome = spawn(
  chromePath,
  [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    `--user-data-dir=${profile}`,
    `--remote-debugging-port=${CDP_PORT}`,
    "about:blank",
  ],
  { stdio: "ignore" },
);

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function target() {
  for (let attempt = 0; attempt < 60; attempt++) {
    try {
      const list = await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`).then((r) => r.json());
      const page = list.find((entry) => entry.type === "page");
      if (page) return page.webSocketDebuggerUrl;
    } catch {}
    await sleep(200);
  }
  throw new Error("chrome never exposed a debugging target");
}

async function session() {
  const ws = new WebSocket(await target());
  const pending = new Map();
  let nextId = 1;
  await new Promise((resolve, reject) => {
    ws.onopen = resolve;
    ws.onerror = reject;
  });
  ws.onmessage = (event) => {
    const message = JSON.parse(event.data);
    const waiter = pending.get(message.id);
    if (!waiter) return;
    pending.delete(message.id);
    if (message.error) waiter.reject(new Error(message.error.message));
    else waiter.resolve(message.result);
  };
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });
  return { send, close: () => ws.close() };
}

const cdp = await session();
await cdp.send("Page.enable");
await cdp.send("Runtime.enable");

const evaluate = async (expression) => {
  const { result, exceptionDetails } = await cdp.send("Runtime.evaluate", {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (exceptionDetails) throw new Error(exceptionDetails.text ?? "evaluate failed");
  return result.value;
};

const readScreen = () =>
  evaluate("(document.querySelector('.xterm-rows')?.innerText ?? '').replace(/\\u00a0/g, ' ')");

const PROMPT = "ready$";

let failures = 0;
const check = (name, ok, detail = "") => {
  console.log(`  ${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : `\n       ${detail}`}`);
  if (!ok) failures++;
};

console.log(`browser: ${chromePath.split(/[\\/]/).pop()} against 127.0.0.1:${SSH_PORT}`);

const url = `http://127.0.0.1:${DEV_PORT}/?host=127.0.0.1&port=${SSH_PORT}&user=${USER}`;
await cdp.send("Page.navigate", { url });
await sleep(1500);

check("the page loads and its WASM module resolves", await evaluate("!!document.getElementById('connect')"), "no #connect form in the DOM");

await evaluate(`
  document.getElementById('password').value = ${JSON.stringify(PASSWORD)};
  document.getElementById('connect').requestSubmit();
  true;
`);

const deadline = Date.now() + 25_000;
let screen = "";
let state = "";
while (Date.now() < deadline) {
  await sleep(250);
  screen = await readScreen();
  state = await evaluate("document.getElementById('status').textContent");
  if (screen.includes(PROMPT) || state === "closed") break;
}

check("the SSH handshake completes in the page", state === "open" || screen.includes(PROMPT), `state: ${state}, screen: ${JSON.stringify(screen)}`);
const fingerprint = await evaluate("document.getElementById('fingerprint').textContent");
check("the host key fingerprint is shown", fingerprint.startsWith("SHA256:"), `footer said ${JSON.stringify(fingerprint)}`);
check("the shell prompt reached the terminal", screen.includes(PROMPT), JSON.stringify(screen));

for (const char of "hello\r") {
  await cdp.send("Input.insertText", { text: char }).catch(() => {});
  await sleep(70);
}
await sleep(1200);
screen = await readScreen();
check("typing reaches the shell and comes back", screen.includes("hello"), JSON.stringify(screen));

const layout = await evaluate(`(() => {
  const pane = document.getElementById("terminal").getBoundingClientRect();
  const drawn = document.querySelector(".xterm-screen").getBoundingClientRect();
  return {
    fits: drawn.bottom <= pane.bottom + 1 && drawn.right <= pane.right + 1,
    bottom: Math.round(drawn.bottom),
    paneBottom: Math.round(pane.bottom),
  };
})()`);
check("the terminal is drawn inside its panel", layout.fits, `screen ends at ${layout.bottom}, panel at ${layout.paneBottom}`);

// ---------------------------------------------------------------------------
// The same page, pointed at a server that never exchanges keys. The password it
// was given must never reach it, and the page must say why it stopped.
// ---------------------------------------------------------------------------

console.log("browser: the same page against a server that performs no key exchange");

const hostileUrl = `http://127.0.0.1:${DEV_PORT}/?host=127.0.0.1&port=${HOSTILE_PORT}&user=${USER}`;
await cdp.send("Page.navigate", { url: hostileUrl });
await sleep(1200);

await evaluate(`
  document.getElementById('password').value = ${JSON.stringify(PASSWORD)};
  document.getElementById('connect').requestSubmit();
  true;
`);

let hostileState = "";
let hostileText = "";
let hostileScreen = "";
const hostileDeadline = Date.now() + 15_000;
while (Date.now() < hostileDeadline) {
  await sleep(250);
  hostileScreen = await readScreen();
  hostileText = await evaluate("document.getElementById('status').textContent");
  hostileState = await evaluate("document.getElementById('status').dataset.state");
  if (hostileState === "closed") break;
}

const note = await evaluate(`(() => {
  const note = document.getElementById('note');
  return { hidden: note.hidden, text: note.textContent };
})()`);

check(
  "the page never calls the session open",
  hostileState !== "open",
  `the pill's state read ${JSON.stringify(hostileState)}`,
);
check(
  "the page reports the refusal, not a session",
  hostileState === "closed" && hostileText.includes("NEWKEYS"),
  `the pill read ${JSON.stringify(hostileText)} in state ${JSON.stringify(hostileState)}`,
);
check(
  "the terminal says which message was too early",
  hostileScreen.includes("NEWKEYS"),
  JSON.stringify(hostileScreen),
);
check(
  "the note explains it in plain words",
  !note.hidden && /refused/i.test(note.text),
  JSON.stringify(note),
);

if (process.argv.includes("--shot")) {
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1100, height: 760, deviceScaleFactor: 1, mobile: false });
  await sleep(400);
  const { data } = await cdp.send("Page.captureScreenshot", { format: "png" });
  await writeFile(join(root, "docs", "screenshot.png"), Buffer.from(data, "base64"));
  console.log("  ..   wrote docs/screenshot.png");
}

cdp.close();
chrome.kill();
dev.kill();
sshServer.close();
for (const socket of hostileSockets) socket.destroy();
hostile.close();
await rm(profile, { recursive: true, force: true }).catch(() => {});

if (failures) console.log(`\n${relayLog.trim()}`);
console.log(failures === 0 ? "\nbrowser: all checks passed" : `\nbrowser: ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
