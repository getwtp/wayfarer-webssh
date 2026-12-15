// End to end, minus the DOM: the WASM client in Node, the real WTP client, the
// real relay over a real WebSocket, a real TCP dial, and libssh2 at the far end.
//
// Everything the browser does is exercised here except xterm itself.

import { spawn, execFile } from "node:child_process";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { PASSWORD, USER, startServer } from "./ssh-server.mjs";
import { WtpClient } from "../shared/client.js";

const run = promisify(execFile);
const root = fileURLToPath(new URL("..", import.meta.url));
const SSH_PORT = 2224;
const DEV_PORT = 8092;
const RELAY = `ws://127.0.0.1:${DEV_PORT}/wtp`;

const sshServer = await startServer({ port: SSH_PORT });

console.log("e2e: building the WASM client for Node");
await run(
  "wasm-pack",
  ["build", "--target", "nodejs", "--release", "--out-dir", "../test/pkg-node", "--features", "wasm"],
  { cwd: join(root, "rust"), stdio: "inherit", shell: process.platform === "win32" },
);

const require = createRequire(import.meta.url);
const { WebSsh } = require("./pkg-node/webssh.js");

const dev = spawn(
  process.execPath,
  [
    join(root, "local", "dev.js"),
    "--port",
    String(DEV_PORT),
    "--ssh",
    `127.0.0.1:${SSH_PORT}`,
    "--allow-ports",
    String(SSH_PORT),
  ],
  { cwd: root, stdio: ["ignore", "pipe", "pipe"] },
);
dev.stdout.on("data", () => {});

async function waitForRelay(timeout = 8000) {
  const started = Date.now();
  for (;;) {
    try {
      const client = await WtpClient.connect(RELAY);
      client.close();
      return;
    } catch {
      if (Date.now() - started > timeout) throw new Error("the dev relay never came up");
      await new Promise((r) => setTimeout(r, 150));
    }
  }
}

/** One session through the whole stack; resolves with what reached the screen. */
async function session({ command = null, type = [], settle, timeout = 20_000 }) {
  const client = await WtpClient.connect(RELAY);
  const stream = client.open("127.0.0.1", SSH_PORT);
  const ssh = new WebSsh(USER, PASSWORD, "xterm-256color", 80, 24, command);
  const encoder = new TextEncoder();
  let screen = "";
  let state = ssh.state();
  let error = null;

  const pump = () => {
    const out = ssh.take_out();
    if (out.length) stream.send(out);
    const produced = ssh.take_screen();
    if (produced.length) screen += new TextDecoder().decode(produced);
    state = ssh.state();
  };

  stream.ondata = (bytes) => {
    ssh.feed(bytes);
    pump();
  };

  const closed = new Promise((resolve) => {
    stream.onclose = () => {
      pump();
      resolve();
    };
    stream.onerror = (code, reason) => {
      pump();
      error = `relay reset ${code}: ${reason}`;
      resolve();
    };
  });

  pump();

  const started = Date.now();
  while (!settle(screen, state)) {
    if (Date.now() - started > timeout) {
      client.close();
      throw new Error(`timed out in state ${ssh.state()}: ${JSON.stringify(screen)}`);
    }
    if (type.length && /ready\$ /.test(screen)) {
      for (const chunk of type.splice(0)) {
        ssh.input(encoder.encode(chunk));
        pump();
      }
    }
    await new Promise((r) => setTimeout(r, 10));
  }

  if (error) throw new Error(error);
  const result = { screen, state, reason: ssh.close_reason(), fingerprint: ssh.fingerprint() };
  client.close();
  return { result, closed };
}

let failures = 0;
async function check(name, fn) {
  try {
    await fn();
    console.log(`  ok   ${name}`);
  } catch (error) {
    failures++;
    console.log(`  FAIL ${name}\n       ${String(error?.message ?? error)}`);
  }
}

function expect(condition, message) {
  if (!condition) throw new Error(message);
}

await waitForRelay();
console.log(`e2e: WASM client -> WTP -> relay -> 127.0.0.1:${SSH_PORT}`);

await check("the exchange yields a pinned host key", async () => {
  const { result } = await session({ command: "whoami", settle: (_, state) => state === "closed" || state === "open" });
  expect(/^SHA256:[A-Za-z0-9+/]+$/.test(result.fingerprint ?? ""), `bad fingerprint ${result.fingerprint}`);
});

await check("runs a command through the relay", async () => {
  const { result } = await session({
    command: "whoami",
    settle: (screen) => screen.includes(USER),
  });
  expect(result.screen.includes(USER), `expected ${USER} on the screen, got ${JSON.stringify(result.screen)}`);
});

await check("opens a shell and echoes what the user types", async () => {
  const { result } = await session({
    type: ["hello-from-the-browser\r", "exit\r"],
    settle: (screen, state) => state === "closed" || /hello-from-the-browser\r\n/.test(screen.replace("hello-from-the-browser\r", "")),
  });
  expect(result.screen.includes("welcome to wayfarer-webssh"), "the shell banner never arrived");
  expect(result.screen.includes("hello-from-the-browser"), "typing never reached the shell");
});

await check("refuses a port the relay does not allow", async () => {
  const client = await WtpClient.connect(RELAY);
  const stream = client.open("127.0.0.1", 9);
  const outcome = await new Promise((resolve) => {
    stream.onerror = (code, reason) => resolve({ code, reason });
    stream.ondata = () => {};
    setTimeout(() => resolve({ code: 0, reason: "no reset" }), 4000);
  });
  client.close();
  expect(outcome.code === 0x0104, `expected BLOCKED_BY_POLICY, got ${JSON.stringify(outcome)}`);
});

dev.kill();
sshServer.close();
console.log(failures === 0 ? "\ne2e: all checks passed" : `\ne2e: ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
