// The same walk, but through the relay and to a server nobody here controls.
//
// `test.rebex.net` is Rebex's public SSH test server: password auth, a real
// OpenSSH-flavoured shell, and a published purpose of being dialled by test
// clients. It is the closest thing to "a stranger's sshd" that is polite to
// hit on every run, so the default target is that. Point --host/--user/--password
// at your own box to check something less polite.

import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { WtpClient } from "../shared/client.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const args = process.argv.slice(2);
const flag = (name, fallback) => {
  const at = args.indexOf(`--${name}`);
  return at >= 0 && args[at + 1] ? args[at + 1] : fallback;
};

const host = flag("host", "test.rebex.net");
const port = Number(flag("port", 22));
const user = flag("user", "demo");
const password = flag("password", "password");
const command = flag("exec", "pwd");
const DEV_PORT = 8095;
const RELAY = `ws://127.0.0.1:${DEV_PORT}/wtp`;

const require = createRequire(import.meta.url);
const { WebSsh } = require("./pkg-node/webssh.js");

const dev = spawn(
  process.execPath,
  [join(root, "local", "dev.js"), "--port", String(DEV_PORT), "--allow-ports", String(port)],
  { cwd: root, stdio: ["ignore", "pipe", "pipe"] },
);

async function ready(timeout = 8000) {
  const started = Date.now();
  for (;;) {
    try {
      const probe = await WtpClient.connect(RELAY);
      probe.close();
      return;
    } catch {
      if (Date.now() - started > timeout) throw new Error("the dev relay never came up");
      await new Promise((resolve) => setTimeout(resolve, 120));
    }
  }
}

await ready();
const client = await WtpClient.connect(RELAY);
const stream = client.open(host, port);
const ssh = new WebSsh(user, password, "xterm-256color", 80, 24, command);
const decoder = new TextDecoder();
let screen = "";
let failure = null;
process.on("unhandledRejection", (error) => {
  failure ??= String(error?.message ?? error);
});

stream.onerror = (code, reason) => {
  failure = `relay reset ${code}: ${reason}`;
};
stream.ondata = (bytes) => {
  ssh.feed(bytes);
  const out = ssh.take_out();
  if (out.length) stream.send(out);
  screen += decoder.decode(ssh.take_screen());
};
const out = ssh.take_out();
if (out.length) stream.send(out);

const deadline = Date.now() + 25_000;
while (Date.now() < deadline && !failure) {
  if (ssh.state() === "closed" || ssh.state() === "open") {
    if (screen.trim().length && ssh.state() === "closed") break;
  }
  await new Promise((resolve) => setTimeout(resolve, 50));
}

const fingerprint = ssh.fingerprint();
stream.onerror = null;
client.close();
dev.kill();

console.log(`${user}@${host}:${port}  ${fingerprint ?? "(no host key)"}`);
console.log(`command: ${command}`);
console.log(screen.trim() || "(no output)");
if (failure) console.log(`error: ${failure}`);
process.exit(failure || !fingerprint ? 1 : 0);
