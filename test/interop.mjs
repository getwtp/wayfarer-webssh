// Native interop: the Rust client against a second SSH implementation.
//
// The server is libssh2 (through the `ssh2` package), not our code, so agreement
// here means agreement on the wire rather than on our own reading of the RFC.

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { PASSWORD, USER, startServer } from "./ssh-server.mjs";

const run = promisify(execFile);
const root = fileURLToPath(new URL("..", import.meta.url));
const binary = join(
  root,
  "rust",
  "target",
  "debug",
  process.platform === "win32" ? "webssh-cli.exe" : "webssh-cli",
);

const PORT = 2223;
const server = await startServer({ port: PORT });

async function cli(args, timeout = 30_000) {
  return run(binary, ["--port", String(PORT), "--user", USER, "--password", PASSWORD, ...args], {
    timeout,
    cwd: root,
  });
}

let failures = 0;
async function check(name, fn) {
  try {
    await fn();
    console.log(`  ok   ${name}`);
  } catch (error) {
    failures++;
    console.log(`  FAIL ${name}\n       ${String(error?.stderr ?? error?.message ?? error).trim()}`);
  }
}

function expect(condition, message) {
  if (!condition) throw new Error(message);
}

console.log(`interop: libssh2 on 127.0.0.1:${PORT}`);

await check("authenticates and runs a command", async () => {
  const { stdout } = await cli(["--exec", "whoami"]);
  expect(stdout.trim() === USER, `expected ${USER}, got ${JSON.stringify(stdout)}`);
});

await check("negotiates a pty and reports its size", async () => {
  const { stdout } = await cli(["--exec", "resize-me"]);
  expect(stdout.trim() === "80x24", `expected 80x24, got ${JSON.stringify(stdout)}`);
});

await check("opens a shell and reads its prompt", async () => {
  const { stdout } = await cli(["--timeout", "3"]);
  expect(stdout.includes("welcome to wayfarer-webssh"), `no banner in ${JSON.stringify(stdout)}`);
});

await check("rejects the wrong password", async () => {
  try {
    await run(binary, ["--port", String(PORT), "--user", USER, "--password", "wrong", "--exec", "whoami"], {
      timeout: 30_000,
      cwd: root,
    });
    throw new Error("the client reported success with a wrong password");
  } catch (error) {
    const text = String(error?.stderr ?? error?.message ?? "");
    expect(/authentication failed/.test(text), `unexpected failure: ${text.trim()}`);
  }
});

server.close();
console.log(failures === 0 ? "\ninterop: all checks passed" : `\ninterop: ${failures} failed`);
process.exit(failures === 0 ? 0 : 1);
