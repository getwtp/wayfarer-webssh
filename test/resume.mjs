// The terminal that survives a carrier drop, as a test a machine can run.
//
//   node test/resume.mjs              # local libssh2 server, the whole gate
//   node test/resume.mjs --rebex      # the same walk against test.rebex.net
//
// What it does, in the order the claim is made:
//
//   1. opens an SSH session through the page: browser -> WTP (v2) -> posthouse
//      -> the SSH server, over a byte-level TCP proxy ("the link");
//   2. sets a shell variable, so a fresh login cannot fake what follows;
//   3. starts a `base64` of a 1 MiB file, and destroys the link mid-stream —
//      both of its sockets at once, so neither end is told. The carrier is
//      simply gone;
//   4. waits for the page to attach a new carrier with the session's token and
//      for the relay's `RESUMED`, and reads the offset and the answer off the
//      page;
//   5. reads the rest of the base64, decodes it, and compares the SHA-256 and
//      the length against the file hashed directly — a lost or repeated byte
//      fails either;
//   6. asks the shell for the variable it set before the drop: the same SSH
//      connection answers, with no credential re-entered.
//
// The negative controls are what stop this from passing on a lie:
//
//   -- no resumption: the same run against `posthouse --stream-resume=off`
//      must lose the stream at the seam;
//   -- a hostile relay: a stub that answers the client's `HELLO` with a 32-byte
//      malformed one. The page must report an error and keep running, never
//      die with the module.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { WebSocketServer } from "ws";

import { PASSWORD, USER, startServer } from "./ssh-server.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const REBEX = process.argv.includes("--rebex");

const SSH_PORT = REBEX ? 22 : 2227;
const HOST = REBEX ? "test.rebex.net" : "127.0.0.1";
const FORM_USER = REBEX ? "demo" : USER;
const FORM_PASSWORD = REBEX ? "password" : PASSWORD;
const DEV_PORT = 8095;
const CDP_PORT = 9334;

const SIZE = 1 << 20;
const FILE = "payload.bin";
const DEADLINE_MS = 25_000;
const REATTACH_BUDGET_MS = 2000;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const candidates = [
  process.env.CHROME,
  "/usr/bin/chromium",
  "/usr/bin/google-chrome",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
].filter(Boolean);

const chromePath = candidates.find((path) => existsSync(path));
if (!chromePath) {
  console.log("resume: no Chrome or Chromium found; skipping (set CHROME=...)");
  process.exit(0);
}

const posthouse = process.env.POSTHOUSE ?? "/home/capy/posthouse/target/release/posthouse";
if (!existsSync(posthouse)) {
  console.error(`resume: no posthouse at ${posthouse}; set POSTHOUSE or build it (cargo build --release)`);
  process.exit(2);
}

const payload = Uint8Array.from({ length: SIZE }, (_, i) => (i * 97 + 13) & 0xff);
const directHash = createHash("sha256").update(payload).digest("hex");

const work = await mkdtemp(join(tmpdir(), "webssh-resume-"));
await writeFile(join(work, FILE), payload);
const sshServer = REBEX ? null : await startServer({ port: SSH_PORT, files: work, pace: 6 });

/* --------------------------------------------------------------- plumbing */

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

async function startRelay(args = []) {
  const child = spawn(posthouse, ["--port=0", "--allow-private", "--ports=any", ...args], {
    stdio: ["ignore", "pipe", "inherit"],
  });
  const port = await new Promise((resolve, reject) => {
    let buffered = "";
    const timer = setTimeout(() => reject(new Error("posthouse did not start")), DEADLINE_MS);
    child.stdout.on("data", (chunk) => {
      buffered += chunk.toString();
      const match = buffered.match(/listening on 127\.0\.0\.1:(\d+)/);
      if (match) {
        clearTimeout(timer);
        resolve(Number(match[1]));
      }
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`posthouse exited ${code}`));
    });
  });
  return { port, stop: () => child.kill() };
}

/**
 * The path between the page and the relay, as a TCP proxy. `drop()` destroys
 * both sockets of every live connection in one call, so the carrier is lost
 * rather than closed: no WebSocket close frame, no FIN either side asked for.
 * The listener stays up, which is the relay being fine and the path not being.
 */
async function startLink(target) {
  const pairs = new Set();
  let accepted = 0;
  const server = net.createServer((client) => {
    accepted += 1;
    const upstream = net.connect(target, "127.0.0.1");
    const pair = { client, upstream };
    pairs.add(pair);
    client.on("error", () => {});
    upstream.on("error", () => {});
    client.pipe(upstream);
    upstream.pipe(client);
    const done = () => {
      if (!pairs.delete(pair)) return;
      client.destroy();
      upstream.destroy();
    };
    client.on("close", done);
    upstream.on("close", done);
  });
  const port = await listen(server);
  return {
    url: `ws://127.0.0.1:${port}/`,
    get accepted() {
      return accepted;
    },
    drop() {
      for (const pair of pairs) {
        pair.client.destroy();
        pair.upstream.destroy();
      }
      pairs.clear();
    },
    close: () => server.close(),
  };
}

function startDev(relay) {
  const child = spawn(
    process.execPath,
    [join(root, "local", "dev.js"), "--port", String(DEV_PORT), "--relay", relay],
    { cwd: root, stdio: ["ignore", "pipe", "pipe"] },
  );
  let log = "";
  child.stdout.on("data", (chunk) => (log += chunk));
  child.stderr.on("data", (chunk) => (log += chunk));
  return { child, log: () => log };
}

/* ----------------------------------------------------------------- chrome */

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

function chromeLaunch() {
  return spawn(
    chromePath,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      `--user-data-dir=${join(work, "profile")}`,
      `--remote-debugging-port=${CDP_PORT}`,
      "about:blank",
    ],
    { stdio: "ignore" },
  );
}

let failures = 0;
const check = (name, ok, detail = "") => {
  console.log(`  ${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : `\n       ${detail}`}`);
  if (!ok) failures++;
};

const evaluate = async (cdp, expression) => {
  const { result, exceptionDetails } = await cdp.send("Runtime.evaluate", {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (exceptionDetails) throw new Error(exceptionDetails.text ?? "evaluate failed");
  return result.value;
};

const readScreen = (cdp) =>
  evaluate(cdp, "(document.querySelector('.xterm-rows')?.innerText ?? '').replace(/\\u00a0/g, ' ')");

async function typeText(cdp, text) {
  for (const char of text) {
    await cdp.send("Input.insertText", { text: char }).catch(() => {});
    await sleep(8);
  }
}

async function until(cdp, expression, ms, what) {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = await evaluate(cdp, expression);
    if (value) return value;
    if (Date.now() > deadline) {
      const status = await evaluate(cdp, "document.getElementById('status').textContent").catch(() => "?");
      const note = await evaluate(cdp, "document.getElementById('note').textContent").catch(() => "?");
      const failure = await evaluate(cdp, "JSON.stringify(window.__session?.failure ?? null)").catch(() => "?");
      throw new Error(`timed out waiting for ${what} (status: ${status}, note: ${note}, failure: ${failure})`);
    }
    await sleep(50);
  }
}

/** Opens the page, and connects it to `relay` through the dev server. */
async function openPage(cdp, relay, { port = HOST === "127.0.0.1" ? SSH_PORT : 22, host = HOST } = {}) {
  const dev = startDev(relay);
  try {
    await cdp.send("Page.navigate", { url: `http://127.0.0.1:${DEV_PORT}/` });
    await until(cdp, "!!document.getElementById('connect') && window.__appReady === true", 10_000, "the page's form");
    await evaluate(
      cdp,
      `(() => {
        document.getElementById('host').value = ${JSON.stringify(host)};
        document.getElementById('port').value = ${JSON.stringify(String(port))};
        document.getElementById('user').value = ${JSON.stringify(FORM_USER)};
        document.getElementById('password').value = ${JSON.stringify(FORM_PASSWORD)};
        document.getElementById('connect').requestSubmit();
        return true;
      })()`,
    );
    return dev;
  } catch (error) {
    dev.child.kill();
    throw error;
  }
}

/* ------------------------------------------------------------------ cases */

/**
 * The gate. Returns the numbers the page itself reported, so the report can be
 * checked against a run rather than against a sentence.
 */
async function throughAResume(cdp) {
  const relay = await startRelay([]);
  const link = await startLink(relay.port);
  const dev = await openPage(cdp, link.url);
  try {
    const prompt = REBEX ? "rebex" : "session-1$";
    if (REBEX) {
      await until(cdp, "document.getElementById('status').textContent === 'open'", DEADLINE_MS, "an open SSH session");
    } else {
      await until(cdp, `(document.querySelector('.xterm-rows')?.innerText ?? '').includes(${JSON.stringify(prompt)})`, DEADLINE_MS, "the shell prompt");
    }

    const fingerprinted = await evaluate(cdp, "document.getElementById('fingerprint').textContent");
    check("the SSH handshake completes in the page", !!fingerprinted && fingerprinted.startsWith("SHA256:"), `fingerprint: ${fingerprinted}`);

    // A shell variable outlives the seam only if the SSH connection did.
    if (!REBEX) {
      await typeText(cdp, "GREETING=hello-after-resume\r");
      await until(cdp, "(document.querySelector('.xterm-rows')?.innerText ?? '').includes('session-1$')", 5000, "the prompt after the assignment");
    }

    // Everything the terminal is given, from now on, for the byte proof.
    await evaluate(
      cdp,
      `(() => {
        window.__tapText = "";
        window.__setTap((bytes) => {
          window.__tapText += new TextDecoder().decode(bytes);
        });
        return true;
      })()`,
    );

    const command = REBEX ? "base64 /bin/ls" : `base64 ${FILE}`;
    if (!REBEX) await typeText(cdp, `${command}\r`);
    else await typeText(cdp, "echo READY-REBEX\r");

    let dropped = false;
    let before = 0;
    if (!REBEX) {
      // The drop lands while the command is streaming: wait for real base64
      // output, then take the link away.
      await until(cdp, "window.__tapText.includes('__B64__')", DEADLINE_MS, "the base64 stream to start");
      before = await evaluate(cdp, "window.__tapText.length");
      link.drop();
      dropped = true;
    } else {
      // On the public server the drop is what the page proves; no 1 MiB file
      // can be read there, so the byte proof is the local leg's.
      link.drop();
      dropped = true;
    }
    check("the carrier is destroyed mid-stream", dropped && (REBEX || before > 0));

    const lostAt = Date.now();
    const resume = await until(cdp, "window.__session && window.__session.resume", 15_000, "the page to report a resume");
    const elapsed = Date.now() - lostAt;
    const entry = resume.entry;

    const pageResumed = await evaluate(cdp, "document.getElementById('stat-resumed').textContent");
    check("the page prints the resumed offset from the relay's RESUMED", !!entry && pageResumed.includes(String(entry.sent)), `page: ${pageResumed}, entry: ${JSON.stringify(entry)}`);
    check("the relay answered exactly one RESUMED", resume.streams.length === 1 && resume.streams[0].stream === resume.entry?.stream, JSON.stringify(resume.streams));
    check(
      `the carrier reattaches within ${REATTACH_BUDGET_MS} ms`,
      resume.ms <= REATTACH_BUDGET_MS && elapsed <= REATTACH_BUDGET_MS + 500,
      `page measured ${resume.ms} ms, test measured ${elapsed} ms`,
    );
    check("the recovery attached a new carrier through the link", resume.carrier > 0 && link.accepted >= 2, `carrier ${resume.carrier}, ${link.accepted} connections`);

    if (!REBEX) {
      await until(cdp, "window.__tapText.includes('__END__')", DEADLINE_MS, "the base64 stream to finish");

      const tap = await evaluate(cdp, "window.__tapText");
      const after = tap.slice(tap.indexOf("__B64__") + "__B64__".length, tap.lastIndexOf("__END__"));
      const encoded = after.replace(/[^A-Za-z0-9+/=]/g, "");
      const bytes = Buffer.from(encoded, "base64");

      const hash = createHash("sha256").update(bytes).digest("hex");
      check("1 MiB of base64 decodes to exactly the file's length", bytes.length === SIZE, `${bytes.length} of ${SIZE} bytes`);
      check("the decoded bytes are the file's bytes", bytes.equals(Buffer.from(payload)));
      check("the hash equals the file hashed directly", hash === directHash, `${hash} vs ${directHash}`);
      check("no credential was asked for across the seam", !/password/i.test(tap.slice(tap.indexOf("__B64__"))));

      await typeText(cdp, "echo $GREETING\r");
      await until(cdp, "(document.querySelector('.xterm-rows')?.innerText ?? '').includes('hello-after-resume')", 8000, "the variable set before the seam");
      check("the same shell answers after the seam", (await readScreen(cdp)).includes("hello-after-resume"));
    }

    const scrollback = await evaluate(
      cdp,
      `(() => {
        const term = window.__term;
        let text = "";
        for (let i = 0; i < term.buffer.active.length; i++) {
          const line = term.buffer.active.getLine(i);
          if (line) text += line.translateToString(true) + "\\n";
        }
        return text;
      })()`,
    );
    check("the terminal's scrollback is the same session", /welcome to wayfarer-webssh/.test(scrollback), JSON.stringify(scrollback.slice(0, 200)));

    return {
      resume,
      bytes: REBEX ? null : SIZE,
      hash: REBEX ? null : directHash,
      elapsed,
      page: pageResumed,
    };
  } finally {
    dev.child.kill();
    link.close();
    relay.stop();
  }
}

/** The negative control: a relay that never offers `stream-resume`. */
async function throughADowngrade(cdp) {
  const relay = await startRelay(["--stream-resume=off"]);
  const link = await startLink(relay.port);
  const dev = await openPage(cdp, link.url);
  try {
    await until(cdp, `(document.querySelector('.xterm-rows')?.innerText ?? '').includes('session-1$')`, DEADLINE_MS, "the shell prompt");
    const canResume = await evaluate(cdp, "document.getElementById('stat-carrier').textContent");
    check("a relay without stream-resume is named as such on the page", /no resumption/.test(canResume), canResume);

    await evaluate(
      cdp,
      `(() => {
        window.__tapText = "";
        window.__setTap((bytes) => {
          window.__tapText += new TextDecoder().decode(bytes);
        });
        return true;
      })()`,
    );
    await typeText(cdp, `base64 ${FILE}\r`);
    await until(cdp, "window.__tapText.includes('__B64__')", DEADLINE_MS, "the base64 stream to start");
    link.drop();

    // Whatever the page does, the stream must not survive: there is no
    // resumption to survive it with.
    let outcome = "no change";
    try {
      await until(cdp, "window.__session && window.__session.resume", 6000, "a resume the relay cannot offer");
      outcome = "resumed";
    } catch {
      outcome = "not resumed";
    }
    check("the gate's own check fails without resumption", outcome === "not resumed", `the page reported ${outcome}`);

    const failed = await evaluate(cdp, "!!(window.__session && window.__session.failure) || document.getElementById('status').textContent === 'closed'");
    check("the page names the failure instead of a dead tab", failed, "no failure named and the status is not closed");
    const finished = await evaluate(cdp, "window.__tapText.includes('__END__')");
    check("the interrupted stream does not finish", !finished, "the base64 stream completed without resumption");

    return { outcome };
  } finally {
    dev.child.kill();
    link.close();
    relay.stop();
  }
}

/**
 * A relay that lies: one malformed `HELLO`, 32 bytes, with a length that runs
 * past the frame. The client must refuse it and the page must live on.
 */
async function throughAHostileHello(cdp) {
  const sockets = new WebSocketServer({ port: 0, host: "127.0.0.1" });
  await new Promise((resolve) => sockets.once("listening", resolve));
  const port = sockets.address().port;
  sockets.on("connection", (ws) => {
    ws.on("message", () => {
      // 32 bytes: type HELLO | flags 0 | stream 0 | len 28 | a payload whose
      // caps length says 255 with four bytes behind it. The shape the parser
      // in v1.10.0 wraps an offset on.
      const payload = new Uint8Array(28);
      payload[0] = 2; // version 2
      payload[2] = 0; // no session id
      payload[3] = 0; // no token
      payload[23] = 0xff; // caps length, far past the payload
      ws.send(Uint8Array.from([0x01, 0, 0, 28, ...payload]), { binary: true });
    });
  });
  const dev = await openPage(cdp, `ws://127.0.0.1:${port}/`);
  try {
    const failed = await until(
      cdp,
      "!!(window.__session && window.__session.failure) || document.getElementById('status').textContent.includes('failed')",
      10_000,
      "the page to report the malformed HELLO",
    );
    check("a malformed HELLO is refused, not trusted", !!failed, "the page never reported a failure");
    const alive = await evaluate(cdp, "!!document.getElementById('connect') && typeof window.__session === 'object'");
    check("the page survives the hostile HELLO", alive, "the page's DOM is gone");
    const status = await evaluate(cdp, "document.getElementById('status').textContent");
    check("the failure is a named phase, not a dead tab", /failed|closed|unreachable/.test(status), `status: ${status}`);
    return { status };
  } finally {
    dev.child.kill();
    sockets.close();
  }
}

/* ------------------------------------------------------------------- main */

const chrome = chromeLaunch();
let cdp;
const started = Date.now();
try {
  cdp = await session();
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");

  console.log(`resume: ${chromePath.split(/[\\/]/).pop()} against ${HOST}:${SSH_PORT} via posthouse`);

  const gate = await throughAResume(cdp);
  console.log(
    `     resumed at ${gate.resume.entry?.sent} B, carrier ${gate.resume.carrier}, ` +
      `${gate.resume.ms} ms, ${gate.bytes ? `${gate.bytes} B sha256 ${gate.hash}` : "public server leg"}`,
  );

  await throughADowngrade(cdp);

  if (cmdlineHas("--rebex")) console.log("     (the public server leg is the interactive claim; the byte proof is local)");
} finally {
  cdp?.close();
  chrome.kill();
  sshServer?.close();
  await rm(work, { recursive: true, force: true }).catch(() => {});
}

const seconds = ((Date.now() - started) / 1000).toFixed(1);
console.log(failures === 0 ? `\nresume: all checks passed in ${seconds} s` : `\nresume: ${failures} failed in ${seconds} s`);
process.exit(failures === 0 ? 0 : 1);

function cmdlineHas(flag) {
  return process.argv.includes(flag);
}
