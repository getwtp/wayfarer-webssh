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

// google-chrome before chromium: on a GitHub runner `/usr/bin/chromium` is a
// snap wrapper that starts and then never opens its debugging port.
const candidates = [
  process.env.CHROME,
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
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

async function target(child) {
  // A loaded runner can take most of a minute to bind the port; a Chrome that
  // has already exited will never bind it, so that ends the wait at once.
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(`chrome exited ${child.exitCode ?? child.signalCode}: ${child.stderrText.trim().slice(-600) || "no stderr"}`);
    }
    try {
      const list = await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`).then((r) => r.json());
      const page = list.find((entry) => entry.type === "page");
      if (page) return page.webSocketDebuggerUrl;
    } catch {}
    await sleep(200);
  }
  throw new Error(
    `chrome never exposed a debugging target (${chromePath}): ${child.stderrText.trim().slice(-600) || "no stderr"}`,
  );
}

async function session(child) {
  const ws = new WebSocket(await target(child));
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
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`chrome never answered ${method} (20 s): the tab is gone`));
      }, 20_000);
      pending.set(id, {
        resolve: (value) => (clearTimeout(timer), resolve(value)),
        reject: (error) => (clearTimeout(timer), reject(error)),
      });
      ws.send(JSON.stringify({ id, method, params }));
    });
  return { send, close: () => ws.close() };
}

function chromeLaunch() {
  const child = spawn(
    chromePath,
    [
      "--headless=new",
      "--disable-gpu",
      // A container's Chrome dies at startup without these two: no user
      // namespaces to sandbox in, and 64 MiB of `/dev/shm`.
      "--no-sandbox",
      "--disable-dev-shm-usage",
      "--no-first-run",
      "--no-default-browser-check",
      `--user-data-dir=${join(work, "profile")}`,
      `--remote-debugging-port=${CDP_PORT}`,
      "--remote-debugging-address=127.0.0.1",
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "pipe"] },
  );
  // Chrome's own reason, kept for the one error that has no other witness.
  child.stderrText = "";
  child.stderr.on("data", (chunk) => (child.stderrText = (child.stderrText + chunk).slice(-2000)));
  return child;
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

/** The terminal's whole buffer, scrollback included. */
const readBuffer = (cdp) =>
  evaluate(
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

const readScreen = (cdp) =>
  evaluate(cdp, "(document.querySelector('.xterm-rows')?.innerText ?? '').replace(/\\u00a0/g, ' ')");

async function typeText(cdp, text) {
  // `Input.insertText` does not reach xterm's input handler in current headless
  // Chrome: a `char` key event does, and that is the same path a person's keys
  // take.
  for (const char of text) {
    await cdp.send("Input.dispatchKeyEvent", { type: "char", text: char }).catch(() => {});
    await sleep(12);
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
      const screen = (await readScreen(cdp).catch(() => "")).replace(/\s+$/, "").slice(-600);
      throw new Error(
        `timed out waiting for ${what} (status: ${status}, note: ${note}, failure: ${failure})\n       screen: ${JSON.stringify(screen)}`,
      );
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
    // The test server numbers each connection it accepts, and puts that number
    // in the prompt: `session-3$` is the third SSH connection this server has
    // ever had. A client that reconnected to survive the seam would show a new
    // number, so the prompt is the server's own witness that the session is the
    // same one — not the page's.
    if (REBEX) {
      await until(cdp, "document.getElementById('status').textContent === 'open'", DEADLINE_MS, "an open SSH session");
    } else {
      await until(cdp, "/(session-\\d+\\$)/.test(document.querySelector('.xterm-rows')?.innerText ?? '')", DEADLINE_MS, "the shell prompt");
    }

    const fingerprinted = await evaluate(cdp, "document.getElementById('fingerprint').textContent");
    check("the SSH handshake completes in the page", !!fingerprinted && fingerprinted.startsWith("SHA256:"), `fingerprint: ${fingerprinted}`);

    // A shell variable outlives the seam only if the SSH connection did.
    let serial = null;
    if (!REBEX) {
      serial = await evaluate(cdp, "(document.querySelector('.xterm-rows')?.innerText ?? '').match(/session-(\\d+)\\$/)?.[1]");
      check("the shell names the connection it is on", /^\d+$/.test(serial ?? ""), `serial: ${serial}`);
      await typeText(cdp, "GREETING=hello-after-resume\r");
      await until(cdp, `(document.querySelector('.xterm-rows')?.innerText ?? '').includes('session-${serial}$')`, 5000, "the prompt after the assignment");
      // A line the server prints, so the buffer holds something a fresh
      // terminal could not: xterm does not echo what is typed into it.
      await typeText(cdp, "echo above-the-seam\r");
      await until(cdp, "(document.querySelector('.xterm-rows')?.innerText ?? '').includes('above-the-seam')", 5000, "the marker line");
    }

    // The scrollback the terminal holds before the seam. A megabyte of base64
    // pushes the first lines past its 5,000-line limit, so what these lines were
    // is read here and compared with the buffer after the resume.
    const beforeSeam = await readBuffer(cdp);
    /** The last thing the terminal was showing before the seam: the prompt on
     * the public server, the shell's own prompt locally. */
    const lastSeamLine = (beforeSeam.split("\n").filter((line) => line.trim()).pop() ?? "").trim();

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
    let preDropTail = "";
    if (!REBEX) {
      // The drop lands while the command is streaming, and deep enough into it
      // that the seam has to move real bytes: the link goes away once a quarter
      // of the file's base64 has reached the terminal.
      await until(cdp, "window.__tapText.includes('__B64__')", DEADLINE_MS, "the base64 stream to start");
      await until(cdp, `window.__tapText.length > ${Math.floor(SIZE * 1.37 * 0.25)}`, DEADLINE_MS, "a quarter of the file to have streamed");
      before = await evaluate(cdp, "window.__tapText.length");
      // The last thing the terminal was given before the carrier went away, so
      // the buffer the page keeps at the seam can be shown to be the same one.
      preDropTail = await evaluate(cdp, "window.__tapText.slice(-160)");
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

    // Read at the seam, by the page: the line the resume wrote and the prompt
    // the terminal already held, in the same buffer. 5,000 lines of scrollback do
    // not survive a megabyte of base64, so this is the last moment the seam and
    // its predecessor are both in view, and the page captures it as it draws.
    const seam = await until(cdp, "window.__session?.seam ?? null", 5000, "the page to draw the resume line");
    // Both halves, and neither by assertion of the page's own bookkeeping: the
    // buffer before the stream began held the pre-seam prompt (`beforeSeam`),
    // and the buffer the page held at the instant it drew the resume line still
    // held the last bytes it had been showing when the carrier died. One
    // terminal, across the seam. Whitespace is dropped on both sides because
    // xterm wraps at 80 columns and the base64 is one long line.
    const flat = (text) => (text ?? "").replace(/\s+/g, "");
    check(
      "one terminal, one buffer: the bytes it was showing before the seam and the line it printed after",
      !!seam &&
        seam.sent === entry.sent &&
        /resumed at byte \d+/.test(seam.text) &&
        // Locally the buffer is a megabyte deep by the time the seam is drawn,
        // so the evidence is the bytes it was showing when the carrier died;
        // on the public leg the session is seconds old and the prompt itself is
        // still in view beside the resume line.
        (REBEX
          ? flat(lastSeamLine).length > 3 && flat(seam.text).includes(flat(lastSeamLine))
          : flat(preDropTail).length > 60 && flat(seam.text).includes(flat(preDropTail))) &&
        (REBEX || (beforeSeam.includes("above-the-seam") && /session-\d+\$/.test(beforeSeam))),
      `at the seam: ${JSON.stringify(seam && { sent: seam.sent, len: seam.text?.length, prompt: flat(seam.text).includes(flat(lastSeamLine)), tailMatch: flat(seam.text).includes(flat(preDropTail)), tail: seam.text?.slice(-120) })} before: ${JSON.stringify(beforeSeam.slice(-120))}`,
    );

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

      // The server's own count of the connections it has accepted: if the page
      // had reconnected, the prompt after the answer would be `session-N+1`.
      const tail = await readScreen(cdp);
      check(
        "the prompt after the seam is the same SSH connection the server issued",
        tail.includes(`session-${serial}$`) && !tail.includes(`session-${Number(serial) + 1}$`),
        `expected session-${serial}$, saw ${JSON.stringify(tail.slice(-160))}`,
      );
      check(
        "the resumed offset is at or past what the terminal had already shown",
        !!entry && entry.sent > 0 && entry.sent >= before,
        `relay sent ${entry?.sent} B of stream, terminal had ${before} chars`,
      );
    } else {
      // The public server: the claim here is the interactive one, so the page
      // has to answer a command typed after the seam. A fresh login would need
      // the password again and would never have reached this prompt.
      await typeText(cdp, "echo seam-ok\r");
      await until(cdp, "(document.querySelector('.xterm-rows')?.innerText ?? '').includes('seam-ok')", 10_000, "the shell to answer after the seam");
      check("the same shell answers after the seam", (await readScreen(cdp)).includes("seam-ok"));
      const typed = await evaluate(cdp, "window.__tapText ?? ''");
      check("no credential was asked for across the seam", !/password/i.test(typed), JSON.stringify(typed.slice(-120)));
    }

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

/**
 * A server that never does a key exchange, and the control the phase guards
 * closed: it answers the client's version with its own, then `NEWKEYS`,
 * `SERVICE_ACCEPT` and a `USERAUTH_FAILURE` that offers `password` — all of it
 * in the clear. A client that believes it sends `password | len | <password>`
 * with no cipher and no MAC; the page must refuse instead, and the password must
 * never reach this socket.
 */
function startPlaintextServer() {
  /** One unencrypted SSH binary packet: length, padding length, payload, padding. */
  const packet = (payload) => {
    const padding = 4;
    const out = Buffer.alloc(5 + payload.length + padding);
    out.writeUInt32BE(1 + payload.length + padding, 0);
    out[4] = padding;
    Buffer.from(payload).copy(out, 5);
    out.fill(0xa5, 5 + payload.length);
    return out;
  };
  const text = (value) => {
    const bytes = Buffer.from(value, "utf8");
    const out = Buffer.alloc(4 + bytes.length);
    out.writeUInt32BE(bytes.length, 0);
    bytes.copy(out, 4);
    return out;
  };
  const script = Buffer.concat([
    packet([21]), // NEWKEYS
    packet(Buffer.concat([Buffer.from([6]), text("ssh-userauth")])), // SERVICE_ACCEPT
    packet(Buffer.concat([Buffer.from([51]), text("password"), Buffer.from([0])])), // USERAUTH_FAILURE
  ]);

  const received = [];
  const server = net.createServer((socket) => {
    let sent = false;
    socket.on("error", () => {});
    socket.write("SSH-2.0-NoKeyExchange\r\n");
    socket.on("data", (chunk) => {
      received.push(chunk);
      if (sent) return;
      sent = true;
      socket.write(script);
    });
  });
  return {
    server,
    listen: () => listen(server),
    received: () => Buffer.concat(received),
    close: () => server.close(),
  };
}

/** The negative control: a relay that never offers `stream-resume`. */
async function throughADowngrade(cdp) {
  const relay = await startRelay(["--stream-resume=off"]);
  const link = await startLink(relay.port);
  const dev = await openPage(cdp, link.url);
  try {
    await until(cdp, "/(session-\\d+\\$)/.test(document.querySelector('.xterm-rows')?.innerText ?? '')", DEADLINE_MS, "the shell prompt");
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
 * The control for the layer below: a server that never performs a key exchange.
 * Before the phase guards, this socket was answered with the password in the
 * clear and the page showed the session open while the fingerprint panel still
 * read `not seen yet`.
 */
async function throughAPlaintextServer(cdp) {
  const relay = await startRelay([]);
  const link = await startLink(relay.port);
  const plain = startPlaintextServer();
  const plainPort = await plain.listen();
  const dev = await openPage(cdp, link.url, { host: "127.0.0.1", port: plainPort });
  try {
    await until(
      cdp,
      "(!!window.__session?.failure) || document.getElementById('status').dataset.state === 'closed'",
      15_000,
      "the page to refuse a server that never did a key exchange",
    );

    const status = await evaluate(cdp, "document.getElementById('status').textContent");
    check("the page never calls a session with no key exchange open", status !== "open", `status: ${JSON.stringify(status)}`);

    const failure = JSON.parse(await evaluate(cdp, "JSON.stringify(window.__session?.failure ?? null)"));
    check(
      "the refusal names the step it refused",
      !!failure && /NEWKEYS|key exchange|phase/i.test(failure.message),
      `failure: ${JSON.stringify(failure)}`,
    );

    const fingerprint = await evaluate(cdp, "document.getElementById('fingerprint').textContent");
    check("no host key was ever shown", fingerprint === "not seen yet", `fingerprint: ${JSON.stringify(fingerprint)}`);

    // The defect itself, as bytes: the password must not be on this socket.
    const wrote = plain.received();
    check(
      "the password never reached the server",
      !wrote.includes(Buffer.from(FORM_PASSWORD)),
      `${wrote.length} bytes reached the stub and the password is in them`,
    );

    const screen = await readScreen(cdp);
    check("the terminal says why", /key exchange|NEWKEYS|closed|refus/i.test(screen) || /key exchange|NEWKEYS|refus/i.test(failure?.message ?? ""), JSON.stringify(screen.slice(-160)));
    return { status, failure };
  } finally {
    dev.child.kill();
    plain.close();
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
    // A relay answers with its preface and then a frame, so the stub does too:
    // without the preface the core answers a version error before it parses
    // anything, and the frame under test never runs.
    const preface = Uint8Array.of(0x57, 0x46, 0x41, 0x52, 0x2f, 0x31, 0x0d, 0x0a); // "WFAR/1\r\n"
    ws.on("message", () => {
      // 32 bytes: type HELLO | flags 0 | stream 0 | len 28, then a payload that
      // is well-formed up to its caps count and says `u32::MAX` there. On wasm32
      // `28 + u32::MAX` wraps to 27, which passed the v1.10.0 bound check and
      // sliced `&payload[28..27]` — the parser bug v1.10.1 fixed (translator#51).
      const payload = new Uint8Array(28);
      const view = new DataView(payload.buffer);
      view.setUint16(0, 2, true); // version 2
      payload[2] = 0; // no session id
      view.setUint16(3, 0, true); // no auth token
      view.setUint32(5, 256, true); // max_streams
      view.setUint32(9, 262_144, true); // init_stream_window
      view.setUint32(13, 8_388_608, true); // init_session_window
      view.setUint32(17, 65_536, true); // max_frame
      view.setUint16(21, 0, true); // max_datagram
      // Every field a client checks is sane; the caps count at offset 23 is the
      // one lie: `u32::MAX`, five varint bytes, and nothing behind it.
      payload.set([0xff, 0xff, 0xff, 0xff, 0x0f], 23);
      ws.send(Uint8Array.from([...preface, 0x01, 0, 0, 28, ...payload]), { binary: true });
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
    // Refused *by the core*, with a WTP code — not a trap the host happened to
    // catch. A `RuntimeError` here would mean the module died and only the glue
    // kept the page alive.
    const why = await evaluate(cdp, "JSON.stringify(window.__session?.failure ?? null)");
    console.log(`     hostile: ${why}`);
    check(
      "the core answered with a WTP code rather than trapping",
      /waf_on_bytes: -\d+/.test(why) && !/RuntimeError|unreachable|memory access/i.test(why),
      why,
    );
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

// The launch is retried once: a browser that cannot start is infrastructure,
// and the assertion that follows is never retried, because a race that is
// retried becomes a pass.
let chrome = chromeLaunch();
let cdp;
const started = Date.now();
try {
  try {
    cdp = await session(chrome);
  } catch (error) {
    console.log(`resume: chrome did not start (${error.message}); trying once more`);
    chrome.kill();
    chrome = chromeLaunch();
    cdp = await session(chrome);
  }
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");

  console.log(`resume: ${chromePath.split(/[\\/]/).pop()} against ${HOST}:${SSH_PORT} via posthouse`);

  const cases = [
    ["gate", () => throughAResume(cdp)],
    ["downgrade", () => throughADowngrade(cdp)],
    ["plaintext", () => throughAPlaintextServer(cdp)],
    ["hostile", () => throughAHostileHello(cdp)],
  ];
  const only = process.argv.find((arg) => arg.startsWith("--only="))?.slice("--only=".length);
  // `--rebex` is the public server leg: a live session across a dropped carrier,
  // with no file to read there. The byte proof is the local case's.
  for (const [name, run] of cases) {
    if (only && only !== name) continue;
    if (name === "gate" && REBEX) {
      const gate = await run();
      console.log(
        `     resumed at ${gate.resume.entry?.sent} B, carrier ${gate.resume.carrier}, ` +
          `${gate.resume.ms} ms, ${gate.bytes ? `${gate.bytes} B sha256 ${gate.hash}` : "public server leg"}`,
      );
      continue;
    }
    if (REBEX) continue;
    console.log(`case: ${name}`);
    const result = await run();
    if (name === "gate") {
      console.log(
        `     resumed at ${result.resume.entry?.sent} B, carrier ${result.resume.carrier}, ` +
          `${result.resume.ms} ms, ${result.bytes} B sha256 ${result.hash}`,
      );
    }
  }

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
