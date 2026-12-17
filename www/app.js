// The glue: xterm on one side, the WASM SSH client on the other, and a WTP
// stream to the relay in between.
//
// Nothing here parses a packet. It moves bytes three ways — keys into the
// client, wire bytes into the stream, terminal bytes onto the screen — and
// reports what the transport is doing.

import init, { WebSsh } from "./pkg/webssh.js";
import { WtpClient } from "./shared/client.js";

const encoder = new TextEncoder();

const ui = {
  status: document.getElementById("status"),
  form: document.getElementById("connect"),
  host: document.getElementById("host"),
  port: document.getElementById("port"),
  user: document.getElementById("user"),
  password: document.getElementById("password"),
  go: document.getElementById("go"),
  disconnect: document.getElementById("disconnect"),
  empty: document.getElementById("empty"),
  terminal: document.getElementById("terminal"),
  fingerprint: document.getElementById("fingerprint"),
  relay: document.getElementById("stat-relay"),
  bytesUp: document.getElementById("bytes-up"),
  bytesDown: document.getElementById("bytes-down"),
  elapsed: document.getElementById("elapsed"),
  note: document.getElementById("note"),
  presets: [...document.querySelectorAll(".preset")],
};

const params = new URLSearchParams(location.search);
if (params.get("host")) ui.host.value = params.get("host");
if (params.get("port")) ui.port.value = params.get("port");
if (params.get("user")) ui.user.value = params.get("user");

const config =
  (await fetch("./config.json")
    .then((response) => (response.ok ? response.json() : null))
    .catch(() => null)) ?? {};

const relayUrl =
  config.relay ??
  `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/wtp`;

ui.relay.textContent = relayUrl.replace(/^wss?:\/\//, "").split("/")[0];

let live = null;

/* ------------------------------------------------------------------ ui */

function setStatus(text, state) {
  ui.status.textContent = text;
  ui.status.dataset.state = state;
}

function setNote(text) {
  ui.note.textContent = text ?? "";
  ui.note.hidden = !text;
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} kB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

const STATE_LABEL = {
  banner: "banner",
  kex: "key exchange",
  service: "userauth",
  auth: "userauth",
  opening: "opening the channel",
  rekey: "rekeying",
  open: "open",
  closed: "closed",
};

/** The relay's errors are accurate but terse; translate the ones we know. */
function explain(reason) {
  if (!reason) return null;
  if (/Stream was cancelled|cancelled/i.test(reason)) {
    return "The relay could not reach that host. A Cloudflare Worker cannot dial a host that is itself behind Cloudflare — run the page against a local relay for those.";
  }
  if (/BLOCKED_BY_POLICY|port/i.test(reason) && /reset/i.test(reason)) {
    return "The relay refused that port. Its allow-list is set in wrangler.toml (ALLOWED_PORTS).";
  }
  if (/authentication failed/i.test(reason)) {
    return "Authentication failed. This server may want a public key rather than a password.";
  }
  // The client refuses a message that arrives before the phase it belongs to.
  // That is a server that is not speaking SSH, or one trying to make the client
  // authenticate with no keys agreed — either way the client stopped first.
  if (/not legal|before the keys|unencrypted|before any key exchange/i.test(reason)) {
    return "The server sent an SSH message before the phase it belongs to, so the client refused it rather than carry on over a channel with no keys. Nothing was sent.";
  }
  if (/packet length overflowed/i.test(reason)) {
    return "The server sent a frame whose length field is impossible, so the client stopped rather than guess at what it meant.";
  }
  return null;
}

/* -------------------------------------------------------------- presets */

for (const preset of ui.presets) {
  preset.addEventListener("click", () => {
    for (const other of ui.presets) other.setAttribute("aria-pressed", "false");
    preset.setAttribute("aria-pressed", "true");
    if (preset.dataset.custom) {
      ui.host.value = "";
      ui.port.value = "22";
      ui.user.value = "";
      ui.password.value = "";
      ui.host.focus();
      return;
    }
    ui.host.value = preset.dataset.host;
    ui.port.value = preset.dataset.port;
    ui.user.value = preset.dataset.user;
    ui.password.value = preset.dataset.password;
    setNote(
      preset.dataset.host === "terminal.shop"
        ? "terminal.shop sits behind Cloudflare, so the deployed relay cannot dial it. `node local/dev.js` can."
        : null,
    );
  });
}

/* ------------------------------------------------------------- session */

ui.form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (live) {
    live.close();
    return;
  }
  start().catch((error) => {
    setStatus("failed", "closed");
    setNote(String(error?.message ?? error));
    ui.go.disabled = false;
  });
});

ui.disconnect.addEventListener("click", () => live?.close());

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && live) {
    event.preventDefault();
    live.close();
  }
});

async function start() {
  const host = ui.host.value.trim();
  const port = Number(ui.port.value || 22);
  const user = ui.user.value.trim();
  if (!host) {
    setNote("A host is required. Pick a demo above or type one.");
    ui.host.focus();
    return;
  }

  ui.go.disabled = true;
  ui.disconnect.disabled = false;
  document.querySelector(".actions").dataset.live = "true";
  setNote(null);
  setStatus("relay", "working");
  ui.fingerprint.textContent = "not seen yet";
  ui.bytesUp.textContent = "0 B";
  ui.bytesDown.textContent = "0 B";
  ui.elapsed.textContent = "0.0s";

  let client;
  let stream;
  try {
    client = await WtpClient.connect(relayUrl);
  } catch (error) {
    setStatus("relay unreachable", "closed");
    setNote(explain(String(error?.message ?? error)) ?? String(error?.message ?? error));
    ui.go.disabled = false;
    ui.disconnect.disabled = true;
    document.querySelector(".actions").dataset.live = "false";
    return;
  }

  setStatus("key exchange", "working");
  stream = client.open(host, port);

  ui.empty.hidden = true;
  ui.terminal.hidden = false;

  const term = new Terminal({
    fontFamily: getComputedStyle(document.documentElement).getPropertyValue("--mono"),
    fontSize: 13,
    lineHeight: 1.25,
    letterSpacing: 0,
    cursorBlink: true,
    convertEol: false,
    scrollback: 5000,
    allowProposedApi: true,
    theme: {
      background: "#0b1016",
      foreground: "#e8eef7",
      cursor: "#7ef0c6",
      cursorAccent: "#0b1016",
      selectionBackground: "rgba(126,240,198,0.22)",
      black: "#0b1016",
      red: "#ff8f7a",
      green: "#7ef0c6",
      yellow: "#e8d48b",
      blue: "#8fb8ff",
      magenta: "#c9a6ff",
      cyan: "#7fd8e8",
      white: "#e8eef7",
      brightBlack: "#4c5b6d",
      brightRed: "#ffb3a0",
      brightGreen: "#9bf7d6",
      brightYellow: "#f3e4b0",
      brightBlue: "#b3ccff",
      brightMagenta: "#dcc4ff",
      brightCyan: "#a4e8f2",
      brightWhite: "#ffffff",
    },
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  // Handy from the console, and it is what the browser test reads scrollback from.
  window.__term = term;
  term.open(ui.terminal);
  // Cell height is only known after the renderer has drawn once, so the first
  // fit has to wait a frame; fonts landing later can change it again.
  const fitNow = () => {
    try {
      fit.fit();
    } catch {}
    // The addon rounds to whole cells and can land a line past the panel, where
    // the overflow is hidden and the last rows cannot be scrolled into view.
    // Take a row back until the drawn screen is inside its box.
    const box = ui.terminal.getBoundingClientRect();
    for (let guard = 0; guard < 4; guard++) {
      const screen = ui.terminal.querySelector(".xterm-screen");
      if (!screen || term.rows <= 4) break;
      if (screen.getBoundingClientRect().bottom <= box.bottom - 2) break;
      term.resize(term.cols, term.rows - 1);
    }
  };
  requestAnimationFrame(fitNow);
  document.fonts?.ready.then(fitNow).catch(() => {});
  term.focus();

  await init();

  const ssh = new WebSsh(user, ui.password.value, "xterm-256color", term.cols, term.rows, null);

  const started = Date.now();
  let up = 0;
  let down = 0;
  const timer = setInterval(() => {
    ui.elapsed.textContent = `${((Date.now() - started) / 1000).toFixed(1)}s`;
  }, 100);

  // Non-null once the page has said why the session ended, so the reason is
  // written once whoever notices first: the client, the stream, or a trap.
  let reported = null;

  const pump = () => {
    if (reported !== null) return;
    try {
      const out = ssh.take_out();
      if (out.length) {
        up += out.length;
        ui.bytesUp.textContent = formatBytes(up);
        stream.send(out);
      }
      const screen = ssh.take_screen();
      if (screen.length) {
        down += screen.length;
        ui.bytesDown.textContent = formatBytes(down);
        term.write(screen);
      }
      const state = ssh.state();
      setStatus(STATE_LABEL[state] ?? state, state === "open" ? "open" : state === "closed" ? "closed" : "working");
      const fingerprint = ssh.fingerprint();
      if (fingerprint && ui.fingerprint.textContent === "not seen yet") {
        ui.fingerprint.textContent = fingerprint;
        ui.fingerprint.title = "trust on first use — compare this against the server's key";
      }
      // The client closes itself when the server breaks the protocol. Saying so
      // where the user is looking is the whole point: a session the page calls
      // open while nothing below it is authenticated is the failure to avoid.
      if (state === "closed") close(ssh.close_reason());
    } catch (error) {
      // A trap in the WASM module leaves every later call throwing. Without
      // this the terminal freezes and the status keeps its last reading.
      refuse(`the client stopped: ${error?.message ?? error}`);
    }
  };

  const stop = (label, state) => {
    clearInterval(timer);
    setStatus(label, state);
    ui.go.disabled = false;
    ui.disconnect.disabled = true;
    document.querySelector(".actions").dataset.live = "false";
    live = null;
  };

  /** One reason, once, in the terminal and in the note under it. */
  const refuse = (reason) => {
    if (reported !== null) return;
    reported = reason;
    term.write(`\r\n\x1b[38;5;209m${reason}\x1b[0m\r\n`);
    stop(reason, "closed");
    setNote(explain(reason));
  };

  /** The session ended: with a reason when there is one, quietly otherwise. */
  const close = (reason) => {
    if (reported !== null) return;
    if (reason) {
      refuse(reason);
      return;
    }
    reported = "";
    stop("closed", "closed");
  };

  stream.ondata = (bytes) => {
    if (reported !== null) {
      stream.close();
      return;
    }
    ssh.feed(bytes);
    pump();
  };
  stream.onclose = () => {
    pump();
    close(ssh.close_reason());
  };
  stream.onerror = (code, reason) => {
    // A reset that follows a refusal the page already explained is the transport
    // reacting to it, not the reason the session ended.
    if (reported !== null) return;
    term.write(`\r\n\x1b[38;5;209mrelay reset ${code}: ${reason}\x1b[0m\r\n`);
    stop(`relay reset ${code}`, "closed");
    setNote(explain(reason));
  };

  term.onData((data) => {
    ssh.input(encoder.encode(data));
    pump();
  });
  term.onResize(({ cols, rows }) => {
    ssh.resize(cols, rows);
    pump();
  });

  const observer = new ResizeObserver(() => {
    const { cols, rows } = term;
    fitNow();
    if (cols !== term.cols || rows !== term.rows) ssh.resize(term.cols, term.rows);
  });
  observer.observe(ui.terminal);
  observer.observe(ui.terminal.parentElement);

  pump();

  live = {
    close() {
      observer.disconnect();
      clearInterval(timer);
      stream.onclose = null;
      stream.onerror = null;
      stream.close();
      client.close();
      term.write("\r\n\x1b[2m[session closed]\x1b[0m\r\n");
      setStatus("closed", "closed");
      ui.go.disabled = false;
      ui.disconnect.disabled = true;
      live = null;
    },
  };
}
