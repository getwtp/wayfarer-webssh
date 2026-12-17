// The glue: xterm on one side, the WASM SSH client on the other, and a WTP
// stream to the relay in between.
//
// Nothing here parses a packet. It moves bytes three ways — keys into the
// client, wire bytes into the stream, terminal bytes onto the screen — and
// reports what the transport is doing.

import init, { WebSsh } from "./pkg/webssh.js";
import { RelaySession } from "./shared/host/wtp.js";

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
  carrier: document.getElementById("stat-carrier"),
  resumed: document.getElementById("stat-resumed"),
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

/** The module has run: the form's listener is attached, config is read. */
window.__appReady = true;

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

  let client = new RelaySession(relayUrl, "./wtp.wasm", { resume: true });
  let stream;

  /**
   * What the page knows about the session, for the panels and for a test that
   * reads it back. Created before the first carrier, so a session that never
   * opens still leaves a record of why: a failure is a named phase whether it
   * happened on the wire, at the attach, or before either.
   */
  const state = {
    carrier: 0,
    resume: null,
    failure: null,
    /** Chunks of terminal output, for the test that hashes what streamed. */
    tap: null,
  };
  window.__session = state;
  window.__setTap = (fn) => {
    state.tap = fn;
  };
  const failed = (phase, error) => {
    state.failure = { phase, message: String(error?.message ?? error) };
  };

  client.onphase = (phase) => {
    if (phase === "carrier-lost") recover();
  };
  try {
    await client.ready();
  } catch (error) {
    failed(error?.phase ?? "handshake", error);
    setStatus("relay unreachable", "closed");
    setNote(explain(String(error?.message ?? error)) ?? String(error?.message ?? error));
    ui.go.disabled = false;
    ui.disconnect.disabled = true;
    document.querySelector(".actions").dataset.live = "false";
    return;
  }

  ui.carrier.textContent = client.canResume() ? "carrier 0 · resumable" : "carrier 0 · no resumption";
  ui.resumed.textContent = "none yet";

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
  /** Everything the terminal holds, scrollback included. A resume writes one
   * line into a buffer that a megabyte of base64 is about to scroll away, so
   * the moment that line is drawn is the only moment a reader can see it beside
   * the prompt from before the seam. */
  const bufferText = () => {
    let text = "";
    for (let i = 0; i < term.buffer.active.length; i++) {
      const line = term.buffer.active.getLine(i);
      if (line) text += line.translateToString(true) + "\n";
    }
    return text;
  };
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

  let writing = Promise.resolve();
  const send = (bytes) => {
    writing = writing.then(() => client.write(stream, bytes)).catch((error) => sessionFailed("write", error));
  };

  const pump = () => {
    if (reported !== null) return;
    try {
      const out = ssh.take_out();
      if (out.length) {
        up += out.length;
        ui.bytesUp.textContent = formatBytes(up);
        send(out);
      }
      const screen = ssh.take_screen();
      if (screen.length) {
        down += screen.length;
        ui.bytesDown.textContent = formatBytes(down);
        state.tap?.(screen);
        term.write(screen);
      }
      const phase = ssh.state();
      // A carrier the host is reattaching under is the page's step, not the SSH
      // client's: the client is exactly where it was, and saying "key exchange"
      // over a live session would be a lie about what is happening.
      if (client.phase !== "carrier-lost" && client.phase !== "attaching" && client.phase !== "awaiting-resumed") {
        setStatus(STATE_LABEL[phase] ?? phase, phase === "open" ? "open" : phase === "closed" ? "closed" : "working");
      }
      const fingerprint = ssh.fingerprint();
      if (fingerprint && ui.fingerprint.textContent === "not seen yet") {
        ui.fingerprint.textContent = fingerprint;
        ui.fingerprint.title = "trust on first use — compare this against the server's key";
      }
      // The client closes itself when the server breaks the protocol. Saying so
      // where the user is looking is the whole point: a session the page calls
      // open while nothing below it is authenticated is the failure to avoid.
      if (phase === "closed") close(ssh.close_reason());
    } catch (error) {
      // A trap in the WASM module leaves every later call throwing. Without
      // this the terminal freezes and the status keeps its last reading.
      refuse(`the client stopped: ${error?.message ?? error}`);
    }
  };

  const stop = (label, labelState) => {
    clearInterval(timer);
    setStatus(label, labelState);
    ui.go.disabled = false;
    ui.disconnect.disabled = true;
    document.querySelector(".actions").dataset.live = "false";
    live = null;
  };

  /** One reason, once, in the terminal and in the note under it. */
  const refuse = (reason) => {
    if (reported !== null) return;
    reported = reason;
    // Kept even when the SSH client is the one that refused: the record a test
    // reads says which step ended the session, and for a message arriving in the
    // wrong phase that step is the client's own.
    if (state.failure === null) failed(client?.phase ?? "session", reason);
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

  /** A failure is a named phase, not a dead tab: the terminal keeps its text,
   * and the record a test reads says which step failed. */
  const sessionFailed = (phase, error) => {
    const message = String(error?.message ?? error);
    failed(phase, error);
    refuse(message);
  };

  /**
   * The carrier under the tab is gone. The host attaches a new one with the
   * session's token and the core sends `RESUME`; nothing in the SSH client is
   * involved, and nothing on the page asks for a credential again.
   */
  let recovering = null;
  const recover = () => {
    if (recovering) return recovering;
    const at = performance.now();
    setStatus("carrier lost — reattaching", "working");
    state.carrierLostAt = Date.now();
    recovering = (async () => {
      try {
        const carrier = await client.reattach({ resume: true });
        // §7.1: nothing is opened on it before `RESUMED`, and the page says so
        // rather than showing a stream it cannot use yet.
        setStatus("waiting for RESUMED", "working");
        for (let i = 0; i < 2000 && client.awaitingResumed(carrier); i++) {
          await new Promise((resolve) => setTimeout(resolve, 5));
        }
        const answer = client.resumed.get(carrier);
        const entry = answer?.streams.find((s) => s.stream === stream);
        // §7.4: a stream the relay did not retain is one it no longer has, and
        // saying nothing about it is the whole message. So a carrier that came
        // back without this stream in its `RESUMED` is not a resume, and the
        // page names that instead of writing terminal text into a dead stream.
        if (!entry) {
          const why = answer
            ? "the relay's RESUMED did not name this session's stream — nothing was retained for it"
            : "the relay answered no RESUMED for this session";
          const lost = new Error(why);
          lost.phase = "resume";
          throw lost;
        }
        const ms = Math.round(performance.now() - at);
        state.carrier = carrier;
        state.resume = { carrier, ms, streams: answer.streams, entry };
        ui.carrier.textContent = `carrier ${carrier} · resumed in ${ms} ms`;
        ui.resumed.textContent =
          `at ${entry.sent} B sent · ${entry.recv} B received` +
          (entry.finSent ? " · FIN" : "") +
          (entry.reset ? ` · reset ${entry.code}` : "");
        term.write(
          `\r\n\x1b[2m[carrier ${carrier} resumed at byte ${entry.sent}` +
            ` — the relay answered RESUMED in ${ms} ms]\x1b[0m\r\n`,
          // Captured with the write, because the base64 that follows scrolls
          // this line out of a 5,000-line buffer in well under a second. What
          // is in the buffer here — the prompt from before the seam and the
          // resumed offset together — is the one-terminal claim, as rendered.
          () => {
            state.seam = { carrier, sent: entry.sent, text: bufferText() };
          },
        );
        pump();
      } catch (error) {
        sessionFailed(error?.phase ?? "reattach", error);
      } finally {
        recovering = null;
      }
    })();
    return recovering;
  };

  // The bytes the shell produces, read off the stream until it ends. A resume
  // moves the stream to a new carrier; this loop never notices, which is the
  // point — the SSH client keeps its half of the session and the offsets are
  // the core's to keep.
  const reading = (async () => {
    for (;;) {
      let bytes;
      try {
        bytes = await client.read(stream);
      } catch (error) {
        if (client.closed) {
          sessionFailed("wire", client.error ?? new Error("the session closed"));
          return;
        }
        // The relay did not keep this stream: `RESUMED` did not name it, or the
        // core closed it with a code. That is the session's end, said out loud.
        if (client.closedStreams.has(stream)) {
          sessionFailed("stream", client.streamError(stream));
          return;
        }
        // A read that fails while a carrier is missing is a read that has to
        // wait for the one that replaces it — not one to retry, which would spin
        // this loop with nothing between the attempts.
        if (client.phase === "carrier-lost" || client.phase === "attaching" || client.phase === "awaiting-resumed") {
          try {
            await recover();
          } catch (failed) {
            sessionFailed("reattach", failed);
            return;
          }
          continue;
        }
        sessionFailed("read", error);
        return;
      }
      if (bytes.length === 0) {
        pump();
        const reason = ssh.close_reason();
        if (reason) term.write(`\r\n\x1b[38;5;209m${reason}\x1b[0m\r\n`);
        stop(reason ?? "closed", "closed");
        return;
      }
      ssh.feed(bytes);
      pump();
    }
  })();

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
      state.tap = null;
      client.closeStream(stream);
      term.write("\r\n\x1b[2m[session closed]\x1b[0m\r\n");
      stop("closed", "closed");
    },
    reading,
  };
}
