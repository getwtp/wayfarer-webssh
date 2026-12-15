// The glue: xterm on one side, the WASM SSH client on the other, and a WTP
// stream from the tab to the relay in between.
//
// Nothing here knows what a packet is. It moves bytes three ways: keystrokes
// into the client, wire bytes into the stream, terminal bytes onto the screen.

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
  screen: document.getElementById("screen"),
  terminal: document.getElementById("terminal"),
  fingerprint: document.getElementById("fingerprint"),
  disconnect: document.getElementById("disconnect"),
};

const params = new URLSearchParams(location.search);
if (params.get("host")) ui.host.value = params.get("host");
if (params.get("port")) ui.port.value = params.get("port");
if (params.get("user")) ui.user.value = params.get("user");

const config = await fetch("./config.json")
  .then((response) => (response.ok ? response.json() : {}))
  .catch(() => ({}));

function setStatus(text, state) {
  ui.status.textContent = text;
  if (state) ui.status.dataset.state = state;
}

ui.form.addEventListener("submit", (event) => {
  event.preventDefault();
  start().catch((error) => {
    setStatus(String(error?.message ?? error), "closed");
    ui.go.disabled = false;
  });
});

let live = null;

ui.disconnect.addEventListener("click", () => {
  live?.close();
});

async function start() {
  ui.go.disabled = true;
  setStatus("connecting to the relay", "working");

  const relay =
    config.relay ??
    `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/wtp`;
  const client = await WtpClient.connect(relay);
  setStatus("key exchange", "working");

  const term = new Terminal({
    fontFamily: getComputedStyle(document.documentElement).fontFamily,
    fontSize: 13,
    cursorBlink: true,
    scrollback: 4000,
    theme: {
      background: "#151b23",
      foreground: "#e7ecf3",
      cursor: "#6ee7b7",
      selectionBackground: "#2b3947",
    },
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  ui.screen.hidden = false;
  term.open(ui.terminal);
  fit.fit();
  term.focus();

  await init();

  const host = ui.host.value.trim();
  const port = Number(ui.port.value || 22);
  const stream = client.open(host, port);

  const ssh = new WebSsh(
    ui.user.value,
    ui.password.value,
    "xterm-256color",
    term.cols,
    term.rows,
    null,
  );

  const pump = () => {
    const out = ssh.take_out();
    if (out.length) stream.send(out);
    const screen = ssh.take_screen();
    if (screen.length) term.write(screen);
    const state = ssh.state();
    setStatus(state, state === "open" ? "open" : state === "closed" ? "closed" : "working");
    const fingerprint = ssh.fingerprint();
    if (fingerprint && !ui.fingerprint.textContent) ui.fingerprint.textContent = fingerprint;
  };

  stream.ondata = (bytes) => {
    ssh.feed(bytes);
    pump();
  };
  stream.onclose = () => {
    pump();
    const reason = ssh.close_reason();
    if (reason) term.write(`\r\n\x1b[31m${reason}\x1b[0m\r\n`);
    setStatus(reason ?? "closed", "closed");
    ui.go.disabled = false;
  };
  stream.onerror = (code, reason) => {
    term.write(`\r\n\x1b[31mrelay reset ${code}: ${reason}\x1b[0m\r\n`);
    setStatus(`relay reset ${code}`, "closed");
    ui.go.disabled = false;
  };

  term.onData((data) => {
    ssh.input(encoder.encode(data));
    pump();
  });
  term.onResize(({ cols, rows }) => {
    ssh.resize(cols, rows);
    pump();
  });
  new ResizeObserver(() => fit.fit()).observe(ui.terminal);

  pump();

  live = {
    close() {
      stream.close();
      client.close();
      setStatus("disconnected", "closed");
      ui.go.disabled = false;
    },
  };
}
