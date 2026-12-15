// Local development server: the same relay core the Worker runs, dialling TCP
// with `node:net` instead of `cloudflare:sockets`.
//
//   node local/dev.js --port 8090 --relay-port 8091 --ssh 127.0.0.1:2222
//
// `--ssh` is the host:port the app pre-fills, so opening the URL is one click
// from a session.

import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { connect } from "node:net";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

import { WebSocketServer } from "ws";

import { Relay } from "../worker/src/relay.js";

const here = fileURLToPath(new URL(".", import.meta.url));
const www = join(here, "..", "www");

const args = process.argv.slice(2);
const flag = (name, fallback) => {
  const at = args.indexOf(`--${name}`);
  return at >= 0 && args[at + 1] ? args[at + 1] : fallback;
};

const port = Number(flag("port", 8090));
const ssh = flag("ssh", "127.0.0.1:2222");
const allowPorts = flag("allow-ports", "22,2222")
  .split(",")
  .map(Number)
  .filter(Boolean);

const types = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".json": "application/json",
  ".svg": "image/svg+xml",
};

const server = createServer(async (request, response) => {
  const url = new URL(request.url, `http://${request.headers.host}`);
  if (url.pathname === "/config.json") {
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ relay: `ws://${request.headers.host}/wtp`, target: ssh }));
    return;
  }

  const relative = normalize(url.pathname === "/" ? "index.html" : url.pathname.slice(1));
  if (relative.startsWith("..")) {
    response.writeHead(403).end("no\n");
    return;
  }
  try {
    const body = await readFile(join(www, relative));
    response.writeHead(200, {
      "content-type": types[extname(relative)] ?? "application/octet-stream",
      "cache-control": "no-store",
    });
    response.end(body);
  } catch {
    response.writeHead(404).end("not found\n");
  }
});

const sockets = new WebSocketServer({ noServer: true });

server.on("upgrade", (request, socket, head) => {
  const url = new URL(request.url, "http://localhost");
  if (url.pathname !== "/wtp") {
    socket.destroy();
    return;
  }
  sockets.handleUpgrade(request, socket, head, (ws) => {
    const session = new Relay({
      allowPorts,
      dial: (host, targetPort) =>
        new Promise((resolve, reject) => {
          const net = connect({ host, port: targetPort });
          net.once("connect", () => {
            net.setNoDelay(true);
            resolve({
              readable: nodeReadable(net),
              writable: nodeWritable(net),
              close: () => net.destroy(),
            });
          });
          net.once("error", reject);
        }),
      send: (bytes) => {
        if (ws.readyState === ws.OPEN) ws.send(bytes, { binary: true });
      },
      close: () => ws.close(1000, "session ended"),
      log: (event, detail) => console.log(event, detail),
    });
    ws.on("message", (data) => session.accept(new Uint8Array(data)));
    ws.on("close", () => session.shutdown());
    ws.on("error", () => session.shutdown());
    session.start();
  });
});

function nodeReadable(net) {
  return new ReadableStream({
    start(controller) {
      net.on("data", (chunk) => controller.enqueue(new Uint8Array(chunk)));
      net.on("end", () => controller.close());
      net.on("error", (error) => controller.error(error));
    },
    cancel() {
      net.destroy();
    },
  });
}

function nodeWritable(net) {
  return new WritableStream({
    write(chunk) {
      return new Promise((resolve, reject) => {
        net.write(chunk, (error) => (error ? reject(error) : resolve()));
      });
    },
    close() {
      net.end();
    },
    abort() {
      net.destroy();
    },
  });
}

server.listen(port, "127.0.0.1", () => {
  console.log(`wayfarer-webssh dev server: http://127.0.0.1:${port}/?target=${encodeURIComponent(ssh)}`);
});
