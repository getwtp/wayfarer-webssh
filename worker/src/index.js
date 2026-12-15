// Cloudflare Worker entry: static assets plus one WebSocket route.
//
// `connect()` from `cloudflare:sockets` is the whole server-side network stack;
// everything above it — SSH, key exchange, the terminal — runs in the tab. The
// Worker never sees a plaintext byte and has no credentials to leak.

import { connect } from "cloudflare:sockets";

import { Relay } from "./relay.js";

function ports(env) {
  const raw = env.ALLOWED_PORTS ?? "22";
  return String(raw)
    .split(",")
    .map((value) => Number(value.trim()))
    .filter((value) => Number.isInteger(value) && value > 0 && value < 65536);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/wtp") {
      if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
        return new Response("wayfarer-webssh: expected a WebSocket upgrade\n", { status: 426 });
      }
      return relay(request, env);
    }

    return env.ASSETS.fetch(request);
  },
};

function relay(request, env) {
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  const session = new Relay({
    allowPorts: ports(env),
    dial: (host, port) => connect({ hostname: host, port }),
    send: (bytes) => {
      try {
        server.send(bytes);
      } catch {}
    },
    close: () => {
      try {
        server.close(1000, "session ended");
      } catch {}
    },
    log: (event, detail) => console.log(event, JSON.stringify(detail)),
  });

  server.addEventListener("message", (event) => {
    if (typeof event.data === "string") {
      session.shutdown();
      return;
    }
    session.accept(new Uint8Array(event.data));
  });
  server.addEventListener("close", () => session.shutdown());
  server.addEventListener("error", () => session.shutdown());

  session.start();

  return new Response(null, { status: 101, webSocket: client });
}
