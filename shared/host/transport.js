// Vendored from getwtp/wayfarer browser/transport.js at c31633162817f7d8cc492bb6fdf84dc4484c6458.
// The host half of WTP is the proxy's own; this app carries it rather than
// reimplementing it, and keeps the copy in step with the tree it came from.
// Which carrier the browser path speaks, behind one interface.
//
// A carrier is a byte path to the relay: `send()` takes one carrier message from
// the core, `onBytes` receives what the relay sent. The WebSocket carrier is the
// v1 one and stays the default, so nothing that works today changes; the
// WebTransport carrier is chosen only when the page asks for it (draft 02
// §3.5.1's `webtransport`, capability value 3).

import { WebTransportCarrier } from "./wt.js";

/** The SHA-256 of the relay's certificate, as `posthouse` prints it, or null. */
export function parseHash(text) {
  if (!text) return null;
  const bytes = text.split(":").map((part) => parseInt(part, 16));
  if (bytes.length !== 32 || bytes.some((byte) => !Number.isInteger(byte) || byte < 0 || byte > 255)) {
    throw new Error(`a certificate hash is 32 colon-separated hex bytes: ${text}`);
  }
  return Uint8Array.from(bytes);
}

async function openWebSocket({ relayUrl, onBytes, onClose, onError }) {
  const ws = new WebSocket(relayUrl, "wayfarer-transport");
  ws.binaryType = "arraybuffer";
  ws.addEventListener("message", (event) => onBytes(new Uint8Array(event.data)));
  ws.addEventListener("close", () => onClose());
  ws.addEventListener("error", () => onError(new Error("relay connection failed")));
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", () => reject(new Error("relay unreachable")), { once: true });
  });
  return {
    quicStreams: 0,
    send(bytes) {
      if (ws.readyState === WebSocket.OPEN) ws.send(bytes);
    },
    close: () => ws.close(),
  };
}

/**
 * Opens the carrier the caller asked for. `carrier` is `"websocket"` (default) or
 * `"webtransport"`, the latter needing `wtUrl` and optionally `wtHash`.
 */
export async function openTransport(options) {
  if (options.carrier === "webtransport") {
    if (!options.wtUrl) throw new Error("the webtransport carrier needs a relay url (wt)");
    const carrier = new WebTransportCarrier({
      url: options.wtUrl,
      hash: parseHash(options.wtHash),
      onBytes: options.onBytes,
      onClose: options.onClose,
      onError: options.onError,
    });
    await carrier.open();
    return carrier;
  }
  if (options.carrier && options.carrier !== "websocket") {
    throw new Error(`unknown carrier: ${options.carrier}`);
  }
  return openWebSocket(options);
}
