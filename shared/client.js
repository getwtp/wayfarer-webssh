// The browser side of WTP: one WebSocket, one client, one stream per SSH session.
//
// Everything here is bytes and windows. It has no idea SSH exists, which is what
// lets the same file drive the WASM client, and lets the SSH client be tested
// against a relay that has no SSH in it either.

import {
  CODE,
  FRAME,
  FrameReader,
  LIMITS,
  PREFACE,
  Writer,
  decodeHello,
  decodeReset,
  encodeConnect,
  encodeFrame,
  encodeHello,
  ProtocolError,
} from "./wtp.js";

export class WtpClient {
  constructor(url, { streamWindow = LIMITS.streamWindow } = {}) {
    this.url = url;
    this.streams = new Map();
    this.nextId = 1;
    this.reader = new FrameReader();
    this.ready = null;
    this.closed = false;
    this.onclose = null;
    this.streamWindow = streamWindow;
    this.serverWindow = LIMITS.streamWindow;
    this.serverMaxFrame = LIMITS.maxFrame;
  }

  /** Resolves once both HELLOs have crossed and the session is usable. */
  static connect(url, options) {
    const client = new WtpClient(url, options);
    return client.start();
  }

  start() {
    this.ready = new Promise((resolve, reject) => {
      // No subprotocol: the preface (WFAR/1) is the identification, and
      // Cloudflare's WebSocket API cannot select one, which a browser treats as
      // a failed connection when one was requested.
      const ws = new WebSocket(this.url);
      ws.binaryType = "arraybuffer";
      this.ws = ws;

      ws.onopen = () => {
        this.sendBytes(PREFACE);
        this.sendFrame(FRAME.HELLO, 0, encodeHello());
      };
      ws.onmessage = (event) => {
        try {
          for (const frame of this.reader.push(new Uint8Array(event.data))) this.handle(frame);
        } catch (error) {
          this.fail(error.message);
        }
      };
      ws.onerror = () => this.fail("the relay connection failed");
      ws.onclose = () => this.fail("the relay closed the connection");
      this.resolveReady = resolve;
      this.rejectReady = reject;
    });
    return this.ready;
  }

  /** Opens one TCP stream. Data arrives through `stream.ondata`. */
  open(host, port) {
    const id = this.nextId++;
    const stream = new Stream(this, id, this.streamWindow, this.serverWindow);
    this.streams.set(id, stream);
    this.sendFrame(FRAME.CONNECT, id, encodeConnect(host, port));
    return stream;
  }

  handle(frame) {
    switch (frame.type) {
      case FRAME.HELLO: {
        const hello = decodeHello(frame.payload);
        if (hello.version !== 1) throw new ProtocolError(`relay speaks WTP ${hello.version}`);
        this.serverWindow = hello.streamWindow;
        this.serverMaxFrame = hello.maxFrame;
        this.resolveReady(this);
        break;
      }
      case FRAME.DATA: {
        const stream = this.streams.get(frame.stream);
        if (!stream) break;
        stream.receive(frame.payload);
        break;
      }
      case FRAME.WINDOW: {
        const stream = this.streams.get(frame.stream);
        if (!stream) break;
        const credit = new DataView(frame.payload.buffer, frame.payload.byteOffset).getUint32(0, true);
        stream.credit += credit;
        stream.flush();
        break;
      }
      case FRAME.FIN: {
        this.streams.get(frame.stream)?.finish();
        break;
      }
      case FRAME.RESET: {
        const { code, reason } = decodeReset(frame.payload);
        this.streams.get(frame.stream)?.reset(code, reason);
        break;
      }
      case FRAME.ERROR: {
        const { code, reason } = decodeReset(frame.payload);
        this.fail(`relay error ${code}: ${reason}`);
        break;
      }
      case FRAME.GOAWAY: {
        this.fail("the relay is shutting down");
        break;
      }
      case FRAME.PING: {
        this.sendFrame(FRAME.PONG, 0, frame.payload);
        break;
      }
      default:
        break;
    }
  }

  sendFrame(type, stream, payload) {
    this.sendBytes(encodeFrame(type, stream, payload));
  }

  sendBytes(bytes) {
    if (this.closed || this.ws?.readyState !== WebSocket.OPEN) return;
    this.ws.send(bytes);
  }

  fail(reason) {
    if (this.closed) return;
    this.closed = true;
    this.rejectReady?.(new Error(reason));
    for (const stream of this.streams.values()) stream.reset(CODE.INTERNAL, reason);
    this.onclose?.(reason);
    try {
      this.ws?.close();
    } catch {}
  }

  close() {
    this.sendFrame(FRAME.GOAWAY, 0, new Writer().varint(this.nextId - 1).u16(0).bytes());
    this.fail("closed by the client");
  }
}

export class Stream {
  constructor(client, id, window, credit) {
    this.client = client;
    this.id = id;
    this.credit = credit;
    this.window = window;
    this.consumed = 0;
    this.pending = [];
    this.queue = [];
    this._ondata = null;
    this._onclose = null;
    this._onerror = null;
    this.terminal = null;
    this.closed = false;
  }

  /** Queues bytes; they leave as credit allows, in frames the relay accepts. */
  send(bytes) {
    if (this.closed || bytes.length === 0) return;
    this.pending.push(bytes);
    this.flush();
  }

  flush() {
    while (this.pending.length && this.credit > 0) {
      const head = this.pending[0];
      const take = Math.min(head.length, this.credit, this.client.serverMaxFrame, 16384);
      const chunk = head.subarray(0, take);
      this.client.sendFrame(FRAME.DATA, this.id, chunk);
      this.credit -= take;
      if (take === head.length) this.pending.shift();
      else this.pending[0] = head.subarray(take);
    }
  }

  /**
   * Bytes are queued until a consumer attaches, because a frame can arrive
   * between `open()` and the line that installs the handler. Credit is granted
   * only as the consumer actually drains, so a stalled reader stalls the relay.
   */
  set ondata(fn) {
    this._ondata = fn;
    this.deliver();
  }

  get ondata() {
    return this._ondata;
  }

  receive(bytes) {
    if (this.closed || this.terminal) return;
    this.queue.push(bytes);
    this.deliver();
  }

  deliver() {
    if (!this._ondata || this.closed) return;
    while (this.queue.length) {
      const bytes = this.queue.shift();
      this.consumed += bytes.length;
      this._ondata(bytes);
    }
    this.flushTerminal();
    if (this.consumed >= this.window / 2) {
      this.client.sendFrame(FRAME.WINDOW, this.id, encodeWindow(this.consumed));
      this.consumed = 0;
    }
  }

  finish() {
    this.settle({ kind: "close" });
  }

  reset(code, reason) {
    this.settle({ kind: "error", code, reason });
  }

  /**
   * A stream can end before the page has attached its handlers — the relay's
   * refusal lands in the same tick as the CONNECT. Keep the ending until there
   * is somewhere to put it, or the reason is silently lost.
   */
  settle(ending) {
    this.terminal = ending;
    this.flushTerminal();
  }

  set onclose(fn) {
    this._onclose = fn;
    this.flushTerminal();
  }

  get onclose() {
    return this._onclose;
  }

  set onerror(fn) {
    this._onerror = fn;
    this.flushTerminal();
  }

  get onerror() {
    return this._onerror;
  }

  flushTerminal() {
    if (!this.terminal || this.queue.length || !this._ondata) return;
    const ending = this.terminal;
    this.terminal = null;
    this.closed = true;
    if (ending.kind === "close") this._onclose?.(0, "remote closed");
    else this._onerror?.(ending.code, ending.reason);
  }

  close() {
    if (this.closed) return;
    this.client.sendFrame(FRAME.FIN, this.id, new Uint8Array(0));
    this.closed = true;
  }
}

function encodeWindow(increment) {
  const w = new Writer();
  w.u32(increment);
  return w.bytes();
}
