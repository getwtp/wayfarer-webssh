// The relay: WTP server on one side, a TCP socket on the other, bytes in the
// middle. It never parses SSH, never looks inside a packet and never terminates
// anything — which is the whole point of putting the client in the browser.
//
// `dial` is the only platform-specific piece, so the same file runs on Cloudflare
// Workers (`cloudflare:sockets`) and in Node (`node:net`) for the local harness.

import {
  CODE,
  FRAME,
  FrameReader,
  LIMITS,
  PREFACE,
  Writer,
  decodeConnect,
  decodeReset,
  encodeFrame,
  encodeHello,
  encodeReset,
  ProtocolError,
} from "../../shared/wtp.js";

export class Relay {
  constructor({ dial, send, close, allowPorts = [22], log = () => {} }) {
    this.dial = dial;
    this.send = send;
    this.closeTransport = close;
    this.allowPorts = allowPorts;
    this.log = log;
    this.reader = new FrameReader();
    this.chain = Promise.resolve();
    this.helloDone = false;
    this.streams = new Map();
    this.closed = false;
    this.peerMaxFrame = LIMITS.maxFrame;
  }

  /** Sends our preface and HELLO as soon as the socket is accepted. */
  start() {
    this.send(PREFACE);
    this.sendFrame(FRAME.HELLO, 0, encodeHello());
  }

  /** One carrier message from the client. Frames are handled in order. */
  accept(bytes) {
    let frames;
    try {
      frames = this.reader.push(bytes);
    } catch (error) {
      this.fatal(CODE.PROTOCOL_VIOLATION, error.message);
      return;
    }
    for (const frame of frames) this.chain = this.chain.then(() => this.handle(frame));
  }

  async handle(frame) {
    if (this.closed) return;
    switch (frame.type) {
      case FRAME.HELLO: {
        if (this.helloDone) return this.fatal(CODE.PROTOCOL_VIOLATION, "second HELLO");
        this.helloDone = true;
        this.peerMaxFrame = LIMITS.maxFrame;
        return;
      }
      case FRAME.CONNECT:
        return this.connect(frame);
      case FRAME.DATA:
        return this.onData(frame);
      case FRAME.WINDOW:
        return this.onWindow(frame);
      case FRAME.FIN:
        return this.onFin(frame);
      case FRAME.RESET:
        return this.onReset(frame);
      case FRAME.PING:
        this.sendFrame(FRAME.PONG, 0, frame.payload);
        return;
      case FRAME.GOAWAY:
      case FRAME.ERROR:
        return this.shutdown();
      default:
        return;
    }
  }

  async connect(frame) {
    if (!this.helloDone) return this.fatal(CODE.PROTOCOL_VIOLATION, "CONNECT before HELLO");
    const { proto, host, port } = decodeConnect(frame.payload);
    if (proto !== 1) {
      this.sendFrame(FRAME.RESET, frame.stream, encodeReset(CODE.BLOCKED_BY_POLICY, "tcp only"));
      return;
    }
    if (!this.allowPorts.includes(port)) {
      this.sendFrame(FRAME.RESET, frame.stream, encodeReset(CODE.BLOCKED_BY_POLICY, `port ${port}`));
      return;
    }

    let socket;
    try {
      socket = await this.dial(host, port);
    } catch (error) {
      const refused = /refus|unreach|not found|getaddrinfo|dns/i.test(String(error?.message));
      this.sendFrame(
        FRAME.RESET,
        frame.stream,
        encodeReset(refused ? CODE.DEST_REFUSED : CODE.DEST_UNREACHABLE, String(error?.message ?? error)),
      );
      return;
    }

    const stream = {
      id: frame.stream,
      socket,
      writer: socket.writable.getWriter(),
      credit: LIMITS.streamWindow,
      pending: [],
      closed: false,
    };
    this.streams.set(frame.stream, stream);
    this.log("connect", { host, port, stream: frame.stream });
    this.pump(stream).catch((error) => this.resetStream(stream, CODE.INTERNAL, String(error?.message ?? error)));
  }

  async onData(frame) {
    const stream = this.streams.get(frame.stream);
    if (!stream) {
      this.sendFrame(FRAME.RESET, frame.stream, encodeReset(CODE.INVALID_STREAM, "no such stream"));
      return;
    }
    if (frame.payload.length === 0) return;
    try {
      await stream.writer.write(frame.payload);
      this.sendFrame(FRAME.WINDOW, frame.stream, increment(frame.payload.length));
    } catch (error) {
      this.resetStream(stream, CODE.INTERNAL, String(error?.message ?? error));
    }
  }

  onWindow(frame) {
    const stream = this.streams.get(frame.stream);
    if (!stream) return;
    const credit = new DataView(frame.payload.buffer, frame.payload.byteOffset).getUint32(0, true);
    stream.credit += credit;
    stream.pending.splice(0).forEach((resolve) => resolve());
  }

  async onFin(frame) {
    const stream = this.streams.get(frame.stream);
    if (!stream) return;
    try {
      await stream.writer.close();
    } catch {}
    this.finish(stream);
  }

  async onReset(frame) {
    const stream = this.streams.get(frame.stream);
    if (!stream) return;
    const { code, reason } = decodeReset(frame.payload);
    this.log("reset", { stream: frame.stream, code, reason });
    this.resetStream(stream, CODE.INTERNAL, "closed by the client");
  }

  /** Reads the socket and forwards it, spending the client's credit. */
  async pump(stream) {
    const reader = stream.socket.readable.getReader();
    for (;;) {
      if (stream.closed) {
        reader.cancel().catch(() => {});
        return;
      }
      const { value, done } = await reader.read();
      if (done) {
        this.sendFrame(FRAME.FIN, stream.id, new Uint8Array(0));
        this.finish(stream);
        return;
      }
      let at = 0;
      while (at < value.length) {
        await this.waitForCredit(stream);
        if (stream.closed) return;
        const take = Math.min(value.length - at, stream.credit, this.peerMaxFrame, 16384);
        this.sendFrame(FRAME.DATA, stream.id, value.subarray(at, at + take));
        stream.credit -= take;
        at += take;
      }
    }
  }

  waitForCredit(stream) {
    if (stream.credit > 0) return Promise.resolve();
    return new Promise((resolve) => stream.pending.push(resolve));
  }

  finish(stream) {
    if (stream.closed) return;
    stream.closed = true;
    this.streams.delete(stream.id);
  }

  resetStream(stream, code, reason) {
    if (stream.closed) return;
    stream.closed = true;
    this.streams.delete(stream.id);
    this.sendFrame(FRAME.RESET, stream.id, encodeReset(code, reason));
    stream.writer.abort?.(reason).catch?.(() => {});
    stream.socket.close?.();
  }

  sendFrame(type, stream, payload) {
    if (this.closed) return;
    this.send(encodeFrame(type, stream, payload));
  }

  fatal(code, reason) {
    if (this.closed) return;
    this.sendFrame(FRAME.ERROR, 0, encodeReset(code, reason));
    this.shutdown();
  }

  shutdown() {
    if (this.closed) return;
    this.closed = true;
    for (const stream of [...this.streams.values()]) this.resetStream(stream, CODE.INTERNAL, "relay closed");
    this.closeTransport?.();
  }
}

function increment(n) {
  const w = new Writer();
  w.u32(n);
  return w.bytes();
}

export { ProtocolError };
