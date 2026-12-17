// Vendored from getwtp/wayfarer browser/frames.js at c31633162817f7d8cc492bb6fdf84dc4484c6458.
// The host half of WTP is the proxy's own; this app carries it rather than
// reimplementing it, and keeps the copy in step with the tree it came from.
// The two pieces of the wire a carrier has to read for itself: the frame header
// that says which WTP stream a frame belongs to, and the capabilities list of a
// `HELLO` — enough to know what the peer offers and to declare the transport this
// host is carrying. Frame bodies are the core's business and are never looked at.

export const PREFACE = Uint8Array.of(0x57, 0x46, 0x41, 0x52, 0x2f, 0x31, 0x0d, 0x0a); // "WFAR/1" and CR LF

export const HELLO = 0x01;
/** §5: exactly one datagram, raw bytes, on the stream of one UDP association. */
export const DATAGRAM = 0x07;
const CAP_CARRIER = 0x01;
const CARRIER_WEBTRANSPORT = 0x03;

// §3.5.1's control channel: the frames that belong on it whatever stream field
// they carry. A `CONNECT` names the stream it opens in its own stream field and
// still travels on the control channel, so the kind decides before the id does —
// the same list posthouse splits on, the other half of `stream_scoped` there.
export const CONTROL_FRAMES = new Set([
  0x01, // HELLO
  0x02, // CONNECT
  0x08, // PING
  0x09, // PONG
  0x0a, // GOAWAY
  0x0b, // ERROR
  0x0c, // RESOLVE
  0x0d, // RESOLVED
  0x0f, // RESUME
  0x10, // RESUMED
]);

export function frameAt(bytes, at) {
  if (bytes.length < at + 4) return null;
  const stream = readVarint(bytes, at + 2);
  if (!stream) return null;
  const length = readVarint(bytes, stream.next);
  if (!length) return null;
  const payload = length.next;
  const end = payload + length.value;
  if (end > bytes.length) return null;
  return { type: bytes[at], flags: bytes[at + 1], stream: stream.value, start: at, payload, end };
}

/** Unsigned LEB128, at most 5 bytes (draft 01 §1), or null if incomplete. */
export function readVarint(bytes, at) {
  let value = 0;
  for (let i = 0; i < 5; i++) {
    const at2 = at + i;
    if (at2 >= bytes.length) return null;
    const byte = bytes[at2];
    value += (byte & 0x7f) * 2 ** (7 * i);
    if ((byte & 0x80) === 0) return { value, next: at2 + 1 };
  }
  return null;
}

export function writeVarint(value) {
  const out = [];
  for (;;) {
    const byte = value % 128;
    value = Math.floor(value / 128);
    if (value === 0) {
      out.push(byte);
      return Uint8Array.from(out);
    }
    out.push(byte | 0x80);
  }
}

/**
 * §3.5.1: `carrier` describes the carrier the `HELLO` arrives on. The browser
 * client declares its own carriers through `waf_client_new_flags`; this is for
 * the probe page, which speaks a chosen peer's `HELLO` to the relay before any
 * session exists. A one-byte `carrier = 3` entry goes on the end of the caps list
 * and the list's length grows by three.
 */
export function declareTransport(frame) {
  const hello = readHello(frame);
  if (hello.entries.some((e) => e.id === CAP_CARRIER && e.value.length === 1 && e.value[0] === CARRIER_WEBTRANSPORT)) {
    return frame;
  }
  const header = frameAt(frame, 0);
  const capsLength = hello.capsLength + 3;
  if (capsLength > 0x7f) throw new Error("the caps list is too long to grow in place");
  // Both lengths grow: the caps list by the three bytes of the entry, and the
  // frame by the same three (§2: length is the payload's, not the caps field's).
  const streamEnd = readVarint(frame, header.start + 2).next;
  const lengthBytes = writeVarint(header.end - header.payload + 3);
  const payload = frame.subarray(header.payload, header.end);
  const capsField = hello.capsAt - header.payload;
  const out = new Uint8Array(streamEnd + lengthBytes.length + payload.length + 3);
  out.set(frame.subarray(0, streamEnd), 0);
  out.set(lengthBytes, streamEnd);
  const at = streamEnd + lengthBytes.length;
  out.set(payload.subarray(0, capsField), at);
  out[at + capsField] = capsLength;
  out.set(payload.subarray(capsField + 1), at + capsField + 1);
  out.set([CAP_CARRIER, 1, CARRIER_WEBTRANSPORT], out.length - 3);
  return out;
}

/**
 * A `HELLO` frame's fields as draft 01 §4.1 / draft 02 §4.1 lay them out. The
 * carrier reads this to know what it may ask the relay for; nothing about the
 * session is decided here.
 *
 * `encoding` is which caps encoding to expect (§3.4): `"offer"` for a `HELLO`
 * that does not yet know the selected version — always version-1 encoded, which
 * is every client offer — and `"settled"` for a response, which is encoded for
 * the version it settles.
 */
export function readHello(frame, { encoding = "offer" } = {}) {
  const header = frameAt(frame, 0);
  if (!header || header.type !== HELLO || header.stream !== 0) {
    throw new Error("the carrier was handed something that is not a HELLO");
  }
  const payload = frame.subarray(header.payload, header.end);
  const version = payload[0] | (payload[1] << 8);
  // version:u16 | session:u8 + bytes | token:u16 + bytes | max_streams:u32
  // | init_stream_window:u32 | init_session_window:u32 | max_frame:u32
  // | max_datagram:u16 | caps_len:varint | caps
  let at = 2;
  at += 1 + payload[at];
  at += 2 + (payload[at] | (payload[at + 1] << 8));
  at += 4 * 4;
  const maxDatagram = payload[at] | (payload[at + 1] << 8);
  at += 2;
  const capsLength = readVarint(payload, at);
  if (!capsLength) throw new Error("the HELLO's caps length is missing");
  const caps = payload.subarray(capsLength.next, capsLength.next + capsLength.value);
  if (caps.length !== capsLength.value || capsLength.next + capsLength.value !== payload.length) {
    throw new Error("the HELLO's caps field does not end its payload");
  }
  return {
    version,
    maxDatagram,
    capsLength: capsLength.value,
    capsAt: header.payload + at,
    capsEnd: header.end,
    entries: readCaps(caps, encoding === "settled" && version >= 2 ? 2 : 1),
  };
}

export const RESUMED = 0x10;

/**
 * A `RESUMED` frame's entries (§7.3), for a host that wants to say what the
 * relay answered. The core has already applied the frame by the time this runs:
 * this is a reading of the answer for a person, never a decision made from it.
 */
export function readResumed(frame, at = 0) {
  const header = frameAt(frame, at);
  if (!header || header.type !== RESUMED || header.stream !== 0) return null;
  const payload = frame.subarray(header.payload, header.end);
  const count = readVarint(payload, 0);
  if (!count) throw new Error("the RESUMED's count is missing");
  const streams = [];
  let cursor = count.next;
  for (let i = 0; i < count.value; i++) {
    const stream = readVarint(payload, cursor);
    if (!stream) throw new Error("the RESUMED ended inside its entries");
    const recv = readVarint(payload, stream.next);
    if (!recv) throw new Error("the RESUMED ended inside its entries");
    const sent = readVarint(payload, recv.next);
    if (!sent || sent.next + 3 > payload.length) throw new Error("the RESUMED ended inside its entries");
    streams.push({
      stream: stream.value,
      recv: recv.value,
      sent: sent.value,
      finReceived: (payload[sent.next] & 0x01) !== 0,
      finSent: (payload[sent.next] & 0x02) !== 0,
      reset: (payload[sent.next] & 0x04) !== 0,
      code: payload[sent.next + 1] | (payload[sent.next + 2] << 8),
    });
    cursor = sent.next + 3;
  }
  return { streams };
}

/** A caps list in the encoding the HELLO's version selected (§3.1, §3.2). */
export function readCaps(caps, version) {
  const entries = [];
  const width = version >= 2 ? 3 : 2;
  for (let at = 0; at + width <= caps.length; ) {
    const len = caps[at + width - 1];
    entries.push({
      id: caps[at],
      required: version >= 2 && (caps[at + 1] & 0x01) === 1,
      value: caps.subarray(at + width, at + width + len),
    });
    at += width + len;
  }
  return entries;
}
