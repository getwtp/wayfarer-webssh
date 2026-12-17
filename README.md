# wayfarer-webssh

An SSH client that runs in a browser tab. Rust compiled to WASM, a Wayfarer
transport stream instead of a socket, and a relay that lives on Cloudflare
Workers.

![the page, before a session](docs/landing.png)

![terminal.shop through the browser client](docs/terminal-shop.png)

```
browser tab                          Cloudflare Worker        your server
┌──────────────────────────┐         ┌──────────────────┐      ┌──────────┐
│ xterm  ←  wasm SSH client│         │  WTP relay       │      │  sshd    │
│            ↓ waf socket  │  WSS    │  dial, forward,  │ TCP  │  :22     │
│        WTP client (JS)   │ ──────► │  meter, block    │ ───► │          │
└──────────────────────────┘         └──────────────────┘      └──────────┘
```

The relay never sees plaintext, because SSH encrypts end to end before the bytes
ever reach it. That is the difference between this and every WebSSH you have used:
there is no server in the middle holding your session, no private key uploaded
anywhere, and nothing to steal from the relay but a pair of sockets.

## What runs where

| Piece | Path | Language | Job |
|---|---|---|---|
| SSH client | `rust/` | Rust → WASM | version exchange, key exchange, auth, one session channel, terminal bytes |
| transport client | `shared/client.js` | JS | one WebSocket, WTP framing, windows |
| relay | `worker/src/` | JS on Workers | `CONNECT` → `cloudflare:sockets`, bytes both ways, policy |
| site | `www/` | HTML/JS | form, xterm, glue between the two |
| dev host | `local/dev.js` | Node | the same relay core with `node:net`, for local runs |

`shared/` and `worker/` are the same code in development and production: the only
thing that changes is who dials TCP.

## The SSH client

It implements the parts of SSH-2 a terminal actually needs, and refuses the rest
rather than half-supporting it.

| Area | Implemented |
|---|---|
| Transport | `SSH-2.0`, `aes128-ctr`, `hmac-sha2-256`, no compression |
| Key exchange | `curve25519-sha256` (and `@libssh.org`), one exchange per connection |
| Host keys | `ssh-ed25519`, verified against the exchange hash, shown as `SHA256:` |
| Auth | `none` probe first (so keyless apps work with no credentials), then `password`, then `keyboard-interactive` |
| Connection | one `session` channel, `pty-req`, `shell`, `exec`, `window-change` |

Not implemented, on purpose: public-key auth, agent forwarding, port forwarding,
X11, rekeying, compression, `ssh-rsa` host keys. Each is a small addition; none
is needed to open a shell. Public-key auth is the first one worth doing.

The client has no socket, no clock and no platform: the host pushes transport
bytes in with `feed`, pulls wire bytes out with `take_out`, and pulls terminal
bytes out with `take_screen`. That is why the exact same code is the WASM module
and the native test binary.

## The page

Two panels: what you are connecting to, and what the transport is doing. The right
side reports the relay's address, the host key as `SHA256:`, bytes each way and the
elapsed time — the numbers a `tcpdump` would give you, for a session that never
leaves the tab.

Three presets ship with it, checked against the live relay:

| preset | what it is | credentials |
|---|---|---|
| Rebex test server | `test.rebex.net`, a public server run for exactly this | user `demo`, password `password` |
| terminal.shop | a real storefront over SSH; arrow keys work | none |
| your server | anything else on the port list | as you have them |

`terminal.shop` sits behind Cloudflare, so the deployed Worker cannot dial it —
see the limits below. Against `node local/dev.js` it works, keyboard and all.

## Run it

```sh
npm install
node build.mjs                       # wasm-pack, then copy shared/ and xterm into www/

# local, with a real SSH server on libssh2
node test/ssh-server.mjs 2222 &
node local/dev.js --ssh 127.0.0.1:2222 --allow-ports 2222
# open http://127.0.0.1:8090/?host=127.0.0.1&port=2222&user=test

# or with the Worker runtime
npx wrangler dev
```

Deploy is one command, because there is no bundler and no server:

```sh
node build.mjs && npx wrangler deploy
```

`wrangler.toml` serves `www/` as static assets, routes `/wtp` to the Worker, and
claims `ssh.vaultless.dev` as a custom domain — Cloudflare creates the DNS record
and certificate on the first deploy as long as the zone is in the same account.
Set `ALLOWED_PORTS` there; it defaults to `22`.

### Continuous deploy

Every push to `main` runs the whole suite and then deploys, but only when these
two repository secrets exist (Settings → Secrets and variables → Actions):

| secret | needs |
|---|---|
| `CLOUDFLARE_API_TOKEN` | Account · Workers Scripts · Edit, Zone · Workers Routes · Edit, Zone · Zone · Read, Account · Account Settings · Read |
| `CLOUDFLARE_ACCOUNT_ID` | the account that owns `vaultless.dev` |

Without them the deploy job warns and skips, so a clone without credentials is
still green. The job re-runs the build, deploys, then fetches
`https://ssh.vaultless.dev/` and fails the run if the site is not answering with
the app — a deploy that silently does nothing is worse than one that fails. A
403 there is treated as a warning, because Cloudflare's bot protection refuses
datacenter addresses before the Worker runs, which is the edge talking rather
than a bad deploy.

## Test it

```sh
cd rust && cargo test && cargo clippy --all-targets   # 22 unit, 10 phase-order, 6 rekey
cd rust && cargo test --target i686-unknown-linux-gnu # the same, where usize is 32 bits
node test/interop.mjs     # the client against libssh2, natively
node test/e2e.mjs         # WASM client -> WTP -> relay -> TCP -> libssh2
node test/browser.mjs     # headless Chrome: the page, the handshake, typing
node test/hostile.mjs     # the shipped WASM against a server with no keys
```

`interop` proves the wire. `e2e` proves the stack with the DOM removed.
`browser` proves the thing a person actually does — it fills the form, waits for
the prompt, types, and reads the echo back off the xterm screen — and then points
the same page at a server that never exchanges keys, which must be refused with
the reason on the screen.

The server in all three is libssh2 (through `ssh2`), not our code, so agreement
means agreement on the wire. `hostile` is the other half: `rust/tests/
handshake_order.rs` sends messages in the wrong phase through the public API, and
`hostile` does it against the release WASM the page loads, where `usize` is 32
bits wide and a panic is a trap.

`rust/tests/rekey.rs` is the server side of a second key exchange: it generates a
host key, signs the exchange hash, derives and switches keys the way a server
does, and then checks that the channel, its window and the user's keystrokes come
back from a rekey — which OpenSSH triggers after 1 GiB or an hour.

`node test/public.mjs` is the same walk against a server nobody here controls.
It defaults to `test.rebex.net` (user `demo`, password `password`), which exists
to be dialled by test clients, and takes `--host/--port/--user/--password/--exec`
for anything else:

```sh
node test/public.mjs                                         # full login, `pwd` -> /
node test/public.mjs --host github.com --user git --password x --exec true
                                                             # handshake only: publickey required
```

Against `github.com` and `ssh.github.com:443` the client completes the version
exchange, the key exchange and host key verification — the fingerprint it reports
is GitHub's published `SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU` — and
then stops, because the server accepts only `publickey`. That is the honest state
of the client: it can log in with a password, and most public endpoints are
key-only.

## Design notes

**Why WTP instead of a plain WebSocket.** The app needs one byte stream and no
multiplexing, so WTP is slightly more protocol than a terminal requires. It is
here because the same relay serves the proxy: one server behaviour, one framing,
one set of golden vectors, and an app that arrives as proof rather than as a
special case.

**Why the client is in WASM at all.** Because an SSH implementation that runs
as a normal program is the point. `cargo build --target wasm32-unknown-unknown`
takes the same crate that `cargo test` exercises over a real `TcpStream`.

**Why the relay cannot read your session.** SSH negotiates its own ciphers and
MACs above the transport. The Worker forwards ciphertext and has no key material.
Compare a WebSSH proxy, which terminates SSH on the server and therefore holds
your password.

**Host keys are trust-on-first-use.** The client computes the `SHA256:`
fingerprint and displays it; it does not yet pin. Pinning is a one-line addition
(`expected_fingerprint` in `Config`) and should ship before anyone uses this on a
network they do not own.

## Limits that are real

- One channel, one session. No port forwarding, no `scp`/`sftp`.
- Password only. No keys yet, and therefore no passphrase or agent story.
- No rekeying: the connection is good for the life of one session.
- The relay dials a fixed port list; anything else is `BLOCKED_BY_POLICY`.
- A Worker gets one long-lived WebSocket per session, which is the shape Workers
  are worst at. It works, and it is not free.
- **A host behind Cloudflare cannot be reached from the Worker.** `terminal.shop`
  resolves into Cloudflare's own range and its SSH is fronted by the same edge, so
  a Worker dialling it is refused with `Stream was cancelled` — the network will
  not connect to itself. Everywhere else (a VPS relay, `local/dev.js`,
  `wrangler dev` on a laptop) it works and the shop draws its TUI.

## License

AGPL-3.0-only. The WTP framing in `shared/wtp.js` follows
[draft 01](https://github.com/sectersion/wayfarer/blob/main/docs/protocol/draft-01.md)
of the Wayfarer Transport Protocol.
