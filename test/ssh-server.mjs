// A real SSH server for the tests: libssh2 through the `ssh2` package, an
// ed25519 host key generated per process, password auth, `exec` and `shell`.
//
// It is deliberately not our code. The point of the interop test is that a
// second implementation agrees with us about the wire.

import { pathToFileURL } from "node:url";
import ssh2 from "ssh2";

const { Server, utils } = ssh2;

export const USER = "test";
export const PASSWORD = "secret";

export function startServer({ port = 2222, host = "127.0.0.1" } = {}) {
  const { private: hostKey } = utils.generateKeyPairSync("ed25519");

  const server = new Server({ hostKeys: [hostKey] }, (client) => {
    client.on("authentication", (ctx) => {
      const ok =
        ctx.method === "password" &&
        ctx.username === USER &&
        ctx.password === PASSWORD;
      if (ok) ctx.accept();
      else ctx.reject(["password", "keyboard-interactive"]);
    });

    client.on("ready", () => {
      client.on("session", (accept) => {
        const session = accept();
        const modes = { rows: 24, cols: 80 };

        session.on("pty", (acceptPty, _reject, info) => {
          Object.assign(modes, { rows: info.rows, cols: info.cols });
          acceptPty?.();
        });
        session.on("window-change", (acceptPty) => {
          acceptPty?.();
        });

        session.on("exec", (acceptExec, _reject, info) => {
          const stream = acceptExec();
          if (info.command === "whoami") {
            stream.write(`${USER}\n`);
            stream.exit(0);
            stream.end();
            return;
          }
          if (info.command === "resize-me") {
            stream.write(`${modes.cols}x${modes.rows}\n`);
            stream.exit(0);
            stream.end();
            return;
          }
          stream.write(`exec:${info.command}\n`);
          stream.exit(0);
          stream.end();
        });

        session.on("shell", (acceptShell) => {
          const stream = acceptShell();
          stream.write("welcome to wayfarer-webssh\r\nready$ ");
          stream.on("data", (data) => {
            const text = data.toString();
            if (text.includes("exit")) {
              stream.exit(0);
              stream.end();
              return;
            }
            stream.write(text.replace(/\r/g, "\r\n"));
          });
        });
      });
    });

    client.on("error", () => {});
  });

  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(port, host, () => resolve(server));
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.argv[2] ?? 2222);
  const server = await startServer({ port });
  console.log(`ssh2 server on ${server.address().address}:${server.address().port}`);
}
