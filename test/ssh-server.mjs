// A real SSH server for the tests: libssh2 through the `ssh2` package, an
// ed25519 host key generated per process, password auth, `exec` and `shell`.
//
// It is deliberately not our code. The point of the interop test is that a
// second implementation agrees with us about the wire.

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import ssh2 from "ssh2";

const { Server, utils } = ssh2;

export const USER = "test";
export const PASSWORD = "secret";

export function startServer({ port = 2222, host = "127.0.0.1", files = null, pace = 6 } = {}) {
  const { private: hostKey } = utils.generateKeyPairSync("ed25519");

  let serial = 0;
  const server = new Server({ hostKeys: [hostKey] }, (client) => {
    serial += 1;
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
          if (!files) {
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
            return;
          }
          const vars = {};
          const prompt = () => stream.write(`session-${serial}$ `);
          stream.write("welcome to wayfarer-webssh\r\n");
          prompt();

          // A command set big enough to prove a session continued: variables
          // that outlive a carrier, a command whose output streams for long
          // enough to be interrupted mid-flight, and the server's own hash of
          // the same file, so the client's hash has something to agree with.
          const explain = (word) => word.replace(/\$(\w+)/g, (_, name) => vars[name] ?? "");

          const run = async (line) => {
            if (line.startsWith("exit")) {
              stream.exit(0);
              stream.end();
              return;
            }
            const set = line.match(/^(\w+)=(.*)$/);
            if (set) {
              vars[set[1]] = set[2];
              prompt();
              return;
            }
            if (line.startsWith("echo ")) {
              stream.write(`${explain(line.slice(5))}\r\n`);
              prompt();
              return;
            }
            const b64 = line.match(/^base64 (\S+)$/);
            if (b64) {
              const bytes = await readFile(`${files}/${b64[1]}`);
              const text = bytes.toString("base64");
              stream.write("__B64__\r\n");
              for (let at = 0; at < text.length; at += 8 * 1024) {
                stream.write(text.slice(at, at + 8 * 1024));
                await new Promise((resolve) => setTimeout(resolve, pace));
              }
              stream.write("\r\n__END__\r\n");
              prompt();
              return;
            }
            const sum = line.match(/^sha256sum (\S+)$/);
            if (sum) {
              const bytes = await readFile(`${files}/${sum[1]}`);
              stream.write(`${createHash("sha256").update(bytes).digest("hex")}  ${sum[1]}\r\n`);
              prompt();
              return;
            }
            stream.write(`${line}\r\n`);
            prompt();
          };

          let line = "";
          stream.on("data", (data) => {
            for (const ch of data.toString()) {
              if (ch === "\r" || ch === "\n") {
                if (!line) continue;
                const command = line;
                line = "";
                run(command).catch((error) => stream.write(`error: ${error.message}\r\n`));
              } else if (ch === "\x7f") {
                line = line.slice(0, -1);
              } else {
                line += ch;
              }
            }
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
