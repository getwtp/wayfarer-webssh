// One place that starts a headless browser and waits for it to answer.
//
// Two tests drive a real Chrome this way — `browser.mjs` (the page opens, types
// and echoes) and `resume.mjs` (the same page across a lost carrier). Both used
// to spell the launch out themselves, and both learned the same three things the
// hard way, so they live here once:
//
//   * `/usr/bin/google-chrome` before `/usr/bin/chromium`: on a GitHub runner
//     `chromium` is a snap wrapper that starts and never opens its port;
//   * `--no-sandbox` and `--disable-dev-shm-usage`, which a container needs;
//   * a browser that has already exited will never open its port, so waiting on
//     it is a wait with no end — and a browser that cannot start at all is
//     infrastructure, which is the one thing worth retrying.

import { spawn } from "node:child_process";
import { existsSync } from "node:fs";

export const chromePath = [
  process.env.CHROME,
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
]
  .filter(Boolean)
  .find((path) => existsSync(path));

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function launch(port, profile) {
  const child = spawn(
    chromePath,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-sandbox",
      "--disable-dev-shm-usage",
      "--no-first-run",
      "--no-default-browser-check",
      `--user-data-dir=${profile}`,
      `--remote-debugging-port=${port}`,
      "--remote-debugging-address=127.0.0.1",
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "pipe"] },
  );
  // Chrome's own reason, kept for the one error that has no other witness.
  child.stderrText = "";
  child.stderr.on("data", (chunk) => (child.stderrText = (child.stderrText + chunk).slice(-2000)));
  return child;
}

async function waitForTarget(child, port, ms) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(
        `chrome exited ${child.exitCode ?? child.signalCode}: ${child.stderrText.trim().slice(-600) || "no stderr"}`,
      );
    }
    try {
      const list = await fetch(`http://127.0.0.1:${port}/json/list`).then((r) => r.json());
      const page = list.find((entry) => entry.type === "page");
      if (page) return page.webSocketDebuggerUrl;
    } catch {}
    await sleep(200);
  }
  throw new Error(
    `chrome never exposed a debugging target (${chromePath}): ${child.stderrText.trim().slice(-600) || "no stderr"}`,
  );
}

/**
 * Starts the browser and returns its child and the debugging URL, trying once
 * more when the launch itself failed. Nothing about what the browser is asked
 * to prove is retried anywhere.
 */
export async function openChrome({ port, profile, attempts = 2, deadlineMs = 60_000 }) {
  let last = null;
  for (let attempt = 0; attempt < attempts; attempt++) {
    const child = launch(port, profile);
    try {
      const wsUrl = await waitForTarget(child, port, deadlineMs);
      return { child, wsUrl };
    } catch (error) {
      last = error;
      child.kill();
    }
  }
  throw last;
}
