// SPDX-FileCopyrightText: 2026 Metacraft Labs / Schelling Point Labs
// SPDX-License-Identifier: Apache-2.0
//
// Drive the BUILT docs client (`public/assets/app.*.js`) in headless Chromium
// over the static site the SSG wrote under `/io-mon`.
//
// The published site is hosted at https://metacraft-labs.github.io/io-mon/.
// Search result links, the address Enter opens, the phone menu, and the
// "Copy code" buttons are all the client's job. This suite loads a real
// built page, runs the hashed bundle the page names, and checks:
//
//   1. every search result href, and the address Enter opens, starts with
//      `/io-mon/`;
//   2. at a 400 px viewport the menu button opens and closes the drawer;
//   3. a copy button writes the fenced code to the clipboard.
//
// Chromium comes from the site's flake shell (isonim's toolchain). The
// suite talks to it over the DevTools protocol with Node's built-in
// WebSocket, so the test needs no extra npm packages.
//
// Run after `just build`, from docs/site:
//   node tests/test_built_client.mjs

import {createServer} from "node:http";
import {readFileSync, existsSync, statSync, mkdtempSync, rmSync} from "node:fs";
import {join, extname, dirname} from "node:path";
import {fileURLToPath} from "node:url";
import {spawn} from "node:child_process";
import {tmpdir} from "node:os";
import {setTimeout as delay} from "node:timers/promises";

const siteRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const publicDir = join(siteRoot, "public");
const prefix = "/io-mon";
const pagePath = `${prefix}/getting_started/quickstart/`;
const searchQuery = "Installation";

const mime = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
};

let failures = 0;

function fail(message) {
  console.error(`FAIL: ${message}`);
  failures += 1;
}

function chromiumBin() {
  for (const name of ["chromium", "chromium-browser", "google-chrome", "chrome"]) {
    const found = which(name);
    if (found) return found;
  }
  throw new Error(
    "no Chromium/Chrome on PATH; run this test in the docs flake shell",
  );
}

function which(name) {
  const path = process.env.PATH || "";
  for (const dir of path.split(":")) {
    const candidate = join(dir, name);
    if (existsSync(candidate)) return candidate;
  }
  return "";
}

function resolvePublic(urlPath) {
  let rel = urlPath;
  if (rel.startsWith(prefix)) rel = rel.slice(prefix.length);
  if (rel === "" || rel === "/") rel = "/index.html";
  const decoded = decodeURIComponent(rel);
  const abs = join(publicDir, decoded);
  if (!abs.startsWith(publicDir)) return null;
  if (existsSync(abs) && statSync(abs).isFile()) return abs;
  const asIndex = join(abs, "index.html");
  if (existsSync(asIndex) && statSync(asIndex).isFile()) return asIndex;
  return null;
}

function startSiteServer() {
  const server = createServer((req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    const file = resolvePublic(url.pathname);
    if (!file) {
      res.writeHead(404, {"content-type": "text/plain; charset=utf-8"});
      res.end("not found");
      return;
    }
    const type = mime[extname(file)] || "application/octet-stream";
    res.writeHead(200, {"content-type": type});
    res.end(readFileSync(file));
  });
  return new Promise((resolve, reject) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({server, port: server.address().port});
    });
    server.on("error", reject);
  });
}

class Cdp {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    this.ws.addEventListener("message", (ev) => {
      const raw = typeof ev.data === "string" ? ev.data : ev.data.toString();
      const msg = JSON.parse(raw);
      if (msg.id && this.pending.has(msg.id)) {
        const {resolve, reject} = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
      }
    });
  }

  send(method, params = {}) {
    const id = this.nextId++;
    this.ws.send(JSON.stringify({id, method, params}));
    return new Promise((resolve, reject) => {
      this.pending.set(id, {resolve, reject});
    });
  }

  close() {
    this.ws.close();
  }
}

async function connect(url) {
  const ws = new WebSocket(url);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve);
    ws.addEventListener("error", reject);
  });
  return new Cdp(ws);
}

async function waitFor(fn, label, timeoutMs = 10000) {
  const start = Date.now();
  let last;
  while (Date.now() - start < timeoutMs) {
    last = await fn();
    if (last) return last;
    await delay(50);
  }
  throw new Error(`timed out waiting for ${label}: ${JSON.stringify(last)}`);
}

async function evaluate(cdp, expression) {
  const result = await cdp.send("Runtime.evaluate", {
    expression,
    returnByValue: true,
    awaitPromise: true,
  });
  if (result.exceptionDetails) {
    const text =
      result.exceptionDetails.exception?.description ||
      result.exceptionDetails.text ||
      "evaluate failed";
    throw new Error(text);
  }
  return result.result?.value;
}

async function loadPage(cdp, url) {
  await cdp.send("Page.navigate", {url});
  await waitFor(
    () =>
      evaluate(
        cdp,
        `document.readyState === "complete" && !!document.getElementById("docs-search-input")`,
      ),
    `load ${url}`,
  );
  await delay(150);
}

async function main() {
  if (!existsSync(join(publicDir, "index.html"))) {
    throw new Error("public/index.html is missing; run `just build` first");
  }

  const {server, port} = await startSiteServer();
  const origin = `http://127.0.0.1:${port}`;
  const userData = mkdtempSync(join(tmpdir(), "io-mon-docs-chrome-"));
  const debugPort = 9200 + Math.floor(Math.random() * 500);
  const chrome = spawn(
    chromiumBin(),
    [
      "--headless=new",
      "--disable-gpu",
      "--no-sandbox",
      "--disable-dev-shm-usage",
      `--remote-debugging-port=${debugPort}`,
      `--user-data-dir=${userData}`,
      "--window-size=400,800",
      "--no-first-run",
      "--no-default-browser-check",
      "about:blank",
    ],
    {stdio: ["ignore", "pipe", "pipe"]},
  );

  let chromeLog = "";
  chrome.stderr.on("data", (chunk) => {
    chromeLog += chunk.toString();
  });
  chrome.stdout.on("data", (chunk) => {
    chromeLog += chunk.toString();
  });

  const cleanup = () => {
    try {
      chrome.kill("SIGKILL");
    } catch {}
    try {
      server.close();
    } catch {}
    try {
      rmSync(userData, {recursive: true, force: true});
    } catch {}
  };

  try {
    const version = await waitFor(async () => {
      try {
        const res = await fetch(`http://127.0.0.1:${debugPort}/json/version`);
        if (!res.ok) return null;
        return await res.json();
      } catch {
        return null;
      }
    }, "Chromium DevTools");

    const browser = await connect(version.webSocketDebuggerUrl);
    await browser.send("Browser.grantPermissions", {
      origin,
      permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"],
    });

    const pageTarget = await waitFor(async () => {
      const list = await (await fetch(`http://127.0.0.1:${debugPort}/json/list`)).json();
      return list.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
    }, "Chromium page target");
    const page = await connect(pageTarget.webSocketDebuggerUrl);
    await page.send("Page.enable");
    await page.send("Runtime.enable");
    const setViewport = () =>
      page.send("Emulation.setDeviceMetricsOverride", {
        width: 400,
        height: 800,
        deviceScaleFactor: 1,
        mobile: false,
      });
    await setViewport();

    const pageUrl = `${origin}${pagePath}`;
    await loadPage(page, pageUrl);
    await setViewport();

    const width = await evaluate(page, "window.innerWidth");
    if (width !== 400) {
      fail(`viewport width is ${width}, expected 400`);
    }

    await evaluate(
      page,
      `new Promise((resolve) => {
         const input = document.getElementById("docs-search-input");
         const start = Date.now();
         const tick = () => {
           input.value = ${JSON.stringify(searchQuery)};
           input.dispatchEvent(new Event("input", {bubbles: true}));
           const links = document.querySelectorAll("#docs-search-results-wrapper a");
           if (links.length > 0 || Date.now() - start > 8000) resolve(links.length);
           else setTimeout(tick, 50);
         };
         tick();
       })`,
    );

    const hrefs = await evaluate(
      page,
      `Array.from(document.querySelectorAll("#docs-search-results-wrapper a")).map((a) => a.getAttribute("href") || "")`,
    );
    if (!Array.isArray(hrefs) || hrefs.length === 0) {
      fail(`search for ${JSON.stringify(searchQuery)} produced no result links`);
    } else {
      const missing = hrefs.filter((href) => !String(href).startsWith(`${prefix}/`));
      if (missing.length > 0) {
        fail(
          `search result links lack the ${prefix}/ prefix: ${JSON.stringify(hrefs)}`,
        );
      } else {
        console.log(`ok: ${hrefs.length} search result link(s) stay under ${prefix}/`);
      }
    }

    const beforeEnter = await evaluate(page, "location.href");
    await evaluate(
      page,
      `document.getElementById("docs-search-input").dispatchEvent(new KeyboardEvent("keydown", {key: "Enter", bubbles: true}))`,
    );
    const opened = await waitFor(async () => {
      const href = await evaluate(page, "location.href");
      return href && href !== beforeEnter ? href : null;
    }, "Enter navigation", 5000).catch(async () => evaluate(page, "location.href"));
    const openedPath = new URL(opened, origin).pathname;
    if (!openedPath.startsWith(`${prefix}/`)) {
      fail(`Enter opened ${opened} which is not under ${prefix}/`);
    } else {
      console.log(`ok: Enter opened ${openedPath}`);
    }

    await loadPage(page, pageUrl);
    await setViewport();

    const drawerBefore = await evaluate(
      page,
      `document.getElementById("docs-nav-drawer-body")?.getAttribute("data-open")`,
    );
    await evaluate(page, `document.querySelector(".docs-nav-drawer-toggle").click()`);
    const drawerOpen = await evaluate(
      page,
      `({
         open: document.getElementById("docs-nav-drawer-body")?.getAttribute("data-open"),
         expanded: document.querySelector(".docs-nav-drawer-toggle")?.getAttribute("aria-expanded")
       })`,
    );
    if (drawerOpen?.open !== "true" || drawerOpen?.expanded !== "true") {
      fail(
        `menu did not open at 400px (before=${drawerBefore}, after=${JSON.stringify(drawerOpen)})`,
      );
    }
    await evaluate(page, `document.querySelector(".docs-nav-drawer-toggle").click()`);
    const drawerClosed = await evaluate(
      page,
      `({
         open: document.getElementById("docs-nav-drawer-body")?.getAttribute("data-open"),
         expanded: document.querySelector(".docs-nav-drawer-toggle")?.getAttribute("aria-expanded")
       })`,
    );
    if (drawerClosed?.open !== "false" || drawerClosed?.expanded !== "false") {
      fail(`menu did not close at 400px (after=${JSON.stringify(drawerClosed)})`);
    } else if (drawerOpen?.open === "true") {
      console.log("ok: menu opens and closes at 400px");
    }

    const expectedCode = await evaluate(
      page,
      `document.querySelector(".docs-md-code-copy")?.closest(".docs-md-code-block")?.querySelector("code")?.textContent || ""`,
    );
    if (!expectedCode) {
      fail("built quickstart page has no copy button with a code block");
    } else {
      await page.send("Page.bringToFront");
      await evaluate(page, `window.focus()`);
      await evaluate(page, `document.querySelector(".docs-md-code-copy").click()`);
      const clip = await waitFor(async () => {
        try {
          const text = await evaluate(page, `navigator.clipboard.readText()`);
          return text ? text : null;
        } catch {
          return null;
        }
      }, "clipboard text", 3000).catch(() => "");
      if (clip !== expectedCode) {
        fail(
          `copy button wrote ${JSON.stringify(clip)}, expected ${JSON.stringify(expectedCode)}`,
        );
      } else {
        console.log("ok: copy button wrote the fenced code to the clipboard");
      }
    }

    page.close();
    browser.close();
  } catch (err) {
    fail(`${err && err.stack ? err.stack : err}\n${chromeLog.slice(-2000)}`);
  } finally {
    cleanup();
  }

  if (failures > 0) process.exit(1);
}

await main();
