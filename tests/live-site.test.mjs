// Live site test: checks what Cloudflare actually serves at smallchurchbigheart.com.
// file-access.test.mjs checks this folder; this one checks the real website.
//  - Private files (git, config, tests) must come back "not found".
//  - Every page and file must be served with the security headers from _headers.
//  - http:// must redirect to https://, and the certificate must not be close to expiring.
//  - Cloudflare must not inject scripts the security policy would block.
//  - The live pages and files must match this folder (the latest version is deployed).
//
// Run from the site folder:  node --test tests/live-site.test.mjs
// Test another address:      set SITE_URL=https://example.workers.dev  (then run the same command)
// Needs an internet connection. No packages needed (uses Node's built-in test runner and fetch).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { connect } from "node:tls";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const SITE_URL = (process.env.SITE_URL || "https://smallchurchbigheart.com").replace(/\/$/, "");
const HOST = new URL(SITE_URL).host;
const CUSTOM_DOMAIN = HOST === "smallchurchbigheart.com";

// Menu pages: file in this folder -> address on the website (Cloudflare drops ".html").
const PAGES = {
  "index.html": "/",
  "activites.html": "/activites",
  "missions.html": "/missions",
  "prayers.html": "/prayers",
  "contacts.html": "/contacts",
};

// Other files the pages need, with the content type Cloudflare must send.
const FILES = {
  "styles.css": "text/css",
  "nav.js": "text/javascript",
  "favicon.ico": "image/x-icon",
  "newsletter.pdf": "application/pdf",
};

// Addresses that must never be served. Every file in tests/ is added below.
const MUST_BE_PRIVATE = [
  "/.git/config",
  "/.git/HEAD",
  "/.gitignore",
  "/.assetsignore",
  "/_headers",
  "/wrangler.jsonc",
  "/README.md",
  "/tests/",
  ...readdirSync(join(SITE, "tests")).map((name) => `/tests/${name}`),
];

// Warn when the HTTPS certificate expires within this many days.
const CERT_MIN_DAYS = 14;

// --- helpers ---------------------------------------------------------------

function get(path, options = {}) {
  return fetch(SITE_URL + path, { redirect: "manual", signal: AbortSignal.timeout(30_000), ...options });
}

// Headers from the "/*" section of _headers, as { lowercase-name: value }.
function expectedHeaders() {
  const headers = {};
  let inAll = false;
  for (const line of readFileSync(join(SITE, "_headers"), "utf8").split(/\r?\n/)) {
    if (!line.trim() || line.trim().startsWith("#")) continue;
    if (!/^\s/.test(line)) {
      inAll = line.trim() === "/*";
      continue;
    }
    const m = line.match(/^\s+([^:]+):\s*(.*)$/);
    if (inAll && m) headers[m[1].trim().toLowerCase()] = m[2].trim();
  }
  return headers;
}

const EXPECTED = expectedHeaders();

function headerProblems(path, res) {
  const problems = [];
  for (const [name, value] of Object.entries(EXPECTED)) {
    const actual = res.headers.get(name);
    if (actual === null) problems.push(`${path}: missing ${name}`);
    else if (actual.trim() !== value) problems.push(`${path}: ${name} differs from _headers`);
  }
  return problems;
}

const local = (file) => readFileSync(join(SITE, file));

// --- tests -----------------------------------------------------------------

test("private files are not served", async () => {
  const leaked = [];
  for (const path of MUST_BE_PRIVATE) {
    const res = await get(path);
    await res.arrayBuffer();
    if (res.status === 200) leaked.push(`${path} (200)`);
    else if (res.status !== 404) {
      // A redirect is fine only if it does not land on the file.
      const final = await get(path, { redirect: "follow" });
      const body = Buffer.from(await final.arrayBuffer());
      const name = path.replace(/^\//, "");
      if (final.status === 200 && !name.endsWith("/") && !name.startsWith(".git/")) {
        try {
          if (body.equals(local(name))) leaked.push(`${path} (served after redirect)`);
        } catch {} // not in this folder, so it cannot be its content
      }
    }
  }
  assert.deepEqual(leaked, [], "These are public. Check .assetsignore and how the site is deployed.");
});

test("unknown addresses return 404", async () => {
  const res = await get(`/no-such-page-${Date.now()}`);
  await res.arrayBuffer();
  assert.equal(res.status, 404);
});

test("every page is served with the security headers", async () => {
  assert.ok(Object.keys(EXPECTED).length > 0, "_headers has no /* section");
  const problems = [];
  for (const path of Object.values(PAGES)) {
    const res = await get(path);
    await res.arrayBuffer();
    if (res.status !== 200) problems.push(`${path}: status ${res.status}`);
    else problems.push(...headerProblems(path, res));
  }
  assert.deepEqual(problems, []);
});

test("every file is served with the right type and the security headers", async () => {
  const problems = [];
  for (const [file, type] of Object.entries(FILES)) {
    const res = await get(`/${file}`);
    await res.arrayBuffer();
    if (res.status !== 200) {
      problems.push(`/${file}: status ${res.status}`);
      continue;
    }
    const actual = (res.headers.get("content-type") || "").split(";")[0].trim();
    if (actual !== type) problems.push(`/${file}: content-type ${actual || "missing"}, expected ${type}`);
    problems.push(...headerProblems(`/${file}`, res));
  }
  assert.deepEqual(problems, []);
});

test("links ending in .html still reach the page", async () => {
  const problems = [];
  for (const [file, path] of Object.entries(PAGES)) {
    if (file === "index.html") continue;
    const res = await get(`/${file}`, { redirect: "follow" });
    await res.arrayBuffer();
    if (res.status !== 200) problems.push(`/${file}: status ${res.status}`);
    else if (new URL(res.url).pathname !== path) problems.push(`/${file}: ended at ${res.url}`);
  }
  assert.deepEqual(problems, []);
});

test("http:// redirects permanently to https://", { skip: !CUSTOM_DOMAIN && "custom domain only" }, async () => {
  for (const host of [HOST, `www.${HOST}`]) {
    const res = await fetch(`http://${host}/`, { redirect: "manual", signal: AbortSignal.timeout(30_000) });
    await res.arrayBuffer();
    assert.ok([301, 308].includes(res.status), `http://${host}/ returned ${res.status}, expected 301 or 308`);
    const location = res.headers.get("location") || "";
    assert.ok(location.startsWith("https://"), `http://${host}/ redirects to "${location}", not https`);
  }
});

test("www address works", { skip: !CUSTOM_DOMAIN && "custom domain only" }, async () => {
  const res = await fetch(`https://www.${HOST}/`, { signal: AbortSignal.timeout(30_000) });
  await res.arrayBuffer();
  assert.equal(res.status, 200, `https://www.${HOST}/ returned ${res.status}`);
});

test("HTTPS certificate is valid and not about to expire", async () => {
  const cert = await new Promise((resolve, reject) => {
    const socket = connect({ host: HOST, port: 443, servername: HOST }, () => {
      const c = socket.getPeerCertificate();
      const authorized = socket.authorized;
      const error = socket.authorizationError;
      socket.end();
      resolve({ ...c, authorized, error });
    });
    socket.setTimeout(30_000, () => socket.destroy(new Error("TLS connection timed out")));
    socket.on("error", reject);
  });
  assert.ok(cert.authorized, `Certificate is not trusted: ${cert.error}`);
  const daysLeft = Math.floor((new Date(cert.valid_to) - Date.now()) / 86_400_000);
  assert.ok(daysLeft >= CERT_MIN_DAYS, `Certificate expires in ${daysLeft} days (${cert.valid_to})`);
});

test("Cloudflare adds no scripts the security policy would block", async () => {
  const problems = [];
  for (const path of Object.values(PAGES)) {
    const html = await (await get(path)).text();
    for (const [tag] of html.matchAll(/<script\b[^>]*>/gi)) {
      const src = tag.match(/\bsrc="([^"]*)"/i)?.[1];
      if (!src) problems.push(`${path}: inline script (turn off Rocket Loader / email obfuscation?)`);
      else if (/^(?:https?:)?\/\//i.test(src) || src.includes("/cdn-cgi/"))
        problems.push(`${path}: added script ${src}`);
    }
  }
  assert.deepEqual(problems, []);
});

test("live pages and files match this folder (latest version is deployed)", async () => {
  const stale = [];
  const all = { ...PAGES, ...Object.fromEntries(Object.keys(FILES).map((f) => [f, `/${f}`])) };
  for (const [file, path] of Object.entries(all)) {
    const body = Buffer.from(await (await get(path)).arrayBuffer());
    if (!body.equals(local(file))) stale.push(`${path} differs from ${file}`);
  }
  assert.deepEqual(stale, [], "Deploy the site, or commit and push local changes");
});
