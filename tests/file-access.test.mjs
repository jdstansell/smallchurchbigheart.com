// File access test: checks which files in this folder the Bridgeport UMC website will serve,
// and that every page can reach what it links to.
//  - Private files (git, config, docs, scripts, tests) must be kept off the site by .assetsignore.
//  - Every local file the pages link to must exist (exact spelling and case) and must NOT be ignored.
//  - Every file that will be published must be a normal website file type.
//  - The security policy in _headers must allow the outside services the pages use
//    (Google Fonts, the church calendar frames) and nothing inline that it would block.
//
// Run from the site folder:  node --test tests/file-access.test.mjs
// No packages needed (uses Node's built-in test runner).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, existsSync, statSync } from "node:fs";
import { join, dirname, extname } from "node:path";
import { fileURLToPath } from "node:url";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");

// The pages in the site menu. Every page links to every other one.
// (activites.html is the file's real spelling; the menu links use it.)
const SITE_PAGES = [
  "index.html",
  "activites.html",
  "missions.html",
  "prayers.html",
  "contacts.html",
];

// Files that must never be reachable on the website.
const MUST_BE_PRIVATE = [
  ".git",
  ".gitignore",
  ".assetsignore",
  ".wrangler",
  "wrangler.jsonc",
  "node_modules",
  "README.md",
  "tests",
];

// Files the site cannot work without.
const MUST_BE_PUBLIC = [
  ...SITE_PAGES,
  "styles.css",
  "nav.js",
  "favicon.ico",
  "newsletter.pdf",
];

// File types a published file may have. Anything else that isn't ignored is a leak.
const PUBLIC_TYPES = new Set([
  ".html", ".css", ".js", ".txt", ".xml", ".ico", ".webmanifest", ".pdf",
  ".jpg", ".jpeg", ".png", ".webp", ".avif", ".svg", ".gif", ".woff2",
]);
// Cloudflare reads these itself; they are never served as files.
const CLOUDFLARE_CONFIG = new Set(["_headers", "_redirects"]);
// Cloudflare will not serve a single file larger than 25 MiB.
const MAX_FILE_BYTES = 25 * 1024 * 1024;

// --- .assetsignore (gitignore syntax, the subset this folder uses) ---------

function globToRegExp(glob) {
  const body = glob
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "\u0000")
    .replace(/\*/g, "[^/]*")
    .replace(/\?/g, "[^/]")
    .replace(/\u0000/g, ".*");
  return new RegExp(`^${body}$`);
}

function loadIgnoreRules() {
  const file = join(SITE, ".assetsignore");
  if (!existsSync(file)) return [];
  return readFileSync(file, "utf8")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => {
      const negate = line.startsWith("!");
      let pattern = negate ? line.slice(1) : line;
      const anchored = pattern.startsWith("/") || pattern.replace(/\/$/, "").includes("/");
      pattern = pattern.replace(/^\//, "").replace(/\/$/, "");
      return { negate, anchored, re: globToRegExp(pattern) };
    });
}

const RULES = loadIgnoreRules();

// A path is ignored if it, or any folder above it, matches the last applicable rule.
function isIgnored(relPath) {
  const parts = relPath.split("/");
  for (let i = 1; i <= parts.length; i++) {
    const prefix = parts.slice(0, i).join("/");
    const name = parts[i - 1];
    let ignored = false;
    for (const rule of RULES) {
      const hit = rule.anchored ? rule.re.test(prefix) : rule.re.test(name);
      if (hit) ignored = !rule.negate;
    }
    if (ignored) return true;
  }
  return false;
}

function listFiles(dir = SITE, rel = "") {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const relPath = rel ? `${rel}/${entry.name}` : entry.name;
    if (isIgnored(relPath)) continue; // nothing under an ignored folder is served
    if (entry.isDirectory()) out.push(...listFiles(join(dir, entry.name), relPath));
    else out.push(relPath);
  }
  return out;
}

// Windows ignores letter case but the website does not, so compare against real names.
const MAIN_FOLDER = new Set(readdirSync(SITE));

const read = (file) => readFileSync(join(SITE, file), "utf8");
const decode = (s) => s.replace(/&amp;/g, "&");

// Local files referenced by href/src in HTML and url() in CSS.
function localReferences() {
  const refs = [];
  const sources = readdirSync(SITE).filter((f) => /\.(html|css)$/.test(f) && !isIgnored(f));
  for (const file of sources) {
    const text = read(file);
    const found = [
      ...text.matchAll(/\b(?:href|src)\s*=\s*"([^"]*)"/g),
      ...text.matchAll(/url\(\s*["']?([^"')]+)["']?\s*\)/g),
    ].map((m) => m[1]);
    for (const raw of found) {
      if (/^(?:[a-z][a-z0-9+.-]*:|\/\/|#)/i.test(raw) || raw === "") continue; // external, data:, tel:, anchors
      const target = decodeURIComponent(raw.split(/[?#]/)[0]).replace(/^\//, "");
      if (target) refs.push({ from: file, target });
    }
  }
  return refs;
}

// The Content-Security-Policy from _headers, as { directive: [sources] }.
function contentSecurityPolicy() {
  const line = read("_headers").match(/^\s*Content-Security-Policy:\s*(.+)$/m);
  if (!line) return null;
  const policy = {};
  for (const part of line[1].split(";")) {
    const [name, ...sources] = part.trim().split(/\s+/);
    if (name) policy[name] = sources;
  }
  return policy;
}

// True if a CSP source list lets the page load this URL.
function cspAllows(sources = [], url) {
  const { protocol, host } = new URL(url);
  return sources.some((src) => {
    if (src === "*") return true;
    if (src === protocol) return true; // e.g. "https:"
    const m = src.match(/^(?:([a-z]+:)\/\/)?(\*\.)?([^/]+)/i);
    if (!m || src.startsWith("'")) return false;
    if (m[1] && m[1] !== protocol) return false;
    return m[2] ? host.endsWith(`.${m[3]}`) : host === m[3];
  });
}

// External URLs a page loads into a given tag, e.g. iframe src or stylesheet href.
function externalLoads(tagPattern, attr) {
  const out = [];
  for (const page of SITE_PAGES) {
    for (const [tag] of read(page).matchAll(tagPattern)) {
      const url = tag.match(new RegExp(`\\b${attr}\\s*=\\s*"([^"]*)"`))?.[1];
      if (url && /^https?:\/\//i.test(url)) out.push({ page, url: decode(url) });
    }
  }
  return out;
}

// --- tests -----------------------------------------------------------------

test(".assetsignore exists", () => {
  assert.ok(
    existsSync(join(SITE, ".assetsignore")),
    "Create .assetsignore so git, config and test files are not published",
  );
});

test("private files are blocked from the website", () => {
  const leaked = MUST_BE_PRIVATE.filter((name) => !isIgnored(name));
  assert.deepEqual(leaked, [], `Add these to .assetsignore: ${leaked.join(", ")}`);
});

test("files inside private folders are blocked too", () => {
  for (const folder of ["tests", "node_modules", ".wrangler"]) {
    if (!existsSync(join(SITE, folder))) continue;
    for (const name of readdirSync(join(SITE, folder))) {
      assert.ok(isIgnored(`${folder}/${name}`), `${folder}/${name} would be published`);
    }
  }
});

test("required site files exist and are public", () => {
  for (const name of MUST_BE_PUBLIC) {
    assert.ok(MAIN_FOLDER.has(name), `${name} is missing (check spelling and capital letters)`);
    assert.ok(statSync(join(SITE, name)).size > 0, `${name} is empty`);
    assert.ok(!isIgnored(name), `${name} is blocked by .assetsignore`);
  }
});

test("every published file is a normal website file type", () => {
  const unexpected = listFiles().filter(
    (f) => !CLOUDFLARE_CONFIG.has(f) && !PUBLIC_TYPES.has(extname(f).toLowerCase()),
  );
  assert.deepEqual(
    unexpected,
    [],
    `These would be published. Add them to .assetsignore or remove them: ${unexpected.join(", ")}`,
  );
});

test("published files sit in the main folder (no subfolders)", () => {
  const nested = listFiles().filter((f) => f.includes("/"));
  assert.deepEqual(nested, [], `Move these into the main folder or ignore them: ${nested.join(", ")}`);
});

test("every published file is small enough to serve", () => {
  const tooBig = listFiles().filter((f) => statSync(join(SITE, f)).size > MAX_FILE_BYTES);
  assert.deepEqual(tooBig, [], `Over 25 MiB, Cloudflare will not serve: ${tooBig.join(", ")}`);
});

test("every local link and asset points to a published file", () => {
  const broken = [];
  for (const { from, target } of localReferences()) {
    if (!existsSync(join(SITE, target))) broken.push(`${from} -> ${target} (missing)`);
    else if (!target.includes("/") && !MAIN_FOLDER.has(target))
      broken.push(`${from} -> ${target} (wrong capital letters)`);
    else if (isIgnored(target)) broken.push(`${from} -> ${target} (blocked by .assetsignore)`);
  }
  assert.deepEqual([...new Set(broken)], []);
});

test("every page links to every page in the menu, plus styles.css and nav.js", () => {
  const missing = [];
  for (const page of SITE_PAGES) {
    const targets = new Set(localReferences().filter((r) => r.from === page).map((r) => r.target));
    for (const needed of [...SITE_PAGES, "styles.css", "nav.js"]) {
      if (!targets.has(needed)) missing.push(`${page} does not link to ${needed}`);
    }
  }
  assert.deepEqual(missing, []);
});

test("_headers sets a security policy for every path", () => {
  assert.ok(MAIN_FOLDER.has("_headers"), "_headers is missing");
  assert.match(read("_headers"), /^\/\*\s*$/m, "_headers has no /* section");
  assert.ok(contentSecurityPolicy(), "_headers has no Content-Security-Policy");
});

test("security policy allows the calendar frames", () => {
  const csp = contentSecurityPolicy();
  const blocked = externalLoads(/<iframe\b[^>]*>/gi, "src")
    .filter(({ url }) => !cspAllows(csp["frame-src"], url))
    .map(({ page, url }) => `${page}: ${new URL(url).host} (add to frame-src)`);
  assert.deepEqual(blocked, []);
});

test("security policy allows the outside stylesheets and fonts", () => {
  const csp = contentSecurityPolicy();
  const sheets = externalLoads(/<link\b[^>]*\brel="stylesheet"[^>]*>|<link\b[^>]*\bhref="https:\/\/fonts\.googleapis\.com\/css[^>]*>/gi, "href");
  const blocked = sheets
    .filter(({ url }) => !cspAllows(csp["style-src"], url))
    .map(({ page, url }) => `${page}: ${new URL(url).host} (add to style-src)`);
  if (sheets.some(({ url }) => new URL(url).host === "fonts.googleapis.com")) {
    if (!cspAllows(csp["font-src"], "https://fonts.gstatic.com/s/font.woff2"))
      blocked.push("Google Fonts files: fonts.gstatic.com (add to font-src)");
  }
  assert.deepEqual([...new Set(blocked)], []);
});

test("pages use no inline scripts or styles the security policy would block", () => {
  const csp = contentSecurityPolicy();
  const inlineScripts = !(csp["script-src"] || []).includes("'unsafe-inline'");
  const inlineStyles = !(csp["style-src"] || []).includes("'unsafe-inline'");
  const problems = [];
  for (const page of SITE_PAGES) {
    const html = read(page);
    if (inlineScripts) {
      if (/<script\b(?![^>]*\bsrc=)[^>]*>/i.test(html)) problems.push(`${page}: inline <script>`);
      if (/\son[a-z]+\s*=\s*"/i.test(html)) problems.push(`${page}: onclick-style attribute`);
      for (const [, src] of html.matchAll(/<script\b[^>]*\bsrc="([^"]*)"/gi)) {
        if (/^https?:|^\/\//i.test(src)) problems.push(`${page}: outside script ${src}`);
      }
    }
    if (inlineStyles) {
      if (/<style\b/i.test(html)) problems.push(`${page}: <style> block (move it to styles.css)`);
      if (/\sstyle\s*=\s*"/i.test(html)) problems.push(`${page}: style="" attribute (move it to styles.css)`);
    }
  }
  assert.deepEqual(problems, []);
});
