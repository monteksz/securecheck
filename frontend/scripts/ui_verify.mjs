#!/usr/bin/env node
// Browser verification for a running SecureCheck deployment (Playwright, headless chromium).
//
// Usage:
//   node frontend/scripts/ui_verify.mjs --base-url http://127.0.0.1:8080 \
//        --email admin@example.com --password '…' [--out ../docs/screenshots]
//
// It signs in, walks every page, asserts rendered API data (not just markup), writes one screenshot
// per page and a JSON summary (artifacts/ui/verify-<timestamp>.json). Exit code 1 on any failure.
import { chromium } from "playwright";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");

function arg(name, fallback = "") {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

const BASE = arg("base-url", "http://127.0.0.1:8080").replace(/\/$/, "");
const EMAIL = arg("email", "admin@example.com");
const PASSWORD = arg("password", "");
const OUT = path.resolve(repoRoot, arg("out", "docs/screenshots"));
const ARTIFACTS = path.join(repoRoot, "artifacts", "ui");
if (!PASSWORD) {
  console.error("--password is required");
  process.exit(2);
}
fs.mkdirSync(OUT, { recursive: true });
fs.mkdirSync(ARTIFACTS, { recursive: true });

const checks = [];
const consoleErrors = [];
const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);

function record(name, ok, detail = "") {
  checks.push({ name, ok, detail });
  console.log(`[${ok ? "PASS" : "FAIL"}] ${name}${detail ? ` — ${detail}` : ""}`);
}

async function step(name, fn) {
  try {
    const detail = await fn();
    record(name, true, detail ?? "");
  } catch (err) {
    record(name, false, String(err.message ?? err).split("\n")[0]);
  }
}

const browser = await chromium.launch({ headless: true });
const context = await browser.newContext({
  viewport: { width: 1440, height: 900 },
  colorScheme: "dark",
  deviceScaleFactor: 1,
});
await context.addInitScript(() => {
  try {
    localStorage.setItem("sc-theme", "dark");
  } catch {
    /* ignore */
  }
  // Full-page screenshots: unstick the header so it does not overlay mid-page content when the page is
  // captured beyond the viewport (the fixed sidebar stays at the top-left of the capture).
  const css = "header.sticky{position:static !important}";
  const apply = () => {
    const style = document.createElement("style");
    style.textContent = css;
    document.head.appendChild(style);
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", apply);
  else apply();
});
const page = await context.newPage();
page.setDefaultTimeout(20000);
const ignoredConsoleErrors = [];
page.on("console", (msg) => {
  if (msg.type() !== "error") return;
  const text = msg.text().slice(0, 300);
  // the only expected console error: /auth/me returns 401 on the login page when signed out
  if (/401 \(Unauthorized\)/.test(text)) ignoredConsoleErrors.push(text);
  else consoleErrors.push(text);
});
page.on("pageerror", (err) => consoleErrors.push(`pageerror: ${String(err).slice(0, 300)}`));

async function shot(name) {
  // stop focus rings / carets from ending up in documentation screenshots
  await page.evaluate(() => {
    const el = document.activeElement;
    if (el && typeof el.blur === "function") el.blur();
  });
  const file = path.join(OUT, name);
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForTimeout(250);
  await page.screenshot({ path: file, fullPage: true });
  return file;
}

const textCount = async (selector) => (await page.locator(selector).count());

// --------------------------------------------------------------------------- login
await step("login.page_renders", async () => {
  await page.goto(`${BASE}/login`, { waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Sign in" }).waitFor();
  await shot("login.png");
  return "login form visible";
});

await step("login.submit", async () => {
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("navigation", { name: "Main navigation" }).waitFor();
  await page.waitForLoadState("networkidle");
  return `signed in; url=${new URL(page.url()).pathname}`;
});

// --------------------------------------------------------------------------- overview
await step("overview.kpis_and_latest_assessment", async () => {
  await page.goto(`${BASE}/`, { waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Overview", exact: true }).waitFor();
  await page.waitForLoadState("networkidle");
  const kpis = await page.locator("div", { hasText: /^Total servers$/ }).count();
  assert.ok(kpis > 0, "Total servers KPI missing");
  const body = await page.locator("main").innerText();
  assert.match(body, /total servers\s*\n?\s*\d+/i, "server count not rendered");
  assert.match(body, /open findings\s*\n?\s*\d+/i, "open findings count not rendered");
  assert.ok(/Assessment|No completed audit yet/.test(body), "assessment section missing");
  assert.ok(/Findings by severity/.test(body), "severity chart card missing");
  assert.ok(/Recent audit activity/.test(body), "recent audits card missing");
  const rows = await textCount("main table tbody tr");
  assert.ok(rows >= 1, "recent audit table has no rows");
  await shot("dashboard.png");
  return `${rows} recent audit row(s); KPI text present`;
});

// --------------------------------------------------------------------------- servers
await step("servers.list_and_search", async () => {
  await page.goto(`${BASE}/servers`, { waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Servers", exact: true }).waitFor();
  await page.waitForLoadState("networkidle");
  const rows = await textCount("main table tbody tr");
  assert.ok(rows >= 2, `expected at least 2 registered servers, saw ${rows}`);
  const body = await page.locator("main").innerText();
  assert.ok(/ssh-target/.test(body), "ssh testbed target not listed");
  await page.getByLabel("Search servers").fill("ssh");
  await page.waitForTimeout(700);
  const filtered = await textCount("main table tbody tr");
  assert.ok(filtered >= 1 && filtered <= rows, `search did not filter (rows=${filtered})`);
  await page.getByLabel("Search servers").fill("");
  await page.waitForTimeout(600);
  await shot("servers.png");
  return `${rows} servers listed, search filtered to ${filtered}`;
});

// --------------------------------------------------------------------------- server detail (remote)
let sshServerUrl = "";
await step("server_detail.host_key_and_audit_history", async () => {
  await page.goto(`${BASE}/servers`, { waitUntil: "domcontentloaded" });
  await page.waitForLoadState("networkidle");
  const link = page.locator("main table tbody tr", { hasText: "ssh-target" }).getByRole("link").first();
  await link.click();
  await page.waitForURL(/\/servers\/[0-9a-f-]+$/);
  sshServerUrl = page.url();
  await page.getByRole("heading", { name: "SSH host key" }).waitFor();
  const body = await page.locator("main").innerText();
  assert.match(body, /SHA256:[A-Za-z0-9+/=]{20,}/, "pinned fingerprint not displayed");
  assert.ok(/Server information/.test(body), "server information card missing");
  assert.ok(/Scan scope/.test(body), "scan scope missing");
  assert.ok(/Run an audit/.test(body), "run-audit card missing");
  assert.ok(/Recent audits/.test(body), "recent audits card missing");
  const historyCard = page.locator("div").filter({ hasText: "Recent audits" }).filter({ has: page.locator("table tbody tr") }).last();
  const historyRows = await historyCard.locator("table tbody tr").count();
  assert.ok(historyRows >= 1, "no recent audits listed for the SSH server");
  await page.evaluate(() => window.scrollTo(0, 0));
  await shot("server-detail.png");
  // start a fresh audit from the UI so the audit page always has a completed run and a comparison baseline
  await page.getByRole("button", { name: "Start audit" }).click();
  await page.waitForURL(/\/audits\/[0-9a-f-]+$/);
  return `${historyRows} audit(s) in history; fingerprint visible; started a new audit`;
});

// --------------------------------------------------------------------------- audit detail
await step("audit_detail.results_evidence_compare", async () => {
  assert.ok(sshServerUrl, "server detail URL not captured");
  // the audit started from the server page polls until the worker completes it
  await page.getByRole("heading", { name: "Rule results" }).waitFor({ timeout: 60000 });
  await page.locator("main table tbody tr").first().waitFor();
  await page.waitForLoadState("networkidle");
  const body = await page.locator("main").innerText();
  assert.match(body, /coverage/i, "coverage not shown");
  assert.ok(/How the score is calculated/.test(body), "score explanation missing");
  assert.ok(/A high score does not mean the server is secure/.test(body), "limitation warning missing");
  assert.ok(/Remote host over SSH|remote/i.test(body), "scope badge missing");
  const rows = await textCount("main table tbody tr");
  assert.ok(rows >= 10, `expected rule result rows, saw ${rows}`);
  const failRow = page.locator("main table tbody tr", { hasText: "FAIL" }).first();
  await failRow.click();
  await page.getByText("Evidence", { exact: true }).first().waitFor();
  const expanded = await page.locator("main").innerText();
  assert.ok(/permitrootlogin/i.test(expanded), "expanded evidence does not show the sshd evidence excerpt");
  await shot("security-audit.png");
  assert.ok(/Compare with another audit/.test(expanded), "compare card missing");
  const options = await page.locator("select[aria-label='Select audit to compare with'] option").count();
  assert.ok(options >= 2, `expected another completed audit of this server to compare with (options=${options})`);
  return `${rows} result rows; evidence expands with sshd excerpt; compare options=${options}`;
});

// --------------------------------------------------------------------------- findings
await step("findings.list_filter_and_detail", async () => {
  await page.goto(`${BASE}/findings`, { waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Findings", exact: true }).waitFor();
  await page.waitForLoadState("networkidle");
  const rows = await textCount("main table tbody tr");
  assert.ok(rows >= 1, "no findings listed");
  await page.getByLabel("Filter by severity").selectOption("high");
  await page.waitForTimeout(700);
  const highRows = await textCount("main table tbody tr");
  assert.ok(highRows >= 1, "expected high severity findings");
  const body = await page.locator("main").innerText();
  assert.ok(/high/i.test(body), "severity filter not reflected");
  await shot("findings.png");
  await page.locator("main table tbody tr").first().click();
  await page.waitForURL(/\/findings\/[0-9a-f-]+$/);
  await page.getByText("Recommendation (manual action)").waitFor();
  await page.getByText("Evidence", { exact: true }).first().waitFor();
  const detail = await page.locator("main").innerText();
  assert.match(detail, /first seen/i, "first seen missing");
  assert.match(detail, /last seen/i, "last seen missing");
  assert.match(detail, /times seen/i, "times seen missing");
  await shot("finding-detail.png");
  return `${rows} open findings; severity filter -> ${highRows} high; detail shows lifecycle + evidence`;
});

// --------------------------------------------------------------------------- reports
await step("reports.history", async () => {
  await page.goto(`${BASE}/reports`, { waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Reports", exact: true }).waitFor();
  await page.waitForLoadState("networkidle");
  const body = await page.locator("main").innerText();
  assert.ok(/Generate a report/.test(body) && /Audit comparison/.test(body), "report tools missing");
  const rows = await textCount("main table tbody tr");
  assert.ok(rows >= 1, "report history empty");
  assert.ok(/Report history/.test(body), "history card missing");
  await shot("reports.png");
  return `${rows} stored report(s) listed`;
});

// --------------------------------------------------------------------------- rules
await step("rules.catalogue_readonly", async () => {
  await page.goto(`${BASE}/rules`, { waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Security Rules" }).waitFor();
  await page.waitForLoadState("networkidle");
  const rows = await textCount("main table tbody tr");
  assert.equal(rows, 27, `expected 27 rules, saw ${rows}`);
  await page.locator("main table tbody tr", { hasText: "SSH-001" }).first().click();
  await page.getByText("Expected state").first().waitFor();
  const body = await page.locator("main").innerText();
  assert.ok(/PermitRootLogin no/.test(body), "expected state not displayed");
  assert.ok(/ssh_root_login/.test(body), "handler not displayed");
  assert.ok(/read-only here/.test(body), "read-only note missing");
  await shot("security-rules.png");
  return "27 rules; row expands with handler/expected/recommendation";
});

// --------------------------------------------------------------------------- docs
await step("docs.center_and_article", async () => {
  await page.goto(`${BASE}/docs`, { waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Documentation", exact: true }).waitFor();
  const body = await page.locator("main").innerText();
  for (const cat of ["Getting Started", "Concepts", "Scanning", "Operations", "Reference"]) {
    assert.ok(body.includes(cat), `docs category ${cat} missing`);
  }
  await page.getByLabel("Search documentation").fill("host key");
  await page.waitForTimeout(400);
  const results = await page.locator("main ul li").count();
  assert.ok(results >= 1, "docs search returned nothing for 'host key'");
  await page.getByLabel("Search documentation").fill("");
  await shot("documentation.png");
  await page.getByRole("link", { name: /Security Score/ }).first().click();
  await page.waitForURL(/\/docs\/concepts\/security-score$/);
  await page.getByRole("heading", { level: 1, name: "Security Score" }).waitFor();
  const article = await page.locator("main").innerText();
  assert.ok(/on this page/i.test(article), "article TOC missing");
  assert.ok(/coverage\s*=\s*100/.test(article.replace(/\s+/g, " ")), "formula not rendered");
  assert.ok(/UNKNOWN` and `ERROR` never count as passing/.test(article) || /never count as passing/.test(article), "score docs text missing");
  await shot("documentation-score.png");
  return "5 categories, search works, article renders TOC + formula";
});

// --------------------------------------------------------------------------- settings
await step("settings.account_and_deployment", async () => {
  await page.goto(`${BASE}/settings`, { waitUntil: "domcontentloaded" });
  await page.getByRole("heading", { name: "Settings", exact: true }).waitFor();
  await page.waitForLoadState("networkidle");
  const body = await page.locator("main").innerText();
  assert.ok(body.includes(EMAIL), "signed-in email missing");
  assert.ok(/deployment configuration/i.test(body), "deployment card missing");
  assert.ok(/score weights/i.test(body), "score weights missing");
  assert.ok(/scanner version/i.test(body), "scanner version missing");
  assert.ok(/users/i.test(body) && /security audit log/i.test(body), "admin sections missing for admin user");
  await shot("settings.png");
  return "account, deployment config, users and audit log rendered";
});

// --------------------------------------------------------------------------- mobile
await step("mobile.navigation_and_findings", async () => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${BASE}/findings`, { waitUntil: "domcontentloaded" });
  await page.waitForLoadState("networkidle");
  await page.getByRole("button", { name: "Open navigation" }).click();
  const drawer = page.locator("aside", { hasText: "Security Audits" }).last();
  await drawer.waitFor();
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(OUT, "mobile-nav.png"), fullPage: false });
  await page.getByRole("button", { name: "Close navigation" }).click();
  const rows = await textCount("main table tbody tr");
  assert.ok(rows >= 1, "mobile findings table empty");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert.ok(overflow <= 2, `horizontal page overflow on mobile: ${overflow}px`);
  await page.screenshot({ path: path.join(OUT, "mobile-findings.png"), fullPage: false });
  await page.setViewportSize({ width: 1440, height: 900 });
  return `drawer opens; ${rows} rows; no page-level horizontal overflow`;
});

await browser.close();

const failed = checks.filter((c) => !c.ok);
const summary = {
  base_url: BASE,
  finished_at: new Date().toISOString(),
  counts: { passed: checks.length - failed.length, failed: failed.length },
  checks,
  console_errors: consoleErrors,
  ignored_console_errors: ignoredConsoleErrors,
  screenshots_dir: OUT,
};
const outFile = path.join(ARTIFACTS, `verify-${stamp}.json`);
fs.writeFileSync(outFile, JSON.stringify(summary, null, 2));
console.log(`\nSUMMARY: ${summary.counts.passed} passed, ${summary.counts.failed} failed, console errors: ${consoleErrors.length}`);
console.log(`summary: ${outFile}`);
if (consoleErrors.length) console.log("console errors:\n - " + consoleErrors.slice(0, 8).join("\n - "));
process.exit(failed.length ? 1 : 0);
