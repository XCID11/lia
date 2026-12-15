// Optional browser regression. Run from the checkout with Playwright Core and Chrome installed.
// All requests, including dashboard resources and receipts, are intercepted locally.
const assert = require("node:assert/strict");
const path = require("node:path");
const { chromium } = require("playwright-core");

const ledger = {
  version: 1,
  limitations: "Always inspect source data.",
  summary: { contradicted: 1, unresolved: 1, supported: 1, not_assessed: 1, omitted: 1 },
  claims: [
    { line: 3, text: "<img src=x> first field", status: "contradicted", citations: ["E9", "Q1"],
      reasons: ["Expected value differs."], checks: [{ field: "user", actual: "anna" }] },
    { line: 5, text: "No other cases", status: "unresolved", citations: ["F1"], reasons: ["Missing logs"] },
    { line: 6, text: "Status ok", status: "supported", citations: ["E2"] },
    { line: 10, text: "Inference", status: "not_assessed" },
  ],
};

async function check(browser, width) {
  const page = await browser.newPage({ viewport: { width, height: 865 } });
  page.setDefaultTimeout(5000);
  const errors = [];
  let requests = 0;
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/*", route => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/case/reports") {
      const id = Number(url.searchParams.get("id"));
      return route.fulfill({ json: {
        id, title: "Test case", created_at: "2026-01-01", evidence_available: true, citations: [],
        markdown: "# Report\n\nfirst field [E9]\n\n- No other cases\n- Status ok\n\n| A | B |\n|---|---|\n|Inference|Log|",
        verification_scope: { cited_records: 1, originals_verified: 1, records_with_field_matches: 0,
          quote_warning: id === 1 ? { check_ids: [1, 3], additional_checks: 2,
            warning: "The selected fields remain unverified. <img src=x>" } : undefined,
          claims: id === 1 ? ledger.summary : undefined },
      } });
    }
    if (url.pathname === "/api/case/report-evidence") {
      if (++requests === 1) return route.fulfill({ status: 503, json: { error: "Offline" } });
      return route.fulfill({ json: { claim_ledger: ledger } });
    }
    if (url.pathname.startsWith("/api/")) return route.fulfill({ json: {} });
    const file = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    if (!/^[\w-]+\.(html|css|js)$/.test(file)) return route.abort();
    return route.fulfill({ path: path.resolve(__dirname, "../web", file) });
  });
  await page.goto("http://localhost:20937/#reports/1");
  const warning = page.locator(".quote-warning");
  await warning.waitFor({ state: "visible" });
  assert.match(await warning.textContent(), /Checks 1, 3 and 2 more\. The selected fields remain unverified/);
  assert.equal(await warning.locator("img").count(), 0);
  await page.locator(".claim-review summary").click();
  await page.locator(".claim-review button", { hasText: "Retry" }).click();
  await page.locator(".claim-links").first().waitFor();
  assert.equal(await page.locator(".claim-links").count(), 4);
  assert.equal(await page.locator(".claim-list img").count(), 0);
  await page.locator(".claim-list summary").first().click();
  assert.match(await page.locator(".claim-list pre").first().textContent(), /anna/);
  for (const claim of ledger.claims) {
    await page.locator(".claim-body select").selectOption(claim.status);
    assert.equal(await page.locator(".claim-links").count(), 1);
    await page.getByRole("button", { name: "Line " + claim.line, exact: true }).click();
    assert.equal(await page.evaluate(() => document.activeElement.dataset.reportLine), String(claim.line));
  }
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.goto("http://localhost:20937/#reports/2");
  await page.locator(".claim-review").waitFor({ state: "detached" });
  assert.equal(await warning.count(), 0);
  assert.deepEqual(errors, []);
  console.log("Claim review passed at width", width);
  await page.close();
}

(async () => {
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  try {
    for (const width of [380, 1312]) await check(browser, width);
  } finally {
    await browser.close();
  }
})();
