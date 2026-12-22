import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const venv = process.platform === "win32" ? ".venv/Scripts/python.exe" : ".venv/bin/python";
const python = process.env.PYTHON ?? (existsSync(venv) ? venv : "python");
let folder, full, empty;

function report(root, name) {
  const file = join(folder, name);
  execFileSync(python, ["-m", "permreach", "scan", "--root", root, "--platform", "posix", "--format", "html", "-o", file]);
  return pathToFileURL(file).href;
}

test.beforeAll(() => {
  folder = mkdtempSync(join(tmpdir(), "permreach-"));
  execFileSync(python, ["examples/make_demo.py", join(folder, "demo")]);
  mkdirSync(join(folder, "none", "home"), { recursive: true });
  full = report(join(folder, "demo"), "full.html");
  empty = report(join(folder, "none"), "empty.html");
});
test.afterAll(() => rmSync(folder, { recursive: true, force: true }));

test("shows reach and findings, with no script, request or console message", async ({ page }) => {
  const requests = [];
  const messages = [];
  page.on("request", (r) => requests.push(r.url()));
  page.on("console", (m) => messages.push(m.text()));
  await page.goto(full);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Auto mode asks you about 0 of 16 sample calls");
  await expect(page.getByText(/more are decided by a classifier, a model that runs or blocks them/)).toBeVisible();
  await expect(page.getByText("classifier decides: no prompt; a model runs or blocks the call.")).toBeVisible();
  const row = page.getByRole("row", { name: /git reset --hard/ });
  await expect(row.getByRole("cell").first()).toHaveText("runs");
  await expect(page.getByRole("heading", { name: "Arbitrary execution: Bash(git:*)" })).toBeVisible();
  // The style sheet passed its own content security policy.
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(236, 238, 232)");
  expect(requests).toEqual([full]);
  expect(messages).toEqual([]);
});

test("details open from the keyboard", async ({ page }) => {
  await page.goto(full);
  const summary = page.locator("summary", { hasText: "Permission rules" });
  await summary.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("region", { name: "Rules", exact: true })).toBeVisible();
  await expect(summary).toHaveCSS("outline-style", "solid");
});

test("says so when nothing was found", async ({ page }) => {
  await page.goto(empty);
  await expect(page.getByText("No risky call found.")).toBeVisible();
  await page.locator("summary", { hasText: "MCP servers (0)" }).click();
  await expect(page.getByText("No MCP server is configured.")).toBeVisible();
});

for (const width of [1280, 960, 390]) {
  test(`has no accessibility violation or sideways scroll at ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    for (const url of [full, empty]) {
      await page.goto(url);
      for (const summary of await page.locator("summary").all()) await summary.click();
      const { violations } = await new AxeBuilder({ page }).analyze();
      expect(violations.map((v) => `${v.id}: ${v.nodes[0].html}`)).toEqual([]);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      expect(overflow).toBeLessThanOrEqual(0);
    }
  });
}

test("captures the documentation images @screenshots", async ({ page }) => {
  const shot = (name) => page.screenshot({ path: `docs/screenshots/${name}.png` });
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto(full);
  await shot("reach");
  await page.getByRole("heading", { name: "Findings", exact: true }).evaluate((e) => e.scrollIntoView());
  await page.locator("summary", { hasText: "sample calls" }).first().click();
  await shot("findings");
  await page.getByRole("heading", { name: /Deny rule that can be sidestepped/ }).evaluate((e) => e.scrollIntoView());
  await shot("deny-gap");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(full);
  await shot("mobile");
});
