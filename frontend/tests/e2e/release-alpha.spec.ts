import { test, expect } from "@playwright/test";
import { readFileSync } from "node:fs";

const setupToken = process.env.PLAYWRIGHT_SETUP_TOKEN ||
  readFileSync("../.env", "utf8").match(/^KITPRO_SETUP_TOKEN=(.+)$/m)?.[1];

test("alpha.2 candidate first run, populated directory, local import, and first-person draft", async ({ page }) => {
  if (!setupToken) throw new Error("Synthetic setup token required");
  const health = await page.request.get("/api/v1/health");
  expect(health.ok()).toBeTruthy();
  const setup = await page.request.post("/api/v1/auth/setup", { data: {
    username: "alpha-test", password: "SyntheticBrowserPass123!", setup_token: setupToken,
  }});
  expect(setup.ok()).toBeTruthy();
  const csrf = (await setup.json()).csrf;
  const headers = { "X-CSRF-Token": csrf };
  const initial = await page.request.get("/api/v1/brokers");
  expect(initial.ok()).toBeTruthy();
  const initialBrokers = await initial.json() as {id:string}[];
  expect(initialBrokers.length).toBe(316);
  const profile = await page.request.post("/api/v1/profiles", { headers, data: {
    name: "Example Person", email: "person@example.com", place: "california",
  }});
  expect(profile.ok()).toBeTruthy();
  const agent = await page.request.post("/api/v1/profiles", { headers, data: {
    name: "Other Person", email: "other@example.com", place: "california",
    represented: true, authorized: true,
  }});
  expect(agent.status()).toBe(422);
  const candidate = JSON.parse(readFileSync("../examples/registry-synthetic.json", "utf8"));
  const preview = await page.request.post("/api/v1/registry/preview", { headers, data: candidate });
  expect(preview.ok()).toBeTruthy();
  const staged = await preview.json();
  expect(staged.counts.new).toBe(1);
  const apply = await page.request.post(`/api/v1/registry/imports/${staged.import_id}/apply`, {
    headers, data: { digest: staged.digest, accept_duplicates: false },
  });
  expect(apply.ok()).toBeTruthy();
  const listed = await page.request.get("/api/v1/brokers");
  expect((await listed.json()).map((item: {id:string}) => item.id)).toContain("example-directory-one");
  const draft = await page.request.post("/api/v1/requests", { headers, data: {
    profile_id: (await profile.json()).id, broker_id: "example-directory-one",
  }});
  expect(draft.ok()).toBeTruthy();
  const body = (await draft.json()).body as string;
  expect(body).toContain("my own personal information");
  expect(body).not.toContain("California's");
  await page.goto("/");
  await expect(page.getByRole("heading", {name:"Dashboard"})).toBeVisible();
  await page.getByText("Before you begin: Responsible use").waitFor();
  await page.getByRole("checkbox").first().check();
  await page.getByRole("button", {name:/Acknowledge & continue/i}).click();
  await page.getByText("Before you begin: Responsible use").waitFor({state:"hidden"});
  await page.getByRole("navigation", {name:"Primary navigation"})
    .getByRole("button", {name:"Broker Directory"}).click();
  await expect(page.getByText("316", {exact: true}).first()).toBeVisible();
  await page.getByRole("checkbox", {name:"Hide brokers with existing request"}).uncheck();
  await expect(page.getByText("Example Directory One").first()).toBeVisible();
  await expect(page.getByRole("button", {name:"Enable automatic checks"})).toBeDisabled();
});
