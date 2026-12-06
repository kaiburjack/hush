import { BRANDED, OPEN, createSecret, expect, test } from "./fixtures";

test.describe("branding and read-only reader (split read/write deployment)", () => {
  test("theme: name, logo, colours, custom CSS, footer, dark mode", async ({ page, request }) => {
    // Title is rendered server-side, before any JavaScript runs.
    const html = await (await request.get(BRANDED + "/")).text();
    expect(html).toContain("<title>Acme Vault</title>");
    expect(html).toMatch(/href="\/branding\/custom\.css(\?v=[\w-]+)?"/); // cache-busted by content hash

    await page.goto(BRANDED + "/");
    await expect(page).toHaveTitle("Acme Vault");
    const brand = page.locator(".brand");
    await expect(brand.getByText("Acme Vault")).toBeVisible();
    const logo = brand.locator("img");
    await expect(logo).toHaveAttribute("src", /^\/branding\/logo\.svg(\?v=[\w-]+)?$/); // cache-busted by content hash
    expect(await logo.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth > 0)).toBe(true);
    await expect(page.getByText("Questions? Ask #security")).toBeVisible();

    const css = await page.evaluate(() => ({
      primary: getComputedStyle(document.documentElement).getPropertyValue("--primary").trim(),
      accent: getComputedStyle(document.documentElement).getPropertyValue("--accent").trim(),
      theme: document.documentElement.dataset.theme,
      spacing: getComputedStyle(document.querySelector(".brand-name")!).letterSpacing,
    }));
    expect(css.primary.toLowerCase()).toBe("#c2410c");
    expect(css.accent.toLowerCase()).toBe("#0f766e");
    expect(css.theme).toBe("dark");
    expect(css.spacing).toBe("3px"); // from custom.css
  });

  test("read-only: no create UI, API refuses writes", async ({ page, request }) => {
    await page.goto(BRANDED + "/");
    await expect(page.getByText("This server is read-only")).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Share" })).toHaveCount(0);
    await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Request" })).toHaveCount(0);
    await expect(page.getByLabel("Secret", { exact: true })).toHaveCount(0);

    const r = await request.post(`${BRANDED}/api/secrets`, {
      headers: { "X-Hush-Client": "1" },
      data: { ciphertext: "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", expiresIn: 3600, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 },
    });
    expect(r.status()).toBe(403);
    expect((await r.json()).code).toBe("read_only");
  });

  test("a secret written on the writer instance opens on the read-only reader", async ({ page }) => {
    const s = await createSecret(page, OPEN, { text: "written on A, read on B" });
    await page.goto(s.link.replace(OPEN, BRANDED));
    await page.getByRole("button", { name: "Reveal secret" }).click();
    await expect(page.getByLabel("Secret content")).toHaveText("written on A, read on B");
    // ...and it's burned for both.
    await page.goto("about:blank");
    await page.goto(s.link);
    await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
  });

  test("disabled features are hidden", async ({ page, request }) => {
    const cfg = await (await request.get(BRANDED + "/api/config")).json();
    expect(cfg.features).toMatchObject({ files: false, requests: false, readOnly: true });
    await page.goto(BRANDED + "/request");
    await expect(page.getByLabel("What do you need?")).toHaveCount(0);
  });
});
