import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { OPEN, SMALL, createSecret, expect, openFresh, test, testBytes } from "./fixtures";

const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

test.describe("file secrets", () => {
  test("multi-chunk file with password and note: byte-exact round trip, then burned", async ({ page }) => {
    const data = testBytes(3_500_000, 7); // 4 chunks of 1 MiB
    const s = await createSecret(page, OPEN, {
      file: { name: "quarterly report ✓.bin", mimeType: "application/octet-stream", buffer: data },
      note: "the numbers you asked for",
      password: "file-pw",
    });

    await openFresh(page, s.link);
    await expect(page.getByRole("heading", { name: "An encrypted file is waiting for you" })).toBeVisible();
    await expect(page.getByText("3.3 MB").or(page.getByText("3.5 MB"))).toBeVisible();
    await page.getByLabel("Password", { exact: true }).fill("nope");
    await page.getByRole("button", { name: "Reveal and download" }).click();
    await expect(page.getByRole("alert")).toContainText("That password isn't right");

    await page.getByLabel("Password", { exact: true }).fill("file-pw");
    const downloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: "Try again" }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toBe("quarterly report ✓.bin");
    const got = readFileSync((await download.path())!);
    expect(got.length).toBe(data.length);
    expect(sha(got)).toBe(sha(data));
    await expect(page.getByRole("heading", { name: "Your file is ready" })).toBeVisible();
    await expect(page.getByText("the numbers you asked for")).toBeVisible();

    await openFresh(page, s.link);
    await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
  });

  test("empty and tiny files work", async ({ page }) => {
    for (const buffer of [Buffer.alloc(0), Buffer.from("x")]) {
      const s = await createSecret(page, OPEN, { file: { name: `f${buffer.length}.txt`, mimeType: "text/plain", buffer } });
      await openFresh(page, s.link);
      const dl = page.waitForEvent("download");
      await page.getByRole("button", { name: "Reveal and download" }).click();
      expect(readFileSync((await (await dl).path())!)).toEqual(buffer);
    }
  });

  test("multi-view file can be downloaded more than once", async ({ page }) => {
    const data = testBytes(1_200_000, 3);
    const s = await createSecret(page, OPEN, {
      file: { name: "shared.bin", mimeType: "application/octet-stream", buffer: data },
      multiView: true,
    });
    for (let i = 0; i < 2; i++) {
      await openFresh(page, s.link);
      const dl = page.waitForEvent("download");
      await page.getByRole("button", { name: "Reveal and download" }).click();
      expect(sha(readFileSync((await (await dl).path())!))).toBe(sha(data));
    }
  });

  test("files over the server limit are refused before upload", async ({ page }) => {
    await page.goto(SMALL + "/");
    await page.getByRole("tab", { name: "File" }).click();
    await expect(page.getByText(/Up to 1(\.0)? MB/)).toBeVisible();
    await page.locator('input[type="file"]').setInputFiles({ name: "big.bin", mimeType: "application/octet-stream", buffer: testBytes(1_100_000) });
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(page.getByRole("button", { name: "Encrypt and create link" })).toBeDisabled();
  });
});
