/**
 * Every combination of create options that changes behaviour, created through the UI
 * and opened by a different browser context (the recipient).
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { Browser, Page } from "@playwright/test";
import { OPEN, createSecret, expect, test, testBytes, type CreateOptions, type Created } from "./fixtures";

const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

async function recipient(browser: Browser): Promise<Page> {
  return (await browser.newContext()).newPage();
}

/** Opens a created secret as the recipient; returns the revealed text or downloaded bytes. */
async function open(page: Page, s: Created, o: CreateOptions): Promise<string | Buffer> {
  await page.goto("about:blank");
  await page.goto(s.link);
  const isFile = !!o.file;
  await expect(page.getByRole("heading", { name: isFile ? "An encrypted file is waiting for you" : "An encrypted secret is waiting for you" })).toBeVisible();
  await expect(page.getByText(o.multiView ? "Until it expires" : "One time only")).toBeVisible();
  if (o.separateKey) {
    // The link alone can't decrypt: the key must be entered.
    const reveal = page.getByRole("button", { name: isFile ? "Reveal and download" : "Reveal secret" });
    await expect(reveal).toBeDisabled();
    await page.getByLabel("Decryption key").fill(s.key!);
  } else {
    await expect(page.getByLabel("Decryption key")).toHaveCount(0);
  }
  if (o.password) {
    await expect(page.getByRole("button", { name: /Reveal/ })).toBeDisabled();
    await page.getByLabel("Password", { exact: true }).fill(o.password);
  } else {
    await expect(page.getByLabel("Password", { exact: true })).toHaveCount(0);
  }
  if (isFile) {
    const dl = page.waitForEvent("download");
    await page.getByRole("button", { name: "Reveal and download" }).click();
    const download = await dl;
    expect(download.suggestedFilename()).toBe(o.file!.name);
    await expect(page.getByRole("heading", { name: "Your file is ready" })).toBeVisible();
    if (o.note) await expect(page.getByText(o.note)).toBeVisible();
    else await expect(page.getByText("Note from the sender")).toHaveCount(0);
    return readFileSync((await download.path())!);
  }
  await page.getByRole("button", { name: "Reveal secret" }).click();
  const content = page.getByLabel("Secret content");
  await expect(content).toBeVisible();
  return (await content.textContent()) ?? "";
}

async function expectGone(page: Page, link: string) {
  await page.goto("about:blank");
  await page.goto(link);
  await expect(page.getByRole("heading", { name: "This secret isn't available" })).toBeVisible();
}

const flags = [false, true] as const;

test.describe("text option matrix", () => {
  for (const oneTime of flags)
    for (const password of flags)
      for (const separateKey of flags) {
        const name = `text: ${oneTime ? "one-time" : "multi-view"}, ${password ? "password" : "no password"}, ${separateKey ? "separate key" : "key in link"}`;
        test(name, async ({ page, browser }) => {
          const text = `matrix ${name} ✓ \n second line`;
          const o: CreateOptions = { text, multiView: !oneTime, password: password ? "pässwörd 1" : undefined, separateKey };
          const s = await createSecret(page, OPEN, o);

          // What the creator sees.
          if (separateKey) {
            expect(new URL(s.link).hash).toBe("");
            expect(s.key).toMatch(/^[A-Za-z0-9_-]{43}$/);
            await expect(page.getByText("The link alone can't decrypt the secret.")).toBeVisible();
          } else {
            expect(new URL(s.link).hash).toMatch(/^#[A-Za-z0-9_-]{43}$/);
          }
          await expect(page.getByText(/give the recipient the password too/)).toHaveCount(password ? 1 : 0);
          await expect(page.getByText(oneTime ? /It opens once/ : /Anyone with the link can open it until/)).toBeVisible();

          const r = await recipient(browser);
          expect(await open(r, s, o)).toBe(text);
          if (oneTime) {
            await expectGone(r, s.link);
          } else {
            expect(await open(r, s, o)).toBe(text);
          }
          await r.context().close();
        });
      }
});

test.describe("file option matrix", () => {
  const cases: CreateOptions[] = [
    { multiView: false },
    { multiView: true },
    { password: "file pw" },
    { separateKey: true },
    { note: "note ✓ with unicode" },
    { password: "all", separateKey: true, note: "everything at once", multiView: true },
  ];
  for (const extra of cases) {
    const label = Object.entries(extra)
      .filter(([, v]) => v)
      .map(([k]) => k)
      .join(" + ") || "one-time, defaults";
    test(`file: ${label}`, async ({ page, browser }) => {
      const data = testBytes(1_100_000, label.length); // two chunks
      const o: CreateOptions = { ...extra, file: { name: `matrix ${label}.bin`, mimeType: "application/octet-stream", buffer: data } };
      const s = await createSecret(page, OPEN, o);
      const r = await recipient(browser);
      expect(sha((await open(r, s, o)) as Buffer)).toBe(sha(data));
      if (o.multiView) {
        expect(sha((await open(r, s, o)) as Buffer)).toBe(sha(data));
      } else {
        await expectGone(r, s.link);
      }
      await r.context().close();
    });
  }
});
