// @vitest-environment jsdom
/**
 * The generator while the word list is on its way (DESIGN §4.13): text typed meanwhile is never
 * overwritten, and a failure doesn't outlive the options it happened with.
 */
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "../lib/router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ConfigProvider } from "../config";
import { fakeServer, testConfig } from "../test/server";
import { readWordlist } from "../lib/wordlistSource";

/** Each load waits for the test: resolve or reject the last one. */
const loads: { resolve: (w: readonly string[]) => void; reject: (e: Error) => void }[] = [];
vi.mock("../lib/wordlist", () => ({
  loadWordlist: () =>
    new Promise<readonly string[]>((resolve, reject) => {
      loads.push({ resolve, reject });
    }),
}));
const { CreatePage } = await import("../pages/CreatePage");

const WORDS = Object.freeze(readWordlist());
const secret = () => screen.getByLabelText("Secret", { exact: true }) as HTMLTextAreaElement;

function mount() {
  fakeServer().on("GET /api/config", testConfig({}));
  render(
    <ConfigProvider>
      <MemoryRouter>
        <CreatePage />
      </MemoryRouter>
    </ConfigProvider>,
  );
}

beforeEach(() => {
  loads.length = 0;
  localStorage.clear();
  localStorage.setItem("hush:generator", JSON.stringify({ v: 1, kind: "passphrase" }));
});
afterEach(cleanup);

describe("typing while the word list loads", () => {
  it("secret: the typed text stays; the question appears without taking focus", async () => {
    mount();
    await userEvent.click(await screen.findByRole("button", { name: "Generate password" }));
    await screen.findByText("Loading the word list…");
    await userEvent.type(secret(), "my real secret");
    await act(async () => loads.at(-1)!.resolve(WORDS));
    const question = await screen.findByRole("group", { name: "Replace your text with a new password?" });
    expect(secret().value).toBe("my real secret");
    expect(document.activeElement).toBe(secret()); // the next keystroke still goes to the text
    expect(document.querySelector(".gen-live")!.textContent).toBe("Replace your text with a new password?");
    await userEvent.type(secret(), "!");
    expect(secret().value).toBe("my real secret!");
    // Keep: nothing changes. Asked again and answered Replace: now it is replaced.
    await userEvent.click(within(question).getByRole("button", { name: "Keep" }));
    expect(secret().value).toBe("my real secret!");
    await userEvent.click(screen.getByRole("button", { name: "Generate password" }));
    await userEvent.click(screen.getByRole("button", { name: "Replace" }));
    await act(async () => loads.at(-1)!.resolve(WORDS));
    await waitFor(() => expect(secret().value).toMatch(/^[a-z-]+(-[a-z-]+){5}$/));
  });

  it("secret: a field still as it was is filled", async () => {
    mount();
    await userEvent.click(await screen.findByRole("button", { name: "Generate password" }));
    await act(async () => loads.at(-1)!.resolve(WORDS));
    await waitFor(() => expect(secret().value).toMatch(/^[a-z-]+(-[a-z-]+){5}$/));
    expect(screen.queryByRole("group", { name: /Replace/ })).toBeNull();
  });

  it("link password: the typed password stays", async () => {
    mount();
    await userEvent.click(await screen.findByRole("switch", { name: /Require a password/ }));
    const pw = screen.getByLabelText("Password", { exact: true }) as HTMLInputElement;
    await userEvent.click(screen.getByRole("button", { name: "Generate a link password" }));
    await userEvent.type(pw, "typed pw");
    await act(async () => loads.at(-1)!.resolve(WORDS));
    await screen.findByRole("group", { name: "Replace the password you typed?" });
    expect(pw.value).toBe("typed pw");
    expect(document.activeElement).toBe(pw);
    expect(secret().value).toBe("");
  });
});

describe("a word list failure", () => {
  it("is cleared when the options change (no stale error under Characters)", async () => {
    mount();
    await userEvent.click(await screen.findByRole("button", { name: "Generate password" }));
    await act(async () => loads.at(-1)!.reject(new Error("offline")));
    expect((await screen.findByRole("alert")).textContent).toBe("The word list couldn't be loaded. Try again, or choose Characters.");
    await userEvent.click(screen.getByRole("button", { name: "Password options" }));
    await userEvent.click(screen.getByRole("radio", { name: "Characters" }));
    expect(screen.queryByText(/couldn't be loaded/)).toBeNull();
    expect(screen.getByText("New passwords ≈ 129 bits")).toBeTruthy();
    // Back to passphrases: still no stale error; Generate tries again.
    await userEvent.click(screen.getByRole("radio", { name: "Passphrase" }));
    expect(screen.queryByText(/couldn't be loaded/)).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Generate password" }));
    await act(async () => loads.at(-1)!.resolve(WORDS));
    await waitFor(() => expect(secret().value).toMatch(/^[a-z-]+(-[a-z-]+){5}$/));
  });
});
