// @vitest-environment jsdom
/**
 * A word list request that never answers (DESIGN §4.13): after the timeout the line says so, the
 * field is untouched, and Generate tries again (the hung attempt is not kept).
 */
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "../lib/router";
import { afterEach, expect, it, vi } from "vitest";
import { ConfigProvider } from "../config";
import { LOAD_TIMEOUT_MS } from "../lib/wordlist";
import { servedWordlist } from "../lib/wordlistSource";
import { fakeServer, testConfig } from "../test/server";
import { CreatePage } from "../pages/CreatePage";

vi.mock("virtual:hush-wordlist", () => ({ wordlist: { file: "wordlist-AbCdEf0123.txt", integrity: "sha384-test" } }));

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("a hung word list times out, shows the error, and Generate retries", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime.bind(vi) });
  fakeServer().on("GET /api/config", testConfig({}));
  const api = globalThis.fetch; // the fake server's
  const fetch = vi.fn((url: URL | string, init?: RequestInit) => {
    if (!String(url).includes("wordlist-")) return api(url, init);
    return new Promise<Response>((_, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal!.reason as Error)));
  });
  localStorage.clear();
  localStorage.setItem("hush:generator", JSON.stringify({ v: 1, kind: "passphrase" }));
  vi.stubGlobal("fetch", fetch);
  render(
    <ConfigProvider>
      <MemoryRouter>
        <CreatePage />
      </MemoryRouter>
    </ConfigProvider>,
  );
  const secret = (await screen.findByLabelText("Secret", { exact: true })) as HTMLTextAreaElement;
  await user.click(screen.getByRole("button", { name: "Generate password" }));
  expect(screen.getByText("Loading the word list…")).toBeTruthy();
  await act(async () => {
    await vi.advanceTimersByTimeAsync(LOAD_TIMEOUT_MS);
  });
  expect((await screen.findByRole("alert")).textContent).toBe("The word list couldn't be loaded. Try again, or choose Characters.");
  expect(secret.value).toBe("");

  fetch.mockImplementation(async (url, init) => (String(url).includes("wordlist-") ? new Response(servedWordlist()) : api(url, init)));
  await user.click(screen.getByRole("button", { name: "Generate password" }));
  await waitFor(() => expect(secret.value).toMatch(/^[a-z-]+(-[a-z-]+){5}$/));
  expect(screen.queryByRole("alert")).toBeNull();
  expect(fetch.mock.calls.filter(([u]) => String(u).includes("wordlist-"))).toHaveLength(2);
});
