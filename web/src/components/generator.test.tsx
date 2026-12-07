// @vitest-environment jsdom
/** The password generator on the create page: the secret text and the link password (DESIGN §4.13). */
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "../lib/router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_UI, type AppConfig } from "../api";
import { ConfigProvider } from "../config";
import { textEnvelopeBytes } from "../crypto/envelope";
import { setLang } from "../i18n/core";
import { DEFAULT_OPTIONS, SYMBOLS, loadOptions } from "../lib/passgen";
import { fakeServer, testConfig } from "../test/server";
import { CreatePage } from "../pages/CreatePage";
import { readWordlist } from "../lib/wordlistSource";

const words = new Set(readWordlist());

function mount(cfg: Partial<AppConfig> = {}) {
  const srv = fakeServer();
  srv.on("GET /api/config", testConfig(cfg));
  render(
    <ConfigProvider>
      <MemoryRouter>
        <CreatePage />
      </MemoryRouter>
    </ConfigProvider>,
  );
  return srv;
}

const secret = () => screen.getByLabelText("Secret", { exact: true }) as HTMLTextAreaElement;
const live = () => document.querySelector<HTMLElement>(".gen-live")!;

beforeEach(() => {
  localStorage.clear();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  setLang("en");
});

describe("Generate password (secret text)", () => {
  it("fills the secret, announces it politely, keeps focus and offers Copy", async () => {
    mount();
    const gen = await screen.findByRole("button", { name: "Generate password" });
    expect(screen.queryByRole("button", { name: "Copy secret" })).toBeNull(); // laid out, but hidden
    expect(screen.getByText("New passwords ≈ 129 bits")).toBeTruthy();
    await userEvent.click(gen);
    await waitFor(() => expect(secret().value).toHaveLength(20));
    expect(screen.getByText("Strength ≈ 129 bits")).toBeTruthy(); // now: the shown password
    expect(document.activeElement).toBe(gen);
    expect(live().textContent).toBe("New password in the secret field. Strength about 129 bits.");
    expect(screen.getByRole("button", { name: "Copy secret" })).toBeTruthy();
    // Regenerating over its own value needs no question.
    const first = secret().value;
    await userEvent.click(gen);
    await waitFor(() => expect(secret().value).not.toBe(first));
    expect(screen.queryByRole("group", { name: /Replace/ })).toBeNull();
    // The value stays editable, and the create button accepts it.
    await userEvent.type(secret(), "!");
    expect(secret().value.endsWith("!")).toBe(true);
    expect((screen.getByRole("button", { name: "Encrypt and create link" }) as HTMLButtonElement).disabled).toBe(false);
    // Cleared: Copy goes away again.
    await userEvent.clear(secret());
    expect(screen.queryByRole("button", { name: "Copy secret" })).toBeNull();
  });

  it("never replaces typed text without asking in the page", async () => {
    const confirm = vi.fn(() => true);
    vi.stubGlobal("confirm", confirm);
    mount();
    await userEvent.type(await screen.findByLabelText("Secret", { exact: true }), "my own text");
    const gen = screen.getByRole("button", { name: "Generate password" });
    await userEvent.click(gen);
    const question = screen.getByRole("group", { name: "Replace your text with a new password?" });
    expect(secret().value).toBe("my own text");
    expect(document.activeElement).toBe(within(question).getByRole("button", { name: "Replace" }));
    await userEvent.click(within(question).getByRole("button", { name: "Keep" }));
    expect(secret().value).toBe("my own text");
    expect(document.activeElement).toBe(gen);
    // Escape backs out too.
    await userEvent.click(gen);
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("group", { name: /Replace your text/ })).toBeNull();
    await userEvent.click(gen);
    await userEvent.click(screen.getByRole("button", { name: "Replace" }));
    await waitFor(() => expect(secret().value).toHaveLength(20));
    expect(confirm).not.toHaveBeenCalled();
  });

  it("options: classes, length, passphrases; remembered without the value", async () => {
    mount();
    const toggle = await screen.findByRole("button", { name: "Password options" });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    await userEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    const panel = screen.getByRole("group", { name: "Password generator options" });

    const length = within(panel).getByLabelText("Length") as HTMLInputElement;
    await userEvent.clear(length);
    await userEvent.type(length, "32");
    await userEvent.click(within(panel).getByRole("switch", { name: "Symbols" }));
    expect(screen.getByText(/^New passwords ≈ \d+ bits$/).textContent).toBe("New passwords ≈ 190 bits");
    await userEvent.click(screen.getByRole("button", { name: "Generate password" }));
    await waitFor(() => expect(secret().value).toHaveLength(32));
    expect([...secret().value].some((c) => SYMBOLS.includes(c))).toBe(false);
    const stored = localStorage.getItem("hush:generator")!;
    expect(JSON.parse(stored)).toMatchObject({ v: 1, kind: "chars", length: 32, symbols: false });
    expect(stored).not.toContain(secret().value);

    // Impossible options: Generate is off and the line says why.
    await userEvent.clear(length);
    await userEvent.type(length, "5");
    expect(screen.getByText("Enter a length from 8 to 128.")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Generate password" }) as HTMLButtonElement).disabled).toBe(true);
    await userEvent.clear(length);
    await userEvent.type(length, "16");
    for (const name of ["Uppercase", "Lowercase", "Digits"]) await userEvent.click(within(panel).getByRole("switch", { name }));
    expect(screen.getByText("Choose at least one kind of character.")).toBeTruthy();
    expect(JSON.parse(localStorage.getItem("hush:generator")!).length).toBe(16); // the last valid options

    // Passphrase: the radio group works with the arrow keys; words come from the EFF list.
    const chars = within(panel).getByRole("radio", { name: "Characters" });
    expect(chars.getAttribute("aria-checked")).toBe("true");
    chars.focus();
    await userEvent.keyboard("{ArrowRight}");
    const phrase = within(panel).getByRole("radio", { name: "Passphrase" });
    expect(phrase.getAttribute("aria-checked")).toBe("true");
    expect(document.activeElement).toBe(phrase);
    expect(screen.getByText("New passwords ≈ 77 bits")).toBeTruthy();
    await userEvent.selectOptions(within(panel).getByLabelText("Separator"), "Period (.)");
    await userEvent.click(within(panel).getByRole("switch", { name: "Capitalise words" }));
    await userEvent.click(screen.getByRole("button", { name: "Generate password" }));
    await waitFor(() => expect(secret().value.split(".")).toHaveLength(6));
    for (const w of secret().value.split(".")) expect(words.has(w[0]!.toLowerCase() + w.slice(1)), w).toBe(true);
    expect(loadOptions()).toMatchObject({ kind: "passphrase", separator: ".", capitalize: true });
  });

  it("counts toward the size limit like typed text", async () => {
    // Room for 40 characters of text, not 128.
    const limit = textEnvelopeBytes("x".repeat(40), true);
    localStorage.setItem("hush:generator", JSON.stringify({ v: 1, ...DEFAULT_OPTIONS, length: 128 }));
    mount({ limits: { ...testConfig().limits, maxSecretBytes: limit } });
    await userEvent.click(await screen.findByRole("button", { name: "Generate password" }));
    await waitFor(() => expect(secret().value).toHaveLength(128));
    expect(screen.getByRole("alert").textContent).toMatch(/The limit is/);
    expect((screen.getByRole("button", { name: "Encrypt and create link" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("is off with ui.passwordGenerator: false", async () => {
    mount({ ui: { ...DEFAULT_UI, passwordGenerator: false } });
    await screen.findByLabelText("Secret", { exact: true });
    await userEvent.click(screen.getByRole("switch", { name: /Require a password/ }));
    expect(screen.queryByRole("button", { name: /Generate/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "Password options" })).toBeNull();
  });

  it("is in German too (the words stay English)", async () => {
    setLang("de");
    mount();
    await userEvent.click(await screen.findByRole("button", { name: "Passwort-Optionen" }));
    await userEvent.click(screen.getByRole("radio", { name: "Passphrase" }));
    expect(screen.getByText(/Englische Wörter aus der großen EFF-Wortliste/)).toBeTruthy();
    expect(screen.getByText("Neue Passwörter ≈ 77 Bit")).toBeTruthy();
  });
});

describe("Generate (link password)", () => {
  it("fills the field, shows it and offers Copy", async () => {
    mount();
    await userEvent.click(await screen.findByRole("switch", { name: /Require a password/ }));
    const pw = screen.getByLabelText("Password", { exact: true }) as HTMLInputElement;
    expect(pw.type).toBe("password");
    await userEvent.type(pw, "typed");
    const gen = screen.getByRole("button", { name: "Generate a link password" });
    await userEvent.click(gen);
    await userEvent.click(screen.getByRole("group", { name: "Replace the password you typed?" }).querySelector("button")!);
    await waitFor(() => expect(pw.value).toHaveLength(20));
    expect(pw.type).toBe("text");
    expect(screen.getByRole("button", { name: "Copy password" })).toBeTruthy();
    expect(live().textContent).toBe("");
    expect([...document.querySelectorAll(".gen-live")].map((e) => e.textContent)).toContain(
      "New link password, shown in the field. Strength about 129 bits.",
    );
    // The secret text is untouched.
    expect(secret().value).toBe("");
  });
});

describe("remembered options", () => {
  it("fall back to the defaults for anything malformed", () => {
    for (const bad of ["not json", JSON.stringify({ v: 2, length: 40 }), "null", "[]"]) {
      localStorage.setItem("hush:generator", bad);
      expect(loadOptions()).toEqual(DEFAULT_OPTIONS);
    }
    localStorage.setItem(
      "hush:generator",
      JSON.stringify({ v: 1, kind: "pin", length: 4, upper: false, lower: false, digits: false, symbols: false, words: 99, separator: ",", capitalize: "yes" }),
    );
    expect(loadOptions()).toEqual(DEFAULT_OPTIONS);
    localStorage.setItem("hush:generator", JSON.stringify({ v: 1, kind: "passphrase", words: 4, separator: "", addDigit: true }));
    expect(loadOptions()).toEqual({ ...DEFAULT_OPTIONS, kind: "passphrase", words: 4, separator: "", addDigit: true });
  });

  it("the strength line describes the shown password, not options changed afterwards", async () => {
    mount();
    await userEvent.click(await screen.findByRole("button", { name: "Generate password" }));
    await waitFor(() => expect(secret().value).toHaveLength(20));
    expect(screen.getByText("Strength ≈ 129 bits")).toBeTruthy();
    // Changing the options (shared with the link password's generator) no longer describes
    // the password in the field.
    await userEvent.click(screen.getByRole("button", { name: "Password options" }));
    await userEvent.click(screen.getByRole("radio", { name: "Passphrase" }));
    expect(screen.queryByText("Strength ≈ 77 bits")).toBeNull();
    expect(screen.getByText("New passwords ≈ 77 bits")).toBeTruthy();
    // Editing the generated value: no strength claim for it either.
    await userEvent.click(screen.getByRole("radio", { name: "Characters" }));
    expect(screen.getByText("Strength ≈ 129 bits")).toBeTruthy();
    await userEvent.type(secret(), "x");
    expect(screen.getByText("New passwords ≈ 129 bits")).toBeTruthy();
  });
});
