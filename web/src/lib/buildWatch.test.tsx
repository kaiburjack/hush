// @vitest-environment jsdom
import { act, cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { Link, MemoryRouter, Route, Routes } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, uploadFile } from "../api";
import { UpdateNotice, useReloadOnNavigation } from "../components/UpdateNotice";
import { setLang } from "../i18n/core";
import {
  BuildWatcher,
  MIN_SPAN_MS,
  RELOADED_FOR_KEY,
  buildWatcher,
  isIdFreePath,
  pageNav,
  resetBuildWatcher,
  useHoldReload,
} from "./buildWatch";

const OWN = "aaaaaaaaaaaa";
const NEW = "bbbbbbbbbbbb";
const OTHER = "cccccccccccc";

/** A watcher on a fake clock with its own session storage. */
function watcher(storage = new Map<string, string>()) {
  let t = 1_000_000;
  const kv = { getItem: (k: string) => storage.get(k) ?? null, setItem: (k: string, v: string) => void storage.set(k, v) };
  const w = new BuildWatcher(OWN, () => t, () => kv);
  return {
    w,
    storage,
    /** Sightings, each `step` ms after the previous one. */
    see(ids: string[], step = 0) {
      for (const id of ids) {
        t += step;
        w.observe(id);
      }
    },
    advance(ms: number) {
      t += ms;
    },
  };
}

describe("BuildWatcher: when is an update confirmed", () => {
  it("ignores its own build, empty values, and works only with a baseline", () => {
    const { w, see } = watcher();
    see([OWN, "", "  ", OWN], 60_000);
    w.observe(null);
    w.observe(undefined);
    expect(w.snapshot().update).toBeNull();
    const blind = new BuildWatcher(null, () => 0);
    for (let i = 0; i < 5; i++) blind.observe(NEW);
    expect(blind.snapshot().update).toBeNull();
  });

  it("A, B, A, B (a rolling update or flapping instances): never", () => {
    const { w, see } = watcher();
    see([OWN, NEW, OWN, NEW, OWN, NEW, OWN, NEW], 30_000);
    expect(w.snapshot().update).toBeNull();
  });

  it("B three times over at least 60 s: yes; faster sightings must wait for the span", () => {
    const { w, see, advance } = watcher();
    see([NEW, NEW, NEW]);
    expect(w.snapshot().update).toBeNull(); // three, but within 0 s
    advance(MIN_SPAN_MS - 1);
    see([NEW]);
    expect(w.snapshot().update).toBeNull(); // 59.999 s
    advance(1);
    see([NEW]);
    expect(w.snapshot().update).toBe(NEW);
  });

  it("two sightings over 60 s are not enough", () => {
    const { w, see } = watcher();
    see([NEW, NEW], 120_000);
    expect(w.snapshot().update).toBeNull();
    see([NEW], 1);
    expect(w.snapshot().update).toBe(NEW);
  });

  it("any sighting of its own build starts over, and retracts a confirmed update (rollback)", () => {
    const { w, see } = watcher();
    see([NEW, NEW], 40_000);
    see([OWN], 1);
    see([NEW, NEW], 40_000);
    expect(w.snapshot().update).toBeNull(); // only two since the reset
    see([NEW], 40_000);
    expect(w.snapshot().update).toBe(NEW);
    see([OWN], 1);
    expect(w.snapshot().update).toBeNull();
  });

  it("a third build starts its own count", () => {
    const { w, see } = watcher();
    see([NEW, NEW, OTHER, OTHER], 30_000);
    expect(w.snapshot().update).toBeNull();
    see([OTHER], 30_000);
    expect(w.snapshot().update).toBe(OTHER);
  });
});

describe("BuildWatcher: reloading", () => {
  const confirmed = (storage?: Map<string, string>) => {
    const h = watcher(storage);
    h.see([NEW, NEW, NEW], 30_000);
    expect(h.w.snapshot().update).toBe(NEW);
    return h;
  };

  it("reloads silently at most once per build (sessionStorage), then only offers it", () => {
    const first = confirmed();
    expect(first.w.canReloadSilently()).toBe(true);
    first.w.markReload();
    expect(first.storage.get(RELOADED_FOR_KEY)).toBe(NEW);
    // The reloaded page still runs the old bundle (a cached shell) and sees NEW again.
    const again = confirmed(first.storage);
    expect(again.w.canReloadSilently()).toBe(false);
    expect(again.w.snapshot()).toMatchObject({ update: NEW, held: false, dismissed: false }); // the notice shows
    // A later, different build may reload again.
    again.see([OTHER, OTHER, OTHER], 30_000);
    expect(again.w.canReloadSilently()).toBe(true);
  });

  it("holds block reloading until every one is released (release is idempotent)", () => {
    const { w } = confirmed();
    const a = w.hold();
    const b = w.hold();
    expect(w.canReloadSilently()).toBe(false);
    expect(w.snapshot().held).toBe(true);
    a();
    a();
    expect(w.canReloadSilently()).toBe(false);
    b();
    expect(w.canReloadSilently()).toBe(true);
    expect(w.snapshot().held).toBe(false);
  });

  it("nothing to reload for without a confirmed update", () => {
    const { w, see } = watcher();
    see([NEW, NEW], 60_000);
    expect(w.canReloadSilently()).toBe(false);
  });

  it("dismissing hides the notice for this update only", () => {
    const { w, see } = confirmed();
    w.dismiss();
    expect(w.snapshot().dismissed).toBe(true);
    see([OTHER, OTHER, OTHER], 30_000);
    expect(w.snapshot()).toMatchObject({ update: OTHER, dismissed: false });
  });

  it("a storage that throws disables loop protection, nothing else", () => {
    const throwing = { getItem: () => { throw new Error("denied"); }, setItem: () => { throw new Error("denied"); } };
    let t = 0;
    const w = new BuildWatcher(OWN, () => (t += 30_000), () => throwing);
    for (let i = 0; i < 3; i++) w.observe(NEW);
    expect(w.canReloadSilently()).toBe(true);
    expect(() => w.markReload()).not.toThrow();
  });

  it("knows the server's ID-free pages", () => {
    for (const p of ["/", "/help", "/help/", "/dashboard", "/receipts", "/request", "/receipt", "/index.html"]) expect(isIdFreePath(p)).toBe(true);
    for (const p of ["/s/abc", "/r/abc", "/inbox/abc", "/requests", "/unknown", "//"]) expect(isIdFreePath(p)).toBe(false);
  });
});

/** A confirmed update on the page's watcher, on a fake clock. */
function pageWithUpdate() {
  let t = 0;
  const w = new BuildWatcher(OWN, () => (t += 30_000));
  resetBuildWatcher(w);
  return {
    w,
    confirm: () =>
      act(() => {
        for (let i = 0; i < 3; i++) w.observe(NEW);
      }),
  };
}

function Form() {
  const [v, setV] = useState("");
  useHoldReload(v !== "");
  return <input aria-label="Input" value={v} onChange={(e) => setV(e.target.value)} />;
}

function Shell({ children }: { children?: React.ReactNode }) {
  useReloadOnNavigation();
  return (
    <>
      <Link to="/help">Help</Link> <Link to="/s/abc">Secret</Link> <a href="#main" onClick={(e) => e.preventDefault()}>Skip</a>
      {children}
      <UpdateNotice />
    </>
  );
}

function mount(children?: React.ReactNode) {
  render(
    <MemoryRouter initialEntries={["/s/start"]}>
      <Routes>
        <Route path="*" element={<Shell>{children}</Shell>} />
      </Routes>
    </MemoryRouter>,
  );
}

describe("in the page", () => {
  let assign: ReturnType<typeof vi.spyOn>;
  let reload: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    sessionStorage.clear();
    assign = vi.spyOn(pageNav, "assign").mockImplementation(() => undefined);
    reload = vi.spyOn(pageNav, "reload").mockImplementation(() => undefined);
  });
  afterEach(() => {
    cleanup();
    resetBuildWatcher();
    setLang("en");
  });

  it("shows a polite notice (no focus taken) and reloads on request, marking the build", async () => {
    const { confirm } = pageWithUpdate();
    mount();
    const status = screen.getByRole("status");
    expect(status.textContent).toBe("");
    expect(screen.queryByRole("region", { name: "Update available." })).toBeNull();
    const before = document.activeElement;
    confirm();
    expect(status.textContent).toBe("An update is available. Reload the page to use the new version.");
    expect(screen.getByRole("region", { name: "Update available." })).toBeTruthy();
    expect(document.activeElement).toBe(before);
    await userEvent.click(screen.getByRole("button", { name: "Reload" }));
    expect(reload).toHaveBeenCalledOnce();
    expect(sessionStorage.getItem(RELOADED_FOR_KEY)).toBe(NEW);
  });

  it("is translated, and dismissible", async () => {
    setLang("de");
    const { confirm } = pageWithUpdate();
    mount();
    confirm();
    expect(screen.getByRole("region", { name: "Aktualisierung verfügbar." })).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Schließen" }));
    expect(screen.queryByRole("region")).toBeNull();
    expect(screen.getByRole("status").textContent).toBe("");
  });

  it("loads an ID-free page in full instead of routing; links to ID pages route normally", async () => {
    const { confirm } = pageWithUpdate();
    mount();
    await userEvent.click(screen.getByRole("link", { name: "Help" }));
    expect(assign).not.toHaveBeenCalled(); // no update yet
    confirm();
    await userEvent.click(screen.getByRole("link", { name: "Secret" }));
    expect(assign).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("link", { name: "Skip" })); // an anchor on this page
    expect(assign).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("link", { name: "Help" }));
    expect(assign).toHaveBeenCalledExactlyOnceWith(`${window.location.origin}/help`);
    expect(sessionStorage.getItem(RELOADED_FOR_KEY)).toBe(NEW);
  });

  it("after one reload for a build, only offers it", async () => {
    sessionStorage.setItem(RELOADED_FOR_KEY, NEW);
    const { confirm } = pageWithUpdate();
    mount();
    confirm();
    await userEvent.click(screen.getByRole("link", { name: "Help" }));
    expect(assign).not.toHaveBeenCalled();
    expect(screen.getByRole("region", { name: "Update available." })).toBeTruthy();
  });

  it("unsaved input holds off both the silent reload and the notice", async () => {
    const { confirm } = pageWithUpdate();
    mount(<Form />);
    await userEvent.type(screen.getByLabelText("Input"), "x");
    confirm();
    expect(screen.queryByRole("region")).toBeNull();
    expect(screen.getByRole("status").textContent).toBe("");
    await userEvent.click(screen.getByRole("link", { name: "Help" }));
    expect(assign).not.toHaveBeenCalled();
    await userEvent.clear(screen.getByLabelText("Input"));
    expect(screen.getByRole("region", { name: "Update available." })).toBeTruthy();
  });
});

describe("the API client reports X-Hush-Build", () => {
  afterEach(() => {
    resetBuildWatcher();
    vi.unstubAllGlobals();
  });

  it("from every response, errors included, and holds while a write is in flight", async () => {
    const w = new BuildWatcher(OWN, () => 0);
    resetBuildWatcher(w);
    const seen = vi.spyOn(w, "observe");
    let finish!: (r: Response) => void;
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string) =>
        url === "/api/secrets"
          ? new Promise<Response>((r) => (finish = r))
          : Promise.resolve(Response.json({ error: "x", code: "rate_limited" }, { status: 429, headers: { "X-Hush-Build": NEW } })),
      ),
    );
    await expect(api.secretStatus("abc")).rejects.toMatchObject({ code: "rate_limited" });
    expect(seen).toHaveBeenCalledWith(NEW);
    const create = api.createSecret({ ciphertext: "x", expiresIn: 60, oneTime: true, passwordProtected: false, hasFile: false, fileSize: 0 });
    expect(w.snapshot().held).toBe(true);
    finish(Response.json({ id: "s", expiresAt: "2030-01-01T00:00:00Z", receiptToken: null, uploadToken: null }, { headers: { "X-Hush-Build": OWN } }));
    await create;
    expect(seen).toHaveBeenLastCalledWith(OWN);
    expect(w.snapshot().held).toBe(false);
  });

  it("from uploads (XHR), holding while one runs", async () => {
    const w = new BuildWatcher(OWN, () => 0);
    resetBuildWatcher(w);
    const seen = vi.spyOn(w, "observe");
    let xhr!: FakeXHR;
    class FakeXHR {
      upload = {};
      status = 204;
      responseText = "";
      onload?: () => void;
      open() {}
      setRequestHeader() {}
      getAllResponseHeaders() {
        return `content-length: 0\r\nx-hush-build: ${NEW}\r\n`;
      }
      send() {
        xhr = this;
      }
    }
    vi.stubGlobal("XMLHttpRequest", FakeXHR);
    const p = uploadFile("s", "t", new Blob([new Uint8Array(4)]));
    expect(w.snapshot().held).toBe(true);
    xhr.onload?.();
    await p;
    expect(seen).toHaveBeenCalledWith(NEW);
    expect(w.snapshot().held).toBe(false);
  });

  it("starts from the page's meta tag", () => {
    resetBuildWatcher();
    const meta = document.createElement("meta");
    meta.name = "hush-build";
    meta.content = OWN;
    document.head.append(meta);
    try {
      expect(buildWatcher().own).toBe(OWN);
    } finally {
      meta.remove();
      resetBuildWatcher();
    }
  });
});
