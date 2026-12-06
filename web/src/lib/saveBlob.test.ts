// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { saveBlob } from "./secrets";

afterEach(() => vi.restoreAllMocks());

describe("saveBlob", () => {
  function capture() {
    const saved: { name: string; type: string }[] = [];
    const blobs: Blob[] = [];
    vi.spyOn(URL, "createObjectURL").mockImplementation((b: Blob | MediaSource) => {
      blobs.push(b as Blob);
      return "blob:x";
    });
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      saved.push({ name: this.download, type: blobs.at(-1)!.type });
    });
    return saved;
  }

  it("saves under a sanitized name", () => {
    const saved = capture();
    saveBlob(new Blob(["x"], { type: "text/plain" }), "../../invoice\u202Efdp.exe");
    saveBlob(new Blob(["x"]), ".htaccess");
    expect(saved).toEqual([
      { name: "invoicefdp.exe", type: "text/plain" },
      { name: "_htaccess", type: "application/octet-stream" },
    ]);
  });

  it("never hands the browser an active-content blob", () => {
    const saved = capture();
    saveBlob(new Blob(["<script>"], { type: "text/html" }), "page.html");
    saveBlob(new Blob(["<svg/>"], { type: "image/svg+xml" }), "pic.svg");
    expect(saved.map((s) => s.type)).toEqual(["application/octet-stream", "application/octet-stream"]);
    expect(saved.map((s) => s.name)).toEqual(["page.html", "pic.svg"]);
  });
});
