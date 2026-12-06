import { describe, expect, it } from "vitest";
import { FALLBACK_FILE_NAME, safeDownloadPath, safeFileName, safeMime } from "./validate";

describe("safeFileName (W5 item 1, port of the CLI's safeFileName)", () => {
  it.each([
    ["report.pdf", "report.pdf"],
    ["Quartalsbericht März 2026.xlsx", "Quartalsbericht März 2026.xlsx"],
    ["日本語のファイル.txt", "日本語のファイル.txt"],
    // Only the last path component, for both separators and look-alike slashes (which are dropped).
    ["../../etc/passwd", "passwd"],
    ["C:\\Windows\\system32\\evil.dll", "evil.dll"],
    ["dir/", "dir"],
    ["a\u2215b.txt", "ab.txt"],
    ["a\uFF0Fb.txt", "ab.txt"],
    ["a\u2044b\u29F8c\uFF3Cd.txt", "abcd.txt"],
    // Bidi overrides and other format characters: "invoice\u202Efdp.exe" would display as "invoiceexe.pdf".
    ["invoice\u202Efdp.exe", "invoicefdp.exe"],
    ["a\u2066b\u2069c\u200Ed\u200Fe\u061Cf.txt", "abcdef.txt"],
    ["zero\u200Bwidth\uFEFF.txt", "zerowidth.txt"],
    ["soft\u00ADhyphen.txt", "softhyphen.txt"],
    // Control characters, DEL, C1 controls and line/paragraph separators.
    ["a\u0000b\u0007c\u001bd\u007fe\u0085f.txt", "abcdef.txt"],
    ["line\nbreak\r.txt", "linebreak.txt"],
    ["a\u2028b\u2029c.txt", "abc.txt"],
    ["private\uE000use.txt", "privateuse.txt"],
    // Leading dots and dashes (hidden files, command-line options), trailing dots and spaces.
    [".bashrc", "_bashrc"],
    ["..hidden", "__hidden"],
    ["-rf", "_rf"],
    ["--help.txt", "__help.txt"],
    ["-", "_"],
    ["name.txt.", "name.txt"],
    ["name.txt . . ", "name.txt"],
    ["  padded.txt  ", "padded.txt"],
    // Windows-reserved characters and device names.
    ['a<b>c:d"e|f?g*h.txt', "a_b_c_d_e_f_g_h.txt"],
    ["CON", "_CON"],
    ["con.txt", "_con.txt"],
    ["LPT1.log", "_LPT1.log"],
    ["COM¹", "_COM¹"],
    ["NUL .txt", "_NUL .txt"],
    ["CONSOLE.txt", "CONSOLE.txt"],
    // Nothing usable left.
    ["", FALLBACK_FILE_NAME],
    ["...", FALLBACK_FILE_NAME],
    ["///", FALLBACK_FILE_NAME],
    ["\u202E\u200B", FALLBACK_FILE_NAME],
    [" . ", FALLBACK_FILE_NAME],
  ])("%j → %j", (input, want) => {
    expect(safeFileName(input)).toBe(want);
  });

  it("falls back for non-strings", () => {
    for (const v of [undefined, null, 42, {}, ["a"]]) expect(safeFileName(v)).toBe(FALLBACK_FILE_NAME);
  });

  it("caps the length at 255 UTF-8 bytes, keeping the extension and whole characters", () => {
    const long = safeFileName("x".repeat(400) + ".pdf");
    expect(new TextEncoder().encode(long).length).toBeLessThanOrEqual(255);
    expect(long.endsWith(".pdf")).toBe(true);
    const emoji = safeFileName("😀".repeat(100) + ".txt");
    expect(new TextEncoder().encode(emoji).length).toBeLessThanOrEqual(255);
    expect(emoji).toMatch(/^(😀)+\.txt$/u);
    const umlaut = safeFileName("ä".repeat(300));
    expect(new TextEncoder().encode(umlaut).length).toBeLessThanOrEqual(255);
    expect(umlaut).toMatch(/^ä+$/);
  });

  it("is idempotent", () => {
    for (const n of ["../x/.y.", "invoice\u202Efdp.exe", "CON", "a:b", "-x"]) {
      const once = safeFileName(n);
      expect(safeFileName(once)).toBe(once);
    }
  });
});

describe("safeMime", () => {
  it.each([
    ["application/pdf", "application/pdf"],
    ["IMAGE/PNG", "image/png"],
    ["text/plain", "text/plain"],
    ["application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"],
    ["text/html", "application/octet-stream"],
    ["TEXT/HTML", "application/octet-stream"],
    ["image/svg+xml", "application/octet-stream"],
    ["application/xhtml+xml", "application/octet-stream"],
    ["application/atom+xml", "application/octet-stream"],
    ["text/xml", "application/octet-stream"],
    ["application/javascript", "application/octet-stream"],
    ["text/javascript", "application/octet-stream"],
    ["text/plain; charset=utf-8", "application/octet-stream"],
    ["text/html;x=text/plain", "application/octet-stream"],
    ["text", "application/octet-stream"],
    ["a/b/c", "application/octet-stream"],
    ["", "application/octet-stream"],
    ["text/pla\u0000in", "application/octet-stream"],
    [" text/plain ", "text/plain"],
  ])("%j → %j", (input, want) => {
    expect(safeMime(input)).toBe(want);
  });

  it("defaults non-strings", () => {
    expect(safeMime(undefined)).toBe("application/octet-stream");
    expect(safeMime(5)).toBe("application/octet-stream");
  });
});

describe("safeDownloadPath", () => {
  const o = "https://hush.example";
  it.each([
    ["/api/secrets/abc/file", "/api/secrets/abc/file"],
    ["https://hush.example/api/secrets/abc/file", "/api/secrets/abc/file"],
    ["/api/secrets/abc/file?x=1", "/api/secrets/abc/file?x=1"],
    ["https://evil.example/api/secrets/abc/file", null],
    ["//evil.example/api/secrets/abc/file", null],
    ["/\t/evil.example/api/secrets/abc/file", null],
    ["/api/secrets\\abc/file", null],
    ["/api/me/secrets", null],
    ["/api/secrets/../me", null],
    ["/api/secrets/a%2F..%2Fb", null],
    ["http://hush.example/api/secrets/abc/file", null],
    ["", null],
    [null, null],
  ])("%j → %j", (url, want) => {
    expect(safeDownloadPath(url, o)).toBe(want);
  });
});
