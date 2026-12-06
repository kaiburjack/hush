import { afterEach, describe, expect, it, vi } from "vitest";
import { b64uDecode, b64uEncode } from "../crypto/encoding";
import { DecryptError, generateLinkKey, openEnvelope, type FilePayload } from "../crypto/envelope";
import { encryptedSize } from "../crypto/file";
import { UiError } from "../i18n/errors";
import {
  decryptSecret,
  downloadAndDecryptFile,
  encryptedFileSize,
  fetchSecret,
  sealSecret,
  secretLink,
  uploadSealedFile,
  type FetchedSecret,
} from "./secrets";

afterEach(() => vi.unstubAllGlobals());

function bytes(n: number, seed = 3): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i * 31 + seed) & 0xff;
  return out;
}

describe("secretLink", () => {
  it("puts the key in the fragment and encodes the id", () => {
    vi.stubGlobal("window", { location: { origin: "https://secrets.example" } });
    expect(secretLink("abc_-123", "KEY")).toBe("https://secrets.example/s/abc_-123#KEY");
    expect(secretLink("a/b", "K")).toBe("https://secrets.example/s/a%2Fb#K");
  });

  it("omits the fragment in separate-key mode", () => {
    vi.stubGlobal("window", { location: { origin: "http://localhost:1337" } });
    expect(secretLink("abc", null)).toBe("http://localhost:1337/s/abc");
    expect(secretLink("abc", "")).toBe("http://localhost:1337/s/abc");
  });
});

describe("sealSecret", () => {
  it("seals text, with and without a password", async () => {
    const key = generateLinkKey();
    const plain = await sealSecret({ kind: "text", text: "hello" }, key, undefined);
    expect(plain).toMatchObject({ passwordProtected: false, file: null, fileSize: 0 });
    expect(plain.envelopeBytes).toBe(b64uDecode(plain.ciphertext).length);
    expect((await openEnvelope(b64uDecode(plain.ciphertext), key)).payload).toEqual({ v: 1, type: "text", text: "hello" });

    const pw = await sealSecret({ kind: "text", text: "hello" }, key, "pw");
    expect(pw.passwordProtected).toBe(true);
    expect((await openEnvelope(b64uDecode(pw.ciphertext), key, "pw")).payload).toMatchObject({ text: "hello" });

    // An empty password means "no password".
    expect((await sealSecret({ kind: "text", text: "x" }, key, "")).passwordProtected).toBe(false);
  });

  it("seals a file: metadata in the envelope, content in the encrypted blob", async () => {
    const key = generateLinkKey();
    const data = bytes(3000);
    const file = new File([data], "report.pdf", { type: "application/pdf" });
    const phases: string[] = [];
    const sealed = await sealSecret({ kind: "file", file, note: "see p.2" }, key, "pw", (p, d, t) => phases.push(`${p}:${d}/${t}`));
    expect(sealed.file).not.toBeNull();
    expect(sealed.fileSize).toBe(encryptedFileSize(file));
    expect(sealed.fileSize).toBe(encryptedSize(3000));
    expect(phases[0]).toBe("encrypting:0/3000");
    expect(phases.at(-1)).toBe("encrypting:3000/3000");
    const { payload } = await openEnvelope(b64uDecode(sealed.ciphertext), key, "pw");
    expect(payload).toMatchObject({ type: "file", name: "report.pdf", mime: "application/pdf", size: 3000, text: "see p.2" });
    // The envelope must not contain the file bytes.
    expect(sealed.envelopeBytes).toBeLessThan(500);
  });

  it("defaults the name and mime type and omits an empty note", async () => {
    const key = generateLinkKey();
    const sealed = await sealSecret({ kind: "file", file: new File([], ""), note: "" }, key, undefined);
    const { payload } = await openEnvelope(b64uDecode(sealed.ciphertext), key);
    expect(payload).toMatchObject({ name: "file", mime: "application/octet-stream", size: 0 });
    expect(payload).not.toHaveProperty("text");
  });
});

describe("uploadSealedFile", () => {
  it("does nothing for text secrets and insists on an upload token for files", async () => {
    const xhr = vi.fn();
    vi.stubGlobal("XMLHttpRequest", xhr);
    await uploadSealedFile("id", null, { ciphertext: "", envelopeBytes: 0, passwordProtected: false, file: null, fileSize: 0 });
    expect(xhr).not.toHaveBeenCalled();
    await expect(
      uploadSealedFile("id", null, { ciphertext: "", envelopeBytes: 0, passwordProtected: false, file: new Blob([]), fileSize: 16 }),
    ).rejects.toThrow(/upload token/);
  });
});

describe("fetch + decrypt", () => {
  it("fetchSecret decodes the envelope and keeps the download credentials", async () => {
    const key = generateLinkKey();
    const sealed = await sealSecret({ kind: "text", text: "t" }, key, undefined);
    vi.stubGlobal("fetch", vi.fn(async () =>
      Response.json({ ciphertext: sealed.ciphertext, oneTime: true, hasFile: false, fileSize: 0, passwordProtected: false, downloadUrl: null, downloadToken: null }),
    ));
    const f = await fetchSecret("abc");
    expect(f).toMatchObject({ downloadUrl: null, downloadToken: null, oneTime: true, fileSize: 0 });
    expect((await decryptSecret(f, key)).payload).toEqual({ v: 1, type: "text", text: "t" });
    // An empty password string means "none" (the UI's default value).
    expect((await decryptSecret(f, key, "")).payload).toMatchObject({ text: "t" });
  });

  it("tolerates a server that omits downloadToken", async () => {
    vi.stubGlobal("fetch", vi.fn(async () =>
      Response.json({ ciphertext: "AQA", oneTime: false, hasFile: true, fileSize: 1, passwordProtected: false, downloadUrl: "/api/secrets/x/file" }),
    ));
    expect((await fetchSecret("x")).downloadToken).toBeNull();
  });

  it("downloads with the token header and decrypts a file end to end", async () => {
    const key = generateLinkKey();
    const data = bytes(2_500_000); // three 1 MiB chunks
    const sealed = await sealSecret({ kind: "file", file: new File([data], "big.bin") }, key, undefined);
    const encrypted = new Uint8Array(await sealed.file!.arrayBuffer());
    const fetchMock = vi.fn(async (_url: string, _init?: RequestInit) => new Response(encrypted));
    vi.stubGlobal("fetch", fetchMock);
    const fetched: FetchedSecret = {
      envelope: b64uDecode(sealed.ciphertext),
      downloadUrl: "/api/secrets/abc/file",
      downloadToken: "dl",
      fileSize: sealed.fileSize,
      oneTime: true,
    };
    const { payload, keys } = await decryptSecret(fetched, key);
    let last = 0;
    const blob = await downloadAndDecryptFile(fetched, payload as FilePayload, keys, (d) => (last = d));
    expect(new Uint8Array(await blob.arrayBuffer())).toEqual(data);
    expect(last).toBe(sealed.fileSize);
    expect(fetchMock.mock.calls[0]![0]).toBe("/api/secrets/abc/file");
    expect(new Headers(fetchMock.mock.calls[0]![1]!.headers).get("X-Download-Token")).toBe("dl");
  });

  async function fileFixture(n = 5000) {
    const key = generateLinkKey();
    const sealed = await sealSecret({ kind: "file", file: new File([bytes(n)], "f", { type: "text/plain" }) }, key, undefined);
    const encrypted = new Uint8Array(await sealed.file!.arrayBuffer());
    const fetched: FetchedSecret = {
      envelope: b64uDecode(sealed.ciphertext),
      downloadUrl: "/api/secrets/abc/file",
      downloadToken: "t",
      fileSize: sealed.fileSize,
      oneTime: false,
    };
    const { payload, keys } = await decryptSecret(fetched, key);
    return { encrypted, fetched, payload: payload as FilePayload, keys };
  }
  const uiKey = (p: Promise<unknown>) => p.then(() => "resolved", (e: unknown) => (e instanceof UiError ? e.key : `other: ${String(e)}`));

  it("reports a modified download as a decryption failure, and a truncated one as incomplete", async () => {
    const { encrypted, fetched, payload, keys } = await fileFixture();
    vi.stubGlobal("fetch", vi.fn(async () => new Response(encrypted.slice(0, -1))));
    expect(await uiKey(downloadAndDecryptFile(fetched, payload, keys))).toBe("validation.downloadIncomplete");
    const flipped = encrypted.slice();
    flipped[10]! ^= 1;
    vi.stubGlobal("fetch", vi.fn(async () => new Response(flipped)));
    await expect(downloadAndDecryptFile(fetched, payload, keys)).rejects.toBeInstanceOf(DecryptError);
  });

  it("stops as soon as the server sends more bytes than the file can have", async () => {
    const { encrypted, fetched, payload, keys } = await fileFixture();
    const longer = new Uint8Array(encrypted.length + 1000);
    longer.set(encrypted);
    vi.stubGlobal("fetch", vi.fn(async () => new Response(longer)));
    expect(await uiKey(downloadAndDecryptFile(fetched, payload, keys))).toBe("validation.downloadIncomplete");
  });

  it("refuses before downloading when the server's size disagrees with the metadata", async () => {
    const { encrypted, fetched, payload, keys } = await fileFixture();
    const fetchMock = vi.fn(async () => new Response(encrypted));
    vi.stubGlobal("fetch", fetchMock);
    expect(await uiKey(downloadAndDecryptFile({ ...fetched, fileSize: fetched.fileSize + 16 }, payload, keys))).toBe("validation.sizeMismatch");
    expect(await uiKey(downloadAndDecryptFile(fetched, { ...payload, size: payload.size - 1 }, keys))).toBe("validation.sizeMismatch");
    expect(await uiKey(downloadAndDecryptFile(fetched, { ...payload, size: -1 }, keys))).toBe("validation.sizeMismatch");
    expect(await uiKey(downloadAndDecryptFile(fetched, { ...payload, size: 1.5 }, keys))).toBe("validation.sizeMismatch");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    "https://evil.example/api/secrets/abc/file",
    "//evil.example/api/secrets/abc/file",
    "/\t/evil.example/api/secrets/abc/file",
    "/api/secrets/abc/file\n",
    "/api\\secrets/abc/file",
    "/api/me/secrets",
    "/auth/logout",
    "/api/secrets/../me/secrets",
    "/api/secrets/abc%2F..%2F..%2Fme/file",
    "javascript:alert(1)",
    "http://user:pw@localhost/api/secrets/abc/file",
  ])("refuses the download location %j without fetching", async (url) => {
    const { encrypted, fetched, payload, keys } = await fileFixture(100);
    const fetchMock = vi.fn(async () => new Response(encrypted));
    vi.stubGlobal("fetch", fetchMock);
    expect(await uiKey(downloadAndDecryptFile({ ...fetched, downloadUrl: url }, payload, keys))).toBe("validation.badDownloadUrl");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("decrypts into a blob with a safe MIME type", async () => {
    const { encrypted, fetched, payload, keys } = await fileFixture(100);
    vi.stubGlobal("fetch", vi.fn(async () => new Response(encrypted)));
    expect((await downloadAndDecryptFile(fetched, payload, keys)).type).toBe("text/plain");
    vi.stubGlobal("fetch", vi.fn(async () => new Response(encrypted)));
    const html = await downloadAndDecryptFile(fetched, { ...payload, mime: "text/html" }, keys);
    expect(html.type).toBe("application/octet-stream");
    expect(html.size).toBe(100);
  });

  it("refuses to download without a URL", async () => {
    const key = generateLinkKey();
    const sealed = await sealSecret({ kind: "file", file: new File([bytes(10)], "f") }, key, undefined);
    const fetched: FetchedSecret = { envelope: b64uDecode(sealed.ciphertext), downloadUrl: null, downloadToken: null, fileSize: 0, oneTime: false };
    const { payload, keys } = await decryptSecret(fetched, key);
    await expect(downloadAndDecryptFile(fetched, payload as FilePayload, keys)).rejects.toThrow(/download link/);
  });

  it("never sends the link key anywhere", async () => {
    const key = generateLinkKey();
    const fetchMock = vi.fn(async () => Response.json({ ciphertext: "AQA", oneTime: false, hasFile: false, fileSize: 0, passwordProtected: false, downloadUrl: null }));
    vi.stubGlobal("fetch", fetchMock);
    await fetchSecret("abc");
    expect(JSON.stringify(fetchMock.mock.calls)).not.toContain(b64uEncode(key));
  });
});
