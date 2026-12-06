// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { b64uEncode, randomBytes } from "../crypto/encoding";
import {
  ImportError,
  REQUESTS_CHANGED,
  exportRequest,
  forgetRequest,
  hasLegacyRequest,
  listRequests,
  loadRequest,
  parseImport,
  parseStoredRequest,
  codePoints,
  hasControlChars,
  replaceRequestKeys,
  saveRequest,
  trimAscii,
  updateRequest,
  type StoredRequest,
} from "./requestStore";
import { describeError } from "../i18n/errors";

function rec(over: Partial<StoredRequest> = {}): StoredRequest {
  const pub = randomBytes(1250);
  pub[0] = 2;
  return {
    v: 2,
    id: "req_" + b64uEncode(randomBytes(9)),
    privateKey: b64uEncode(randomBytes(138)),
    pqSeed: b64uEncode(randomBytes(64)),
    publicKey: b64uEncode(pub),
    manageToken: b64uEncode(randomBytes(20)),
    labelKey: b64uEncode(randomBytes(32)),
    label: "DB password",
    createdAt: "2026-01-01T00:00:00.000Z",
    expiresAt: "2026-01-08T00:00:00.000Z",
    ...over,
  };
}

beforeEach(() => localStorage.clear());
afterEach(() => vi.restoreAllMocks());

describe("parseStoredRequest", () => {
  it("accepts a complete record and normalises flags", () => {
    const r = rec({ collected: true });
    expect(parseStoredRequest(JSON.parse(JSON.stringify(r)))).toEqual(r);
    expect(parseStoredRequest({ ...r, collected: false })).not.toHaveProperty("collected");
    // Every request has a label key (reply token and reply MAC come from it, §1.4).
    expect(parseStoredRequest({ ...rec(), labelKey: null, label: "" })).toBeNull();
    expect(parseStoredRequest({ ...rec(), labelKey: undefined })).toBeNull();
  });

  it("drops unknown properties (no prototype or extra-field smuggling)", () => {
    const parsed = parseStoredRequest({ ...rec(), extra: "x", __proto__: { polluted: true } });
    expect(parsed).not.toHaveProperty("extra");
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("caps the cached label at 500 characters", () => {
    expect(parseStoredRequest(rec({ label: "x".repeat(2000) }))!.label).toHaveLength(500);
  });

  const r = rec();
  const broken: [string, unknown][] = [
    ["null", null],
    ["string", "x"],
    ["array", []],
    ["v1 record", { ...r, v: 1 }],
    ["future version", { ...r, v: 3 }],
    ["missing pqSeed", { ...r, pqSeed: undefined }],
    ["short pqSeed", { ...r, pqSeed: b64uEncode(randomBytes(32)) }],
    ["pqSeed not b64u", { ...r, pqSeed: "***" }],
    ["v1 65-byte public key", { ...r, publicKey: b64uEncode(Uint8Array.of(4, ...randomBytes(64))) }],
    ["public key wrong version byte", { ...r, publicKey: b64uEncode(Uint8Array.of(1, ...randomBytes(1249))) }],
    ["short id", { ...r, id: "abc" }],
    ["id with slash", { ...r, id: "abcdefgh/../x" }],
    ["id too long", { ...r, id: "a".repeat(65) }],
    ["private key not b64u", { ...r, privateKey: "***" }],
    ["empty private key", { ...r, privateKey: "" }],
    ["public key wrong length", { ...r, publicKey: b64uEncode(randomBytes(33)) }],
    ["short manage token", { ...r, manageToken: "short" }],
    ["label key wrong length", { ...r, labelKey: b64uEncode(randomBytes(16)) }],
    ["label key number", { ...r, labelKey: 5 }],
    ["label not string", { ...r, label: 1 }],
    ["missing createdAt", { ...r, createdAt: undefined }],
    ["missing expiresAt", { ...r, expiresAt: undefined }],
    ["collected not bool", { ...r, collected: "yes" }],
    ["cancelled not bool", { ...r, cancelled: 1 }],
  ];
  it.each(broken)("rejects %s", (_name, value) => {
    expect(parseStoredRequest(value)).toBeNull();
  });
});

describe("storage", () => {
  it("saves, loads, updates and forgets, notifying listeners each time", () => {
    const events = vi.fn();
    window.addEventListener(REQUESTS_CHANGED, events);
    const r = rec();
    saveRequest(r);
    expect(loadRequest(r.id)).toEqual(r);
    updateRequest(r.id, { collected: true });
    expect(loadRequest(r.id)?.collected).toBe(true);
    updateRequest(r.id, { cancelled: true });
    expect(loadRequest(r.id)).toMatchObject({ collected: true, cancelled: true });
    forgetRequest(r.id);
    expect(loadRequest(r.id)).toBeNull();
    expect(events).toHaveBeenCalledTimes(4);
    window.removeEventListener(REQUESTS_CHANGED, events);
  });

  it("updateRequest on an unknown id is a no-op", () => {
    updateRequest("doesnotexist", { collected: true });
    expect(localStorage.length).toBe(0);
  });

  it("stores under hush:req:{id} as JSON, never anything else", () => {
    const r = rec();
    saveRequest(r);
    expect(localStorage.length).toBe(1);
    expect(JSON.parse(localStorage.getItem("hush:req:" + r.id)!)).toEqual(r);
  });

  it("ignores corrupt, mismatched and foreign entries", () => {
    const good = rec();
    saveRequest(good);
    localStorage.setItem("hush:req:corruptxx", "{not json");
    const other = rec();
    localStorage.setItem("hush:req:mismatch1", JSON.stringify(other)); // id in key ≠ id in record
    localStorage.setItem("unrelated", JSON.stringify(rec()));
    localStorage.setItem("hush:frag:/x", "abc");
    expect(loadRequest("corruptxx")).toBeNull();
    expect(loadRequest("mismatch1")).toBeNull();
    expect(listRequests().map((x) => x.id)).toEqual([good.id]);
  });

  it("lists newest first", () => {
    const a = rec({ createdAt: "2026-01-01T00:00:00Z" });
    const b = rec({ createdAt: "2026-03-01T00:00:00Z" });
    const c = rec({ createdAt: "2026-02-01T00:00:00Z" });
    [a, b, c].forEach(saveRequest);
    expect(listRequests().map((x) => x.id)).toEqual([b.id, c.id, a.id]);
  });

  it("degrades gracefully when storage throws (private mode, quota, disabled)", () => {
    const boom = () => {
      throw new DOMException("denied", "SecurityError");
    };
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(boom);
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(boom);
    vi.spyOn(Storage.prototype, "removeItem").mockImplementation(boom);
    vi.spyOn(Storage.prototype, "key").mockImplementation(boom);
    const r = rec();
    expect(() => saveRequest(r)).not.toThrow();
    expect(loadRequest(r.id)).toBeNull();
    expect(() => forgetRequest(r.id)).not.toThrow();
    expect(() => updateRequest(r.id, { collected: true })).not.toThrow();
    expect(listRequests()).toEqual([]);
  });
});

describe("export / import", () => {
  it("round-trips through export text, tolerating surrounding whitespace", () => {
    const r = rec();
    expect(parseImport("\n  " + exportRequest(r) + "  \n")).toEqual(r);
  });

  it("explains invalid JSON and incomplete data differently", () => {
    expect(() => parseImport("not json")).toThrow(ImportError);
    expect(() => parseImport("not json")).toThrow(/isn't valid export data/);
    expect(() => parseImport("{}")).toThrow(/incomplete or damaged/);
    expect(() => parseImport(JSON.stringify({ ...rec(), privateKey: "" }))).toThrow(/incomplete or damaged/);
  });

  it("reads export text as strictly as hush-cli does (§1.2): no duplicate or case-variant names", () => {
    const text = exportRequest(rec());
    // JSON.parse would take the last of each; the CLI refuses both, and so does the import.
    expect(() => parseImport(text.replace(/^\{/, '{"id":"other",'))).toThrow(/isn't valid export data/);
    expect(() => parseImport(text.replace(/^\{/, '{"LabelKey":"x",'))).toThrow(/isn't valid export data/);
    expect(() => parseImport(text + " {}")).toThrow(/isn't valid export data/);
    expect(() => parseImport("\uFEFF" + text)).toThrow(/isn't valid export data/);
  });

  it("re-importing the same key is allowed (idempotent)", () => {
    const r = rec();
    saveRequest(r);
    expect(parseImport(exportRequest({ ...r, collected: true }))).toMatchObject({ id: r.id, collected: true });
  });

  it("refuses to replace a stored request with a different private key or ML-KEM seed", () => {
    const r = rec();
    saveRequest(r);
    const swapped = { ...r, privateKey: b64uEncode(randomBytes(138)) };
    expect(() => parseImport(exportRequest(swapped))).toThrow(/different key/);
    const seedSwapped = { ...r, pqSeed: b64uEncode(randomBytes(64)) };
    expect(() => parseImport(exportRequest(seedSwapped))).toThrow(/different key/);
    expect(loadRequest(r.id)).toEqual(r);
  });

  it("rejects an old v1 (P-256-only) export with an explanation", () => {
    const { pqSeed: _drop, ...rest } = rec();
    const v1 = { ...rest, v: 1, publicKey: b64uEncode(Uint8Array.of(4, ...randomBytes(64))) };
    expect(() => parseImport(JSON.stringify(v1))).toThrow(ImportError);
    expect(() => parseImport(JSON.stringify(v1))).toThrow(/older version/);
  });

  it("ignores a v1 record left in storage, but reports it as legacy", () => {
    const { pqSeed: _drop, ...rest } = rec();
    localStorage.setItem("hush:req:" + rest.id, JSON.stringify({ ...rest, v: 1 }));
    expect(loadRequest(rest.id)).toBeNull();
    expect(listRequests()).toEqual([]);
    expect(hasLegacyRequest(rest.id)).toBe(true);
    expect(hasLegacyRequest("unknown-id-123")).toBe(false);
  });

  it("exports exactly the stored record", () => {
    const r = rec({ cancelled: true });
    expect(JSON.parse(exportRequest(r))).toEqual(r);
  });
});

describe("storage failures and bad dates (bug hunt #5, #10)", () => {
  it("saveRequest reports a refused write instead of swallowing it", () => {
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("full", "QuotaExceededError");
    });
    expect(saveRequest(rec())).toBe(false);
  });

  it("saveRequest returns true when stored", () => {
    const r = rec();
    expect(saveRequest(r)).toBe(true);
    expect(loadRequest(r.id)).toEqual(r);
  });

  it.each(["next week", "", "2026-02-31T99:99:99Z", "x".repeat(100)])("rejects createdAt/expiresAt %j", (d) => {
    expect(parseStoredRequest({ ...rec(), createdAt: d })).toBeNull();
    expect(parseStoredRequest({ ...rec(), expiresAt: d })).toBeNull();
    expect(() => parseImport(JSON.stringify({ ...rec(), expiresAt: d }))).toThrow(ImportError);
  });

  it("keeps an optional plaintext note and rejects a non-string one", () => {
    expect(parseStoredRequest(rec({ note: "bring coffee" }))?.note).toBe("bring coffee");
    expect(parseStoredRequest({ ...rec(), note: 5 })).toBeNull();
  });

  it("updateRequest can swap the key pair (Replace key pair)", () => {
    const r = rec();
    saveRequest(r);
    const pqSeed = b64uEncode(randomBytes(64));
    expect(updateRequest(r.id, { privateKey: "QUJD", pqSeed, publicKey: r.publicKey })).toBe(true);
    expect(loadRequest(r.id)).toMatchObject({ privateKey: "QUJD", pqSeed });
  });
});

function newKeys() {
  const pub = randomBytes(1250);
  pub[0] = 2;
  return { privateKey: b64uEncode(randomBytes(138)), pqSeed: b64uEncode(randomBytes(64)), publicKey: b64uEncode(pub) };
}

describe("replaceRequestKeys (store first, then tell the server)", () => {
  it("stores the new keys before the PUT, so this browser can always open the reply", async () => {
    const r = rec();
    saveRequest(r);
    const next = newKeys();
    const put = vi.fn(async (pub: string) => {
      // At PUT time the new keys are already safely stored.
      expect(loadRequest(r.id)).toMatchObject(next);
      expect(pub).toBe(next.publicKey);
    });
    const res = await replaceRequestKeys(r.id, next, put);
    expect(res).toMatchObject({ ok: true, rec: { ...r, ...next } });
    expect(put).toHaveBeenCalledTimes(1);
    expect(JSON.parse(exportRequest(loadRequest(r.id)!))).toMatchObject(next);
  });

  it("aborts BEFORE the PUT when the browser refuses to store the new keys (quota)", async () => {
    const r = rec();
    saveRequest(r);
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("full", "QuotaExceededError");
    });
    const put = vi.fn(async () => undefined);
    expect(await replaceRequestKeys(r.id, newKeys(), put)).toEqual({ ok: false, reason: "store" });
    expect(put).not.toHaveBeenCalled();
    expect(loadRequest(r.id)).toEqual(r);
  });

  it("aborts when a write is silently dropped (the old value is still there)", async () => {
    const r = rec();
    saveRequest(r);
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => undefined);
    const put = vi.fn(async () => undefined);
    expect(await replaceRequestKeys(r.id, newKeys(), put)).toEqual({ ok: false, reason: "store" });
    expect(put).not.toHaveBeenCalled();
    expect(loadRequest(r.id)).toEqual(r);
  });

  it("puts the old keys back when the server refuses the new key", async () => {
    const r = rec();
    saveRequest(r);
    const refused = new Error("409");
    const res = await replaceRequestKeys(r.id, newKeys(), async () => Promise.reject(refused), async () => r.publicKey);
    expect(res).toEqual({ ok: false, reason: "server", error: refused, restored: true, confirmed: true, old: r });
    expect(loadRequest(r.id)).toEqual(r);
  });

  it("keeps the new keys when the PUT's answer was lost but the server has the new key", async () => {
    const r = rec();
    saveRequest(r);
    const next = newKeys();
    const res = await replaceRequestKeys(r.id, next, async () => Promise.reject(new Error("timeout")), async () => next.publicKey);
    expect(res.ok).toBe(true);
    expect(loadRequest(r.id)).toMatchObject(next);
  });

  it("restores the old keys (unconfirmed) when the server can't be asked", async () => {
    const r = rec();
    saveRequest(r);
    const res = await replaceRequestKeys(r.id, newKeys(), async () => Promise.reject(new Error("timeout")), async () => Promise.reject(new Error("down")));
    expect(res).toMatchObject({ ok: false, reason: "server", restored: true, confirmed: false });
    expect(loadRequest(r.id)).toEqual(r);
  });

  it("hands back the old record for export when it can't be restored", async () => {
    const r = rec();
    saveRequest(r);
    const real = Storage.prototype.setItem;
    let writes = 0;
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(function (this: Storage, k: string, v: string) {
      if (++writes > 1) throw new DOMException("full", "QuotaExceededError");
      real.call(this, k, v);
    });
    const res = await replaceRequestKeys(r.id, newKeys(), async () => Promise.reject(new Error("500")));
    expect(res).toMatchObject({ ok: false, reason: "server", restored: false, old: r });
  });

  it("refuses when the request isn't stored here", async () => {
    const put = vi.fn(async () => undefined);
    expect(await replaceRequestKeys("req_missing01", newKeys(), put)).toEqual({ ok: false, reason: "store" });
    expect(put).not.toHaveBeenCalled();
  });
});

describe("request text rules (W5.4)", () => {
  it("counts Unicode code points, not UTF-16 units", () => {
    expect(codePoints("abc")).toBe(3);
    expect(codePoints("密码")).toBe(2);
    expect(codePoints("😀😀")).toBe(2); // 4 UTF-16 units
    expect("😀😀".length).toBe(4);
    expect(codePoints("")).toBe(0);
  });

  it("rejects control characters except tab and line feed", () => {
    expect(hasControlChars("line\nnext\ttab")).toBe(false);
    expect(hasControlChars("ok 密码 😀")).toBe(false);
    for (const c of ["\u0000", "\u0007", "\r", "\u000b", "\u001b", "\u007f", "\u0085", "\u009f"]) {
      expect(hasControlChars(`a${c}b`), JSON.stringify(c)).toBe(true);
    }
  });

  it("trims ASCII whitespace only from pasted exports (never NBSP or a BOM)", () => {
    expect(trimAscii(" \t\n x \r\n")).toBe("x");
    expect(trimAscii("\u00a0x\ufeff")).toBe("\u00a0x\ufeff");
    const r = rec();
    expect(() => parseImport("\u00a0" + exportRequest(r))).toThrow(ImportError);
  });
});

describe("import errors are translated when shown", () => {
  it("carries a catalog key; English message, German on request", () => {
    let err: unknown;
    try {
      parseImport("{}");
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ImportError);
    expect((err as ImportError).key).toBe("request.importDamaged");
    expect(describeError(err, {}, "en")).toBe("That export is incomplete or damaged.");
    expect(describeError(err, {}, "de")).toBe("Dieser Export ist unvollständig oder beschädigt.");
  });
});
