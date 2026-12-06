import { describe, expect, it } from "vitest";
import type { AppConfig } from "../api";
import { testConfig } from "../test/server";
import { createLimit, replyLimit, signInLimit } from "./limits";

const cfg = (over: { limits?: Partial<AppConfig["limits"]>; auth?: boolean; user?: boolean }) => {
  const base = testConfig();
  return {
    ...base,
    auth: { ...base.auth, enabled: over.auth ?? true },
    user: over.user ? ({ email: "a@example.com" } as AppConfig["user"]) : null,
    limits: { ...base.limits, maxSecretBytes: 65536, maxSecretBytesSignedIn: 1 << 20, ...over.limits },
  };
};

describe("text limits", () => {
  it("new secrets use the caller's limit; replies always the signed-in one", () => {
    const anon = cfg({});
    expect(createLimit(anon)).toBe(65536);
    expect(replyLimit(anon)).toBe(1 << 20);
  });

  it("offers signing in only when signed out, sign-in exists, and it raises the limit", () => {
    expect(signInLimit(cfg({}))).toBe(1 << 20);
    expect(signInLimit(cfg({ user: true, limits: { maxSecretBytes: 1 << 20 } }))).toBeNull();
    expect(signInLimit(cfg({ auth: false }))).toBeNull();
    expect(signInLimit(cfg({ limits: { maxSecretBytesSignedIn: 65536 } }))).toBeNull();
  });

  it("an older server without maxSecretBytesSignedIn: maxSecretBytes applies everywhere", () => {
    const older = cfg({ limits: { maxSecretBytesSignedIn: undefined } });
    expect(createLimit(older)).toBe(65536);
    expect(replyLimit(older)).toBe(65536);
    expect(signInLimit(older)).toBeNull();
  });
});
