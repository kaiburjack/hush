import { describe, expect, it } from "vitest";
import { isValidEmail } from "./email";

describe("isValidEmail (server rule)", () => {
  it.each(["bob@example.com", "a.b+tag@sub.example.co", "x_y-z@a-b.example", "o'neil@example.org", `${"a".repeat(64)}@example.com`])(
    "accepts %s",
    (s) => expect(isValidEmail(s)).toBe(true),
  );
  it.each([
    "",
    "bob",
    "bob@localhost",
    ".bob@example.com",
    "bob.@example.com",
    "b..ob@example.com",
    "bob@@example.com",
    "a@b@example.com",
    '"bob"@example.com',
    "bob smith@example.com",
    "bob@-example.com",
    "bob@example-.com",
    "bob@exa_mple.com",
    "bob@example..com",
    "bob@example.com.",
    "bób@example.com",
    "bob@exämple.com",
    "bob@example.com\n",
    `${"a".repeat(65)}@example.com`,
    `a@${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(63)}.${"e".repeat(60)}.com`,
  ])("rejects %j", (s) => expect(isValidEmail(s)).toBe(false));
});
