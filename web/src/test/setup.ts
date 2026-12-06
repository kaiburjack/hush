/** Unit tests run in English regardless of the machine's locale (German has its own tests). */
import { afterEach } from "vitest";
import { setLang } from "../i18n/core";
import { heldSecrets } from "../lib/heldSecrets";

setLang("en");

// Secrets held for a page the user left (SecretOpener) must not leak into the next test.
afterEach(() => heldSecrets.clear());
