/** Unit tests run in English regardless of the machine's locale (German has its own tests). */
import { options } from "preact";
import { afterEach } from "vitest";
import { setLang } from "../i18n/core";
import { heldSecrets } from "../lib/heldSecrets";

setLang("en");

// Preact runs effects after the next paint (requestAnimationFrame, or a 35 ms timeout). jsdom never
// paints, so in tests that only turns into a timer delay, which fake-timer tests can outrun (an
// interval advanced before the effect that clears it ran). Here they run right after the render
// instead, as React's do in tests. The real timing is covered by the e2e suite in real browsers.
options.requestAnimationFrame = (flush) => queueMicrotask(flush);

// Secrets held for a page the user left (SecretOpener) must not leak into the next test.
afterEach(() => heldSecrets.clear());
