import { render } from "preact";
import { App } from "./App";
import { applyThemeChoice, preloadConfig, storedTheme } from "./config";
import { registerServiceWorker } from "./lib/sw";
import "./styles.css";

const root = document.getElementById("root")!;
// Served by Hush (it embeds the config; api.ts takes it out on the first load), so under Hush's
// CSP, which allows the service worker's Trusted Types policy (lib/sw.ts).
const fromHush = document.getElementById("hush-config") !== null;

async function start() {
  if (root.firstChild) {
    // A prerendered first view (src/prerender), drawn by the boot script with the theme and the
    // language already applied. The app's first render draws the same view over it, so it waits
    // for the config rather than showing a loading state, and Preact's own render() patches the
    // prerendered nodes in place (compat's createRoot() would clear them first).
    await preloadConfig();
  } else {
    // Apply a saved light/dark choice before the first paint (the server may later disable the switcher).
    const saved = storedTheme();
    if (saved) applyThemeChoice(saved);
  }
  render(<App />, root);
}

void start();
if (import.meta.env.PROD && fromHush) registerServiceWorker();
