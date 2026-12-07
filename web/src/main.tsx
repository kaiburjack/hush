import { render } from "preact";
import { App } from "./App";
import { applyThemeChoice, preloadConfig, storedTheme } from "./config";
import "./styles.css";

const root = document.getElementById("root")!;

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
