import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { applyThemeChoice, storedTheme } from "./config";
import "./styles.css";

// Apply a saved light/dark choice before the first paint (the server may later disable the switcher).
const saved = storedTheme();
if (saved) applyThemeChoice(saved);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
