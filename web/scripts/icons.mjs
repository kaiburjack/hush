// Writes the installed app's icons (public/*.png) from the favicon's design, rendered by the
// locally installed Google Chrome. The PNGs are committed; run this again after changing
// public/favicon.svg (and adjust GLYPH and the colors below to match it):
//
//   node scripts/icons.mjs
//
// - icon-192.png, icon-512.png: the favicon as it is (rounded corners, transparent outside);
// - icon-maskable-512.png: full bleed, the glyph inside the safe zone (a circle of 40 % of the
//   size), for platforms that cut their own shape (Android);
// - apple-touch-icon.png (180 px): full bleed, no transparency (iOS rounds the corners itself).
import { chromium } from "@playwright/test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const dir = resolve(import.meta.dirname, "../public");
const favicon = readFileSync(resolve(dir, "favicon.svg"), "utf8");
const BG = "#0f6e6a";
const GLYPH =
  '<rect x="6" y="9.5" width="20" height="13" rx="2" fill="none" stroke="#fff" stroke-width="2"/>' +
  '<path d="M7.5 11 16 17.5 24.5 11" fill="none" stroke="#fff" stroke-width="2" stroke-linejoin="round"/>';
const square = (scale) =>
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" fill="${BG}"/>` +
  `<g transform="translate(16 16) scale(${scale}) translate(-16 -16)">${GLYPH}</g></svg>`;

const icons = [
  { file: "icon-192.png", size: 192, svg: favicon },
  { file: "icon-512.png", size: 512, svg: favicon },
  { file: "icon-maskable-512.png", size: 512, svg: square(0.8) },
  { file: "apple-touch-icon.png", size: 180, svg: square(1) },
];

const browser = await chromium.launch({ channel: "chrome" });
try {
  for (const { file, size, svg } of icons) {
    const page = await browser.newPage({ viewport: { width: size, height: size } });
    const src = "data:image/svg+xml;base64," + Buffer.from(svg).toString("base64");
    await page.setContent(`<style>html,body{margin:0;background:transparent}</style><img src="${src}" width="${size}" height="${size}">`);
    await page.locator("img").evaluate((img) => img.decode());
    await page.screenshot({ path: resolve(dir, file), omitBackground: true });
    await page.close();
    console.log(`public/${file} (${size} px)`);
  }
} finally {
  await browser.close();
}
