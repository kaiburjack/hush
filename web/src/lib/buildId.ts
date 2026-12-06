/**
 * The UI build ID, computed at build time (Node only: web/vite.config.ts writes it into
 * dist/index.html as `<meta name="hush-build">`, so a separately hosted UI has it too).
 *
 * Exactly internal/server/assets.go `buildID(loadAssets(dist))`: every file below dist/assets
 * (recursively, hidden files included), as `assets/<path>` with forward slashes, sorted bytewise;
 * SHA-256 over the lines `<path>\0sha384-<base64 of the file's SHA-384>\n`; the first 12 hex
 * characters. testdata/buildid pins one result for both implementations.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

export const BUILD_ID_LEN = 12;

export interface AssetFile {
  /** "assets/…", forward slashes. */
  path: string;
  bytes: Uint8Array;
}

export function buildIdOf(files: AssetFile[]): string {
  const lines = files
    .map((f) => ({ path: Buffer.from(f.path, "utf8"), sri: "sha384-" + createHash("sha384").update(f.bytes).digest("base64") }))
    .sort((a, b) => Buffer.compare(a.path, b.path)); // Go sorts strings bytewise
  const h = createHash("sha256");
  for (const l of lines) h.update(Buffer.concat([l.path, Buffer.from(`\0${l.sri}\n`, "utf8")]));
  return h.digest("hex").slice(0, BUILD_ID_LEN);
}

/** Every file below `<dist>/assets`, like Go's fs.WalkDir (no assets directory: none). */
export function distAssets(dist: string): AssetFile[] {
  const out: AssetFile[] = [];
  const walk = (rel: string) => {
    for (const e of readdirSync(join(dist, rel), { withFileTypes: true })) {
      const p = `${rel}/${e.name}`;
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) out.push({ path: p, bytes: readFileSync(join(dist, p)) });
    }
  };
  if (existsSync(join(dist, "assets"))) walk("assets");
  return out;
}

export function distBuildId(dist: string): string {
  return buildIdOf(distAssets(dist));
}

const META_RE = /<meta\b[^>]*\bname\s*=\s*"hush-build"[^>]*>/gi;

/** index.html with exactly one `<meta name="hush-build" content="id">`, in its head. */
export function withBuildMeta(html: string, id: string): string {
  const tag = `<meta name="hush-build" content="${id}">`;
  const stripped = html.replace(META_RE, "");
  if (!/<\/head>/i.test(stripped)) throw new Error("index.html has no </head>: can't add the build ID");
  return stripped.replace(/<\/head>/i, `${tag}</head>`);
}
