/**
 * The EFF wordlist, fetched on demand (web/vite.config.ts, plugin "hush-wordlist"). In a build:
 * the hashed file next to the bundle (assets/wordlist-<hash>.txt) and its Subresource Integrity;
 * in dev and tests: a loader for the same text.
 */
declare module "virtual:hush-wordlist" {
  export const wordlist: { file: string; integrity: string } | { load: () => Promise<string> };
}
declare module "virtual:hush-wordlist-words" {
  const words: string;
  export default words;
}
