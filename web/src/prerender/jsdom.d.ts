/** The part of jsdom (a dev dependency without bundled types) the build's prerender uses (vite.config.ts). */
declare module "jsdom" {
  export class JSDOM {
    constructor(html: string, options?: { url?: string; pretendToBeVisual?: boolean });
    readonly window: Window & typeof globalThis & { close(): void };
  }
}
