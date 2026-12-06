/**
 * Compile-time parity check between the catalogs: `tsc` fails, naming the key, when de.ts is
 * missing a key, has an extra one, or uses different placeholders than en.ts.
 */
import type { Placeholders } from "./core";
import type { de } from "./de";
import type { en } from "./en";

type En = typeof en;
type De = typeof de;
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
type PlaceholderMismatch = {
  [K in keyof En & keyof De]: Same<Placeholders<En[K]>, Placeholders<De[K]>> extends true ? never : K;
}[keyof En & keyof De];
type ShapeMismatch = {
  [K in keyof En & keyof De]: Same<En[K] extends string ? "s" : "p", De[K] extends string ? "s" : "p"> extends true ? never : K;
}[keyof En & keyof De];

export const missingInDe: { [K in Exclude<keyof En, keyof De>]: "missing in de.ts" } = {};
export const extraInDe: { [K in Exclude<keyof De, keyof En>]: "not in en.ts" } = {};
export const placeholderMismatch: { [K in PlaceholderMismatch]: "placeholders differ between en.ts and de.ts" } = {};
export const pluralMismatch: { [K in ShapeMismatch]: "plural in one language only" } = {};
