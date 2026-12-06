import type { PluralMsg } from "./core";

/** The shape a translation of `T` must have: same keys, strings for strings, plural objects for plurals. */
export type Translation<T> = { readonly [K in keyof T]: T[K] extends string ? string : PluralMsg };
