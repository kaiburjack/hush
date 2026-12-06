/**
 * Whether this page can use WebCrypto (H4). Browsers expose crypto.subtle only in secure contexts
 * (HTTPS or localhost): on a plain-HTTP deployment it is undefined, and anything that opened a
 * one-time secret first and decrypted second would destroy it. Pages that encrypt or decrypt
 * check this before doing anything at all.
 */
export type CryptoSupport = "ok" | "insecure" | "missing";

export function cryptoSupport(): CryptoSupport {
  const c = (globalThis as { crypto?: Partial<Crypto> }).crypto;
  const subtle = c?.subtle as Partial<SubtleCrypto> | undefined;
  if (
    typeof c?.getRandomValues === "function" &&
    typeof subtle?.importKey === "function" &&
    typeof subtle.encrypt === "function" &&
    typeof subtle.decrypt === "function"
  ) {
    return "ok";
  }
  return (globalThis as { isSecureContext?: boolean }).isSecureContext === false ? "insecure" : "missing";
}
