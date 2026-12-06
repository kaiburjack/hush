/**
 * Secret envelope + key schedule (docs/DESIGN.md §1.1, §1.2).
 *
 *   byte 0      version = 0x01
 *   byte 1      flags   (bit0 = password protected)
 *   [16 bytes]  PBKDF2 salt (iff bit0)
 *   12 bytes    AES-GCM IV
 *   rest        AES-GCM(metaKey, iv, json, aad = header before IV)
 */
import { concatBytes, randomBytes, utf8, type Bytes } from "./encoding";
import { parseStrictJSON } from "./strictjson";

export const ENVELOPE_VERSION = 0x01;
/** §1.3: file chunkSize MUST be 1..64 MiB; a sender must not be able to force a huge allocation. */
export const MAX_CHUNK_SIZE = 64 * 1024 * 1024;
export const FLAG_PASSWORD = 0x01;
export const LINK_KEY_BYTES = 32;
export const SALT_BYTES = 16;
export const IV_BYTES = 12;
export const TAG_BYTES = 16;
export const PBKDF2_ITERATIONS = 600_000;

const HKDF_SALT = utf8("hush/v1");

export interface TextPayload {
  v: 1;
  type: "text";
  text: string;
  /** A request reply's MAC (b64u, DESIGN §1.4 "Reply authorisation"), always the last key. */
  replyMac?: string;
}

export interface FilePayload {
  v: 1;
  type: "file";
  name: string;
  mime: string;
  /** Plaintext size in bytes. */
  size: number;
  chunkSize: number;
  /** b64u, 8 bytes. */
  nonce: string;
  /** Optional note shown alongside the file. */
  text?: string;
  /** A request reply's MAC (b64u, DESIGN §1.4 "Reply authorisation"), always the last key. */
  replyMac?: string;
}

export type Payload = TextPayload | FilePayload;

export interface SecretKeys {
  metaKey: CryptoKey;
  fileKey: CryptoKey;
}

export type DecryptFailure =
  | "malformed" // not an envelope we understand
  | "unsupported_version"
  | "password_required" // envelope is password protected and no password given
  | "wrong_key"; // authentication failed: wrong link key and/or password, or tampering

export class DecryptError extends Error {
  readonly reason: DecryptFailure;
  constructor(reason: DecryptFailure, message?: string) {
    super(message ?? reason);
    this.name = "DecryptError";
    this.reason = reason;
  }
}

async function hkdfAesKey(ikm: Bytes, info: string): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: HKDF_SALT, info: utf8(info) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function pbkdf2(password: string, salt: Bytes): Promise<Bytes> {
  // NFC so the same password typed on different keyboards / OSes derives the same key (§1.1).
  const base = await crypto.subtle.importKey("raw", utf8(password.normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    base,
    256,
  );
  return new Uint8Array(bits);
}

/** Derives metaKey and fileKey from the link key and optional password. */
export async function deriveSecretKeys(linkKey: Bytes, password?: string, salt?: Bytes): Promise<SecretKeys> {
  if (linkKey.length !== LINK_KEY_BYTES) throw new Error("Link key must be 32 bytes");
  let ikm: Bytes = linkKey;
  if (password !== undefined) {
    if (!salt || salt.length !== SALT_BYTES) throw new Error("Password derivation needs a 16-byte salt");
    ikm = concatBytes(linkKey, await pbkdf2(password, salt));
  }
  const [metaKey, fileKey] = await Promise.all([hkdfAesKey(ikm, "meta"), hkdfAesKey(ikm, "file")]);
  return { metaKey, fileKey };
}

export function generateLinkKey(): Bytes {
  return randomBytes(LINK_KEY_BYTES);
}

/** Encrypts a payload into an envelope. Returns the derived keys so files can reuse fileKey. */
export async function sealEnvelope(
  payload: Payload,
  linkKey: Bytes,
  password?: string,
): Promise<{ envelope: Bytes; keys: SecretKeys }> {
  const usePassword = password !== undefined && password !== "";
  const salt = usePassword ? randomBytes(SALT_BYTES) : undefined;
  const header = usePassword
    ? concatBytes(new Uint8Array([ENVELOPE_VERSION, FLAG_PASSWORD]), salt!)
    : new Uint8Array([ENVELOPE_VERSION, 0]);
  const keys = await deriveSecretKeys(linkKey, usePassword ? password : undefined, salt);
  const iv = randomBytes(IV_BYTES);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: header },
    keys.metaKey,
    utf8(JSON.stringify(payload)),
  );
  return { envelope: concatBytes(header, iv, new Uint8Array(ct)), keys };
}

/**
 * Exact size of the envelope sealEnvelope produces for a text payload (§1.2): header (plus salt
 * with a password), IV, the payload as UTF-8 JSON (quotes and escapes included) and the GCM tag.
 * This is what the server compares with limits.maxSecretBytes.
 */
export function textEnvelopeBytes(text: string, passwordProtected: boolean): number {
  const payload: TextPayload = { v: 1, type: "text", text }; // same key order as sealSecret
  return 2 + (passwordProtected ? SALT_BYTES : 0) + IV_BYTES + utf8(JSON.stringify(payload)).length + TAG_BYTES;
}

interface ParsedEnvelope {
  header: Bytes;
  passwordProtected: boolean;
  salt?: Bytes;
  iv: Bytes;
  ciphertext: Bytes;
}

function parseEnvelope(env: Bytes): ParsedEnvelope {
  if (env.length < 2) throw new DecryptError("malformed", "Envelope is too short");
  if (env[0] !== ENVELOPE_VERSION) throw new DecryptError("unsupported_version", `Unsupported envelope version ${env[0]}`);
  const flags = env[1]!;
  if ((flags & ~FLAG_PASSWORD) !== 0) throw new DecryptError("malformed", "Unknown envelope flags");
  const passwordProtected = (flags & FLAG_PASSWORD) !== 0;
  const headerLen = 2 + (passwordProtected ? SALT_BYTES : 0);
  if (env.length < headerLen + IV_BYTES + TAG_BYTES) throw new DecryptError("malformed", "Envelope is too short");
  return {
    header: env.slice(0, headerLen),
    passwordProtected,
    salt: passwordProtected ? env.slice(2, headerLen) : undefined,
    iv: env.slice(headerLen, headerLen + IV_BYTES),
    ciphertext: env.slice(headerLen + IV_BYTES),
  };
}

/** True if the envelope requires a password (reads only the header). */
export function envelopeNeedsPassword(env: Bytes): boolean {
  return parseEnvelope(env).passwordProtected;
}

function validatePayload(p: unknown): Payload {
  if (typeof p !== "object" || p === null || Array.isArray(p)) throw new DecryptError("malformed", "Payload is not an object");
  const o = p as Record<string, unknown>;
  if (o.v !== 1) throw new DecryptError("unsupported_version", "Unsupported payload version");
  if (o.type === "text" && typeof o.text === "string") return o as unknown as TextPayload;
  if (
    o.type === "file" &&
    typeof o.name === "string" &&
    typeof o.mime === "string" &&
    typeof o.size === "number" &&
    Number.isSafeInteger(o.size) &&
    o.size >= 0 &&
    typeof o.chunkSize === "number" &&
    Number.isSafeInteger(o.chunkSize) &&
    o.chunkSize >= 1 &&
    o.chunkSize <= MAX_CHUNK_SIZE &&
    typeof o.nonce === "string" &&
    (o.text === undefined || typeof o.text === "string")
  ) {
    return o as unknown as FilePayload;
  }
  throw new DecryptError("malformed", "Payload has an unexpected shape");
}

/** Decrypts an envelope. Throws DecryptError with a specific reason on failure. */
export async function openEnvelope(
  env: Bytes,
  linkKey: Bytes,
  password?: string,
): Promise<{ payload: Payload; keys: SecretKeys }> {
  const parsed = parseEnvelope(env);
  if (parsed.passwordProtected && (password === undefined || password === "")) {
    throw new DecryptError("password_required", "This secret needs a password");
  }
  if (linkKey.length !== LINK_KEY_BYTES) throw new DecryptError("wrong_key", "The decryption key has the wrong length");
  const keys = await deriveSecretKeys(linkKey, parsed.passwordProtected ? password : undefined, parsed.salt);
  let plain: ArrayBuffer;
  try {
    plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: parsed.iv, additionalData: parsed.header },
      keys.metaKey,
      parsed.ciphertext,
    );
  } catch {
    throw new DecryptError("wrong_key", "Decryption failed");
  }
  return { payload: parsePayload(new Uint8Array(plain)), keys };
}

/**
 * Reads decrypted payload JSON exactly as hush-cli does (hushcrypto.ParsePayload): strict JSON
 * (§1.2; no duplicate or case-variant names, valid UTF-8), then the payload's shape.
 */
export function parsePayload(plain: Uint8Array): Payload {
  let json: unknown;
  try {
    json = parseStrictJSON(plain);
  } catch {
    throw new DecryptError("malformed", "Payload is not strict JSON");
  }
  return validatePayload(json);
}
