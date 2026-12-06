/**
 * Secret requests (docs/DESIGN.md §1.4): a hybrid P-256 ECDH + ML-KEM-768 (FIPS 203) key exchange,
 * combined with HKDF into the 32-byte link key of the reply. The reply stays confidential as long
 * as *either* algorithm holds ("harvest now, decrypt later" protection).
 *
 * P-256, HKDF and SHA-256 come from WebCrypto. ML-KEM comes from @noble/post-quantum (pure JS,
 * no WebAssembly, so the CSP stays `script-src 'self'`). It is bundled normally (~7 KB gzipped):
 * a lazy chunk would save little and could go missing in an open tab after a server upgrade.
 */
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { b64uDecode, b64uEncode, concatBytes, randomBytes, utf8, type Bytes } from "./encoding";
import { LINK_KEY_BYTES, generateLinkKey, openEnvelope, sealEnvelope, type Payload, type TextPayload } from "./envelope";

const EC = { name: "ECDH", namedCurve: "P-256" } as const;
export const REQUEST_KEY_VERSION = 0x02;
export const P256_PUBLIC_KEY_BYTES = 65;
export const MLKEM_PUBLIC_KEY_BYTES = 1184;
export const MLKEM_CIPHERTEXT_BYTES = 1088;
export const MLKEM_SEED_BYTES = 64;
/** 0x02 || P-256 public key (65) || ML-KEM-768 encapsulation key (1184). */
export const REQUEST_PUBLIC_KEY_BYTES = 1 + P256_PUBLIC_KEY_BYTES + MLKEM_PUBLIC_KEY_BYTES;
/** 0x02 || ephemeral P-256 public key (65) || ML-KEM-768 ciphertext (1088). */
export const RESPONSE_KEY_MATERIAL_BYTES = 1 + P256_PUBLIC_KEY_BYTES + MLKEM_CIPHERTEXT_BYTES;
const HKDF_INFO_PREFIX = "hush/v2 request ";
/** b64u(SHA-256(requestPublicKey)): the full 256 bits, 43 characters. */
export const FINGERPRINT_CHARS = 43;
const FINGERPRINT_RE = new RegExp(`^[A-Za-z0-9_-]{${FINGERPRINT_CHARS}}$`);

export interface RequestKeyPair {
  /** requestPublicKey (§1.4): 0x02 || P-256 raw || ML-KEM-768 encapsulation key, 1250 bytes. */
  publicKey: Bytes;
  /** PKCS#8 P-256 private key. */
  ecPrivateKeyPkcs8: Bytes;
  /** 64-byte ML-KEM-768 seed d || z. */
  pqSeed: Bytes;
}

export class RequestKeyError extends Error {}

/** Builds the public key from the P-256 raw public key and the ML-KEM seed. */
async function publicKeyFrom(ecPublicRaw: Bytes, pqSeed: Bytes): Promise<Bytes> {
  if (pqSeed.length !== MLKEM_SEED_BYTES) throw new RequestKeyError("Invalid ML-KEM seed");
  const { publicKey: ek } = ml_kem768.keygen(pqSeed.slice());
  return concatBytes(Uint8Array.of(REQUEST_KEY_VERSION), ecPublicRaw, ek);
}

export async function generateRequestKeyPair(): Promise<RequestKeyPair> {
  const kp = await crypto.subtle.generateKey(EC, true, ["deriveBits"]);
  const [pub, priv] = await Promise.all([
    crypto.subtle.exportKey("raw", kp.publicKey),
    crypto.subtle.exportKey("pkcs8", kp.privateKey),
  ]);
  const pqSeed = randomBytes(MLKEM_SEED_BYTES);
  return {
    publicKey: await publicKeyFrom(new Uint8Array(pub), pqSeed),
    ecPrivateKeyPkcs8: new Uint8Array(priv),
    pqSeed,
  };
}

function importP256Public(raw: Bytes): Promise<CryptoKey> {
  if (raw.length !== P256_PUBLIC_KEY_BYTES || raw[0] !== 0x04) {
    throw new RequestKeyError("Invalid P-256 public key");
  }
  return crypto.subtle.importKey("raw", raw, EC, true, []);
}

/** Splits a requestPublicKey; throws RequestKeyError on any other version or length. */
export function parseRequestPublicKey(pub: Bytes): { ecPublic: Bytes; pqPublic: Bytes } {
  if (pub.length !== REQUEST_PUBLIC_KEY_BYTES || pub[0] !== REQUEST_KEY_VERSION) {
    throw new RequestKeyError("Unsupported request key (expected a hybrid P-256 + ML-KEM-768 key)");
  }
  return { ecPublic: pub.subarray(1, 1 + P256_PUBLIC_KEY_BYTES), pqPublic: pub.subarray(1 + P256_PUBLIC_KEY_BYTES) };
}

/** Splits a responseKeyMaterial; throws RequestKeyError on any other version or length. */
export function parseResponseKeyMaterial(material: Bytes): { ephPublic: Bytes; pqCiphertext: Bytes } {
  if (material.length !== RESPONSE_KEY_MATERIAL_BYTES || material[0] !== REQUEST_KEY_VERSION) {
    throw new RequestKeyError("Unsupported reply key material");
  }
  return {
    ephPublic: material.subarray(1, 1 + P256_PUBLIC_KEY_BYTES),
    pqCiphertext: material.subarray(1 + P256_PUBLIC_KEY_BYTES),
  };
}

/** K = HKDF-SHA256(ssPQ || ssEC, salt = SHA-256(requestPublicKey || responseKeyMaterial), info = "hush/v2 request " || id). */
async function combine(requestId: string, ssPQ: Uint8Array, ssEC: Uint8Array, requestPublicKey: Uint8Array, material: Uint8Array): Promise<Bytes> {
  const salt = new Uint8Array(await crypto.subtle.digest("SHA-256", concatBytes(requestPublicKey, material)));
  const hk = await crypto.subtle.importKey("raw", concatBytes(ssPQ, ssEC), "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: utf8(HKDF_INFO_PREFIX + requestId) },
    hk,
    LINK_KEY_BYTES * 8,
  );
  return new Uint8Array(bits);
}

async function ecdh(priv: CryptoKey, peerRaw: Bytes): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: await importP256Public(peerRaw) }, priv, 256));
}

/**
 * Responder core with injectable ephemeral key and ML-KEM randomness (for test vectors only;
 * use createResponseKey).
 */
export async function createResponseKeyWith(
  requestId: string,
  requestPublicKey: Bytes,
  ephPrivatePkcs8: Bytes,
  encapsRandom: Bytes,
): Promise<{ linkKey: Bytes; responseKeyMaterial: Bytes }> {
  const { ecPublic, pqPublic } = parseRequestPublicKey(requestPublicKey);
  await importP256Public(ecPublic); // validates the point
  let enc: { cipherText: Uint8Array; sharedSecret: Uint8Array };
  try {
    enc = ml_kem768.encapsulate(pqPublic.slice(), encapsRandom.slice());
  } catch {
    throw new RequestKeyError("Invalid ML-KEM public key");
  }
  const eph = await crypto.subtle.importKey("pkcs8", ephPrivatePkcs8, EC, true, ["deriveBits"]);
  const ephPublic = await publicKeyFromPrivate(ephPrivatePkcs8);
  const ssEC = await ecdh(eph, ecPublic);
  const material = concatBytes(Uint8Array.of(REQUEST_KEY_VERSION), ephPublic, enc.cipherText);
  return { linkKey: await combine(requestId, enc.sharedSecret, ssEC, requestPublicKey, material), responseKeyMaterial: material };
}

/** Responder side: derives the reply's link key and the key material to send as `ephemeralPublicKey`. */
export async function createResponseKey(
  requestId: string,
  requestPublicKey: Bytes,
): Promise<{ linkKey: Bytes; responseKeyMaterial: Bytes }> {
  parseRequestPublicKey(requestPublicKey); // fail fast before generating anything
  const eph = await crypto.subtle.generateKey(EC, true, ["deriveBits"]);
  const ephPkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", eph.privateKey));
  return createResponseKeyWith(requestId, requestPublicKey, ephPkcs8, randomBytes(32));
}

/** Derives the raw public key that belongs to a PKCS#8 P-256 private key. */
export async function publicKeyFromPrivate(privateKeyPkcs8: Bytes): Promise<Bytes> {
  const priv = await crypto.subtle.importKey("pkcs8", privateKeyPkcs8, EC, true, ["deriveBits"]);
  const jwk = await crypto.subtle.exportKey("jwk", priv);
  const pub = await crypto.subtle.importKey("jwk", { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, ext: true }, EC, true, []);
  return new Uint8Array(await crypto.subtle.exportKey("raw", pub));
}

/** Rebuilds the requestPublicKey from both private parts (used to check imports and stored records). */
export async function requestPublicKeyFromPrivate(ecPrivateKeyPkcs8: Bytes, pqSeed: Bytes): Promise<Bytes> {
  return publicKeyFrom(await publicKeyFromPrivate(ecPrivateKeyPkcs8), pqSeed);
}

/** True when both private parts belong to the given requestPublicKey. */
export async function privateKeysMatch(publicKey: Bytes, ecPrivateKeyPkcs8: Bytes, pqSeed: Bytes): Promise<boolean> {
  try {
    const rebuilt = await requestPublicKeyFromPrivate(ecPrivateKeyPkcs8, pqSeed);
    return rebuilt.length === publicKey.length && rebuilt.every((b, i) => b === publicKey[i]);
  } catch {
    return false;
  }
}

/** Requester side: recovers the reply's link key from both private parts and the responder's key material. */
export async function recoverResponseKey(
  requestId: string,
  ecPrivateKeyPkcs8: Bytes,
  pqSeed: Bytes,
  responseKeyMaterial: Bytes,
): Promise<Bytes> {
  const { ephPublic, pqCiphertext } = parseResponseKeyMaterial(responseKeyMaterial);
  if (pqSeed.length !== MLKEM_SEED_BYTES) throw new RequestKeyError("Invalid ML-KEM seed");
  const { secretKey } = ml_kem768.keygen(pqSeed.slice());
  // ML-KEM decapsulation never fails on a well-sized ciphertext (implicit rejection): a tampered
  // ciphertext yields an unrelated secret, and the reply then fails AES-GCM authentication.
  const ssPQ = ml_kem768.decapsulate(pqCiphertext.slice(), secretKey);
  const priv = await crypto.subtle.importKey("pkcs8", ecPrivateKeyPkcs8, EC, false, ["deriveBits"]);
  const ssEC = await ecdh(priv, ephPublic);
  const requestPublicKey = await requestPublicKeyFromPrivate(ecPrivateKeyPkcs8, pqSeed);
  return combine(requestId, ssPQ, ssEC, requestPublicKey, responseKeyMaterial);
}

/** Fingerprint of a requestPublicKey: b64u(SHA-256), the full 256 bits. */
export async function publicKeyFingerprint(requestPublicKey: Bytes): Promise<string> {
  return b64uEncode(new Uint8Array(await crypto.subtle.digest("SHA-256", requestPublicKey)));
}

/** Constant-time comparison of two fingerprints. */
export function fingerprintsMatch(a: string, b: string): boolean {
  if (a.length !== b.length || a.length !== FINGERPRINT_CHARS) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** Responder link fragment: `{fp}` or `{fp}.{b64u(labelKey)}`. */
export function encodeRespondFragment(fingerprint: string, labelKey: Bytes | null): string {
  return labelKey ? `${fingerprint}.${b64uEncode(labelKey)}` : fingerprint;
}

export interface RespondFragment {
  fingerprint: string;
  labelKey: Bytes | null;
}

export function decodeRespondFragment(fragment: string): RespondFragment | null {
  const s = fragment.replace(/^#/, "");
  const [fp, key, ...rest] = s.split(".");
  if (rest.length > 0 || !fp || !FINGERPRINT_RE.test(fp)) return null;
  if (key === undefined) return { fingerprint: fp, labelKey: null };
  try {
    const labelKey = b64uDecode(key);
    return labelKey.length === LINK_KEY_BYTES ? { fingerprint: fp, labelKey } : null;
  } catch {
    return null;
  }
}

/** Which text of a request a sealed payload belongs to (§1.4, "Label and note"). */
export type RequestTextField = "label" | "note";

/** The label or note of a request failed to open: wrong key, or the server changed, swapped or dropped a text. */
export class RequestTextError extends Error {}

/**
 * Seals a request's label and note with one fresh label key (§1.4). Each payload names its field
 * (`"field": "label" | "note"`), so the server can't swap them, and the label records whether a
 * note exists (`"hasNote"`), so dropping the note is detected too. The label is ALWAYS sealed,
 * even when empty, and its key always travels in the link: the server can then never slip in an
 * unauthenticated label. An empty note is omitted (the server contract keeps `note` optional).
 */
export async function sealRequestTexts(label: string, note: string, labelKey: Bytes = generateLinkKey()): Promise<{ label: string; note: string; labelKey: Bytes }> {
  const seal = async (payload: Record<string, unknown>) =>
    b64uEncode((await sealEnvelope(payload as unknown as TextPayload, labelKey)).envelope);
  const hasNote = note !== "";
  return {
    // Key order is part of the format (the CLI writes the same bytes): v, type, text, field[, hasNote].
    label: await seal({ v: 1, type: "text", text: label, field: "label", hasNote }),
    note: hasNote ? await seal({ v: 1, type: "text", text: note, field: "note" }) : "",
    labelKey,
  };
}

/** Opens one sealed request text and checks that it is the expected field. */
async function openRequestField(ciphertext: string, labelKey: Bytes, field: RequestTextField): Promise<{ text: string; hasNote: boolean | null }> {
  let payload: Payload;
  try {
    ({ payload } = await openEnvelope(b64uDecode(ciphertext), labelKey));
  } catch (e) {
    throw new RequestTextError(`The request's ${field} doesn't open with the label key`, { cause: e });
  }
  const o = payload as unknown as Record<string, unknown>;
  if (payload.type !== "text" || o.field !== field) throw new RequestTextError(`The request's ${field} has an unexpected shape`);
  if (field === "label" && typeof o.hasNote !== "boolean") throw new RequestTextError("The request's label has an unexpected shape");
  return { text: payload.text, hasNote: field === "label" ? (o.hasNote as boolean) : null };
}

/**
 * Opens a request's label and note with the label key from the link. Throws RequestTextError
 * unless the label is there, each text is the field it is sent as (no swap), and a note is
 * present exactly when the label says so (none dropped or added).
 */
export async function openRequestTexts(label: string | undefined, note: string | undefined, labelKey: Bytes): Promise<{ label: string; note: string }> {
  if (!label) throw new RequestTextError("The request has no sealed label");
  const l = await openRequestField(label, labelKey, "label");
  if (l.hasNote !== !!note) throw new RequestTextError(l.hasNote ? "The request's note is missing" : "The request has an unexpected note");
  const n = note ? await openRequestField(note, labelKey, "note") : null;
  return { label: l.text, note: n?.text ?? "" };
}

/** Opens only the label (lists that show no note); still refuses a note or a foreign payload in its place. */
export async function openRequestLabel(label: string, labelKey: Bytes): Promise<string> {
  return (await openRequestField(label, labelKey, "label")).text;
}

/*
 * Reply authorisation (§1.4): both keys come from the label key, which only the respond link's
 * fragment carries (the server never sees it, and a key rotation keeps it).
 *
 *   replyToken    = HKDF-SHA256(labelKey, salt "hush/v1", info "hush/request/reply-token/v1", 32)
 *   replyVerifier = SHA-256(replyToken)                       (sent on create; the server keeps it)
 *   replyMacKey   = HKDF-SHA256(labelKey, salt "hush/v1", info "hush/request/reply-mac/v1", 32)
 *   replyMac      = HMAC-SHA256(replyMacKey, utf8(requestId) || 0x00 || responseKeyMaterial)
 *
 * The responder sends the token as X-Reply-Token to read the request and to reply; without it
 * the server answers as for an unknown request. The MAC goes into the reply's payload
 * ("replyMac", the last key), and the requester refuses a reply without a valid one.
 */
export const REPLY_TOKEN_BYTES = 32;
export const REPLY_MAC_BYTES = 32;
const REPLY_HKDF_SALT = utf8("hush/v1");
const REPLY_TOKEN_INFO = "hush/request/reply-token/v1";
const REPLY_MAC_INFO = "hush/request/reply-mac/v1";

/** A reply without a valid MAC under the request link's label key. */
export class ReplyUnverifiedError extends Error {
  constructor() {
    super("This reply can't be verified: it was not made with the request link");
    this.name = "ReplyUnverifiedError";
  }
}

async function replyKeyBits(labelKey: Bytes, info: string): Promise<Bytes> {
  if (labelKey.length !== LINK_KEY_BYTES) throw new RequestKeyError("Invalid label key");
  const base = await crypto.subtle.importKey("raw", labelKey, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: REPLY_HKDF_SALT, info: utf8(info) }, base, 256));
}

/** The responder's reply token (b64u), sent as X-Reply-Token. */
export async function deriveReplyToken(labelKey: Bytes): Promise<string> {
  return b64uEncode(await replyKeyBits(labelKey, REPLY_TOKEN_INFO));
}

/** b64u(SHA-256(replyToken)): what the requester sends on create as `replyVerifier`. */
export async function deriveReplyVerifier(labelKey: Bytes): Promise<string> {
  const token = await replyKeyBits(labelKey, REPLY_TOKEN_INFO);
  return b64uEncode(new Uint8Array(await crypto.subtle.digest("SHA-256", token)));
}

async function replyMacKey(labelKey: Bytes, usage: "sign" | "verify"): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", await replyKeyBits(labelKey, REPLY_MAC_INFO), { name: "HMAC", hash: "SHA-256" }, false, [usage]);
}

function replyMacMessage(requestId: string, responseKeyMaterial: Bytes): Bytes {
  return concatBytes(utf8(requestId), Uint8Array.of(0), responseKeyMaterial);
}

/** The responder's MAC over the request ID and the reply's key material (b64u). */
export async function deriveReplyMac(labelKey: Bytes, requestId: string, responseKeyMaterial: Bytes): Promise<string> {
  const sig = await crypto.subtle.sign("HMAC", await replyMacKey(labelKey, "sign"), replyMacMessage(requestId, responseKeyMaterial));
  return b64uEncode(new Uint8Array(sig));
}

/**
 * Checks a reply's `replyMac` (as found in its payload: anything but a valid MAC fails). Throws
 * ReplyUnverifiedError; HMAC verification in WebCrypto compares in constant time.
 */
export async function verifyReplyMac(labelKey: Bytes, requestId: string, responseKeyMaterial: Bytes, mac: unknown): Promise<void> {
  let sig: Bytes;
  try {
    if (typeof mac !== "string") throw new ReplyUnverifiedError();
    sig = b64uDecode(mac);
  } catch {
    throw new ReplyUnverifiedError();
  }
  if (sig.length !== REPLY_MAC_BYTES) throw new ReplyUnverifiedError();
  const ok = await crypto.subtle.verify("HMAC", await replyMacKey(labelKey, "verify"), sig, replyMacMessage(requestId, responseKeyMaterial));
  if (!ok) throw new ReplyUnverifiedError();
}
