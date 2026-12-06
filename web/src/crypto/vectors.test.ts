/**
 * Cross-implementation test vectors (TypeScript ↔ Go, docs/DESIGN.md §1, §4.11).
 *
 * - testdata/crypto-vectors.json is produced HERE with fixed randomness (injected by spying on
 *   crypto.getRandomValues, so the production code has no test seam). This test checks that the
 *   committed file is reproduced byte for byte; internal/hushcrypto decrypts and re-encrypts it.
 * - testdata/crypto-vectors-go.json is produced by the Go tests; this test decrypts it.
 *
 * Regenerate with: UPDATE_VECTORS=1 npx vitest run src/crypto/vectors.test.ts
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { b64uDecode, b64uEncode, fromUtf8, utf8, type Bytes } from "./encoding";
import { openEnvelope, parsePayload, sealEnvelope, type FilePayload, type Payload } from "./envelope";
import { decryptFileStream, encryptedSize, encryptFile } from "./file";
import {
  createResponseKeyWith,
  deriveReplyMac,
  deriveReplyToken,
  deriveReplyVerifier,
  generateRequestKeyPair,
  ReplyUnverifiedError,
  verifyReplyMac,
  publicKeyFingerprint,
  recoverResponseKey,
  requestPublicKeyFromPrivate,
} from "./request";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const TS_FILE = resolve(root, "testdata/crypto-vectors.json");
const GO_FILE = resolve(root, "testdata/crypto-vectors-go.json");
const UPDATE = process.env.UPDATE_VECTORS === "1";

interface EnvelopeVector {
  name: string;
  linkKey: string;
  password: string | null;
  /** Exactly the random bytes sealEnvelope consumed: [salt(16)] || iv(12). */
  random: string;
  /** Payload JSON exactly as encrypted (JSON.stringify output). */
  payload: string;
  envelope: string;
  /** NFC-equivalent spellings of `password` that must open it too (Go vectors only). */
  passwordForms?: string[];
}

interface FileVector extends EnvelopeVector {
  chunkSize: number;
  nonce: string;
  plaintext: string;
  stream: string;
  encryptedSize: number;
}

/** Hybrid P-256 + ML-KEM-768 request exchange (§1.4); every input is fixed, so both sides are checkable. */
interface RequestVector {
  name: string;
  requestId: string;
  ecPrivateKey: string; // PKCS#8 P-256
  pqSeed: string; // 64-byte ML-KEM seed d || z
  requestPublicKey: string; // 0x02 || P-256 raw || ML-KEM ek (1250 bytes)
  ephemeralPrivateKey: string; // PKCS#8 P-256
  encapsRandom: string; // 32-byte ML-KEM.Encaps randomness m
  responseKeyMaterial: string; // 0x02 || eph raw || ML-KEM ciphertext (1154 bytes)
  linkKey: string;
  fingerprint: string;
}

/** Checks a request vector from both sides: requester recovery and responder re-derivation. */
async function checkRequestVector(r: RequestVector) {
  const ec = b64uDecode(r.ecPrivateKey);
  const seed = b64uDecode(r.pqSeed);
  expect(b64uEncode(await requestPublicKeyFromPrivate(ec, seed)), `${r.name}: public key`).toBe(r.requestPublicKey);
  expect(await publicKeyFingerprint(b64uDecode(r.requestPublicKey)), `${r.name}: fingerprint`).toBe(r.fingerprint);
  const k = await recoverResponseKey(r.requestId, ec, seed, b64uDecode(r.responseKeyMaterial));
  expect(b64uEncode(k), `${r.name}: requester link key`).toBe(r.linkKey);
  const resp = await createResponseKeyWith(
    r.requestId,
    b64uDecode(r.requestPublicKey),
    b64uDecode(r.ephemeralPrivateKey),
    b64uDecode(r.encapsRandom),
  );
  expect(b64uEncode(resp.responseKeyMaterial), `${r.name}: response key material`).toBe(r.responseKeyMaterial);
  expect(b64uEncode(resp.linkKey), `${r.name}: responder link key`).toBe(r.linkKey);
}

interface VectorFile {
  comment: string;
  envelopes: EnvelopeVector[];
  files: FileVector[];
  requests: RequestVector[];
}

/** Deterministic bytes: byte i of stream `seed` = (seed * 31 + i * 7 + (i >> 8)) & 0xff. */
function fixedBytes(seed: number, n: number): Bytes {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (seed * 31 + i * 7 + (i >> 8)) & 0xff;
  return out;
}

/** Makes crypto.getRandomValues hand out exactly `bytes`, then fail if asked for more. */
function injectRandomness(bytes: Bytes) {
  let off = 0;
  vi.spyOn(globalThis.crypto, "getRandomValues").mockImplementation(<T extends ArrayBufferView | null>(arr: T): T => {
    const view = new Uint8Array(arr!.buffer, arr!.byteOffset, arr!.byteLength);
    if (off + view.length > bytes.length) throw new Error("vector randomness exhausted");
    view.set(bytes.subarray(off, off + view.length));
    off += view.length;
    return arr;
  });
  return () => off;
}

afterEach(() => vi.restoreAllMocks());

const TEXTS: [string, string][] = [
  ["empty text", ""],
  ["ascii", "hunter2"],
  ["unicode", "Grüße 🔐 秘密 — ok"],
  ["json escapes", 'quote " backslash \\ newline \n tab \t cr \r ctrl \u0001\u001f del \u007f <>&'],
  ["line separators", "a b c"],
];

async function sealWith(payload: Payload, linkKey: Bytes, password: string | null, seed: number) {
  const random = fixedBytes(seed, (password ? 16 : 0) + 12);
  const consumed = injectRandomness(random);
  const { envelope, keys } = await sealEnvelope(payload, linkKey, password ?? undefined);
  expect(consumed()).toBe(random.length);
  vi.restoreAllMocks();
  return { envelope, keys, random };
}

async function blobBytes(b: Blob): Promise<Bytes> {
  return new Uint8Array(await b.arrayBuffer());
}

function streamOf(bytes: Uint8Array, piece = 13): ReadableStream<Uint8Array> {
  let off = 0;
  return new ReadableStream({
    pull(c) {
      if (off >= bytes.length) return c.close();
      c.enqueue(bytes.slice(off, off + piece));
      off += piece;
    },
  });
}

async function generate(): Promise<VectorFile> {
  const envelopes: EnvelopeVector[] = [];
  let seed = 1;
  for (const [name, text] of TEXTS) {
    const linkKey = fixedBytes(100 + seed, 32);
    const payload: Payload = { v: 1, type: "text", text };
    const { envelope, random } = await sealWith(payload, linkKey, null, seed++);
    envelopes.push({ name, linkKey: b64uEncode(linkKey), password: null, random: b64uEncode(random), payload: JSON.stringify(payload), envelope: b64uEncode(envelope) });
  }
  {
    const linkKey = fixedBytes(200, 32);
    const payload: Payload = { v: 1, type: "text", text: "with password" };
    const { envelope, random } = await sealWith(payload, linkKey, "correct horse battery", 50);
    envelopes.push({ name: "password", linkKey: b64uEncode(linkKey), password: "correct horse battery", random: b64uEncode(random), payload: JSON.stringify(payload), envelope: b64uEncode(envelope) });
  }

  {
    // §1.1 NFC: sealed with the decomposed spelling; the precomposed one must open it too.
    const nfd = "cafe\u0301 \u212b"; // e + combining acute, ANGSTROM SIGN (NFC → U+00C5)
    const nfc = "caf\u00e9 \u00c5";
    const linkKey = fixedBytes(210, 32);
    const payload: Payload = { v: 1, type: "text", text: "nfd password" };
    const { envelope, random } = await sealWith(payload, linkKey, nfd, 60);
    envelopes.push({ name: "nfd password", linkKey: b64uEncode(linkKey), password: nfd, random: b64uEncode(random), payload: JSON.stringify(payload), envelope: b64uEncode(envelope), passwordForms: [nfc] });
  }

  const files: FileVector[] = [];
  const fileCases: { name: string; size: number; chunkSize: number; password: string | null; note?: string }[] = [
    { name: "file small", size: 5, chunkSize: 16, password: null },
    { name: "file exact chunk", size: 32, chunkSize: 16, password: null, note: "exactly two chunks" },
    { name: "file multi chunk", size: 50, chunkSize: 16, password: null, note: "Notiz: ✓" },
    { name: "file empty", size: 0, chunkSize: 16, password: null },
    { name: "file password", size: 40, chunkSize: 16, password: "pw-file" },
  ];
  for (const fc of fileCases) {
    const linkKey = fixedBytes(300 + seed, 32);
    const plaintext = fixedBytes(400 + seed, fc.size);
    const nonce = b64uEncode(fixedBytes(500 + seed, 8));
    const meta: FilePayload = {
      v: 1,
      type: "file",
      name: `vector-${fc.size}.bin`,
      mime: "application/octet-stream",
      size: fc.size,
      chunkSize: fc.chunkSize,
      nonce,
      ...(fc.note ? { text: fc.note } : {}),
    };
    const { envelope, keys, random } = await sealWith(meta, linkKey, fc.password, seed++);
    const stream = await blobBytes(await encryptFile(new Blob([plaintext]), keys.fileKey, nonce, fc.chunkSize));
    expect(stream.length).toBe(encryptedSize(fc.size, fc.chunkSize));
    files.push({
      name: fc.name,
      linkKey: b64uEncode(linkKey),
      password: fc.password,
      random: b64uEncode(random),
      payload: JSON.stringify(meta),
      envelope: b64uEncode(envelope),
      chunkSize: fc.chunkSize,
      nonce,
      plaintext: b64uEncode(plaintext),
      stream: b64uEncode(stream),
      encryptedSize: stream.length,
    });
  }

  // Hybrid requests: WebCrypto can't take injected randomness for P-256 key generation, so the
  // P-256 keys are fresh (and recorded as PKCS#8); the ML-KEM seed and encapsulation randomness
  // are fixed. Everything needed to recompute both sides is in the vector.
  const requests: RequestVector[] = [];
  for (const [i, requestId] of ["req-vector-1", "Zm9vYmFyYmF6cXV4MTIzNA"].entries()) {
    const req = await generateRequestKeyPair();
    const eph = await generateRequestKeyPair();
    const pqSeed = fixedBytes(1500 + i, 64);
    const encapsRandom = fixedBytes(1600 + i, 32);
    const requestPublicKey = await requestPublicKeyFromPrivate(req.ecPrivateKeyPkcs8, pqSeed);
    const resp = await createResponseKeyWith(requestId, requestPublicKey, eph.ecPrivateKeyPkcs8, encapsRandom);
    requests.push({
      name: `ts ${requestId}`,
      requestId,
      ecPrivateKey: b64uEncode(req.ecPrivateKeyPkcs8),
      pqSeed: b64uEncode(pqSeed),
      requestPublicKey: b64uEncode(requestPublicKey),
      ephemeralPrivateKey: b64uEncode(eph.ecPrivateKeyPkcs8),
      encapsRandom: b64uEncode(encapsRandom),
      responseKeyMaterial: b64uEncode(resp.responseKeyMaterial),
      linkKey: b64uEncode(resp.linkKey),
      fingerprint: await publicKeyFingerprint(requestPublicKey),
    });
  }
  return { comment: "Generated by web/src/crypto/vectors.test.ts (UPDATE_VECTORS=1). Do not edit.", envelopes, files, requests };
}

describe("cross-implementation vectors", () => {
  it("TypeScript reproduces testdata/crypto-vectors.json byte for byte", async () => {
    const fresh = await generate();
    if (UPDATE || !existsSync(TS_FILE)) {
      writeFileSync(TS_FILE, JSON.stringify(fresh, null, 2) + "\n");
      return;
    }
    const committed = JSON.parse(readFileSync(TS_FILE, "utf8")) as VectorFile;
    for (const v of committed.envelopes) {
      for (const form of v.passwordForms ?? []) {
        const { payload } = await openEnvelope(b64uDecode(v.envelope), b64uDecode(v.linkKey), form);
        expect(JSON.stringify(payload), `${v.name} (${JSON.stringify(form)})`).toBe(v.payload);
      }
    }
    expect(fresh.envelopes).toEqual(committed.envelopes);
    expect(fresh.files).toEqual(committed.files);
    // Request P-256 keys are random; check the committed vectors from both sides instead.
    expect(committed.requests.length).toBeGreaterThan(0);
    for (const r of committed.requests) await checkRequestVector(r);
  });

  it("decrypts the Go-generated vectors (testdata/crypto-vectors-go.json)", async () => {
    if (!existsSync(GO_FILE)) throw new Error(`${GO_FILE} is missing: run go test ./internal/hushcrypto/`);
    const go = JSON.parse(readFileSync(GO_FILE, "utf8")) as VectorFile;
    expect(go.envelopes.length).toBeGreaterThan(0);
    expect(go.files.length).toBeGreaterThan(0);
    expect(go.requests.length).toBeGreaterThan(0);

    for (const v of go.envelopes) {
      const { payload } = await openEnvelope(b64uDecode(v.envelope), b64uDecode(v.linkKey), v.password ?? undefined);
      expect(JSON.stringify(payload), v.name).toBe(v.payload);
      for (const form of v.passwordForms ?? []) {
        // §1.1: passwords are NFC-normalised, so equivalent spellings open the same secret.
        const opened = await openEnvelope(b64uDecode(v.envelope), b64uDecode(v.linkKey), form);
        expect(JSON.stringify(opened.payload), `${v.name} (${JSON.stringify(form)})`).toBe(v.payload);
      }
      // Same randomness → TypeScript seals to the identical envelope.
      const random = b64uDecode(v.random);
      injectRandomness(random);
      const { envelope } = await sealEnvelope(JSON.parse(v.payload) as Payload, b64uDecode(v.linkKey), v.password ?? undefined);
      vi.restoreAllMocks();
      expect(b64uEncode(envelope), v.name).toBe(v.envelope);
    }
    for (const v of go.files) {
      const { payload, keys } = await openEnvelope(b64uDecode(v.envelope), b64uDecode(v.linkKey), v.password ?? undefined);
      expect(JSON.stringify(payload), v.name).toBe(v.payload);
      const meta = payload as FilePayload;
      const plain = await blobBytes(
        await decryptFileStream(streamOf(b64uDecode(v.stream)), { fileKey: keys.fileKey, nonce: meta.nonce, chunkSize: meta.chunkSize }),
      );
      expect(b64uEncode(plain), v.name).toBe(v.plaintext);
      const again = await blobBytes(await encryptFile(new Blob([plain]), keys.fileKey, meta.nonce, meta.chunkSize));
      expect(b64uEncode(again), v.name).toBe(v.stream);
      expect(again.length).toBe(v.encryptedSize);
    }
    for (const r of go.requests) await checkRequestVector(r);
  });

  it("the payload JSON is exactly what the envelope contains", async () => {
    const committed = existsSync(TS_FILE) ? (JSON.parse(readFileSync(TS_FILE, "utf8")) as VectorFile) : await generate();
    for (const v of [...committed.envelopes, ...committed.files]) {
      const { payload } = await openEnvelope(b64uDecode(v.envelope), b64uDecode(v.linkKey), v.password ?? undefined);
      expect(fromUtf8(new TextEncoder().encode(JSON.stringify(payload)))).toBe(v.payload);
    }
  });
});

/** testdata/reply-auth-vectors.json: produced by internal/hushcrypto (reply_test.go), checked here (§1.4). */
interface ReplyVector {
  name: string;
  labelKey: string;
  requestId: string;
  responseKeyMaterial: string;
  replyToken: string;
  replyVerifier: string;
  replyMac: string;
  payload: string;
}

describe("reply authorisation vectors (Go → TypeScript)", () => {
  const vectors = (JSON.parse(readFileSync(resolve(root, "testdata/reply-auth-vectors.json"), "utf8")) as { vectors: ReplyVector[] }).vectors;

  it("has vectors", () => expect(vectors.length).toBeGreaterThan(1));

  it.each(vectors.map((v) => [v.name, v] as const))("%s: same token, verifier and MAC; the payload carries it", async (_n, v) => {
    const lk = b64uDecode(v.labelKey);
    const material = b64uDecode(v.responseKeyMaterial);
    expect(await deriveReplyToken(lk)).toBe(v.replyToken);
    expect(await deriveReplyVerifier(lk)).toBe(v.replyVerifier);
    expect(await deriveReplyMac(lk, v.requestId, material)).toBe(v.replyMac);
    await verifyReplyMac(lk, v.requestId, material, v.replyMac);
    // Go's payload (replyMac last) parses here, and the web writes the same bytes.
    const payload = parsePayload(utf8(v.payload));
    expect(payload.replyMac).toBe(v.replyMac);
    expect(JSON.stringify(payload)).toBe(v.payload);
    await expect(verifyReplyMac(lk, v.requestId + "x", material, v.replyMac)).rejects.toBeInstanceOf(ReplyUnverifiedError);
  });
});
