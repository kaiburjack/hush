/**
 * Edge cases for the crypto modules beyond the happy-path suite in crypto.test.ts:
 * exhaustive tamper checks, chunk boundaries, payload validation and request helpers.
 */
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  b64uDecode,
  b64uEncode,
  concatBytes,
  fromUtf8,
  isB64uOfLength,
  randomBytes,
  utf8,
  type Bytes,
} from "./encoding";
import {
  DecryptError,
  ENVELOPE_VERSION,
  FLAG_PASSWORD,
  IV_BYTES,
  MAX_CHUNK_SIZE,
  SALT_BYTES,
  TAG_BYTES,
  deriveSecretKeys,
  envelopeNeedsPassword,
  generateLinkKey,
  openEnvelope,
  sealEnvelope,
  type FilePayload,
  type Payload,
} from "./envelope";
import { DEFAULT_CHUNK_SIZE, chunkCount, decryptFileStream, encryptedSize, encryptFile, generateFileNonce } from "./file";
import {
  FINGERPRINT_CHARS,
  RequestKeyError,
  createResponseKey,
  createResponseKeyWith,
  decodeRespondFragment,
  deriveReplyToken,
  deriveReplyVerifier,
  encodeRespondFragment,
  fingerprintsMatch,
  generateRequestKeyPair,
  RequestTextError,
  openRequestLabel,
  openRequestTexts,
  parseRequestPublicKey,
  privateKeysMatch,
  publicKeyFingerprint,
  publicKeyFromPrivate,
  recoverResponseKey,
  requestPublicKeyFromPrivate,
  sealRequestTexts,
  verifyReplyMac,
} from "./request";

// ---- helpers ----

function streamOf(bytes: Uint8Array, pieceSize = 7): ReadableStream<Uint8Array> {
  let off = 0;
  return new ReadableStream({
    pull(ctrl) {
      if (off >= bytes.length) {
        ctrl.close();
        return;
      }
      ctrl.enqueue(bytes.slice(off, off + pieceSize));
      off += pieceSize;
    },
  });
}

async function blobBytes(b: Blob): Promise<Bytes> {
  return new Uint8Array(await b.arrayBuffer());
}

async function failure(p: Promise<unknown>): Promise<unknown> {
  return p.then(
    () => null,
    (e: unknown) => e,
  );
}

async function expectReason(p: Promise<unknown>, reason: DecryptError["reason"]) {
  const err = await failure(p);
  expect(err, `expected DecryptError(${reason})`).toBeInstanceOf(DecryptError);
  expect((err as DecryptError).reason).toBe(reason);
}

/** Deterministic bytes of any length (getRandomValues is capped at 64 KiB per call). */
function patternBytes(n: number, seed = 1): Bytes {
  const out = new Uint8Array(n);
  let x = seed >>> 0 || 1;
  for (let i = 0; i < n; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    out[i] = x & 0xff;
  }
  return out;
}

/** Builds an envelope around an arbitrary plaintext (bypassing sealEnvelope's typing). */
async function rawEnvelope(plaintext: Uint8Array, linkKey: Bytes): Promise<Bytes> {
  const header = new Uint8Array([ENVELOPE_VERSION, 0]);
  const { metaKey } = await deriveSecretKeys(linkKey);
  const iv = randomBytes(IV_BYTES);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: header }, metaKey, plaintext as Bytes);
  return concatBytes(header, iv, new Uint8Array(ct));
}

const text = (t: string): Payload => ({ v: 1, type: "text", text: t });

// ---- encoding ----

// Pure crypto, no mocks, timers or module state: tests run concurrently (WebCrypto work overlaps).
describe.concurrent("encoding", () => {
  it("utf8 round-trips astral characters and rejects invalid UTF-8", () => {
    const s = "pässwörd 🔐 中文 \u0000 end";
    expect(fromUtf8(utf8(s))).toBe(s);
    expect(() => fromUtf8(new Uint8Array([0xc3, 0x28]))).toThrow();
    expect(() => fromUtf8(new Uint8Array([0xff]))).toThrow();
  });

  it("b64u handles arrays larger than the internal 32 KiB step", () => {
    const big = patternBytes(100_003);
    const enc = b64uEncode(big);
    expect(enc).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(b64uDecode(enc)).toEqual(big);
  });

  it("b64u decodes canonical unpadded input", () => {
    expect(b64uDecode("AQID")).toEqual(new Uint8Array([1, 2, 3]));
    expect(b64uDecode("AQ")).toEqual(new Uint8Array([1]));
    expect(b64uDecode("AQI")).toEqual(new Uint8Array([1, 2]));
    expect(b64uDecode("")).toEqual(new Uint8Array(0));
  });

  it("b64u is strict: no padding, whitespace, other alphabets or non-canonical bits", () => {
    for (const bad of [
      "a+b/", "A", "AAAAA", "AQ=x", "!!", "AQ%3D",
      "AQ==", "AQ=", " AQ", "AQ ", "A Q", "AQ\n", "\tAQ", "AQ\u00a0", "\ufeffAQ", "\u00a0AQ",
      "AR", "AQJ", "AQ.", "AQ*",
    ]) {
      expect(() => b64uDecode(bad), JSON.stringify(bad)).toThrow();
    }
    // Spare bits must be zero: "AR" and "AQ" would otherwise both decode to [1].
    expect(b64uEncode(new Uint8Array([1]))).toBe("AQ");
    expect(b64uDecode("_w")).toEqual(new Uint8Array([255]));
  });

  it("b64u rejects standard-alphabet and impossible lengths", () => {
    for (const bad of ["a+b/", "A", "AAAAA", "AQ=x", "!!", "AQ%3D"]) {
      expect(() => b64uDecode(bad), bad).toThrow();
    }
  });

  it("b64u round-trips every length and byte value canonically", () => {
    for (let n = 0; n < 70; n++) {
      const b = patternBytes(n);
      const e = b64uEncode(b);
      expect(b64uDecode(e)).toEqual(b);
    }
  });

  it("isB64uOfLength checks the decoded length", () => {
    const k = b64uEncode(randomBytes(32));
    expect(isB64uOfLength(k, 32)).toBe(true);
    expect(isB64uOfLength(k, 31)).toBe(false);
    expect(isB64uOfLength(k.slice(0, -1), 32)).toBe(false);
    expect(isB64uOfLength("###", 32)).toBe(false);
  });

  it("concatBytes preserves order and handles empty parts", () => {
    expect(concatBytes(new Uint8Array([1]), new Uint8Array(0), new Uint8Array([2, 3]))).toEqual(new Uint8Array([1, 2, 3]));
    expect(concatBytes()).toEqual(new Uint8Array(0));
  });
});

// ---- envelope ----

describe.concurrent("envelope tamper resistance", () => {
  it("every single-bit flip anywhere in a plain envelope is detected", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope(text("tamper me"), key);
    for (let i = 0; i < envelope.length; i++) {
      const bad = envelope.slice();
      bad[i]! ^= 0x01;
      const err = await failure(openEnvelope(bad, key));
      expect(err, `byte ${i}`).toBeInstanceOf(DecryptError);
      // byte 0 → version, byte 1 → flags (now "password" set) — everything else fails authentication
      const reason = (err as DecryptError).reason;
      if (i === 0) expect(reason).toBe("unsupported_version");
      else if (i === 1) expect(reason).toBe("password_required");
      else expect(reason, `byte ${i}`).toBe("wrong_key");
    }
  });

  it("every byte of a password envelope's salt, IV and ciphertext is authenticated", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope(text("pw"), key, "pw");
    // Sample salt, IV, ciphertext and tag positions (PBKDF2 is slow; don't do all of them).
    const positions = [2, 2 + SALT_BYTES - 1, 2 + SALT_BYTES, 2 + SALT_BYTES + IV_BYTES - 1, 2 + SALT_BYTES + IV_BYTES, envelope.length - 1];
    for (const i of positions) {
      const bad = envelope.slice();
      bad[i]! ^= 0x80;
      await expectReason(openEnvelope(bad, key, "pw"), "wrong_key");
    }
  });

  it("rejects every unknown flag bit and every other version", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope(text("x"), key);
    for (let bit = 1; bit < 8; bit++) {
      const bad = envelope.slice();
      bad[1] = 1 << bit;
      await expectReason(openEnvelope(bad, key), "malformed");
    }
    for (const v of [0x00, 0x02, 0x7f, 0xff]) {
      const bad = envelope.slice();
      bad[0] = v;
      await expectReason(openEnvelope(bad, key), "unsupported_version");
    }
  });

  it("adding a password flag to a plain envelope cannot be decrypted with any password", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope(text("x"), key);
    // Insert a fake salt so the envelope parses as password-protected.
    const forged = concatBytes(new Uint8Array([ENVELOPE_VERSION, FLAG_PASSWORD]), new Uint8Array(SALT_BYTES), envelope.slice(2));
    await expectReason(openEnvelope(forged, key, "anything"), "wrong_key");
  });

  it("rejects envelopes too short for header + IV + tag", async () => {
    const key = generateLinkKey();
    for (const len of [0, 1, 2, 2 + IV_BYTES, 2 + IV_BYTES + TAG_BYTES - 1]) {
      await expectReason(openEnvelope(new Uint8Array(len).fill(0).map((_, i) => (i === 0 ? 1 : 0)) as Bytes, key), "malformed");
    }
    const pw = new Uint8Array(2 + SALT_BYTES + IV_BYTES + TAG_BYTES - 1);
    pw[0] = 1;
    pw[1] = FLAG_PASSWORD;
    await expectReason(openEnvelope(pw, key, "pw"), "malformed");
  });

  it("envelopeNeedsPassword reads only the header and validates it", async () => {
    const key = generateLinkKey();
    expect(envelopeNeedsPassword((await sealEnvelope(text("a"), key)).envelope)).toBe(false);
    expect(envelopeNeedsPassword((await sealEnvelope(text("a"), key, "p")).envelope)).toBe(true);
    expect(() => envelopeNeedsPassword(new Uint8Array([2, 0]))).toThrow(DecryptError);
  });
});

describe.concurrent("envelope keys and passwords", () => {
  it("round-trips an empty secret", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope(text(""), key);
    const { payload } = await openEnvelope(envelope, key);
    expect(payload).toEqual(text(""));
  });

  it("round-trips unicode passwords byte-exactly", async () => {
    const key = generateLinkKey();
    const pw = "Grüße, 世界 🔑";
    const { envelope } = await sealEnvelope(text("unicode"), key, pw);
    expect((await openEnvelope(envelope, key, pw)).payload).toEqual(text("unicode"));
    await expectReason(openEnvelope(envelope, key, "Grüsse, 世界 🔑"), "wrong_key");
    await expectReason(openEnvelope(envelope, key, pw + " "), "wrong_key");
  });

  it("an empty password at seal time means no password", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope(text("x"), key, "");
    expect(envelope[1]).toBe(0);
    expect(envelope.length).toBe(2 + IV_BYTES + utf8(JSON.stringify(text("x"))).length + TAG_BYTES);
  });

  it("a password supplied for a plain envelope is ignored", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope(text("x"), key);
    expect((await openEnvelope(envelope, key, "unneeded")).payload).toEqual(text("x"));
  });

  it("an empty password for a protected envelope is 'password_required', not a wrong guess", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope(text("x"), key, "pw");
    await expectReason(openEnvelope(envelope, key, ""), "password_required");
    await expectReason(openEnvelope(envelope, key), "password_required");
  });

  it("the link key and password are both required (neither alone suffices)", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope(text("x"), key, "pw");
    await expectReason(openEnvelope(envelope, generateLinkKey(), "pw"), "wrong_key");
    await expectReason(openEnvelope(envelope, key, "PW"), "wrong_key");
  });

  it("rejects link keys of the wrong length", async () => {
    const { envelope } = await sealEnvelope(text("x"), generateLinkKey());
    await expectReason(openEnvelope(envelope, randomBytes(31)), "wrong_key");
    await expectReason(openEnvelope(envelope, randomBytes(33)), "wrong_key");
    await expect(deriveSecretKeys(randomBytes(16))).rejects.toThrow();
    await expect(sealEnvelope(text("x"), randomBytes(16))).rejects.toThrow();
  });

  it("deriveSecretKeys requires a 16-byte salt with a password", async () => {
    await expect(deriveSecretKeys(generateLinkKey(), "pw")).rejects.toThrow(/salt/);
    await expect(deriveSecretKeys(generateLinkKey(), "pw", randomBytes(8))).rejects.toThrow(/salt/);
  });

  it("uses a fresh IV (and salt) for every seal", async () => {
    const key = generateLinkKey();
    const a = (await sealEnvelope(text("same"), key, "pw")).envelope;
    const b = (await sealEnvelope(text("same"), key, "pw")).envelope;
    expect(b64uEncode(a.slice(2, 2 + SALT_BYTES))).not.toBe(b64uEncode(b.slice(2, 2 + SALT_BYTES)));
    expect(b64uEncode(a)).not.toBe(b64uEncode(b));
  });

  it("domain-separates the metadata and file keys", async () => {
    const key = generateLinkKey();
    const { metaKey, fileKey } = await deriveSecretKeys(key);
    const iv = randomBytes(IV_BYTES);
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, metaKey, utf8("x"));
    await expect(crypto.subtle.decrypt({ name: "AES-GCM", iv }, fileKey, ct)).rejects.toBeTruthy();
  });

  it("derived keys are not extractable", async () => {
    const { metaKey, fileKey } = await deriveSecretKeys(generateLinkKey());
    expect(metaKey.extractable).toBe(false);
    expect(fileKey.extractable).toBe(false);
  });
});

describe.concurrent("payload validation", () => {
  const cases: [string, unknown, DecryptError["reason"]][] = [
    ["null", null, "malformed"],
    ["array", [], "malformed"],
    ["string", "text", "malformed"],
    ["future version", { v: 2, type: "text", text: "x" }, "unsupported_version"],
    ["missing version", { type: "text", text: "x" }, "unsupported_version"],
    ["unknown type", { v: 1, type: "image", text: "x" }, "malformed"],
    ["text without text", { v: 1, type: "text" }, "malformed"],
    ["text as number", { v: 1, type: "text", text: 5 }, "malformed"],
    ["file without nonce", { v: 1, type: "file", name: "a", mime: "b", size: 1, chunkSize: 1 }, "malformed"],
    ["file negative size", { v: 1, type: "file", name: "a", mime: "b", size: -1, chunkSize: 1, nonce: "x" }, "malformed"],
    ["file fractional size", { v: 1, type: "file", name: "a", mime: "b", size: 1.5, chunkSize: 1, nonce: "x" }, "malformed"],
    ["file zero chunk", { v: 1, type: "file", name: "a", mime: "b", size: 1, chunkSize: 0, nonce: "x" }, "malformed"],
    ["file negative chunk", { v: 1, type: "file", name: "a", mime: "b", size: 1, chunkSize: -1, nonce: "x" }, "malformed"],
    ["file fractional chunk", { v: 1, type: "file", name: "a", mime: "b", size: 1, chunkSize: 1.5, nonce: "x" }, "malformed"],
    ["file chunk over 64 MiB", { v: 1, type: "file", name: "a", mime: "b", size: 1, chunkSize: 64 * 1024 * 1024 + 1, nonce: "x" }, "malformed"],
    ["file chunk 2^40", { v: 1, type: "file", name: "a", mime: "b", size: 1, chunkSize: 2 ** 40, nonce: "x" }, "malformed"],
    ["file chunk as string", { v: 1, type: "file", name: "a", mime: "b", size: 1, chunkSize: "1024", nonce: "x" }, "malformed"],
    ["file huge size", { v: 1, type: "file", name: "a", mime: "b", size: 2 ** 60, chunkSize: 1, nonce: "x" }, "malformed"],
    ["file note not string", { v: 1, type: "file", name: "a", mime: "b", size: 1, chunkSize: 1, nonce: "x", text: 1 }, "malformed"],
  ];
  for (const [name, value, reason] of cases) {
    it(`rejects ${name}`, async () => {
      const key = generateLinkKey();
      await expectReason(openEnvelope(await rawEnvelope(utf8(JSON.stringify(value)), key), key), reason);
    });
  }

  it("rejects authenticated plaintext that isn't JSON or UTF-8", async () => {
    const key = generateLinkKey();
    await expectReason(openEnvelope(await rawEnvelope(utf8("not json"), key), key), "malformed");
    await expectReason(openEnvelope(await rawEnvelope(new Uint8Array([0xff, 0xfe]), key), key), "malformed");
  });

  it("accepts the chunk size bounds 1 and 64 MiB exactly", async () => {
    expect(MAX_CHUNK_SIZE).toBe(67108864);
    for (const chunkSize of [1, MAX_CHUNK_SIZE]) {
      const key = generateLinkKey();
      const meta: FilePayload = { v: 1, type: "file", name: "b", mime: "", size: 1, chunkSize, nonce: generateFileNonce() };
      const { envelope } = await sealEnvelope(meta, key);
      expect((await openEnvelope(envelope, key)).payload).toEqual(meta);
    }
  });

  it("accepts a file payload with a note and an empty file", async () => {
    const key = generateLinkKey();
    const meta: FilePayload = { v: 1, type: "file", name: "e", mime: "", size: 0, chunkSize: 16, nonce: generateFileNonce(), text: "note" };
    const { envelope } = await sealEnvelope(meta, key);
    expect((await openEnvelope(envelope, key)).payload).toEqual(meta);
  });
});

// ---- files ----

describe.concurrent("chunked files at boundaries", () => {
  const CHUNK = 32;

  async function setup(size: number, chunkSize = CHUNK) {
    const key = generateLinkKey();
    const data = patternBytes(size, size + 7);
    const nonce = generateFileNonce();
    const { keys } = await sealEnvelope({ v: 1, type: "file", name: "f", mime: "x/y", size, chunkSize, nonce }, key);
    const enc = await blobBytes(await encryptFile(new Blob([data]), keys.fileKey, nonce, chunkSize));
    return { data, enc, opts: { fileKey: keys.fileKey, nonce, chunkSize } };
  }

  for (const size of [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK, 3 * CHUNK + 5]) {
    for (const piece of [1, CHUNK + TAG_BYTES, CHUNK + TAG_BYTES + 1, 4096]) {
      it(`size ${size}, stream pieces of ${piece}`, async () => {
        const { data, enc, opts } = await setup(size);
        expect(enc.length).toBe(encryptedSize(size, CHUNK));
        expect(enc.length).toBe(size + TAG_BYTES * chunkCount(size, CHUNK));
        const out = await decryptFileStream(streamOf(enc, piece), opts);
        expect(await blobBytes(out)).toEqual(data);
      });
    }
  }

  it("rejects dropping the whole last chunk of an exact multiple", async () => {
    const { enc, opts } = await setup(3 * CHUNK);
    await expectReason(decryptFileStream(streamOf(enc.slice(0, 2 * (CHUNK + TAG_BYTES))), opts), "wrong_key");
  });

  it("rejects truncation at every possible length", async () => {
    const { enc, opts } = await setup(2 * CHUNK + 3);
    for (let len = 0; len < enc.length; len++) {
      await expectReason(decryptFileStream(streamOf(enc.slice(0, len), 13), opts), "wrong_key");
    }
  });

  it("rejects a duplicated chunk, a dropped middle chunk and a moved last chunk", async () => {
    const { enc, opts } = await setup(3 * CHUNK + 4);
    const E = CHUNK + TAG_BYTES;
    const c = [enc.slice(0, E), enc.slice(E, 2 * E), enc.slice(2 * E, 3 * E), enc.slice(3 * E)];
    await expectReason(decryptFileStream(streamOf(concatBytes(c[0]!, c[0]!, c[2]!, c[3]!)), opts), "wrong_key");
    await expectReason(decryptFileStream(streamOf(concatBytes(c[0]!, c[2]!, c[3]!)), opts), "wrong_key");
    await expectReason(decryptFileStream(streamOf(concatBytes(c[0]!, c[1]!, c[2]!, c[3]!, c[3]!)), opts), "wrong_key");
  });

  it("rejects a chunk spliced in from another file under the same key", async () => {
    const key = generateLinkKey();
    const { keys } = await sealEnvelope(text("k"), key);
    const n1 = generateFileNonce();
    const n2 = generateFileNonce();
    const a = await blobBytes(await encryptFile(new Blob([patternBytes(64, 1)]), keys.fileKey, n1, CHUNK));
    const b = await blobBytes(await encryptFile(new Blob([patternBytes(64, 2)]), keys.fileKey, n2, CHUNK));
    const spliced = concatBytes(b.slice(0, CHUNK + TAG_BYTES), a.slice(CHUNK + TAG_BYTES));
    await expectReason(decryptFileStream(streamOf(spliced), { fileKey: keys.fileKey, nonce: n1, chunkSize: CHUNK }), "wrong_key");
  });

  it("refuses an out-of-range chunk size before reading or allocating anything", async () => {
    const { opts } = await setup(100);
    for (const chunkSize of [0, -1, 1.5, NaN, Infinity, MAX_CHUNK_SIZE + 1, 2 ** 40]) {
      const stream = new ReadableStream<Uint8Array>();
      await expectReason(decryptFileStream(stream, { ...opts, chunkSize }), "malformed");
      expect(stream.locked, String(chunkSize)).toBe(false); // never started reading
    }
  });

  it("rejects a wrong chunk size or nonce in the metadata", async () => {
    const { enc, opts } = await setup(100);
    await expectReason(decryptFileStream(streamOf(enc), { ...opts, chunkSize: CHUNK + 1 }), "wrong_key");
    await expectReason(decryptFileStream(streamOf(enc), { ...opts, nonce: generateFileNonce() }), "wrong_key");
    await expectReason(decryptFileStream(streamOf(enc), { ...opts, nonce: b64uEncode(randomBytes(7)) }), "malformed");
    await expect(encryptFile(new Blob([]), opts.fileKey, b64uEncode(randomBytes(9)), CHUNK)).rejects.toThrow(DecryptError);
  });

  it("reports encryption progress monotonically up to the file size", async () => {
    const { keys } = await sealEnvelope(text("k"), generateLinkKey());
    const seen: [number, number][] = [];
    await encryptFile(new Blob([patternBytes(100)]), keys.fileKey, generateFileNonce(), CHUNK, (d, t) => seen.push([d, t]));
    expect(seen.map(([d]) => d)).toEqual([32, 64, 96, 100]);
    expect(seen.every(([, t]) => t === 100)).toBe(true);
  });

  it("uses encryptedTotal for download progress when given", async () => {
    const { enc, opts } = await setup(70);
    const seen: [number, number][] = [];
    await decryptFileStream(streamOf(enc, 20), { ...opts, encryptedTotal: enc.length, onProgress: (d, t) => seen.push([d, t]) });
    expect(seen.at(-1)).toEqual([enc.length, enc.length]);
    expect(seen.every(([, t]) => t === enc.length)).toBe(true);
    for (let i = 1; i < seen.length; i++) expect(seen[i]![0]).toBeGreaterThan(seen[i - 1]![0]);
  });

  it("matches encryptedSize for real files around the default 1 MiB chunk", async () => {
    const { keys } = await sealEnvelope(text("k"), generateLinkKey());
    for (const size of [DEFAULT_CHUNK_SIZE - 1, DEFAULT_CHUNK_SIZE, DEFAULT_CHUNK_SIZE + 1]) {
      const data = patternBytes(size, size);
      const nonce = generateFileNonce();
      const enc = await blobBytes(await encryptFile(new Blob([data]), keys.fileKey, nonce));
      expect(enc.length, `size ${size}`).toBe(encryptedSize(size));
      const out = await decryptFileStream(streamOf(enc, 300_000), { fileKey: keys.fileKey, nonce, chunkSize: DEFAULT_CHUNK_SIZE });
      expect(await blobBytes(out)).toEqual(data);
    }
  });

  it("chunkCount is at least one", () => {
    expect(chunkCount(0, 10)).toBe(1);
    expect(chunkCount(10, 10)).toBe(1);
    expect(chunkCount(11, 10)).toBe(2);
  });

  it("file nonces are 8 random bytes", () => {
    const a = generateFileNonce();
    expect(b64uDecode(a).length).toBe(8);
    expect(generateFileNonce()).not.toBe(a);
  });
});

// ---- requests ----

describe.concurrent("secret request helpers", () => {
  it("each responder gets a fresh ephemeral key, ML-KEM ciphertext and link key", async () => {
    const kp = await generateRequestKeyPair();
    const a = await createResponseKey("req-1", kp.publicKey);
    const b = await createResponseKey("req-1", kp.publicKey);
    expect(a.responseKeyMaterial.length).toBe(1154);
    expect(a.responseKeyMaterial[0]).toBe(0x02);
    expect(a.responseKeyMaterial[1]).toBe(0x04); // uncompressed ephemeral P-256 point
    expect(b64uEncode(a.responseKeyMaterial.subarray(1, 66))).not.toBe(b64uEncode(b.responseKeyMaterial.subarray(1, 66)));
    expect(b64uEncode(a.responseKeyMaterial.subarray(66))).not.toBe(b64uEncode(b.responseKeyMaterial.subarray(66)));
    expect(b64uEncode(a.linkKey)).not.toBe(b64uEncode(b.linkKey));
    expect(a.linkKey.length).toBe(32);
  });

  it("the requester recovers exactly the responder's key, and only for the same request id", async () => {
    const kp = await generateRequestKeyPair();
    const r = await createResponseKey("abcdefgh12", kp.publicKey);
    expect(await recoverResponseKey("abcdefgh12", kp.ecPrivateKeyPkcs8, kp.pqSeed, r.responseKeyMaterial)).toEqual(r.linkKey);
    for (const other of ["abcdefgh13", "ABCDEFGH12", "abcdefgh12 ", ""]) {
      expect(await recoverResponseKey(other, kp.ecPrivateKeyPkcs8, kp.pqSeed, r.responseKeyMaterial)).not.toEqual(r.linkKey);
    }
  });

  it("the deterministic responder core matches the randomised one's recovery", async () => {
    const kp = await generateRequestKeyPair();
    const eph = await generateRequestKeyPair();
    const m = randomBytes(32);
    const a = await createResponseKeyWith("id-1", kp.publicKey, eph.ecPrivateKeyPkcs8, m);
    const b = await createResponseKeyWith("id-1", kp.publicKey, eph.ecPrivateKeyPkcs8, m);
    expect(a).toEqual(b);
    expect(await recoverResponseKey("id-1", kp.ecPrivateKeyPkcs8, kp.pqSeed, a.responseKeyMaterial)).toEqual(a.linkKey);
    // Only the ML-KEM randomness differs: a different key.
    const c = await createResponseKeyWith("id-1", kp.publicKey, eph.ecPrivateKeyPkcs8, randomBytes(32));
    expect(c.responseKeyMaterial.subarray(0, 66)).toEqual(a.responseKeyMaterial.subarray(0, 66));
    expect(c.linkKey).not.toEqual(a.linkKey);
  });

  it("a tampered ML-KEM ciphertext fails cleanly (implicit rejection, then AES-GCM)", async () => {
    const kp = await generateRequestKeyPair();
    const { linkKey, responseKeyMaterial } = await createResponseKey("flow-id-1", kp.publicKey);
    const { envelope } = await sealEnvelope(text("the reply"), linkKey);
    for (const pos of [66, 600, responseKeyMaterial.length - 1]) {
      const tampered = responseKeyMaterial.slice();
      tampered[pos]! ^= 0x01;
      const k = await recoverResponseKey("flow-id-1", kp.ecPrivateKeyPkcs8, kp.pqSeed, tampered);
      expect(k.length).toBe(32);
      expect(k).not.toEqual(linkKey);
      await expectReason(openEnvelope(envelope, k), "wrong_key");
    }
  });

  it("a tampered ephemeral P-256 key is refused or yields a key that can't open the reply", async () => {
    const kp = await generateRequestKeyPair();
    const { linkKey, responseKeyMaterial } = await createResponseKey("id", kp.publicKey);
    const offCurve = responseKeyMaterial.slice();
    offCurve[65]! ^= 1;
    await expect(recoverResponseKey("id", kp.ecPrivateKeyPkcs8, kp.pqSeed, offCurve)).rejects.toBeTruthy();
    // A valid but different ephemeral key (from another responder) changes the key.
    const other = await createResponseKey("id", kp.publicKey);
    const mixed = concatBytes(responseKeyMaterial.subarray(0, 1), other.responseKeyMaterial.subarray(1, 66), responseKeyMaterial.subarray(66));
    expect(await recoverResponseKey("id", kp.ecPrivateKeyPkcs8, kp.pqSeed, mixed)).not.toEqual(linkKey);
  });

  it("the full request flow decrypts a reply sealed with the derived key", async () => {
    const kp = await generateRequestKeyPair();
    const { linkKey, responseKeyMaterial } = await createResponseKey("flow-id-1", kp.publicKey);
    const { envelope } = await sealEnvelope(text("the reply"), linkKey);
    const k = await recoverResponseKey("flow-id-1", kp.ecPrivateKeyPkcs8, kp.pqSeed, responseKeyMaterial);
    expect((await openEnvelope(envelope, k)).payload).toEqual(text("the reply"));
  });

  it("rejects malformed, old and invalid public keys", async () => {
    const kp = await generateRequestKeyPair();
    const pub = kp.publicKey;
    const cases: [string, Uint8Array][] = [
      ["v1 65-byte P-256 key", pub.slice(1, 66)],
      ["compressed", Uint8Array.of(2, ...pub.slice(2, 34))],
      ["version 1", Uint8Array.of(1, ...pub.slice(1))],
      ["version 3", Uint8Array.of(3, ...pub.slice(1))],
      ["truncated", pub.slice(0, -1)],
      ["too long", Uint8Array.of(...pub, 0)],
      ["empty", new Uint8Array(0)],
    ];
    for (const [name, bad] of cases) {
      expect(() => parseRequestPublicKey(bad as never), name).toThrow(RequestKeyError);
      await expect(createResponseKey("id", bad as never), name).rejects.toThrow(RequestKeyError);
    }
    const offCurve = pub.slice();
    offCurve[65]! ^= 1;
    await expect(createResponseKey("id", offCurve)).rejects.toBeTruthy();
    const badModulus = pub.slice();
    badModulus[66] = 0xff;
    badModulus[67] = 0xff; // first ML-KEM coefficient = 4095 >= q
    await expect(createResponseKey("id", badModulus)).rejects.toThrow(RequestKeyError);
    const { responseKeyMaterial } = await createResponseKey("id", pub);
    for (const bad of [randomBytes(65), responseKeyMaterial.slice(0, -1), Uint8Array.of(1, ...responseKeyMaterial.slice(1))]) {
      await expect(recoverResponseKey("id", kp.ecPrivateKeyPkcs8, kp.pqSeed, bad)).rejects.toThrow(RequestKeyError);
    }
    await expect(recoverResponseKey("id", randomBytes(100), kp.pqSeed, responseKeyMaterial)).rejects.toBeTruthy();
    await expect(recoverResponseKey("id", kp.ecPrivateKeyPkcs8, randomBytes(32), responseKeyMaterial)).rejects.toThrow(RequestKeyError);
  });

  it("both private parts rebuild the public key, and a mismatched part is detected", async () => {
    const kp = await generateRequestKeyPair();
    const other = await generateRequestKeyPair();
    expect(await publicKeyFromPrivate(kp.ecPrivateKeyPkcs8)).toEqual(kp.publicKey.subarray(1, 66));
    expect(await requestPublicKeyFromPrivate(kp.ecPrivateKeyPkcs8, kp.pqSeed)).toEqual(kp.publicKey);
    expect(await privateKeysMatch(kp.publicKey, kp.ecPrivateKeyPkcs8, kp.pqSeed)).toBe(true);
    expect(await privateKeysMatch(kp.publicKey, kp.ecPrivateKeyPkcs8, other.pqSeed)).toBe(false);
    expect(await privateKeysMatch(kp.publicKey, other.ecPrivateKeyPkcs8, kp.pqSeed)).toBe(false);
    expect(await privateKeysMatch(kp.publicKey, kp.ecPrivateKeyPkcs8, kp.pqSeed.slice(0, 32))).toBe(false);
    expect(await privateKeysMatch(kp.publicKey, randomBytes(50), kp.pqSeed)).toBe(false);
  });

  it("fingerprints are the full b64u SHA-256, deterministic and key-specific", async () => {
    const a = await generateRequestKeyPair();
    const b = await generateRequestKeyPair();
    const fa = await publicKeyFingerprint(a.publicKey);
    expect(FINGERPRINT_CHARS).toBe(43);
    expect(fa).toMatch(new RegExp(`^[A-Za-z0-9_-]{${FINGERPRINT_CHARS}}$`));
    expect(await publicKeyFingerprint(a.publicKey.slice())).toBe(fa);
    expect(await publicKeyFingerprint(b.publicKey)).not.toBe(fa);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", a.publicKey));
    expect(b64uDecode(fa)).toEqual(digest);
  });

  it("swapping only the ML-KEM half, or only the P-256 half, changes the fingerprint", async () => {
    const a = await generateRequestKeyPair();
    const b = await generateRequestKeyPair();
    const fa = await publicKeyFingerprint(a.publicKey);
    const pqSwapped = concatBytes(a.publicKey.subarray(0, 66), b.publicKey.subarray(66)); // P-256 kept
    const ecSwapped = concatBytes(a.publicKey.subarray(0, 1), b.publicKey.subarray(1, 66), a.publicKey.subarray(66)); // ML-KEM kept
    for (const swapped of [pqSwapped, ecSwapped]) {
      expect(() => parseRequestPublicKey(swapped)).not.toThrow(); // a well-formed key: only the fingerprint catches it
      expect(fingerprintsMatch(fa, await publicKeyFingerprint(swapped))).toBe(false);
    }
  });

  it("fingerprintsMatch is exact and needs a full-length fingerprint", () => {
    const f = b64uEncode(randomBytes(32));
    const flip = (c: string) => (c === "A" ? "B" : "A");
    expect(fingerprintsMatch(f, f)).toBe(true);
    expect(fingerprintsMatch(f, f.slice(0, -1))).toBe(false);
    expect(fingerprintsMatch(f, f.slice(0, -1) + flip(f.at(-1)!))).toBe(false);
    expect(fingerprintsMatch(f, flip(f[0]!) + f.slice(1))).toBe(false);
    expect(fingerprintsMatch("", "")).toBe(false);
    expect(fingerprintsMatch(f.slice(0, 32), f.slice(0, 32))).toBe(false); // a truncated (v1-length) fingerprint
  });

  it("parses responder fragments strictly", () => {
    const fp = b64uEncode(randomBytes(32));
    const key = randomBytes(32);
    expect(decodeRespondFragment(fp)).toEqual({ fingerprint: fp, labelKey: null });
    expect(decodeRespondFragment("#" + fp)).toEqual({ fingerprint: fp, labelKey: null });
    expect(decodeRespondFragment(encodeRespondFragment(fp, key))).toEqual({ fingerprint: fp, labelKey: key });
    expect(encodeRespondFragment(fp, null)).toBe(fp);
    for (const bad of [
      "",
      "#",
      "0123456789abcdef0123456789abcdef", // v1 hex fingerprint
      fp.slice(1),
      fp + "0",
      fp.slice(0, -1) + "+",
      fp.slice(0, -1) + "=",
      `${fp}.`,
      `${fp}.${b64uEncode(randomBytes(31))}`,
      `${fp}.${b64uEncode(randomBytes(33))}`,
      `${fp}.not*base64`,
      `${fp}.${b64uEncode(key)}.extra`,
      `.${b64uEncode(key)}`,
    ]) {
      expect(decodeRespondFragment(bad), JSON.stringify(bad)).toBeNull();
    }
  });

  it("labels: empty, unicode, wrong key and tampering", async () => {
    // An empty label is still sealed, with a key for the link.
    const empty = await sealRequestTexts("", "");
    expect(empty.label).not.toBe("");
    expect(empty.labelKey.length).toBe(32);
    expect(await openRequestTexts(empty.label, undefined, empty.labelKey)).toEqual({ label: "", note: "" });

    const label = "Bitte das Staging-Passwort 🙏 — danke";
    const { label: ciphertext, labelKey } = await sealRequestTexts(label, "");
    expect(ciphertext).not.toContain("Staging");
    // The server validates labels as password-less envelopes.
    const env = b64uDecode(ciphertext);
    expect(env[0]).toBe(ENVELOPE_VERSION);
    expect(env[1]).toBe(0);
    expect(await openRequestLabel(ciphertext, labelKey)).toBe(label);

    await expect(openRequestLabel(ciphertext, randomBytes(32))).rejects.toBeInstanceOf(RequestTextError);
    const bad = env.slice();
    bad[bad.length - 1]! ^= 1;
    await expect(openRequestLabel(b64uEncode(bad), labelKey)).rejects.toBeInstanceOf(RequestTextError);
    await expect(openRequestLabel("%%%", labelKey)).rejects.toThrow();
    // A request without a sealed label can't be trusted (a dropped note would go unnoticed).
    await expect(openRequestTexts("", undefined, labelKey)).rejects.toBeInstanceOf(RequestTextError);
  });

  it("request texts: each payload names its field, and the label says whether there is a note", async () => {
    const s = await sealRequestTexts("the label", "the note");
    const plain = async (ct: string, key = s.labelKey) => {
      const env = b64uDecode(ct);
      // Decrypt by hand to see the exact JSON (key order is shared with the CLI).
      const { payload } = await openEnvelope(env, key);
      return JSON.stringify(payload);
    };
    expect(await plain(s.label)).toBe('{"v":1,"type":"text","text":"the label","field":"label","hasNote":true}');
    expect(await plain(s.note)).toBe('{"v":1,"type":"text","text":"the note","field":"note"}');
    expect(await openRequestTexts(s.label, s.note, s.labelKey)).toEqual({ label: "the label", note: "the note" });
    const noNote = await sealRequestTexts("only a label", "");
    expect(noNote.note).toBe("");
    expect(await plain(noNote.label, noNote.labelKey)).toContain('"hasNote":false');
  });

  it("request texts: a swapped, dropped or added note fails", async () => {
    const s = await sealRequestTexts("the label", "the note");
    // Swapped by the server: each text is sealed as its own field.
    await expect(openRequestTexts(s.note, s.label, s.labelKey)).rejects.toBeInstanceOf(RequestTextError);
    await expect(openRequestTexts(s.label, s.label, s.labelKey)).rejects.toBeInstanceOf(RequestTextError);
    await expect(openRequestTexts(s.note, undefined, s.labelKey)).rejects.toBeInstanceOf(RequestTextError);
    // Dropped: the label says there is a note.
    await expect(openRequestTexts(s.label, undefined, s.labelKey)).rejects.toThrow(/note is missing/);
    await expect(openRequestTexts(s.label, "", s.labelKey)).rejects.toThrow(/note is missing/);
    // Added: a note (even one sealed with this key) where the label says there is none.
    const bare = await sealRequestTexts("no note here", "", s.labelKey);
    await expect(openRequestTexts(bare.label, s.note, s.labelKey)).rejects.toThrow(/unexpected note/);
  });

  it("request texts sealed by hush-cli open here, and only as sealed", async () => {
    // Written by the CLI's own code (TestCLIRequestTextsFixture); the other direction is
    // cmd/hush-cli/testdata/browser-request-v2.json, which the Go tests open.
    const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
    const f = JSON.parse(readFileSync(resolve(root, "cmd/hush-cli/testdata/cli-request-texts.json"), "utf8")) as {
      labelKey: string; label: string; note: string; labelText: string; noteText: string;
    };
    const key = b64uDecode(f.labelKey);
    expect(await openRequestTexts(f.label, f.note, key)).toEqual({ label: f.labelText, note: f.noteText });
    await expect(openRequestTexts(f.note, f.label, key)).rejects.toBeInstanceOf(RequestTextError);
    await expect(openRequestTexts(f.label, undefined, key)).rejects.toBeInstanceOf(RequestTextError);
  });

  it("reply authorisation: hush-cli's token, verifier and sealed reply check out here (§1.4)", async () => {
    // cli-request-texts.json: the CLI's token and verifier for its label key, and a reply the CLI's
    // respond code sealed to the browser fixture's request (browser-request-v2.json), opened with
    // that export's keys. The other direction is TestBrowserReplyAuthFixture.
    const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
    const read = (f: string) => JSON.parse(readFileSync(resolve(root, "cmd/hush-cli/testdata", f), "utf8"));
    type Reply = { ciphertext: string; responseKeyMaterial: string; text: string };
    const cli = read("cli-request-texts.json") as { labelKey: string; replyToken: string; replyVerifier: string; reply: Reply };
    const browser = read("browser-request-v2.json") as { export: string };
    expect(await deriveReplyToken(b64uDecode(cli.labelKey))).toBe(cli.replyToken);
    expect(await deriveReplyVerifier(b64uDecode(cli.labelKey))).toBe(cli.replyVerifier);
    const rec = JSON.parse(browser.export) as { id: string; privateKey: string; pqSeed: string; labelKey: string };
    const material = b64uDecode(cli.reply.responseKeyMaterial);
    const k = await recoverResponseKey(rec.id, b64uDecode(rec.privateKey), b64uDecode(rec.pqSeed), material);
    const { payload } = await openEnvelope(b64uDecode(cli.reply.ciphertext), k);
    expect(payload).toMatchObject({ type: "text", text: cli.reply.text });
    await verifyReplyMac(b64uDecode(rec.labelKey), rec.id, material, payload.replyMac);
    await expect(verifyReplyMac(b64uDecode(cli.labelKey), rec.id, material, payload.replyMac)).rejects.toThrow();
  });

  it("request texts: unbound or foreign payloads under the label key are refused", async () => {
    const key = generateLinkKey();
    const seal = async (p: unknown) => b64uEncode((await sealEnvelope(p as Payload, key)).envelope);
    // The pre-binding format (no field tag) and a label without hasNote.
    await expect(openRequestTexts(await seal({ v: 1, type: "text", text: "old" }), undefined, key)).rejects.toBeInstanceOf(RequestTextError);
    await expect(openRequestTexts(await seal({ v: 1, type: "text", text: "x", field: "label" }), undefined, key)).rejects.toBeInstanceOf(RequestTextError);
    await expect(openRequestTexts(await seal({ v: 1, type: "text", text: "x", field: "label", hasNote: "no" }), undefined, key)).rejects.toBeInstanceOf(RequestTextError);
    // A file payload sealed with the label key.
    const file = await seal({ v: 1, type: "file", name: "a", mime: "b", size: 0, chunkSize: 1, nonce: generateFileNonce(), field: "label", hasNote: false });
    await expect(openRequestLabel(file, key)).rejects.toThrow(/unexpected shape/);
  });
});
