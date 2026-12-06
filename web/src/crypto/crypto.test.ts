import { describe, expect, it } from "vitest";
import { b64uDecode, b64uEncode, randomBytes, type Bytes } from "./encoding";
import {
  DecryptError,
  envelopeNeedsPassword,
  generateLinkKey,
  openEnvelope,
  sealEnvelope,
  type FilePayload,
} from "./envelope";
import { decryptFileStream, encryptedSize, encryptFile, generateFileNonce } from "./file";
import {
  createResponseKey,
  decodeRespondFragment,
  encodeRespondFragment,
  fingerprintsMatch,
  generateRequestKeyPair,
  openLabel,
  publicKeyFingerprint,
  publicKeyFromPrivate,
  recoverResponseKey,
  RequestKeyError,
  requestPublicKeyFromPrivate,
  sealLabel,
} from "./request";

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

async function expectReason(p: Promise<unknown>, reason: DecryptError["reason"]) {
  const err = await p.then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(DecryptError);
  expect((err as DecryptError).reason).toBe(reason);
}

// Pure crypto, no mocks, timers or module state: tests run concurrently (WebCrypto work overlaps).
describe.concurrent("base64url", () => {
  it("round-trips all lengths without padding", () => {
    for (let n = 0; n < 70; n++) {
      const b = randomBytes(n);
      const s = b64uEncode(b);
      expect(s).not.toMatch(/[+/=]/);
      expect(b64uDecode(s)).toEqual(b);
    }
  });

  it("rejects invalid input", () => {
    expect(() => b64uDecode("abc$")).toThrow();
    expect(() => b64uDecode("a")).toThrow();
  });
});

describe.concurrent("envelope", () => {
  it("round-trips a text secret without a password", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "hunter2 ✓" }, key);
    expect(envelope[0]).toBe(1);
    expect(envelope[1]).toBe(0);
    expect(envelopeNeedsPassword(envelope)).toBe(false);
    const { payload } = await openEnvelope(envelope, key);
    expect(payload).toEqual({ v: 1, type: "text", text: "hunter2 ✓" });
  });

  it("round-trips with a password and lays out the header as specified", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "s3cret" }, key, "correct horse");
    expect(envelope[1]).toBe(1);
    // version + flags + salt(16) + iv(12) + ciphertext(>=16)
    expect(envelope.length).toBeGreaterThanOrEqual(2 + 16 + 12 + 16);
    expect(envelopeNeedsPassword(envelope)).toBe(true);
    const { payload } = await openEnvelope(envelope, key, "correct horse");
    expect(payload).toMatchObject({ type: "text", text: "s3cret" });
  });

  it("normalises passwords to NFC: NFD and NFC forms open the same secret (§1.1)", async () => {
    const key = generateLinkKey();
    const nfd = "Cafe\u0301-\u212b"; // "Café-Å" written with combining marks / the angstrom sign
    const nfc = "Caf\u00e9-\u00c5";
    expect(nfd).not.toBe(nfc);
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "same" }, key, nfd);
    const { payload } = await openEnvelope(envelope, key, nfc);
    expect(payload).toMatchObject({ text: "same" });
    const again = await sealEnvelope({ v: 1, type: "text", text: "same" }, key, nfc);
    await expect(openEnvelope(again.envelope, key, nfd)).resolves.toBeTruthy();
    await expectReason(openEnvelope(envelope, key, "Cafe-A"), "wrong_key");
  });

  it("requires the password and rejects a wrong one", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "x" }, key, "right");
    await expectReason(openEnvelope(envelope, key), "password_required");
    await expectReason(openEnvelope(envelope, key, "wrong"), "wrong_key");
  });

  it("rejects a wrong link key", async () => {
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "x" }, generateLinkKey());
    await expectReason(openEnvelope(envelope, generateLinkKey()), "wrong_key");
  });

  it("authenticates the header (flags / salt / version)", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "x" }, key, "pw");

    const saltFlip = envelope.slice();
    saltFlip[5]! ^= 0x01;
    await expectReason(openEnvelope(saltFlip, key, "pw"), "wrong_key");

    const unknownFlag = envelope.slice();
    unknownFlag[1] = 0x03;
    await expectReason(openEnvelope(unknownFlag, key, "pw"), "malformed");

    const badVersion = envelope.slice();
    badVersion[0] = 0x02;
    await expectReason(openEnvelope(badVersion, key, "pw"), "unsupported_version");

    const ctFlip = envelope.slice();
    ctFlip[ctFlip.length - 1]! ^= 0x80;
    await expectReason(openEnvelope(ctFlip, key, "pw"), "wrong_key");
  });

  it("detects a stripped password flag (header is AAD)", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "x" }, key);
    // Forge a password envelope by inserting a salt and setting the flag.
    const forged = new Uint8Array(envelope.length + 16);
    forged.set([1, 1], 0);
    forged.set(envelope.subarray(2), 18);
    await expectReason(openEnvelope(forged, key, "anything"), "wrong_key");
  });

  it("rejects truncated envelopes", async () => {
    await expectReason(openEnvelope(new Uint8Array([1]), generateLinkKey()), "malformed");
    await expectReason(openEnvelope(new Uint8Array([1, 0, 1, 2, 3]), generateLinkKey()), "malformed");
  });
});

describe.concurrent("file stream", () => {
  it("computes encryptedSize per spec", () => {
    expect(encryptedSize(0, 1024)).toBe(16);
    expect(encryptedSize(1, 1024)).toBe(17);
    expect(encryptedSize(1024, 1024)).toBe(1040);
    expect(encryptedSize(1025, 1024)).toBe(1025 + 32);
    expect(encryptedSize(3 * 1024 * 1024)).toBe(3 * 1024 * 1024 + 48);
  });

  async function setup(size: number, chunkSize: number, password?: string) {
    const key = generateLinkKey();
    const data = randomBytes(size);
    const meta: FilePayload = {
      v: 1,
      type: "file",
      name: "x.bin",
      mime: "application/x-test",
      size,
      chunkSize,
      nonce: generateFileNonce(),
    };
    const { envelope, keys } = await sealEnvelope(meta, key, password);
    const enc = await blobBytes(await encryptFile(new Blob([data]), keys.fileKey, meta.nonce, chunkSize));
    return { key, data, meta, envelope, enc };
  }

  for (const [size, chunk] of [
    [0, 16],
    [1, 16],
    [16, 16],
    [17, 16],
    [100, 16],
    [64, 16],
    [5000, 1000],
  ] as const) {
    it(`round-trips ${size} bytes with chunkSize ${chunk}`, async () => {
      const { data, meta, enc, key, envelope } = await setup(size, chunk);
      expect(enc.length).toBe(encryptedSize(size, chunk));
      const { payload, keys } = await openEnvelope(envelope, key);
      expect(payload).toEqual(meta);
      let last = 0;
      const out = await decryptFileStream(streamOf(enc, 5), {
        fileKey: keys.fileKey,
        nonce: meta.nonce,
        chunkSize: chunk,
        mime: meta.mime,
        encryptedTotal: enc.length,
        onProgress: (d) => (last = d),
      });
      expect(last).toBe(enc.length);
      expect(out.type).toBe("application/x-test");
      expect(await blobBytes(out)).toEqual(data);
    });
  }

  it("round-trips a file with a password", async () => {
    const { data, meta, enc, key, envelope } = await setup(300, 64, "pw");
    const { keys } = await openEnvelope(envelope, key, "pw");
    const out = await decryptFileStream(streamOf(enc, 33), { fileKey: keys.fileKey, nonce: meta.nonce, chunkSize: 64 });
    expect(await blobBytes(out)).toEqual(data);
  });

  it("detects truncation at a chunk boundary and mid-chunk", async () => {
    const { meta, enc, key, envelope } = await setup(100, 16);
    const { keys } = await openEnvelope(envelope, key);
    const opts = { fileKey: keys.fileKey, nonce: meta.nonce, chunkSize: 16 };
    await expectReason(decryptFileStream(streamOf(enc.slice(0, 32 * 3)), opts), "wrong_key");
    await expectReason(decryptFileStream(streamOf(enc.slice(0, 50)), opts), "wrong_key");
    await expectReason(decryptFileStream(streamOf(enc.slice(0, 10)), opts), "wrong_key");
    await expectReason(decryptFileStream(streamOf(new Uint8Array(0)), opts), "wrong_key");
  });

  it("detects appended data, reordered chunks and bit flips", async () => {
    const { meta, enc, key, envelope } = await setup(64, 16);
    const { keys } = await openEnvelope(envelope, key);
    const opts = { fileKey: keys.fileKey, nonce: meta.nonce, chunkSize: 16 };

    const appended = new Uint8Array(enc.length + 32);
    appended.set(enc);
    await expectReason(decryptFileStream(streamOf(appended), opts), "wrong_key");

    const swapped = enc.slice();
    swapped.set(enc.subarray(32, 64), 0);
    swapped.set(enc.subarray(0, 32), 32);
    await expectReason(decryptFileStream(streamOf(swapped), opts), "wrong_key");

    const flipped = enc.slice();
    flipped[40]! ^= 1;
    await expectReason(decryptFileStream(streamOf(flipped), opts), "wrong_key");
  });

  it("fails with the wrong file key", async () => {
    const { meta, enc } = await setup(40, 16);
    const other = await setup(40, 16);
    const { keys } = await openEnvelope(other.envelope, other.key);
    await expectReason(
      decryptFileStream(streamOf(enc), { fileKey: keys.fileKey, nonce: meta.nonce, chunkSize: 16 }),
      "wrong_key",
    );
  });
});

describe.concurrent("secret requests", () => {
  it("derives the same link key on both sides", async () => {
    const req = await generateRequestKeyPair();
    expect(req.publicKey.length).toBe(1250);
    expect(req.publicKey[0]).toBe(0x02);
    expect(req.pqSeed.length).toBe(64);
    expect(await publicKeyFromPrivate(req.ecPrivateKeyPkcs8)).toEqual(req.publicKey.subarray(1, 66));
    expect(await requestPublicKeyFromPrivate(req.ecPrivateKeyPkcs8, req.pqSeed)).toEqual(req.publicKey);

    const { linkKey, responseKeyMaterial } = await createResponseKey("req-1", req.publicKey);
    expect(linkKey.length).toBe(32);
    expect(responseKeyMaterial.length).toBe(1154);
    expect(responseKeyMaterial[0]).toBe(0x02);
    const recovered = await recoverResponseKey("req-1", req.ecPrivateKeyPkcs8, req.pqSeed, responseKeyMaterial);
    expect(recovered).toEqual(linkKey);

    // Full round trip through an envelope.
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "db password" }, linkKey);
    const { payload } = await openEnvelope(envelope, recovered);
    expect(payload).toMatchObject({ text: "db password" });
  });

  it("binds the link key to the request id", async () => {
    const req = await generateRequestKeyPair();
    const { linkKey, responseKeyMaterial } = await createResponseKey("req-1", req.publicKey);
    expect(await recoverResponseKey("req-2", req.ecPrivateKeyPkcs8, req.pqSeed, responseKeyMaterial)).not.toEqual(linkKey);
  });

  it("does not let another key pair, or either half of one, recover the key", async () => {
    const req = await generateRequestKeyPair();
    const other = await generateRequestKeyPair();
    const { linkKey, responseKeyMaterial } = await createResponseKey("r", req.publicKey);
    expect(await recoverResponseKey("r", other.ecPrivateKeyPkcs8, other.pqSeed, responseKeyMaterial)).not.toEqual(linkKey);
    // Breaking only one of the two exchanges is not enough.
    expect(await recoverResponseKey("r", req.ecPrivateKeyPkcs8, other.pqSeed, responseKeyMaterial)).not.toEqual(linkKey);
    expect(await recoverResponseKey("r", other.ecPrivateKeyPkcs8, req.pqSeed, responseKeyMaterial)).not.toEqual(linkKey);
  });

  it("rejects malformed and old P-256-only public keys", async () => {
    await expect(createResponseKey("r", randomBytes(65))).rejects.toThrow(RequestKeyError);
    await expect(createResponseKey("r", randomBytes(33))).rejects.toThrow(RequestKeyError);
    const v1 = (await generateRequestKeyPair()).publicKey.slice(1, 66); // the old 65-byte format
    await expect(createResponseKey("r", v1)).rejects.toThrow(RequestKeyError);
  });

  it("fingerprints public keys and detects a swapped key", async () => {
    const a = await generateRequestKeyPair();
    const b = await generateRequestKeyPair();
    const fa = await publicKeyFingerprint(a.publicKey);
    expect(fa).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(fa).toBe(b64uEncode(new Uint8Array(await crypto.subtle.digest("SHA-256", a.publicKey))));
    expect(await publicKeyFingerprint(a.publicKey)).toBe(fa);
    expect(fingerprintsMatch(fa, await publicKeyFingerprint(b.publicKey))).toBe(false);
    expect(fingerprintsMatch(fa, fa)).toBe(true);
  });

  it("encodes and decodes responder link fragments", async () => {
    const fp = b64uEncode(randomBytes(32));
    const key = randomBytes(32);
    expect(decodeRespondFragment("#" + encodeRespondFragment(fp, key))).toEqual({ fingerprint: fp, labelKey: key });
    expect(decodeRespondFragment(encodeRespondFragment(fp, null))).toEqual({ fingerprint: fp, labelKey: null });
    expect(decodeRespondFragment("")).toBeNull();
    expect(decodeRespondFragment("xyz")).toBeNull();
    expect(decodeRespondFragment(fp.slice(0, 42))).toBeNull();
    expect(decodeRespondFragment(fp + "A")).toBeNull();
    expect(decodeRespondFragment("0123456789abcdef0123456789abcdef")).toBeNull(); // v1 hex fingerprint
    expect(decodeRespondFragment(`${fp}.${b64uEncode(randomBytes(16))}`)).toBeNull();
    expect(decodeRespondFragment(`${fp}.a.b`)).toBeNull();
  });

  it("encrypts labels so only the link key opens them", async () => {
    const { ciphertext, labelKey } = await sealLabel("staging DB password");
    expect(ciphertext).not.toContain("staging");
    expect(await openLabel(ciphertext, labelKey!)).toBe("staging DB password");
    await expect(openLabel(ciphertext, randomBytes(32))).rejects.toThrow();
    expect(await sealLabel("")).toEqual({ ciphertext: "", labelKey: null });
  });
});
