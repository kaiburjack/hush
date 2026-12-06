/**
 * API-level end-to-end checks: the real TypeScript crypto (WebCrypto in Node)
 * talking to a live server, independent of the UI.
 */
import { expect, test } from "@playwright/test";
import { b64uDecode, b64uEncode } from "../src/crypto/encoding";
import { generateLinkKey, openEnvelope, sealEnvelope, type FilePayload } from "../src/crypto/envelope";
import { decryptFileStream, encryptFile, generateFileNonce } from "../src/crypto/file";
import {
  createResponseKey,
  deriveReplyMac,
  deriveReplyToken,
  deriveReplyVerifier,
  generateRequestKeyPair,
  openRequestTexts,
  publicKeyFingerprint,
  recoverResponseKey,
  sealRequestTexts,
  verifyReplyMac,
} from "../src/crypto/request";
import { OPEN } from "./fixtures";

const BASE = OPEN;

async function call(method: string, path: string, body?: unknown, headers: Record<string, string> = {}) {
  const init: RequestInit = { method, headers: { ...headers } };
  if (method !== "GET") (init.headers as Record<string, string>)["X-Hush-Client"] = "1";
  if (body instanceof Blob) {
    init.body = body;
    (init.headers as Record<string, string>)["Content-Type"] = "application/octet-stream";
  } else if (body !== undefined) {
    init.body = JSON.stringify(body);
    (init.headers as Record<string, string>)["Content-Type"] = "application/json";
  }
  const res = await fetch(BASE + path, init);
  const text = res.status === 204 ? "" : await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    /* binary */
  }
  return { status: res.status, json };
}

test.describe("API + crypto against a live server", () => {
  test("text secret with password: create, receipt, open, burn", async () => {
    const key = generateLinkKey();
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "hunter2 ✓" }, key, "pw");
    const c = await call("POST", "/api/secrets", {
      ciphertext: b64uEncode(envelope), expiresIn: 3600, oneTime: true, passwordProtected: true, hasFile: false, fileSize: 0,
    });
    expect(c.status).toBe(201);
    const st = await call("GET", `/api/secrets/${c.json.id}`);
    expect(st.json.passwordProtected).toBe(true);
    const o = await call("POST", `/api/secrets/${c.json.id}/open`);
    expect(o.status).toBe(200);
    await expect(openEnvelope(b64uDecode(o.json.ciphertext), key, "wrong")).rejects.toThrow();
    const { payload } = await openEnvelope(b64uDecode(o.json.ciphertext), key, "pw");
    expect(payload).toEqual({ v: 1, type: "text", text: "hunter2 ✓" });
    expect((await call("POST", `/api/secrets/${c.json.id}/open`)).status).toBe(404);
    const r = await call("GET", "/api/receipts", undefined, { "X-Receipt-Token": c.json.receiptToken });
    expect(r.json.status).toBe("burned");
  });

  test("multi-chunk file round trip through upload/download", async () => {
    const key = generateLinkKey();
    const plain = new Uint8Array(2_500_000).map((_, i) => (i * 31 + (i >> 8)) & 0xff);
    const meta: FilePayload = { v: 1, type: "file", name: "data.bin", mime: "application/octet-stream",
      size: plain.length, chunkSize: 1 << 20, nonce: generateFileNonce() };
    const { envelope, keys } = await sealEnvelope(meta, key);
    const enc = await encryptFile(new Blob([plain]), keys.fileKey, meta.nonce, meta.chunkSize);
    const c = await call("POST", "/api/secrets", {
      ciphertext: b64uEncode(envelope), expiresIn: 3600, oneTime: true, passwordProtected: false, hasFile: true, fileSize: enc.size,
    });
    expect(c.status).toBe(201);
    expect((await call("PUT", `/api/secrets/${c.json.id}/file`, enc, { "X-Upload-Token": c.json.uploadToken })).status).toBe(204);
    const o = await call("POST", `/api/secrets/${c.json.id}/open`);
    const opened = await openEnvelope(b64uDecode(o.json.ciphertext), key);
    const p = opened.payload as FilePayload;
    expect(o.json.downloadUrl).toBe(`/api/secrets/${c.json.id}/file`);
    expect(typeof o.json.downloadToken).toBe("string");
    const auth = { "X-Download-Token": o.json.downloadToken };
    // Credentials travel only in headers: no token, a wrong token or a query token is refused.
    expect((await fetch(BASE + o.json.downloadUrl)).ok).toBe(false);
    expect((await fetch(BASE + o.json.downloadUrl, { headers: { "X-Download-Token": "x" + o.json.downloadToken } })).ok).toBe(false);
    expect((await fetch(`${BASE}${o.json.downloadUrl}?token=${o.json.downloadToken}`)).ok).toBe(false);
    // HEAD never consumes a one-time file.
    const head = await fetch(BASE + o.json.downloadUrl, { method: "HEAD", headers: auth });
    expect(head.status).toBe(200);
    const res = await fetch(BASE + o.json.downloadUrl, { headers: auth });
    expect(res.status).toBe(200);
    const blob = await decryptFileStream(res.body!, { fileKey: opened.keys.fileKey, nonce: p.nonce, chunkSize: p.chunkSize });
    expect(new Uint8Array(await blob.arrayBuffer())).toEqual(plain);
    // One-time: claimed by the first open, deleted after the download.
    expect((await call("POST", `/api/secrets/${c.json.id}/open`)).status).toBe(404);
    await expect.poll(async () => (await fetch(BASE + o.json.downloadUrl, { headers: auth })).status).toBe(404);
  });

  test("multi-view file: every open is a counted view with its own download token", async () => {
    const key = generateLinkKey();
    const plain = new Uint8Array(1000).map((_, i) => i & 0xff);
    const meta: FilePayload = { v: 1, type: "file", name: "m.bin", mime: "application/octet-stream",
      size: plain.length, chunkSize: 1 << 20, nonce: generateFileNonce() };
    const { envelope } = await sealEnvelope(meta, key);
    const enc = await encryptFile(new Blob([plain]), (await openEnvelope(envelope, key)).keys.fileKey, meta.nonce, meta.chunkSize);
    const c = await call("POST", "/api/secrets", {
      ciphertext: b64uEncode(envelope), expiresIn: 3600, oneTime: false, passwordProtected: false, hasFile: true, fileSize: enc.size,
    });
    expect((await call("PUT", `/api/secrets/${c.json.id}/file`, enc, { "X-Upload-Token": c.json.uploadToken })).status).toBe(204);
    expect((await fetch(`${BASE}/api/secrets/${c.json.id}/file`)).ok).toBe(false);
    for (let i = 0; i < 2; i++) {
      const o = await call("POST", `/api/secrets/${c.json.id}/open`);
      const res = await fetch(BASE + o.json.downloadUrl, { headers: { "X-Download-Token": o.json.downloadToken } });
      expect(res.status).toBe(200);
      expect((await res.arrayBuffer()).byteLength).toBe(enc.size);
    }
    const r = await call("GET", "/api/receipts", undefined, { "X-Receipt-Token": c.json.receiptToken });
    expect(r.json.views).toBe(2);
  });

  test("secret request: hybrid P-256 + ML-KEM-768 response collected by the requester", async () => {
    const kp = await generateRequestKeyPair();
    const fp = await publicKeyFingerprint(kp.publicKey);
    const label = await sealRequestTexts("API key please", "");
    const cr = await call("POST", "/api/requests", {
      publicKey: b64uEncode(kp.publicKey), replyVerifier: await deriveReplyVerifier(label.labelKey), label: label.label, expiresIn: 86400, responseExpiresIn: 3600,
    });
    expect(cr.status).toBe(201);
    // Responder: with the reply token from the link's label key, pin the public key, read the label.
    const auth = { "X-Reply-Token": await deriveReplyToken(label.labelKey) };
    const pub = await call("GET", `/api/requests/${cr.json.id}`, undefined, auth);
    expect(pub.json.label).toBe(label.label);
    expect(pub.json.requestedBy).toBeNull();
    expect(b64uDecode(pub.json.publicKey).length).toBe(1250);
    expect(await publicKeyFingerprint(b64uDecode(pub.json.publicKey))).toBe(fp);
    expect(await openRequestTexts(pub.json.label, pub.json.note, label.labelKey)).toEqual({ label: "API key please", note: "" });
    const { linkKey, responseKeyMaterial } = await createResponseKey(cr.json.id, b64uDecode(pub.json.publicKey));
    const replyMac = await deriveReplyMac(label.labelKey, cr.json.id, responseKeyMaterial);
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "sk-live-123", replyMac }, linkKey);
    const rr = await call("POST", `/api/requests/${cr.json.id}/response`, {
      ciphertext: b64uEncode(envelope), ephemeralPublicKey: b64uEncode(responseKeyMaterial), hasFile: false, fileSize: 0,
      keyVersion: pub.json.keyVersion, // from the same fetch that supplied the public key
    }, auth);
    expect(rr.status).toBe(201);
    // Requester
    const resp = await call("GET", `/api/requests/${cr.json.id}/response`, undefined, { "X-Request-Token": cr.json.manageToken });
    expect(resp.json.status).toBe("fulfilled");
    expect(resp.json.ephemeralPublicKey).toBe(b64uEncode(responseKeyMaterial));
    const k = await recoverResponseKey(cr.json.id, kp.ecPrivateKeyPkcs8, kp.pqSeed, b64uDecode(resp.json.ephemeralPublicKey));
    const o = await call("POST", `/api/secrets/${resp.json.secretId}/open`);
    const { payload } = await openEnvelope(b64uDecode(o.json.ciphertext), k);
    expect(payload).toEqual({ v: 1, type: "text", text: "sk-live-123", replyMac });
    await verifyReplyMac(label.labelKey, cr.json.id, b64uDecode(resp.json.ephemeralPublicKey), payload.replyMac);
  });

  test("secret request: without the reply token the request is unknown, and a reply is refused", async () => {
    const kp = await generateRequestKeyPair();
    const label = await sealRequestTexts("only for the link holder", "");
    const cr = await call("POST", "/api/requests", {
      publicKey: b64uEncode(kp.publicKey), replyVerifier: await deriveReplyVerifier(label.labelKey), label: label.label, expiresIn: 86400, responseExpiresIn: 3600,
    });
    expect(cr.status).toBe(201);
    // Someone who learned only the ID (a log, a Referer): every answer is the unknown request's.
    const unknown = await call("GET", "/api/requests/AAAAAAAAAAAAAAAAAAAAAA");
    const otherToken = await deriveReplyToken(generateLinkKey());
    for (const headers of [{}, { "X-Reply-Token": otherToken }, { "X-Reply-Token": "" }] as Record<string, string>[]) {
      const g = await call("GET", `/api/requests/${cr.json.id}`, undefined, headers);
      expect(g).toEqual({ status: 404, json: unknown.json });
    }
    // Nor does the token work in the URL.
    const q = await call("GET", `/api/requests/${cr.json.id}?replyToken=${await deriveReplyToken(label.labelKey)}`);
    expect(q.status).toBe(404);
    // A forged reply (the public key from elsewhere) is refused the same way.
    const { linkKey, responseKeyMaterial } = await createResponseKey(cr.json.id, kp.publicKey);
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "attacker-chosen" }, linkKey);
    const body = { ciphertext: b64uEncode(envelope), ephemeralPublicKey: b64uEncode(responseKeyMaterial), hasFile: false, fileSize: 0, keyVersion: 1 };
    for (const headers of [{}, { "X-Reply-Token": otherToken }] as Record<string, string>[]) {
      const r = await call("POST", `/api/requests/${cr.json.id}/response`, body, headers);
      expect(r.status).toBe(404);
      expect(r.json.code).toBe("not_found");
    }
    // Nothing arrived; the real responder still can reply.
    const st = await call("GET", `/api/requests/${cr.json.id}/response`, undefined, { "X-Request-Token": cr.json.manageToken });
    expect(st.json.status).toBe("open");
    const ok = await call("POST", `/api/requests/${cr.json.id}/response`, body, { "X-Reply-Token": await deriveReplyToken(label.labelKey) });
    expect(ok.status).toBe(201);
  });

  test("secret request: a tampered ML-KEM ciphertext is stored but the reply can't be opened", async () => {
    const kp = await generateRequestKeyPair();
    const lk = generateLinkKey();
    const cr = await call("POST", "/api/requests", { publicKey: b64uEncode(kp.publicKey), replyVerifier: await deriveReplyVerifier(lk), label: "", expiresIn: 86400, responseExpiresIn: 3600 });
    const { linkKey, responseKeyMaterial } = await createResponseKey(cr.json.id, kp.publicKey);
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "never seen" }, linkKey);
    const tampered = responseKeyMaterial.slice();
    tampered[1000]! ^= 0x10; // inside the ML-KEM ciphertext: the server can't (and shouldn't) notice
    const rr = await call("POST", `/api/requests/${cr.json.id}/response`, { ciphertext: b64uEncode(envelope), ephemeralPublicKey: b64uEncode(tampered), hasFile: false, fileSize: 0, keyVersion: 1 }, {
      "X-Reply-Token": await deriveReplyToken(lk),
    });
    expect(rr.status).toBe(201);
    const resp = await call("GET", `/api/requests/${cr.json.id}/response`, undefined, { "X-Request-Token": cr.json.manageToken });
    const k = await recoverResponseKey(cr.json.id, kp.ecPrivateKeyPkcs8, kp.pqSeed, b64uDecode(resp.json.ephemeralPublicKey));
    expect(k).not.toEqual(linkKey);
    const o = await call("POST", `/api/secrets/${resp.json.secretId}/open`);
    await expect(openEnvelope(b64uDecode(o.json.ciphertext), k)).rejects.toMatchObject({ reason: "wrong_key" });
  });

  test("secret request: the server rejects old (v1) and malformed hybrid keys everywhere", async () => {
    const kp = await generateRequestKeyPair();
    const pub = kp.publicKey;
    const badKeys: [string, Uint8Array][] = [
      ["v1 65-byte P-256", pub.slice(1, 66)],
      ["version 1", Uint8Array.of(1, ...pub.slice(1))],
      ["truncated", pub.slice(0, -1)],
      ["P-256 off curve", (() => { const b = pub.slice(); b[65]! ^= 1; return b; })()],
      ["ML-KEM modulus", (() => { const b = pub.slice(); b[66] = 0xff; b[67] = 0xff; return b; })()],
    ];
    const lk = generateLinkKey();
    const replyVerifier = await deriveReplyVerifier(lk);
    const auth = { "X-Reply-Token": await deriveReplyToken(lk) };
    const cr = await call("POST", "/api/requests", { publicKey: b64uEncode(pub), replyVerifier, label: "", expiresIn: 86400, responseExpiresIn: 3600 });
    expect(cr.status).toBe(201);
    for (const [name, bad] of badKeys) {
      const c = await call("POST", "/api/requests", { publicKey: b64uEncode(bad), replyVerifier, label: "", expiresIn: 86400, responseExpiresIn: 3600 });
      expect(c.status, `create ${name}`).toBe(400);
      const put = await call("PUT", `/api/requests/${cr.json.id}/key`, { publicKey: b64uEncode(bad) }, { "X-Request-Token": cr.json.manageToken });
      expect(put.status, `PUT key ${name}`).toBe(400);
    }
    const { responseKeyMaterial } = await createResponseKey(cr.json.id, pub);
    const { envelope } = await sealEnvelope({ v: 1, type: "text", text: "x" }, generateLinkKey());
    for (const [name, bad] of [
      ["v1 65-byte ephemeral key", responseKeyMaterial.slice(1, 66)],
      ["version 1", Uint8Array.of(1, ...responseKeyMaterial.slice(1))],
      ["truncated", responseKeyMaterial.slice(0, -1)],
    ] as const) {
      const r = await call("POST", `/api/requests/${cr.json.id}/response`, { ciphertext: b64uEncode(envelope), ephemeralPublicKey: b64uEncode(bad), hasFile: false, fileSize: 0, keyVersion: 1 }, auth);
      expect(r.status, `respond ${name}`).toBe(400);
    }
    const st = await call("GET", `/api/requests/${cr.json.id}/response`, undefined, { "X-Request-Token": cr.json.manageToken });
    expect(st.json.status).toBe("open");
  });
});
