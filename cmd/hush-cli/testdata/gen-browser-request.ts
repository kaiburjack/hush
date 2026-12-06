// Generates testdata/browser-request-v2.json with the web app's own code (web/src), so the CLI
// tests read a real browser export. Run from cmd/hush-cli/testdata:
//   ../../../web/node_modules/.bin/rolldown gen-browser-request.ts --platform node --format esm \
//     --transform.define 'import.meta.env.BASE_URL:"/"' -o /tmp/gen.mjs
//   node /tmp/gen.mjs gen > browser-request-v2.json
// "check FILE [MATERIAL]" imports a CLI-written key file exactly as the browser does.
// The other direction (CLI-sealed label and note, and a CLI-sealed reply to this request, opened
// by the web) is cli-request-texts.json: regenerate it after this file (see TestCLIRequestTextsFixture).
import { b64uEncode, b64uDecode } from "../../../web/src/crypto/encoding";
import {
  deriveReplyToken,
  deriveReplyVerifier,
  generateRequestKeyPair,
  privateKeysMatch,
  publicKeyFingerprint,
  recoverResponseKey,
  sealRequestTexts,
} from "../../../web/src/crypto/request";
import { sealReply } from "../../../web/src/lib/secrets";
import { parseStoredRequest, exportRequest, parseImport } from "../../../web/src/lib/requestStore";
import { readFileSync } from "node:fs";

const mode = process.argv[2];
if (mode === "gen") {
  const kp = await generateRequestKeyPair();
  const label = "Database password for ticket #4711 — «prod» ✓";
  const note = "Please send the read-only one.\nThanks!";
  // The label and note exactly as the web's request page seals them (field-bound, §1.4).
  const sealed = await sealRequestTexts(label, note);
  const labelKey = sealed.labelKey;
  const rec = parseStoredRequest({
    v: 2, id: "BrowserFixture01", privateKey: b64uEncode(kp.ecPrivateKeyPkcs8), pqSeed: b64uEncode(kp.pqSeed),
    publicKey: b64uEncode(kp.publicKey), manageToken: "browser-fixture-manage-token-0123456789",
    labelKey: b64uEncode(labelKey), label, note, createdAt: new Date().toISOString(), expiresAt: "2099-01-01T00:00:00.000Z",
  })!;
  // A reply as the web's respond page seals it (§1.4): to the public key, with the MAC under the
  // label key; and the reply token and verifier the web derives from that key.
  const replyText = "Reply sealed in the browser — «ok» ✓\n";
  const reply = await sealReply({ kind: "text", text: replyText }, rec.id, kp.publicKey, labelKey);
  console.log(JSON.stringify({
    export: exportRequest(rec), labelCiphertext: sealed.label, noteCiphertext: sealed.note,
    fingerprint: await publicKeyFingerprint(kp.publicKey),
    replyToken: await deriveReplyToken(labelKey), replyVerifier: await deriveReplyVerifier(labelKey),
    reply: { ciphertext: reply.sealed.ciphertext, responseKeyMaterial: b64uEncode(reply.responseKeyMaterial), text: replyText },
  }, null, 2));
} else if (mode === "check") {
  // Import a CLI-written key file the way the browser does, then check its keys.
  globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {}, key: () => null, length: 0 } as any;
  const rec = parseImport(readFileSync(process.argv[3], "utf8"));
  const ok = await privateKeysMatch(b64uDecode(rec.publicKey), b64uDecode(rec.privateKey), b64uDecode(rec.pqSeed));
  const same = exportRequest(rec) === readFileSync(process.argv[3], "utf8");
  console.log(JSON.stringify({ id: rec.id, keysMatch: ok, byteIdenticalReExport: same, label: rec.label }));
  if (process.argv[4]) {
    const material = b64uDecode(readFileSync(process.argv[4], "utf8").trim());
    const k = await recoverResponseKey(rec.id, b64uDecode(rec.privateKey), b64uDecode(rec.pqSeed), material);
    console.log("recoveredKey", b64uEncode(k));
  }
}
