// Minimal webhook receiver for the E2E suite. Verifies each delivery's HMAC
// signature and keeps {path, id, type, valid, attempt, status, data} in memory
// (nothing it receives is written anywhere); GET /deliveries lists them.
//
//   /hook           accepts every valid delivery
//   /hook-filtered  same, used by an endpoint subscribed to a subset of events
//   /hook-flaky     answers 503 to the first attempt of each event id, then 204
//                   (exercises the sender's retries)
import { createServer } from "node:http";
import { createHmac, timingSafeEqual } from "node:crypto";

const secret = process.env.E2E_WEBHOOK_SECRET;
const PATHS = new Set(["/hook", "/hook-filtered", "/hook-flaky"]);
const attempts = new Map();
const deliveries = [];

createServer((req, res) => {
  if (req.method === "GET" && req.url === "/health") return res.end("ok");
  if (req.method === "GET" && req.url === "/deliveries") {
    return res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" }).end(JSON.stringify(deliveries));
  }
  if (req.method !== "POST" || !PATHS.has(req.url)) return res.writeHead(404).end();
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const body = Buffer.concat(chunks).toString("utf8");
    const id = req.headers["hush-webhook-id"];
    const ts = req.headers["hush-webhook-timestamp"];
    const sig = String(req.headers["hush-webhook-signature"] ?? "");
    const expected = "v1=" + createHmac("sha256", secret).update(`${id}.${ts}.${body}`).digest("hex");
    const fresh = Math.abs(Date.now() / 1000 - Number(ts)) < 300;
    const valid = fresh && sig.length === expected.length && timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
    let payload = {};
    try { payload = JSON.parse(body); } catch {}
    const key = `${req.url} ${id}`;
    const attempt = (attempts.get(key) ?? 0) + 1;
    attempts.set(key, attempt);
    let status = valid ? 204 : 401;
    if (valid && req.url === "/hook-flaky" && attempt === 1) status = 503;
    deliveries.push({
      path: req.url,
      id,
      type: payload.type,
      valid,
      attempt,
      status,
      contentType: req.headers["content-type"],
      userAgent: req.headers["user-agent"],
      data: payload.data,
    });
    res.writeHead(status).end();
  });
}).listen(18409, "127.0.0.1");
