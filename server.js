import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 8787);
const PUBLIC_KEY = process.env.HG_PUBLIC_KEY || "hg_public_v1";
const SIGNING_SECRET = process.env.HG_SIGNING_SECRET;
const CHALLENGE_TTL = 2 * 60;
const VERIFY_TTL = 3 * 60;
const MAX_BODY = 16_384;

if (!SIGNING_SECRET || SIGNING_SECRET.length < 32) {
  console.error("Set HG_SIGNING_SECRET to a random value of at least 32 characters.");
  process.exit(1);
}

const b64 = (v) => Buffer.from(v).toString("base64url");
const safeEqual = (a, b) => {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
};
function sign(payload) {
  const body = b64(JSON.stringify(payload));
  const mac = crypto.createHmac("sha256", SIGNING_SECRET).update(body).digest("base64url");
  return `${body}.${mac}`;
}
function readSigned(token) {
  if (typeof token !== "string" || token.length > 4096) return null;
  const [body, mac, extra] = token.split(".");
  if (!body || !mac || extra) return null;
  const expected = crypto.createHmac("sha256", SIGNING_SECRET).update(body).digest("base64url");
  if (!safeEqual(mac, expected)) return null;
  try { return JSON.parse(Buffer.from(body, "base64url").toString("utf8")); }
  catch { return null; }
}
function send(res, status, data, headers = {}) {
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET,POST,OPTIONS",
    "access-control-allow-headers": "content-type,x-hg-site-key",
    "x-content-type-options": "nosniff",
    ...headers
  });
  res.end(JSON.stringify(data));
}
function getBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", chunk => {
      raw += chunk;
      if (raw.length > MAX_BODY) { reject(new Error("BODY_TOO_LARGE")); req.destroy(); }
    });
    req.on("end", () => {
      try { resolve(raw ? JSON.parse(raw) : {}); }
      catch { reject(new Error("BAD_JSON")); }
    });
    req.on("error", reject);
  });
}
function keyOK(req, body) {
  const supplied = req.headers["x-hg-site-key"] || body.siteKey || "";
  return safeEqual(supplied, PUBLIC_KEY);
}
function pickChallenge() {
  const tasks = [
    { prompt: "কোনটি ফল?", choices: ["আপেল", "চেয়ার", "জুতা"], answer: 0 },
    { prompt: "Which one is an animal?", choices: ["Table", "Rabbit", "Bottle"], answer: 1 },
    { prompt: "কোনটি যানবাহন?", choices: ["বাস", "কমলালেবু", "বই"], answer: 0 },
    { prompt: "Which one is used for reading?", choices: ["Book", "Spoon", "Shoe"], answer: 0 },
    { prompt: "কোনটি পানিতে পাওয়া যায়?", choices: ["মাছ", "গাছের চেয়ার", "কম্পিউটার"], answer: 0 }
  ];
  return tasks[crypto.randomInt(tasks.length)];
}
function leadingZeroBits(hex, bits) {
  let count = 0;
  for (const ch of hex) {
    const n = parseInt(ch, 16);
    if (n === 0) count += 4;
    else {
      count += Math.clz32(n) - 28;
      break;
    }
  }
  return count >= bits;
}
function validWork(seed, nonce, bits) {
  if (typeof nonce !== "string" || nonce.length > 100) return false;
  const digest = crypto.createHash("sha256").update(seed + ":" + nonce).digest("hex");
  return leadingZeroBits(digest, bits);
}
const mime = { ".html":"text/html; charset=utf-8", ".css":"text/css; charset=utf-8", ".js":"text/javascript; charset=utf-8", ".json":"application/json; charset=utf-8", ".txt":"text/plain; charset=utf-8", ".md":"text/markdown; charset=utf-8", ".svg":"image/svg+xml" };

const server = http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET,POST,OPTIONS",
      "access-control-allow-headers": "content-type,x-hg-site-key",
      "access-control-max-age": "86400"
    }).end();
    return;
  }

  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  try {
    if (req.method === "GET" && url.pathname === "/api/v1/health") {
      return send(res, 200, { ok: true, service: "HumanGuard", version: "1.0.0", database: false });
    }

    if (req.method === "POST" && url.pathname === "/api/v1/challenge") {
      const body = await getBody(req);
      if (!keyOK(req, body)) return send(res, 401, { ok: false, error: "INVALID_SITE_KEY" });
      const task = pickChallenge();
      const now = Math.floor(Date.now() / 1000);
      const challengeId = crypto.randomUUID();
      const seed = crypto.randomBytes(16).toString("hex");
      const bits = 12;
      const challengeToken = sign({
        typ: "challenge", id: challengeId, answer: task.answer,
        exp: now + CHALLENGE_TTL, seed, bits
      });
      return send(res, 200, {
        ok: true, challengeId, challengeToken,
        challenge: { prompt: task.prompt, choices: task.choices },
        proofOfWork: { algorithm: "SHA-256", seed, leadingZeroBits: bits },
        expiresIn: CHALLENGE_TTL
      });
    }

    if (req.method === "POST" && url.pathname === "/api/v1/verify") {
      const body = await getBody(req);
      if (!keyOK(req, body)) return send(res, 401, { ok: false, error: "INVALID_SITE_KEY" });
      const challenge = readSigned(body.challengeToken);
      const now = Math.floor(Date.now() / 1000);
      if (!challenge || challenge.typ !== "challenge" || challenge.exp < now)
        return send(res, 400, { ok: false, error: "INVALID_OR_EXPIRED_CHALLENGE" });
      if (Number(body.answer) !== challenge.answer)
        return send(res, 403, { ok: false, error: "CHALLENGE_FAILED" });
      if (!validWork(challenge.seed, body.workNonce, challenge.bits))
        return send(res, 403, { ok: false, error: "PROOF_OF_WORK_FAILED" });

      const verificationToken = sign({
        typ: "verified", id: challenge.id,
        iat: now, exp: now + VERIFY_TTL
      });
      return send(res, 200, {
        ok: true, humanCheck: "passed",
        verificationToken, expiresIn: VERIFY_TTL,
        note: "Stateless token: it can be replayed until expiry. See security docs."
      });
    }

    if (req.method === "POST" && url.pathname === "/api/v1/validate") {
      const body = await getBody(req);
      if (!keyOK(req, body)) return send(res, 401, { ok: false, error: "INVALID_SITE_KEY" });
      const token = readSigned(body.verificationToken);
      const now = Math.floor(Date.now() / 1000);
      if (!token || token.typ !== "verified" || token.exp < now)
        return send(res, 403, { ok: false, valid: false, error: "INVALID_OR_EXPIRED_TOKEN" });
      return send(res, 200, { ok: true, valid: true, expiresAt: token.exp });
    }

    if (req.method === "GET") {
      const requested = url.pathname === "/" ? "/index.html" : url.pathname;
      const normalized = path.normalize(requested).replace(/^(\.\.[/\\])+/, "");
      const file = path.join(__dirname, "public", normalized);
      if (!file.startsWith(path.join(__dirname, "public"))) return send(res, 403, { error: "FORBIDDEN" });
      if (!fs.existsSync(file) || !fs.statSync(file).isFile()) return send(res, 404, { error: "NOT_FOUND" });
      res.writeHead(200, { "content-type": mime[path.extname(file)] || "application/octet-stream", "x-content-type-options":"nosniff" });
      fs.createReadStream(file).pipe(res);
      return;
    }
    return send(res, 404, { ok: false, error: "NOT_FOUND" });
  } catch (err) {
    const status = err.message === "BODY_TOO_LARGE" ? 413 : 400;
    return send(res, status, { ok: false, error: err.message === "BAD_JSON" ? "INVALID_JSON" : "REQUEST_FAILED" });
  }
});

server.listen(PORT, () => console.log(`HumanGuard running at http://localhost:${PORT}`));
