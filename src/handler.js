import crypto from "node:crypto";

const PUBLIC_KEY = process.env.HG_PUBLIC_KEY || "hg_public_v1";
const SECRET = process.env.HG_SIGNING_SECRET || "";
const CHALLENGE_TTL = 120;
const VERIFY_TTL = 180;
const MAX_TOKEN_LENGTH = 4096;

const tasks = [
  { prompt: "কোনটি ফল?", choices: ["আপেল", "চেয়ার", "জুতা"], answer: 0 },
  { prompt: "Which one is an animal?", choices: ["Table", "Rabbit", "Bottle"], answer: 1 },
  { prompt: "কোনটি যানবাহন?", choices: ["বাস", "কমলালেবু", "বই"], answer: 0 },
  { prompt: "Which one is used for reading?", choices: ["Book", "Spoon", "Shoe"], answer: 0 },
  { prompt: "কোনটি পানিতে পাওয়া যায়?", choices: ["মাছ", "চেয়ার", "কম্পিউটার"], answer: 0 }
];

const b64 = value => Buffer.from(value).toString("base64url");

function safeEqual(a, b) {
  const aa = Buffer.from(String(a ?? ""));
  const bb = Buffer.from(String(b ?? ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function sign(payload) {
  const body = b64(JSON.stringify(payload));
  const mac = crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
  return `${body}.${mac}`;
}

function readSigned(token) {
  if (typeof token !== "string" || token.length > MAX_TOKEN_LENGTH) return null;
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  const expected = crypto.createHmac("sha256", SECRET).update(parts[0]).digest("base64url");
  if (!safeEqual(parts[1], expected)) return null;
  try {
    return JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

function json(res, status, payload, extraHeaders = {}) {
  res.statusCode = status;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.setHeader("cache-control", "no-store");
  res.setHeader("access-control-allow-origin", "*");
  res.setHeader("access-control-allow-methods", "GET,POST,OPTIONS");
  res.setHeader("access-control-allow-headers", "content-type,x-hg-site-key");
  res.setHeader("x-content-type-options", "nosniff");
  for (const [key, value] of Object.entries(extraHeaders)) res.setHeader(key, value);
  return res.end(JSON.stringify(payload));
}

async function bodyOf(req) {
  if (req.body !== undefined) {
    if (typeof req.body === "object" && req.body !== null) return req.body;
    if (typeof req.body === "string") return req.body ? JSON.parse(req.body) : {};
  }
  let raw = "";
  for await (const chunk of req) {
    raw += chunk.toString();
    if (Buffer.byteLength(raw) > 16384) throw new Error("BODY_TOO_LARGE");
  }
  return raw ? JSON.parse(raw) : {};
}

function validKey(req, body) {
  const supplied = req.headers["x-hg-site-key"] || body.siteKey || "";
  return safeEqual(supplied, PUBLIC_KEY);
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
  const digest = crypto.createHash("sha256").update(`${seed}:${nonce}`).digest("hex");
  return leadingZeroBits(digest, bits);
}

export async function handleApi(req, res) {
  if (req.method === "OPTIONS") {
    res.statusCode = 204;
    res.setHeader("access-control-allow-origin", "*");
    res.setHeader("access-control-allow-methods", "GET,POST,OPTIONS");
    res.setHeader("access-control-allow-headers", "content-type,x-hg-site-key");
    res.setHeader("access-control-max-age", "86400");
    return res.end();
  }

  const pathname = new URL(req.url || "/", "https://humanguard.invalid").pathname;

  if (!SECRET || SECRET.length < 32) {
    return json(res, 503, {
      ok: false,
      error: "SERVER_NOT_CONFIGURED",
      message: "Set HG_SIGNING_SECRET to a random value with at least 32 characters in Vercel Environment Variables, then redeploy."
    });
  }

  try {
    if (req.method === "GET" && pathname === "/api/v1/health") {
      return json(res, 200, { ok: true, service: "HumanGuard", version: "1.1.0", database: false });
    }

    if (!["POST"].includes(req.method)) {
      return json(res, 404, { ok: false, error: "NOT_FOUND" });
    }

    const body = await bodyOf(req);
    if (!validKey(req, body)) {
      return json(res, 401, { ok: false, error: "INVALID_SITE_KEY" });
    }

    if (pathname === "/api/v1/challenge") {
      const task = tasks[crypto.randomInt(tasks.length)];
      const now = Math.floor(Date.now() / 1000);
      const seed = crypto.randomBytes(16).toString("hex");
      const bits = 12;
      const challengeToken = sign({
        typ: "challenge",
        id: crypto.randomUUID(),
        answer: task.answer,
        exp: now + CHALLENGE_TTL,
        seed,
        bits
      });
      return json(res, 200, {
        ok: true,
        challengeToken,
        challenge: { prompt: task.prompt, choices: task.choices },
        proofOfWork: { algorithm: "SHA-256", seed, leadingZeroBits: bits },
        expiresIn: CHALLENGE_TTL
      });
    }

    if (pathname === "/api/v1/verify") {
      const challenge = readSigned(body.challengeToken);
      const now = Math.floor(Date.now() / 1000);
      if (!challenge || challenge.typ !== "challenge" || challenge.exp < now) {
        return json(res, 400, { ok: false, error: "INVALID_OR_EXPIRED_CHALLENGE" });
      }
      if (!Number.isInteger(Number(body.answer)) || Number(body.answer) !== challenge.answer) {
        return json(res, 403, { ok: false, error: "CHALLENGE_FAILED" });
      }
      if (!validWork(challenge.seed, body.workNonce, challenge.bits)) {
        return json(res, 403, { ok: false, error: "PROOF_OF_WORK_FAILED" });
      }
      const verificationToken = sign({
        typ: "verified",
        id: challenge.id,
        iat: now,
        exp: now + VERIFY_TTL
      });
      return json(res, 200, {
        ok: true,
        humanCheck: "passed",
        verificationToken,
        expiresIn: VERIFY_TTL,
        note: "Stateless token can be replayed until expiry."
      });
    }

    if (pathname === "/api/v1/validate") {
      const token = readSigned(body.verificationToken);
      const now = Math.floor(Date.now() / 1000);
      if (!token || token.typ !== "verified" || token.exp < now) {
        return json(res, 403, { ok: true, valid: false, error: "INVALID_OR_EXPIRED_TOKEN" });
      }
      return json(res, 200, { ok: true, valid: true, expiresAt: token.exp });
    }

    return json(res, 404, { ok: false, error: "NOT_FOUND" });
  } catch (error) {
    const status = error.message === "BODY_TOO_LARGE" ? 413 : 400;
    return json(res, status, {
      ok: false,
      error: error.message === "BODY_TOO_LARGE" ? "BODY_TOO_LARGE" : "INVALID_REQUEST"
    });
  }
}
