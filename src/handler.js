import crypto from "node:crypto";

const SITE_KEY = process.env.HG_PUBLIC_KEY || "hg_public_v1";
const SECRET = process.env.HG_SIGNING_SECRET || "";
const CHALLENGE_SECONDS = 120;
const VERIFY_SECONDS = 180;
const TASKS = [
  { q: "কোনটি একটি ফল?", options: ["আপেল", "চেয়ার", "জুতা"], answer: 0 },
  { q: "কোনটি একটি প্রাণী?", options: ["টেবিল", "খরগোশ", "বোতল"], answer: 1 },
  { q: "কোনটি দিয়ে পড়া হয়?", options: ["চামচ", "বই", "জুতা"], answer: 1 },
  { q: "Which one can fly?", options: ["Bird", "Stone", "Chair"], answer: 0 },
  { q: "কোনটি যানবাহন?", options: ["বাস", "আম", "খাতা"], answer: 0 },
  { q: "Which one is a color?", options: ["Blue", "Bottle", "Window"], answer: 0 }
];

const encode = value => Buffer.from(value).toString("base64url");
const equal = (a, b) => {
  const x = Buffer.from(String(a ?? ""));
  const y = Buffer.from(String(b ?? ""));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
function sign(data) {
  const body = encode(JSON.stringify(data));
  const signature = crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
  return `${body}.${signature}`;
}
function unsign(token) {
  if (typeof token !== "string" || token.length > 5000) return null;
  const [body, signature, extra] = token.split(".");
  if (!body || !signature || extra) return null;
  const expected = crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
  if (!equal(signature, expected)) return null;
  try { return JSON.parse(Buffer.from(body, "base64url").toString("utf8")); }
  catch { return null; }
}
function send(res, status, data) {
  res.statusCode = status;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.setHeader("cache-control", "no-store");
  res.setHeader("access-control-allow-origin", "*");
  res.setHeader("access-control-allow-methods", "GET,POST,OPTIONS");
  res.setHeader("access-control-allow-headers", "content-type,x-hg-site-key");
  res.setHeader("x-content-type-options", "nosniff");
  res.end(JSON.stringify(data));
}
async function readBody(req) {
  if (req.body !== undefined) {
    if (typeof req.body === "object" && req.body !== null) return req.body;
    if (typeof req.body === "string") return req.body ? JSON.parse(req.body) : {};
  }
  let raw = "";
  for await (const chunk of req) {
    raw += chunk.toString();
    if (Buffer.byteLength(raw) > 12000) throw new Error("BODY_TOO_LARGE");
  }
  return raw ? JSON.parse(raw) : {};
}
function hasLeadingZeroBits(hex, bits) {
  let count = 0;
  for (const char of hex) {
    const n = parseInt(char, 16);
    if (n === 0) count += 4;
    else { count += Math.clz32(n) - 28; break; }
  }
  return count >= bits;
}
function checkWork(seed, nonce, bits) {
  if (typeof nonce !== "string" || nonce.length > 120) return false;
  const hash = crypto.createHash("sha256").update(`${seed}:${nonce}`).digest("hex");
  return hasLeadingZeroBits(hash, bits);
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

  const pathname = new URL(req.url || "/", "https://api.invalid").pathname;
  if (!SECRET || SECRET.length < 32) {
    return send(res, 503, { ok: false, error: "SERVER_NOT_CONFIGURED", message: "HG_SIGNING_SECRET is missing or too short. Set it in Vercel and redeploy." });
  }
  if (req.method === "GET" && pathname === "/api/v1/health") {
    return send(res, 200, { ok: true, name: "HumanGuard", version: "2.0.0", database: false });
  }
  if (req.method !== "POST") return send(res, 404, { ok: false, error: "NOT_FOUND" });

  try {
    const body = await readBody(req);
    const suppliedKey = req.headers["x-hg-site-key"] || body.siteKey || "";
    if (!equal(suppliedKey, SITE_KEY)) return send(res, 401, { ok: false, error: "INVALID_SITE_KEY" });

    if (pathname === "/api/v1/challenge") {
      const task = TASKS[crypto.randomInt(TASKS.length)];
      const now = Math.floor(Date.now() / 1000);
      const seed = crypto.randomBytes(18).toString("hex");
      const difficulty = 12;
      const challengeToken = sign({
        type: "challenge", id: crypto.randomUUID(), answer: task.answer,
        seed, difficulty, exp: now + CHALLENGE_SECONDS
      });
      return send(res, 200, {
        ok: true, challengeToken,
        challenge: { question: task.q, options: task.options },
        proofOfWork: { algorithm: "SHA-256", seed, leadingZeroBits: difficulty },
        expiresIn: CHALLENGE_SECONDS
      });
    }

    if (pathname === "/api/v1/verify") {
      const challenge = unsign(body.challengeToken);
      const now = Math.floor(Date.now() / 1000);
      if (!challenge || challenge.type !== "challenge" || challenge.exp < now) {
        return send(res, 400, { ok: false, error: "CHALLENGE_INVALID_OR_EXPIRED" });
      }
      if (!Number.isInteger(Number(body.answer)) || Number(body.answer) !== challenge.answer) {
        return send(res, 403, { ok: false, error: "WRONG_ANSWER" });
      }
      if (!checkWork(challenge.seed, body.workNonce, challenge.difficulty)) {
        return send(res, 403, { ok: false, error: "PROOF_OF_WORK_FAILED" });
      }
      const verificationToken = sign({
        type: "verification", id: challenge.id, iat: now, exp: now + VERIFY_SECONDS
      });
      return send(res, 200, {
        ok: true, verified: true, verificationToken, expiresIn: VERIFY_SECONDS,
        warning: "Stateless tokens can be reused until expiry."
      });
    }

    if (pathname === "/api/v1/validate") {
      const token = unsign(body.verificationToken);
      const now = Math.floor(Date.now() / 1000);
      const valid = Boolean(token && token.type === "verification" && token.exp >= now);
      return send(res, valid ? 200 : 403, {
        ok: true, valid, expiresAt: valid ? token.exp : null
      });
    }
    return send(res, 404, { ok: false, error: "NOT_FOUND" });
  } catch (error) {
    return send(res, error.message === "BODY_TOO_LARGE" ? 413 : 400, {
      ok: false, error: error.message === "BODY_TOO_LARGE" ? "BODY_TOO_LARGE" : "INVALID_JSON_OR_REQUEST"
    });
  }
}