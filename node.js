const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { URL } = require("url");
const dns = require("dns").promises;
const net = require("net");

const app = express();
const PORT = process.env.PORT || 3000;

const PROXY_SECRET =
  process.env.PROXY_SECRET ||
  (process.env.NODE_ENV === "production" ? "" : crypto.randomBytes(32).toString("hex"));
if (!PROXY_SECRET) {
  throw new Error("يجب ضبط PROXY_SECRET بمفتاح طويل وعشوائي في بيئة الإنتاج");
}
const DEFAULT_UA =
  process.env.STREAM_UA ||
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) IPTVSmarter/1.0";
const PROTECTED_TTL_MAX = 24 * 60 * 60;

app.use(express.json({ limit: "1mb" }));
app.use((err, req, res, next) => {
  if (err instanceof SyntaxError && err.status === 400 && "body" in err) {
    return res.status(400).json({ error: "بيانات JSON المرسلة غير صالحة" });
  }
  next(err);
});
app.use(express.static(path.join(__dirname, "public")));

// CORS للسماح للمتصفح بقراءة البث من نفس السيرفر أو نطاقاتك
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type,Range");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

function signUrl(targetUrl, expiresAt) {
  const payload = `${targetUrl}|${expiresAt}`;
  const sig = crypto
    .createHmac("sha256", PROXY_SECRET)
    .update(payload)
    .digest("hex");
  return sig;
}

function encryptTarget(targetUrl) {
  const key = crypto.createHash("sha256").update(PROXY_SECRET).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(targetUrl, "utf8"),
    cipher.final()
  ]);
  const authTag = cipher.getAuthTag();
  return Buffer.concat([iv, authTag, ciphertext]).toString("base64url");
}

function decryptTarget(token) {
  try {
    const raw = Buffer.from(token, "base64url");
    if (raw.length < 29) return null;
    const key = crypto.createHash("sha256").update(PROXY_SECRET).digest();
    const iv = raw.subarray(0, 12);
    const authTag = raw.subarray(12, 28);
    const ciphertext = raw.subarray(28);
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(authTag);
    const value = Buffer.concat([
      decipher.update(ciphertext),
      decipher.final()
    ]).toString("utf8");
    return isAllowedHttpUrl(value) ? value : null;
  } catch {
    return null;
  }
}

function verifySignature(targetUrl, expiresAt, sig) {
  if (!targetUrl || !expiresAt || !sig) return false;
  const exp = Number(expiresAt);
  if (!Number.isFinite(exp) || Date.now() > exp) return false;

  const expected = signUrl(targetUrl, exp);
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(String(sig), "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function isAllowedHttpUrl(raw) {
  try {
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    if (!u.hostname) return false;
    return true;
  } catch {
    return false;
  }
}

async function isSafeUpstreamUrl(raw) {
  if (!isAllowedHttpUrl(raw)) return false;
  const u = new URL(raw);
  const host = u.hostname;
  if (net.isIP(host)) {
    return !isPrivateIp(host);
  }
  try {
    const addresses = await dns.lookup(host, { all: true });
    return addresses.length > 0 && addresses.every((item) => !isPrivateIp(item.address));
  } catch {
    return false;
  }
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split(".").map(Number);
    return (
      p[0] === 10 ||
      p[0] === 127 ||
      (p[0] === 169 && p[1] === 254) ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) ||
      p[0] === 0 ||
      (p[0] === 100 && p[1] >= 64 && p[1] <= 127)
    );
  }
  if (net.isIPv6(ip)) {
    const value = ip.toLowerCase();
    return (
      value === "::" ||
      value === "::1" ||
      value.startsWith("fc") ||
      value.startsWith("fd") ||
      value.startsWith("fe8") ||
      value.startsWith("fe9") ||
      value.startsWith("fea") ||
      value.startsWith("feb")
    );
  }
  return false;
}

function createProtectedUrl(targetUrl, ttlSeconds) {
  const expiresAt = Date.now() + Math.min(
    Math.max(Number(ttlSeconds) || 3600, 60),
    PROTECTED_TTL_MAX
  ) * 1000;
  const token = encryptTarget(targetUrl);
  const sig = signUrl(token, expiresAt);
  return {
    proxyUrl: `/protected/${token}/${expiresAt}/${sig}`,
    expiresAt
  };
}

function verifyProtectedUrl(token, expiresAt, sig) {
  const exp = Number(expiresAt);
  if (!token || !Number.isFinite(exp) || Date.now() > exp || !sig) return false;
  const expected = signUrl(token, exp);
  const a = Buffer.from(expected);
  const b = Buffer.from(String(sig));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// توليد رابط بروكسي موقّع بصلاحية مؤقتة
app.post("/api/sign", (req, res) => {
  const { url, ttlSeconds = 3600 } = req.body || {};
  if (!isAllowedHttpUrl(url)) {
    return res.status(400).json({ error: "رابط غير صالح" });
  }
  isSafeUpstreamUrl(url).then((safe) => {
    if (!safe) {
      return res.status(400).json({ error: "رابط البث غير مسموح" });
    }
    const { proxyUrl, expiresAt } = createProtectedUrl(url, ttlSeconds);
    res.json({ proxyUrl, expiresAt });
  }).catch(() => res.status(400).json({ error: "تعذر التحقق من رابط البث" }));
});

// قراءة وحفظ mapping.json
const mappingPath = path.join(__dirname, "mapping.json");

app.get("/api/mapping", (req, res) => {
  try {
    const data = JSON.parse(fs.readFileSync(mappingPath, "utf8"));
    res.json(data);
  } catch {
    res.json({
      defaultCdn: "http://edge01.cdn.omxx.net",
      defaultTemplate: "{cdn}/live/{lang}/{country}/{group}/{slug}/index.m3u8",
      rules: {}
    });
  }
});

app.post("/api/mapping", (req, res) => {
  try {
    fs.writeFileSync(mappingPath, JSON.stringify(req.body, null, 2), "utf8");
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: "تعذر حفظ mapping.json" });
  }
});

app.get("/mapper", (req, res) => {
  res.sendFile(path.join(__dirname, "mapper.html"));
});

function buildProtectedSegmentUrl(resolvedUrl, expiresAt) {
  return createProtectedUrl(resolvedUrl, Math.max(60, Math.ceil((expiresAt - Date.now()) / 1000))).proxyUrl;
}

async function streamProtectedUrl(req, res, targetUrl, expiresAt) {
  if (!isAllowedHttpUrl(targetUrl)) return res.status(400).send("Invalid URL");
  if (!(await isSafeUpstreamUrl(targetUrl))) {
    return res.status(400).send("Upstream URL is not allowed");
  }

  const headers = {
    "User-Agent": req.query.ua || DEFAULT_UA,
    "Accept": "*/*",
    "Connection": "keep-alive"
  };
  if (req.query.ref) {
    headers["Referer"] = req.query.ref;
  }
  if (req.headers.range) {
    headers["Range"] = req.headers.range;
  }

  try {
    const upstream = await fetch(targetUrl, {
      method: "GET",
      headers,
      redirect: "follow"
    });

    if (!upstream.ok) {
      return res
        .status(upstream.status)
        .send(`Upstream error: ${upstream.status}`);
    }

    const contentType = upstream.headers.get("content-type") || "";
    const isPlaylist =
      targetUrl.toLowerCase().includes(".m3u8") ||
      contentType.includes("mpegurl") ||
      contentType.includes("x-mpegurl");

    if (isPlaylist) {
      const text = await upstream.text();
      const base = new URL(upstream.url || targetUrl);

      const rewritten = text
        .split(/\r?\n/)
        .map((line) => {
          const trimmed = line.trim();
          if (!trimmed || trimmed.startsWith("#")) {
            // إعادة كتابة URI داخل وسوم مثل EXT-X-KEY أو EXT-X-MAP
            if (trimmed.includes('URI="')) {
              return line.replace(/URI="([^"]+)"/g, (_, uri) => {
                const abs = new URL(uri, base).toString();
                return `URI="${buildProtectedSegmentUrl(abs, expiresAt)}"`;
              });
            }
            return line;
          }
          const abs = new URL(trimmed, base).toString();
          return buildProtectedSegmentUrl(abs, expiresAt);
        })
        .join("\n");

      res.setHeader("Content-Type", "application/vnd.apple.mpegurl; charset=utf-8");
      res.setHeader("Cache-Control", "no-store");
      return res.send(rewritten);
    }

    // تمرير باقي الملفات (.ts, .m4s, .aac, إلخ) كـ stream
    if (contentType) res.setHeader("Content-Type", contentType);
    const acceptRanges = upstream.headers.get("accept-ranges");
    if (acceptRanges) res.setHeader("Accept-Ranges", acceptRanges);
    const contentRange = upstream.headers.get("content-range");
    if (contentRange) res.setHeader("Content-Range", contentRange);

    res.status(upstream.status);

    if (!upstream.body) return res.end();
    const reader = upstream.body.getReader();

    req.on("close", () => {
      reader.cancel().catch(() => {});
    });

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      res.write(Buffer.from(value));
    }
    res.end();
  } catch (err) {
    res.status(502).send(`Proxy fetch failed: ${err.message}`);
  }
}

app.get("/protected/:token/:exp/:sig", async (req, res) => {
  const { token, exp, sig } = req.params;
  if (!verifyProtectedUrl(token, exp, sig)) {
    return res.status(403).send("الرابط المحمي غير صالح أو انتهت صلاحيته");
  }
  const targetUrl = decryptTarget(token);
  if (!targetUrl) return res.status(403).send("تعذر فك تشفير الرابط");
  await streamProtectedUrl(req, res, targetUrl, Number(exp));
});

app.head("/protected/:token/:exp/:sig", async (req, res) => {
  const { token, exp, sig } = req.params;
  if (!verifyProtectedUrl(token, exp, sig)) {
    return res.status(403).end();
  }
  const targetUrl = decryptTarget(token);
  if (!targetUrl) return res.status(403).end();
  await streamProtectedUrl(req, res, targetUrl, Number(exp));
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
