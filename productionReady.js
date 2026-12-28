import crypto from "node:crypto";

// Ephemeral fallback secrets when env vars are unset (never hardcoded literals)
const EPHEMERAL_FIELD_KEY = crypto.randomBytes(32);
const EPHEMERAL_SIGNED_URL_KEY = crypto.randomBytes(32);

function getFieldEncryptionKey() {
  const raw = String(process.env.FIELD_ENCRYPTION_KEY || "").trim();
  if (raw) {
    return crypto.createHash("sha256").update(raw).digest();
  }
  return EPHEMERAL_FIELD_KEY;
}

function getSignedUrlSecret() {
  const raw = String(process.env.SIGNED_URL_SECRET || process.env.SESSION_SECRET || "").trim();
  if (raw) return raw;
  return EPHEMERAL_SIGNED_URL_KEY;
}

// ============================================================================
// 1. FIELD ENCRYPTION (AES-256-GCM)
// ============================================================================
export function encryptField(plainText) {
  const value = String(plainText ?? "");
  if (!value) return "";
  const key = getFieldEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `enc:v1:${iv.toString("base64url")}:${authTag.toString("base64url")}:${encrypted.toString("base64url")}`;
}

export function decryptField(cipherText) {
  const raw = String(cipherText ?? "");
  if (!raw.startsWith("enc:v1:")) return raw;
  const parts = raw.split(":");
  if (parts.length !== 5) return "";
  try {
    const [, , ivB64, tagB64, dataB64] = parts;
    const key = getFieldEncryptionKey();
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivB64, "base64url"));
    decipher.setAuthTag(Buffer.from(tagB64, "base64url"));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(dataB64, "base64url")),
      decipher.final()
    ]);
    return decrypted.toString("utf8");
  } catch {
    return "";
  }
}

export function isFieldEncryptionEnvConfigured() {
  return Boolean(String(process.env.FIELD_ENCRYPTION_KEY || "").trim());
}

// ============================================================================
// 2. SIGNED EXPIRING URLs (HMAC-SHA256)
// ============================================================================
export function createSignedResourceToken({ kind, id, ttlSeconds = 300, actorId = "" }) {
  const exp = Math.floor(Date.now() / 1000) + Math.max(30, Math.min(86400, Number(ttlSeconds) || 300));
  const payload = `${String(kind)}|${String(id)}|${exp}|${String(actorId)}`;
  const sig = crypto.createHmac("sha256", getSignedUrlSecret()).update(payload).digest("base64url");
  return { exp, sig, expiresAt: new Date(exp * 1000).toISOString() };
}

export function verifySignedResourceToken({ kind, id, exp, sig, actorId = "" }) {
  const expNum = Number(exp);
  if (!Number.isFinite(expNum) || expNum < Math.floor(Date.now() / 1000)) {
    return { valid: false, reason: "expired" };
  }
  const cleanSig = String(sig || "");
  if (!cleanSig) return { valid: false, reason: "missing_signature" };
  const payload = `${String(kind)}|${String(id)}|${expNum}|${String(actorId)}`;
  const expected = crypto.createHmac("sha256", getSignedUrlSecret()).update(payload).digest("base64url");
  const a = Buffer.from(cleanSig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: "invalid_signature" };
  }
  return { valid: true, expiresAt: new Date(expNum * 1000).toISOString() };
}

// ============================================================================
// 3. EGRESS CONTROL & SSRF ALLOWLIST
// ============================================================================
const DEFAULT_EGRESS_ALLOWLIST = [
  "api.cloudinary.com",
  "res.cloudinary.com",
  "www.chuskify.live",
  "chuskify.live",
  "api.chuskify.live",
  "api.resend.com",
  "api.brevo.com",
  "generativelanguage.googleapis.com",
  "nominatim.openstreetmap.org",
  "router.project-osrm.org"
];

export const egressStats = {
  allowed: 0,
  blocked: 0,
  lastBlockedHost: "",
  lastBlockedAt: null
};

export function getEgressAllowlist() {
  const extra = String(process.env.EGRESS_ALLOWLIST || "")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  return [...new Set([...DEFAULT_EGRESS_ALLOWLIST, ...extra])];
}

export function isHostPrivateOrLoopback(hostname) {
  const host = String(hostname || "").trim().toLowerCase();
  return (
    !host ||
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host === "[::1]" ||
    host === "0.0.0.0" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host)
  );
}

export function validateEgressUrl(rawUrl, opts = {}) {
  const { requireAllowlist = false } = opts;
  try {
    const parsed = new URL(String(rawUrl || "").trim());
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      egressStats.blocked += 1;
      egressStats.lastBlockedHost = parsed.protocol;
      egressStats.lastBlockedAt = new Date().toISOString();
      return { ok: false, reason: "protocol_blocked" };
    }
    const host = parsed.hostname.toLowerCase();
    if (isHostPrivateOrLoopback(host)) {
      egressStats.blocked += 1;
      egressStats.lastBlockedHost = host;
      egressStats.lastBlockedAt = new Date().toISOString();
      return { ok: false, reason: "private_host_blocked" };
    }
    if (requireAllowlist) {
      const allowlist = getEgressAllowlist();
      const matched = allowlist.some((allowed) => host === allowed || host.endsWith(`.${allowed}`));
      if (!matched) {
        egressStats.blocked += 1;
        egressStats.lastBlockedHost = host;
        egressStats.lastBlockedAt = new Date().toISOString();
        return { ok: false, reason: "host_not_allowlisted" };
      }
    }
    egressStats.allowed += 1;
    return { ok: true, host, url: parsed.toString() };
  } catch {
    egressStats.blocked += 1;
    egressStats.lastBlockedHost = "invalid_url";
    egressStats.lastBlockedAt = new Date().toISOString();
    return { ok: false, reason: "invalid_url" };
  }
}

// ============================================================================
// 4. WEB APPLICATION FIREWALL (WAF) & DDoS BURST GUARD
// ============================================================================
const WAF_BLOCKED_PATHS = [
  /\/\.env/i,
  /\/\.git/i,
  /\/wp-admin/i,
  /\/wp-login\.php/i,
  /\/phpmyadmin/i,
  /\/xmlrpc\.php/i,
  /\/etc\/passwd/i,
  /\/proc\/self/i,
  /\.\.\//
];

const WAF_SUSPICIOUS_PATTERNS = [
  /<\s*script\b/i,
  /javascript\s*:/i,
  /\bonerror\s*=/i,
  /\bonload\s*=/i,
  /\bunion\s+all\s+select\b/i,
  /\bdrop\s+table\b/i,
  /;\s*shutdown\b/i,
  /\$\{\s*jndi\s*:/i,
  /\x00/
];

export const wafStats = {
  inspected: 0,
  blocked: 0,
  ddosThrottled: 0,
  recentEvents: []
};

function recordWafEvent(kind, ip, path, reason) {
  wafStats.recentEvents.unshift({
    id: `waf_${crypto.randomUUID().slice(0, 8)}`,
    kind,
    ipPrefix: maskIpAddress(ip),
    path: String(path || "").slice(0, 120),
    reason,
    timestamp: new Date().toISOString()
  });
  if (wafStats.recentEvents.length > 40) {
    wafStats.recentEvents.length = 40;
  }
}

function inspectValueForWaf(value, depth = 0) {
  if (depth > 4 || value === null || value === undefined) return null;
  if (typeof value === "string") {
    // Skip base64 image/audio uploads from pattern checks
    if (value.startsWith("data:image/") || value.startsWith("data:audio/")) return null;
    const sample = value.length > 4000 ? value.slice(0, 4000) : value;
    for (const pat of WAF_SUSPICIOUS_PATTERNS) {
      if (pat.test(sample)) return pat.source;
    }
    return null;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < Math.min(value.length, 40); i += 1) {
      const hit = inspectValueForWaf(value[i], depth + 1);
      if (hit) return hit;
    }
    return null;
  }
  if (typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      if (k.startsWith("$") || k === "__proto__" || k === "constructor" || k === "prototype") {
        return "unsafe_object_key";
      }
      const hit = inspectValueForWaf(v, depth + 1);
      if (hit) return hit;
    }
  }
  return null;
}

export function createWafMiddleware() {
  return (req, res, next) => {
    wafStats.inspected += 1;
    const rawPath = String(req.originalUrl || req.path || "");
    const decodedPath = (() => {
      try {
        return decodeURIComponent(rawPath);
      } catch {
        return rawPath;
      }
    })();
    for (const pat of WAF_BLOCKED_PATHS) {
      if (pat.test(decodedPath)) {
        wafStats.blocked += 1;
        recordWafEvent("WAF_PATH_BLOCK", req.clientIp, req.path, "suspicious_path");
        res.status(403).json({ error: "Request blocked by Chuskify security firewall." });
        return;
      }
    }
    if (req.path.startsWith("/api/")) {
      const qHit = inspectValueForWaf(req.query);
      if (qHit) {
        wafStats.blocked += 1;
        recordWafEvent("WAF_QUERY_BLOCK", req.clientIp, req.path, qHit);
        res.status(403).json({ error: "Unsafe query parameter blocked by security firewall." });
        return;
      }
      if (req.body && typeof req.body === "object") {
        const bHit = inspectValueForWaf(req.body);
        if (bHit) {
          wafStats.blocked += 1;
          recordWafEvent("WAF_BODY_BLOCK", req.clientIp, req.path, bHit);
          res.status(403).json({ error: "Potentially unsafe input blocked by security firewall." });
          return;
        }
      }
    }
    next();
  };
}

// DDoS burst cooldown guard (global per-IP + automatic short cooldown on abusive floods)
export function createDdosBurstGuard({ windowMs = 10_000, maxBurst = 140, cooldownMs = 60_000 } = {}) {
  const hits = new Map();
  const bannedUntil = new Map();
  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (now > v.resetAt) hits.delete(k);
    for (const [k, until] of bannedUntil) if (now > until) bannedUntil.delete(k);
  }, 30_000);
  if (typeof cleanup.unref === "function") cleanup.unref();

  return (req, res, next) => {
    if (!req.path.startsWith("/api/") || req.path === "/api/health" || req.path === "/api/system/status") {
      return next();
    }
    const ip = String(req.clientIp || req.ip || "unknown");
    const now = Date.now();
    const until = bannedUntil.get(ip) || 0;
    if (now < until) {
      wafStats.ddosThrottled += 1;
      const retryAfter = Math.max(1, Math.ceil((until - now) / 1000));
      res.setHeader("Retry-After", String(retryAfter));
      res.status(429).json({ error: "Too many rapid requests. Temporary cooldown active.", retryAfterSeconds: retryAfter });
      return;
    }
    let rec = hits.get(ip);
    if (!rec || now > rec.resetAt) {
      rec = { count: 0, resetAt: now + windowMs };
      hits.set(ip, rec);
    }
    rec.count += 1;
    if (rec.count > maxBurst) {
      bannedUntil.set(ip, now + cooldownMs);
      wafStats.ddosThrottled += 1;
      recordWafEvent("DDOS_COOLDOWN", ip, req.path, `burst_${rec.count}`);
      res.setHeader("Retry-After", String(Math.ceil(cooldownMs / 1000)));
      res.status(429).json({
        error: "Traffic burst detected. Please wait a minute and try again.",
        retryAfterSeconds: Math.ceil(cooldownMs / 1000)
      });
      return;
    }
    next();
  };
}

// ============================================================================
// 5. DEVICE SESSION PARSING & MASKING
// ============================================================================
export function maskIpAddress(ip) {
  const raw = String(ip || "").trim();
  if (!raw) return "unknown";
  if (raw.includes(".")) {
    const parts = raw.replace(/^::ffff:/, "").split(".");
    if (parts.length === 4) return `${parts[0]}.${parts[1]}.x.x`;
  }
  if (raw.includes(":")) {
    return `${raw.split(":").slice(0, 2).join(":")}:****`;
  }
  return "masked";
}

export function parseDeviceLabel(userAgent) {
  const ua = String(userAgent || "");
  if (!ua) return "Unknown Device";
  let browser = "Browser";
  if (/Edg\//i.test(ua)) browser = "Edge";
  else if (/Chrome\//i.test(ua) && !/Chromium/i.test(ua)) browser = "Chrome";
  else if (/Firefox\//i.test(ua)) browser = "Firefox";
  else if (/Safari\//i.test(ua) && !/Chrome/i.test(ua)) browser = "Safari";

  let os = "Device";
  if (/iPhone/i.test(ua)) os = "iPhone";
  else if (/iPad/i.test(ua)) os = "iPad";
  else if (/Android/i.test(ua)) os = "Android";
  else if (/Windows/i.test(ua)) os = "Windows";
  else if (/Mac OS X|Macintosh/i.test(ua)) os = "macOS";
  else if (/Linux/i.test(ua)) os = "Linux";

  return `${browser} on ${os}`;
}

// ============================================================================
// 6. ADMIN GATEWAY GUARD (OPTIONAL ENV-BACKED)
// ============================================================================
export function getAdminGatewayStatus() {
  return {
    keyEnabled: Boolean(String(process.env.ADMIN_GATEWAY_KEY || "").trim()),
    ipAllowlistCount: String(process.env.ADMIN_IP_ALLOWLIST || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean).length
  };
}

export function createAdminGatewayMiddleware() {
  return (req, res, next) => {
    const allowlist = String(process.env.ADMIN_IP_ALLOWLIST || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (allowlist.length > 0) {
      const ip = String(req.clientIp || req.ip || "").replace(/^::ffff:/, "");
      if (!allowlist.includes(ip)) {
        res.status(403).json({ error: "Admin gateway blocked this IP address." });
        return;
      }
    }
    const configuredKey = String(process.env.ADMIN_GATEWAY_KEY || "").trim();
    if (configuredKey) {
      const provided = String(req.headers["x-admin-gateway-key"] || "").trim();
      const a = Buffer.from(provided);
      const b = Buffer.from(configuredKey);
      if (!provided || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.status(403).json({ error: "Valid admin gateway key required." });
        return;
      }
    }
    next();
  };
}

// ============================================================================
// 7. TAMPER-PROOF HASH-CHAINED AUDIT TRAIL
// ============================================================================
export function computeAuditHash(entry) {
  const payload = JSON.stringify({
    prevHash: entry.prevHash || "GENESIS",
    id: entry.id,
    actorId: entry.actorId || "",
    actorName: entry.actorName || "",
    actorRole: entry.actorRole || "",
    action: entry.action || "",
    target: entry.target || "",
    timestamp: entry.timestamp || "",
    details: entry.details || ""
  });
  return crypto.createHash("sha256").update(payload).digest("hex");
}

export function verifyAuditChain(auditLogs = []) {
  const list = Array.isArray(auditLogs) ? auditLogs : [];
  let checked = 0;
  let valid = 0;
  let brokenAt = null;
  for (let i = 0; i < list.length; i += 1) {
    const item = list[i];
    if (!item?.hash) continue; // legacy pre-chain entry
    checked += 1;
    const expected = computeAuditHash(item);
    if (item.hash !== expected) {
      brokenAt = { id: item.id, reason: "hash_mismatch", index: i };
      break;
    }
    const nextOlder = list[i + 1];
    if (nextOlder?.hash && item.prevHash !== nextOlder.hash) {
      brokenAt = { id: item.id, reason: "chain_link_broken", index: i };
      break;
    }
    valid += 1;
  }
  return {
    ok: !brokenAt,
    totalEntries: list.length,
    chainedEntriesChecked: checked,
    validChainedEntries: valid,
    brokenAt,
    verifiedAt: new Date().toISOString()
  };
}

// ============================================================================
// 8. CUSTOMER QUOTAS (PER-USER / PER-IP USAGE LIMITS)
// ============================================================================
const quotaBuckets = new Map();
export const quotaStats = { allowed: 0, blocked: 0 };

const QUOTA_RULES = {
  order_create: { limit: 15, windowMs: 60 * 60 * 1000, label: "15 orders per hour" },
  story_create: { limit: 20, windowMs: 24 * 60 * 60 * 1000, label: "20 stories per day" },
  post_create: { limit: 30, windowMs: 24 * 60 * 60 * 1000, label: "30 posts per day" },
  support_message: { limit: 60, windowMs: 60 * 60 * 1000, label: "60 support messages per hour" }
};

export function checkCustomerQuota(bucketName, subjectId) {
  const rule = QUOTA_RULES[bucketName];
  if (!rule) return { ok: true };
  const key = `${bucketName}:${String(subjectId || "anon")}`;
  const now = Date.now();
  let rec = quotaBuckets.get(key);
  if (!rec || now > rec.resetAt) {
    rec = { count: 0, resetAt: now + rule.windowMs };
    quotaBuckets.set(key, rec);
  }
  if (rec.count >= rule.limit) {
    quotaStats.blocked += 1;
    return {
      ok: false,
      retryAfterSeconds: Math.max(1, Math.ceil((rec.resetAt - now) / 1000)),
      limitLabel: rule.label
    };
  }
  rec.count += 1;
  quotaStats.allowed += 1;
  return { ok: true, remaining: Math.max(0, rule.limit - rec.count), limit: rule.limit };
}

export function getQuotaSummary() {
  return {
    rules: Object.fromEntries(
      Object.entries(QUOTA_RULES).map(([k, v]) => [k, { limit: v.limit, windowMinutes: Math.round(v.windowMs / 60000), label: v.label }])
    ),
    activeTrackedKeys: quotaBuckets.size,
    ...quotaStats
  };
}

// ============================================================================
// 9. CACHE STAMPEDE PROTECTION (SINGLE-FLIGHT + TTL)
// ============================================================================
const sfCache = new Map();
const sfInFlight = new Map();
export const cacheStats = { hits: 0, misses: 0, coalesced: 0 };

export async function singleFlightCache(key, ttlMs, loaderFn) {
  const now = Date.now();
  const cached = sfCache.get(key);
  if (cached && cached.expiresAt > now) {
    cacheStats.hits += 1;
    return cached.value;
  }
  if (sfInFlight.has(key)) {
    cacheStats.coalesced += 1;
    return sfInFlight.get(key);
  }
  cacheStats.misses += 1;
  const promise = Promise.resolve()
    .then(() => loaderFn())
    .then((value) => {
      sfCache.set(key, { value, expiresAt: Date.now() + ttlMs });
      sfInFlight.delete(key);
      return value;
    })
    .catch((err) => {
      sfInFlight.delete(key);
      throw err;
    });
  sfInFlight.set(key, promise);
  return promise;
}

export function invalidateSingleFlightCache(prefix = "") {
  if (!prefix) {
    sfCache.clear();
    return;
  }
  for (const key of sfCache.keys()) {
    if (key.startsWith(prefix)) sfCache.delete(key);
  }
}

// ============================================================================
// 10. PRIORITY JOB QUEUE (URGENT > NORMAL > LOW)
// ============================================================================
class PriorityJobQueue {
  constructor() {
    this.queues = { urgent: [], normal: [], low: [] };
    this.running = 0;
    this.concurrency = 2;
    this.processed = 0;
    this.failed = 0;
  }
  enqueue(priority, label, taskFn) {
    const lane = priority === "urgent" ? "urgent" : priority === "low" ? "low" : "normal";
    this.queues[lane].push({ label, taskFn, enqueuedAt: Date.now() });
    this._drain();
  }
  _next() {
    if (this.queues.urgent.length) return this.queues.urgent.shift();
    if (this.queues.normal.length) return this.queues.normal.shift();
    if (this.queues.low.length) return this.queues.low.shift();
    return null;
  }
  _drain() {
    while (this.running < this.concurrency) {
      const job = this._next();
      if (!job) break;
      this.running += 1;
      Promise.resolve()
        .then(() => job.taskFn())
        .then(() => {
          this.processed += 1;
        })
        .catch(() => {
          this.failed += 1;
        })
        .finally(() => {
          this.running -= 1;
          this._drain();
        });
    }
  }
  getStats() {
    return {
      running: this.running,
      concurrency: this.concurrency,
      pendingUrgent: this.queues.urgent.length,
      pendingNormal: this.queues.normal.length,
      pendingLow: this.queues.low.length,
      processed: this.processed,
      failed: this.failed
    };
  }
}

export const priorityQueue = new PriorityJobQueue();

// ============================================================================
// 11. SEPARATE RESOURCE POOLS (BULKHEAD ISOLATION)
// ============================================================================
const poolRegistry = new Map();
export function createPoolMiddleware(poolName, maxConcurrent = 40) {
  const state = { name: poolName, maxConcurrent, active: 0, served: 0, rejected: 0 };
  poolRegistry.set(poolName, state);
  return (_req, res, next) => {
    if (state.active >= maxConcurrent) {
      state.rejected += 1;
      res.status(503).json({ error: `${poolName} service pool is busy. Please retry shortly.` });
      return;
    }
    state.active += 1;
    state.served += 1;
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      state.active = Math.max(0, state.active - 1);
    };
    res.on("finish", release);
    res.on("close", release);
    next();
  };
}

export function getResourcePoolsSnapshot() {
  return [...poolRegistry.values()];
}

// ============================================================================
// 12. EVENT STREAMING (SSE RING BUFFER + REPLAY)
// ============================================================================
const sseClients = new Set();
const sseEventLog = [];
let sseSeq = 0;

export function publishStreamEvent(type, payload) {
  sseSeq += 1;
  const event = {
    id: sseSeq,
    type,
    payload,
    timestamp: new Date().toISOString()
  };
  sseEventLog.push(event);
  if (sseEventLog.length > 200) sseEventLog.shift();
  const frame = `id: ${event.id}\nevent: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(frame);
    } catch {
      sseClients.delete(res);
    }
  }
  return event;
}

export function attachSseClient(req, res) {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  if (typeof res.flushHeaders === "function") res.flushHeaders();

  const lastId = Number(req.headers["last-event-id"] || req.query?.lastEventId || 0);
  if (lastId > 0) {
    for (const ev of sseEventLog) {
      if (ev.id > lastId) {
        res.write(`id: ${ev.id}\nevent: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`);
      }
    }
  } else {
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, seq: sseSeq, timestamp: new Date().toISOString() })}\n\n`);
  }

  sseClients.add(res);
  const keepAlive = setInterval(() => {
    try {
      res.write(": ping\n\n");
    } catch {
      clearInterval(keepAlive);
      sseClients.delete(res);
    }
  }, 25_000);
  if (typeof keepAlive.unref === "function") keepAlive.unref();

  req.on("close", () => {
    clearInterval(keepAlive);
    sseClients.delete(res);
  });
}

export function getEventStreamStats() {
  return {
    connectedClients: sseClients.size,
    bufferedEvents: sseEventLog.length,
    latestEventId: sseSeq
  };
}

// ============================================================================
// 13. REQUEST ID TRACKING & SENSITIVE LOG REDACTION
// ============================================================================
const SENSITIVE_KEY_PATTERN = /^(password|newPassword|oldPassword|passwordHash|salt|otp|emailOtp|emailOtpHash|token|accessToken|refreshToken|authorization|apiKey|apiSecret|secret|cookie|set-cookie|utrNumber)$/i;

export function redactSensitiveData(value, depth = 0) {
  if (depth > 4 || value === null || value === undefined) return value;
  if (typeof value === "string") {
    return value
      .replace(/\b(Bearer\s+)[A-Za-z0-9\-_.]+/gi, "$1[REDACTED]")
      .replace(/\b\d{6}\b(?=\s*(is your|otp|code))/gi, "[OTP_REDACTED]");
  }
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => redactSensitiveData(item, depth + 1));
  }
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = SENSITIVE_KEY_PATTERN.test(k) ? "[REDACTED]" : redactSensitiveData(v, depth + 1);
    }
    return out;
  }
  return value;
}

export function createRequestIdMiddleware() {
  return (req, res, next) => {
    const incoming = String(req.headers["x-request-id"] || "").trim();
    const requestId =
      incoming && /^[a-zA-Z0-9._-]{8,64}$/.test(incoming)
        ? incoming
        : `req_${crypto.randomBytes(8).toString("hex")}`;
    req.requestId = requestId;
    res.setHeader("X-Request-Id", requestId);
    next();
  };
}

// ============================================================================
// 14. LOGIN BRUTE-FORCE LOCKOUT (5 FAILED ATTEMPTS / 15 MIN / ACCOUNT)
// ============================================================================
const loginAttemptsMap = new Map();
const LOGIN_MAX_FAILS = 5;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
export const loginLockoutStats = { failedAttempts: 0, lockoutsTriggered: 0, blockedWhileLocked: 0 };

const loginCleanup = setInterval(() => {
  const now = Date.now();
  for (const [k, rec] of loginAttemptsMap) {
    if (now > rec.lockedUntil && now > rec.resetAt) loginAttemptsMap.delete(k);
  }
}, 60_000);
if (typeof loginCleanup.unref === "function") loginCleanup.unref();

function buildLoginKey(identifier, ip) {
  return `${String(identifier || "").trim().toLowerCase()}|${String(ip || "unknown")}`;
}

export function checkLoginLockout(identifier, ip) {
  const rec = loginAttemptsMap.get(buildLoginKey(identifier, ip));
  if (!rec) return { locked: false, retryAfterSeconds: 0 };
  const now = Date.now();
  if (rec.lockedUntil && now < rec.lockedUntil) {
    loginLockoutStats.blockedWhileLocked += 1;
    return {
      locked: true,
      retryAfterSeconds: Math.max(1, Math.ceil((rec.lockedUntil - now) / 1000))
    };
  }
  return { locked: false, retryAfterSeconds: 0 };
}

export function recordFailedLogin(identifier, ip) {
  const key = buildLoginKey(identifier, ip);
  const now = Date.now();
  let rec = loginAttemptsMap.get(key);
  if (!rec || now > rec.resetAt) {
    rec = { count: 0, resetAt: now + LOGIN_WINDOW_MS, lockedUntil: 0 };
  }
  rec.count += 1;
  loginLockoutStats.failedAttempts += 1;
  if (rec.count >= LOGIN_MAX_FAILS) {
    rec.lockedUntil = now + LOGIN_WINDOW_MS;
    loginLockoutStats.lockoutsTriggered += 1;
  }
  loginAttemptsMap.set(key, rec);
  return {
    attemptsRemaining: Math.max(0, LOGIN_MAX_FAILS - rec.count),
    locked: rec.count >= LOGIN_MAX_FAILS
  };
}

export function clearFailedLogins(identifier, ip) {
  loginAttemptsMap.delete(buildLoginKey(identifier, ip));
}

// ============================================================================
// 15. ORDER IDEMPOTENCY GUARD (PREVENT DUPLICATE SUBMISSIONS / REPLAYS)
// ============================================================================
const idempotencyCache = new Map();
const IDEMPOTENCY_TTL_MS = 15 * 60 * 1000;
export const idempotencyStats = { stored: 0, replayed: 0 };

const idemCleanup = setInterval(() => {
  const now = Date.now();
  for (const [k, rec] of idempotencyCache) {
    if (now > rec.expiresAt) idempotencyCache.delete(k);
  }
}, 60_000);
if (typeof idemCleanup.unref === "function") idemCleanup.unref();

export function normalizeIdempotencyKey(rawKey) {
  const cleaned = String(rawKey || "").trim();
  if (!cleaned || cleaned.length > 128 || !/^[a-zA-Z0-9._:-]+$/.test(cleaned)) {
    return "";
  }
  return cleaned;
}

export function getIdempotentOrderResponse(userId, rawKey) {
  const key = normalizeIdempotencyKey(rawKey);
  if (!key) return null;
  const entry = idempotencyCache.get(`${String(userId)}:${key}`);
  if (!entry || Date.now() > entry.expiresAt) return null;
  idempotencyStats.replayed += 1;
  return entry.payload;
}

export function setIdempotentOrderResponse(userId, rawKey, payload) {
  const key = normalizeIdempotencyKey(rawKey);
  if (!key || !payload) return;
  idempotencyCache.set(`${String(userId)}:${key}`, {
    payload,
    expiresAt: Date.now() + IDEMPOTENCY_TTL_MS
  });
  idempotencyStats.stored += 1;
}

// ============================================================================
// 16. SIGNED EMAIL UNSUBSCRIBE TOKENS (ONE-CLICK / MARKETING PREFERENCES)
// ============================================================================
export function createEmailUnsubscribeToken({ userId, email, ttlSeconds = 30 * 24 * 3600 }) {
  const exp = Math.floor(Date.now() / 1000) + Math.max(3600, Number(ttlSeconds) || 30 * 24 * 3600);
  const cleanEmail = String(email || "").trim().toLowerCase();
  const payload = Buffer.from(JSON.stringify({ uid: String(userId || ""), email: cleanEmail, exp }), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", getSignedUrlSecret()).update(`unsub|${payload}`).digest("base64url");
  return `${payload}.${sig}`;
}

export function verifyEmailUnsubscribeToken(token) {
  const raw = String(token || "").trim();
  const dotIdx = raw.indexOf(".");
  if (dotIdx <= 0) return { valid: false, reason: "malformed_token" };
  const payload = raw.slice(0, dotIdx);
  const sig = raw.slice(dotIdx + 1);
  if (!payload || !sig) return { valid: false, reason: "malformed_token" };
  const expected = crypto.createHmac("sha256", getSignedUrlSecret()).update(`unsub|${payload}`).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: "invalid_signature" };
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!parsed.exp || parsed.exp < Math.floor(Date.now() / 1000)) {
      return { valid: false, reason: "expired" };
    }
    return { valid: true, userId: String(parsed.uid || ""), email: String(parsed.email || "").toLowerCase() };
  } catch {
    return { valid: false, reason: "invalid_payload" };
  }
}
