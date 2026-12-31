import "dotenv/config";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import express from "express";
import sharp from "sharp";
import { Server as SocketIOServer } from "socket.io";
import { getMongoStatus } from "./config/db.js";
import {
  ADMIN_ROLES,
  AGREEMENT_TEMPLATE_SECTIONS,
  FESTIVAL_PRESETS,
  FIRST20_ALIAS_CODES,
  FIRST20_COUPON_CODE,
  deriveCardExpiry,
  generateUniqueLoyaltyCardNumber,
  hashPassword,
  isAdminRole,
  PROFESSIONAL_FIELDS,
  sanitizeUser,
  store,
  verifyPassword
} from "./store.js";
import {
  PARTNER_COOKIE_NAME,
  ROLE_LABELS,
  ROLE_PERMISSIONS,
  applyPrivateNoStore,
  attachAuditRequestContext,
  createCsrfOriginGuard,
  createEndpointRateLimiter,
  csvEscapeFormulaSafe,
  extractPartnerToken,
  filterAdminOverviewForRole,
  getAuditRequestContext,
  hasPermission,
  inferAuditMeta,
  isOrderOwner,
  isSafePlainId,
  isSuperAdminRole,
  isTicketOwner,
  normalizePhoneKey,
  recordSecurityEvent,
  requirePermission,
  sanitizeAuditValues,
  sanitizeOrderForCustomer,
  sanitizeOrderForSearch,
  signPartnerToken,
  toPublicCommunityUser,
  verifyPartnerToken
} from "./securityControl.js";
import { getMlOptionsForItem, getMlPriceDelta } from "./menuPricing.js";
import {
  adjustOrderOnReversal,
  registerChaiClubRoutes,
  syncOrderToChaiClub
} from "./chaiClub.js";
import {
  notifyAdmins,
  notifyUser,
  notifyUsersByRole,
  registerNotificationRoutes,
  resolveUserByOrder,
  resolveUserByPartner
} from "./notificationService.js";
import {
  attributeOrderToInfluencer,
  registerIppRoutes,
  reverseOrderFromIpp,
  syncOrderToIpp
} from "./ippService.js";
import { recordTrafficRegistration, registerVisitorRoutes } from "./visitorService.js";
import {
  getEmailConfigStatus,
  getOtpPolicy,
  maskEmail,
  sendOtpEmail
} from "./emailService.js";
import {
  getCloudinaryPublicStatus,
  isCloudinaryConfigured,
  isSafeRemoteAssetUrl,
  maybeUploadDataUrlToCloudinary,
  resolveLocalAssetPath,
  uploadImageToCloudinary,
  uploadLocalFileToCloudinary
} from "./cloudinaryService.js";
import {
  attachSseClient,
  cacheStats,
  checkCustomerQuota,
  checkLoginLockout,
  clearFailedLogins,
  computeAuditHash,
  createAdminGatewayMiddleware,
  createDdosBurstGuard,
  createEmailUnsubscribeToken,
  createPoolMiddleware,
  createRequestIdMiddleware,
  createSignedResourceToken,
  createWafMiddleware,
  egressStats,
  encryptField,
  getAdminGatewayStatus,
  getEgressAllowlist,
  getEventStreamStats,
  getIdempotentOrderResponse,
  getQuotaSummary,
  getResourcePoolsSnapshot,
  idempotencyStats,
  invalidateSingleFlightCache,
  isFieldEncryptionEnvConfigured,
  loginLockoutStats,
  maskIpAddress,
  parseDeviceLabel,
  priorityQueue,
  publishStreamEvent,
  recordFailedLogin,
  redactSensitiveData,
  setIdempotentOrderResponse,
  singleFlightCache,
  verifyAuditChain,
  verifyEmailUnsubscribeToken,
  verifySignedResourceToken,
  wafStats
} from "./productionReady.js";
let activeSocketIo = null;
const BACKEND_ONLY = Boolean(
  process.argv.includes("--backend-only") ||
  process.env.BACKEND_ONLY === "true" ||
  process.env.RENDER ||
  process.env.RENDER_SERVICE_ID ||
  process.env.RAILWAY_ENVIRONMENT ||
  process.env.FLY_APP_NAME
);
const PORT = Number(process.env.PORT) || (BACKEND_ONLY ? 4e3 : 3e3);
const SESSION_COOKIE_NAME = "itn_session";
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
function signToken(userId) {
  const now = Date.now();
  const payload = {
    uid: userId,
    iat: now,
    exp: now + 30 * 24 * 60 * 60 * 1e3
  };
  const encoded = Buffer.from(JSON.stringify(payload), "utf-8").toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(encoded).digest("base64url");
  return `${encoded}.${sig}`;
}
function verifyToken(token) {
  if (!token || !token.includes(".")) return null;
  const [encoded, sig] = token.split(".", 2);
  if (!encoded || !sig) return null;
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(encoded).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(encoded, "base64url").toString("utf-8"));
    if (!parsed.uid || typeof parsed.exp !== "number" || parsed.exp < Date.now()) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}
function parseCookies(cookieHeader) {
  const result = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = decodeURIComponent(part.slice(idx + 1).trim());
    result[key] = val;
  }
  return result;
}
function extractToken(req) {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith("Bearer ")) {
    return authHeader.slice(7).trim();
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies[SESSION_COOKIE_NAME];
}
function isHttpsSession(res) {
  const req = res?.req;
  const protoHeader = req?.headers?.["x-forwarded-proto"];
  const forwardedProto = Array.isArray(protoHeader) ? protoHeader[0] : protoHeader;
  return (
    process.env.NODE_ENV === "production" ||
    Boolean(req?.secure) ||
    (typeof forwardedProto === "string" && forwardedProto.split(",")[0].trim() === "https")
  );
}
function setSessionCookie(res, token) {
  const isSecureCrossSite = isHttpsSession(res);
  const attrs = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "Max-Age=604800",
    isSecureCrossSite ? "SameSite=None; Secure; Partitioned" : "SameSite=Lax"
  ];
  res.setHeader("Set-Cookie", attrs.join("; "));
}
function clearSessionCookie(res) {
  const isSecureCrossSite = isHttpsSession(res);
  const attrs = [
    `${SESSION_COOKIE_NAME}=`,
    "Path=/",
    "HttpOnly",
    "Max-Age=0",
    isSecureCrossSite ? "SameSite=None; Secure; Partitioned" : "SameSite=Lax"
  ];
  res.setHeader("Set-Cookie", attrs.join("; "));
}
function hashSessionToken(token) {
  return crypto.createHash("sha256").update(String(token || "")).digest("hex");
}
function issuePersistentSession(userId, meta = {}) {
  const token = signToken(userId);
  const now = Date.now();
  const expiresAt = now + 30 * 24 * 60 * 60 * 1e3;
  if (!Array.isArray(store.db.sessions)) store.db.sessions = [];
  store.db.sessions = store.db.sessions.filter((s) => Number(s.expiresAt) > now).slice(0, 499);
  store.db.sessions.unshift({
    id: `sess_${crypto.randomUUID().slice(0, 10)}`,
    tokenHash: hashSessionToken(token),
    userId,
    deviceLabel: parseDeviceLabel(meta.userAgent || ""),
    ipPrefix: maskIpAddress(meta.ip || ""),
    lastSeenAt: new Date(now).toISOString(),
    expiresAt,
    createdAt: new Date(now).toISOString()
  });
  return token;
}
function resolveUserFromToken(token) {
  if (!token || typeof token !== "string") return { user: null, recovered: false };
  const tokenDigest = hashSessionToken(token);
  const now = Date.now();
  const activeSession = Array.isArray(store.db.sessions)
    ? store.db.sessions.find((s) => s.tokenHash === tokenDigest && Number(s.expiresAt) > now)
    : null;
  const payload = verifyToken(token);
  if (payload) {
    // Enforce server-side session revocation (logout, device revoke, password change, account deactivation)
    if (!activeSession) return { user: null, recovered: false };
    const found = store.db.users.find((u) => u.id === payload.uid);
    if (!found || found.isBlocked || found.isDeactivated) return { user: null, recovered: false };
    if (found.passwordChangedAt && Number(payload.iat || 0) < new Date(found.passwordChangedAt).getTime()) {
      return { user: null, recovered: false };
    }
    return { user: found, recovered: false };
  }
  if (activeSession) {
    const found = store.db.users.find((u) => u.id === activeSession.userId);
    if (!found || found.isBlocked || found.isDeactivated) return { user: null, recovered: false };
    if (found.passwordChangedAt && new Date(activeSession.createdAt || 0).getTime() < new Date(found.passwordChangedAt).getTime()) {
      return { user: null, recovered: false };
    }
    return { user: found, recovered: true };
  }
  return { user: null, recovered: false };
}
function attachUser(req, _res, next) {
  const token = extractToken(req);
  if (token) {
    const resolved = resolveUserFromToken(token);
    if (resolved.user) {
      req.authUser = resolved.user;
      req.authToken = token;
      if (resolved.recovered) req.sessionRecovered = true;
    }
  }
  next();
}
function requireAuth(req, res, next) {
  applyPrivateNoStore(res);
  if (!req.authUser) {
    recordSecurityEvent(store, {
      type: "UNAUTHENTICATED_ACCESS",
      severity: "info",
      ip: req.clientIp || req.ip,
      path: req.originalUrl || req.path,
      method: req.method,
      details: "Authentication required"
    });
    res.status(401).json({ error: "Authentication required. Please sign in." });
    return;
  }
  next();
}
function requireAdmin(req, res, next) {
  applyPrivateNoStore(res);
  if (!req.authUser) {
    res.status(401).json({ error: "Admin authentication required." });
    return;
  }
  if (!isAdminRole(req.authUser.role)) {
    recordSecurityEvent(store, {
      type: "ADMIN_ACCESS_DENIED",
      severity: "warning",
      actorId: req.authUser.id,
      actorRole: req.authUser.role,
      ip: req.clientIp || req.ip,
      path: req.originalUrl || req.path,
      method: req.method,
      details: "Non-admin attempted admin endpoint"
    });
    res.status(403).json({ error: "Forbidden: DB-verified admin or staff role required." });
    return;
  }
  if (!store.hydrationDone && req.method !== "GET" && req.method !== "HEAD") {
    res.status(503).json({ error: "Database is waking up. Please wait 2 seconds and try again." });
    return;
  }
  next();
}
const requirePerm = (perm) => requirePermission(perm, { store, isAdminRole, recordAudit });
function emitPrivateUserEvent(io, userId, eventName, payload) {
  if (!io || !userId) return;
  io.to(`user:${userId}`).to("admin").emit(eventName, payload);
}
function emitPrivateTicketEvent(io, eventName, ticket, extraPayload = {}) {
  if (!io || !ticket) return;
  let target = io.to("admin").to(`ticket:${ticket.id}`);
  if (ticket.userId) target = target.to(`user:${ticket.userId}`);
  target.emit(eventName, { ...extraPayload, ticket });
}
function emitPartnersUpdate(io) {
  if (!io) return;
  io.to("admin").emit("delivery:partners_updated", { partners: store.db.deliveryPartners });
  for (const p of store.db.deliveryPartners || []) {
    if (p?.id) io.to(`partner:${p.id}`).emit("delivery:partners_updated", { partner: p });
  }
}
function setPartnerSessionCookie(res, token) {
  const isSecureCrossSite = isHttpsSession(res);
  const attrs = [
    `${PARTNER_COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "Max-Age=604800",
    isSecureCrossSite ? "SameSite=None; Secure; Partitioned" : "SameSite=Lax"
  ];
  res.append("Set-Cookie", attrs.join("; "));
}
function requireDeliveryPartnerOrAdmin(req, res, next) {
  applyPrivateNoStore(res);
  if (req.authUser && isAdminRole(req.authUser.role) && hasPermission(req.authUser.role, "delivery:manage")) {
    req.deliveryIsAdmin = true;
    next();
    return;
  }
  const pToken = extractPartnerToken(req);
  const verified = verifyPartnerToken(pToken, SESSION_SECRET);
  if (!verified) {
    recordSecurityEvent(store, {
      type: "DELIVERY_UNAUTHENTICATED",
      severity: "warning",
      ip: req.clientIp || req.ip,
      path: req.originalUrl || req.path,
      method: req.method,
      details: "Missing or invalid delivery partner session"
    });
    res.status(401).json({ error: "Delivery partner authentication required. Please sign in again." });
    return;
  }
  const requestedPartnerId = req.params.id || req.body?.partnerId;
  if (requestedPartnerId && requestedPartnerId !== verified.pid) {
    recordSecurityEvent(store, {
      type: "DELIVERY_IDOR_BLOCKED",
      severity: "high",
      actorId: verified.pid,
      actorRole: "delivery_partner",
      ip: req.clientIp || req.ip,
      path: req.originalUrl || req.path,
      method: req.method,
      details: `Partner attempted to access partnerId=${requestedPartnerId}`
    });
    res.status(403).json({ error: "Forbidden: You can only access your own delivery account." });
    return;
  }
  const partner = store.db.deliveryPartners.find((p) => p.id === verified.pid);
  if (!partner) {
    res.status(401).json({ error: "Delivery partner account not found." });
    return;
  }
  req.authPartner = partner;
  next();
}
async function commitAdminSave(res, collections) {
  const sync = await store.saveNow({ collections });
  if (!sync.ok) {
    res.status(500).json({
      error: "Database save failed — change was NOT permanently saved. Please retry.",
      failedCollections: sync.failedCollections || []
    });
    return false;
  }
  return true;
}
function recordAudit(actor, action, target, details, meta = {}) {
  try {
    if (!Array.isArray(store.db.auditLogs)) store.db.auditLogs = [];
    const ctx = getAuditRequestContext();
    const inferred = inferAuditMeta(action, meta);
    const prevHash = store.db.auditLogs[0]?.hash || "GENESIS";
    const actorAdminId = actor?.id ? String(actor.id) : null;
    const actorNameSnapshot = String(actor?.fullName || actor?.name || (actorAdminId ? "User" : "System"));
    const actorRoleSnapshot = String(actor?.role || "system");
    const safeTarget = String(meta.resourceId || target || "system").slice(0, 140);
    const safeDetails = sanitizeAuditValues(String(details || ""));
    const entry = {
      id: `aud_${crypto.randomUUID().slice(0, 8)}`,
      // Canonical rich AuditLog fields
      actorAdminId,
      actorNameSnapshot,
      actorRoleSnapshot,
      action: String(action || "ADMIN_ACTION"),
      category: inferred.category,
      resourceType: meta.resourceType || inferred.resourceType,
      resourceId: safeTarget,
      targetUserId: meta.targetUserId ? String(meta.targetUserId) : null,
      description: safeDetails,
      oldValues: meta.oldValues !== undefined ? sanitizeAuditValues(meta.oldValues) : null,
      newValues: meta.newValues !== undefined ? sanitizeAuditValues(meta.newValues) : null,
      ipAddress: meta.ipAddress || ctx.ipAddress || "unknown",
      userAgent: String(meta.userAgent || ctx.userAgent || "").slice(0, 220),
      requestId: meta.requestId || ctx.requestId || null,
      result: inferred.result,
      severity: inferred.severity,
      timestamp: (/* @__PURE__ */ new Date()).toISOString(),
      // Legacy aliases preserved for backward compatibility
      actorId: actorAdminId,
      actorName: actorNameSnapshot,
      actorRole: actorRoleSnapshot,
      target: safeTarget,
      details: safeDetails,
      prevHash
    };
    entry.hash = computeAuditHash(entry);
    store.db.auditLogs.unshift(entry);
    if (store.db.auditLogs.length > 1500) {
      store.db.auditLogs = store.db.auditLogs.slice(0, 1500);
    }
    publishStreamEvent("audit", {
      id: entry.id,
      action: entry.action,
      category: entry.category,
      severity: entry.severity,
      result: entry.result,
      target: safeTarget,
      actorName: actorNameSnapshot,
      timestamp: entry.timestamp
    });
    invalidateSingleFlightCache("report:");
    return entry;
  } catch {
    return null;
  }
}
function createNotification(userId, title, body, route, opts = {}) {
  return notifyUser(
    {
      userId,
      title,
      body,
      route: route || "/",
      ...opts
    },
    activeSocketIo
  );
}
function recordActivity(io, actor, area, action, summary) {
  const entry = {
    id: `act_${crypto.randomUUID().slice(0, 8)}`,
    userId: actor?.id,
    actorName: actor?.fullName || "Guest User",
    actorHandle: actor?.email || "guest@chuskify.live",
    area,
    action,
    summary,
    at: (/* @__PURE__ */ new Date()).toISOString()
  };
  if (!Array.isArray(store.db.activities)) store.db.activities = [];
  store.db.activities.unshift(entry);
  if (store.db.activities.length > 400) {
    store.db.activities = store.db.activities.slice(0, 400);
  }
  if (io) {
    io.to("admin").emit("activity:logged", { activity: entry });
  }
}
function isSuspiciousPhone(cleanPhone) {
  if (!/^[6-9]\d{9}$/.test(cleanPhone)) return true;
  if (/^(\d)\1{9}$/.test(cleanPhone)) return true;
  const badSamples = /* @__PURE__ */ new Set([
    "9876543210",
    "9123456789",
    "9988776655",
    "9000000000",
    "8000000000",
    "7000000000",
    "6000000000",
    "9999988888"
  ]);
  if (badSamples.has(cleanPhone)) return true;
  return false;
}
function generateEmailOtp() {
  return String(crypto.randomInt(100000, 1000000));
}
function hashOtpCode(otp, salt = crypto.randomBytes(16).toString("hex")) {
  const otpHash = crypto.createHash("sha256").update(`${salt}:${String(otp).trim()}`).digest("hex");
  return { otpHash, otpSalt: salt };
}
function verifyOtpHash(otp, storedHash, storedSalt) {
  if (!otp || !storedHash || !storedSalt) return false;
  const derived = Buffer.from(
    crypto.createHash("sha256").update(`${storedSalt}:${String(otp).trim()}`).digest("hex"),
    "hex"
  );
  const expected = Buffer.from(String(storedHash), "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}
function isValidEmailAddress(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || "").trim().toLowerCase());
}
function findUserForEmailOtp(rawIdentifier) {
  const clean = String(rawIdentifier || "").trim().toLowerCase();
  if (!clean) return null;
  const normalizedChuskify = clean.includes("@") ? clean : `${clean}@chuskify.live`;
  const normalizedLegacyIn = clean.includes("@") ? clean : `${clean}@chuskify.in`;
  const normalizedLegacy = clean.includes("@") ? clean : `${clean}@chaipecharcha.in`;
  return store.db.users.find((u) => {
    const uContact = String(u.contactEmail || "").trim().toLowerCase();
    const uEmail = String(u.email || "").trim().toLowerCase();
    const uName = String(u.username || "").trim().toLowerCase();
    return (
      (uContact && uContact === clean) ||
      uEmail === clean ||
      uEmail === normalizedChuskify ||
      uEmail === normalizedLegacyIn ||
      uEmail === normalizedLegacy ||
      uName === clean
    );
  }) || null;
}
function getUserOtpTargetEmail(user) {
  if (!user) return "";
  const contact = String(user.contactEmail || "").trim().toLowerCase();
  if (isValidEmailAddress(contact)) return contact;
  const primary = String(user.email || "").trim().toLowerCase();
  if (isValidEmailAddress(primary)) return primary;
  return "";
}
function clearUserEmailOtpFields(user) {
  user.emailOtpHash = void 0;
  user.emailOtpSalt = void 0;
  user.emailOtpExpiresAt = void 0;
  user.emailOtpAttempts = 0;
  user.emailOtpLastSentAt = void 0;
}
function creditWallet(user, coins, reason, io, allowNegative = false) {
  const next = (user.walletCoins || 0) + coins;
  user.walletCoins = allowNegative ? next : Math.max(0, next);
  if (!Array.isArray(user.walletHistory)) user.walletHistory = [];
  user.walletHistory.unshift({
    id: `wl_${crypto.randomUUID().slice(0, 6)}`,
    amount: coins,
    reason,
    at: (/* @__PURE__ */ new Date()).toISOString()
  });
  if (io) {
    emitPrivateUserEvent(io, user.id, "wallet:updated", {
      userId: user.id,
      walletCoins: user.walletCoins,
      walletHistory: user.walletHistory
    });
    emitPrivateUserEvent(io, user.id, "user:updated", { user: sanitizeUser(user) });
  }
}
function normalizePromoPhone(phone) {
  const digits = String(phone || "").replace(/\D/g, "");
  return digits.length > 10 ? digits.slice(-10) : digits;
}
function normalizePromoEmail(email) {
  return String(email || "").trim().toLowerCase();
}
function getFirst20Promo() {
  if (!store.db.storeSettings.first20Promo || typeof store.db.storeSettings.first20Promo !== "object") {
    store.db.storeSettings.first20Promo = {
      enabled: true,
      maxUsers: 20,
      couponCode: FIRST20_COUPON_CODE,
      aliasCodes: [...FIRST20_ALIAS_CODES],
      minOrderSubtotal: 99,
      freeDelivery: true,
      claims: []
    };
  }
  const promo = store.db.storeSettings.first20Promo;
  if (!Array.isArray(promo.claims)) promo.claims = [];
  if (!Array.isArray(promo.aliasCodes)) promo.aliasCodes = [...FIRST20_ALIAS_CODES];
  return promo;
}
function isFirst20Code(rawCode) {
  const clean = String(rawCode || "").trim().toUpperCase();
  if (!clean) return false;
  const promo = getFirst20Promo();
  const mainCode = String(promo.couponCode || FIRST20_COUPON_CODE).toUpperCase();
  const aliases = (promo.aliasCodes || FIRST20_ALIAS_CODES).map((a) => String(a).toUpperCase());
  return clean === mainCode || aliases.includes(clean);
}
function resolveCouponByCode(rawCode) {
  const clean = String(rawCode || "").trim().toUpperCase();
  if (!clean) return null;
  if (isFirst20Code(clean)) {
    const promo = getFirst20Promo();
    const targetCode = String(promo.couponCode || FIRST20_COUPON_CODE).toUpperCase();
    return store.db.coupons.find((c) => String(c.code || "").toUpperCase() === targetCode) || null;
  }
  return store.db.coupons.find((c) => String(c.code || "").toUpperCase() === clean) || null;
}
function getFirst20Claim(userId, phone, email) {
  const promo = getFirst20Promo();
  const cleanPhone = normalizePromoPhone(phone);
  const cleanEmail = normalizePromoEmail(email);
  return (
    promo.claims.find(
      (c) =>
        (userId && c.userId === userId) ||
        (cleanPhone.length >= 10 && normalizePromoPhone(c.phone) === cleanPhone) ||
        (cleanEmail && (normalizePromoEmail(c.contactEmail) === cleanEmail || normalizePromoEmail(c.email) === cleanEmail))
    ) || null
  );
}
function getFirst20Summary() {
  const promo = getFirst20Promo();
  const maxUsers = Number(promo.maxUsers || 20);
  const claimedCount = promo.claims.length;
  const remainingSlots = Math.max(0, maxUsers - claimedCount);
  return {
    enabled: Boolean(promo.enabled),
    maxUsers,
    claimedCount,
    remainingSlots,
    isOpen: Boolean(promo.enabled) && remainingSlots > 0,
    couponCode: promo.couponCode || FIRST20_COUPON_CODE,
    aliasCodes: promo.aliasCodes || FIRST20_ALIAS_CODES,
    minOrderSubtotal: Number(promo.minOrderSubtotal || 99),
    freeDelivery: promo.freeDelivery !== false
  };
}
function hasUserRedeemedCoupon(coupon, userId, phone, email) {
  const cleanPhone = normalizePromoPhone(phone);
  const cleanEmail = normalizePromoEmail(email);
  if (userId && Array.isArray(coupon.usedByUserIds) && coupon.usedByUserIds.includes(userId)) {
    return true;
  }
  if (cleanPhone.length >= 10 && Array.isArray(coupon.usedByPhones) && coupon.usedByPhones.some((p) => normalizePromoPhone(p) === cleanPhone)) {
    return true;
  }
  if (cleanEmail && Array.isArray(coupon.usedByEmails) && coupon.usedByEmails.some((e) => normalizePromoEmail(e) === cleanEmail)) {
    return true;
  }
  if (Array.isArray(coupon.redemptions)) {
    return coupon.redemptions.some(
      (r) =>
        (userId && r.userId === userId) ||
        (cleanPhone.length >= 10 && normalizePromoPhone(r.userPhone) === cleanPhone) ||
        (cleanEmail && normalizePromoEmail(r.userEmail) === cleanEmail)
    );
  }
  return false;
}
function refundOrderWalletCoins(order, reasonLabel, io) {
  const coinsToReturn = Math.max(0, Number(order.walletCoinsUsed) || 0);
  if (coinsToReturn <= 0 || order.coinsRefunded) return 0;
  const targetUser = (order.userId ? store.db.users.find((u) => u.id === order.userId) : void 0) || store.db.users.find((u) => String(u.phone || "").replace(/\D/g, "") === String(order.customerPhone || "").replace(/\D/g, ""));
  if (!targetUser) return 0;
  creditWallet(targetUser, coinsToReturn, reasonLabel, io);
  order.coinsRefunded = true;
  order.refundedWalletCoins = coinsToReturn;
  return coinsToReturn;
}
function computeCouponDiscount(coupon, items, subtotal, userId, phone, email) {
  if (!coupon.active) return { valid: false, discount: 0, cashbackCoins: 0, freeDelivery: false, reason: "Coupon is currently inactive." };
  if (coupon.expiresAt && new Date(coupon.expiresAt).getTime() < Date.now() - 864e5) {
    return { valid: false, discount: 0, cashbackCoins: 0, freeDelivery: false, reason: "Coupon has expired." };
  }
  if (coupon.isFirst20Promo || coupon.type === "FREE_DELIVERY") {
    const claim = getFirst20Claim(userId, phone, email);
    if (coupon.assignedOnly && !claim) {
      return {
        valid: false,
        discount: 0,
        cashbackCoins: 0,
        freeDelivery: false,
        reason: `${coupon.code} sirf pehle 20 registered customers ke liye reserved hai.`
      };
    }
    if (claim?.redeemedAt || hasUserRedeemedCoupon(coupon, userId, phone, email)) {
      return {
        valid: false,
        discount: 0,
        cashbackCoins: 0,
        freeDelivery: false,
        reason: "Ye coupon aap pehle hi use kar chuke hain (1 email & 1 mobile par sirf 1 baar)."
      };
    }
    const minReq = Number(coupon.minSubtotal || 99);
    if (subtotal < minReq) {
      return {
        valid: false,
        discount: 0,
        cashbackCoins: 0,
        freeDelivery: false,
        reason: `${coupon.code} ke liye minimum order \u20B9${minReq} hona zaroori hai (\u20B9${minReq} se kam par allowed nahi).`
      };
    }
    return { valid: true, discount: 0, cashbackCoins: 0, freeDelivery: true, minSubtotal: minReq };
  }
  if (subtotal < coupon.minSubtotal) {
    return { valid: false, discount: 0, cashbackCoins: 0, freeDelivery: false, reason: `Minimum subtotal \u20B9${coupon.minSubtotal} required.` };
  }
  if (hasUserRedeemedCoupon(coupon, userId, phone, email)) {
    return { valid: false, discount: 0, cashbackCoins: 0, freeDelivery: false, reason: "You have already used this coupon. Each coupon can only be used once per account." };
  }
  if (coupon.type === "CASHBACK") {
    const coins = Math.min(coupon.value, coupon.maxDiscount || coupon.value);
    return { valid: true, discount: 0, cashbackCoins: Math.round(coins), freeDelivery: false };
  }
  if (coupon.type === "ITEM_WISE" && coupon.applicableSkus.length > 0) {
    const eligibleSum = items.filter((i) => coupon.applicableSkus.includes(i.sku)).reduce((acc, i) => acc + i.lineTotal, 0);
    if (eligibleSum <= 0) {
      return { valid: false, discount: 0, cashbackCoins: 0, freeDelivery: false, reason: "Add eligible items to use this item-wise coupon." };
    }
    const disc = Math.min(coupon.value, eligibleSum, coupon.maxDiscount || coupon.value);
    return { valid: true, discount: Math.round(disc), cashbackCoins: 0, freeDelivery: false };
  }
  if (coupon.type === "PERCENTAGE") {
    const raw = subtotal * coupon.value / 100;
    const disc = Math.min(raw, coupon.maxDiscount || raw);
    return { valid: true, discount: Math.round(disc), cashbackCoins: 0, freeDelivery: false };
  }
  return { valid: true, discount: Math.min(coupon.value, subtotal), cashbackCoins: 0, freeDelivery: false };
}
let isDraining = false;
const INSTANCE_ID =
  String(process.env.INSTANCE_ID || process.env.RENDER_INSTANCE_ID || process.env.HOSTNAME || "").trim() ||
  `chk-${crypto.randomBytes(3).toString("hex")}`;
const SERVER_REGION = String(process.env.SERVER_REGION || process.env.RENDER_REGION || "default").trim();

function getClientIp(req) {
  const cfIp = req.headers["cf-connecting-ip"];
  if (typeof cfIp === "string" && cfIp.trim()) return cfIp.split(",")[0].trim();
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.trim()) return xff.split(",")[0].trim();
  return req.ip || req.socket?.remoteAddress || "unknown";
}

function createIpRateLimiter({ windowMs, maxRequests, keyPrefix }) {
  const buckets = new Map();
  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [k, v] of buckets.entries()) {
      if (now >= v.resetAt) buckets.delete(k);
    }
  }, Math.min(windowMs, 60_000));
  if (typeof cleanup.unref === "function") cleanup.unref();

  return (req, res, next) => {
    const ip = getClientIp(req);
    const key = `${keyPrefix}:${ip}`;
    const now = Date.now();
    let entry = buckets.get(key);
    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      buckets.set(key, entry);
    }
    entry.count += 1;
    res.setHeader("X-RateLimit-Limit", String(maxRequests));
    res.setHeader("X-RateLimit-Remaining", String(Math.max(0, maxRequests - entry.count)));
    if (entry.count > maxRequests) {
      const retryAfter = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader("Retry-After", String(retryAfter));
      res.status(429).json({ error: "Too many requests. Please slow down and try again.", retryAfterSeconds: retryAfter });
      return;
    }
    next();
  };
}

async function startServer() {
  let dbReady = false;
  const app = express();
  app.disable("x-powered-by");
  const trustProxyHops = Number.parseInt(String(process.env.TRUST_PROXY_HOPS || ""), 10);
  app.set("trust proxy", Number.isFinite(trustProxyHops) && trustProxyHops > 0 ? trustProxyHops : true);

  // Load balancer identity, request ID & baseline security headers
  app.use(createRequestIdMiddleware());
  app.use((req, res, next) => {
    req.clientIp = getClientIp(req);
    res.setHeader("X-Instance-Id", INSTANCE_ID);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(self), geolocation=(self)");
    next();
  });

  const normalizeOriginValue = (raw) => {
    if (typeof raw !== "string") return "";
    const cleaned = raw.trim().replace(/^["']+|["']+$/g, "").trim();
    if (!cleaned || cleaned.includes("MY_APP_URL")) return "";
    try {
      const parsed = new URL(cleaned);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        return parsed.origin;
      }
    } catch {
      return cleaned.replace(/\/+$/, "");
    }
    return "";
  };
  const DEFAULT_FRONTEND_ORIGINS = [
    "https://chuskify.live",
    "https://www.chuskify.live",
    "https://chaipecharcha-kappa.vercel.app"
  ];
  const configuredOrigins = Array.from(
    new Set(
      [
        ...DEFAULT_FRONTEND_ORIGINS,
        process.env.FRONTEND_URL || "",
        process.env.CORS_ORIGINS || "",
        process.env.ALLOWED_ORIGINS || "",
        process.env.APP_URL || "",
        process.env.VITE_FRONTEND_URL || "",
        process.env.VITE_SITE_URL || ""
      ]
        .flatMap((val) => val.split(","))
        .map(normalizeOriginValue)
        .filter(Boolean)
    )
  );
  console.log(
    `[CORS] Allowed origins: ${configuredOrigins.length ? configuredOrigins.join(", ") : "(none configured — set FRONTEND_URL)"}`
  );
  const blockedOriginLogged = new Set();
  const isOriginAllowed = (reqOrigin, reqHost) => {
    if (!reqOrigin || typeof reqOrigin !== "string") return false;
    const normalizedOrigin = normalizeOriginValue(reqOrigin);
    if (!normalizedOrigin) return false;
    const isLocalOrigin = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(normalizedOrigin);
    let isSameHost = false;
    if (reqHost && typeof reqHost === "string") {
      try {
        const cleanHost = reqHost.split(",")[0].trim().toLowerCase();
        const originHost = new URL(normalizedOrigin).host.toLowerCase();
        isSameHost = Boolean(cleanHost) && originHost === cleanHost;
      } catch {
        isSameHost = false;
      }
    }
    return configuredOrigins.includes(normalizedOrigin) || isLocalOrigin || isSameHost;
  };
  app.use((req, res, next) => {
    const reqOrigin = req.headers.origin;
    const reqHost = req.get("x-forwarded-host") || req.get("host");
    if (reqOrigin) {
      res.setHeader("Vary", "Origin");
      if (isOriginAllowed(reqOrigin, reqHost)) {
        res.setHeader("Access-Control-Allow-Origin", reqOrigin);
        res.setHeader("Access-Control-Allow-Credentials", "true");
        res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
        res.setHeader(
          "Access-Control-Allow-Headers",
          "Content-Type,Authorization,Accept,X-Requested-With,X-Request-Id,X-Admin-Gateway-Key,X-Partner-Token,Last-Event-ID,Idempotency-Key"
        );
        res.setHeader(
          "Access-Control-Expose-Headers",
          "X-Request-Id,X-Idempotent-Replay,Retry-After"
        );
        res.setHeader("Access-Control-Max-Age", "86400");
      } else if (!blockedOriginLogged.has(reqOrigin)) {
        blockedOriginLogged.add(reqOrigin);
        console.warn(`[CORS] Blocked origin "${reqOrigin}". Add it to FRONTEND_URL in your backend environment.`);
      }
    }
    if (req.method === "OPTIONS") {
      if (reqOrigin && !isOriginAllowed(reqOrigin, reqHost)) {
        res.status(403).json({ error: "Origin not allowed by CORS policy." });
        return;
      }
      res.status(204).end();
      return;
    }
    next();
  });

  // Cloudflare Load Balancer health & readiness probes (no-store, returns 503 while draining)
  const sendHealthProbe = (_req, res) => {
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
    const statusCode = isDraining ? 503 : 200;
    res.status(statusCode).json({
      ok: !isDraining,
      status: isDraining ? "draining" : "healthy",
      service: "chuskify-api",
      stack: "MERN",
      mode: BACKEND_ONLY ? "backend-only" : process.env.NODE_ENV || "development",
      instanceId: INSTANCE_ID,
      region: SERVER_REGION,
      draining: isDraining,
      features: ["notifications", "music-library", "chai-club", "stories-v2", "ipp", "live-map", "traffic-sources", "brevo-otp"],
      dbReady,
      db: getMongoStatus(),
      uptimeSec: Math.round(process.uptime()),
      time: new Date().toISOString()
    });
  };
  app.get("/health", sendHealthProbe);
  app.get("/api/health", sendHealthProbe);
  app.get("/ready", (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    if (isDraining) {
      res.status(503).json({ ready: false, status: "draining", instanceId: INSTANCE_ID });
      return;
    }
    res.status(200).json({ ready: true, status: "ready", dbReady, instanceId: INSTANCE_ID });
  });
  app.get("/api/ready", (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    if (isDraining) {
      res.status(503).json({ ready: false, status: "draining", instanceId: INSTANCE_ID });
      return;
    }
    res.status(200).json({ ready: true, status: "ready", dbReady, instanceId: INSTANCE_ID });
  });

  // CF-Connecting-IP aware rate limiting for API & Auth spikes
  const apiRateLimiter = createIpRateLimiter({
    windowMs: 60_000,
    maxRequests: Math.max(60, Number(process.env.RATE_LIMIT_API_PER_MIN) || 240),
    keyPrefix: "api"
  });
  const authRateLimiter = createIpRateLimiter({
    windowMs: 60_000,
    maxRequests: Math.max(10, Number(process.env.RATE_LIMIT_AUTH_PER_MIN) || 30),
    keyPrefix: "auth"
  });
  const sensitiveSearchLimiter = createEndpointRateLimiter({ name: "search", maxRequests: 30, windowMs: 60_000, store });
  const resetPasswordLimiter = createEndpointRateLimiter({ name: "reset_pw", maxRequests: 8, windowMs: 15 * 60_000, store });
  const supportCreateLimiter = createEndpointRateLimiter({ name: "support_create", maxRequests: 12, windowMs: 10 * 60_000, store });
  const couponCheckLimiter = createEndpointRateLimiter({ name: "coupon_check", maxRequests: 25, windowMs: 60_000, store });
  app.use("/api/auth", authRateLimiter);
  app.use("/api", (req, res, next) => {
    if (req.path === "/health" || req.path === "/ready" || req.path.startsWith("/media/")) {
      next();
      return;
    }
    apiRateLimiter(req, res, next);
  });
  app.use("/api", attachAuditRequestContext);
  app.use("/api", createCsrfOriginGuard({ isOriginAllowed, sessionCookieName: SESSION_COOKIE_NAME, store }));
  let lastApiBaseUrl = process.env.RENDER_EXTERNAL_URL ? process.env.RENDER_EXTERNAL_URL.replace(/\/+$/, "") : "";
  const getMediaBaseUrl = (req) => {
    if (req) {
      const host = String(req.get("x-forwarded-host") || req.get("host") || "").split(",")[0].trim();
      const proto = String(req.get("x-forwarded-proto") || req.protocol || "https").split(",")[0].trim();
      if (host) {
        const resolved = `${proto}://${host}`.replace(/\/+$/, "");
        lastApiBaseUrl = resolved;
        return resolved;
      }
    }
    return lastApiBaseUrl;
  };
  const isDataUri = (val) => typeof val === "string" && val.startsWith("data:");
  const isSelfMediaUrl = (val) => typeof val === "string" && /\/api\/media\/(slide|menu|music|story)\//.test(val);
  const mediaVersionTag = (val) => {
    if (!val || typeof val !== "string") return "";
    return crypto.createHash("sha1").update(val.slice(0, 256)).update(String(val.length)).digest("hex").slice(0, 10);
  };
  const toClientSlide = (slide, baseUrl) => {
    if (!slide) return slide;
    if (isDataUri(slide.imageUrl)) {
      const v = mediaVersionTag(slide.imageUrl);
      return { ...slide, imageUrl: `${baseUrl}/api/media/slide/${encodeURIComponent(slide.id)}?v=${v}` };
    }
    return slide;
  };
  const toClientMenuItem = (item, baseUrl) => {
    if (!item) return item;
    const mlOptions = getMlOptionsForItem(item);
    const imageUrl = isDataUri(item.imageUrl)
      ? `${baseUrl}/api/media/menu/${encodeURIComponent(item.id)}?v=${mediaVersionTag(item.imageUrl)}`
      : item.imageUrl;
    return {
      ...item,
      imageUrl,
      mlOptions
    };
  };
  const toClientTrack = (track, baseUrl) => {
    if (!track) return track;
    if (isDataUri(track.audioDataUrl)) {
      const v = mediaVersionTag(track.audioDataUrl);
      return { ...track, audioDataUrl: `${baseUrl}/api/media/music/${encodeURIComponent(track.id)}?v=${v}` };
    }
    return track;
  };
  const toClientStory = (story, baseUrl) => {
    if (!story) return story;
    let out = story;
    if (isDataUri(story.imageUrl)) {
      const v = mediaVersionTag(story.imageUrl);
      out = { ...out, imageUrl: `${baseUrl}/api/media/story/${encodeURIComponent(story.id)}?v=${v}` };
    }
    if (isDataUri(story.audioDataUrl)) {
      const v = mediaVersionTag(story.audioDataUrl);
      out = { ...out, audioDataUrl: `${baseUrl}/api/media/story/${encodeURIComponent(story.id)}/audio?v=${v}` };
    }
    return out;
  };
  const optimizedMediaCache = new Map();
  const MAX_OPTIMIZED_CACHE_ENTRIES = 120;
  const setOptimizedCache = (key, entry) => {
    if (optimizedMediaCache.has(key)) optimizedMediaCache.delete(key);
    optimizedMediaCache.set(key, entry);
    if (optimizedMediaCache.size > MAX_OPTIMIZED_CACHE_ENTRIES) {
      const oldestKey = optimizedMediaCache.keys().next().value;
      if (oldestKey) optimizedMediaCache.delete(oldestKey);
    }
  };
  const ALLOWED_SERVE_MEDIA_MIME = /^(image\/(png|jpeg|jpg|webp|gif|avif)|audio\/[a-z0-9.+-]+|video\/[a-z0-9.+-]+)$/i;
  const sendStoredMedia = async (req, res, rawUrl, allowRange = false, defaultMaxWidth = 0) => {
    if (!rawUrl || typeof rawUrl !== "string") {
      res.status(404).json({ error: "Media not found." });
      return;
    }
    if (/^https?:\/\//i.test(rawUrl)) {
      try {
        const parsed = new URL(rawUrl);
        if (parsed.protocol === "http:" || parsed.protocol === "https:") {
          res.redirect(302, parsed.toString());
          return;
        }
      } catch {
      }
      res.status(404).json({ error: "Invalid media URL." });
      return;
    }
    const match = rawUrl.match(/^data:([^;]+);base64,(.+)$/s);
    if (!match) {
      res.status(404).json({ error: "Unsupported media format." });
      return;
    }
    const mimeType = match[1].trim().toLowerCase();
    if (!ALLOWED_SERVE_MEDIA_MIME.test(mimeType)) {
      res.status(415).json({ error: "Unsupported media MIME type." });
      return;
    }
    const isImage = mimeType.startsWith("image/") && mimeType !== "image/gif";
    const reqWidth = Number.parseInt(String(req.query.w || ""), 10);
    const targetWidth = isImage
      ? (Number.isFinite(reqWidth) && reqWidth >= 64 && reqWidth <= 1920 ? reqWidth : defaultMaxWidth)
      : 0;
    const reqQuality = Number.parseInt(String(req.query.q || ""), 10);
    const targetQuality = Number.isFinite(reqQuality) && reqQuality >= 40 && reqQuality <= 95 ? reqQuality : 78;
    const ver = mediaVersionTag(rawUrl);
    const cacheKey = `${ver}|${targetWidth}|${targetQuality}|${isImage ? "webp" : "raw"}`;
    const hasVersionParam = typeof req.query.v === "string" && req.query.v.length > 0;
    const cacheControl = hasVersionParam
      ? "public, max-age=31536000, immutable"
      : "public, max-age=2592000, stale-while-revalidate=86400";
    const etag = `"${crypto.createHash("sha1").update(cacheKey).digest("hex").slice(0, 16)}"`;
    res.setHeader("Cache-Control", cacheControl);
    res.setHeader("ETag", etag);
    res.setHeader("X-Content-Type-Options", "nosniff");
    if (!allowRange && req.headers["if-none-match"] === etag) {
      res.status(304).end();
      return;
    }
    let outBuf = null;
    let outMime = mimeType === "image/jpg" ? "image/jpeg" : mimeType;
    if (isImage && !allowRange && optimizedMediaCache.has(cacheKey)) {
      const cached = optimizedMediaCache.get(cacheKey);
      outBuf = cached.buf;
      outMime = cached.mime;
    } else {
      const rawBuf = Buffer.from(match[2], "base64");
      if (isImage && !allowRange && (targetWidth > 0 || rawBuf.length > 40_000)) {
        try {
          let pipeline = sharp(rawBuf, { failOn: "none" }).rotate();
          if (targetWidth > 0) {
            pipeline = pipeline.resize({ width: targetWidth, withoutEnlargement: true });
          }
          outBuf = await pipeline.webp({ quality: targetQuality, effort: 4 }).toBuffer();
          outMime = "image/webp";
          setOptimizedCache(cacheKey, { buf: outBuf, mime: outMime });
        } catch {
          outBuf = rawBuf;
        }
      } else {
        outBuf = rawBuf;
      }
    }
    res.setHeader("Content-Type", outMime);
    if (allowRange) {
      res.setHeader("Accept-Ranges", "bytes");
      const range = req.headers.range;
      if (range && /^bytes=\d*-\d*$/.test(range)) {
        const [startStr, endStr] = range.replace("bytes=", "").split("-");
        const start = startStr ? Number.parseInt(startStr, 10) : 0;
        const end = endStr ? Number.parseInt(endStr, 10) : outBuf.length - 1;
        if (Number.isFinite(start) && Number.isFinite(end) && start >= 0 && end >= start && end < outBuf.length) {
          res.status(206);
          res.setHeader("Content-Range", `bytes ${start}-${end}/${outBuf.length}`);
          res.setHeader("Content-Length", String(end - start + 1));
          res.end(outBuf.subarray(start, end + 1));
          return;
        }
      }
    }
    res.setHeader("Content-Length", String(outBuf.length));
    res.end(outBuf);
  };
  app.get("/api/media/slide/:id", (req, res) => {
    const slide = store.db.heroSlides.find((s) => s.id === req.params.id);
    void sendStoredMedia(req, res, slide?.imageUrl, false, 960);
  });
  app.get("/api/media/menu/:id", (req, res) => {
    const item = store.db.menuItems.find((m) => m.id === req.params.id);
    void sendStoredMedia(req, res, item?.imageUrl, false, 680);
  });
  app.get("/api/media/music/:id", (req, res) => {
    const track = store.db.musicLibrary.find((t) => t.id === req.params.id);
    void sendStoredMedia(req, res, track?.audioDataUrl, true, 0);
  });
  app.get("/api/media/story/:id", (req, res) => {
    const story = store.db.stories.find((s) => s.id === req.params.id);
    void sendStoredMedia(req, res, story?.imageUrl, false, 720);
  });
  app.get("/api/media/story/:id/audio", (req, res) => {
    const story = store.db.stories.find((s) => s.id === req.params.id);
    void sendStoredMedia(req, res, story?.audioDataUrl, true, 0);
  });
  app.use((req, _res, next) => {
    getMediaBaseUrl(req);
    next();
  });
  app.use(express.json({ limit: "16mb" }));
  app.use(createDdosBurstGuard());
  app.use(createWafMiddleware());
  app.use("/api/auth", createPoolMiddleware("auth", 50));
  app.use("/api/orders", createPoolMiddleware("checkout", 60));
  app.use("/api/admin", createAdminGatewayMiddleware(), createPoolMiddleware("admin", 40));
  app.use("/api", async (req, _res, next) => {
    if (!store.hydrationDone && req.method !== "GET" && req.method !== "HEAD" && req.method !== "OPTIONS") {
      await store.waitForHydration(8000);
    }
    next();
  });
  app.use(attachUser);
  // Public minimal service discovery / health snapshot
  app.get("/api/system/status", (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.json({
      ok: !isDraining,
      service: "chuskify-api",
      region: SERVER_REGION,
      instanceId: INSTANCE_ID,
      dbReady,
      services: {
        api: "online",
        database: dbReady ? "online" : "initializing",
        cloudinary: isCloudinaryConfigured() ? "configured" : "pending_keys",
        emailOtp: getEmailConfigStatus()?.configured ? "configured" : "fallback",
        realtime: "socketio+sse",
        waf: "active",
        ddosGuard: "active"
      },
      time: new Date().toISOString()
    });
  });

  // Expiring HMAC-SHA256 signed download endpoint (safe CSV exports)
  app.get("/api/signed/export/:kind", (req, res) => {
    const kind = String(req.params.kind || "").trim().toLowerCase();
    const { exp, sig } = req.query || {};
    const verified = verifySignedResourceToken({ kind, id: "latest", exp, sig });
    if (!verified.valid) {
      res.status(403).json({ error: `Signed link ${verified.reason === "expired" ? "has expired" : "is invalid"}.` });
      return;
    }
    const esc = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    let csv = "";
    let filename = `chuskify-${kind}.csv`;
    if (kind === "orders") {
      csv = [
        ["OrderNo", "Customer", "Area", "Status", "Total", "CreatedAt"].join(","),
        ...(store.db.orders || []).slice(0, 500).map((o) =>
          [o.orderNumber, o.customerName, o.area, o.status, o.total, o.createdAt].map(esc).join(",")
        )
      ].join("\n");
    } else if (kind === "audit") {
      csv = [
        ["Id", "Actor", "Role", "Action", "Target", "Timestamp", "Hash"].join(","),
        ...(store.db.auditLogs || []).slice(0, 500).map((a) =>
          [a.id, a.actorName, a.actorRole, a.action, a.target, a.timestamp, a.hash || ""].map(esc).join(",")
        )
      ].join("\n");
    } else if (kind === "menu") {
      csv = [
        ["Id", "Name", "Category", "Price", "Available"].join(","),
        ...(store.db.menuItems || []).map((m) =>
          [m.id, m.name, m.category, m.price, m.isAvailable !== false].map(esc).join(",")
        )
      ].join("\n");
    } else {
      res.status(404).json({ error: "Unknown export type." });
      return;
    }
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.setHeader("Cache-Control", "no-store");
    res.send(csv);
  });

  // Device session management for signed-in users
  app.get("/api/auth/sessions", requireAuth, (req, res) => {
    const currentHash = req.authToken ? hashSessionToken(req.authToken) : "";
    const now = Date.now();
    const list = (store.db.sessions || [])
      .filter((s) => s.userId === req.authUser.id && Number(s.expiresAt) > now)
      .map((s) => ({
        id: s.id,
        deviceLabel: s.deviceLabel || "Web Session",
        ipPrefix: s.ipPrefix || "masked",
        createdAt: s.createdAt,
        lastSeenAt: s.lastSeenAt || s.createdAt,
        expiresAt: new Date(Number(s.expiresAt)).toISOString(),
        isCurrent: Boolean(currentHash && s.tokenHash === currentHash)
      }));
    res.json({ sessions: list });
  });

  app.delete("/api/auth/sessions/:id", requireAuth, (req, res) => {
    const targetId = String(req.params.id || "");
    const before = (store.db.sessions || []).length;
    store.db.sessions = (store.db.sessions || []).filter(
      (s) => !(s.id === targetId && s.userId === req.authUser.id)
    );
    if (store.db.sessions.length === before) {
      res.status(404).json({ error: "Session not found." });
      return;
    }
    store.save();
    recordAudit(req.authUser, "SESSION_REVOKED", targetId, "Logged out device session");
    res.json({ ok: true });
  });

  app.post("/api/auth/sessions/revoke-others", requireAuth, (req, res) => {
    const currentHash = req.authToken ? hashSessionToken(req.authToken) : "";
    const before = (store.db.sessions || []).length;
    store.db.sessions = (store.db.sessions || []).filter(
      (s) => s.userId !== req.authUser.id || (currentHash && s.tokenHash === currentHash)
    );
    const removed = before - store.db.sessions.length;
    store.save();
    recordAudit(req.authUser, "SESSIONS_REVOKED_OTHERS", req.authUser.id, `Removed ${removed} other device sessions`);
    res.json({ ok: true, removed });
  });

  // Admin: Tamper-proof audit verification, SSE stream, materialized report, archival, signed export, bulk menu
  app.get("/api/admin/audit/verify", requirePerm("security:read"), (_req, res) => {
    res.json(verifyAuditChain(store.db.auditLogs || []));
  });

  app.get("/api/admin/events/stream", requirePerm("overview:read"), (req, res) => {
    attachSseClient(req, res);
  });

  app.get("/api/admin/reports/materialized", requirePerm("analytics:read"), async (_req, res) => {
    const report = await singleFlightCache("report:overview", 15_000, () => {
      const orders = store.db.orders || [];
      const delivered = orders.filter((o) => o.status === "Delivered");
      const grossRevenue = delivered.reduce((sum, o) => sum + (Number(o.total) || 0), 0);
      const pendingOrders = orders.filter((o) => !["Delivered", "Cancelled", "Rejected"].includes(o.status)).length;
      const byArea = {};
      for (const o of orders) {
        const area = String(o.area || "Other");
        byArea[area] = (byArea[area] || 0) + 1;
      }
      return {
        generatedAt: new Date().toISOString(),
        totalOrders: orders.length,
        deliveredOrders: delivered.length,
        pendingOrders,
        grossRevenue: Math.round(grossRevenue * 100) / 100,
        totalUsers: (store.db.users || []).length,
        totalMenuItems: (store.db.menuItems || []).length,
        availableMenuItems: (store.db.menuItems || []).filter((m) => m.isAvailable !== false).length,
        topAreas: Object.entries(byArea)
          .sort((a, b) => b[1] - a[1])
          .slice(0, 6)
          .map(([area, count]) => ({ area, count }))
      };
    });
    res.json({ report, cacheStats });
  });

  app.post("/api/admin/system/archive", requirePerm("security:read"), (req, res) => {
    const cutoffDays = Math.max(7, Math.min(365, Number(req.body?.daysOld) || 30));
    const cutoffMs = Date.now() - cutoffDays * 24 * 60 * 60 * 1000;
    if (!store.db.archivedRecords || typeof store.db.archivedRecords !== "object") {
      store.db.archivedRecords = { activities: [], trafficEvents: [], auditSnapshots: [] };
    }
    const keepActivities = [];
    let archivedActivities = 0;
    for (const a of store.db.activities || []) {
      const ts = new Date(a.timestamp || a.createdAt || 0).getTime();
      if (Number.isFinite(ts) && ts > 0 && ts < cutoffMs) {
        store.db.archivedRecords.activities.push(a);
        archivedActivities += 1;
      } else {
        keepActivities.push(a);
      }
    }
    store.db.activities = keepActivities;

    const keepTraffic = [];
    let archivedTraffic = 0;
    for (const t of store.db.trafficEvents || []) {
      const ts = new Date(t.timestamp || 0).getTime();
      if (Number.isFinite(ts) && ts > 0 && ts < cutoffMs) {
        store.db.archivedRecords.trafficEvents.push(t);
        archivedTraffic += 1;
      } else {
        keepTraffic.push(t);
      }
    }
    store.db.trafficEvents = keepTraffic;

    // Keep archived arrays bounded
    store.db.archivedRecords.activities = store.db.archivedRecords.activities.slice(-1000);
    store.db.archivedRecords.trafficEvents = store.db.archivedRecords.trafficEvents.slice(-2000);

    recordAudit(req.authUser, "DATA_ARCHIVED", `>${cutoffDays}d`, `Archived ${archivedActivities} activities, ${archivedTraffic} traffic rows`);
    priorityQueue.enqueue("low", "archive_persist", () => store.save({ collections: ["activities", "auditLogs"] }));
    res.json({
      ok: true,
      cutoffDays,
      archivedActivities,
      archivedTraffic,
      totalArchived:
        store.db.archivedRecords.activities.length + store.db.archivedRecords.trafficEvents.length
    });
  });

  app.post("/api/admin/system/signed-export", requirePerm("finance:manage"), (req, res) => {
    const rawKind = String(req.body?.kind || "orders").toLowerCase();
    const kind = ["orders", "audit", "menu"].includes(rawKind) ? rawKind : "orders";
    const ttlSeconds = Math.max(60, Math.min(3600, Number(req.body?.ttlSeconds) || 300));
    const token = createSignedResourceToken({ kind, id: "latest", ttlSeconds });
    const url = `/api/signed/export/${kind}?exp=${token.exp}&sig=${encodeURIComponent(token.sig)}`;
    recordAudit(req.authUser, "SIGNED_EXPORT_CREATED", kind, `Expires at ${token.expiresAt}`);
    store.save({ collections: ["auditLogs"] });
    res.json({ ok: true, kind, url, expiresAt: token.expiresAt, ttlSeconds });
  });

  app.post("/api/admin/menu/bulk-availability", requirePerm("menu:manage"), async (req, res) => {
    const ids = Array.isArray(req.body?.ids) ? req.body.ids.map(String) : [];
    const isAvailable = Boolean(req.body?.isAvailable);
    if (ids.length === 0) {
      res.status(400).json({ error: "Select at least one menu item." });
      return;
    }
    const idSet = new Set(ids);
    let updated = 0;
    for (const item of store.db.menuItems || []) {
      if (idSet.has(String(item.id))) {
        item.isAvailable = isAvailable;
        updated += 1;
      }
    }
    recordAudit(req.authUser, "MENU_BULK_AVAILABILITY", `${updated} items`, `Set available=${isAvailable}`);
    invalidateSingleFlightCache("report:");
    if (!(await commitAdminSave(res, ["menuItems", "auditLogs"]))) return;
    const baseUrl = getMediaBaseUrl(req);
    io.emit("menu:updated", { menuItems: store.db.menuItems.map((m) => toClientMenuItem(m, baseUrl)) });
    res.json({ ok: true, updated, isAvailable });
  });

  app.get("/api/admin/system/production-status", requirePerm("security:read"), (_req, res) => {
    const auditVerification = verifyAuditChain(store.db.auditLogs || []);
    const sampleEncrypted = encryptField("ok");
    res.json({
      instanceId: INSTANCE_ID,
      region: SERVER_REGION,
      uptimeSec: Math.round(process.uptime()),
      waf: {
        inspected: wafStats.inspected,
        blocked: wafStats.blocked,
        ddosThrottled: wafStats.ddosThrottled,
        recentEvents: wafStats.recentEvents.slice(0, 10)
      },
      fieldEncryption: {
        algorithm: "AES-256-GCM",
        envKeyConfigured: isFieldEncryptionEnvConfigured(),
        selfTestOk: sampleEncrypted.startsWith("enc:v1:")
      },
      adminGateway: getAdminGatewayStatus(),
      egress: {
        allowlistCount: getEgressAllowlist().length,
        ...egressStats
      },
      auditChain: auditVerification,
      quotas: getQuotaSummary(),
      cache: cacheStats,
      queue: priorityQueue.getStats(),
      pools: getResourcePoolsSnapshot(),
      eventStream: getEventStreamStats(),
      loginLockout: loginLockoutStats,
      idempotency: idempotencyStats,
      archived: {
        activities: (store.db.archivedRecords?.activities || []).length,
        trafficEvents: (store.db.archivedRecords?.trafficEvents || []).length
      },
      activeSessions: (store.db.sessions || []).filter((s) => Number(s.expiresAt) > Date.now()).length
    });
  });
  const server = http.createServer(app);
  const io = new SocketIOServer(server, {
    transports: ["websocket", "polling"],
    pingInterval: 25000,
    pingTimeout: 20000,
    cors: {
      origin: (origin, callback) => {
        if (!origin || isOriginAllowed(origin, null)) {
          callback(null, true);
        } else {
          if (!blockedOriginLogged.has(`ws:${origin}`)) {
            blockedOriginLogged.add(`ws:${origin}`);
            console.warn(`[CORS] Blocked Socket.IO origin "${origin}". Add it to FRONTEND_URL in your backend environment.`);
          }
          callback(new Error(`CORS blocked Socket.IO origin: ${origin}`));
        }
      },
      methods: ["GET", "POST"],
      allowedHeaders: ["Content-Type", "Authorization"],
      credentials: true
    }
  });
  const STORY_TTL_MS = 24 * 60 * 60 * 1e3;
  const isStoryVisibleOnFeed = (story) => {
    if (!story || story.deletedFromFeed) return false;
    const createdMs = new Date(story.createdAt).getTime();
    if (!Number.isFinite(createdMs)) return true;
    return Date.now() - createdMs < STORY_TTL_MS;
  };
  const activeSocketIds = /* @__PURE__ */ new Set();
  const getLiveUserStats = () => ({
    totalUsers: store.db.users.length,
    activeUsersNow: Math.max(1, activeSocketIds.size)
  });
  const broadcastUserStats = () => {
    io.emit("stats:users", getLiveUserStats());
  };
  const resolveSocketUser = (socket, explicitToken) => {
    const cookies = parseCookies(socket.handshake.headers?.cookie);
    const token =
      explicitToken ||
      socket.handshake.auth?.token ||
      (typeof socket.handshake.headers?.authorization === "string" &&
      socket.handshake.headers.authorization.startsWith("Bearer ")
        ? socket.handshake.headers.authorization.slice(7).trim()
        : "") ||
      cookies[SESSION_COOKIE_NAME] ||
      "";
    return resolveUserFromToken(token).user;
  };
  io.on("connection", (socket) => {
    const socketUser = resolveSocketUser(socket);
    if (socketUser) {
      socket.data.userId = socketUser.id;
      socket.data.isAdmin = isAdminRole(socketUser.role);
      socket.join(`user:${socketUser.id}`);
      if (socket.data.isAdmin) {
        socket.join("admin");
      }
    }
    activeSocketIds.add(socket.id);
    broadcastUserStats();
    socket.on("disconnect", () => {
      activeSocketIds.delete(socket.id);
      broadcastUserStats();
    });
    socket.on("join:user", (payload) => {
      const user = resolveSocketUser(socket, payload?.token) || socketUser;
      if (user) {
        if (socket.data.userId && socket.data.userId !== user.id) {
          socket.leave(`user:${socket.data.userId}`);
        }
        socket.data.userId = user.id;
        socket.data.isAdmin = isAdminRole(user.role);
        socket.join(`user:${user.id}`);
        if (socket.data.isAdmin) {
          socket.join("admin");
        }
      }
    });
    socket.on("join:admin", (payload) => {
      const user = resolveSocketUser(socket, payload?.token) || socketUser;
      if (user && isAdminRole(user.role)) {
        socket.data.isAdmin = true;
        socket.join("admin");
      } else if (socket.data.isAdmin) {
        socket.join("admin");
      }
    });
    socket.on("join:partner", (payload) => {
      const partnerId = typeof payload === "string" ? payload : payload?.partnerId;
      const partnerToken = typeof payload === "object" ? payload?.token : "";
      const verified = verifyPartnerToken(partnerToken, SESSION_SECRET);
      if (socket.data.isAdmin && partnerId) {
        socket.join(`partner:${partnerId}`);
      } else if (verified && (!partnerId || verified.pid === partnerId)) {
        socket.join(`partner:${verified.pid}`);
      }
    });
    socket.on("join:ticket", (payload) => {
      const ticketId = typeof payload === "string" ? payload : payload?.ticketId;
      const phone = typeof payload === "object" ? payload?.phone : "";
      if (!ticketId) return;
      const ticket = store.db.supportTickets.find((t) => t.id === ticketId);
      if (!ticket) return;
      const user = resolveSocketUser(socket, typeof payload === "object" ? payload?.token : "") || socketUser;
      if ((user && isAdminRole(user.role)) || isTicketOwner(ticket, user, phone)) {
        socket.join(`ticket:${ticket.id}`);
      }
    });
  });
  const ORDER_HOT_COLLECTIONS = ["orders", "auditLogs", "notifications", "activities", "users", "deliveryPartners"];
  const chaiClubHelpers = {
    requireAuth,
    requireAdmin,
    createNotification,
    recordAudit,
    creditWallet
  };
  activeSocketIo = io;
  registerChaiClubRoutes(app, io, chaiClubHelpers);
  registerNotificationRoutes(app, io, { requireAuth, requireAdmin, recordAudit });
  registerIppRoutes(app, io, { requireAuth, requireAdmin, recordAudit });
  registerVisitorRoutes(app, io, { requireAuth, requireAdmin });
  const emitOrdersUpdated = (orderId) => {
    const at = Date.now();
    const payload = { at, ...(orderId ? { orderId } : {}) };
    if (orderId) {
      const order = store.db.orders.find((o) => o.id === orderId);
      let targets = io.to("admin");
      if (order?.userId) targets = targets.to(`user:${order.userId}`);
      if (order?.deliveryPartnerId) targets = targets.to(`partner:${order.deliveryPartnerId}`);
      targets.emit("orders:updated", payload);
      return;
    }
    io.to("admin").emit("orders:updated", payload);
  };
  const enrichOrderWithPartner = (order) => {
    if (!order) return order;
    let partner = null;
    if (order.deliveryPartnerId) {
      partner = store.db.deliveryPartners.find((p) => p.id === order.deliveryPartnerId);
    }
    if (!partner && order.deliveryPartnerName) {
      const targetName = String(order.deliveryPartnerName).trim().toLowerCase();
      partner = store.db.deliveryPartners.find((p) => String(p.name || "").trim().toLowerCase() === targetName);
    }
    if (!partner) return order;
    return {
      ...order,
      deliveryPartnerId: order.deliveryPartnerId || partner.id,
      deliveryPartnerName: order.deliveryPartnerName || partner.name,
      deliveryPartnerPhone: partner.phone || order.deliveryPartnerPhone,
      deliveryPartnerVehicleNumber: partner.vehicleNumber || order.deliveryPartnerVehicleNumber
    };
  };
  const stripOrderSecretsForRider = (order) => {
    if (!order) return order;
    const { deliveryOtp, deliveryOtpAttempts, ...safeOrder } = order;
    return safeOrder;
  };
  const generateUniqueDeliveryOtp = () => {
    const activeOtps = new Set(
      (store.db.orders || [])
        .filter((o) => o && o.status !== "Delivered" && o.status !== "Cancelled" && o.deliveryOtp)
        .map((o) => String(o.deliveryOtp))
    );
    let code = String(crypto.randomInt(1000, 10000));
    for (let i = 0; i < 40 && activeOtps.has(code); i++) {
      code = String(crypto.randomInt(1000, 10000));
    }
    return code;
  };
  const emitOrderEvent = (eventName, order, includeDeliveryStage = false) => {
    if (!order) return;
    const fullOrder = enrichOrderWithPartner(order);
    const fullPayload = { order: fullOrder };
    const riderPayload = { order: stripOrderSecretsForRider(fullOrder) };
    let customerAdminTargets = io.to("admin");
    if (order.userId) customerAdminTargets = customerAdminTargets.to(`user:${order.userId}`);
    customerAdminTargets.emit(eventName, fullPayload);
    if (includeDeliveryStage) {
      customerAdminTargets.emit("delivery:stage_updated", fullPayload);
    }
    if (order.deliveryPartnerId) {
      io.to(`partner:${order.deliveryPartnerId}`).emit(eventName, riderPayload);
      if (includeDeliveryStage) {
        io.to(`partner:${order.deliveryPartnerId}`).emit("delivery:stage_updated", riderPayload);
      }
    }
    emitOrdersUpdated(order.id);
  };
  app.get("/api/brand", (_req, res) => {
    const s = store.db.settings || {};
    const envLogo = String(process.env.CHUSKIFY_LOGO_URL || "").trim();
    const logoUrl = envLogo || s.brandLogoUrl || "/assets/chuskify/logo.png";
    const logoDarkUrl = s.brandLogoDarkUrl || envLogo || "/assets/chuskify/logo-dark.png";
    const logoMarkUrl = s.brandLogoMarkUrl || "/assets/chuskify/logo-mark.png";
    res.json({
      name: "Chuskify",
      logoUrl,
      logoDarkUrl,
      logoMarkUrl,
      cloudinaryConfigured: isCloudinaryConfigured()
    });
  });
  app.post("/api/uploads/image", requireAuth, async (req, res) => {
    const rawImage = typeof req.body?.image === "string"
      ? req.body.image
      : typeof req.body?.dataUrl === "string"
        ? req.body.dataUrl
        : "";
    const folder = typeof req.body?.folder === "string" ? req.body.folder : "chuskify/uploads";
    if (!rawImage.trim()) {
      res.status(400).json({ error: "Provide an image data URL or http/https image URL." });
      return;
    }
    try {
      const uploaded = await uploadImageToCloudinary(rawImage, { folder });
      res.status(201).json(uploaded);
    } catch (err) {
      const code = err?.code;
      const status = code === "CLOUDINARY_NOT_CONFIGURED" ? 503 : code === "IMAGE_TOO_LARGE" ? 413 : code === "INVALID_IMAGE" ? 400 : 502;
      res.status(status).json({ error: err instanceof Error ? err.message : "Image upload failed." });
    }
  });
  const isCloudinaryCdnUrl = (url) =>
    typeof url === "string" && /^https:\/\/res\.cloudinary\.com\//i.test(url.trim());

  const getCloudinaryAssetMap = () => {
    if (!store.db.storeSettings || typeof store.db.storeSettings !== "object") {
      store.db.storeSettings = {};
    }
    if (!store.db.storeSettings.cloudinaryAssetMap || typeof store.db.storeSettings.cloudinaryAssetMap !== "object") {
      store.db.storeSettings.cloudinaryAssetMap = {};
    }
    return store.db.storeSettings.cloudinaryAssetMap;
  };

  const countPendingCloudinaryAssets = () => {
    const assetMap = getCloudinaryAssetMap();
    const isPending = (val) => {
      if (!val || typeof val !== "string") return false;
      const trimmed = val.trim();
      if (!trimmed || isCloudinaryCdnUrl(trimmed)) return false;
      if (trimmed.startsWith("data:image/")) return true;
      const key = trimmed.split("?")[0];
      if (assetMap[key] && isCloudinaryCdnUrl(assetMap[key])) return true;
      if (resolveLocalAssetPath(key)) return true;
      if (key.startsWith("/assets/")) return true;
      if (/^https?:\/\//i.test(trimmed) && isSafeRemoteAssetUrl(trimmed)) return true;
      return false;
    };
    let pending = 0;
    let migrated = 0;
    const tally = (val) => {
      if (!val || typeof val !== "string") return;
      if (isCloudinaryCdnUrl(val)) migrated += 1;
      else if (isPending(val)) pending += 1;
    };
    for (const m of store.db.menuItems || []) tally(m.imageUrl);
    for (const s of store.db.heroSlides || []) tally(s.imageUrl);
    for (const st of store.db.stories || []) {
      tally(st.imageUrl);
      tally(st.drawingDataUrl);
    }
    for (const p of store.db.communityPosts || []) tally(p.imageUrl);
    for (const pr of store.db.projects || []) {
      for (const step of pr.steps || []) tally(step.imageUrl);
    }
    for (const a of store.db.ippMarketingAssets || []) tally(a.imageUrl);
    const brandAssets = [
      "/assets/chuskify/logo.png",
      "/assets/chuskify/logo-dark.png",
      "/assets/chuskify/logo-white.png",
      "/assets/chuskify/logo-mark.png",
      "/assets/chuskify/logo-mark-dark.png",
      "/assets/chuskify/christmas-auth-3d.jpg",
      "/assets/aistudio/Gemini_Generated_Image_40n2xv40n2xv40n2_d4177fba.png",
      "frontend/src/assets/images/hero_kulhad_chai_1796997193832.jpg",
      "frontend/src/assets/images/hero_bun_maska_combo_1796997193591.jpg",
      "frontend/src/assets/images/hero_charcha_hub_1796997196184.jpg"
    ];
    for (const rel of brandAssets) {
      if (assetMap[rel] && isCloudinaryCdnUrl(assetMap[rel])) migrated += 1;
      else if (resolveLocalAssetPath(rel) || rel.startsWith("/assets/")) pending += 1;
    }
    return { pending, migrated, totalMapped: Object.keys(assetMap).length };
  };

  let cloudinaryMigrationRunning = false;
  const runFullCloudinaryMigration = async (reason = "manual") => {
    if (!isCloudinaryConfigured()) {
      return { ok: false, error: "Cloudinary env vars not configured yet." };
    }
    if (cloudinaryMigrationRunning) {
      return { ok: false, error: "Migration already running." };
    }
    cloudinaryMigrationRunning = true;
    const assetMap = getCloudinaryAssetMap();
    const frontendOrigin = String(
      process.env.PUBLIC_FRONTEND_URL || "https://www.chuskify.live"
    )
      .trim()
      .replace(/\/+$/, "");
    let uploaded = 0;
    let skipped = 0;
    let alreadyOnCloudinary = 0;
    let reusedFromCache = 0;
    let missingOrUnreachable = 0;
    let failed = 0;
    const errors = [];
    const skippedReasons = [];
    const pushSkipReason = (msg) => {
      if (skippedReasons.length < 12) skippedReasons.push(msg);
    };

    const migrateUrl = async (rawUrl, folder, publicIdHint) => {
      if (!rawUrl || typeof rawUrl !== "string") return rawUrl;
      const trimmed = rawUrl.trim();
      if (!trimmed) return rawUrl;
      if (isCloudinaryCdnUrl(trimmed)) {
        skipped += 1;
        alreadyOnCloudinary += 1;
        return trimmed;
      }
      if (trimmed.startsWith("data:image/")) {
        try {
          const res = await uploadImageToCloudinary(trimmed, { folder, publicId: publicIdHint });
          uploaded += 1;
          return res.url;
        } catch (err) {
          failed += 1;
          errors.push(`${publicIdHint || "inline"}: ${err?.message || err}`);
          return trimmed;
        }
      }
      const key = trimmed.split("?")[0];
      if (assetMap[key] && isCloudinaryCdnUrl(assetMap[key])) {
        skipped += 1;
        reusedFromCache += 1;
        return assetMap[key];
      }
      const localAbs = resolveLocalAssetPath(key);
      if (localAbs) {
        try {
          const res = await uploadLocalFileToCloudinary(localAbs, { folder, publicId: publicIdHint });
          assetMap[key] = res.url;
          uploaded += 1;
          return res.url;
        } catch (err) {
          failed += 1;
          errors.push(`${key}: ${err?.message || err}`);
          return trimmed;
        }
      }
      const remoteCandidate = key.startsWith("/assets/")
        ? `${frontendOrigin}${key}`
        : /^https?:\/\//i.test(trimmed)
          ? trimmed
          : "";
      if (remoteCandidate && isSafeRemoteAssetUrl(remoteCandidate)) {
        try {
          const res = await uploadImageToCloudinary(remoteCandidate, { folder, publicId: publicIdHint });
          assetMap[key] = res.url;
          uploaded += 1;
          return res.url;
        } catch (err) {
          failed += 1;
          errors.push(`${remoteCandidate}: ${err?.message || err}`);
          return trimmed;
        }
      }
      skipped += 1;
      missingOrUnreachable += 1;
      pushSkipReason(`${key}: local file not found on backend server`);
      return trimmed;
    };

    try {
      for (const m of store.db.menuItems || []) {
        if (!m.imageUrl) continue;
        m.imageUrl = await migrateUrl(m.imageUrl, "chuskify/menu", m.id);
      }
      for (const s of store.db.heroSlides || []) {
        if (!s.imageUrl) continue;
        s.imageUrl = await migrateUrl(s.imageUrl, "chuskify/slides", s.id);
      }
      for (const st of store.db.stories || []) {
        if (st.imageUrl) {
          st.imageUrl = await migrateUrl(st.imageUrl, "chuskify/stories", st.id);
        }
        if (st.drawingDataUrl) {
          st.drawingDataUrl = await migrateUrl(st.drawingDataUrl, "chuskify/stories", `${st.id}_drawing`);
        }
      }
      for (const p of store.db.communityPosts || []) {
        if (!p.imageUrl) continue;
        p.imageUrl = await migrateUrl(p.imageUrl, "chuskify/posts", p.id);
      }
      for (const pr of store.db.projects || []) {
        for (const step of pr.steps || []) {
          if (!step.imageUrl) continue;
          step.imageUrl = await migrateUrl(step.imageUrl, "chuskify/projects", step.id);
        }
      }
      for (const a of store.db.ippMarketingAssets || []) {
        if (!a.imageUrl) continue;
        a.imageUrl = await migrateUrl(a.imageUrl, "chuskify/ipp", a.id);
      }
      const brandAssets = [
        ["/assets/chuskify/logo.png", "chuskify_logo", "brandLogoUrl"],
        ["/assets/chuskify/logo-dark.png", "chuskify_logo_dark", "brandLogoDarkUrl"],
        ["/assets/chuskify/logo-white.png", "chuskify_logo_white", "brandLogoWhiteUrl"],
        ["/assets/chuskify/logo-mark.png", "chuskify_logo_mark", "brandLogoMarkUrl"],
        ["/assets/chuskify/logo-mark-dark.png", "chuskify_logo_mark_dark", "brandLogoMarkDarkUrl"],
        ["/assets/chuskify/christmas-auth-3d.jpg", "christmas_auth_3d", "authHeroImageUrl"],
        ["/assets/aistudio/Gemini_Generated_Image_40n2xv40n2xv40n2_d4177fba.png", "itn_menu_poster", "menuPosterUrl"],
        ["frontend/src/assets/images/hero_kulhad_chai_1796997193832.jpg", "hero_kulhad_chai", "heroFallbackKulhadUrl"],
        ["frontend/src/assets/images/hero_bun_maska_combo_1796997193591.jpg", "hero_bun_maska_combo", "heroFallbackComboUrl"],
        ["frontend/src/assets/images/hero_charcha_hub_1796997196184.jpg", "hero_charcha_hub", "heroFallbackHubUrl"]
      ];
      if (!store.db.settings) store.db.settings = {};
      for (const [assetPath, publicId, settingsKey] of brandAssets) {
        const folder = assetPath.includes("hero_") ? "chuskify/slides" : "chuskify/brand";
        const cdnUrl = await migrateUrl(assetPath, folder, publicId);
        if (isCloudinaryCdnUrl(cdnUrl)) {
          store.db.settings[settingsKey] = cdnUrl;
          store.db.storeSettings[settingsKey] = cdnUrl;
        }
      }
      if (uploaded > 0 || reusedFromCache > 0) {
        store.save({
          collections: ["menuItems", "heroSlides", "stories", "communityPosts", "projects", "ippMarketingAssets", "storeSettings"]
        });
        io.emit("menu:updated", { menuItems: store.db.menuItems });
        io.emit("slides:updated", { heroSlides: store.db.heroSlides.filter((s) => s.active) });
        io.emit("stories:updated", { stories: store.db.stories.filter(isStoryVisibleOnFeed) });
      }
      console.log(
        `[Cloudinary] Migration (${reason}) done: uploaded=${uploaded}, already=${alreadyOnCloudinary}, reused=${reusedFromCache}, missing=${missingOrUnreachable}, failed=${failed}`
      );
      return {
        ok: true,
        reason,
        uploaded,
        skipped,
        alreadyOnCloudinary,
        reusedFromCache,
        missingOrUnreachable,
        failed,
        errors: errors.slice(0, 10),
        skippedReasons,
        ...countPendingCloudinaryAssets()
      };
    } finally {
      cloudinaryMigrationRunning = false;
    }
  };

  app.get("/api/admin/cloudinary/status", requirePerm("store:manage"), (_req, res) => {
    res.json({
      ...getCloudinaryPublicStatus(),
      migrationRunning: cloudinaryMigrationRunning,
      ...countPendingCloudinaryAssets()
    });
  });

  app.post("/api/admin/cloudinary/migrate-all", requirePerm("store:manage"), async (_req, res) => {
    if (!isCloudinaryConfigured()) {
      res.status(503).json({
        error: "Cloudinary keys backend par set nahi hain. Render env vars me CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY, aur CLOUDINARY_API_SECRET (ya CLOUDINARY_URL) add karke redeploy karein."
      });
      return;
    }
    const result = await runFullCloudinaryMigration("admin");
    res.status(result.ok ? 200 : 409).json(result);
  });

  app.post("/api/admin/cloudinary/upload-logo", requirePerm("store:manage"), async (_req, res) => {
    if (!isCloudinaryConfigured()) {
      res.status(503).json({
        error: "Cloudinary env vars not configured yet. Set CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY, and CLOUDINARY_API_SECRET."
      });
      return;
    }
    try {
      const [light, dark, white, mark] = await Promise.all([
        uploadLocalFileToCloudinary("frontend/public/assets/chuskify/logo.png", { folder: "chuskify/brand", publicId: "chuskify_logo" }),
        uploadLocalFileToCloudinary("frontend/public/assets/chuskify/logo-dark.png", { folder: "chuskify/brand", publicId: "chuskify_logo_dark" }),
        uploadLocalFileToCloudinary("frontend/public/assets/chuskify/logo-white.png", { folder: "chuskify/brand", publicId: "chuskify_logo_white" }),
        uploadLocalFileToCloudinary("frontend/public/assets/chuskify/logo-mark.png", { folder: "chuskify/brand", publicId: "chuskify_logo_mark" })
      ]);
      if (!store.db.settings) store.db.settings = {};
      store.db.settings.brandLogoUrl = light.url;
      store.db.settings.brandLogoDarkUrl = dark.url;
      store.db.settings.brandLogoWhiteUrl = white.url;
      store.db.settings.brandLogoMarkUrl = mark.url;
      store.save();
      res.json({
        ok: true,
        logoUrl: light.url,
        logoDarkUrl: dark.url,
        logoWhiteUrl: white.url,
        logoMarkUrl: mark.url
      });
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : "Failed to upload logo to Cloudinary." });
    }
  });
  app.get("/api/auth/me", (req, res) => {
    if (!req.authUser) {
      res.json({ user: null });
      return;
    }
    if (req.sessionRecovered && req.authToken) {
      setSessionCookie(res, req.authToken);
    }
    res.json({ user: sanitizeUser(req.authUser) });
  });
  app.post("/api/auth/register", async (req, res) => {
    const {
      fullName,
      username,
      password,
      phone,
      email,
      contactEmail,
      country = "India",
      preferredLanguage = "Hindi / English",
      referredByCode
    } = req.body || {};
    if (!fullName || typeof fullName !== "string" || fullName.trim().length < 2) {
      res.status(400).json({ error: "Full name is required." });
      return;
    }
    const rawEmail = String(contactEmail || email || "").trim().toLowerCase();
    if (!isValidEmailAddress(rawEmail)) {
      res.status(400).json({ error: "A valid email address is required for OTP verification." });
      return;
    }
    const rawUsernameInput = String(username || "").trim().toLowerCase();
    const derivedFromEmail = rawEmail.split("@")[0] || "";
    const cleanUsername = (rawUsernameInput || derivedFromEmail)
      .replace(/@chuskify\.live$/, "")
      .replace(/@chuskify\.in$/, "")
      .replace(/@chaipecharcha\.in$/, "")
      .replace(/@idealy\.in$/, "")
      .replace(/[^a-z0-9._-]/g, "");
    if (cleanUsername.length < 3) {
      res.status(400).json({ error: "Username must be at least 3 alphanumeric characters." });
      return;
    }
    const cleanPhone = String(phone || "").replace(/\D/g, "");
    if (cleanPhone.length < 10) {
      res.status(400).json({ error: "Valid 10-digit mobile number is required." });
      return;
    }
    if (!password || String(password).length < 6) {
      res.status(400).json({ error: "Password must be at least 6 characters." });
      return;
    }
    const generatedEmail = `${cleanUsername}@chuskify.live`;
    const existsHandle = store.db.users.find(
      (u) =>
        String(u.username || "").toLowerCase() === cleanUsername ||
        String(u.email || "").toLowerCase() === generatedEmail ||
        String(u.email || "").toLowerCase() === `${cleanUsername}@chaipecharcha.in`
    );
    if (existsHandle) {
      res.status(409).json({ error: `${generatedEmail} is already taken. Try another username.` });
      return;
    }
    const existsContactEmail = store.db.users.find(
      (u) => String(u.contactEmail || "").trim().toLowerCase() === rawEmail
    );
    if (existsContactEmail) {
      if (existsContactEmail.emailVerified === false) {
        res.status(409).json({
          error: "This email is already registered but not verified yet. Please verify your OTP.",
          requiresEmailVerification: true,
          email: maskEmail(rawEmail),
          rawEmail
        });
        return;
      }
      res.status(409).json({ error: "An account with this email address already exists. Please sign in." });
      return;
    }
    const cleanPhone10 = normalizePromoPhone(cleanPhone);
    const existsPhone = store.db.users.find(
      (u) => normalizePromoPhone(u.phone) === cleanPhone10
    );
    if (existsPhone) {
      res.status(409).json({
        error: "This mobile number is already registered. Only 1 account & 1 coupon are allowed per mobile number."
      });
      return;
    }
    const { passwordHash, salt } = hashPassword(String(password));
    const refCode = `${cleanUsername.slice(0, 6).toUpperCase()}${Math.floor(10 + Math.random() * 89)}`;
    const newUserId = `usr_${crypto.randomUUID().slice(0, 8)}`;
    const otp = generateEmailOtp();
    const { otpHash, otpSalt } = hashOtpCode(otp);
    const otpPolicy = getOtpPolicy();
    const nowMs = Date.now();
    const suspicious = isSuspiciousPhone(cleanPhone);
    const createdIso = new Date(nowMs).toISOString();
    const existingCardNumbers = new Set(
      store.db.users.map((u) => u.loyaltyCardNumber).filter(Boolean)
    );
    const loyaltyCardNumber = generateUniqueLoyaltyCardNumber(
      existingCardNumbers,
      `${newUserId}|${cleanUsername}|${cleanPhone}|${createdIso}`
    );
    const loyaltyCardExpiry = deriveCardExpiry(createdIso);
    const newUser = {
      id: newUserId,
      fullName: fullName.trim(),
      username: cleanUsername,
      email: generatedEmail,
      contactEmail: rawEmail,
      phone: cleanPhone,
      role: "customer",
      country: String(country),
      preferredLanguage: String(preferredLanguage),
      location: "Indore, MP",
      bio: "Member at Chuskify.",
      education: "",
      professionalBackground: "",
      skills: [],
      interests: [],
      experience: "",
      portfolioLinks: [],
      socialLinks: {},
      languages: [String(preferredLanguage)],
      followingIds: [],
      connectedIds: [],
      blockedIds: [],
      referralCode: refCode,
      referredByCode: referredByCode ? String(referredByCode).trim().toUpperCase() : void 0,
      freeChaiCredits: 0,
      walletDiscount: 0,
      walletCoins: 0,
      walletUpiId: `${cleanUsername}.wallet@chuskify.live`,
      loyaltyCardNumber,
      loyaltyCardExpiry,
      walletHistory: [],
      emailVerified: false,
      emailBonusAwarded: false,
      emailOtpHash: otpHash,
      emailOtpSalt: otpSalt,
      emailOtpExpiresAt: new Date(nowMs + otpPolicy.expiryMs).toISOString(),
      emailOtpAttempts: 0,
      emailOtpLastSentAt: new Date(nowMs).toISOString(),
      phoneVerified: false,
      penaltyPoints: 0,
      codCancelCount: 0,
      codBlocked: false,
      prepaidOrdersSinceCodBlock: 0,
      isBlocked: false,
      isRestricted: false,
      seenStoryIds: [],
      createdAt: createdIso,
      passwordHash,
      salt
    };
    if (suspicious) {
      newUser.penaltyPoints = 1;
      creditWallet(newUser, -1, "Suspicious/Fake Mobile Pattern Penalty (-1 Coin)", io, true);
    }
    if (referredByCode && typeof referredByCode === "string") {
      const cleanRef = referredByCode.trim().toUpperCase();
      const referrer = store.db.users.find((u) => u.referralCode.toUpperCase() === cleanRef);
      if (referrer) {
        creditWallet(newUser, 10, `Welcome Referral Bonus (Code: ${referrer.referralCode})`, io);
        newUser.walletDiscount = 10;
        store.db.referrals.unshift({
          id: `ref_${crypto.randomUUID().slice(0, 8)}`,
          referrerUserId: referrer.id,
          referrerCode: referrer.referralCode,
          friendUserId: newUser.id,
          friendName: fullName.trim(),
          friendPhone: cleanPhone,
          status: "Qualified",
          createdAt: new Date(nowMs).toISOString()
        });
        const qualifiedCount = store.db.referrals.filter(
          (r) => r.referrerUserId === referrer.id && r.status === "Qualified"
        ).length;
        if (qualifiedCount % 2 === 0) {
          creditWallet(
            referrer,
            40,
            `2 Friends Joined via Referral Link (2 Free Chais = 40 Coins)`,
            io
          );
          referrer.freeChaiCredits += 2;
          createNotification(
            referrer.id,
            "40 Wallet Coins Credited!",
            "2 friends joined using your referral link. 40 Wallet Coins (2 Free Chais) added directly to your Wallet.",
            "/"
          );
          io.emit("referral:reward_unlocked", { userId: referrer.id });
        }
      }
    }
    const first20Promo = getFirst20Promo();
    const existingFirst20Claim = getFirst20Claim(newUserId, cleanPhone10, rawEmail);
    const qualifiesFirst20 =
      Boolean(first20Promo.enabled) &&
      first20Promo.claims.length < Number(first20Promo.maxUsers || 20) &&
      !existingFirst20Claim;
    if (qualifiesFirst20) {
      const slotNumber = first20Promo.claims.length + 1;
      const promoCode = first20Promo.couponCode || FIRST20_COUPON_CODE;
      newUser.registrationSlotNumber = slotNumber;
      newUser.isFirst20Member = true;
      newUser.welcomeOfferType = "FIRST20_COUPON";
      newUser.assignedCouponCode = promoCode;
      newUser.first20MinOrder = Number(first20Promo.minOrderSubtotal || 99);
      newUser.first20FreeDelivery = true;
      newUser.first20CouponUsed = false;
      // First 20 customers receive FIRST20 coupon INSTEAD of 10 welcome coins
      newUser.emailBonusAwarded = true;
      first20Promo.claims.push({
        slotNumber,
        userId: newUser.id,
        fullName: newUser.fullName,
        email: newUser.email,
        contactEmail: rawEmail,
        phone: cleanPhone10,
        couponCode: promoCode,
        allottedAt: createdIso,
        redeemedAt: null,
        redeemedOrderId: null
      });
    } else {
      newUser.isFirst20Member = false;
      newUser.welcomeOfferType = "COINS_10";
      newUser.assignedCouponCode = null;
      newUser.first20CouponUsed = false;
    }
    store.db.users.push(newUser);
    try {
      const attrInput = req.body?.attribution && typeof req.body.attribution === "object" ? req.body.attribution : {};
      const attrResult = recordTrafficRegistration({
        sessionId: attrInput.sessionId || req.body?.sessionId || "",
        user: newUser,
        attribution: attrInput,
        referrer: req.headers.referer || "",
        ua: String(req.headers["user-agent"] || "")
      });
      newUser.signupSource = attrResult.source;
      newUser.signupRefCode = attrResult.refCode || "";
      newUser.signupSourceAt = createdIso;
    } catch {
      // Never block user registration if analytics attribution fails
    }
    recordActivity(
      io,
      newUser,
      "auth",
      "USER_REGISTERED",
      qualifiesFirst20
        ? `Registered ${newUser.email} — FIRST20 Slot #${newUser.registrationSlotNumber}/20 allotted (Free Delivery ₹99+)`
        : `Registered ${newUser.email} (awaiting Email OTP verification)`
    );
    store.save();
    broadcastUserStats();

    let emailSent = false;
    let emailError = "";
    try {
      await sendOtpEmail({ to: rawEmail, name: newUser.fullName, otp });
      emailSent = true;
    } catch (err) {
      emailError = err instanceof Error ? err.message : "Failed to send verification email.";
      console.warn(`[Chuskify Email OTP] Register send failed for ${maskEmail(rawEmail)}: ${emailError}`);
    }

    // IMPORTANT: Never issue a session token/cookie before Email OTP verification!
    const offerMessage = qualifiesFirst20
      ? `6-digit OTP ${maskEmail(rawEmail)} par bhej diya gaya hai. Verify karke apna ${newUser.assignedCouponCode} coupon (Slot #${newUser.registrationSlotNumber}/${first20Promo.maxUsers} — Free Delivery ₹99+ order par) activate karein!`
      : `6-digit verification OTP ${maskEmail(rawEmail)} par bhej diya gaya hai. Verify karke +10 Wallet Coins paayein!`;
    res.status(201).json({
      user: sanitizeUser(newUser),
      emailVerify: {
        required: true,
        email: rawEmail,
        maskedEmail: maskEmail(rawEmail),
        emailSent,
        emailError: emailSent ? "" : emailError,
        expirySeconds: Math.round(otpPolicy.expiryMs / 1000),
        cooldownSeconds: otpPolicy.cooldownSeconds,
        bonusCoins: qualifiesFirst20 ? 0 : 10,
        welcomeOfferType: newUser.welcomeOfferType,
        assignedCouponCode: newUser.assignedCouponCode || null,
        first20SlotNumber: newUser.registrationSlotNumber || null,
        first20MinOrder: qualifiesFirst20 ? Number(first20Promo.minOrderSubtotal || 99) : null,
        message: emailSent
          ? offerMessage
          : `Account create ho gaya hai, lekin OTP email send nahi ho paaya: ${emailError}`
      }
    });
  });

  const handleIssueEmailOtp = async (req, res) => {
    const rawId = typeof req.body?.email === "string"
      ? req.body.email
      : typeof req.body?.identifier === "string"
        ? req.body.identifier
        : "";
    if (!rawId.trim()) {
      res.status(400).json({ error: "Registered email address is required." });
      return;
    }
    const user = findUserForEmailOtp(rawId);
    if (!user) {
      res.status(404).json({ error: "No account found with this email address." });
      return;
    }
    if (user.emailVerified === true) {
      res.status(400).json({ error: "This email is already verified. You can sign in directly." });
      return;
    }
    const targetEmail = getUserOtpTargetEmail(user);
    if (!targetEmail) {
      res.status(400).json({ error: "No valid email address is attached to this account." });
      return;
    }
    const otpPolicy = getOtpPolicy();
    const nowMs = Date.now();
    const lastSentMs = user.emailOtpLastSentAt ? Date.parse(user.emailOtpLastSentAt) : 0;
    if (lastSentMs > 0 && nowMs - lastSentMs < otpPolicy.cooldownMs) {
      const retryAfterSeconds = Math.ceil((otpPolicy.cooldownMs - (nowMs - lastSentMs)) / 1000);
      res.status(429).json({
        error: `Please wait ${retryAfterSeconds}s before requesting another OTP.`,
        retryAfterSeconds
      });
      return;
    }

    const otp = generateEmailOtp();
    const { otpHash, otpSalt } = hashOtpCode(otp);
    user.emailOtpHash = otpHash;
    user.emailOtpSalt = otpSalt;
    user.emailOtpExpiresAt = new Date(nowMs + otpPolicy.expiryMs).toISOString();
    user.emailOtpAttempts = 0;
    user.emailOtpLastSentAt = new Date(nowMs).toISOString();
    store.save();

    try {
      await sendOtpEmail({ to: targetEmail, name: user.fullName, otp });
      recordActivity(io, user, "auth", "EMAIL_OTP_SENT", `Sent Email OTP to ${maskEmail(targetEmail)}`);
      res.json({
        sent: true,
        email: targetEmail,
        maskedEmail: maskEmail(targetEmail),
        expirySeconds: Math.round(otpPolicy.expiryMs / 1000),
        cooldownSeconds: otpPolicy.cooldownSeconds,
        message: `Fresh 6-digit OTP ${maskEmail(targetEmail)} par bhej diya gaya hai.`
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Unable to send OTP email right now.";
      const status = err?.code === "EMAIL_NOT_CONFIGURED" ? 503 : err?.code === "SMTP_BLOCKED_OR_TIMEOUT" ? 504 : 502;
      res.status(status).json({ error: msg, providerStatus: getEmailConfigStatus() });
    }
  };

  app.post("/api/auth/send-otp", handleIssueEmailOtp);
  app.post("/api/auth/resend-otp", handleIssueEmailOtp);

  app.post("/api/auth/verify-otp", (req, res) => {
    const rawId = typeof req.body?.email === "string"
      ? req.body.email
      : typeof req.body?.identifier === "string"
        ? req.body.identifier
        : "";
    const rawOtp = typeof req.body?.otp === "string"
      ? req.body.otp
      : typeof req.body?.code === "string"
        ? req.body.code
        : "";
    const cleanOtp = rawOtp.replace(/\D/g, "");
    if (!rawId.trim() || cleanOtp.length !== 6) {
      res.status(400).json({ error: "Valid email and 6-digit OTP code are required." });
      return;
    }
    const user = findUserForEmailOtp(rawId);
    if (!user) {
      res.status(404).json({ error: "Account not found. Please register again." });
      return;
    }
    if (user.emailVerified === true) {
      res.json({
        verified: true,
        alreadyVerified: true,
        bonusCredited: 0,
        message: "Email is already verified. Please sign in.",
        user: sanitizeUser(user)
      });
      return;
    }
    const otpPolicy = getOtpPolicy();
    if (!user.emailOtpHash || !user.emailOtpSalt || !user.emailOtpExpiresAt) {
      res.status(400).json({ error: "No active OTP found. Please request a new OTP." });
      return;
    }
    const expiresMs = Date.parse(user.emailOtpExpiresAt);
    if (!Number.isFinite(expiresMs) || Date.now() > expiresMs) {
      clearUserEmailOtpFields(user);
      store.save();
      res.status(400).json({ error: "OTP has expired (5 minutes limit). Please click Resend OTP." });
      return;
    }
    const attempts = Number(user.emailOtpAttempts || 0);
    if (attempts >= otpPolicy.maxAttempts) {
      clearUserEmailOtpFields(user);
      store.save();
      res.status(429).json({ error: "Too many incorrect attempts. Please request a new OTP." });
      return;
    }
    if (!verifyOtpHash(cleanOtp, user.emailOtpHash, user.emailOtpSalt)) {
      user.emailOtpAttempts = attempts + 1;
      const remaining = Math.max(0, otpPolicy.maxAttempts - user.emailOtpAttempts);
      if (remaining === 0) {
        clearUserEmailOtpFields(user);
      }
      store.save();
      res.status(400).json({
        error: remaining > 0
          ? `Incorrect OTP. ${remaining} attempt(s) remaining.`
          : "Maximum incorrect attempts reached. Please click Resend OTP.",
        attemptsRemaining: remaining
      });
      return;
    }

    const isFirst20Account = user.welcomeOfferType === "FIRST20_COUPON" || Boolean(user.isFirst20Member);
    const bonusAlreadyAwarded = Boolean(user.emailBonusAwarded || user.phoneVerified || isFirst20Account);
    user.emailVerified = true;
    user.emailVerifiedAt = new Date().toISOString();
    clearUserEmailOtpFields(user);

    let bonusCredited = 0;
    if (!bonusAlreadyAwarded) {
      user.emailBonusAwarded = true;
      creditWallet(user, 10, "Signup & Email OTP Verification Bonus (+10 Coins)", io);
      bonusCredited = 10;
      recordActivity(io, user, "wallet", "SIGNUP_EMAIL_BONUS", `Verified email & credited +10 Coins`);
    }
    recordActivity(io, user, "auth", "EMAIL_VERIFIED", `${user.email} verified via Email OTP`);
    store.save();
    emitPrivateUserEvent(io, user.id, "user:updated", { user: sanitizeUser(user) });

    res.json({
      verified: true,
      bonusCredited,
      welcomeOfferType: isFirst20Account ? "FIRST20_COUPON" : "COINS_10",
      assignedCouponCode: isFirst20Account ? user.assignedCouponCode || FIRST20_COUPON_CODE : null,
      message: isFirst20Account
        ? `Email verified! Aapka ${user.assignedCouponCode || FIRST20_COUPON_CODE} coupon active hai — \u20B999+ ke order par FREE Delivery!`
        : bonusCredited > 0
          ? "Email verified! +10 Chuskify Wallet Coins credited. Ab aap login kar sakte hain."
          : "Email verified! Ab aap login kar sakte hain.",
      user: sanitizeUser(user)
    });
  });

  app.post("/api/auth/login", (req, res) => {
    const { identifier, password } = req.body || {};
    const rawId = String(identifier || "").trim().toLowerCase();
    if (!rawId || !password) {
      res.status(400).json({ error: "Email, username, or @chuskify.live ID and password are required." });
      return;
    }
    const clientIp = req.clientIp || req.ip || "unknown";
    const lockout = checkLoginLockout(rawId, clientIp);
    if (lockout.locked) {
      res.setHeader("Retry-After", String(lockout.retryAfterSeconds));
      res.status(429).json({
        error: `Too many failed sign-in attempts. Please wait ${Math.ceil(lockout.retryAfterSeconds / 60)} minute(s) and try again.`,
        retryAfterSeconds: lockout.retryAfterSeconds
      });
      return;
    }
    const user = findUserForEmailOtp(rawId);
    if (!user || !verifyPassword(String(password), user.passwordHash, user.salt)) {
      const failState = recordFailedLogin(rawId, clientIp);
      recordAudit(
        user ? { id: user.id, fullName: user.fullName, role: user.role } : { id: null, fullName: "Unknown", role: "anonymous" },
        failState.locked ? "LOGIN_LOCKOUT" : "ADMIN_LOGIN_FAILED",
        rawId.slice(0, 60),
        failState.locked ? "Repeated failed sign-in attempts triggered 15m lockout" : "Invalid credentials provided during sign-in",
        { category: "SECURITY", resourceType: "auth", result: "FAILED", severity: failState.locked ? "CRITICAL" : "WARNING" }
      );
      if (failState.locked) {
        res.setHeader("Retry-After", "900");
        res.status(429).json({
          error: "Too many failed sign-in attempts. Account login temporarily locked for 15 minutes.",
          retryAfterSeconds: 900
        });
        return;
      }
      res.status(401).json({ error: "Invalid credentials. Check your email/ID and password." });
      return;
    }
    clearFailedLogins(rawId, clientIp);
    if (user.isBlocked) {
      recordAudit(user, "LOGIN_BLOCKED_ACCOUNT", user.id, "Blocked account attempted to sign in", {
        category: "SECURITY",
        resourceType: "auth",
        result: "DENIED",
        severity: "WARNING"
      });
      res.status(403).json({ error: "This account has been blocked by the Admin team." });
      return;
    }
    // Block unverified accounts ONLY when emailVerified is explicitly false (legacy users remain verified!)
    if (user.emailVerified === false) {
      const targetEmail = getUserOtpTargetEmail(user);
      res.status(403).json({
        error: "Please verify your email OTP before signing in.",
        requiresEmailVerification: true,
        email: targetEmail,
        maskedEmail: maskEmail(targetEmail)
      });
      return;
    }
    if (!user.loyaltyCardNumber) {
      const existingCardNumbers = new Set(
        store.db.users.map((u) => u.loyaltyCardNumber).filter(Boolean)
      );
      user.loyaltyCardNumber = generateUniqueLoyaltyCardNumber(
        existingCardNumbers,
        `${user.id}|${user.username}|${user.email}`
      );
    }
    if (!user.loyaltyCardExpiry) {
      user.loyaltyCardExpiry = deriveCardExpiry(user.createdAt);
    }
    const token = issuePersistentSession(user.id, {
      userAgent: req.headers["user-agent"],
      ip: clientIp
    });
    setSessionCookie(res, token);
    recordActivity(io, user, "auth", "USER_LOGIN", `${user.email} signed in`);
    if (isAdminRole(user.role)) {
      recordAudit(user, "ADMIN_LOGIN", user.id, `Admin session created (${user.role})`, {
        category: "SECURITY",
        resourceType: "auth",
        result: "SUCCESS",
        severity: "INFO"
      });
    }
    store.save();
    res.json({ user: sanitizeUser(user), token });
  });
  app.post("/api/auth/logout", (req, res) => {
    const token = extractToken(req);
    const actingUser = req.authUser || null;
    if (token && Array.isArray(store.db.sessions)) {
      const digest = hashSessionToken(token);
      store.db.sessions = store.db.sessions.filter((s) => s.tokenHash !== digest);
      if (actingUser && isAdminRole(actingUser.role)) {
        recordAudit(actingUser, "ADMIN_LOGOUT", actingUser.id, `Admin session signed out (${actingUser.role})`, {
          category: "SECURITY",
          resourceType: "auth",
          result: "SUCCESS",
          severity: "INFO"
        });
      }
      store.save();
    }
    clearSessionCookie(res);
    res.json({ ok: true });
  });
  app.post("/api/auth/reset-password", resetPasswordLimiter, (req, res) => {
    applyPrivateNoStore(res);
    const { identifier, phone, newPassword } = req.body || {};
    const rawId = String(identifier || "").trim().toLowerCase();
    const cleanPhone = normalizePhoneKey(phone);
    const clientIp = req.clientIp || req.ip || "unknown";
    const lockout = checkLoginLockout(`reset:${rawId}`, clientIp);
    if (lockout.locked) {
      res.setHeader("Retry-After", String(lockout.retryAfterSeconds));
      res.status(429).json({
        error: "Too many password reset attempts. Please try again later.",
        retryAfterSeconds: lockout.retryAfterSeconds
      });
      return;
    }
    if (!rawId || cleanPhone.length < 10 || !newPassword || String(newPassword).length < 6) {
      res.status(400).json({ error: "Provide your email/@chuskify.live ID, registered phone, and a 6+ char password (12+ chars recommended)." });
      return;
    }
    const user = findUserForEmailOtp(rawId);
    if (!user || normalizePhoneKey(user.phone) !== cleanPhone) {
      recordFailedLogin(`reset:${rawId}`, clientIp);
      recordSecurityEvent(store, {
        type: "PASSWORD_RESET_FAILED",
        severity: "warning",
        ip: clientIp,
        path: req.originalUrl,
        method: req.method,
        details: "Mismatched credentials during password reset"
      });
      // Safe generic error prevents account enumeration
      res.status(401).json({ error: "Unable to verify those account details. Please check your ID and phone number." });
      return;
    }
    clearFailedLogins(`reset:${rawId}`, clientIp);
    const creds = hashPassword(String(newPassword));
    user.passwordHash = creds.passwordHash;
    user.salt = creds.salt;
    user.passwordChangedAt = new Date().toISOString();
    // Revoke all active sessions after password reset
    let revokedSessions = 0;
    if (Array.isArray(store.db.sessions)) {
      const before = store.db.sessions.length;
      store.db.sessions = store.db.sessions.filter((s) => s.userId !== user.id);
      revokedSessions = before - store.db.sessions.length;
    }
    clearSessionCookie(res);
    recordActivity(io, user, "auth", "PASSWORD_RESET", `Password reset (${revokedSessions} old session(s) revoked)`);
    store.save();
    res.json({
      ok: true,
      revokedSessions,
      message: "Password updated cleanly and previous sessions signed out. You may now sign in."
    });
  });

  // One-click signed marketing email unsubscribe (preserves transactional OTP/order emails)
  const handleEmailUnsubscribe = (req, res) => {
    const token = String(req.query?.token || req.body?.token || "").trim();
    const verified = verifyEmailUnsubscribeToken(token);
    if (!verified.valid) {
      res.status(400).json({ error: "Invalid or expired unsubscribe link.", reason: verified.reason });
      return;
    }
    const user = (store.db.users || []).find(
      (u) =>
        (verified.userId && u.id === verified.userId) ||
        (verified.email && String(u.contactEmail || u.email || "").trim().toLowerCase() === verified.email)
    );
    if (user) {
      user.marketingOptOut = true;
      user.marketingOptOutAt = new Date().toISOString();
      store.save();
    }
    res.json({
      ok: true,
      marketingOptOut: true,
      message: "You are unsubscribed from promotional emails. Order updates and OTP verification emails will still arrive."
    });
  };
  app.get("/api/email/unsubscribe", handleEmailUnsubscribe);
  app.post("/api/email/unsubscribe", handleEmailUnsubscribe);
  app.get("/api/email/unsubscribe-link", requireAuth, (req, res) => {
    const email = String(req.authUser.contactEmail || req.authUser.email || "").trim().toLowerCase();
    const token = createEmailUnsubscribeToken({ userId: req.authUser.id, email });
    res.json({
      token,
      unsubscribePath: `/api/email/unsubscribe?token=${encodeURIComponent(token)}`,
      marketingOptOut: Boolean(req.authUser.marketingOptOut)
    });
  });
  app.patch("/api/users/me", requireAuth, (req, res) => {
    const user = req.authUser;
    const allowedFields = [
      "fullName",
      "bio",
      "location",
      "education",
      "professionalBackground",
      "experience",
      "preferredLanguage",
      "country",
      "contactEmail"
    ];
    for (const field of allowedFields) {
      if (typeof req.body?.[field] === "string") {
        user[field] = req.body[field].trim();
      }
    }
    if (Array.isArray(req.body?.skills)) {
      user.skills = req.body.skills.map((s) => String(s).trim()).filter(Boolean);
    }
    if (Array.isArray(req.body?.interests)) {
      user.interests = req.body.interests.map((s) => String(s).trim()).filter(Boolean);
    }
    if (Array.isArray(req.body?.portfolioLinks)) {
      user.portfolioLinks = req.body.portfolioLinks.map((s) => String(s).trim()).filter(Boolean);
    }
    if (Array.isArray(req.body?.languages)) {
      user.languages = req.body.languages.map((s) => String(s).trim()).filter(Boolean);
    }
    store.save();
    res.json({ user: sanitizeUser(user) });
  });
  // Customer-only password change (rotates current session & revokes all other devices)
  app.post("/api/users/me/change-password", requireAuth, (req, res) => {
    const user = req.authUser;
    const { currentPassword, newPassword } = req.body || {};
    if (!currentPassword || !newPassword || String(newPassword).length < 6) {
      res.status(400).json({ error: "Current password and a 6+ character new password are required." });
      return;
    }
    if (!verifyPassword(String(currentPassword), user.passwordHash, user.salt)) {
      recordSecurityEvent(store, {
        type: "PASSWORD_CHANGE_FAILED",
        severity: "warning",
        actorId: user.id,
        actorRole: user.role,
        ip: req.clientIp || req.ip,
        path: req.originalUrl,
        method: req.method,
        details: "Wrong current password supplied"
      });
      res.status(401).json({ error: "Current password is incorrect." });
      return;
    }
    const creds = hashPassword(String(newPassword));
    user.passwordHash = creds.passwordHash;
    user.salt = creds.salt;
    user.passwordChangedAt = new Date().toISOString();
    const oldCount = Array.isArray(store.db.sessions) ? store.db.sessions.length : 0;
    store.db.sessions = (store.db.sessions || []).filter((s) => s.userId !== user.id);
    const revokedSessions = oldCount - store.db.sessions.length;
    const newToken = issuePersistentSession(user.id, {
      userAgent: req.headers["user-agent"],
      ip: req.clientIp || req.ip
    });
    setSessionCookie(res, newToken);
    recordAudit(user, "PASSWORD_CHANGED", user.id, `Password changed (${revokedSessions} old sessions revoked)`);
    recordActivity(io, user, "auth", "PASSWORD_CHANGED", `${user.email} updated password`);
    store.save();
    res.json({ ok: true, token: newToken, revokedSessions, user: sanitizeUser(user) });
  });

  // Strict per-user saved delivery addresses
  app.get("/api/users/me/addresses", requireAuth, (req, res) => {
    const addresses = Array.isArray(req.authUser.savedAddresses) ? req.authUser.savedAddresses : [];
    res.json({ addresses });
  });
  app.post("/api/users/me/addresses", requireAuth, (req, res) => {
    const { label = "Home", area, address, landmark = "" } = req.body || {};
    if (!area || !address || String(address).trim().length < 6) {
      res.status(400).json({ error: "Area and full delivery address are required." });
      return;
    }
    if (!Array.isArray(req.authUser.savedAddresses)) req.authUser.savedAddresses = [];
    if (req.authUser.savedAddresses.length >= 10) {
      res.status(400).json({ error: "Maximum 10 saved addresses allowed." });
      return;
    }
    const entry = {
      id: `addr_${crypto.randomUUID().slice(0, 8)}`,
      label: String(label).trim().slice(0, 32) || "Home",
      area: String(area).trim().slice(0, 80),
      address: String(address).trim().slice(0, 300),
      landmark: String(landmark).trim().slice(0, 120),
      createdAt: new Date().toISOString()
    };
    req.authUser.savedAddresses.unshift(entry);
    store.save({ collections: ["users"] });
    res.status(201).json({ address: entry, addresses: req.authUser.savedAddresses });
  });
  app.delete("/api/users/me/addresses/:id", requireAuth, (req, res) => {
    const targetId = String(req.params.id || "");
    const existing = Array.isArray(req.authUser.savedAddresses) ? req.authUser.savedAddresses : [];
    const next = existing.filter((a) => a.id !== targetId);
    if (next.length === existing.length) {
      res.status(404).json({ error: "Address not found." });
      return;
    }
    req.authUser.savedAddresses = next;
    store.save({ collections: ["users"] });
    res.json({ ok: true, addresses: next });
  });

  // Strict per-user personal data export (GDPR/privacy compliance)
  app.get("/api/users/me/export", requireAuth, (req, res) => {
    const me = req.authUser;
    const exportPayload = {
      exportedAt: new Date().toISOString(),
      profile: sanitizeUser(me),
      savedAddresses: Array.isArray(me.savedAddresses) ? me.savedAddresses : [],
      orders: store.db.orders.filter((o) => isOrderOwner(o, me)).map(sanitizeOrderForCustomer),
      walletHistory: Array.isArray(me.walletHistory) ? me.walletHistory : [],
      referrals: store.db.referrals.filter((r) => r.referrerUserId === me.id),
      notifications: (store.db.notifications || []).filter((n) => n.userId === me.id),
      supportTickets: store.db.supportTickets.filter((t) => isTicketOwner(t, me, "")),
      activeSessions: (store.db.sessions || [])
        .filter((s) => s.userId === me.id && Number(s.expiresAt) > Date.now())
        .map((s) => ({
          id: s.id,
          deviceLabel: s.deviceLabel,
          ipPrefix: s.ipPrefix,
          createdAt: s.createdAt,
          lastSeenAt: s.lastSeenAt
        }))
    };
    recordAudit(me, "PERSONAL_DATA_EXPORTED", me.id, "Customer exported own personal data");
    res.setHeader("Content-Disposition", `attachment; filename="chuskify-my-data-${me.username || "account"}.json"`);
    res.json(exportPayload);
  });

  // Customer self-service account deactivation & full session revocation
  app.post("/api/users/me/deactivate", requireAuth, (req, res) => {
    const me = req.authUser;
    const { password, reason = "User requested account deactivation" } = req.body || {};
    if (!password || !verifyPassword(String(password), me.passwordHash, me.salt)) {
      res.status(401).json({ error: "Please confirm your current password to deactivate your account." });
      return;
    }
    me.isDeactivated = true;
    me.deactivatedAt = new Date().toISOString();
    me.deactivationReason = String(reason).trim().slice(0, 200);
    store.db.sessions = (store.db.sessions || []).filter((s) => s.userId !== me.id);
    clearSessionCookie(res);
    recordAudit(me, "ACCOUNT_DEACTIVATED", me.id, me.deactivationReason);
    recordActivity(io, me, "auth", "ACCOUNT_DEACTIVATED", "Customer deactivated their own account");
    store.save();
    res.json({ ok: true, message: "Your account has been deactivated and all active sessions signed out." });
  });

  // Field-level sanitized public member directory (NO phone, email, wallet, addresses, loyalty card, or penalties)
  app.get("/api/users", (req, res) => {
    const blocked = new Set(req.authUser?.blockedIds || []);
    const list = store.db.users
      .filter((u) => !blocked.has(u.id) && !u.isDeactivated)
      .map((u) => toPublicCommunityUser(u))
      .filter(Boolean);
    res.json({ users: list });
  });
  app.post("/api/users/:id/follow", requireAuth, (req, res) => {
    const me = req.authUser;
    const targetId = req.params.id;
    if (targetId === me.id) {
      res.status(400).json({ error: "Cannot follow yourself." });
      return;
    }
    const idx = me.followingIds.indexOf(targetId);
    if (idx === -1) {
      me.followingIds.push(targetId);
      createNotification(targetId, "New follower", `${me.fullName} started following you.`, "/community?tab=people");
    } else {
      me.followingIds.splice(idx, 1);
    }
    store.save();
    res.json({ user: sanitizeUser(me) });
  });
  app.post("/api/users/:id/connect", requireAuth, (req, res) => {
    const me = req.authUser;
    const target = store.db.users.find((u) => u.id === req.params.id);
    if (!target || target.id === me.id) {
      res.status(404).json({ error: "Member not found." });
      return;
    }
    if (!me.connectedIds.includes(target.id)) me.connectedIds.push(target.id);
    if (!target.connectedIds.includes(me.id)) target.connectedIds.push(me.id);
    createNotification(target.id, "Connection established", `${me.fullName} connected with you on Chuskify.`, "/community?tab=people");
    store.save();
    res.json({ user: sanitizeUser(me) });
  });
  app.post("/api/users/:id/block", requireAuth, (req, res) => {
    const me = req.authUser;
    if (req.params.id === me.id) return void res.status(400).json({ error: "Cannot block yourself." });
    if (!me.blockedIds.includes(req.params.id)) me.blockedIds.push(req.params.id);
    const target = store.db.users.find((u) => u.id === req.params.id);
    recordActivity(io, me, "charcha", "USER_BLOCKED_MEMBER", `Blocked ${target?.username || req.params.id}`);
    store.save();
    emitPrivateUserEvent(io, me.id, "user:updated", { user: sanitizeUser(me) });
    res.json({ user: sanitizeUser(me) });
  });
  app.post("/api/users/:id/unblock", requireAuth, (req, res) => {
    const me = req.authUser;
    me.blockedIds = me.blockedIds.filter((id) => id !== req.params.id);
    store.save();
    emitPrivateUserEvent(io, me.id, "user:updated", { user: sanitizeUser(me) });
    res.json({ user: sanitizeUser(me) });
  });
  app.get("/api/menu", (req, res) => {
    const baseUrl = getMediaBaseUrl(req);
    const category = typeof req.query.category === "string" ? req.query.category.trim().toLowerCase() : "";
    const q = typeof req.query.q === "string" ? req.query.q.trim().toLowerCase() : "";
    const sort = typeof req.query.sort === "string" ? req.query.sort.trim().toLowerCase() : "";
    let items = store.db.menuItems.map((m) => toClientMenuItem(m, baseUrl));
    if (category && category !== "all") {
      items = items.filter((m) => String(m.category || "").toLowerCase() === category);
    }
    if (q) {
      items = items.filter((m) =>
        `${m.name || ""} ${m.description || ""} ${m.category || ""} ${(m.tags || []).join(" ")}`
          .toLowerCase()
          .includes(q)
      );
    }
    if (sort === "low") {
      items = [...items].sort((a, b) => (Number(a.price) || 0) - (Number(b.price) || 0));
    } else if (sort === "high") {
      items = [...items].sort((a, b) => (Number(b.price) || 0) - (Number(a.price) || 0));
    }
    const payload = {
      menuItems: items,
      total: items.length,
      mlSizes: ["100ml", "250ml", "500ml"],
      updatedAt: store.db.storeSettings?.updatedAt || null
    };
    const body = JSON.stringify(payload);
    const etag = `"${crypto.createHash("sha1").update(body).digest("hex")}"`;
    res.setHeader("ETag", etag);
    res.setHeader("Cache-Control", "public, max-age=15, stale-while-revalidate=60");
    res.setHeader("X-Served-By", INSTANCE_ID);
    if (req.headers["if-none-match"] === etag) {
      res.status(304).end();
      return;
    }
    res.type("application/json").send(body);
  });
  app.get("/api/bootstrap", (req, res) => {
    const viewerId = req.authUser?.id;
    const viewerPhone = req.authUser?.phone;
    const baseUrl = getMediaBaseUrl(req);
    res.setHeader("Cache-Control", "no-store");
    const viewerEmail = req.authUser?.contactEmail || req.authUser?.email || "";
    const viewerFirst20Claim = viewerId ? getFirst20Claim(viewerId, viewerPhone, viewerEmail) : null;
    res.json({
      storeSettings: {
        ...store.db.storeSettings,
        first20Promo: getFirst20Summary()
      },
      first20Promo: getFirst20Summary(),
      festivalTheme: store.db.festivalTheme,
      festivalPresets: Object.values(FESTIVAL_PRESETS),
      heroSlides: store.db.heroSlides
        .filter((s) => s.active)
        .sort((a, b) => a.sortOrder - b.sortOrder)
        .map((s) => toClientSlide(s, baseUrl)),
      musicLibrary: store.db.musicLibrary.map((t) => toClientTrack(t, baseUrl)),
      menuItems: store.db.menuItems.map((m) => toClientMenuItem(m, baseUrl)),
      stories: store.db.stories.filter(isStoryVisibleOnFeed).map((st) => toClientStory(st, baseUrl)),
      banners: store.db.banners.filter((b) => b.active),
      publicCoupons: store.db.coupons
        .filter((c) => {
          if (!c.active) return false;
          if (viewerId && hasUserRedeemedCoupon(c, viewerId, viewerPhone, viewerEmail)) return false;
          if (c.assignedOnly || c.isFirst20Promo) {
            return Boolean(viewerFirst20Claim && !viewerFirst20Claim.redeemedAt);
          }
          return true;
        })
        .map(({ id, code, title, type, value, minSubtotal, maxDiscount, freeDelivery, isFirst20Promo, applicableSkus, termsAndConditions, oneTimePerUser }) => ({
          id,
          code,
          title,
          type,
          value,
          minSubtotal,
          maxDiscount,
          freeDelivery: Boolean(freeDelivery),
          isFirst20Promo: Boolean(isFirst20Promo),
          applicableSkus,
          termsAndConditions,
          oneTimePerUser: true
        })),
      professionalFields: PROFESSIONAL_FIELDS,
      userStats: getLiveUserStats()
    });
  });
  app.post("/api/coupons/validate", couponCheckLimiter, (req, res) => {
    const { code, items = [], subtotal = 0, phone, usingWalletCoins = false } = req.body || {};
    if (Boolean(usingWalletCoins)) {
      res.status(400).json({ error: "Wallet coins and coupon codes cannot be used together. Uncheck Wallet Coins to apply a coupon." });
      return;
    }
    const coupon = resolveCouponByCode(code);
    if (!coupon) {
      res.status(404).json({ error: "Invalid coupon code." });
      return;
    }
    const checkEmail = req.authUser?.contactEmail || req.authUser?.email || "";
    const result = computeCouponDiscount(
      coupon,
      items,
      Number(subtotal),
      req.authUser?.id,
      phone || req.authUser?.phone,
      checkEmail
    );
    if (!result.valid) {
      res.status(400).json({ error: result.reason });
      return;
    }
    res.json({
      coupon: {
        code: coupon.code,
        title: coupon.title,
        type: coupon.type,
        minSubtotal: coupon.minSubtotal,
        freeDelivery: Boolean(result.freeDelivery),
        termsAndConditions: coupon.termsAndConditions,
        oneTimePerUser: coupon.oneTimePerUser
      },
      discountAmount: result.discount,
      cashbackCoins: result.cashbackCoins,
      freeDelivery: Boolean(result.freeDelivery)
    });
  });
  app.get("/api/referrals/me", requireAuth, (req, res) => {
    const me = req.authUser;
    const myReferrals = store.db.referrals.filter((r) => r.referrerUserId === me.id);
    res.json({
      referralCode: me.referralCode,
      freeChaiCredits: me.freeChaiCredits,
      walletDiscount: me.walletDiscount,
      walletCoins: me.walletCoins,
      walletUpiId: me.walletUpiId,
      walletHistory: me.walletHistory || [],
      referrals: myReferrals
    });
  });
  app.get("/api/orders/mine", requireAuth, sensitiveSearchLimiter, (req, res) => {
    const me = req.authUser;
    // Never trust userId or phone query params sent by frontend — always scope strictly by authenticated session!
    if ((req.query.userId && req.query.userId !== me.id) || (req.query.phone && normalizePhoneKey(req.query.phone) !== normalizePhoneKey(me.phone))) {
      recordSecurityEvent(store, {
        type: "ORDER_PARAM_TAMPERING",
        severity: "warning",
        actorId: me.id,
        actorRole: me.role,
        ip: req.clientIp || req.ip,
        path: req.originalUrl,
        method: req.method,
        details: "Ignored foreign userId/phone parameter on /api/orders/mine"
      });
    }
    const orderNumberQuery = String(req.query.orderNumber || "").trim().toUpperCase();
    let userOrders = store.db.orders
      .filter((o) => isOrderOwner(o, me))
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
    if (orderNumberQuery) {
      userOrders = userOrders.filter((o) => String(o.orderNumber || "").toUpperCase().includes(orderNumberQuery));
    }
    res.json({ orders: userOrders.map((o) => sanitizeOrderForCustomer(enrichOrderWithPartner(o))) });
  });

  // Strict single-order & invoice endpoints with object-level ownership enforcement (prevents IDOR)
  app.get("/api/orders/:id", requireAuth, (req, res) => {
    if (!isSafePlainId(req.params.id)) {
      res.status(400).json({ error: "Invalid order ID." });
      return;
    }
    const order = store.db.orders.find((o) => o.id === req.params.id || o.orderNumber === req.params.id);
    if (!order) {
      res.status(404).json({ error: "Order not found." });
      return;
    }
    const canReadAsStaff = isAdminRole(req.authUser.role) && hasPermission(req.authUser.role, "orders:read");
    if (!isOrderOwner(order, req.authUser) && !canReadAsStaff) {
      recordSecurityEvent(store, {
        type: "IDOR_ORDER_BLOCKED",
        severity: "high",
        actorId: req.authUser.id,
        actorRole: req.authUser.role,
        ip: req.clientIp || req.ip,
        path: req.originalUrl,
        method: req.method,
        details: `Blocked access to order ${order.id}`
      });
      res.status(403).json({ error: "Forbidden: You can only view your own orders." });
      return;
    }
    res.json({
      order: canReadAsStaff
        ? sanitizeOrderForSearch(enrichOrderWithPartner(order), req.authUser.role)
        : sanitizeOrderForCustomer(enrichOrderWithPartner(order))
    });
  });

  app.get("/api/orders/:id/invoice", requireAuth, (req, res) => {
    if (!isSafePlainId(req.params.id)) {
      res.status(400).json({ error: "Invalid order ID." });
      return;
    }
    const order = store.db.orders.find((o) => o.id === req.params.id || o.orderNumber === req.params.id);
    if (!order) {
      res.status(404).json({ error: "Invoice not found." });
      return;
    }
    const canReadAsStaff = isAdminRole(req.authUser.role) && hasPermission(req.authUser.role, "orders:read");
    if (!isOrderOwner(order, req.authUser) && !canReadAsStaff) {
      recordSecurityEvent(store, {
        type: "IDOR_INVOICE_BLOCKED",
        severity: "high",
        actorId: req.authUser.id,
        actorRole: req.authUser.role,
        ip: req.clientIp || req.ip,
        path: req.originalUrl,
        method: req.method,
        details: `Blocked invoice download for order ${order.id}`
      });
      res.status(403).json({ error: "Forbidden: You can only access your own invoices." });
      return;
    }
    res.json({
      invoice: {
        invoiceNumber: `INV-${order.orderNumber}`,
        orderNumber: order.orderNumber,
        issuedAt: order.createdAt,
        customerName: order.customerName,
        area: order.area,
        address: order.address,
        items: order.items,
        subtotal: order.subtotal,
        discountAmount: order.discountAmount || 0,
        deliveryFee: order.deliveryFee || 0,
        tipAmount: order.tipAmount || 0,
        totalAmount: order.totalAmount,
        paymentMethod: order.paymentMethod,
        paymentStatus: order.paymentStatus,
        status: order.status
      }
    });
  });
  app.post("/api/orders", requireAuth, (req, res) => {
    const idempotencyKey = String(req.headers["idempotency-key"] || req.body?.idempotencyKey || "").trim();
    if (idempotencyKey) {
      const cached = getIdempotentOrderResponse(req.authUser.id, idempotencyKey);
      if (cached) {
        res.setHeader("X-Idempotent-Replay", "true");
        res.status(200).json(cached);
        return;
      }
    }
    const orderQuota = checkCustomerQuota("order_create", req.authUser.id);
    if (!orderQuota.ok) {
      res.setHeader("Retry-After", String(orderQuota.retryAfterSeconds));
      res.status(429).json({ error: `Order limit reached (${orderQuota.limitLabel}). Please try again later.` });
      return;
    }
    const {
      customerName,
      customerPhone,
      area,
      address,
      landmark = "",
      items = [],
      couponCode,
      tipAmount = 0,
      paymentMethod = "UPI",
      utrNumber = "",
      scheduledSlot = "",
      applyWalletCoins = false,
      applyWalletCredit = false
    } = req.body || {};
    if (!customerName || String(customerName).trim().length < 2) {
      res.status(400).json({ error: "Customer name is required." });
      return;
    }
    const cleanPhone = String(customerPhone || "").replace(/\D/g, "");
    if (cleanPhone.length < 10) {
      res.status(400).json({ error: "Valid 10-digit phone number is required." });
      return;
    }
    if (!area || !address || String(address).trim().length < 6) {
      res.status(400).json({ error: "Full Indore delivery address and area are required." });
      return;
    }
    if (!Array.isArray(items) || items.length === 0) {
      res.status(400).json({ error: "Cart is empty." });
      return;
    }
    if ((!store.db.storeSettings.isKitchenOpen || store.db.storeSettings.isPaused) && !scheduledSlot) {
      res.status(400).json({ error: "Kitchen is paused/closed. Please select a scheduled delivery slot." });
      return;
    }
    const linkedUser = req.authUser || store.db.users.find((u) => u.phone.replace(/\D/g, "") === cleanPhone);
    if (linkedUser?.isBlocked) {
      res.status(403).json({ error: "Your account is blocked by Admin." });
      return;
    }
    if (paymentMethod === "COD" && linkedUser?.codBlocked) {
      res.status(403).json({
        error: "COD is disabled due to 2 COD cancellations. Complete 2 Prepaid (UPI) orders to re-enable COD."
      });
      return;
    }
    if (paymentMethod === "UPI" && String(utrNumber).trim().length < 6) {
      res.status(400).json({ error: "Enter your 12-digit UPI UTR / Reference number or switch to Pay Later (COD)." });
      return;
    }
    const builtItems = [];
    for (const raw of items) {
      const menuItem = store.db.menuItems.find((m) => m.id === raw.menuItemId);
      if (!menuItem || !menuItem.isAvailable) {
        res.status(400).json({ error: `Item ${raw.name || raw.menuItemId} is currently unavailable.` });
        return;
      }
      const parsedQty = Number(raw.qty);
      const qty = Number.isFinite(parsedQty) ? Math.max(1, Math.min(25, Math.round(parsedQty))) : 1;
      const variantObj = menuItem.variants.find((v) => v.name === raw.variantName);
      const addonList = Array.isArray(raw.addonNames) ? raw.addonNames : [];
      const addonPrice = addonList.reduce((acc, aName) => {
        const found = menuItem.addons.find((a) => a.name === aName);
        return acc + (found ? found.price : 0);
      }, 0);
      const mlInfo = getMlPriceDelta(menuItem, raw.mlSize);
      const unitPrice =
        menuItem.price +
        mlInfo.priceDelta +
        (variantObj ? variantObj.priceDelta : 0) +
        addonPrice;
      builtItems.push({
        menuItemId: menuItem.id,
        sku: menuItem.sku,
        name: menuItem.name,
        mlSize: mlInfo.mlSize || void 0,
        variantName: variantObj?.name,
        addonNames: addonList,
        qty,
        unitPrice,
        lineTotal: unitPrice * qty,
        notes: raw.notes ? String(raw.notes).slice(0, 120) : void 0
      });
    }
    const subtotal = builtItems.reduce((acc, i) => acc + i.lineTotal, 0);
    const linkedEmail = linkedUser?.contactEmail || linkedUser?.email || "";
    const linkedPhone10 = normalizePromoPhone(cleanPhone || linkedUser?.phone);
    const userFirst20Claim = getFirst20Claim(linkedUser?.id, linkedPhone10, linkedEmail);
    const hasActiveFirst20 = Boolean(userFirst20Claim && !userFirst20Claim.redeemedAt);
    const first20MinOrder = Number(getFirst20Promo().minOrderSubtotal || 99);
    const explicitFirst20 = Boolean(couponCode && typeof couponCode === "string" && isFirst20Code(couponCode));
    const effectiveMinSubtotal =
      explicitFirst20 || (hasActiveFirst20 && !couponCode)
        ? first20MinOrder
        : store.db.storeSettings.minOrderSubtotal;
    if (subtotal < effectiveMinSubtotal) {
      res.status(400).json({
        error:
          effectiveMinSubtotal === first20MinOrder && hasActiveFirst20
            ? `FIRST20 offer ke liye minimum order \u20B9${first20MinOrder} hona zaroori hai (\u20B9${first20MinOrder} se kam order allowed nahi).`
            : `Minimum order subtotal is \u20B9${effectiveMinSubtotal}.`
      });
      return;
    }
    let couponDiscount = 0;
    let walletCoinsUsed = 0;
    let walletPenaltyApplied = 0;
    let cashbackEarned = 0;
    let freeDeliveryByCoupon = false;
    let appliedCode;
    let appliedCouponObj = null;
    const wantsWalletCoins = Boolean(applyWalletCoins || applyWalletCredit);
    if (Array.isArray(couponCode) || (typeof couponCode === "string" && couponCode.includes(","))) {
      res.status(400).json({ error: "Only 1 coupon code can be applied per order." });
      return;
    }
    if (couponCode && String(couponCode).trim().length > 0 && wantsWalletCoins && req.authUser && req.authUser.walletCoins > 0) {
      res.status(400).json({ error: "Wallet coins and coupon codes cannot be combined on the same order." });
      return;
    }
    const effectiveCouponInput =
      couponCode && String(couponCode).trim()
        ? String(couponCode).trim()
        : hasActiveFirst20 && !wantsWalletCoins
          ? userFirst20Claim.couponCode || FIRST20_COUPON_CODE
          : "";
    if (effectiveCouponInput) {
      const coupon = resolveCouponByCode(effectiveCouponInput);
      if (!coupon) {
        res.status(404).json({ error: "Invalid coupon code." });
        return;
      }
      const check = computeCouponDiscount(coupon, builtItems, subtotal, linkedUser?.id, linkedPhone10, linkedEmail);
      if (!check.valid) {
        res.status(400).json({ error: check.reason || "Coupon cannot be applied." });
        return;
      }
      couponDiscount = check.discount;
      cashbackEarned = check.cashbackCoins;
      freeDeliveryByCoupon = Boolean(check.freeDelivery);
      appliedCode = coupon.code;
      appliedCouponObj = coupon;
      if (!Array.isArray(coupon.usedByUserIds)) coupon.usedByUserIds = [];
      if (linkedUser && !coupon.usedByUserIds.includes(linkedUser.id)) {
        coupon.usedByUserIds.push(linkedUser.id);
      }
      if (!Array.isArray(coupon.usedByPhones)) coupon.usedByPhones = [];
      if (linkedPhone10.length >= 10 && !coupon.usedByPhones.some((p) => normalizePromoPhone(p) === linkedPhone10)) {
        coupon.usedByPhones.push(linkedPhone10);
      }
      if (!Array.isArray(coupon.usedByEmails)) coupon.usedByEmails = [];
      if (linkedEmail && !coupon.usedByEmails.some((e) => normalizePromoEmail(e) === normalizePromoEmail(linkedEmail))) {
        coupon.usedByEmails.push(normalizePromoEmail(linkedEmail));
      }
    }
    if (linkedUser && (linkedUser.walletCoins || 0) < 0) {
      walletPenaltyApplied = Math.abs(linkedUser.walletCoins);
      creditWallet(linkedUser, walletPenaltyApplied, "Pending Penalty Balance Settled on New Order", io, true);
    }
    if (wantsWalletCoins && req.authUser && req.authUser.walletCoins > 0) {
      const redeemable = Math.min(50, req.authUser.walletCoins, Math.max(0, subtotal - couponDiscount));
      if (redeemable > 0) {
        walletCoinsUsed = redeemable;
        creditWallet(req.authUser, -redeemable, `Redeemed on Order Checkout (Max 50 Cap)`, io);
      }
    }
    const discountAmount = Math.min(subtotal, couponDiscount + walletCoinsUsed);
    const deliveryFee =
      freeDeliveryByCoupon || subtotal >= store.db.storeSettings.freeDeliveryAbove
        ? 0
        : store.db.storeSettings.deliveryFee;
    const safeTip = Math.max(0, Math.min(500, Number(tipAmount) || 0));
    const totalAmount = Math.max(0, subtotal - discountAmount + walletPenaltyApplied + deliveryFee + safeTip);
    for (const item of builtItems) {
      const menu = store.db.menuItems.find((m) => m.id === item.menuItemId);
      if (menu) menu.stockQty = Math.max(0, menu.stockQty - item.qty);
      const recipe = store.db.recipes.find((r) => r.menuItemId === item.menuItemId);
      if (recipe) {
        for (const rItem of recipe.items) {
          const ing = store.db.ingredients.find((g) => g.id === rItem.ingredientId);
          if (ing) ing.stockQty = Math.max(0, Number((ing.stockQty - rItem.qtyUsed * item.qty).toFixed(2)));
        }
      }
    }
    const orderCount = store.db.orders.length + 2040;
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    const orderId = `ord_${crypto.randomUUID().slice(0, 8)}`;
    if (appliedCouponObj?.isFirst20Promo && userFirst20Claim) {
      userFirst20Claim.redeemedAt = nowIso;
      userFirst20Claim.redeemedOrderId = orderId;
      if (linkedUser) linkedUser.first20CouponUsed = true;
    }
    const order = {
      id: orderId,
      orderNumber: `ITN-${orderCount}`,
      userId: req.authUser?.id || linkedUser?.id,
      customerName: String(customerName).trim(),
      customerEmail: req.authUser?.email || linkedUser?.email || `${cleanPhone}@guest.chaipecharcha.in`,
      customerPhone: cleanPhone,
      area: String(area),
      address: String(address).trim(),
      landmark: landmark ? String(landmark).trim() : void 0,
      items: builtItems,
      subtotal,
      discountAmount,
      couponDiscount,
      walletCoinsUsed,
      walletPenaltyApplied,
      cashbackEarned,
      couponCode: appliedCode,
      freeDeliveryApplied: freeDeliveryByCoupon,
      deliveryFee,
      tipAmount: safeTip,
      totalAmount,
      paymentMethod: paymentMethod === "COD" ? "COD" : "UPI",
      utrNumber: paymentMethod === "UPI" ? String(utrNumber).trim() : void 0,
      paymentStatus: paymentMethod === "COD" ? "COD_Due" : "Pending",
      status: "New",
      deliveryStage: "Unassigned",
      deliveryOtp: generateUniqueDeliveryOtp(),
      deliveryOtpAttempts: 0,
      deliveryOtpVerified: false,
      scheduledSlot: scheduledSlot ? String(scheduledSlot) : void 0,
      etaMins: 25,
      prepExtraMins: 0,
      createdAt: nowIso,
      updatedAt: nowIso,
      statusHistory: [
        {
          status: "New",
          at: nowIso,
          note: scheduledSlot ? `Scheduled for ${scheduledSlot}` : "Immediate night dispatch"
        }
      ]
    };
    if (cashbackEarned > 0 && linkedUser) {
      creditWallet(
        linkedUser,
        cashbackEarned,
        `Cashback Coupon ${appliedCode} on ${order.orderNumber}`,
        io
      );
    }
    if (order.paymentMethod === "UPI" && linkedUser?.codBlocked) {
      linkedUser.prepaidOrdersSinceCodBlock = (linkedUser.prepaidOrdersSinceCodBlock || 0) + 1;
      if (linkedUser.prepaidOrdersSinceCodBlock >= 2) {
        linkedUser.codBlocked = false;
        linkedUser.codCancelCount = 0;
        linkedUser.prepaidOrdersSinceCodBlock = 0;
        createNotification(
          linkedUser.id,
          "COD Re-Enabled!",
          "You completed 2 Prepaid UPI orders. Cash on Delivery (COD) is now active again on your account.",
          "/"
        );
      }
      emitPrivateUserEvent(io, linkedUser.id, "user:updated", { user: sanitizeUser(linkedUser) });
    }
    if (appliedCouponObj) {
      if (!Array.isArray(appliedCouponObj.redemptions)) appliedCouponObj.redemptions = [];
      appliedCouponObj.totalRedemptions = (appliedCouponObj.totalRedemptions || 0) + 1;
      appliedCouponObj.redemptions.unshift({
        id: `crd_${crypto.randomUUID().slice(0, 8)}`,
        couponId: appliedCouponObj.id,
        couponCode: appliedCouponObj.code,
        orderId: order.id,
        orderNumber: order.orderNumber,
        userId: req.authUser.id,
        userName: req.authUser.fullName,
        userEmail: req.authUser.email,
        userPhone: cleanPhone,
        discountAmount: couponDiscount,
        cashbackCoins: cashbackEarned,
        redeemedAt: nowIso
      });
    }
    if (linkedUser) {
      linkedUser.savedArea = String(area);
      linkedUser.savedAddress = String(address).trim();
      linkedUser.savedLandmark = landmark ? String(landmark).trim() : "";
      emitPrivateUserEvent(io, linkedUser.id, "user:updated", { user: sanitizeUser(linkedUser) });
    }
    const incomingRefCode = String(req.body?.ippReferralCode || req.body?.referralCode || "").trim().toUpperCase();
    if (incomingRefCode) {
      const matchedPartner = attributeOrderToInfluencer(order, incomingRefCode, io);
      if (!matchedPartner) {
        const refUser = (store.db.users || []).find(
          (u) => String(u.referralCode || "").trim().toUpperCase() === incomingRefCode
        );
        const orderPhoneClean = String(order.customerPhone || "").replace(/\D/g, "");
        const refPhoneClean = String(refUser?.phone || "").replace(/\D/g, "");
        const isSelf =
          refUser &&
          ((order.userId && refUser.id === order.userId) ||
            (orderPhoneClean && refPhoneClean && orderPhoneClean === refPhoneClean));
        if (refUser && !isSelf) {
          order.referralSourceType = "user";
          order.referrerUserId = refUser.id;
          order.referrerName = refUser.fullName;
          order.referrerEmail = refUser.email;
          order.referrerCode = refUser.referralCode;
          notifyUser(
            {
              userId: refUser.id,
              title: `Referral Order: ${order.orderNumber}`,
              body: `${order.customerName} ne aapke referral code ${refUser.referralCode} se ₹${order.totalAmount} ka order place kiya hai!`,
              category: "rewards",
              eventType: "user_referral_order",
              route: "/",
              relatedEntityId: order.id,
              idempotencyKey: `user_ref_ord:${order.id}`
            },
            io
          );
        }
      }
    }
    // Also fallback to saved signup referral link if order wasn't tagged with an explicit code
    if (!order.referrerCode && order.userId) {
      const signupRec = (store.db.referrals || []).find((r) => r.friendUserId === order.userId);
      if (signupRec && signupRec.referrerUserId && signupRec.referrerUserId !== order.userId) {
        const refUser = (store.db.users || []).find((u) => u.id === signupRec.referrerUserId);
        if (refUser) {
          order.referralSourceType = "user";
          order.referrerUserId = refUser.id;
          order.referrerName = refUser.fullName;
          order.referrerEmail = refUser.email;
          order.referrerCode = signupRec.referrerCode || refUser.referralCode;
        }
      }
    }
    store.db.orders.unshift(order);
    if (linkedUser) {
      notifyUser(
        {
          userId: linkedUser.id,
          title: `Order Placed: ${order.orderNumber}`,
          body: `Aapka order ₹${order.totalAmount} (${order.paymentMethod}) receive ho gaya hai. Kitchen jald hi accept karega!`,
          category: "orders",
          eventType: "order_placed",
          priority: "high",
          route: "/orders",
          relatedEntityId: order.id,
          idempotencyKey: `order_placed:${order.id}`
        },
        io
      );
    }
    notifyAdmins(
      {
        title: `New Order: ${order.orderNumber} (₹${order.totalAmount})`,
        body: `${order.customerName} · ${order.area} · ${order.paymentMethod}`,
        category: "orders",
        eventType: "admin_new_order",
        priority: "urgent",
        route: "/admin",
        relatedEntityId: order.id,
        idempotencyKey: `admin_new_order:${order.id}`
      },
      io
    );
    recordActivity(
      io,
      linkedUser || { fullName: order.customerName, email: order.customerEmail },
      "store",
      "ORDER_PLACED",
      `Placed ${order.orderNumber} (\u20B9${order.totalAmount} \xB7 ${order.paymentMethod})`
    );
    store.save({ collections: appliedCouponObj ? [...ORDER_HOT_COLLECTIONS, "coupons"] : ORDER_HOT_COLLECTIONS });
    emitOrderEvent("order:created", order);
    const responsePayload = { order, user: linkedUser ? sanitizeUser(linkedUser) : void 0 };
    if (idempotencyKey) {
      setIdempotentOrderResponse(req.authUser.id, idempotencyKey, responsePayload);
    }
    res.status(201).json(responsePayload);
  });
  app.post("/api/orders/:id/cancel", requireAuth, (req, res) => {
    const order = store.db.orders.find((o) => o.id === req.params.id);
    if (!order) return void res.status(404).json({ error: "Order not found." });
    const canManageOrder = isAdminRole(req.authUser.role) && hasPermission(req.authUser.role, "orders:manage");
    const isOwner = isOrderOwner(order, req.authUser) || canManageOrder;
    if (!isOwner) {
      recordSecurityEvent(store, {
        type: "IDOR_CANCEL_BLOCKED",
        severity: "high",
        actorId: req.authUser.id,
        actorRole: req.authUser.role,
        ip: req.clientIp || req.ip,
        path: req.originalUrl,
        method: req.method,
        details: `Blocked cancel attempt on order ${order.id}`
      });
      return void res.status(403).json({ error: "Only the placing customer can cancel this order." });
    }
    if (!["New", "Accepted", "Preparing"].includes(order.status) || order.kitchenDispatched) {
      return void res.status(400).json({ error: "Order has already been dispatched and cannot be self-cancelled." });
    }
    const reason = String(req.body?.reason || "Cancelled by customer").trim();
    order.status = "Cancelled";
    order.cancelReason = reason;
    order.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
    if (order.paymentMethod === "UPI" && order.paymentStatus === "Verified") {
      order.refundStatus = "Requested";
      order.refundAmount = order.totalAmount;
    }
    let penaltyApplied = 0;
    let codBlockedNow = false;
    let updatedTargetUser;
    if (order.paymentMethod === "COD") {
      const targetUser = (order.userId ? store.db.users.find((u) => u.id === order.userId) : void 0) || store.db.users.find((u) => u.phone.replace(/\D/g, "") === order.customerPhone.replace(/\D/g, ""));
      if (targetUser) {
        penaltyApplied = Math.max(1, Math.round(order.totalAmount * 0.1));
        targetUser.codCancelCount = (targetUser.codCancelCount || 0) + 1;
        targetUser.penaltyPoints = (targetUser.penaltyPoints || 0) + 1;
        creditWallet(
          targetUser,
          -penaltyApplied,
          `10% COD Cancellation Penalty (${order.orderNumber})`,
          io,
          true
        );
        if (targetUser.codCancelCount >= 2) {
          targetUser.codBlocked = true;
          codBlockedNow = true;
        }
        updatedTargetUser = sanitizeUser(targetUser);
        emitPrivateUserEvent(io, targetUser.id, "user:updated", { user: updatedTargetUser });
      }
    }
    const refundedOnCancel = refundOrderWalletCoins(
      order,
      `Refunded Wallet Coins (Order Cancelled ${order.orderNumber})`,
      io
    );
    if (refundedOnCancel > 0 && !updatedTargetUser) {
      const targetUser = (order.userId ? store.db.users.find((u) => u.id === order.userId) : void 0) || req.authUser;
      if (targetUser) updatedTargetUser = sanitizeUser(targetUser);
    }
    order.statusHistory.push({
      status: "Cancelled",
      at: order.updatedAt,
      note: penaltyApplied > 0 ? `${reason} (10% COD Penalty: -\u20B9${penaltyApplied})` : reason
    });
    recordActivity(
      io,
      req.authUser || { fullName: order.customerName, email: order.customerEmail },
      "store",
      "ORDER_CANCELLED",
      `Cancelled ${order.orderNumber} (${order.paymentMethod})${penaltyApplied ? ` \xB7 Penalty -${penaltyApplied} Coins` : ""}`
    );
    adjustOrderOnReversal(order, `Cancelled: ${reason}`, io);
    reverseOrderFromIpp(order, `Cancelled: ${reason}`, io);
    store.save({ collections: ORDER_HOT_COLLECTIONS });
    emitOrderEvent("order:updated", order, true);
    res.json({ order, penaltyApplied, codBlockedNow, coinsRefunded: refundedOnCancel, user: updatedTargetUser });
  });
  app.post("/api/orders/:id/retry-payment", requireAuth, (req, res) => {
    const order = store.db.orders.find((o) => o.id === req.params.id);
    if (!order) return void res.status(404).json({ error: "Order not found." });
    const canManageOrder = isAdminRole(req.authUser.role) && hasPermission(req.authUser.role, "orders:manage");
    const isOwner = isOrderOwner(order, req.authUser) || canManageOrder;
    if (!isOwner) {
      recordSecurityEvent(store, {
        type: "IDOR_RETRY_PAYMENT_BLOCKED",
        severity: "high",
        actorId: req.authUser.id,
        actorRole: req.authUser.role,
        ip: req.clientIp || req.ip,
        path: req.originalUrl,
        method: req.method,
        details: `Blocked payment retry attempt on order ${order.id}`
      });
      return void res.status(403).json({ error: "Only the placing customer can update payment for this order." });
    }
    if (["Cancelled", "Delivered"].includes(order.status) || order.kitchenDispatched) {
      return void res.status(400).json({ error: `Cannot update payment for a ${order.status} or dispatched order.` });
    }
    if (order.paymentStatus !== "Rejected") {
      return void res.status(400).json({ error: "Payment retry is only available when payment is declined/rejected." });
    }
    const mode = req.body?.mode === "COD" ? "COD" : req.body?.mode === "UPI" ? "UPI" : "";
    if (!mode) {
      return void res.status(400).json({ error: "Select either UPI (Pay Again / New UTR) or COD." });
    }
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    const targetUser = (order.userId ? store.db.users.find((u) => u.id === order.userId) : void 0) || req.authUser;
    if (mode === "COD") {
      if (targetUser?.codBlocked) {
        return void res.status(403).json({
          error: "COD is disabled due to 2 COD cancellations. Please pay again via UPI or enter a valid UTR."
        });
      }
      if (order.coinsRefunded && (order.refundedWalletCoins || 0) > 0) {
        const coinsBack = order.refundedWalletCoins;
        if (targetUser && (targetUser.walletCoins || 0) >= coinsBack) {
          creditWallet(targetUser, -coinsBack, `Re-applied Wallet Coins on ${order.orderNumber} (Switched to COD)`, io);
          order.coinsRefunded = false;
        } else {
          order.walletCoinsUsed = 0;
          order.discountAmount = Math.min(order.subtotal, order.couponDiscount || 0);
          order.totalAmount = Math.max(0, order.subtotal - order.discountAmount + (order.walletPenaltyApplied || 0) + order.deliveryFee + (order.tipAmount || 0));
        }
      }
      if (order.status === "Rejected") order.status = "New";
      order.cancelReason = void 0;
      order.paymentMethod = "COD";
      order.paymentStatus = "COD_Due";
      order.utrNumber = void 0;
      order.paymentDeclinedMessage = void 0;
      order.updatedAt = nowIso;
      order.statusHistory.push({
        status: "Payment Switched to COD",
        at: nowIso,
        note: "Customer switched from declined UPI to Cash on Delivery (COD)"
      });
      recordActivity(
        io,
        req.authUser,
        "store",
        "PAYMENT_SWITCHED_COD",
        `Switched ${order.orderNumber} from rejected UPI to COD`
      );
      store.save({ collections: ORDER_HOT_COLLECTIONS });
      emitOrderEvent("order:updated", order);
      return void res.json({ order: enrichOrderWithPartner(order), user: targetUser ? sanitizeUser(targetUser) : void 0 });
    }
    const cleanUtr = String(req.body?.utrNumber || "").trim();
    if (!/^[A-Za-z0-9\-]{6,40}$/.test(cleanUtr)) {
      return void res.status(400).json({
        error: "Enter a valid 6\u201340 character alphanumeric UPI UTR / Transaction Reference ID."
      });
    }
    if (order.coinsRefunded && (order.refundedWalletCoins || 0) > 0) {
      const coinsBack = order.refundedWalletCoins;
      if (targetUser && (targetUser.walletCoins || 0) >= coinsBack) {
        creditWallet(targetUser, -coinsBack, `Re-applied Wallet Coins on ${order.orderNumber} (UTR Retry)`, io);
        order.coinsRefunded = false;
      } else {
        order.walletCoinsUsed = 0;
        order.discountAmount = Math.min(order.subtotal, order.couponDiscount || 0);
        order.totalAmount = Math.max(0, order.subtotal - order.discountAmount + (order.walletPenaltyApplied || 0) + order.deliveryFee + (order.tipAmount || 0));
      }
    }
    if (order.status === "Rejected") order.status = "New";
    order.cancelReason = void 0;
    const previousUtr = order.utrNumber || "";
    order.paymentMethod = "UPI";
    order.utrNumber = cleanUtr;
    order.paymentStatus = "Pending";
    order.paymentDeclinedMessage = void 0;
    order.updatedAt = nowIso;
    order.statusHistory.push({
      status: "UPI UTR Resubmitted",
      at: nowIso,
      note: previousUtr ? `Updated UTR from ${previousUtr} to ${cleanUtr}` : `Submitted UTR ${cleanUtr}`
    });
    recordActivity(
      io,
      req.authUser,
      "store",
      "UTR_RESUBMITTED",
      `Resubmitted UTR ${cleanUtr} for ${order.orderNumber}`
    );
    store.save({ collections: ORDER_HOT_COLLECTIONS });
    emitOrderEvent("order:updated", order);
    res.json({ order: enrichOrderWithPartner(order), user: targetUser ? sanitizeUser(targetUser) : void 0 });
  });
  app.post("/api/stories", requireAuth, async (req, res) => {
    const storyQuota = checkCustomerQuota("story_create", req.authUser.id);
    if (!storyQuota.ok) {
      res.setHeader("Retry-After", String(storyQuota.retryAfterSeconds));
      res.status(429).json({ error: `Story limit reached (${storyQuota.limitLabel}). Please try again tomorrow.` });
      return;
    }
    const {
      title,
      caption = "",
      overlayText = "",
      imageUrl,
      videoUrl,
      mediaType,
      visualTheme = "kulhad",
      musicTrackId,
      musicTitle = "",
      musicArtist = "",
      audioDataUrl,
      audioClipStartSec = 0,
      audioClipEndSec = 30,
      zoomLevel = 1,
      panX = 0,
      panY = 0,
      textStyle = null,
      stickers = [],
      poll = null,
      questionBox = null,
      location = "",
      mentions = [],
      hashtag = "",
      linkUrl = "",
      countdown = null,
      audienceType = "public",
      drawingDataUrl = "",
      textPosition = null,
      elementPositions = null,
      hiddenElements = [],
      bgGradient = ""
    } = req.body || {};
    if (!title && !imageUrl && !videoUrl && !overlayText && !poll && !questionBox) {
      res.status(400).json({ error: "Provide a photo, video, text overlay, poll, or story title." });
      return;
    }
    const track = musicTrackId ? store.db.musicLibrary.find((t) => t.id === musicTrackId) : void 0;
    const nowIso = new Date().toISOString();
    const safeLink =
      linkUrl && /^https?:\/\//i.test(String(linkUrl).trim()) ? String(linkUrl).trim().slice(0, 300) : "";
    const cleanMentions = Array.isArray(mentions)
      ? [...new Set(mentions.map((m) => String(m || "").trim()).filter(Boolean))].slice(0, 10)
      : [];
    const cleanPoll =
      poll && typeof poll === "object" && String(poll.question || "").trim()
        ? {
            question: String(poll.question).trim().slice(0, 140),
            options: (Array.isArray(poll.options) ? poll.options : [])
              .map((opt, idx) => ({
                id: `opt_${idx + 1}`,
                label: String(typeof opt === "string" ? opt : opt?.label || "").trim().slice(0, 60),
                votes: []
              }))
              .filter((o) => o.label)
              .slice(0, 4)
          }
        : null;
    const cleanQuestionBox =
      questionBox && typeof questionBox === "object" && String(questionBox.prompt || "").trim()
        ? {
            prompt: String(questionBox.prompt).trim().slice(0, 140),
            answers: []
          }
        : null;
    const cleanCountdown =
      countdown && typeof countdown === "object" && countdown.targetIso
        ? {
            title: String(countdown.title || "Special Event").trim().slice(0, 80),
            targetIso: String(countdown.targetIso)
          }
        : null;
    const resolvedMediaType = mediaType || (videoUrl ? "video" : imageUrl ? "photo" : "illustration");
    const storyId = `st_${crypto.randomUUID().slice(0, 8)}`;
    const uploadedImageUrl = imageUrl
      ? await maybeUploadDataUrlToCloudinary(String(imageUrl), {
          folder: "chuskify/stories",
          publicId: storyId
        })
      : void 0;
    const validDrawingDataUrl =
      typeof drawingDataUrl === "string" &&
      drawingDataUrl.startsWith("data:image/png;base64,") &&
      drawingDataUrl.length <= 2_000_000
        ? drawingDataUrl
        : "";
    const uploadedDrawingUrl = validDrawingDataUrl
      ? await maybeUploadDataUrlToCloudinary(validDrawingDataUrl, {
          folder: "chuskify/stories",
          publicId: `${storyId}_drawing`
        })
      : void 0;
    const story = {
      id: storyId,
      title: String(title || overlayText || cleanPoll?.question || "Tapri Moment").trim().slice(0, 120),
      caption: String(caption).trim().slice(0, 400),
      overlayText: overlayText ? String(overlayText).trim().slice(0, 260) : void 0,
      mediaType: resolvedMediaType,
      imageUrl: uploadedImageUrl,
      videoUrl: videoUrl ? String(videoUrl) : void 0,
      visualTheme,
      bgGradient: bgGradient ? String(bgGradient).slice(0, 160) : void 0,
      textStyle: textStyle && typeof textStyle === "object" ? textStyle : null,
      textPosition: textPosition && typeof textPosition === "object" ? textPosition : null,
      elementPositions: elementPositions && typeof elementPositions === "object" ? elementPositions : {},
      hiddenElements: Array.isArray(hiddenElements) ? hiddenElements.map(String).slice(0, 30) : [],
      drawingDataUrl: uploadedDrawingUrl,
      stickers: Array.isArray(stickers) ? stickers.slice(0, 20) : [],
      poll: cleanPoll && cleanPoll.options.length >= 2 ? cleanPoll : null,
      questionBox: cleanQuestionBox,
      location: String(location || "").trim().slice(0, 80) || void 0,
      mentions: cleanMentions,
      hashtag: String(hashtag || "").replace(/^#/, "").trim().slice(0, 40) || void 0,
      linkUrl: safeLink || void 0,
      countdown: cleanCountdown,
      audienceType: ["public", "followers", "close_friends"].includes(audienceType) ? audienceType : "public",
      musicTrackId: track?.id || musicTrackId || void 0,
      musicTitle: track?.title || String(musicTitle || "").trim(),
      musicArtist: track?.artist || String(musicArtist || "").trim(),
      audioDataUrl: track?.audioDataUrl || audioDataUrl || void 0,
      audioClipStartSec: Number(audioClipStartSec) || 0,
      audioClipEndSec: Number(audioClipEndSec) || 30,
      zoomLevel: Number(zoomLevel) || 1,
      panX: Number(panX) || 0,
      panY: Number(panY) || 0,
      authorId: req.authUser.id,
      authorName: req.authUser.fullName,
      authorHandle: req.authUser.email,
      likes: [],
      views: [],
      reactions: [],
      replies: [],
      isArchived: false,
      deletedFromFeed: false,
      expiresAt: new Date(Date.now() + STORY_TTL_MS).toISOString(),
      createdAt: nowIso
    };
    store.db.stories.unshift(story);
    for (const mention of cleanMentions) {
      const cleanM = mention.replace(/^@/, "").toLowerCase();
      const targetUser = store.db.users.find(
        (u) =>
          u.id !== req.authUser.id &&
          (String(u.username || "").toLowerCase() === cleanM ||
            String(u.email || "").toLowerCase().startsWith(`${cleanM}@`) ||
            String(u.fullName || "").toLowerCase() === cleanM)
      );
      if (targetUser) {
        notifyUser(
          {
            userId: targetUser.id,
            title: `${req.authUser.fullName} mentioned you in a Story`,
            body: `"${story.title}"`,
            category: "stories",
            eventType: "story_mention",
            route: "/community",
            relatedEntityId: story.id,
            idempotencyKey: `story_mention:${story.id}:${targetUser.id}`
          },
          io
        );
      }
    }
    recordActivity(io, req.authUser, "charcha", "STORY_PUBLISHED", `Published story "${story.title}"`);
    store.save();
    const baseUrl = getMediaBaseUrl(req);
    io.emit("stories:updated", { stories: store.db.stories.filter(isStoryVisibleOnFeed).map((st) => toClientStory(st, baseUrl)) });
    res.status(201).json({ story: toClientStory(story, baseUrl) });
  });
  app.get("/api/stories/archive", requireAuth, (req, res) => {
    const baseUrl = getMediaBaseUrl(req);
    const archived = store.db.stories.filter(
      (s) =>
        (s.authorId === req.authUser.id || s.authorHandle === req.authUser.email) &&
        !s.deletedFromFeed &&
        (s.isArchived || (s.expiresAt && new Date(s.expiresAt).getTime() <= Date.now()))
    );
    res.json({ stories: archived.map((st) => toClientStory(st, baseUrl)) });
  });
  function markStoryViewedByUser(story, user) {
    if (!Array.isArray(story.views)) story.views = [];
    if (!user) return { changed: false };
    let changed = false;
    if (!story.views.some((v) => v.userId === user.id)) {
      story.views.push({
        userId: user.id,
        userName: user.fullName,
        userHandle: user.email,
        at: new Date().toISOString()
      });
      changed = true;
    }
    if (!Array.isArray(user.seenStoryIds)) user.seenStoryIds = [];
    if (!user.seenStoryIds.includes(story.id)) {
      user.seenStoryIds.push(story.id);
      changed = true;
    }
    if (changed) {
      store.save();
      emitPrivateUserEvent(io, user.id, "user:updated", { user: sanitizeUser(user) });
    }
    return { changed };
  }
  app.post("/api/stories/:id/view", (req, res) => {
    const story = store.db.stories.find((s) => s.id === req.params.id);
    if (!story) return void res.status(404).json({ error: "Story not found." });
    markStoryViewedByUser(story, req.authUser);
    if (req.authUser) {
      res.json({ ok: true, viewsCount: story.views.length, user: sanitizeUser(req.authUser) });
      return;
    }
    res.json({ ok: true, viewsCount: story.views.length });
  });
  app.post("/api/stories/:id/seen", (req, res) => {
    const story = store.db.stories.find((s) => s.id === req.params.id);
    if (!story) return void res.status(404).json({ error: "Story not found." });
    markStoryViewedByUser(story, req.authUser);
    if (req.authUser) {
      res.json({ ok: true, user: sanitizeUser(req.authUser) });
      return;
    }
    res.json({ ok: true });
  });
  app.post("/api/stories/:id/like", requireAuth, (req, res) => {
    const story = store.db.stories.find((s) => s.id === req.params.id);
    if (!story) return void res.status(404).json({ error: "Story not found." });
    const me = req.authUser;
    if (!Array.isArray(story.likes)) story.likes = [];
    const idx = story.likes.findIndex((l) => l.userId === me.id);
    if (idx === -1) {
      story.likes.push({ userId: me.id, userName: me.fullName, userEmail: me.email, at: new Date().toISOString() });
      if (story.authorId && story.authorId !== me.id) {
        notifyUser(
          {
            userId: story.authorId,
            title: `${me.fullName} liked your Story`,
            body: `"${story.title}"`,
            category: "stories",
            eventType: "story_like",
            route: "/community",
            relatedEntityId: story.id,
            idempotencyKey: `story_like:${story.id}:${me.id}`
          },
          io
        );
      }
    } else {
      story.likes.splice(idx, 1);
    }
    store.save();
    const baseUrl = getMediaBaseUrl(req);
    io.emit("stories:updated", { stories: store.db.stories.filter(isStoryVisibleOnFeed).map((st) => toClientStory(st, baseUrl)) });
    res.json({ story: toClientStory(story, baseUrl) });
  });
  app.post("/api/stories/:id/reaction", requireAuth, (req, res) => {
    const story = store.db.stories.find((s) => s.id === req.params.id);
    if (!story) return void res.status(404).json({ error: "Story not found." });
    const allowed = new Set(["❤️", "😂", "😮", "😢", "🔥", "👏", "😍"]);
    const emoji = String(req.body?.emoji || "❤️").trim();
    if (!allowed.has(emoji)) return void res.status(400).json({ error: "Unsupported reaction emoji." });
    if (!Array.isArray(story.reactions)) story.reactions = [];
    story.reactions.unshift({
      id: `sr_${crypto.randomUUID().slice(0, 8)}`,
      userId: req.authUser.id,
      userName: req.authUser.fullName,
      emoji,
      at: new Date().toISOString()
    });
    if (story.reactions.length > 200) story.reactions = story.reactions.slice(0, 200);
    if (story.authorId && story.authorId !== req.authUser.id) {
      notifyUser(
        {
          userId: story.authorId,
          title: `${req.authUser.fullName} reacted ${emoji} to your Story`,
          body: `"${story.title}"`,
          category: "stories",
          eventType: "story_reaction",
          route: "/community",
          relatedEntityId: story.id
        },
        io
      );
    }
    store.save();
    const baseUrl = getMediaBaseUrl(req);
    io.emit("stories:updated", { stories: store.db.stories.filter(isStoryVisibleOnFeed).map((st) => toClientStory(st, baseUrl)) });
    res.json({ story: toClientStory(story, baseUrl) });
  });
  app.post("/api/stories/:id/reply", requireAuth, (req, res) => {
    const story = store.db.stories.find((s) => s.id === req.params.id);
    if (!story) return void res.status(404).json({ error: "Story not found." });
    const text = String(req.body?.text || "").trim().slice(0, 300);
    if (!text) return void res.status(400).json({ error: "Reply text cannot be empty." });
    if (!Array.isArray(story.replies)) story.replies = [];
    const reply = {
      id: `srep_${crypto.randomUUID().slice(0, 8)}`,
      userId: req.authUser.id,
      userName: req.authUser.fullName,
      userHandle: req.authUser.email,
      text,
      at: new Date().toISOString()
    };
    story.replies.push(reply);
    if (story.authorId && story.authorId !== req.authUser.id) {
      notifyUser(
        {
          userId: story.authorId,
          title: `${req.authUser.fullName} replied to your Story`,
          body: text,
          category: "stories",
          eventType: "story_reply",
          priority: "high",
          route: "/community",
          relatedEntityId: story.id
        },
        io
      );
    }
    store.save();
    const baseUrl = getMediaBaseUrl(req);
    io.emit("stories:updated", { stories: store.db.stories.filter(isStoryVisibleOnFeed).map((st) => toClientStory(st, baseUrl)) });
    res.status(201).json({ reply, story: toClientStory(story, baseUrl) });
  });
  app.post("/api/stories/:id/poll/vote", requireAuth, (req, res) => {
    const story = store.db.stories.find((s) => s.id === req.params.id);
    if (!story || !story.poll || !Array.isArray(story.poll.options)) {
      return void res.status(404).json({ error: "Story poll not found." });
    }
    const optionId = String(req.body?.optionId || "");
    const targetOpt = story.poll.options.find((o) => o.id === optionId);
    if (!targetOpt) return void res.status(400).json({ error: "Invalid poll option." });
    for (const opt of story.poll.options) {
      if (!Array.isArray(opt.votes)) opt.votes = [];
      opt.votes = opt.votes.filter((uid) => uid !== req.authUser.id);
    }
    targetOpt.votes.push(req.authUser.id);
    if (story.authorId && story.authorId !== req.authUser.id) {
      notifyUser(
        {
          userId: story.authorId,
          title: `${req.authUser.fullName} voted in your Story Poll`,
          body: `"${story.poll.question}" → ${targetOpt.label}`,
          category: "stories",
          eventType: "story_poll_vote",
          route: "/community",
          relatedEntityId: story.id,
          idempotencyKey: `story_poll:${story.id}:${req.authUser.id}`
        },
        io
      );
    }
    store.save();
    const baseUrl = getMediaBaseUrl(req);
    io.emit("stories:updated", { stories: store.db.stories.filter(isStoryVisibleOnFeed).map((st) => toClientStory(st, baseUrl)) });
    res.json({ story: toClientStory(story, baseUrl) });
  });
  app.post("/api/stories/:id/question/answer", requireAuth, (req, res) => {
    const story = store.db.stories.find((s) => s.id === req.params.id);
    if (!story || !story.questionBox) {
      return void res.status(404).json({ error: "Story question box not found." });
    }
    const answerText = String(req.body?.answer || "").trim().slice(0, 240);
    if (!answerText) return void res.status(400).json({ error: "Answer cannot be empty." });
    if (!Array.isArray(story.questionBox.answers)) story.questionBox.answers = [];
    story.questionBox.answers.unshift({
      id: `sqa_${crypto.randomUUID().slice(0, 8)}`,
      userId: req.authUser.id,
      userName: req.authUser.fullName,
      answer: answerText,
      at: new Date().toISOString()
    });
    if (story.authorId && story.authorId !== req.authUser.id) {
      notifyUser(
        {
          userId: story.authorId,
          title: `${req.authUser.fullName} answered your Story Question`,
          body: answerText,
          category: "stories",
          eventType: "story_question_answer",
          route: "/community",
          relatedEntityId: story.id
        },
        io
      );
    }
    store.save();
    const baseUrl = getMediaBaseUrl(req);
    io.emit("stories:updated", { stories: store.db.stories.filter(isStoryVisibleOnFeed).map((st) => toClientStory(st, baseUrl)) });
    res.json({ story: toClientStory(story, baseUrl) });
  });
  app.post("/api/stories/:id/archive", requireAuth, (req, res) => {
    const story = store.db.stories.find((s) => s.id === req.params.id);
    if (!story) return void res.status(404).json({ error: "Story not found." });
    const isAuthor = story.authorId === req.authUser.id || story.authorHandle === req.authUser.email;
    if (!isAuthor && !isAdminRole(req.authUser.role)) {
      return void res.status(403).json({ error: "Only the story creator or an admin can archive this story." });
    }
    story.isArchived = req.body?.archived !== false;
    story.updatedAt = new Date().toISOString();
    store.save();
    const baseUrl = getMediaBaseUrl(req);
    io.emit("stories:updated", { stories: store.db.stories.filter(isStoryVisibleOnFeed).map((st) => toClientStory(st, baseUrl)) });
    res.json({ story: toClientStory(story, baseUrl) });
  });
  app.patch("/api/stories/:id", requireAuth, async (req, res) => {
    const story = store.db.stories.find((s) => s.id === req.params.id);
    if (!story) return void res.status(404).json({ error: "Story not found." });
    const isAuthor = story.authorId === req.authUser.id || story.authorHandle === req.authUser.email;
    if (!isAuthor && !isAdminRole(req.authUser.role)) {
      return void res.status(403).json({ error: "Only the story creator or an admin can edit this story." });
    }
    if (typeof req.body?.title === "string" && req.body.title.trim()) story.title = req.body.title.trim();
    if (typeof req.body?.caption === "string") story.caption = req.body.caption.trim();
    if (typeof req.body?.overlayText === "string") story.overlayText = req.body.overlayText.trim() || void 0;
    if (typeof req.body?.visualTheme === "string") story.visualTheme = req.body.visualTheme;
    if (typeof req.body?.imageUrl === "string" && !isSelfMediaUrl(req.body.imageUrl)) {
      story.imageUrl = req.body.imageUrl
        ? await maybeUploadDataUrlToCloudinary(req.body.imageUrl, { folder: "chuskify/stories", publicId: story.id })
        : void 0;
      story.mediaType = req.body.imageUrl ? "photo" : "illustration";
    }
    if (typeof req.body?.musicTrackId === "string") {
      if (!req.body.musicTrackId) {
        story.musicTrackId = void 0;
        story.musicTitle = "";
        story.musicArtist = "";
        story.audioDataUrl = void 0;
      } else {
        const track = store.db.musicLibrary.find((t) => t.id === req.body.musicTrackId);
        if (track) {
          story.musicTrackId = track.id;
          story.musicTitle = track.title;
          story.musicArtist = track.artist;
          story.audioDataUrl = track.audioDataUrl;
        }
      }
    }
    if (req.body?.elementPositions && typeof req.body.elementPositions === "object") {
      story.elementPositions = req.body.elementPositions;
    }
    if (Array.isArray(req.body?.hiddenElements)) {
      story.hiddenElements = req.body.hiddenElements.map(String).slice(0, 30);
    }
    if (req.body?.textPosition && typeof req.body.textPosition === "object") {
      story.textPosition = req.body.textPosition;
    }
    if (typeof req.body?.location === "string") story.location = req.body.location.trim() || void 0;
    if (Array.isArray(req.body?.mentions)) story.mentions = req.body.mentions.map((m) => String(m).trim()).filter(Boolean).slice(0, 10);
    if (typeof req.body?.hashtag === "string") story.hashtag = req.body.hashtag.replace(/^#/, "").trim() || void 0;
    if (typeof req.body?.linkUrl === "string") {
      const safe = /^https?:\/\//i.test(req.body.linkUrl.trim()) ? req.body.linkUrl.trim().slice(0, 300) : "";
      story.linkUrl = safe || void 0;
    }
    if (typeof req.body?.audioClipStartSec === "number") story.audioClipStartSec = req.body.audioClipStartSec;
    if (typeof req.body?.audioClipEndSec === "number") story.audioClipEndSec = req.body.audioClipEndSec;
    if (typeof req.body?.deletedFromFeed === "boolean" && isAdminRole(req.authUser.role)) {
      story.deletedFromFeed = req.body.deletedFromFeed;
    }
    story.updatedAt = new Date().toISOString();
    recordActivity(io, req.authUser, "charcha", "STORY_UPDATED", `Updated story "${story.title}"`);
    store.save();
    const baseUrl = getMediaBaseUrl(req);
    io.emit("stories:updated", { stories: store.db.stories.filter(isStoryVisibleOnFeed).map((st) => toClientStory(st, baseUrl)) });
    res.json({ story: toClientStory(story, baseUrl) });
  });
  app.delete("/api/stories/:id", requireAuth, (req, res) => {
    const story = store.db.stories.find((s) => s.id === req.params.id);
    if (!story) return void res.status(404).json({ error: "Story not found." });
    const isAuthor = story.authorId === req.authUser.id || story.authorHandle === req.authUser.email;
    const adminUser = isAdminRole(req.authUser.role);
    if (!isAuthor && !adminUser) {
      return void res.status(403).json({ error: "Only the story creator or an admin can delete this story." });
    }
    if (adminUser && req.query.permanent === "true") {
      store.db.stories = store.db.stories.filter((s) => s.id !== req.params.id);
    } else {
      story.deletedFromFeed = true;
      story.deletedAt = new Date().toISOString();
      story.deletedBy = req.authUser.email;
    }
    recordActivity(io, req.authUser, "charcha", "STORY_DELETED", `Removed story "${story.title}" from feed`);
    store.save();
    const baseUrl = getMediaBaseUrl(req);
    io.emit("stories:updated", { stories: store.db.stories.filter(isStoryVisibleOnFeed).map((st) => toClientStory(st, baseUrl)) });
    res.json({ ok: true });
  });
  const nextSupportTicketNumber = () => {
    let maxNum = 880;
    for (const t of store.db.supportTickets) {
      const m = String(t?.ticketNumber || "").match(/(\d+)$/);
      if (m) {
        const n = Number(m[1]);
        if (Number.isFinite(n) && n > maxNum) maxNum = n;
      }
    }
    return `SUP-${maxNum + 1}`;
  };
  app.get("/api/support/tickets", (req, res) => {
    applyPrivateNoStore(res);
    const scopeMine = String(req.query.scope || "").toLowerCase() === "mine";
    if (req.authUser && isAdminRole(req.authUser.role) && hasPermission(req.authUser.role, "support:read") && !scopeMine) {
      res.json({ tickets: store.db.supportTickets });
      return;
    }
    res.json({ tickets: store.db.supportTickets.filter((t) => isTicketOwner(t, req.authUser, req.query.phone)) });
  });
  app.post("/api/support/tickets", supportCreateLimiter, async (req, res) => {
    applyPrivateNoStore(res);
    const { customerName, customerPhone, subject, message, orderId } = req.body || {};
    const cleanPhone = normalizePhoneKey(customerPhone || req.authUser?.phone);
    if (!String(subject || "").trim() || !String(message || "").trim() || cleanPhone.length < 10) {
      res.status(400).json({ error: "Phone, subject, and message are required." });
      return;
    }
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    const defaultAgent = store.db.users.find((u) => u.role === "support_agent" || u.role === "support_staff");
    const ticket = {
      id: `tkt_${crypto.randomUUID().slice(0, 8)}`,
      ticketNumber: nextSupportTicketNumber(),
      userId: req.authUser?.id,
      customerName: String(customerName || req.authUser?.fullName || "Guest Customer").trim(),
      customerPhone: cleanPhone,
      customerEmail: req.authUser?.email || `${cleanPhone}@guest.chuskify.live`,
      subject: String(subject).trim(),
      orderId: orderId ? String(orderId) : void 0,
      assignedAgentId: defaultAgent?.id,
      assignedAgentName: defaultAgent?.fullName,
      status: "Open",
      messages: [
        {
          id: `msg_${crypto.randomUUID().slice(0, 6)}`,
          sender: "customer",
          senderName: String(customerName || req.authUser?.fullName || "Customer"),
          text: String(message).trim(),
          at: nowIso
        }
      ],
      createdAt: nowIso,
      updatedAt: nowIso
    };
    store.db.supportTickets.unshift(ticket);
    const sync = await store.saveNow({ collections: ["supportTickets"] });
    if (!sync.ok) {
      store.db.supportTickets = store.db.supportTickets.filter((t) => t.id !== ticket.id);
      res.status(500).json({ error: "Database save failed — support ticket was not saved. Please retry." });
      return;
    }
    emitPrivateTicketEvent(io, "support:ticket_created", ticket);
    res.status(201).json({ ticket });
  });
  app.post("/api/support/tickets/:id/messages", async (req, res) => {
    applyPrivateNoStore(res);
    const ticket = store.db.supportTickets.find((t) => t.id === req.params.id);
    if (!ticket) return void res.status(404).json({ error: "Ticket not found." });
    const isStaff = Boolean(req.authUser && isAdminRole(req.authUser.role) && hasPermission(req.authUser.role, "support:manage") && req.body?.asAdmin !== false);
    const isOwner = isTicketOwner(ticket, req.authUser, req.body?.customerPhone || req.query?.phone);
    if (!isStaff && !isOwner) {
      recordSecurityEvent(store, {
        type: "IDOR_TICKET_MESSAGE_BLOCKED",
        severity: "high",
        actorId: req.authUser?.id || null,
        actorRole: req.authUser?.role || "guest",
        ip: req.clientIp || req.ip,
        path: req.originalUrl,
        method: req.method,
        details: `Blocked message attempt on ticket ${ticket.id}`
      });
      return void res.status(403).json({ error: "Forbidden: You can only reply to your own support ticket." });
    }
    if (ticket.status === "Resolved") {
      res.status(400).json({ error: "This ticket is closed. No further messages can be sent." });
      return;
    }
    const text = String(req.body?.text || "").trim();
    const couponCode = req.body?.couponCode ? String(req.body.couponCode).trim().toUpperCase() : void 0;
    if (!text && !couponCode) {
      res.status(400).json({ error: "Message text is required." });
      return;
    }
    const senderType = isStaff ? (req.authUser.role === "support_agent" || req.authUser.role === "support_staff" ? "agent" : "admin") : "customer";
    const msg = {
      id: `msg_${crypto.randomUUID().slice(0, 6)}`,
      sender: senderType,
      senderName: req.authUser?.fullName || ticket.customerName,
      text: text || `Shared courtesy coupon ${couponCode} for your order.`,
      couponCode: isStaff ? couponCode : void 0,
      at: (/* @__PURE__ */ new Date()).toISOString()
    };
    const prevUpdatedAt = ticket.updatedAt;
    const prevCoupon = ticket.issuedCouponCode;
    if (isStaff && couponCode) {
      ticket.issuedCouponCode = couponCode;
    }
    if (!Array.isArray(ticket.messages)) ticket.messages = [];
    ticket.messages.push(msg);
    ticket.updatedAt = msg.at;
    const sync = await store.saveNow({ collections: ["supportTickets"] });
    if (!sync.ok) {
      ticket.messages.pop();
      ticket.updatedAt = prevUpdatedAt;
      ticket.issuedCouponCode = prevCoupon;
      res.status(500).json({ error: "Database save failed — message was not saved. Please retry." });
      return;
    }
    emitPrivateTicketEvent(io, "support:message", ticket, { ticketId: ticket.id });
    res.json({ ticket });
  });
  app.post("/api/support/tickets/:id/assign", requirePerm("support:manage"), async (req, res) => {
    const ticket = store.db.supportTickets.find((t) => t.id === req.params.id);
    const agent = store.db.users.find((u) => u.id === req.body?.agentId && isAdminRole(u.role));
    if (!ticket || !agent) {
      res.status(404).json({ error: "Ticket or support agent not found." });
      return;
    }
    ticket.assignedAgentId = agent.id;
    ticket.assignedAgentName = agent.fullName;
    ticket.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
    ticket.messages.push({
      id: `msg_${crypto.randomUUID().slice(0, 6)}`,
      sender: "admin",
      senderName: req.authUser.fullName,
      text: `Ticket transferred to support agent ${agent.fullName} (${agent.email}).`,
      at: ticket.updatedAt
    });
    recordAudit(req.authUser, "TICKET_TRANSFERRED", ticket.ticketNumber, `Transferred to ${agent.email}`);
    if (!(await commitAdminSave(res, ["supportTickets", "auditLogs"]))) return;
    emitPrivateTicketEvent(io, "support:message", ticket, { ticketId: ticket.id });
    res.json({ ticket });
  });
  app.post("/api/support/tickets/:id/resolve", requirePerm("support:manage"), async (req, res) => {
    const ticket = store.db.supportTickets.find((t) => t.id === req.params.id);
    if (!ticket) return void res.status(404).json({ error: "Ticket not found." });
    ticket.status = "Resolved";
    ticket.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
    ticket.messages.push({
      id: `msg_${crypto.randomUUID().slice(0, 6)}`,
      sender: req.authUser.role === "support_agent" || req.authUser.role === "support_staff" ? "agent" : "admin",
      senderName: req.authUser.fullName,
      text: "Ticket marked Resolved & Closed. Chat is now locked.",
      at: ticket.updatedAt
    });
    recordAudit(req.authUser, "SUPPORT_RESOLVED", ticket.ticketNumber, `Closed ticket for ${ticket.customerName}`);
    if (!(await commitAdminSave(res, ["supportTickets", "auditLogs"]))) return;
    emitPrivateTicketEvent(io, "support:message", ticket, { ticketId: ticket.id });
    res.json({ ticket });
  });
  app.post("/api/delivery/login", (req, res) => {
    applyPrivateNoStore(res);
    const cleanPhone = normalizePhoneKey(req.body?.phone);
    if (cleanPhone.length < 10) {
      res.status(400).json({ error: "Enter a valid 10-digit registered mobile number." });
      return;
    }
    let partner = store.db.deliveryPartners.find((p) => normalizePhoneKey(p.phone) === cleanPhone);
    if (!partner && req.body?.name) {
      const upiId = String(req.body?.upiId || "").trim();
      if (!upiId || !upiId.includes("@")) {
        res.status(400).json({ error: "Valid Partner UPI ID (e.g. name@okicici) is required for payouts & COD settlement." });
        return;
      }
      partner = {
        id: `dp_${crypto.randomUUID().slice(0, 6)}`,
        name: String(req.body.name).trim(),
        phone: cleanPhone,
        upiId,
        vehicleNumber: String(req.body.vehicleNumber || "MP09-NEW").toUpperCase(),
        zone: String(req.body.zone || "Vijay Nagar"),
        isOnline: false,
        activeOrderIds: [],
        totalDeliveries: 0,
        totalEarnings: 0,
        codCashHeld: 0,
        codUpiCollected: 0,
        rating: 5,
        joinedAt: (/* @__PURE__ */ new Date()).toISOString()
      };
      store.db.deliveryPartners.push(partner);
      store.save();
      emitPartnersUpdate(io);
    }
    if (!partner) {
      res.status(404).json({ error: "Partner phone not found. Fill in Name, UPI ID & Vehicle to register." });
      return;
    }
    const partnerToken = signPartnerToken(partner.id, SESSION_SECRET);
    setPartnerSessionCookie(res, partnerToken);
    res.json({ partner, partnerToken, upiVpa: store.db.storeSettings.upiVpa, upiPayeeName: store.db.storeSettings.upiPayeeName });
  });
  app.patch("/api/delivery/partners/:id/upi", requireDeliveryPartnerOrAdmin, (req, res) => {
    const partner = store.db.deliveryPartners.find((p) => p.id === req.params.id);
    const upiId = String(req.body?.upiId || "").trim();
    if (!partner || !upiId.includes("@")) {
      res.status(400).json({ error: "Valid UPI ID required." });
      return;
    }
    partner.upiId = upiId;
    store.save();
    emitPartnersUpdate(io);
    res.json({ partner });
  });
  app.get("/api/delivery/partners/:id/orders", requireDeliveryPartnerOrAdmin, (req, res) => {
    const partner = store.db.deliveryPartners.find((p) => p.id === req.params.id);
    if (!partner) return void res.status(404).json({ error: "Delivery partner not found." });
    const orders = store.db.orders
      .filter((o) => o.deliveryPartnerId === partner.id)
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
      .map(stripOrderSecretsForRider);
    res.json({
      partner,
      orders,
      notices: store.db.deliveryNotices,
      upiVpa: store.db.storeSettings.upiVpa,
      upiPayeeName: store.db.storeSettings.upiPayeeName
    });
  });
  app.patch("/api/delivery/partners/:id/status", requireDeliveryPartnerOrAdmin, (req, res) => {
    const partner = store.db.deliveryPartners.find((p) => p.id === req.params.id);
    if (!partner) return void res.status(404).json({ error: "Delivery partner not found." });
    const desired = Boolean(req.body?.isOnline);
    if (!desired && partner.activeOrderIds.length > 0) {
      res.status(400).json({ error: "Cannot go offline while you have active assigned orders." });
      return;
    }
    partner.isOnline = desired;
    store.save();
    emitPartnersUpdate(io);
    res.json({ partner });
  });
  app.post("/api/delivery/orders/:orderId/stage", requireDeliveryPartnerOrAdmin, (req, res) => {
    const requestedPartnerId = req.deliveryIsAdmin ? req.body?.partnerId : req.authPartner?.id;
    const partner = store.db.deliveryPartners.find((p) => p.id === requestedPartnerId);
    const order = store.db.orders.find((o) => o.id === req.params.orderId);
    if (!partner || !order) return void res.status(404).json({ error: "Order or partner not found." });
    if (!req.deliveryIsAdmin && order.deliveryPartnerId && order.deliveryPartnerId !== partner.id) {
      return void res.status(403).json({ error: "Forbidden: This order is not assigned to you." });
    }
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    const typedStage = stage;
    if (typedStage === "Rejected") {
      partner.activeOrderIds = partner.activeOrderIds.filter((id) => id !== order.id);
      const nextPartner = store.db.deliveryPartners.find((p) => p.id !== partner.id && p.isOnline);
      if (nextPartner) {
        order.deliveryPartnerId = nextPartner.id;
        order.deliveryPartnerName = nextPartner.name;
        order.deliveryPartnerPhone = nextPartner.phone;
        order.deliveryPartnerVehicleNumber = nextPartner.vehicleNumber;
        order.deliveryStage = "Assigned";
        nextPartner.activeOrderIds.push(order.id);
        if (!Array.isArray(order.statusHistory)) order.statusHistory = [];
        order.statusHistory.push({
          status: `Reassigned (${nextPartner.name})`,
          at: nowIso,
          note: `Rejected by ${partner.name}, auto-reassigned`
        });
      } else {
        order.deliveryPartnerId = void 0;
        order.deliveryPartnerName = void 0;
        order.deliveryPartnerPhone = void 0;
        order.deliveryPartnerVehicleNumber = void 0;
        order.deliveryStage = "Unassigned";
        if (!Array.isArray(order.statusHistory)) order.statusHistory = [];
        order.statusHistory.push({ status: "Unassigned", at: nowIso, note: `Rejected by ${partner.name}` });
      }
    } else {
      if (typedStage === "Accepted" && !order.kitchenDispatched && order.status !== "Ready" && order.status !== "Out for Delivery") {
        res.status(400).json({
          error: "Kitchen has not dispatched this order yet. Wait for the kitchen Dispatch Order button to be pressed."
        });
        return;
      }
      order.deliveryStage = typedStage;
      if (typedStage === "PickedUp") order.status = "Out for Delivery";
      if (typedStage === "Delivered") {
        // Strict in-app 4-digit customer Delivery OTP check
        if (!/^\d{4}$/.test(String(order.deliveryOtp || ""))) {
          order.deliveryOtp = generateUniqueDeliveryOtp();
          order.deliveryOtpAttempts = 0;
          order.deliveryOtpVerified = false;
          store.save({ collections: ["orders"] });
        }
        const providedOtp = String(req.body?.deliveryOtp || "").replace(/\D/g, "").slice(0, 4);
        if (providedOtp.length !== 4) {
          return void res.status(400).json({
            error: "Customer ke app se 4-digit Delivery OTP lekar enter karein.",
            code: "DELIVERY_OTP_REQUIRED"
          });
        }
        if (Number(order.deliveryOtpAttempts || 0) >= 8) {
          return void res.status(403).json({
            error: "Maximum wrong OTP attempts reached for this order. Please contact admin support.",
            code: "DELIVERY_OTP_LOCKED"
          });
        }
        const expectedBuf = Buffer.from(String(order.deliveryOtp), "utf8");
        const providedBuf = Buffer.from(providedOtp, "utf8");
        const otpMatches = expectedBuf.length === providedBuf.length && crypto.timingSafeEqual(expectedBuf, providedBuf);
        if (!otpMatches) {
          order.deliveryOtpAttempts = Number(order.deliveryOtpAttempts || 0) + 1;
          store.save({ collections: ["orders"] });
          const left = Math.max(0, 8 - order.deliveryOtpAttempts);
          return void res.status(400).json({
            error: `Galat Delivery OTP. Customer se sahi 4-digit code confirm karein (${left} tries left).`,
            code: "DELIVERY_OTP_INVALID"
          });
        }
        order.deliveryOtpVerified = true;
        order.deliveryOtpVerifiedAt = nowIso;
        order.status = "Delivered";
        order.etaMins = 0;
        partner.activeOrderIds = partner.activeOrderIds.filter((id) => id !== order.id);
        partner.totalDeliveries += 1;
        partner.totalEarnings += 45 + (order.tipAmount || 0);
        if (order.paymentMethod === "COD") {
          if (codCollectionMode === "UPI") {
            order.paymentStatus = "COD_Collected_UPI";
            partner.codUpiCollected += order.totalAmount;
          } else {
            order.paymentStatus = "COD_Collected_Cash";
            partner.codCashHeld += order.totalAmount;
          }
        }
      }
      order.statusHistory.push({ status: `Rider: ${typedStage}`, at: nowIso });
    }
    order.updatedAt = nowIso;
    if (typedStage === "Delivered") {
      syncOrderToChaiClub(order, io, chaiClubHelpers);
      syncOrderToIpp(order, io);
    }
    const stageCustomer = resolveUserByOrder(order);
    if (stageCustomer) {
      const stageMap = {
        Accepted: { title: `Rider Accepted: ${order.orderNumber}`, body: `${partner.name} has accepted your delivery and is heading to the kitchen.` },
        PickedUp: { title: `Out for Delivery! 🛵`, body: `${partner.name} (${partner.vehicleNumber || "Rider"}) has picked up order ${order.orderNumber}.` },
        Delivered: { title: `Order Delivered! ☕`, body: `Order ${order.orderNumber} delivered by ${partner.name}. Enjoy your hot chai!` },
        Rejected: { title: `Finding New Rider: ${order.orderNumber}`, body: `Your order is being reassigned to the next available delivery partner.` }
      };
      const meta = stageMap[typedStage];
      if (meta) {
        notifyUser(
          {
            userId: stageCustomer.id,
            title: meta.title,
            body: meta.body,
            category: "delivery",
            eventType: `rider_stage_${typedStage.toLowerCase()}`,
            priority: typedStage === "Delivered" || typedStage === "PickedUp" ? "high" : "normal",
            route: "/orders",
            relatedEntityId: order.id
          },
          io
        );
      }
    }
    notifyAdmins(
      {
        title: `Rider Update: ${order.orderNumber} (${typedStage})`,
        body: `${partner.name} updated delivery stage to ${typedStage}.`,
        category: "delivery",
        eventType: `admin_rider_${typedStage.toLowerCase()}`,
        route: "/admin",
        relatedEntityId: order.id
      },
      io
    );
    store.save({ collections: ["orders", "deliveryPartners", "notifications", "auditLogs"] });
    emitPartnersUpdate(io);
    emitOrderEvent("order:updated", order, true);
    res.json({ order: stripOrderSecretsForRider(enrichOrderWithPartner(order)), partner });
  });
  app.post("/api/sip/audit", (req, res) => {
    try {
      if (!Array.isArray(store.db.sipAuditLogs)) store.db.sipAuditLogs = [];
      const body = req.body && typeof req.body === "object" ? req.body : {};
      const command = String(body.command || "").trim().slice(0, 500);
      const reply = String(body.reply || "").trim().slice(0, 800);
      if (!command) return void res.status(400).json({ error: "command required" });
      const rawOutcome = String(body.outcome || "").trim();
      const lowerReply = reply.toLowerCase();
      const autoUnrecognized =
        body.intent === "unknown" ||
        lowerReply.includes("samajh nahi aaya") ||
        lowerReply.includes("didn't catch") ||
        lowerReply.includes("didn't understand") ||
        lowerReply.startsWith("sorry");
      const outcome = ["answered", "unrecognized", "login_required"].includes(rawOutcome)
        ? rawOutcome
        : autoUnrecognized
          ? "unrecognized"
          : "answered";
      const language = body.language === "en" ? "en" : "hinglish";
      const nowIso = new Date().toISOString();
      const dayKey = nowIso.slice(0, 10);
      const authUser = req.authUser || null;
      const entry = {
        id: `sip_${crypto.randomUUID().slice(0, 8)}`,
        userId: authUser ? authUser.id : null,
        userKey: authUser ? authUser.id : "guest",
        userName: authUser ? String(authUser.fullName || authUser.username || "Customer").slice(0, 80) : "Guest Visitor",
        userEmail: authUser ? String(authUser.email || "").slice(0, 140) : "",
        isLoggedIn: Boolean(authUser),
        command,
        reply,
        language,
        style: String(body.style || "normal").slice(0, 32),
        intent: String(body.intent || "unknown").slice(0, 48),
        source: body.source === "typed" ? "typed" : body.source === "wake" ? "wake" : "voice",
        outcome,
        timestamp: nowIso,
        dayKey
      };
      store.db.sipAuditLogs.unshift(entry);
      if (store.db.sipAuditLogs.length > 1000) {
        store.db.sipAuditLogs = store.db.sipAuditLogs.slice(0, 1000);
      }
      store.save();
      res.status(201).json({ ok: true, id: entry.id });
    } catch (err) {
      console.error("[SIP] audit log error:", err?.message || err);
      res.status(500).json({ error: "Unable to record Sip audit." });
    }
  });
  app.get("/api/admin/sip/analytics", requirePerm("analytics:read"), (_req, res) => {
    const logs = Array.isArray(store.db.sipAuditLogs) ? store.db.sipAuditLogs : [];
    const todayKey = new Date().toISOString().slice(0, 10);
    const uniqueSet = new Set();
    let todayCommands = 0;
    let answered = 0;
    let unrecognized = 0;
    let loginRequired = 0;
    const perDayMap = new Map();
    const perUserMap = new Map();
    const missedMap = new Map();

    // Build last 14 days skeleton (oldest -> newest)
    const dayWise = [];
    for (let i = 13; i >= 0; i--) {
      const dt = new Date(Date.now() - i * 24 * 60 * 60 * 1000);
      const day = dt.toISOString().slice(0, 10);
      const label = dt.toLocaleDateString("en-IN", { day: "2-digit", month: "short" });
      const bucket = { day, label, total: 0, answered: 0, unrecognized: 0, loginRequired: 0 };
      perDayMap.set(day, bucket);
      dayWise.push(bucket);
    }

    for (const entry of logs) {
      const uKey = String(entry.userKey || entry.userId || "guest");
      uniqueSet.add(uKey);
      const dKey = String(entry.dayKey || String(entry.timestamp || "").slice(0, 10));
      if (dKey === todayKey) todayCommands += 1;
      if (entry.outcome === "unrecognized") unrecognized += 1;
      else if (entry.outcome === "login_required") loginRequired += 1;
      else answered += 1;

      const dayBucket = perDayMap.get(dKey);
      if (dayBucket) {
        dayBucket.total += 1;
        if (entry.outcome === "unrecognized") dayBucket.unrecognized += 1;
        else if (entry.outcome === "login_required") dayBucket.loginRequired += 1;
        else dayBucket.answered += 1;
      }

      if (!perUserMap.has(uKey)) {
        perUserMap.set(uKey, {
          userKey: uKey,
          userName: entry.userName || "Guest Visitor",
          userEmail: entry.userEmail || "",
          isLoggedIn: Boolean(entry.isLoggedIn),
          total: 0,
          answered: 0,
          unrecognized: 0,
          loginRequired: 0,
          lastUsedAt: entry.timestamp
        });
      }
      const uRow = perUserMap.get(uKey);
      uRow.total += 1;
      if (entry.outcome === "unrecognized") uRow.unrecognized += 1;
      else if (entry.outcome === "login_required") uRow.loginRequired += 1;
      else uRow.answered += 1;
      if (entry.timestamp && entry.timestamp > (uRow.lastUsedAt || "")) {
        uRow.lastUsedAt = entry.timestamp;
      }

      if (entry.outcome === "unrecognized") {
        const normCmd = String(entry.command || "").trim().toLowerCase();
        if (normCmd) {
          const prev = missedMap.get(normCmd) || { command: entry.command, count: 0, sampleReply: entry.reply || "", language: entry.language || "hinglish" };
          prev.count += 1;
          missedMap.set(normCmd, prev);
        }
      }
    }

    res.json({
      totals: {
        totalCommands: logs.length,
        todayCommands,
        uniqueUsers: uniqueSet.size,
        answered,
        unrecognized,
        loginRequired
      },
      dayWise,
      perUser: Array.from(perUserMap.values()).sort((a, b) => b.total - a.total).slice(0, 50),
      missedCommands: Array.from(missedMap.values()).sort((a, b) => b.count - a.count).slice(0, 30),
      recentLogs: logs.slice(0, 200)
    });
  });
  // RBAC-gated admin order search (strictly forbidden for normal customers!)
  app.get("/api/admin/orders/search", requirePerm("orders:search"), sensitiveSearchLimiter, (req, res) => {
    const q = String(req.query.q || req.query.phone || req.query.orderNumber || "").trim().toLowerCase();
    const phoneDigits = normalizePhoneKey(q);
    let matches = store.db.orders.slice().sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
    if (q) {
      matches = matches.filter((o) => {
        const orderNum = String(o.orderNumber || "").toLowerCase();
        const orderPhone = normalizePhoneKey(o.customerPhone);
        const orderEmail = String(o.customerEmail || "").toLowerCase();
        const orderName = String(o.customerName || "").toLowerCase();
        return (
          orderNum.includes(q) ||
          orderEmail.includes(q) ||
          orderName.includes(q) ||
          (phoneDigits.length >= 4 && orderPhone.includes(phoneDigits))
        );
      });
    }
    recordAudit(req.authUser, "ADMIN_ORDER_SEARCH", "orders", `Searched "${q.slice(0, 40)}" (${matches.length} hits)`);
    res.json({ orders: matches.slice(0, 100).map((o) => sanitizeOrderForSearch(enrichOrderWithPartner(o), req.authUser.role)) });
  });

  // Super Admin / Admin / Owner security monitoring log
  app.get("/api/admin/security/events", requirePerm("security:read"), (_req, res) => {
    res.json({ events: store.db.securityEvents || [] });
  });

  // Helper to normalize & query unified Audit Logs + Security Events
  const getUnifiedAuditRecords = () => {
    const rawLogs = Array.isArray(store.db.auditLogs) ? store.db.auditLogs : [];
    const normalizedLogs = rawLogs.map((entry) => {
      const inferred = inferAuditMeta(entry.action, {
        category: entry.category,
        resourceType: entry.resourceType,
        severity: entry.severity,
        result: entry.result
      });
      return {
        id: entry.id,
        actorAdminId: entry.actorAdminId || entry.actorId || null,
        actorNameSnapshot: entry.actorNameSnapshot || entry.actorName || "System",
        actorRoleSnapshot: entry.actorRoleSnapshot || entry.actorRole || "system",
        action: entry.action || "ADMIN_ACTION",
        category: inferred.category,
        resourceType: inferred.resourceType,
        resourceId: entry.resourceId || entry.target || "system",
        targetUserId: entry.targetUserId || null,
        description: entry.description || entry.details || "",
        oldValues: entry.oldValues ?? null,
        newValues: entry.newValues ?? null,
        ipAddress: entry.ipAddress || "—",
        userAgent: entry.userAgent || "",
        requestId: entry.requestId || null,
        result: inferred.result,
        severity: inferred.severity,
        timestamp: entry.timestamp || new Date().toISOString(),
        hash: entry.hash || null,
        prevHash: entry.prevHash || null
      };
    });
    // Include historical securityEvents that pre-date audit mirroring
    const existingReqIds = new Set(normalizedLogs.map((l) => l.requestId).filter(Boolean));
    const secEvents = Array.isArray(store.db.securityEvents) ? store.db.securityEvents : [];
    const secMapped = [];
    for (const ev of secEvents) {
      if (ev.requestId && existingReqIds.has(ev.requestId)) continue;
      if (ev.type === "RBAC_FORBIDDEN") continue; // Already recorded directly in auditLogs as ACCESS_DENIED
      secMapped.push({
        id: ev.id,
        actorAdminId: ev.actorId || null,
        actorNameSnapshot: ev.actorId ? ev.actorId : "Anonymous",
        actorRoleSnapshot: ev.actorRole || "anonymous",
        action: ev.type || "SECURITY_EVENT",
        category: "SECURITY",
        resourceType: "security",
        resourceId: ev.path || "api",
        targetUserId: null,
        description: ev.details || "",
        oldValues: null,
        newValues: null,
        ipAddress: ev.ipPrefix || "—",
        userAgent: "",
        requestId: ev.requestId || null,
        result: /(BLOCKED|FORBIDDEN|DENIED|IDOR|CSRF|RATE_LIMIT|TAMPER)/.test(ev.type || "")
          ? "DENIED"
          : /(FAIL|LOCKOUT|INVALID)/.test(ev.type || "")
            ? "FAILED"
            : "SUCCESS",
        severity: String(ev.severity || "").toLowerCase() === "high" || String(ev.severity || "").toLowerCase() === "critical"
          ? "CRITICAL"
          : String(ev.severity || "").toLowerCase() === "info"
            ? "INFO"
            : "WARNING",
        timestamp: ev.at || new Date().toISOString(),
        hash: null,
        prevHash: null
      });
    }
    return [...normalizedLogs, ...secMapped];
  };

  const filterAuditRecords = (list, query) => {
    const search = String(query.search || "").trim().toLowerCase();
    const adminFilter = String(query.admin || "").trim().toLowerCase();
    const actionFilter = String(query.action || "").trim().toLowerCase();
    const categoryFilter = String(query.category || "").trim().toUpperCase();
    const severityFilter = String(query.severity || "").trim().toUpperCase();
    const resultFilter = String(query.result || "").trim().toUpperCase();
    const resourceTypeFilter = String(query.resourceType || "").trim().toLowerCase();
    const dateFromMs = query.dateFrom ? Date.parse(String(query.dateFrom)) : NaN;
    const dateToRaw = query.dateTo ? String(query.dateTo) : "";
    const dateToMs = dateToRaw
      ? Date.parse(dateToRaw.length <= 10 ? `${dateToRaw}T23:59:59.999Z` : dateToRaw)
      : NaN;

    return list.filter((item) => {
      if (categoryFilter && categoryFilter !== "ALL" && item.category !== categoryFilter) return false;
      if (severityFilter && severityFilter !== "ALL" && item.severity !== severityFilter) return false;
      if (resultFilter && resultFilter !== "ALL" && item.result !== resultFilter) return false;
      if (resourceTypeFilter && resourceTypeFilter !== "all" && item.resourceType.toLowerCase() !== resourceTypeFilter) return false;
      if (adminFilter && adminFilter !== "all" && !`${item.actorAdminId || ""} ${item.actorNameSnapshot}`.toLowerCase().includes(adminFilter)) return false;
      if (actionFilter && !item.action.toLowerCase().includes(actionFilter)) return false;
      if (Number.isFinite(dateFromMs) && Date.parse(item.timestamp) < dateFromMs) return false;
      if (Number.isFinite(dateToMs) && Date.parse(item.timestamp) > dateToMs) return false;
      if (search) {
        const hay = `${item.id} ${item.actorNameSnapshot} ${item.actorRoleSnapshot} ${item.action} ${item.category} ${item.resourceType} ${item.resourceId} ${item.description} ${item.requestId || ""}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });
  };

  // Dedicated Audit Logs List API (Server-side filter, sort, pagination)
  app.get("/api/admin/audit-logs", requirePerm("audit.logs.view"), (req, res) => {
    applyPrivateNoStore(res);
    const canViewSensitive = hasPermission(req.authUser.role, "audit.logs.view_sensitive") || isSuperAdminRole(req.authUser.role);
    const allRecords = getUnifiedAuditRecords();
    const summary = {
      totalEvents: allRecords.length,
      successCount: allRecords.filter((r) => r.result === "SUCCESS").length,
      failedCount: allRecords.filter((r) => r.result === "FAILED").length,
      deniedCount: allRecords.filter((r) => r.result === "DENIED").length,
      criticalCount: allRecords.filter((r) => r.severity === "CRITICAL").length
    };
    const categories = Array.from(new Set(allRecords.map((r) => r.category))).sort();
    const resourceTypes = Array.from(new Set(allRecords.map((r) => r.resourceType))).sort();
    const admins = Array.from(new Set(allRecords.map((r) => r.actorNameSnapshot).filter(Boolean))).sort().slice(0, 60);

    const filtered = filterAuditRecords(allRecords, req.query || {});
    const sortBy = ["timestamp", "action", "category", "severity", "result", "actorNameSnapshot"].includes(String(req.query.sortBy))
      ? String(req.query.sortBy)
      : "timestamp";
    const sortDir = String(req.query.sortDir || "desc").toLowerCase() === "asc" ? 1 : -1;
    filtered.sort((a, b) => {
      const av = String(a[sortBy] || "");
      const bv = String(b[sortBy] || "");
      if (sortBy === "timestamp") return (Date.parse(av) - Date.parse(bv)) * sortDir;
      return av.localeCompare(bv) * sortDir;
    });

    const page = Math.max(1, Number.parseInt(String(req.query.page || "1"), 10) || 1);
    const limit = Math.max(5, Math.min(100, Number.parseInt(String(req.query.limit || "20"), 10) || 20));
    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / limit));
    const safePage = Math.min(page, totalPages);
    const start = (safePage - 1) * limit;
    const items = filtered.slice(start, start + limit).map((item) =>
      canViewSensitive ? item : { ...item, userAgent: "", requestId: item.requestId ? `${item.requestId.slice(0, 6)}…` : null }
    );

    res.json({
      items,
      pagination: { page: safePage, limit, total, totalPages },
      summary,
      facets: { categories, resourceTypes, admins },
      canExport: hasPermission(req.authUser.role, "audit.logs.export") || isSuperAdminRole(req.authUser.role),
      canViewSensitive
    });
  });

  // Safe CSV Export of Audit Logs (RBAC: audit.logs.export)
  app.get("/api/admin/audit-logs/export", requirePerm("audit.logs.export"), (req, res) => {
    applyPrivateNoStore(res);
    const allRecords = getUnifiedAuditRecords();
    const filtered = filterAuditRecords(allRecords, req.query || {}).sort(
      (a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp)
    );
    recordAudit(req.authUser, "AUDIT_LOG_EXPORT", "audit_logs", `Exported ${filtered.length} audit log row(s) as CSV`, {
      category: "FINANCE",
      resourceType: "export",
      result: "SUCCESS",
      severity: "WARNING"
    });
    store.save({ collections: ["auditLogs"] });

    const header = [
      "Event ID",
      "Timestamp (UTC)",
      "Admin",
      "Role",
      "Action",
      "Category",
      "Resource Type",
      "Resource ID",
      "Result",
      "Severity",
      "IP Address",
      "Request ID",
      "Description"
    ];
    const rows = filtered.slice(0, 5000).map((r) =>
      [
        r.id,
        r.timestamp,
        r.actorNameSnapshot,
        r.actorRoleSnapshot,
        r.action,
        r.category,
        r.resourceType,
        r.resourceId,
        r.result,
        r.severity,
        r.ipAddress,
        r.requestId || "",
        r.description
      ]
        .map(csvEscapeFormulaSafe)
        .join(",")
    );
    const csv = [header.map(csvEscapeFormulaSafe).join(","), ...rows].join("\r\n");
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="chuskify-audit-logs-${new Date().toISOString().slice(0, 10)}.csv"`);
    res.send(csv);
  });

  // Single Audit Log Details API
  app.get("/api/admin/audit-logs/:id", requirePerm("audit.logs.view"), (req, res) => {
    applyPrivateNoStore(res);
    const allRecords = getUnifiedAuditRecords();
    const found = allRecords.find((r) => r.id === req.params.id);
    if (!found) {
      res.status(404).json({ error: "Audit log event not found." });
      return;
    }
    const canViewSensitive = hasPermission(req.authUser.role, "audit.logs.view_sensitive") || isSuperAdminRole(req.authUser.role);
    res.json({
      event: canViewSensitive ? found : { ...found, userAgent: "[Restricted]", requestId: found.requestId ? `${found.requestId.slice(0, 6)}…` : null }
    });
  });

  // Enforce strict immutability: audit logs can never be edited or deleted via API
  const blockAuditMutation = (req, res) => {
    recordAudit(req.authUser, "AUDIT_TAMPER_ATTEMPT", req.params.id || "audit_logs", `Blocked ${req.method} attempt on immutable audit log`, {
      category: "SECURITY",
      resourceType: "security",
      result: "DENIED",
      severity: "CRITICAL"
    });
    store.save({ collections: ["auditLogs"] });
    res.status(403).json({ error: "Audit logs are immutable and cannot be modified or deleted." });
  };
  app.patch("/api/admin/audit-logs/:id", requireAuth, requireAdmin, blockAuditMutation);
  app.put("/api/admin/audit-logs/:id", requireAuth, requireAdmin, blockAuditMutation);
  app.delete("/api/admin/audit-logs/:id", requireAuth, requireAdmin, blockAuditMutation);

  // Roles & Permissions matrix API
  app.get("/api/admin/roles", requirePerm("admin.users.view"), (_req, res) => {
    applyPrivateNoStore(res);
    const users = store.db.users || [];
    const roles = Object.entries(ROLE_PERMISSIONS).map(([roleKey, permissions]) => {
      const meta = ROLE_LABELS[roleKey] || { label: roleKey, description: "" };
      return {
        key: roleKey,
        label: meta.label,
        description: meta.description,
        permissions,
        memberCount: users.filter((u) => u.role === roleKey).length
      };
    });
    res.json({ roles });
  });

  // Real-time Dashboard Analytics API (zero hardcoded production values)
  app.get("/api/admin/analytics/dashboard", requirePerm("overview:read"), (req, res) => {
    applyPrivateNoStore(res);
    const orders = Array.isArray(store.db.orders) ? store.db.orders : [];
    const users = Array.isArray(store.db.users) ? store.db.users : [];
    const tickets = Array.isArray(store.db.supportTickets) ? store.db.supportTickets : [];
    const ingredients = Array.isArray(store.db.ingredients) ? store.db.ingredients : [];
    const coupons = Array.isArray(store.db.coupons) ? store.db.coupons : [];
    const partners = Array.isArray(store.db.deliveryPartners) ? store.db.deliveryPartners : [];
    const auditLogs = getUnifiedAuditRecords();

    const now = new Date();
    const todayKey = now.toISOString().slice(0, 10);
    const weekAgoMs = now.getTime() - 7 * 24 * 60 * 60 * 1000;

    const nonCancelled = orders.filter((o) => !["Cancelled", "Rejected"].includes(o.status));
    const todayOrders = orders.filter((o) => String(o.createdAt || "").slice(0, 10) === todayKey).length;
    const pendingOrders = orders.filter((o) => ["New", "Accepted", "Preparing", "Ready", "Out for Delivery"].includes(o.status)).length;
    const completedOrders = orders.filter((o) => o.status === "Delivered").length;
    const cancelledOrders = orders.filter((o) => ["Cancelled", "Rejected"].includes(o.status)).length;
    const totalRevenue = nonCancelled.reduce((sum, o) => sum + (Number(o.totalAmount ?? o.total) || 0), 0);

    const successfulPayments = orders.filter((o) => o.paymentStatus === "Verified" || o.paymentStatus === "Paid" || (o.paymentMethod === "COD" && o.status === "Delivered")).length;
    const pendingPayments = orders.filter((o) => o.paymentStatus === "Pending" && !["Cancelled", "Rejected"].includes(o.status)).length;
    const failedPayments = orders.filter((o) => o.paymentStatus === "Rejected" || o.paymentStatus === "Failed").length;
    const refundsTotal = orders
      .filter((o) => ["Cancelled", "Rejected"].includes(o.status) && (o.walletCoinsRefunded || o.refundAmount || 0) > 0)
      .reduce((sum, o) => sum + (Number(o.refundAmount || o.walletCoinsRefunded) || 0), 0);
    const refundedOrders = orders.filter((o) => ["Cancelled", "Rejected"].includes(o.status) && o.paymentMethod === "UPI").length;

    const customers = users.filter((u) => u.role === "customer");
    const newCustomers = customers.filter((u) => {
      const ts = Date.parse(u.createdAt || "");
      return Number.isFinite(ts) && ts >= weekAgoMs;
    }).length;
    const activeCampaigns = coupons.filter((c) => c.active !== false).length + 1; // +1 for Chai Club 50 when active

    // 14-day revenue & order trend buckets
    const trend = [];
    for (let i = 13; i >= 0; i -= 1) {
      const d = new Date(now.getTime() - i * 24 * 60 * 60 * 1000);
      const key = d.toISOString().slice(0, 10);
      const label = d.toLocaleDateString("en-IN", { day: "2-digit", month: "short" });
      const dayOrders = orders.filter((o) => String(o.createdAt || "").slice(0, 10) === key);
      const dayRev = dayOrders
        .filter((o) => !["Cancelled", "Rejected"].includes(o.status))
        .reduce((sum, o) => sum + (Number(o.totalAmount ?? o.total) || 0), 0);
      trend.push({ date: key, label, orders: dayOrders.length, revenue: Math.round(dayRev) });
    }

    const recentOrders = orders
      .slice()
      .sort((a, b) => Date.parse(b.createdAt || "") - Date.parse(a.createdAt || ""))
      .slice(0, 8)
      .map((o) => sanitizeOrderForSearch(enrichOrderWithPartner(o), req.authUser.role));

    const recentTransactions = orders
      .slice()
      .sort((a, b) => Date.parse(b.updatedAt || b.createdAt || "") - Date.parse(a.updatedAt || a.createdAt || ""))
      .slice(0, 8)
      .map((o) => ({
        id: o.id,
        orderNumber: o.orderNumber,
        customerName: o.customerName,
        amount: Number(o.totalAmount ?? o.total) || 0,
        method: o.paymentMethod,
        status: o.paymentStatus,
        utrNumber: hasPermission(req.authUser.role, "finance:manage") ? o.utrNumber || "" : "",
        at: o.updatedAt || o.createdAt
      }));

    const canViewAudit = hasPermission(req.authUser.role, "audit.logs.view") || isSuperAdminRole(req.authUser.role);
    const recentActivities = canViewAudit ? auditLogs.slice(0, 8) : [];

    const alerts = [];
    const awaitingVerify = orders.filter((o) => o.paymentMethod === "UPI" && o.paymentStatus === "Pending" && !["Cancelled", "Rejected"].includes(o.status)).length;
    if (awaitingVerify > 0) alerts.push({ id: "al_upi", level: "warning", title: `${awaitingVerify} UPI payment(s) awaiting verification`, tab: "live-orders" });
    const newWaiting = orders.filter((o) => o.status === "New").length;
    if (newWaiting > 0) alerts.push({ id: "al_new", level: "critical", title: `${newWaiting} new order(s) waiting for acceptance`, tab: "live-orders" });
    const lowStock = ingredients.filter((i) => i.stockQty <= i.reorderLevel).length;
    if (lowStock > 0) alerts.push({ id: "al_stock", level: "warning", title: `${lowStock} inventory item(s) below reorder threshold`, tab: "inventory" });
    const openTickets = tickets.filter((t) => t.status === "Open").length;
    if (openTickets > 0) alerts.push({ id: "al_tkt", level: "info", title: `${openTickets} open customer support ticket(s)`, tab: "support" });
    const criticalSec = auditLogs.filter((r) => r.severity === "CRITICAL" && Date.parse(r.timestamp) >= weekAgoMs).length;
    if (criticalSec > 0 && canViewAudit) alerts.push({ id: "al_sec", level: "critical", title: `${criticalSec} critical security event(s) in the last 7 days`, tab: "audit-logs" });

    res.json({
      kpis: {
        totalOrders: orders.length,
        todayOrders,
        pendingOrders,
        completedOrders,
        cancelledOrders,
        totalRevenue: Math.round(totalRevenue),
        successfulPayments,
        pendingPayments,
        failedPayments,
        refunds: refundedOrders,
        refundsTotal: Math.round(refundsTotal),
        totalCustomers: customers.length,
        newCustomers,
        activeCampaigns,
        onlineRiders: partners.filter((p) => p.isOnline).length,
        openTickets
      },
      trend,
      paymentBreakdown: {
        successful: successfulPayments,
        pending: pendingPayments,
        failed: failedPayments
      },
      recentOrders,
      recentTransactions,
      recentActivities,
      alerts
    });
  });

  app.get("/api/admin/overview", requirePerm("overview:read"), (req, res) => {
    applyPrivateNoStore(res);
    const baseUrl = getMediaBaseUrl(req);
    const rawOverview = {
      storeSettings: store.db.storeSettings,
      festivalTheme: store.db.festivalTheme,
      festivalPresets: Object.values(FESTIVAL_PRESETS),
      heroSlides: store.db.heroSlides.slice().sort((a, b) => a.sortOrder - b.sortOrder).map((s) => toClientSlide(s, baseUrl)),
      musicLibrary: store.db.musicLibrary.map((t) => toClientTrack(t, baseUrl)),
      integrations: store.db.integrations,
      orders: store.db.orders.map(enrichOrderWithPartner),
      menuItems: store.db.menuItems.map((m) => toClientMenuItem(m, baseUrl)),
      ingredients: store.db.ingredients,
      recipes: store.db.recipes,
      suppliers: store.db.suppliers,
      deliveryPartners: store.db.deliveryPartners,
      deliveryNotices: store.db.deliveryNotices,
      coupons: store.db.coupons,
      expenses: store.db.expenses,
      auditLogs: store.db.auditLogs,
      supportTickets: store.db.supportTickets,
      stories: store.db.stories.map((st) => toClientStory(st, baseUrl)),
      banners: store.db.banners,
      users: store.db.users.map(sanitizeUser),
      first20Promo: {
        ...getFirst20Summary(),
        claims: getFirst20Promo().claims
      },
      posts: store.db.communityPosts,
      ideas: store.db.ideas,
      projects: store.db.projects,
      challenges: store.db.challenges,
      activities: store.db.activities || []
    };
    res.json(filterAdminOverviewForRole(rawOverview, req.authUser.role));
  });
  app.post("/api/admin/agents", requirePerm("roles:manage"), async (req, res) => {
    const { fullName, username, phone, password } = req.body || {};
    const cleanUsername = String(username || "").trim().toLowerCase().replace(/@chaipecharcha\.in$/, "").replace(/[^a-z0-9._-]/g, "");
    if (!fullName || cleanUsername.length < 3 || !password || String(password).length < 6) {
      res.status(400).json({ error: "Name, 3+ char username, and 6+ char password required." });
      return;
    }
    const email = `${cleanUsername}@chaipecharcha.in`;
    if (store.db.users.some((u) => u.email === email)) {
      res.status(409).json({ error: `${email} already exists.` });
      return;
    }
    const { passwordHash, salt } = hashPassword(String(password));
    const agent = {
      id: `usr_agt_${crypto.randomUUID().slice(0, 6)}`,
      fullName: String(fullName).trim(),
      username: cleanUsername,
      email,
      phone: String(phone || "9826000099").replace(/\D/g, ""),
      role: "support_agent",
      country: "India",
      preferredLanguage: "Hindi / English",
      location: "Indore Support Desk",
      bio: "Dedicated Chuskify Support Agent",
      education: "",
      professionalBackground: "Customer Support",
      skills: ["Live Chat", "Order Support"],
      interests: [],
      experience: "",
      portfolioLinks: [],
      socialLinks: {},
      languages: ["Hindi", "English"],
      followingIds: [],
      connectedIds: [],
      blockedIds: [],
      referralCode: `AGT${Math.floor(100 + Math.random() * 899)}`,
      freeChaiCredits: 0,
      walletDiscount: 0,
      walletCoins: 0,
      walletUpiId: `${cleanUsername}.wallet@chaipecharcha.in`,
      walletHistory: [],
      phoneVerified: true,
      penaltyPoints: 0,
      codCancelCount: 0,
      codBlocked: false,
      prepaidOrdersSinceCodBlock: 0,
      isBlocked: false,
      isRestricted: false,
      seenStoryIds: [],
      createdAt: (/* @__PURE__ */ new Date()).toISOString(),
      passwordHash,
      salt
    };
    store.db.users.push(agent);
    recordAudit(req.authUser, "SUPPORT_AGENT_HIRED", agent.email, `Hired ${agent.fullName}`);
    recordActivity(io, req.authUser, "admin", "SUPPORT_AGENT_HIRED", `Hired support agent ${agent.email}`);
    if (!(await commitAdminSave(res, ["users", "auditLogs", "activities"]))) return;
    res.status(201).json({ agent: sanitizeUser(agent) });
  });
  app.post("/api/admin/users/:id/wallet", requirePerm("finance:manage"), async (req, res) => {
    const target = store.db.users.find((u) => u.id === req.params.id);
    if (!target) return void res.status(404).json({ error: "User not found." });
    const coins = Number(req.body?.deltaCoins ?? req.body?.coins ?? 0);
    const reason = String(req.body?.reason || (coins >= 0 ? "Admin Wallet Credit" : "Admin Wallet Debit")).trim();
    if (!coins || Number.isNaN(coins)) return void res.status(400).json({ error: "Non-zero coin amount required." });
    creditWallet(target, coins, reason, io, true);
    recordAudit(req.authUser, "WALLET_ADJUSTED", target.email, `${coins > 0 ? "+" : ""}${coins} coins (${reason})`);
    recordActivity(io, req.authUser, "wallet", "ADMIN_WALLET_ADJUST", `${coins > 0 ? "+" : ""}${coins} coins for ${target.email}: ${reason}`);
    if (!(await commitAdminSave(res, ["users", "auditLogs", "activities"]))) return;
    res.json({ user: sanitizeUser(target) });
  });
  app.patch("/api/admin/users/:id/moderation", requirePerm("moderation:manage"), async (req, res) => {
    const target = store.db.users.find((u) => u.id === req.params.id);
    if (!target) return void res.status(404).json({ error: "User not found." });
    if (target.id === req.authUser.id && req.body?.isBlocked) {
      return void res.status(400).json({ error: "You cannot block your own active admin account." });
    }
    if (typeof req.body?.isBlocked === "boolean") {
      target.isBlocked = req.body.isBlocked;
      if (target.isBlocked && Array.isArray(store.db.sessions)) {
        store.db.sessions = store.db.sessions.filter((s) => s.userId !== target.id);
      }
    }
    if (typeof req.body?.isRestricted === "boolean") target.isRestricted = req.body.isRestricted;
    if (typeof req.body?.codBlocked === "boolean") {
      target.codBlocked = req.body.codBlocked;
      if (!target.codBlocked) {
        target.codCancelCount = 0;
        target.prepaidOrdersSinceCodBlock = 0;
      }
    }
    recordAudit(
      req.authUser,
      "USER_MODERATION_UPDATED",
      target.email,
      `Blocked=${target.isBlocked}, Restricted=${target.isRestricted}, CodBlocked=${target.codBlocked}`
    );
    recordActivity(
      io,
      req.authUser,
      "admin",
      "USER_MODERATION",
      `Updated ${target.email}: blocked=${target.isBlocked}, restricted=${target.isRestricted}, codBlocked=${target.codBlocked}`
    );
    if (!(await commitAdminSave(res, ["users", "sessions", "auditLogs", "activities"]))) return;
    emitPrivateUserEvent(io, target.id, "user:updated", { user: sanitizeUser(target) });
    res.json({ user: sanitizeUser(target) });
  });
  app.post("/api/admin/slides", requirePerm("content:manage"), async (req, res) => {
    const { title, subtitle, badgeText = "Featured", ctaLabel = "Explore", ctaRoute = "#menu-catalog", imageUrl, visualTheme = "kulhad-chai" } = req.body || {};
    if (!title || !subtitle) return void res.status(400).json({ error: "Slide title and subtitle required." });
    const slideId = `sld_${crypto.randomUUID().slice(0, 6)}`;
    const uploadedSlideImage = imageUrl
      ? await maybeUploadDataUrlToCloudinary(String(imageUrl), { folder: "chuskify/slides", publicId: slideId })
      : void 0;
    const slide = {
      id: slideId,
      title: String(title).trim(),
      subtitle: String(subtitle).trim(),
      badgeText: String(badgeText).trim(),
      ctaLabel: String(ctaLabel).trim(),
      ctaRoute: String(ctaRoute).trim(),
      imageUrl: uploadedSlideImage,
      visualTheme,
      sortOrder: store.db.heroSlides.length + 1,
      active: true
    };
    store.db.heroSlides.push(slide);
    recordAudit(req.authUser, "SLIDE_CREATED", slide.title, "Added hero slide");
    if (!(await commitAdminSave(res, ["heroSlides", "auditLogs"]))) return;
    const baseUrl = getMediaBaseUrl(req);
    io.emit("slides:updated", { heroSlides: store.db.heroSlides.filter((s) => s.active).map((s) => toClientSlide(s, baseUrl)) });
    res.status(201).json({ slide: toClientSlide(slide, baseUrl) });
  });
  app.patch("/api/admin/slides/:id", requirePerm("content:manage"), async (req, res) => {
    const slide = store.db.heroSlides.find((s) => s.id === req.params.id);
    if (!slide) return void res.status(404).json({ error: "Slide not found." });
    if (typeof req.body?.title === "string" && req.body.title.trim()) slide.title = req.body.title.trim();
    if (typeof req.body?.subtitle === "string") slide.subtitle = req.body.subtitle.trim();
    if (typeof req.body?.badgeText === "string") slide.badgeText = req.body.badgeText.trim();
    if (typeof req.body?.ctaLabel === "string" && req.body.ctaLabel.trim()) slide.ctaLabel = req.body.ctaLabel.trim();
    if (typeof req.body?.ctaRoute === "string" && req.body.ctaRoute.trim()) slide.ctaRoute = req.body.ctaRoute.trim();
    if (typeof req.body?.visualTheme === "string" && req.body.visualTheme.trim()) slide.visualTheme = req.body.visualTheme.trim();
    if (Number.isFinite(Number(req.body?.sortOrder))) slide.sortOrder = Math.max(1, Math.floor(Number(req.body.sortOrder)));
    if (typeof req.body?.active === "boolean") slide.active = req.body.active;
    if (typeof req.body?.imageUrl === "string" && !isSelfMediaUrl(req.body.imageUrl)) {
      slide.imageUrl = req.body.imageUrl
        ? await maybeUploadDataUrlToCloudinary(req.body.imageUrl, { folder: "chuskify/slides", publicId: slide.id })
        : "";
    }
    recordAudit(req.authUser, "SLIDE_UPDATED", slide.title, `Updated hero slide (active=${slide.active}, order=${slide.sortOrder})`);
    if (!(await commitAdminSave(res, ["heroSlides", "auditLogs"]))) return;
    const baseUrl = getMediaBaseUrl(req);
    io.emit("slides:updated", { heroSlides: store.db.heroSlides.slice().sort((a, b) => a.sortOrder - b.sortOrder).filter((s) => s.active).map((s) => toClientSlide(s, baseUrl)) });
    res.json({ slide: toClientSlide(slide, baseUrl) });
  });
  app.delete("/api/admin/slides/:id", requirePerm("content:manage"), async (req, res) => {
    store.db.heroSlides = store.db.heroSlides.filter((s) => s.id !== req.params.id);
    if (!(await commitAdminSave(res, ["heroSlides", "auditLogs"]))) return;
    const baseUrl = getMediaBaseUrl(req);
    io.emit("slides:updated", { heroSlides: store.db.heroSlides.filter((s) => s.active).map((s) => toClientSlide(s, baseUrl)) });
    res.json({ ok: true });
  });
  app.get("/api/music", (req, res) => {
    const baseUrl = getMediaBaseUrl(req);
    const list = (store.db.musicLibrary || []).map((t) => toClientTrack(t, baseUrl));
    res.json({ musicLibrary: list });
  });
  app.post("/api/admin/music", requirePerm("content:manage"), async (req, res) => {
    const { title, artist = "Uploaded Audio", category = "Admin Upload", audioDataUrl, audioUrl, durationSec = 45 } = req.body || {};
    const cleanTitle = String(title || "").trim();
    const rawAudio = String(audioDataUrl || audioUrl || "").trim();
    if (!cleanTitle || !rawAudio) {
      res.status(400).json({ error: "Track title and audio file are required." });
      return;
    }
    const isSafeDataAudio = /^data:(audio|video)\/[a-z0-9.+-]+;base64,/i.test(rawAudio);
    let isSafeHttpAudio = false;
    if (/^https?:\/\//i.test(rawAudio)) {
      try {
        const parsed = new URL(rawAudio);
        isSafeHttpAudio = parsed.protocol === "http:" || parsed.protocol === "https:";
      } catch {
        isSafeHttpAudio = false;
      }
    }
    if (!isSafeDataAudio && !isSafeHttpAudio) {
      res.status(400).json({ error: "Please upload a valid audio file (.mp3 / .wav) or http/https audio URL." });
      return;
    }
    if (isSafeDataAudio && rawAudio.length > 14 * 1024 * 1024) {
      res.status(400).json({ error: "Audio file must be under 10 MB." });
      return;
    }
    const track = {
      id: `trk_${crypto.randomUUID().slice(0, 6)}`,
      title: cleanTitle,
      artist: String(artist || "Admin Upload").trim() || "Admin Upload",
      category,
      isTrending: Boolean(req.body?.isTrending),
      audioDataUrl: rawAudio,
      durationSec: Number(durationSec) || 45,
      uploadedBy: req.authUser.email,
      createdAt: (/* @__PURE__ */ new Date()).toISOString()
    };
    store.db.musicLibrary.unshift(track);
    recordAudit(req.authUser, "MUSIC_UPLOADED", track.title, `${track.category}`);
    if (!(await commitAdminSave(res, ["musicLibrary", "auditLogs"]))) return;
    const baseUrl = getMediaBaseUrl(req);
    io.emit("music:updated", { musicLibrary: store.db.musicLibrary.map((t) => toClientTrack(t, baseUrl)) });
    res.status(201).json({ track: toClientTrack(track, baseUrl) });
  });
  app.patch("/api/admin/music/:id", requirePerm("content:manage"), async (req, res) => {
    const track = (store.db.musicLibrary || []).find((t) => t.id === req.params.id);
    if (!track) return void res.status(404).json({ error: "Track not found." });
    if (typeof req.body?.title === "string" && req.body.title.trim()) track.title = req.body.title.trim();
    if (typeof req.body?.artist === "string") track.artist = req.body.artist.trim() || "Admin Upload";
    if (typeof req.body?.category === "string" && req.body.category.trim()) track.category = req.body.category.trim();
    if (typeof req.body?.isTrending === "boolean") track.isTrending = req.body.isTrending;
    track.updatedAt = new Date().toISOString();
    recordAudit(req.authUser, "MUSIC_UPDATED", track.title, `${track.category}`);
    if (!(await commitAdminSave(res, ["musicLibrary", "auditLogs"]))) return;
    const baseUrl = getMediaBaseUrl(req);
    io.emit("music:updated", { musicLibrary: store.db.musicLibrary.map((t) => toClientTrack(t, baseUrl)) });
    res.json({ track: toClientTrack(track, baseUrl) });
  });
  app.delete("/api/admin/music/:id", requirePerm("content:manage"), async (req, res) => {
    store.db.musicLibrary = store.db.musicLibrary.filter((t) => t.id !== req.params.id);
    if (!(await commitAdminSave(res, ["musicLibrary"]))) return;
    const baseUrl = getMediaBaseUrl(req);
    io.emit("music:updated", { musicLibrary: store.db.musicLibrary.map((t) => toClientTrack(t, baseUrl)) });
    res.json({ ok: true });
  });
  const ALLOWED_SOCIAL_PLATFORMS = /* @__PURE__ */ new Set([
    "instagram",
    "facebook",
    "youtube",
    "whatsapp",
    "twitter",
    "linkedin",
    "threads",
    "telegram",
    "website"
  ]);
  const sanitizeSocialLinkUrl = (raw, platform = "website") => {
    const str = String(raw || "").trim();
    if (!str) return "";
    if (/^(javascript|data|vbscript|file):/i.test(str)) return "";
    if (platform === "whatsapp" && /^\+?[\d\s\-()]{8,16}$/.test(str)) {
      const digits = str.replace(/\D/g, "");
      if (digits.length >= 10 && digits.length <= 15) {
        const withCc = digits.length === 10 ? `91${digits}` : digits;
        return `https://wa.me/${withCc}`;
      }
    }
    if (str.startsWith("@") && !str.includes("/")) {
      const handle = str.slice(1).replace(/[^a-zA-Z0-9._-]/g, "");
      if (handle.length >= 2) {
        switch (platform) {
          case "instagram":
            return `https://instagram.com/${handle}`;
          case "youtube":
            return `https://youtube.com/@${handle}`;
          case "twitter":
            return `https://x.com/${handle}`;
          case "threads":
            return `https://threads.net/@${handle}`;
          case "telegram":
            return `https://t.me/${handle}`;
          case "facebook":
            return `https://facebook.com/${handle}`;
          case "linkedin":
            return `https://linkedin.com/in/${handle}`;
          default:
            break;
        }
      }
    }
    const candidate = /^https?:\/\//i.test(str) ? str : str.includes(".") ? `https://${str}` : "";
    if (!candidate) return "";
    try {
      const parsed = new URL(candidate);
      if ((parsed.protocol === "http:" || parsed.protocol === "https:") && parsed.hostname.includes(".")) {
        return parsed.toString().slice(0, 500);
      }
    } catch {
      return "";
    }
    return "";
  };
  const DEFAULT_PLATFORM_LABELS = {
    instagram: "Instagram",
    facebook: "Facebook",
    youtube: "YouTube",
    whatsapp: "WhatsApp",
    twitter: "X (Twitter)",
    linkedin: "LinkedIn",
    threads: "Threads",
    telegram: "Telegram",
    website: "Website"
  };
  app.get("/api/social-links", (_req, res) => {
    const list = Array.isArray(store.db.storeSettings?.socialLinks) ? store.db.storeSettings.socialLinks : [];
    res.json({ socialLinks: list });
  });
  app.post("/api/admin/social-links", requirePerm("store:manage"), async (req, res) => {
    const platformRaw = String(req.body?.platform || "website").trim().toLowerCase();
    const platform = ALLOWED_SOCIAL_PLATFORMS.has(platformRaw) ? platformRaw : "website";
    const safeUrl = sanitizeSocialLinkUrl(req.body?.url, platform);
    if (!safeUrl) {
      res.status(400).json({ error: "Valid social URL, @handle, or WhatsApp number is required (e.g. https://instagram.com/yourpage)." });
      return;
    }
    const label = String(req.body?.label || DEFAULT_PLATFORM_LABELS[platform] || platform).trim().slice(0, 40) || DEFAULT_PLATFORM_LABELS[platform] || platform;
    if (!Array.isArray(store.db.storeSettings.socialLinks)) {
      store.db.storeSettings.socialLinks = [];
    }
    const entry = {
      id: `soc_${crypto.randomUUID().slice(0, 8)}`,
      platform,
      label,
      url: safeUrl
    };
    store.db.storeSettings.socialLinks.push(entry);
    recordAudit(req.authUser, "SOCIAL_LINK_ADDED", label, `${platform}: ${safeUrl}`);
    if (!(await commitAdminSave(res, ["storeSettings", "auditLogs"]))) return;
    io.emit("store:updated", { storeSettings: store.db.storeSettings });
    res.status(201).json({
      socialLink: entry,
      socialLinks: store.db.storeSettings.socialLinks,
      storeSettings: store.db.storeSettings
    });
  });
  app.patch("/api/admin/social-links/:id", requirePerm("store:manage"), async (req, res) => {
    const list = Array.isArray(store.db.storeSettings.socialLinks) ? store.db.storeSettings.socialLinks : [];
    const target = list.find((item) => item.id === req.params.id);
    if (!target) {
      res.status(404).json({ error: "Social link not found." });
      return;
    }
    const platformRaw = String(req.body?.platform || target.platform || "website").trim().toLowerCase();
    const platform = ALLOWED_SOCIAL_PLATFORMS.has(platformRaw) ? platformRaw : "website";
    const safeUrl = sanitizeSocialLinkUrl(req.body?.url ?? target.url, platform);
    if (!safeUrl) {
      res.status(400).json({ error: "Valid http/https URL, @handle, or WhatsApp number is required." });
      return;
    }
    target.platform = platform;
    target.url = safeUrl;
    if (typeof req.body?.label === "string") {
      target.label = req.body.label.trim().slice(0, 40) || DEFAULT_PLATFORM_LABELS[platform] || platform;
    }
    recordAudit(req.authUser, "SOCIAL_LINK_UPDATED", target.label, `${target.platform}: ${target.url}`);
    if (!(await commitAdminSave(res, ["storeSettings", "auditLogs"]))) return;
    io.emit("store:updated", { storeSettings: store.db.storeSettings });
    res.json({
      socialLink: target,
      socialLinks: store.db.storeSettings.socialLinks,
      storeSettings: store.db.storeSettings
    });
  });
  app.delete("/api/admin/social-links/:id", requirePerm("store:manage"), async (req, res) => {
    const list = Array.isArray(store.db.storeSettings.socialLinks) ? store.db.storeSettings.socialLinks : [];
    const idx = list.findIndex((item) => item.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: "Social link not found." });
      return;
    }
    const [removed] = list.splice(idx, 1);
    store.db.storeSettings.socialLinks = list;
    recordAudit(req.authUser, "SOCIAL_LINK_DELETED", removed?.label || req.params.id, removed?.url || "");
    if (!(await commitAdminSave(res, ["storeSettings", "auditLogs"]))) return;
    io.emit("store:updated", { storeSettings: store.db.storeSettings });
    res.json({
      deletedId: req.params.id,
      socialLinks: store.db.storeSettings.socialLinks,
      storeSettings: store.db.storeSettings
    });
  });

  // Trust & Business Registrations (Udyam, FSSAI, GST, MSME, etc.) — Admin-managed, shown ONLY on dedicated footer-linked /registrations page
  const ALLOWED_REG_CATEGORIES = new Set([
    "Udyam Registration",
    "FSSAI License",
    "GST Registration",
    "MSME Certificate",
    "Shop & Establishment",
    "Trademark",
    "ISO Certification",
    "Other Legal Document"
  ]);
  const sanitizeDocUrl = (raw) => {
    const val = String(raw || "").trim();
    if (!val) return "";
    try {
      const parsed = new URL(val);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return parsed.toString();
      }
      return "";
    } catch {
      return "";
    }
  };
  const getNormalizedRegistrations = () => {
    const raw = Array.isArray(store.db.storeSettings?.trustRegistrations)
      ? store.db.storeSettings.trustRegistrations
      : [];
    return [...raw].sort((a, b) => Number(a.sortOrder || 0) - Number(b.sortOrder || 0));
  };
  app.get("/api/registrations", (_req, res) => {
    const visible = getNormalizedRegistrations().filter((item) => item && item.isVisible !== false);
    res.json({ registrations: visible });
  });
  app.get("/api/admin/registrations", requirePerm("store:manage"), (_req, res) => {
    res.json({ registrations: getNormalizedRegistrations() });
  });
  app.post("/api/admin/registrations", requirePerm("store:manage"), async (req, res) => {
    const title = String(req.body?.title || "").trim().slice(0, 120);
    if (!title) {
      res.status(400).json({ error: "Registration / certificate title is required." });
      return;
    }
    const categoryRaw = String(req.body?.category || "Udyam Registration").trim();
    const category = ALLOWED_REG_CATEGORIES.has(categoryRaw) ? categoryRaw : "Other Legal Document";
    const registrationNumber = String(req.body?.registrationNumber || "").trim().slice(0, 80);
    const issuingAuthority = String(req.body?.issuingAuthority || "").trim().slice(0, 120);
    const issuedDate = String(req.body?.issuedDate || "").trim().slice(0, 40);
    const validUntil = String(req.body?.validUntil || "").trim().slice(0, 40);
    const description = String(req.body?.description || "").trim().slice(0, 500);
    const rawDocUrl = String(req.body?.documentUrl || "").trim();
    const documentUrl = sanitizeDocUrl(rawDocUrl);
    if (rawDocUrl && !documentUrl) {
      res.status(400).json({ error: "Certificate link must start with https:// or http://" });
      return;
    }
    if (!Array.isArray(store.db.storeSettings.trustRegistrations)) {
      store.db.storeSettings.trustRegistrations = [];
    }
    const entry = {
      id: `reg_${crypto.randomUUID().slice(0, 8)}`,
      title,
      category,
      registrationNumber,
      issuingAuthority,
      issuedDate,
      validUntil,
      description,
      documentUrl,
      isVerified: req.body?.isVerified !== false,
      isVisible: req.body?.isVisible !== false,
      sortOrder: Number.isFinite(Number(req.body?.sortOrder))
        ? Number(req.body.sortOrder)
        : store.db.storeSettings.trustRegistrations.length + 1,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    store.db.storeSettings.trustRegistrations.push(entry);
    recordAudit(req.authUser, "REGISTRATION_ADDED", title, `${category}${registrationNumber ? ` · ${registrationNumber}` : ""}`);
    if (!(await commitAdminSave(res, ["storeSettings", "auditLogs"]))) return;
    io.emit("store:updated", { storeSettings: store.db.storeSettings });
    res.status(201).json({
      registration: entry,
      registrations: getNormalizedRegistrations()
    });
  });
  app.patch("/api/admin/registrations/:id", requirePerm("store:manage"), async (req, res) => {
    const list = Array.isArray(store.db.storeSettings.trustRegistrations)
      ? store.db.storeSettings.trustRegistrations
      : [];
    const target = list.find((item) => item.id === req.params.id);
    if (!target) {
      res.status(404).json({ error: "Registration record not found." });
      return;
    }
    if (typeof req.body?.title === "string") {
      const t = req.body.title.trim().slice(0, 120);
      if (!t) {
        res.status(400).json({ error: "Title cannot be empty." });
        return;
      }
      target.title = t;
    }
    if (typeof req.body?.category === "string") {
      const c = req.body.category.trim();
      target.category = ALLOWED_REG_CATEGORIES.has(c) ? c : "Other Legal Document";
    }
    if (typeof req.body?.registrationNumber === "string") {
      target.registrationNumber = req.body.registrationNumber.trim().slice(0, 80);
    }
    if (typeof req.body?.issuingAuthority === "string") {
      target.issuingAuthority = req.body.issuingAuthority.trim().slice(0, 120);
    }
    if (typeof req.body?.issuedDate === "string") {
      target.issuedDate = req.body.issuedDate.trim().slice(0, 40);
    }
    if (typeof req.body?.validUntil === "string") {
      target.validUntil = req.body.validUntil.trim().slice(0, 40);
    }
    if (typeof req.body?.description === "string") {
      target.description = req.body.description.trim().slice(0, 500);
    }
    if (typeof req.body?.documentUrl === "string") {
      const rawUrl = req.body.documentUrl.trim();
      const safe = sanitizeDocUrl(rawUrl);
      if (rawUrl && !safe) {
        res.status(400).json({ error: "Certificate link must start with https:// or http://" });
        return;
      }
      target.documentUrl = safe;
    }
    if (typeof req.body?.isVerified === "boolean") target.isVerified = req.body.isVerified;
    if (typeof req.body?.isVisible === "boolean") target.isVisible = req.body.isVisible;
    if (Number.isFinite(Number(req.body?.sortOrder))) target.sortOrder = Number(req.body.sortOrder);
    target.updatedAt = new Date().toISOString();
    recordAudit(req.authUser, "REGISTRATION_UPDATED", target.title, target.category);
    if (!(await commitAdminSave(res, ["storeSettings", "auditLogs"]))) return;
    io.emit("store:updated", { storeSettings: store.db.storeSettings });
    res.json({
      registration: target,
      registrations: getNormalizedRegistrations()
    });
  });
  app.delete("/api/admin/registrations/:id", requirePerm("store:manage"), async (req, res) => {
    const list = Array.isArray(store.db.storeSettings.trustRegistrations)
      ? store.db.storeSettings.trustRegistrations
      : [];
    const idx = list.findIndex((item) => item.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: "Registration record not found." });
      return;
    }
    const [removed] = list.splice(idx, 1);
    store.db.storeSettings.trustRegistrations = list;
    recordAudit(req.authUser, "REGISTRATION_DELETED", removed?.title || req.params.id, removed?.category || "");
    if (!(await commitAdminSave(res, ["storeSettings", "auditLogs"]))) return;
    io.emit("store:updated", { storeSettings: store.db.storeSettings });
    res.json({
      deletedId: req.params.id,
      registrations: getNormalizedRegistrations()
    });
  });

  app.patch("/api/admin/store-settings", requirePerm("store:manage"), async (req, res) => {
    const s = store.db.storeSettings;
    if (typeof req.body?.isKitchenOpen === "boolean") s.isKitchenOpen = req.body.isKitchenOpen;
    if (typeof req.body?.isPaused === "boolean") s.isPaused = req.body.isPaused;
    if (typeof req.body?.pauseReason === "string") s.pauseReason = req.body.pauseReason;
    if (typeof req.body?.openTime === "string") s.openTime = req.body.openTime;
    if (typeof req.body?.closeTime === "string") s.closeTime = req.body.closeTime;
    if (typeof req.body?.minOrderSubtotal === "number") s.minOrderSubtotal = Math.max(0, req.body.minOrderSubtotal);
    if (typeof req.body?.deliveryFee === "number") s.deliveryFee = Math.max(0, req.body.deliveryFee);
    if (typeof req.body?.freeDeliveryAbove === "number") s.freeDeliveryAbove = Math.max(0, req.body.freeDeliveryAbove);
    if (typeof req.body?.upiVpa === "string") s.upiVpa = req.body.upiVpa.trim();
    if (typeof req.body?.upiPayeeName === "string") s.upiPayeeName = req.body.upiPayeeName.trim();
    if (Array.isArray(req.body?.socialLinks)) {
      const cleaned = [];
      for (const item of req.body.socialLinks) {
        if (!item || typeof item !== "object") continue;
        const platformRaw = String(item.platform || "website").trim().toLowerCase();
        const platform = ALLOWED_SOCIAL_PLATFORMS.has(platformRaw) ? platformRaw : "website";
        const safeUrl = sanitizeSocialLinkUrl(item.url, platform);
        if (!safeUrl) {
          res.status(400).json({ error: `Invalid social URL for "${item.label || platform}": ${item.url || "(empty)"}` });
          return;
        }
        const label = String(item.label || DEFAULT_PLATFORM_LABELS[platform] || platform).trim().slice(0, 40) || platform;
        const id = String(item.id || `soc_${crypto.randomUUID().slice(0, 8)}`).trim().slice(0, 32);
        cleaned.push({ id, platform, label, url: safeUrl });
      }
      s.socialLinks = cleaned;
    }
    recordAudit(req.authUser, "STORE_SETTINGS_UPDATED", "Kitchen Hub", `Open=${s.isKitchenOpen}, Paused=${s.isPaused}, SocialLinks=${(s.socialLinks || []).length}`);
    if (!(await commitAdminSave(res, ["storeSettings", "auditLogs"]))) return;
    io.emit("store:updated", { storeSettings: s });
    res.json({ storeSettings: s });
  });
  const handleThemeUpdate = async (req, res) => {
    const presetKey = req.body?.presetKey;
    if (presetKey && FESTIVAL_PRESETS[presetKey]) {
      store.db.festivalTheme = { ...FESTIVAL_PRESETS[presetKey] };
    }
    if (typeof req.body?.taglineBanner === "string") store.db.festivalTheme.taglineBanner = req.body.taglineBanner.trim();
    if (typeof req.body?.greetingText === "string") store.db.festivalTheme.greetingText = req.body.greetingText.trim();
    if (req.body?.surfaceMode === "warm-paper" || req.body?.surfaceMode === "night-tapri") {
      store.db.festivalTheme.surfaceMode = req.body.surfaceMode;
    }
    recordAudit(req.authUser, "FESTIVAL_THEME_UPDATED", store.db.festivalTheme.name, store.db.festivalTheme.taglineBanner);
    recordActivity(io, req.authUser, "admin", "THEME_UPDATED", `Activated 3D Festival Theme: ${store.db.festivalTheme.name}`);
    if (!(await commitAdminSave(res, ["festivalTheme", "auditLogs", "activities"]))) return;
    io.emit("theme:updated", { festivalTheme: store.db.festivalTheme });
    res.json({ festivalTheme: store.db.festivalTheme });
  };
  app.patch("/api/admin/theme", requirePerm("store:manage"), handleThemeUpdate);
  app.post("/api/admin/theme", requirePerm("store:manage"), handleThemeUpdate);
  app.patch("/api/admin/integrations", requirePerm("store:manage"), async (req, res) => {
    Object.assign(store.db.integrations, req.body || {});
    recordAudit(req.authUser, "INTEGRATIONS_UPDATED", "Platform Settings", "Updated operational thresholds");
    if (!(await commitAdminSave(res, ["integrations", "auditLogs"]))) return;
    res.json({ integrations: store.db.integrations });
  });
  app.post("/api/admin/orders/:id/verify-payment", requirePerm("payments:verify"), (req, res) => {
    const order = store.db.orders.find((o) => o.id === req.params.id);
    if (!order) return void res.status(404).json({ error: "Order not found." });
    const status = req.body?.status === "Rejected" ? "Rejected" : "Verified";
    order.paymentStatus = status;
    order.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
    let coinsReturned = 0;
    if (status === "Rejected") {
      order.paymentDeclinedMessage = "Aapka payment decline ho gaya hai (UTR verify nahi ho paya).";
      coinsReturned = refundOrderWalletCoins(
        order,
        `Refunded Wallet Coins (UTR Declined on ${order.orderNumber})`,
        io
      );
      const declinedUser = resolveUserByOrder(order);
      if (declinedUser) {
        notifyUser(
          {
            userId: declinedUser.id,
            title: "Payment Declined",
            body: `Order ${order.orderNumber}: Aapka payment decline ho gaya hai.${coinsReturned > 0 ? ` ${coinsReturned} Wallet Coins aapke account me return kar diye gaye hain.` : ""}`,
            category: "payments",
            eventType: "payment_declined",
            priority: "high",
            route: "/orders",
            relatedEntityId: order.id
          },
          io
        );
      }
    } else {
      order.paymentDeclinedMessage = void 0;
      const payUser = resolveUserByOrder(order);
      if (payUser) {
        notifyUser(
          {
            userId: payUser.id,
            title: `Payment Verified: ${order.orderNumber}`,
            body: `Aapka UPI payment (₹${order.totalAmount}) verify ho gaya hai! Kitchen ab order accept karega.`,
            category: "payments",
            eventType: "payment_verified",
            priority: "high",
            route: "/orders",
            relatedEntityId: order.id,
            idempotencyKey: `payment_verified:${order.id}`
          },
          io
        );
      }
    }
    if (!Array.isArray(order.statusHistory)) order.statusHistory = [];
    order.statusHistory.push({
      status: `Payment ${status}`,
      at: order.updatedAt,
      note: status === "Rejected" ? "Aapka payment decline ho gaya hai (UTR Rejected)" : `Checked by ${req.authUser.fullName}`
    });
    recordAudit(req.authUser, "UPI_PAYMENT_CHECK", order.orderNumber, `Marked UTR ${order.utrNumber || ""} as ${status}`);
    store.save({ collections: ORDER_HOT_COLLECTIONS });
    emitOrderEvent("order:updated", order);
    res.json({ order: enrichOrderWithPartner(order), coinsReturned });
  });
  app.post("/api/admin/orders/:id/status", requirePerm("orders:manage"), (req, res) => {
    const order = store.db.orders.find((o) => o.id === req.params.id);
    if (!order) return void res.status(404).json({ error: "Order not found." });
    const nextStatus = req.body?.status;
    const adminNote = typeof req.body?.note === "string" ? req.body.note.trim() : "";
    const source = req.body?.source === "kitchen" ? "kitchen" : "admin";
    const isFinalized = ["Cancelled", "Rejected", "Delivered"].includes(order.status);
    if (isFinalized && (nextStatus || req.body?.kitchenDispatched || typeof req.body?.prepExtraMins === "number")) {
      res.status(400).json({ error: `Cannot modify status of a ${order.status} order.` });
      return;
    }
    if (nextStatus === "Accepted" && order.paymentMethod === "UPI" && order.paymentStatus !== "Verified") {
      res.status(400).json({ error: "Verify UPI UTR payment before accepting this order." });
      return;
    }
    if (nextStatus === "Out for Delivery" && !order.deliveryPartnerId) {
      res.status(400).json({ error: "Assign a delivery partner first before dispatching / marking Out for Delivery." });
      return;
    }
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    const appendAdminMessage = (text) => {
      if (!text) return;
      if (!Array.isArray(order.adminMessages)) order.adminMessages = [];
      order.adminMessages.push({
        id: `omsg_${crypto.randomUUID().slice(0, 8)}`,
        text,
        senderName: req.authUser.fullName,
        source,
        at: nowIso
      });
      order.adminReply = text;
    };
    if (nextStatus) {
      order.status = nextStatus;
      if (nextStatus === "Rejected") {
        order.cancelReason = adminNote || "Order rejected by kitchen / admin";
        if (adminNote) appendAdminMessage(adminNote);
        refundOrderWalletCoins(
          order,
          `Refunded Wallet Coins (Order Rejected ${order.orderNumber})`,
          io
        );
        if (order.paymentMethod === "UPI" && order.paymentStatus === "Verified") {
          order.refundStatus = "Requested";
          order.refundAmount = order.totalAmount;
        }
      } else if (adminNote) {
        appendAdminMessage(adminNote);
      }
      if (!Array.isArray(order.statusHistory)) order.statusHistory = [];
      order.statusHistory.push({ status: nextStatus, at: nowIso, note: adminNote || void 0 });
      if (nextStatus === "Ready" || nextStatus === "Out for Delivery") {
        order.kitchenDispatched = true;
        if (!order.kitchenDispatchedAt) order.kitchenDispatchedAt = nowIso;
      }
      const statusUser = resolveUserByOrder(order);
      if (statusUser) {
        notifyUser(
          {
            userId: statusUser.id,
            title: `Order ${order.orderNumber}: ${nextStatus}`,
            body: adminNote || `Your order is now ${nextStatus}.`,
            category: nextStatus === "Out for Delivery" || nextStatus === "Delivered" ? "delivery" : "orders",
            eventType: `order_status_${String(nextStatus).toLowerCase().replace(/\s+/g, "_")}`,
            priority: "high",
            route: "/orders",
            relatedEntityId: order.id
          },
          io
        );
      }
    } else if (adminNote) {
      appendAdminMessage(adminNote);
      if (!Array.isArray(order.statusHistory)) order.statusHistory = [];
      order.statusHistory.push({ status: order.status, at: nowIso, note: adminNote });
      const msgUser = resolveUserByOrder(order);
      if (msgUser) {
        notifyUser(
          {
            userId: msgUser.id,
            title: `Message on Order ${order.orderNumber}`,
            body: adminNote,
            category: "orders",
            eventType: "order_admin_message",
            priority: "normal",
            route: "/orders",
            relatedEntityId: order.id
          },
          io
        );
      }
    }
    if (req.body?.kitchenDispatched === true) {
      if (!order.deliveryPartnerId) {
        res.status(400).json({ error: "Assign a delivery partner first before dispatching." });
        return;
      }
      order.kitchenDispatched = true;
      if (!order.kitchenDispatchedAt) order.kitchenDispatchedAt = nowIso;
    }
    if (typeof req.body?.prepExtraMins === "number") {
      order.prepExtraMins = Math.max(-10, Math.min(60, (order.prepExtraMins || 0) + req.body.prepExtraMins));
      order.etaMins = Math.max(5, (order.etaMins || 15) + req.body.prepExtraMins);
    }
    if (req.body?.refundStatus) {
      order.refundStatus = req.body.refundStatus;
      order.refundAmount = Number(req.body.refundAmount || order.totalAmount);
      if (["Processed", "Refunded", "Completed"].includes(order.refundStatus)) {
        adjustOrderOnReversal(order, `Refunded (${order.refundStatus})`, io);
        reverseOrderFromIpp(order, `Refunded (${order.refundStatus})`, io);
      }
    }
    order.updatedAt = nowIso;
    if (nextStatus === "Delivered") {
      syncOrderToChaiClub(order, io, chaiClubHelpers);
      syncOrderToIpp(order, io);
    } else if (nextStatus === "Rejected" || nextStatus === "Cancelled") {
      adjustOrderOnReversal(order, `Order ${nextStatus}`, io);
      reverseOrderFromIpp(order, `Order ${nextStatus}`, io);
    }
    recordAudit(req.authUser, "ORDER_STATUS_CHANGED", order.orderNumber, `Status=${order.status}`);
    store.save({ collections: ORDER_HOT_COLLECTIONS });
    emitOrderEvent("order:updated", order, true);
    res.json({ order: enrichOrderWithPartner(order) });
  });
  app.post("/api/admin/orders/:id/dispatch", requirePerm("orders:manage"), (req, res) => {
    const order = store.db.orders.find((o) => o.id === req.params.id);
    if (!order) return void res.status(404).json({ error: "Order not found." });
    if (["Cancelled", "Rejected", "Delivered"].includes(order.status)) {
      res.status(400).json({ error: `Cannot dispatch a ${order.status} order.` });
      return;
    }
    if (!order.deliveryPartnerId) {
      res.status(400).json({ error: "Assign a delivery partner first before dispatching this order." });
      return;
    }
    if (order.paymentMethod === "UPI" && order.paymentStatus !== "Verified") {
      res.status(400).json({ error: "Verify UPI UTR payment before dispatching this order." });
      return;
    }
    const nowIso = (/* @__PURE__ */ new Date()).toISOString();
    order.kitchenDispatched = true;
    order.kitchenDispatchedAt = nowIso;
    if (order.status === "New" || order.status === "Accepted" || order.status === "Preparing") {
      order.status = "Ready";
    }
    order.updatedAt = nowIso;
    if (!Array.isArray(order.statusHistory)) order.statusHistory = [];
    order.statusHistory.push({
      status: "Dispatched from Kitchen",
      at: nowIso,
      note: `Dispatched to ${order.deliveryPartnerName || "rider"} by ${req.authUser.fullName}`
    });
    recordAudit(req.authUser, "ORDER_DISPATCHED", order.orderNumber, "Kitchen dispatched order for rider pickup");
    const dispatchedUser = resolveUserByOrder(order);
    if (dispatchedUser) {
      notifyUser(
        {
          userId: dispatchedUser.id,
          title: `Kitchen Dispatched: ${order.orderNumber}`,
          body: `Garma-garam order ready hai aur ${order.deliveryPartnerName || "delivery partner"} ko dispatch ho chuka hai!`,
          category: "delivery",
          eventType: "order_dispatched",
          priority: "high",
          route: "/orders",
          relatedEntityId: order.id,
          idempotencyKey: `order_dispatched:${order.id}`
        },
        io
      );
    }
    const dispatchedPartner = store.db.deliveryPartners.find((p) => p.id === order.deliveryPartnerId);
    const partnerUser = resolveUserByPartner(dispatchedPartner);
    if (partnerUser) {
      notifyUser(
        {
          userId: partnerUser.id,
          title: `Pickup Ready: ${order.orderNumber}`,
          body: `Order ${order.orderNumber} (${order.area}) kitchen se pickup ke liye ready hai.`,
          category: "delivery",
          eventType: "rider_pickup_ready",
          priority: "urgent",
          route: "/delivery-partner",
          relatedEntityId: order.id
        },
        io
      );
    }
    store.save({ collections: ORDER_HOT_COLLECTIONS });
    emitOrderEvent("order:updated", order, true);
    res.json({ order: enrichOrderWithPartner(order) });
  });
  const handleAssignRider = (req, res) => {
    const order = store.db.orders.find((o) => o.id === req.params.id);
    const partner = store.db.deliveryPartners.find((p) => p.id === req.body?.partnerId);
    if (!order || !partner) return void res.status(404).json({ error: "Order or partner not found." });
    if (["Cancelled", "Rejected", "Delivered"].includes(order.status)) {
      res.status(400).json({ error: `Cannot assign partner to a ${order.status} order.` });
      return;
    }
    if (!partner.isOnline) {
      res.status(400).json({
        error: `${partner.name} is currently Offline. Only online delivery partners can receive orders.`
      });
      return;
    }
    if (order.deliveryPartnerId && order.deliveryPartnerId !== partner.id) {
      const prev = store.db.deliveryPartners.find((p) => p.id === order.deliveryPartnerId);
      if (prev) prev.activeOrderIds = prev.activeOrderIds.filter((id) => id !== order.id);
    }
    order.deliveryPartnerId = partner.id;
    order.deliveryPartnerName = partner.name;
    order.deliveryPartnerPhone = partner.phone;
    order.deliveryPartnerVehicleNumber = partner.vehicleNumber;
    order.deliveryStage = "Assigned";
    order.updatedAt = (/* @__PURE__ */ new Date()).toISOString();
    if (!partner.activeOrderIds.includes(order.id)) partner.activeOrderIds.push(order.id);
    if (!Array.isArray(order.statusHistory)) order.statusHistory = [];
    order.statusHistory.push({
      status: `Assigned to ${partner.name}`,
      at: order.updatedAt
    });
    recordAudit(req.authUser, "RIDER_ASSIGNED", order.orderNumber, `Assigned ${partner.name}`);
    const assignedCustomer = resolveUserByOrder(order);
    if (assignedCustomer) {
      notifyUser(
        {
          userId: assignedCustomer.id,
          title: `Rider Assigned: ${partner.name} 🛵`,
          body: `Order ${order.orderNumber} assigned to ${partner.name}${partner.vehicleNumber ? ` (${partner.vehicleNumber})` : ""}. Call option ab Order Status me active hai.`,
          category: "delivery",
          eventType: "rider_assigned",
          priority: "high",
          route: "/orders",
          relatedEntityId: order.id
        },
        io
      );
    }
    const riderUser = resolveUserByPartner(partner);
    if (riderUser) {
      notifyUser(
        {
          userId: riderUser.id,
          title: `New Delivery Assigned: ${order.orderNumber}`,
          body: `${order.customerName} · ${order.area} · ₹${order.totalAmount} (${order.paymentMethod})`,
          category: "delivery",
          eventType: "rider_order_assigned",
          priority: "urgent",
          route: "/delivery-partner",
          relatedEntityId: order.id
        },
        io
      );
    }
    store.save({ collections: ORDER_HOT_COLLECTIONS });
    emitPartnersUpdate(io);
    emitOrderEvent("order:updated", order, true);
    res.json({ order: enrichOrderWithPartner(order) });
  };
  app.post("/api/admin/orders/:id/assign", requirePerm("delivery:manage"), handleAssignRider);
  app.post("/api/admin/orders/:id/assign-rider", requirePerm("delivery:manage"), handleAssignRider);
  const sanitizeMenuImageUrl = (raw) => {
    const val = String(raw || "").trim();
    if (!val) return void 0;
    if (/^https?:\/\//i.test(val) || val.startsWith("/assets/")) return val.slice(0, 1200);
    if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(val) && val.length <= 6_000_000) {
      return val;
    }
    return void 0;
  };
  const sanitizeTimeHHMM = (raw) => {
    const s = String(raw || "").trim();
    return /^([01]\d|2[0-3]):[0-5]\d$/.test(s) ? s : "";
  };
  const normalizeMenuVariants = (input) => {
    if (Array.isArray(input)) {
      return input
        .map((v) => ({
          name: String(v?.name || "").trim().slice(0, 60),
          priceDelta: Number.isFinite(Number(v?.priceDelta)) ? Number(v.priceDelta) : 0
        }))
        .filter((v) => v.name.length > 0);
    }
    if (typeof input === "string") {
      return input
        .split(",")
        .map((chunk) => chunk.trim())
        .filter(Boolean)
        .map((chunk) => {
          const [rawName, rawDelta] = chunk.split(":");
          const name = String(rawName || "").trim().slice(0, 60);
          const priceDelta = Number.isFinite(Number(rawDelta)) ? Number(rawDelta) : 0;
          return { name, priceDelta };
        })
        .filter((v) => v.name.length > 0);
    }
    return [];
  };
  const normalizeMenuAddons = (input) => {
    if (Array.isArray(input)) {
      return input
        .map((a) => ({
          name: String(a?.name || "").trim().slice(0, 60),
          price: Math.max(0, Number.isFinite(Number(a?.price)) ? Number(a.price) : 0)
        }))
        .filter((a) => a.name.length > 0);
    }
    if (typeof input === "string") {
      return input
        .split(",")
        .map((chunk) => chunk.trim())
        .filter(Boolean)
        .map((chunk) => {
          const [rawName, rawPrice] = chunk.split(":");
          const name = String(rawName || "").trim().slice(0, 60);
          const price = Math.max(0, Number.isFinite(Number(rawPrice)) ? Number(rawPrice) : 0);
          return { name, price };
        })
        .filter((a) => a.name.length > 0);
    }
    return [];
  };

  app.post("/api/admin/menu", requirePerm("menu:manage"), async (req, res) => {
    const body = req.body || {};
    const name = String(body.name || "").trim();
    const category = String(body.category || "").trim();
    const price = Number(body.price);
    if (!name || !category || !Number.isFinite(price) || price <= 0) {
      res.status(400).json({ error: "Item name, category, and positive selling price are required." });
      return;
    }
    const rawOriginal = body.originalPrice !== void 0 && body.originalPrice !== "" ? Number(body.originalPrice) : void 0;
    const originalPrice = Number.isFinite(rawOriginal) && rawOriginal > 0 ? Math.max(price, rawOriginal) : void 0;
    const foodCost = Math.max(0, Number.isFinite(Number(body.foodCost)) ? Number(body.foodCost) : 15);
    const prepTimeMins = Math.max(1, Math.min(180, Number.isFinite(Number(body.prepTimeMins)) ? Number(body.prepTimeMins) : 8));
    const stockQty = Math.max(0, Number.isFinite(Number(body.stockQty)) ? Number(body.stockQty) : 50);
    const skuInput = String(body.sku || "").trim().toUpperCase();
    const sku = skuInput || `ITN-${Math.floor(100 + Math.random() * 899)}`;
    const slotTags = Array.isArray(body.slotTags) && body.slotTags.length > 0
      ? body.slotTags.map((s) => String(s).trim()).filter(Boolean)
      : [...store.db.storeSettings.slots];
    const itemId = `item_${crypto.randomUUID().slice(0, 8)}`;
    const safeMenuImg = sanitizeMenuImageUrl(body.imageUrl);
    const uploadedMenuImg = safeMenuImg
      ? await maybeUploadDataUrlToCloudinary(safeMenuImg, { folder: "chuskify/menu", publicId: itemId })
      : safeMenuImg;
    const item = {
      id: itemId,
      sku,
      name,
      category,
      description: String(body.description || "Freshly prepared at Chuskify hub.").trim(),
      price,
      originalPrice,
      foodCost,
      prepTimeMins,
      portionSize: String(body.portionSize || "").trim() || void 0,
      isVeg: body.isVeg === void 0 ? true : Boolean(body.isVeg),
      isCombo: Boolean(body.isCombo),
      isAvailable: body.isAvailable === void 0 ? true : Boolean(body.isAvailable),
      isBestSeller: Boolean(body.isBestSeller),
      slotTags,
      stockQty,
      startTime: sanitizeTimeHHMM(body.startTime),
      endTime: sanitizeTimeHHMM(body.endTime),
      visualKey: "kulhad-chai",
      imageUrl: uploadedMenuImg,
      variants: normalizeMenuVariants(body.variants),
      addons: normalizeMenuAddons(body.addons)
    };
    store.db.menuItems.push(item);
    recordAudit(req.authUser, "MENU_CREATED", item.name, `\u20B9${item.price} (${item.sku})`);
    if (!(await commitAdminSave(res, ["menuItems", "auditLogs"]))) return;
    const baseUrl = getMediaBaseUrl(req);
    io.emit("menu:updated", { menuItems: store.db.menuItems.map((m) => toClientMenuItem(m, baseUrl)) });
    res.status(201).json({ item: toClientMenuItem(item, baseUrl) });
  });
  app.patch("/api/admin/menu/:id", requirePerm("menu:manage"), async (req, res) => {
    const item = store.db.menuItems.find((m) => m.id === req.params.id);
    if (!item) return void res.status(404).json({ error: "Menu item not found." });
    const body = req.body || {};
    if (typeof body.name === "string" && body.name.trim()) item.name = body.name.trim();
    if (typeof body.category === "string" && body.category.trim()) item.category = body.category.trim();
    if (typeof body.description === "string") item.description = body.description.trim() || "Freshly prepared at Chuskify hub.";
    if (typeof body.sku === "string" && body.sku.trim()) item.sku = body.sku.trim().toUpperCase();
    if (typeof body.portionSize === "string") item.portionSize = body.portionSize.trim() || void 0;
    if (body.price !== void 0) {
      const parsedPrice = Number(body.price);
      if (Number.isFinite(parsedPrice) && parsedPrice > 0) {
        item.price = Math.round(parsedPrice * 100) / 100;
      } else {
        res.status(400).json({ error: "Selling price must be a positive number." });
        return;
      }
    }
    if (body.originalPrice !== void 0) {
      const orig = Number(body.originalPrice);
      item.originalPrice = body.originalPrice === "" || body.originalPrice === null || !Number.isFinite(orig) || orig <= 0
        ? void 0
        : Math.max(item.price, Math.round(orig * 100) / 100);
    } else if (item.originalPrice && item.originalPrice < item.price) {
      item.originalPrice = void 0;
    }
    if (body.foodCost !== void 0 && Number.isFinite(Number(body.foodCost))) item.foodCost = Math.max(0, Number(body.foodCost));
    if (body.prepTimeMins !== void 0 && Number.isFinite(Number(body.prepTimeMins))) {
      item.prepTimeMins = Math.max(1, Math.min(180, Number(body.prepTimeMins)));
    }
    if (body.stockQty !== void 0 && Number.isFinite(Number(body.stockQty))) item.stockQty = Math.max(0, Number(body.stockQty));
    if (typeof body.isVeg === "boolean") item.isVeg = body.isVeg;
    if (typeof body.isCombo === "boolean") item.isCombo = body.isCombo;
    if (typeof body.isAvailable === "boolean") item.isAvailable = body.isAvailable;
    if (typeof body.isBestSeller === "boolean") item.isBestSeller = body.isBestSeller;
    if (body.startTime !== void 0) item.startTime = sanitizeTimeHHMM(body.startTime);
    if (body.endTime !== void 0) item.endTime = sanitizeTimeHHMM(body.endTime);
    if (body.imageUrl !== void 0 && !isSelfMediaUrl(body.imageUrl)) {
      const cleanImg = sanitizeMenuImageUrl(body.imageUrl);
      item.imageUrl = cleanImg
        ? await maybeUploadDataUrlToCloudinary(cleanImg, { folder: "chuskify/menu", publicId: item.id })
        : cleanImg;
    }
    if (body.variants !== void 0) item.variants = normalizeMenuVariants(body.variants);
    if (body.addons !== void 0) item.addons = normalizeMenuAddons(body.addons);
    if (Array.isArray(body.slotTags)) {
      item.slotTags = body.slotTags.map((s) => String(s).trim()).filter(Boolean);
    }
    recordAudit(req.authUser, "MENU_UPDATED", item.name, `Price \u20B9${item.price}, Avail=${item.isAvailable}`);
    if (!(await commitAdminSave(res, ["menuItems", "auditLogs"]))) return;
    const baseUrl = getMediaBaseUrl(req);
    const clientItems = store.db.menuItems.map((m) => toClientMenuItem(m, baseUrl));
    io.emit("menu:updated", { menuItems: clientItems });
    res.json({ item: toClientMenuItem(item, baseUrl), menuItems: clientItems });
  });
  app.delete("/api/admin/menu/:id", requirePerm("menu:manage"), async (req, res) => {
    const existing = store.db.menuItems.find((m) => m.id === req.params.id);
    if (!existing) return void res.status(404).json({ error: "Menu item not found." });
    store.db.menuItems = store.db.menuItems.filter((m) => m.id !== req.params.id);
    recordAudit(req.authUser, "MENU_DELETED", existing.name, `Removed ${existing.sku}`);
    if (!(await commitAdminSave(res, ["menuItems", "auditLogs"]))) return;
    const baseUrl = getMediaBaseUrl(req);
    io.emit("menu:updated", { menuItems: store.db.menuItems.map((m) => toClientMenuItem(m, baseUrl)) });
    res.json({ ok: true, id: existing.id });
  });
  app.post("/api/admin/menu/bulk-price", requirePerm("menu:manage"), async (req, res) => {
    const pct = Number(req.body?.percentChange || 0);
    if (!pct || Math.abs(pct) > 50) {
      res.status(400).json({ error: "Percentage change must be non-zero and within \xB150%." });
      return;
    }
    for (const item of store.db.menuItems) {
      item.price = Math.max(1, Math.round(item.price * (1 + pct / 100)));
      if (item.originalPrice && item.originalPrice < item.price) {
        item.originalPrice = item.price;
      }
    }
    recordAudit(req.authUser, "MENU_BULK_PRICE", "All Items", `${pct > 0 ? "+" : ""}${pct}% adjustment`);
    if (!(await commitAdminSave(res, ["menuItems", "auditLogs"]))) return;
    const baseUrl = getMediaBaseUrl(req);
    const clientItems = store.db.menuItems.map((m) => toClientMenuItem(m, baseUrl));
    io.emit("menu:updated", { menuItems: clientItems });
    res.json({ menuItems: clientItems });
  });
  app.patch("/api/admin/ingredients/:id", requirePerm("inventory:manage"), async (req, res) => {
    const ing = store.db.ingredients.find((i) => i.id === req.params.id);
    if (!ing) return void res.status(404).json({ error: "Ingredient not found." });
    if (typeof req.body?.addQty === "number") ing.stockQty = Math.max(0, Number((ing.stockQty + req.body.addQty).toFixed(2)));
    if (typeof req.body?.stockQty === "number") ing.stockQty = Math.max(0, req.body.stockQty);
    recordAudit(req.authUser, "INVENTORY_ADJUSTED", ing.name, `Stock=${ing.stockQty} ${ing.unit}`);
    if (!(await commitAdminSave(res, ["ingredients", "auditLogs"]))) return;
    res.json({ ingredient: ing });
  });
  app.post("/api/admin/suppliers", requirePerm("inventory:manage"), async (req, res) => {
    const { name, contactPerson, phone, category, paymentTerms = "Net 7" } = req.body || {};
    if (!name || !phone) return void res.status(400).json({ error: "Supplier name and phone required." });
    const supplier = {
      id: `sup_${crypto.randomUUID().slice(0, 6)}`,
      name: String(name).trim(),
      contactPerson: String(contactPerson || "").trim(),
      phone: String(phone).trim(),
      category: String(category || "General"),
      paymentTerms: String(paymentTerms),
      outstandingAmount: 0
    };
    store.db.suppliers.push(supplier);
    recordAudit(req.authUser, "SUPPLIER_ADDED", supplier.name, supplier.category);
    if (!(await commitAdminSave(res, ["suppliers", "auditLogs"]))) return;
    res.status(201).json({ supplier });
  });
  app.post("/api/admin/coupons", requirePerm("finance:manage"), async (req, res) => {
    const {
      code,
      title,
      type = "FLAT",
      value,
      minSubtotal = 120,
      maxDiscount = 50,
      applicableSkus = [],
      termsAndConditions = "Standard offer terms apply.",
      oneTimePerUser = false
    } = req.body || {};
    if (!code || Number(value) <= 0) {
      res.status(400).json({ error: "Coupon code and positive value required." });
      return;
    }
    const coupon = {
      id: `cpn_${crypto.randomUUID().slice(0, 6)}`,
      code: String(code).trim().toUpperCase(),
      title: String(title || `${code} Offer`),
      type,
      value: Number(value),
      minSubtotal: Number(minSubtotal),
      maxDiscount: Number(maxDiscount),
      applicableSkus: Array.isArray(applicableSkus) ? applicableSkus : [],
      termsAndConditions: String(termsAndConditions).trim(),
      oneTimePerUser: Boolean(oneTimePerUser),
      usedByUserIds: [],
      usedByPhones: [],
      active: true,
      expiresAt: String(req.body?.expiresAt || "2027-12-31")
    };
    store.db.coupons.unshift(coupon);
    recordAudit(req.authUser, "COUPON_CREATED", coupon.code, `${coupon.type} ${coupon.value}`);
    recordActivity(io, req.authUser, "admin", "COUPON_CREATED", `Created coupon ${coupon.code}`);
    if (!(await commitAdminSave(res, ["coupons", "auditLogs", "activities"]))) return;
    res.status(201).json({ coupon });
  });
  app.patch("/api/admin/coupons/:id", requirePerm("finance:manage"), async (req, res) => {
    const coupon = store.db.coupons.find((c) => c.id === req.params.id);
    if (!coupon) return void res.status(404).json({ error: "Coupon not found." });
    if (typeof req.body?.code === "string" && req.body.code.trim()) coupon.code = req.body.code.trim().toUpperCase();
    if (typeof req.body?.title === "string") coupon.title = req.body.title.trim();
    if (req.body?.type && ["FLAT", "PERCENTAGE", "ITEM_WISE", "CASHBACK"].includes(req.body.type)) {
      coupon.type = req.body.type;
    }
    if (typeof req.body?.value === "number" && req.body.value > 0) coupon.value = req.body.value;
    if (typeof req.body?.minSubtotal === "number") coupon.minSubtotal = Math.max(0, req.body.minSubtotal);
    if (typeof req.body?.maxDiscount === "number") coupon.maxDiscount = Math.max(0, req.body.maxDiscount);
    if (Array.isArray(req.body?.applicableSkus)) coupon.applicableSkus = req.body.applicableSkus;
    if (typeof req.body?.termsAndConditions === "string") coupon.termsAndConditions = req.body.termsAndConditions.trim();
    if (typeof req.body?.oneTimePerUser === "boolean") coupon.oneTimePerUser = req.body.oneTimePerUser;
    if (typeof req.body?.active === "boolean") coupon.active = req.body.active;
    if (typeof req.body?.expiresAt === "string") coupon.expiresAt = req.body.expiresAt;
    recordAudit(req.authUser, "COUPON_UPDATED", coupon.code, `Active=${coupon.active}, Value=${coupon.value}`);
    if (!(await commitAdminSave(res, ["coupons", "auditLogs"]))) return;
    res.json({ coupon });
  });
  app.delete("/api/admin/coupons/:id", requirePerm("finance:manage"), async (req, res) => {
    const existing = store.db.coupons.find((c) => c.id === req.params.id);
    if (!existing) return void res.status(404).json({ error: "Coupon not found." });
    store.db.coupons = store.db.coupons.filter((c) => c.id !== req.params.id);
    recordAudit(req.authUser, "COUPON_DELETED", existing.code, "Deleted coupon");
    if (!(await commitAdminSave(res, ["coupons", "auditLogs"]))) return;
    res.json({ ok: true });
  });
  app.post("/api/admin/expenses", requirePerm("finance:manage"), async (req, res) => {
    const { title, category = "Operations", amount, paymentMode = "UPI", note = "" } = req.body || {};
    if (!title || Number(amount) <= 0) return void res.status(400).json({ error: "Expense title and positive amount required." });
    const entry = {
      id: `exp_${crypto.randomUUID().slice(0, 6)}`,
      title: String(title).trim(),
      category: String(category),
      amount: Number(amount),
      paymentMode: String(paymentMode),
      date: (/* @__PURE__ */ new Date()).toISOString().slice(0, 10),
      note: String(note),
      recordedBy: req.authUser.fullName
    };
    store.db.expenses.unshift(entry);
    recordAudit(req.authUser, "EXPENSE_LOGGED", entry.title, `\u20B9${entry.amount}`);
    if (!(await commitAdminSave(res, ["expenses", "auditLogs"]))) return;
    res.status(201).json({ expense: entry });
  });
  app.post("/api/admin/delivery-notices", requirePerm("delivery:manage"), async (req, res) => {
    const { title, message, priority = "normal" } = req.body || {};
    if (!title || !message) return void res.status(400).json({ error: "Notice title and message required." });
    const notice = {
      id: `dn_${crypto.randomUUID().slice(0, 6)}`,
      title: String(title).trim(),
      message: String(message).trim(),
      priority: priority === "urgent" ? "urgent" : "normal",
      createdAt: (/* @__PURE__ */ new Date()).toISOString(),
      createdBy: req.authUser.fullName
    };
    store.db.deliveryNotices.unshift(notice);
    recordAudit(req.authUser, "RIDER_NOTICE_POSTED", notice.title, notice.priority);
    if (!(await commitAdminSave(res, ["deliveryNotices", "auditLogs"]))) return;
    io.to("admin").emit("delivery:notices_updated", { notices: store.db.deliveryNotices });
    for (const p of store.db.deliveryPartners || []) {
      if (p?.id) io.to(`partner:${p.id}`).emit("delivery:notices_updated", { notices: store.db.deliveryNotices });
    }
    res.status(201).json({ notice });
  });
  app.post("/api/admin/delivery-partners/:id/settle-cod", requirePerm("finance:manage"), async (req, res) => {
    const partner = store.db.deliveryPartners.find((p) => p.id === req.params.id);
    if (!partner) return void res.status(404).json({ error: "Partner not found." });
    const cleared = partner.codCashHeld;
    partner.codCashHeld = 0;
    recordAudit(req.authUser, "COD_SETTLED", partner.name, `Settled \u20B9${cleared} via ${req.body?.method || "UPI QR"} (${partner.upiId})`);
    if (!(await commitAdminSave(res, ["deliveryPartners", "auditLogs"]))) return;
    emitPartnersUpdate(io);
    res.json({ partner });
  });
  app.patch("/api/admin/users/:id/role", requirePerm("roles:manage"), async (req, res) => {
    const target = store.db.users.find((u) => u.id === req.params.id);
    if (!target) return void res.status(404).json({ error: "User not found." });
    const nextRole = String(req.body?.role || "").trim().toLowerCase();
    const allowedRoles = new Set(["customer", ...ADMIN_ROLES]);
    if (!allowedRoles.has(nextRole)) {
      return void res.status(400).json({ error: `Invalid role "${nextRole}".` });
    }
    if (target.id === req.authUser.id && !isSuperAdminRole(req.authUser.role)) {
      recordAudit(req.authUser, "PERMISSION_ESCALATION_ATTEMPT", target.id, "Blocked attempt to modify own role", {
        category: "SECURITY",
        resourceType: "permission",
        targetUserId: target.id,
        result: "DENIED",
        severity: "CRITICAL"
      });
      return void res.status(403).json({ error: "You cannot modify your own role." });
    }
    if (isSuperAdminRole(target.role) && !isSuperAdminRole(req.authUser.role)) {
      return void res.status(403).json({ error: "Only Super Admin can change another Super Admin role." });
    }
    const prevRole = target.role;
    target.role = nextRole;
    recordAudit(req.authUser, "RBAC_ROLE_CHANGED", target.id, `Role changed from ${prevRole} to ${nextRole}`, {
      category: "PERMISSION",
      resourceType: "role",
      resourceId: target.id,
      targetUserId: target.id,
      oldValues: { role: prevRole },
      newValues: { role: nextRole },
      result: "SUCCESS",
      severity: isSuperAdminRole(nextRole) || isSuperAdminRole(prevRole) ? "CRITICAL" : "WARNING"
    });
    if (!(await commitAdminSave(res, ["users", "auditLogs"]))) return;
    res.json({ user: sanitizeUser(target) });
  });
  app.get("/api/charcha/state", (req, res) => {
    const myHandle = req.authUser?.email;
    const myId = req.authUser?.id;
    const blockedIds = new Set(req.authUser?.blockedIds || []);
    const blockedHandles = new Set(
      store.db.users.filter((u) => blockedIds.has(u.id)).map((u) => u.email)
    );
    const isAdmin = Boolean(req.authUser && isAdminRole(req.authUser.role));
    const visiblePosts = store.db.communityPosts.filter(
      (p) => (isAdmin || !p.isPaused) && !blockedIds.has(p.authorId) && !blockedHandles.has(p.authorHandle)
    );
    const visibleProjects = store.db.projects.filter(
      (p) => (isAdmin || !p.isPaused) && !blockedIds.has(p.ownerId)
    );
    res.json({
      posts: visiblePosts,
      ideas: store.db.ideas.filter((i) => !blockedIds.has(i.authorId)),
      projects: visibleProjects,
      agreements: store.db.agreements,
      challenges: store.db.challenges,
      notifications: myId ? store.db.notifications.filter((n) => n.userId === myId) : [],
      messages: myHandle ? store.db.messages.filter(
        (m) => (m.fromHandle === myHandle || m.toHandle === myHandle) && !blockedHandles.has(m.fromHandle) && !blockedHandles.has(m.toHandle)
      ) : [],
      professionalFields: PROFESSIONAL_FIELDS
    });
  });
  app.post("/api/charcha/posts", requireAuth, async (req, res) => {
    const me = req.authUser;
    if (me.isBlocked || me.isRestricted) {
      res.status(403).json({ error: "Your account is restricted from publishing posts." });
      return;
    }
    const postQuota = checkCustomerQuota("post_create", me.id);
    if (!postQuota.ok) {
      res.setHeader("Retry-After", String(postQuota.retryAfterSeconds));
      res.status(429).json({ error: `Post limit reached (${postQuota.limitLabel}). Please try again tomorrow.` });
      return;
    }
    const { title, body, category, imageUrl, visualTag } = req.body || {};
    if (!title || !body) return void res.status(400).json({ error: "Post title and content are required." });
    const postId = `post_${crypto.randomUUID().slice(0, 8)}`;
    const uploadedPostImg = imageUrl
      ? await maybeUploadDataUrlToCloudinary(String(imageUrl), { folder: "chuskify/posts", publicId: postId })
      : void 0;
    const post = {
      id: postId,
      authorId: me.id,
      authorName: me.fullName,
      authorHandle: me.email,
      category: String(category || "Open Community"),
      title: String(title).trim(),
      body: String(body).trim(),
      imageUrl: uploadedPostImg,
      visualTag: visualTag ? String(visualTag).trim() : void 0,
      likes: [],
      savedBy: [],
      comments: [],
      reports: [],
      isPaused: false,
      createdAt: (/* @__PURE__ */ new Date()).toISOString()
    };
    store.db.communityPosts.unshift(post);
    recordActivity(io, me, "charcha", "COMMUNITY_POST", `Posted "${post.title}"`);
    store.save();
    io.emit("community:post_created", { post });
    res.status(201).json({ post });
  });
  app.post("/api/charcha/posts/:id/like", requireAuth, (req, res) => {
    const post = store.db.communityPosts.find((p) => p.id === req.params.id);
    if (!post) return void res.status(404).json({ error: "Post not found." });
    const idx = post.likes.indexOf(req.authUser.id);
    if (idx === -1) post.likes.push(req.authUser.id);
    else post.likes.splice(idx, 1);
    store.save();
    res.json({ post });
  });
  app.post("/api/charcha/posts/:id/save", requireAuth, (req, res) => {
    const post = store.db.communityPosts.find((p) => p.id === req.params.id);
    if (!post) return void res.status(404).json({ error: "Post not found." });
    const idx = post.savedBy.indexOf(req.authUser.id);
    if (idx === -1) post.savedBy.push(req.authUser.id);
    else post.savedBy.splice(idx, 1);
    store.save();
    res.json({ post });
  });
  app.post("/api/charcha/posts/:id/comment", requireAuth, (req, res) => {
    const post = store.db.communityPosts.find((p) => p.id === req.params.id);
    const text = String(req.body?.text || "").trim();
    if (!post || !text) return void res.status(400).json({ error: "Comment required." });
    post.comments.push({
      id: `cm_${crypto.randomUUID().slice(0, 6)}`,
      authorName: req.authUser.fullName,
      authorHandle: req.authUser.email,
      text,
      at: (/* @__PURE__ */ new Date()).toISOString()
    });
    store.save();
    res.json({ post });
  });
  app.post("/api/charcha/posts/:id/report", requireAuth, (req, res) => {
    const post = store.db.communityPosts.find((p) => p.id === req.params.id);
    if (!post) return void res.status(404).json({ error: "Post not found." });
    post.reports.push({ userId: req.authUser.id, reason: String(req.body?.reason || "Flagged"), at: (/* @__PURE__ */ new Date()).toISOString() });
    store.save();
    res.json({ ok: true });
  });
  app.post("/api/charcha/ideas", requireAuth, (req, res) => {
    const {
      title,
      shortDescription,
      detailedDescription,
      category,
      problemStatement = "",
      proposedSolution = "",
      expectedImpact = "",
      requiredSkills = [],
      estimatedBudget = "Bootstrapped",
      expectedTimeline = "8 Weeks",
      collaborationRequired = true,
      visibility = "Public"
    } = req.body || {};
    const cleanIdeaText = String(shortDescription || "").trim();
    if (!cleanIdeaText) {
      res.status(400).json({ error: "Please write your idea (max 300 characters)." });
      return;
    }
    if (cleanIdeaText.length > 300) {
      res.status(400).json({ error: `Idea exceeds 300 characters (${cleanIdeaText.length}/300).` });
      return;
    }
    const me = req.authUser;
    const idea = {
      id: `idea_${crypto.randomUUID().slice(0, 8)}`,
      authorId: me.id,
      authorName: me.fullName,
      authorHandle: me.email,
      title: String(title || cleanIdeaText.slice(0, 48)).trim(),
      shortDescription: cleanIdeaText,
      detailedDescription: String(detailedDescription || cleanIdeaText).trim(),
      category: String(category || "Other Professional Fields"),
      problemStatement: String(problemStatement || cleanIdeaText).trim(),
      proposedSolution: String(proposedSolution || cleanIdeaText).trim(),
      expectedImpact: String(expectedImpact || "Community impact").trim(),
      requiredSkills: Array.isArray(requiredSkills) ? requiredSkills.map((s) => String(s).trim()).filter(Boolean) : String(requiredSkills).split(",").map((s) => s.trim()).filter(Boolean),
      estimatedBudget: String(estimatedBudget),
      expectedTimeline: String(expectedTimeline),
      collaborationRequired: Boolean(collaborationRequired),
      visibility: visibility === "Community" ? "Community" : "Public",
      status: "Under Review",
      votes: [],
      reviews: [],
      comments: [],
      createdAt: (/* @__PURE__ */ new Date()).toISOString()
    };
    store.db.ideas.push(idea);
    store.save();
    io.emit("idea:updated", { idea });
    res.status(201).json({ idea });
  });
  app.post("/api/charcha/ideas/:id/vote", requireAuth, (req, res) => {
    const idea = store.db.ideas.find((i) => i.id === req.params.id);
    if (!idea) return void res.status(404).json({ error: "Idea not found." });
    if (idea.votes.includes(req.authUser.id)) {
      res.status(400).json({ error: "You can like an idea only once." });
      return;
    }
    idea.votes.push(req.authUser.id);
    store.save();
    io.emit("idea:updated", { idea });
    res.json({ idea });
  });
  app.post("/api/charcha/ideas/:id/review", requireAuth, (req, res) => {
    const idea = store.db.ideas.find((i) => i.id === req.params.id);
    if (!idea) return void res.status(404).json({ error: "Idea not found." });
    const me = req.authUser;
    if (idea.authorId === me.id) {
      res.status(400).json({ error: "Independent review rule: authors cannot score their own idea." });
      return;
    }
    const { feasibilityScore = 8, clarityScore = 8, impactScore = 8, note } = req.body || {};
    if (!note || String(note).trim().length < 5) {
      res.status(400).json({ error: "Please write constructive evaluation feedback." });
      return;
    }
    idea.reviews.push({
      id: `rev_${crypto.randomUUID().slice(0, 6)}`,
      reviewerName: me.fullName,
      reviewerHandle: me.email,
      feasibilityScore: Math.min(10, Math.max(1, Number(feasibilityScore))),
      clarityScore: Math.min(10, Math.max(1, Number(clarityScore))),
      impactScore: Math.min(10, Math.max(1, Number(impactScore))),
      note: String(note).trim(),
      at: (/* @__PURE__ */ new Date()).toISOString()
    });
    store.save();
    io.emit("idea:updated", { idea });
    res.json({ idea });
  });
  app.post("/api/charcha/ideas/:id/comment", requireAuth, (req, res) => {
    const idea = store.db.ideas.find((i) => i.id === req.params.id);
    const text = String(req.body?.text || "").trim();
    if (!idea || !text) return void res.status(400).json({ error: "Comment text required." });
    idea.comments.push({
      id: `ic_${crypto.randomUUID().slice(0, 6)}`,
      authorName: req.authUser.fullName,
      authorHandle: req.authUser.email,
      text,
      at: (/* @__PURE__ */ new Date()).toISOString()
    });
    store.save();
    res.json({ idea });
  });
  app.post("/api/charcha/ideas/:id/status", requireAuth, (req, res) => {
    const idea = store.db.ideas.find((i) => i.id === req.params.id);
    if (!idea) return void res.status(404).json({ error: "Idea not found." });
    const me = req.authUser;
    const { status, appealNote, launchProject } = req.body || {};
    if (status === "Appealed") {
      if (idea.authorId !== me.id) return void res.status(403).json({ error: "Only author can submit appeal." });
      idea.status = "Appealed";
      idea.appealNote = String(appealNote || "Requesting fresh community review after revisions.").trim();
    } else if (isAdminRole(me.role) || idea.authorId === me.id) {
      if (status) idea.status = status;
    } else {
      return void res.status(403).json({ error: "Only reviewers/admins or author can transition status." });
    }
    let createdProject;
    if (launchProject && !idea.linkedProjectId) {
      idea.status = "Approved for Collaboration";
      createdProject = {
        id: `proj_${crypto.randomUUID().slice(0, 8)}`,
        ideaId: idea.id,
        title: idea.title,
        summary: idea.shortDescription,
        category: idea.category,
        ownerId: idea.authorId,
        ownerHandle: idea.authorHandle,
        isOpenLoop: true,
        neededSkills: idea.requiredSkills,
        completedSummary: "Idea approved in Arena; workspace initialized.",
        remainingTasksSummary: "Assemble department leads & finalize Agreement v1.",
        status: "Open Loop",
        members: [
          {
            userId: idea.authorId,
            name: idea.authorName,
            handle: idea.authorHandle,
            roleTitle: "Idea Originator",
            department: "Business & Planning",
            skills: [],
            contributionScore: 20,
            joinedAt: (/* @__PURE__ */ new Date()).toISOString()
          }
        ],
        tasks: [],
        milestones: [
          { id: `ms_${crypto.randomUUID().slice(0, 5)}`, title: "Team & Agreement Lock", targetDate: "2027-01-15", completed: false }
        ],
        discussions: [],
        createdAt: (/* @__PURE__ */ new Date()).toISOString()
      };
      idea.linkedProjectId = createdProject.id;
      store.db.projects.unshift(createdProject);
    }
    store.save();
    io.emit("idea:updated", { idea });
    if (createdProject) io.emit("project:updated", { project: createdProject });
    res.json({ idea, project: createdProject });
  });
  app.post("/api/charcha/projects", requireAuth, (req, res) => {
    const me = req.authUser;
    if (me.isBlocked || me.isRestricted) {
      return void res.status(403).json({ error: "Your account is restricted from creating projects." });
    }
    const {
      title,
      summary,
      category,
      loopCategory = "Ideas",
      isOpenLoop = true,
      neededSkills = [],
      completedSummary = "",
      remainingTasksSummary = "",
      stepTarget = 6,
      firstStepText = ""
    } = req.body || {};
    if (!title || !summary) return void res.status(400).json({ error: "Project title and summary required." });
    const initialSteps = [];
    if (String(firstStepText || "").trim().length >= 15) {
      initialSteps.push({
        id: `step_${crypto.randomUUID().slice(0, 6)}`,
        stepNumber: 1,
        authorId: me.id,
        authorName: me.fullName,
        authorHandle: me.email,
        text: String(firstStepText).trim().slice(0, 400),
        helpfulUserIds: [],
        createdAt: (/* @__PURE__ */ new Date()).toISOString()
      });
    }
    const project = {
      id: `proj_${crypto.randomUUID().slice(0, 8)}`,
      title: String(title).trim(),
      summary: String(summary).trim(),
      category: String(category || "Technology and Software Development"),
      loopCategory: ["Ideas", "Problems", "Learning", "Stories"].includes(String(loopCategory)) ? loopCategory : "Ideas",
      ownerId: me.id,
      ownerHandle: me.email,
      isOpenLoop: Boolean(isOpenLoop),
      isFeatured: false,
      isPaused: false,
      stepTarget: Math.max(3, Math.min(20, Number(stepTarget) || 6)),
      views: 1,
      bookmarkedBy: [],
      subscribedBy: [me.id],
      steps: initialSteps,
      neededSkills: Array.isArray(neededSkills) ? neededSkills : String(neededSkills).split(",").map((s) => s.trim()).filter(Boolean),
      completedSummary: String(completedSummary || "Initial concept scoped."),
      remainingTasksSummary: String(remainingTasksSummary || "Seeking cross-functional builders."),
      status: isOpenLoop ? "Open Loop" : "Active",
      members: [
        {
          userId: me.id,
          name: me.fullName,
          handle: me.email,
          roleTitle: "Project Initiator",
          department: "Business & Planning",
          skills: me.skills,
          contributionScore: 25,
          joinedAt: (/* @__PURE__ */ new Date()).toISOString()
        }
      ],
      tasks: [],
      milestones: [],
      discussions: [],
      createdAt: (/* @__PURE__ */ new Date()).toISOString()
    };
    store.db.projects.unshift(project);
    recordActivity(io, me, "charcha", "PROJECT_CREATED", `Launched ${project.status} "${project.title}"`);
    store.save();
    io.emit("project:updated", { project });
    res.status(201).json({ project });
  });
  app.post("/api/charcha/projects/:id/steps", requireAuth, async (req, res) => {
    const me = req.authUser;
    if (me.isBlocked || me.isRestricted) {
      return void res.status(403).json({ error: "Your account is restricted from adding steps." });
    }
    const project = store.db.projects.find((p) => p.id === req.params.id);
    if (!project) return void res.status(404).json({ error: "Open Loop project not found." });
    const cleanText = String(req.body?.text || "").trim();
    if (cleanText.length < 15 || cleanText.length > 400) {
      return void res.status(400).json({ error: "Step contribution must be between 15 and 400 characters." });
    }
    if (!Array.isArray(project.steps)) project.steps = [];
    const stepId = `step_${crypto.randomUUID().slice(0, 6)}`;
    const uploadedStepImg = req.body?.imageUrl
      ? await maybeUploadDataUrlToCloudinary(String(req.body.imageUrl), { folder: "chuskify/projects", publicId: stepId })
      : void 0;
    const step = {
      id: stepId,
      stepNumber: project.steps.length + 1,
      authorId: me.id,
      authorName: me.fullName,
      authorHandle: me.email,
      text: cleanText,
      imageUrl: uploadedStepImg,
      helpfulUserIds: [],
      createdAt: (/* @__PURE__ */ new Date()).toISOString()
    };
    project.steps.push(step);
    const member = project.members.find((m) => m.userId === me.id);
    if (member) {
      member.contributionScore += 15;
    } else {
      project.members.push({
        userId: me.id,
        name: me.fullName,
        handle: me.email,
        roleTitle: "Loop Contributor",
        department: "Community & Ideas",
        skills: me.skills,
        contributionScore: 15,
        joinedAt: (/* @__PURE__ */ new Date()).toISOString()
      });
    }
    recordActivity(io, me, "charcha", "OPEN_LOOP_STEP", `Added Step #${step.stepNumber} to "${project.title}"`);
    store.save();
    io.emit("project:updated", { project });
    res.status(201).json({ project, step });
  });
  app.post("/api/charcha/projects/:id/steps/:stepId/helpful", requireAuth, (req, res) => {
    const project = store.db.projects.find((p) => p.id === req.params.id);
    const step = project?.steps?.find((s) => s.id === req.params.stepId);
    if (!project || !step) return void res.status(404).json({ error: "Step not found." });
    const idx = step.helpfulUserIds.indexOf(req.authUser.id);
    if (idx === -1) step.helpfulUserIds.push(req.authUser.id);
    else step.helpfulUserIds.splice(idx, 1);
    store.save();
    io.emit("project:updated", { project });
    res.json({ project });
  });
  app.post("/api/charcha/projects/:id/bookmark", requireAuth, (req, res) => {
    const project = store.db.projects.find((p) => p.id === req.params.id);
    if (!project) return void res.status(404).json({ error: "Project not found." });
    if (!Array.isArray(project.bookmarkedBy)) project.bookmarkedBy = [];
    const idx = project.bookmarkedBy.indexOf(req.authUser.id);
    if (idx === -1) project.bookmarkedBy.push(req.authUser.id);
    else project.bookmarkedBy.splice(idx, 1);
    store.save();
    res.json({ project });
  });
  app.post("/api/charcha/projects/:id/subscribe", requireAuth, (req, res) => {
    const project = store.db.projects.find((p) => p.id === req.params.id);
    if (!project) return void res.status(404).json({ error: "Project not found." });
    if (!Array.isArray(project.subscribedBy)) project.subscribedBy = [];
    const idx = project.subscribedBy.indexOf(req.authUser.id);
    if (idx === -1) project.subscribedBy.push(req.authUser.id);
    else project.subscribedBy.splice(idx, 1);
    store.save();
    res.json({ project });
  });
  app.post("/api/charcha/projects/:id/join", requireAuth, (req, res) => {
    const project = store.db.projects.find((p) => p.id === req.params.id);
    if (!project) return void res.status(404).json({ error: "Project not found." });
    const me = req.authUser;
    if (!project.members.some((m) => m.userId === me.id)) {
      project.members.push({
        userId: me.id,
        name: me.fullName,
        handle: me.email,
        roleTitle: String(req.body?.roleTitle || "Collaborator"),
        department: String(req.body?.department || "Technology & Software"),
        skills: me.skills,
        contributionScore: 10,
        joinedAt: (/* @__PURE__ */ new Date()).toISOString()
      });
      createNotification(project.ownerId, "New Collaborator Joined", `${me.fullName} joined ${project.title}.`, "/community?tab=projects");
    }
    store.save();
    io.emit("project:updated", { project });
    res.json({ project });
  });
  app.post("/api/charcha/projects/:id/tasks", requireAuth, (req, res) => {
    const project = store.db.projects.find((p) => p.id === req.params.id);
    if (!project) return void res.status(404).json({ error: "Project not found." });
    const { title, department = "Technology & Software", assigneeHandle, dueDate = "2027-01-15" } = req.body || {};
    if (!title) return void res.status(400).json({ error: "Task title required." });
    project.tasks.push({
      id: `tsk_${crypto.randomUUID().slice(0, 6)}`,
      title: String(title).trim(),
      department: String(department),
      assigneeHandle: String(assigneeHandle || req.authUser.email),
      status: "Open",
      dueDate: String(dueDate)
    });
    store.save();
    io.emit("project:updated", { project });
    res.json({ project });
  });
  app.patch("/api/charcha/projects/:id/tasks/:taskId", requireAuth, (req, res) => {
    const project = store.db.projects.find((p) => p.id === req.params.id);
    const task = project?.tasks.find((t) => t.id === req.params.taskId);
    if (!project || !task) return void res.status(404).json({ error: "Task not found." });
    if (req.body?.status) task.status = req.body.status;
    if (req.body?.deliverableNote) task.deliverableNote = String(req.body.deliverableNote);
    if (task.status === "Done") {
      const member = project.members.find((m) => m.handle === task.assigneeHandle);
      if (member) member.contributionScore += 15;
    }
    store.save();
    io.emit("project:updated", { project });
    res.json({ project });
  });
  app.post("/api/charcha/projects/:id/discuss", requireAuth, (req, res) => {
    const project = store.db.projects.find((p) => p.id === req.params.id);
    const text = String(req.body?.text || "").trim();
    if (!project || !text) return void res.status(400).json({ error: "Message required." });
    project.discussions.push({
      id: `pd_${crypto.randomUUID().slice(0, 6)}`,
      authorName: req.authUser.fullName,
      authorHandle: req.authUser.email,
      text,
      at: (/* @__PURE__ */ new Date()).toISOString()
    });
    store.save();
    io.emit("project:updated", { project });
    res.json({ project });
  });
  app.post("/api/charcha/projects/:id/complete", requireAuth, (req, res) => {
    const project = store.db.projects.find((p) => p.id === req.params.id);
    if (!project) return void res.status(404).json({ error: "Project not found." });
    project.status = "Completed";
    project.isOpenLoop = false;
    project.completionRecord = {
      completedAt: (/* @__PURE__ */ new Date()).toISOString(),
      summary: String(req.body?.summary || "All milestones delivered and verified by team."),
      verifiedContributors: project.members.map((m) => `${m.name} (${m.handle}) \u2014 ${m.roleTitle}`)
    };
    store.save();
    io.emit("project:updated", { project });
    res.json({ project });
  });
  app.post("/api/charcha/agreements", requireAuth, (req, res) => {
    const { projectId, splits = [], sections } = req.body || {};
    const project = store.db.projects.find((p) => p.id === projectId);
    if (!project) return void res.status(404).json({ error: "Project not found." });
    const me = req.authUser;
    const finalSplits = Array.isArray(splits) && splits.length > 0 ? splits : project.members.map((m) => ({
      memberHandle: m.handle,
      memberName: m.name,
      role: m.roleTitle,
      revenueSharePct: 0,
      equityOrCreditNote: "Negotiate split explicitly",
      backgroundIpDeclared: "None declared yet",
      approved: false
    }));
    const agreement = {
      id: `agr_${crypto.randomUUID().slice(0, 8)}`,
      projectId: project.id,
      projectTitle: project.title,
      version: 1,
      createdByHandle: me.email,
      sections: Array.isArray(sections) && sections.length === 18 ? sections : AGREEMENT_TEMPLATE_SECTIONS.map((s) => ({ key: s.key, title: s.title, content: s.defaultText })),
      splits: finalSplits,
      changeHistory: [{ version: 1, editedBy: me.email, note: "Created agreement draft for team review", at: (/* @__PURE__ */ new Date()).toISOString() }],
      status: "Negotiating",
      createdAt: (/* @__PURE__ */ new Date()).toISOString()
    };
    store.db.agreements.unshift(agreement);
    store.save();
    res.status(201).json({ agreement });
  });
  app.patch("/api/charcha/agreements/:id", requireAuth, (req, res) => {
    const agreement = store.db.agreements.find((a) => a.id === req.params.id);
    if (!agreement) return void res.status(404).json({ error: "Agreement not found." });
    if (agreement.status === "Locked") return void res.status(400).json({ error: "Locked agreements cannot be altered." });
    const me = req.authUser;
    if (Array.isArray(req.body?.splits)) {
      const sum = req.body.splits.reduce((acc, s) => acc + Number(s.revenueSharePct || 0), 0);
      if (sum > 100) return void res.status(400).json({ error: `Total revenue share cannot exceed 100% (currently ${sum}%).` });
      agreement.splits = req.body.splits.map((s) => ({
        ...s,
        revenueSharePct: Number(s.revenueSharePct || 0),
        approved: false,
        approvedAt: void 0
      }));
    }
    if (Array.isArray(req.body?.sections)) agreement.sections = req.body.sections;
    agreement.version += 1;
    agreement.status = "Negotiating";
    agreement.changeHistory.unshift({
      version: agreement.version,
      editedBy: me.email,
      note: String(req.body?.note || "Updated split or clause terms \u2014 approvals reset for review."),
      at: (/* @__PURE__ */ new Date()).toISOString()
    });
    store.save();
    res.json({ agreement });
  });
  app.post("/api/charcha/agreements/:id/approve", requireAuth, (req, res) => {
    const agreement = store.db.agreements.find((a) => a.id === req.params.id);
    if (!agreement) return void res.status(404).json({ error: "Agreement not found." });
    const me = req.authUser;
    const split = agreement.splits.find((s) => s.memberHandle === me.email);
    if (!split) return void res.status(403).json({ error: "Only listed project collaborators can approve." });
    split.approved = true;
    split.approvedAt = (/* @__PURE__ */ new Date()).toISOString();
    if (agreement.splits.every((s) => s.approved)) agreement.status = "All Approved";
    store.save();
    res.json({ agreement });
  });
  app.post("/api/charcha/challenges", requireAuth, (req, res) => {
    const me = req.authUser;
    if (me.isBlocked || me.isRestricted) {
      return void res.status(403).json({ error: "Your account is restricted from creating challenges." });
    }
    const { title, sponsor, category = "Social Impact", reward, deadline, description } = req.body || {};
    if (!title || !description) {
      return void res.status(400).json({ error: "Challenge title and description are required." });
    }
    const challenge = {
      id: `chg_${crypto.randomUUID().slice(0, 6)}`,
      title: String(title).trim(),
      sponsor: String(sponsor || me.fullName).trim(),
      category: String(category).trim(),
      reward: String(reward || "Featured Recognition & Tapri Credits").trim(),
      deadline: String(deadline || "2027-03-31").trim(),
      description: String(description).trim(),
      createdByHandle: me.email,
      status: "Active",
      participantHandles: [me.email],
      submissions: []
    };
    store.db.challenges.unshift(challenge);
    recordActivity(io, me, "charcha", "CHALLENGE_CREATED", `Created challenge "${challenge.title}"`);
    store.save();
    io.emit("project:updated", { at: Date.now() });
    res.status(201).json({ challenge });
  });
  app.post("/api/charcha/challenges/:id/join", requireAuth, (req, res) => {
    const ch = store.db.challenges.find((c) => c.id === req.params.id);
    if (!ch) return void res.status(404).json({ error: "Challenge not found." });
    if (ch.status === "Terminated") return void res.status(400).json({ error: "Challenge has been terminated." });
    if (!ch.participantHandles.includes(req.authUser.email)) ch.participantHandles.push(req.authUser.email);
    recordActivity(io, req.authUser, "charcha", "CHALLENGE_JOINED", `Joined "${ch.title}"`);
    store.save();
    res.json({ challenge: ch });
  });
  app.post("/api/charcha/challenges/:id/submit", requireAuth, (req, res) => {
    const ch = store.db.challenges.find((c) => c.id === req.params.id);
    if (!ch) return void res.status(404).json({ error: "Challenge not found." });
    if (ch.status === "Terminated") return void res.status(400).json({ error: "Challenge has been terminated." });
    const { title, summary } = req.body || {};
    if (!title || !summary) return void res.status(400).json({ error: "Submission title and summary required." });
    ch.submissions.unshift({
      id: `sub_${crypto.randomUUID().slice(0, 6)}`,
      authorHandle: req.authUser.email,
      title: String(title).trim(),
      summary: String(summary).trim(),
      at: (/* @__PURE__ */ new Date()).toISOString()
    });
    recordActivity(io, req.authUser, "charcha", "CHALLENGE_SUBMITTED", `Submitted "${title}" to "${ch.title}"`);
    store.save();
    res.json({ challenge: ch });
  });
  app.patch("/api/admin/charcha/posts/:id", requirePerm("content:manage"), async (req, res) => {
    const post = store.db.communityPosts.find((p) => p.id === req.params.id);
    if (!post) return void res.status(404).json({ error: "Post not found." });
    if (typeof req.body?.isPaused === "boolean") post.isPaused = req.body.isPaused;
    recordAudit(req.authUser, "POST_MODERATION", post.title, `Paused=${post.isPaused}`);
    recordActivity(io, req.authUser, "admin", "POST_MODERATED", `${post.isPaused ? "Paused" : "Resumed"} post "${post.title}"`);
    if (!(await commitAdminSave(res, ["communityPosts", "auditLogs", "activities"]))) return;
    io.emit("community:post_created", { post });
    res.json({ post });
  });
  app.delete("/api/admin/charcha/posts/:id", requirePerm("content:manage"), async (req, res) => {
    const existing = store.db.communityPosts.find((p) => p.id === req.params.id);
    if (!existing) return void res.status(404).json({ error: "Post not found." });
    store.db.communityPosts = store.db.communityPosts.filter((p) => p.id !== req.params.id);
    recordAudit(req.authUser, "POST_DELETED", existing.title, `Deleted post by ${existing.authorHandle}`);
    recordActivity(io, req.authUser, "admin", "POST_DELETED", `Deleted community post "${existing.title}"`);
    if (!(await commitAdminSave(res, ["communityPosts", "auditLogs", "activities"]))) return;
    io.emit("community:post_created", { at: Date.now() });
    res.json({ ok: true });
  });
  app.patch("/api/admin/charcha/projects/:id", requirePerm("content:manage"), async (req, res) => {
    const project = store.db.projects.find((p) => p.id === req.params.id);
    if (!project) return void res.status(404).json({ error: "Project not found." });
    if (typeof req.body?.title === "string" && req.body.title.trim()) project.title = req.body.title.trim();
    if (typeof req.body?.summary === "string") project.summary = req.body.summary.trim();
    if (req.body?.status && ["Open Loop", "Active", "Completed"].includes(req.body.status)) {
      project.status = req.body.status;
      project.isOpenLoop = req.body.status === "Open Loop";
    }
    if (typeof req.body?.isPaused === "boolean") project.isPaused = req.body.isPaused;
    if (typeof req.body?.isFeatured === "boolean") project.isFeatured = req.body.isFeatured;
    recordAudit(req.authUser, "PROJECT_UPDATED", project.title, `Status=${project.status}, Paused=${project.isPaused}`);
    recordActivity(io, req.authUser, "admin", "PROJECT_MODERATED", `Updated project "${project.title}"`);
    if (!(await commitAdminSave(res, ["projects", "auditLogs", "activities"]))) return;
    io.emit("project:updated", { project });
    res.json({ project });
  });
  app.delete("/api/admin/charcha/projects/:id", requirePerm("content:manage"), async (req, res) => {
    const existing = store.db.projects.find((p) => p.id === req.params.id);
    if (!existing) return void res.status(404).json({ error: "Project not found." });
    store.db.projects = store.db.projects.filter((p) => p.id !== req.params.id);
    recordAudit(req.authUser, "PROJECT_DELETED", existing.title, "Removed project");
    recordActivity(io, req.authUser, "admin", "PROJECT_DELETED", `Deleted project "${existing.title}"`);
    if (!(await commitAdminSave(res, ["projects", "auditLogs", "activities"]))) return;
    io.emit("project:updated", { at: Date.now() });
    res.json({ ok: true });
  });
  app.patch("/api/admin/charcha/challenges/:id", requirePerm("content:manage"), async (req, res) => {
    const ch = store.db.challenges.find((c) => c.id === req.params.id);
    if (!ch) return void res.status(404).json({ error: "Challenge not found." });
    if (typeof req.body?.title === "string" && req.body.title.trim()) ch.title = req.body.title.trim();
    if (typeof req.body?.sponsor === "string") ch.sponsor = req.body.sponsor.trim();
    if (typeof req.body?.reward === "string") ch.reward = req.body.reward.trim();
    if (typeof req.body?.deadline === "string") ch.deadline = req.body.deadline.trim();
    if (typeof req.body?.description === "string") ch.description = req.body.description.trim();
    if (req.body?.status === "Active" || req.body?.status === "Terminated") ch.status = req.body.status;
    recordAudit(req.authUser, "CHALLENGE_UPDATED", ch.title, `Status=${ch.status}`);
    recordActivity(io, req.authUser, "admin", "CHALLENGE_MODERATED", `Set challenge "${ch.title}" to ${ch.status}`);
    if (!(await commitAdminSave(res, ["challenges", "auditLogs", "activities"]))) return;
    io.emit("project:updated", { at: Date.now() });
    res.json({ challenge: ch });
  });
  app.delete("/api/admin/charcha/challenges/:id", requirePerm("content:manage"), async (req, res) => {
    const existing = store.db.challenges.find((c) => c.id === req.params.id);
    if (!existing) return void res.status(404).json({ error: "Challenge not found." });
    store.db.challenges = store.db.challenges.filter((c) => c.id !== req.params.id);
    recordAudit(req.authUser, "CHALLENGE_DELETED", existing.title, "Deleted challenge");
    if (!(await commitAdminSave(res, ["challenges", "auditLogs"]))) return;
    io.emit("project:updated", { at: Date.now() });
    res.json({ ok: true });
  });
  app.post("/api/charcha/messages", requireAuth, (req, res) => {
    const me = req.authUser;
    if (me.isBlocked || me.isRestricted) {
      return void res.status(403).json({ error: "Your account is restricted from sending messages." });
    }
    const { toHandle, text, projectId } = req.body || {};
    if (!toHandle || !text) return void res.status(400).json({ error: "Recipient and message required." });
    const recipient = store.db.users.find((u) => u.email === String(toHandle).trim().toLowerCase());
    if (recipient && (recipient.blockedIds.includes(me.id) || me.blockedIds.includes(recipient.id))) {
      return void res.status(403).json({ error: "Messaging blocked between these users." });
    }
    const msg = {
      id: `dm_${crypto.randomUUID().slice(0, 6)}`,
      fromHandle: me.email,
      fromName: me.fullName,
      toHandle: String(toHandle).trim().toLowerCase(),
      projectId: projectId ? String(projectId) : void 0,
      text: String(text).trim(),
      at: (/* @__PURE__ */ new Date()).toISOString()
    };
    store.db.messages.push(msg);
    if (recipient) {
      createNotification(recipient.id, `Message from ${me.fullName}`, msg.text.slice(0, 80), "/community?tab=messages");
    }
    recordActivity(io, me, "charcha", "DIRECT_MESSAGE", `Sent DM to ${msg.toHandle}`);
    store.save();
    res.status(201).json({ message: msg });
  });
  app.post("/api/charcha/notifications/read-all", requireAuth, (req, res) => {
    for (const n of store.db.notifications) {
      if (n.userId === req.authUser.id) n.read = true;
    }
    store.save();
    res.json({ ok: true });
  });
  const resolveSiteBaseUrl = () => {
    const candidates = [
      process.env.FRONTEND_URL,
      process.env.VITE_SITE_URL,
      process.env.PUBLIC_SITE_URL,
      process.env.APP_URL
    ]
      .flatMap((v) => String(v || "").split(","))
      .map((v) => v.trim().replace(/\/+$/, ""))
      .filter(
        (v) =>
          /^https?:\/\//i.test(v) &&
          !v.includes("MY_APP_URL") &&
          !v.includes("onrender.com") &&
          !v.includes("chaipecharcha-backend") &&
          !v.includes("api.chuskify.live") &&
          !v.includes("localhost") &&
          !v.includes("127.0.0.1")
      );
    const preferred = candidates.find((v) => /^https:\/\/www\.chuskify\.live$/i.test(v));
    return preferred || candidates[0] || "https://www.chuskify.live";
  };
  app.get("/robots.txt", (_req, res) => {
    const baseUrl = resolveSiteBaseUrl();
    const lines = [
      "User-agent: *",
      "Allow: /",
      "Allow: /menu",
      "Allow: /community",
      "Allow: /indore/",
      "Allow: /terms",
      "Allow: /refund-policy",
      "Allow: /registrations",
      "Allow: /influencer-partnership",
      "Allow: /ipptermsandcondition",
      "Allow: /ipp/apply",
      "Disallow: /orders",
      "Disallow: /admin",
      "Disallow: /admin/login",
      "Disallow: /delivery-partner",
      "Disallow: /ipp/login",
      "Disallow: /ipp/dashboard",
      "Disallow: /api/",
      "",
      `Sitemap: ${baseUrl}/sitemap.xml`
    ];
    res.setHeader("Cache-Control", "public, max-age=3600");
    res.type("text/plain").send(`${lines.join("\n")}\n`);
  });
  app.get("/sitemap.xml", (_req, res) => {
    const baseUrl = resolveSiteBaseUrl();
    const today = new Date().toISOString().slice(0, 10);
    const urls = [
      { loc: `${baseUrl}/`, changefreq: "daily", priority: "1.0" },
      { loc: `${baseUrl}/menu`, changefreq: "daily", priority: "0.95" },
      { loc: `${baseUrl}/community`, changefreq: "daily", priority: "0.9" },
      { loc: `${baseUrl}/indore/vijay-nagar`, changefreq: "weekly", priority: "0.85" },
      { loc: `${baseUrl}/indore/bhawarkuan`, changefreq: "weekly", priority: "0.85" },
      { loc: `${baseUrl}/indore/sarafa`, changefreq: "weekly", priority: "0.85" },
      { loc: `${baseUrl}/influencer-partnership`, changefreq: "weekly", priority: "0.85" },
      { loc: `${baseUrl}/ipp/apply`, changefreq: "monthly", priority: "0.7" },
      { loc: `${baseUrl}/terms`, changefreq: "monthly", priority: "0.6" },
      { loc: `${baseUrl}/refund-policy`, changefreq: "monthly", priority: "0.55" },
      { loc: `${baseUrl}/registrations`, changefreq: "monthly", priority: "0.55" },
      { loc: `${baseUrl}/ipptermsandcondition`, changefreq: "monthly", priority: "0.5" }
    ];
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.map(
      (u) => `  <url>
    <loc>${u.loc}</loc>
    <lastmod>${today}</lastmod>
    <changefreq>${u.changefreq}</changefreq>
    <priority>${u.priority}</priority>
  </url>`
    ).join("\n")}
</urlset>
`;
    res.setHeader("Cache-Control", "public, max-age=3600");
    res.type("application/xml").send(xml);
  });
  app.use("/api", (_req, res) => {
    res.status(404).json({ error: "API route not found" });
  });
  const distDir = path.resolve(process.cwd(), "dist");
  const hasBuiltFrontend = fs.existsSync(path.join(distDir, "index.html"));
  if (BACKEND_ONLY || (process.env.NODE_ENV === "production" && !hasBuiltFrontend)) {
    app.get("/", (_req, res) => {
      res.json({
        ok: !isDraining,
        mode: "backend-only",
        stack: "MERN",
        instanceId: INSTANCE_ID,
        dbReady,
        db: getMongoStatus(),
        service: "chuskify-api"
      });
    });
  } else if (process.env.NODE_ENV !== "production") {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      configFile: path.resolve(process.cwd(), "vite.config.js"),
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR === "true" ? false : { server }
      },
      appType: "spa"
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(distDir, {
      maxAge: "7d",
      setHeaders: (res, filePath) => {
        if (filePath.endsWith(".html")) {
          res.setHeader("Cache-Control", "no-cache");
        } else if (/[.-][a-f0-9]{8,}\./i.test(path.basename(filePath)) || filePath.includes(`${path.sep}assets${path.sep}`)) {
          res.setHeader("Cache-Control", "public, max-age=31536000, immutable");
        }
      }
    }));
    app.get("*", (_req, res) => {
      res.setHeader("Cache-Control", "no-cache");
      res.sendFile(path.join(distDir, "index.html"));
    });
  }
  app.use((err, req, res, _next) => {
    const reqId = req?.requestId || "unknown";
    if (err && (err.type === "entity.too.large" || err.status === 413)) {
      res.status(413).json({ error: "Payload too large. Please upload an audio file under 10 MB.", requestId: reqId });
      return;
    }
    if (err && err instanceof SyntaxError && "body" in err) {
      res.status(400).json({ error: "Invalid JSON request body.", requestId: reqId });
      return;
    }
    const safeMsg = redactSensitiveData(err instanceof Error ? err.message : String(err));
    console.error(`[API Error][${reqId}]`, process.env.NODE_ENV === "production" ? safeMsg : redactSensitiveData(err?.stack || safeMsg));
    if (!res.headersSent) {
      res.status(500).json({ error: "Internal server error.", requestId: reqId });
    }
  });
  server.listen(PORT, "0.0.0.0", () => {
    console.log(
      `Chuskify ${BACKEND_ONLY ? "API backend" : "server"} listening on http://0.0.0.0:${PORT} (instance=${INSTANCE_ID})`
    );
    store.onRemoteUpdate((keys) => {
      const baseUrl = getMediaBaseUrl();
      if (keys.includes("menuItems")) {
        invalidateSingleFlightCache("report:");
        io.emit("menu:updated", { menuItems: (store.db.menuItems || []).map((m) => toClientMenuItem(m, baseUrl)) });
      }
      if (keys.includes("storeSettings")) {
        io.emit("store:updated", { storeSettings: store.db.storeSettings });
      }
      if (keys.includes("festivalTheme")) {
        io.emit("theme:updated", { festivalTheme: store.db.festivalTheme });
      }
      if (keys.includes("heroSlides")) {
        io.emit("slides:updated", { heroSlides: (store.db.heroSlides || []).filter((s) => s.active) });
      }
      if (keys.includes("stories")) {
        io.emit("stories:updated", { stories: (store.db.stories || []).filter(isStoryVisibleOnFeed) });
      }
      if (keys.includes("musicLibrary")) {
        io.emit("music:updated", { musicLibrary: (store.db.musicLibrary || []).map((t) => toClientTrack(t, baseUrl)) });
      }
    });
    store
      .initDatabase()
      .then((mode) => {
        dbReady = true;
        console.log(`[MERN DB] Ready (mode: ${mode}).`);
        if (isCloudinaryConfigured()) {
          const stats = countPendingCloudinaryAssets();
          if (stats.pending > 0) {
            void runFullCloudinaryMigration("startup");
          }
        }
      })
      .catch((err) => {
        console.warn("[MERN DB] Background init warning:", err instanceof Error ? err.message : err);
      });
  });

  // Zero-downtime graceful shutdown for Cloudflare Load Balancer pool draining
  const gracefulShutdown = (signal) => {
    if (isDraining) return;
    isDraining = true;
    console.log(`[LB] Received ${signal} — draining instance ${INSTANCE_ID}...`);
    const forceTimer = setTimeout(() => {
      store.flush().finally(() => process.exit(0));
    }, 8000);
    if (typeof forceTimer.unref === "function") forceTimer.unref();
    io.close(() => {
      server.close(() => {
        store.flush().finally(() => {
          clearTimeout(forceTimer);
          process.exit(0);
        });
      });
    });
  };
  for (const sig of ["SIGTERM", "SIGINT"]) {
    process.on(sig, () => gracefulShutdown(sig));
  }
}
process.on("unhandledRejection", (reason) => {
  console.error("[UnhandledRejection]", reason instanceof Error ? reason.message : reason);
});
startServer().catch((err) => {
  console.error("Fatal server startup error:", err);
  process.exit(1);
});
