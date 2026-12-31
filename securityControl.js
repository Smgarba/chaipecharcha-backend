import crypto from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
import { maskIpAddress, redactSensitiveData } from "./productionReady.js";

const auditRequestContext = new AsyncLocalStorage();

/**
 * Centralized Security & Access Control Layer for Chuskify.
 * Enforces RBAC, object-level ownership, field-level sanitization,
 * CSRF origin validation, delivery-partner token auth, cache isolation,
 * endpoint rate limiting, and masked security event monitoring.
 */

const SUPER_ADMIN_ROLES = new Set(["super_admin", "admin", "owner"]);

const ROLE_PERMISSIONS = {
  super_admin: ["*"],
  admin: ["*"],
  owner: ["*"],
  manager: [
    "overview:read",
    "orders:read",
    "orders:manage",
    "orders.manage",
    "orders:search",
    "menu:read",
    "menu:manage",
    "inventory:manage",
    "delivery:read",
    "delivery:manage",
    "support:read",
    "support:manage",
    "content:manage",
    "store:manage",
    "analytics:read",
    "moderation:manage",
    "users:read",
    "customers.manage",
    "admin.users.view",
    "payments.view",
    "audit.logs.view"
  ],
  order_manager: [
    "overview:read",
    "orders:read",
    "orders:manage",
    "orders.manage",
    "orders:search",
    "delivery:read",
    "delivery:manage",
    "menu:read"
  ],
  kitchen_manager: [
    "overview:read",
    "orders:read",
    "orders:manage",
    "orders.manage",
    "orders:search",
    "menu:read",
    "menu:manage",
    "inventory:manage",
    "delivery:read"
  ],
  chef: [
    "overview:read",
    "orders:read",
    "orders:manage",
    "orders.manage",
    "menu:read",
    "inventory:manage"
  ],
  finance_manager: [
    "overview:read",
    "orders:read",
    "orders:search",
    "payments:verify",
    "payments.view",
    "refunds.manage",
    "finance:manage",
    "analytics:read",
    "users:read",
    "audit.logs.view",
    "audit.logs.export"
  ],
  accountant: [
    "overview:read",
    "orders:read",
    "payments:verify",
    "payments.view",
    "refunds.manage",
    "finance:manage",
    "analytics:read"
  ],
  support_staff: [
    "overview:read",
    "support:read",
    "support:manage",
    "orders:read",
    "orders:search",
    "customers.manage"
  ],
  support_agent: [
    "overview:read",
    "support:read",
    "support:manage",
    "orders:read",
    "orders:search"
  ],
  delivery_manager: [
    "overview:read",
    "delivery:read",
    "delivery:manage",
    "orders:read",
    "orders:search"
  ],
  delivery_staff: [
    "overview:read",
    "delivery:read",
    "delivery:manage",
    "orders:read"
  ]
};

const ROLE_LABELS = {
  super_admin: { label: "Super Admin", description: "Full unrestricted platform, security, financial, and role administration." },
  admin: { label: "Admin", description: "Full unrestricted operations, security audit, and staff management." },
  owner: { label: "Owner", description: "Full business ownership access across all modules and settings." },
  manager: { label: "Operations Manager", description: "Orders, menu, fleet, content, support, analytics, and read-only audit logs." },
  order_manager: { label: "Order Manager", description: "Manage live orders, kitchen flow, and delivery assignments." },
  kitchen_manager: { label: "Kitchen Manager", description: "Kitchen display, menu availability, and ingredient inventory." },
  chef: { label: "Chef", description: "Kitchen orders queue and menu prep status." },
  finance_manager: { label: "Finance Manager", description: "Payments, refunds, settlements, expenses, coupons, and audit exports." },
  accountant: { label: "Accountant", description: "UPI payment verification, expenses, and financial analytics." },
  support_staff: { label: "Support Staff", description: "Customer tickets, masked order lookups, and support resolution." },
  support_agent: { label: "Support Agent", description: "Live support desk and masked order search." },
  delivery_manager: { label: "Delivery Manager", description: "Fleet assignments, shift notices, and delivery tracking." },
  delivery_staff: { label: "Delivery Staff", description: "Delivery queue visibility and rider updates." }
};

const PARTNER_COOKIE_NAME = "itn_partner_session";

function normalizePhoneKey(raw) {
  const digits = String(raw || "").replace(/\D/g, "");
  return digits.length >= 10 ? digits.slice(-10) : digits;
}

function hasPermission(role, permission) {
  if (!role || !permission) return false;
  const perms = ROLE_PERMISSIONS[String(role).trim().toLowerCase()];
  if (!perms) return false;
  if (perms.includes("*")) return true;
  return perms.includes(permission);
}

function isSuperAdminRole(role) {
  return SUPER_ADMIN_ROLES.has(String(role || "").trim().toLowerCase());
}

function applyPrivateNoStore(res) {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Expires", "0");
  res.append?.("Vary", "Authorization");
  res.append?.("Vary", "Cookie");
}

function maskPhone(raw) {
  const key = normalizePhoneKey(raw);
  if (key.length < 4) return "****";
  return `${"*".repeat(Math.max(0, key.length - 4))}${key.slice(-4)}`;
}

function maskEmailAddress(raw) {
  const email = String(raw || "").trim();
  const atIdx = email.indexOf("@");
  if (atIdx <= 0) return "***";
  const local = email.slice(0, atIdx);
  const domain = email.slice(atIdx + 1);
  return `${local.slice(0, 2)}${"*".repeat(Math.max(1, Math.min(4, local.length - 2)))}@${domain}`;
}

/**
 * Field-level sanitization for public community member directory (GET /api/users).
 * Strictly excludes PII, contact info, wallet balance, loyalty card, referral code,
 * saved addresses, penalty/block flags, and authentication secrets.
 */
function toPublicCommunityUser(user) {
  if (!user || typeof user !== "object") return null;
  return {
    id: user.id,
    fullName: user.fullName || "Chuskify Member",
    username: user.username || "",
    handle: user.username ? `@${user.username}` : "",
    role: SUPER_ADMIN_ROLES.has(user.role) || ROLE_PERMISSIONS[user.role] ? user.role : "customer",
    country: user.country || "India",
    preferredLanguage: user.preferredLanguage || "",
    location: user.location || "",
    bio: user.bio || "",
    education: user.education || "",
    professionalBackground: user.professionalBackground || "",
    skills: Array.isArray(user.skills) ? user.skills : [],
    interests: Array.isArray(user.interests) ? user.interests : [],
    experience: user.experience || "",
    portfolioLinks: Array.isArray(user.portfolioLinks) ? user.portfolioLinks : [],
    socialLinks: user.socialLinks && typeof user.socialLinks === "object" ? user.socialLinks : {},
    languages: Array.isArray(user.languages) ? user.languages : [],
    avatarUrl: user.avatarUrl || "",
    isVerified: Boolean(user.phoneVerified || user.emailVerified),
    createdAt: user.createdAt || null
  };
}

function sanitizeIntegrationSecrets(integrations) {
  if (!integrations || typeof integrations !== "object") return {};
  const out = {};
  for (const [k, v] of Object.entries(integrations)) {
    if (/(secret|token|key|password|auth)/i.test(k) && typeof v === "string" && v.length > 0) {
      out[k] = "••••••••";
    } else if (v && typeof v === "object" && !Array.isArray(v)) {
      out[k] = sanitizeIntegrationSecrets(v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

function sanitizeUserForStaffRole(user, role) {
  if (isSuperAdminRole(role) || hasPermission(role, "finance:manage")) {
    return user;
  }
  return {
    id: user.id,
    fullName: user.fullName,
    username: user.username,
    email: maskEmailAddress(user.email),
    phone: maskPhone(user.phone),
    role: user.role,
    isBlocked: Boolean(user.isBlocked),
    isRestricted: Boolean(user.isRestricted),
    codBlocked: Boolean(user.codBlocked),
    createdAt: user.createdAt
  };
}

function sanitizeOrderForCustomer(order) {
  if (!order || typeof order !== "object") return order;
  const { deliveryOtpAttempts: _a, internalNotes: _n, ...safeOrder } = order;
  return safeOrder;
}

function sanitizeOrderForSearch(order, role) {
  if (!order || typeof order !== "object") return order;
  if (isSuperAdminRole(role) || hasPermission(role, "orders:manage") || hasPermission(role, "finance:manage")) {
    return order;
  }
  // Support / Delivery staff get masked OTP + limited sensitive fields
  const { deliveryOtp: _o, deliveryOtpAttempts: _a, ...safeOrder } = order;
  return {
    ...safeOrder,
    customerPhone: maskPhone(order.customerPhone),
    customerEmail: maskEmailAddress(order.customerEmail)
  };
}

/**
 * Filter /api/admin/overview payload according to staff RBAC permissions
 * so support/delivery/kitchen staff only receive data for their role.
 */
function filterAdminOverviewForRole(payload, role) {
  if (isSuperAdminRole(role)) return payload;
  const canOrders = hasPermission(role, "orders:read");
  const canMenu = hasPermission(role, "menu:read") || hasPermission(role, "menu:manage");
  const canInventory = hasPermission(role, "inventory:manage");
  const canDelivery = hasPermission(role, "delivery:read");
  const canFinance = hasPermission(role, "finance:manage") || hasPermission(role, "payments:verify");
  const canSupport = hasPermission(role, "support:read");
  const canUsers = hasPermission(role, "users:read");
  const canContent = hasPermission(role, "content:manage");
  return {
    storeSettings: payload.storeSettings,
    festivalTheme: payload.festivalTheme,
    festivalPresets: payload.festivalPresets,
    heroSlides: canContent ? payload.heroSlides : [],
    musicLibrary: canContent ? payload.musicLibrary : [],
    integrations: sanitizeIntegrationSecrets(payload.integrations),
    orders: canOrders ? payload.orders.map((o) => sanitizeOrderForSearch(o, role)) : [],
    menuItems: canMenu ? payload.menuItems : [],
    ingredients: canInventory ? payload.ingredients : [],
    recipes: canInventory ? payload.recipes : [],
    suppliers: canInventory ? payload.suppliers : [],
    deliveryPartners: canDelivery ? payload.deliveryPartners : [],
    deliveryNotices: canDelivery ? payload.deliveryNotices : [],
    coupons: canFinance || canContent ? payload.coupons : [],
    expenses: canFinance ? payload.expenses : [],
    auditLogs: [],
    supportTickets: canSupport ? payload.supportTickets : [],
    stories: canContent ? payload.stories : [],
    banners: canContent ? payload.banners : [],
    users: canUsers ? payload.users.map((u) => sanitizeUserForStaffRole(u, role)) : [],
    first20Promo: canFinance || canContent ? payload.first20Promo : { claims: [] },
    posts: canContent ? payload.posts : [],
    ideas: canContent ? payload.ideas : [],
    projects: canContent ? payload.projects : [],
    challenges: canContent ? payload.challenges : [],
    activities: []
  };
}

/**
 * Object-level ownership: strictly relies on authenticated backend user ID.
 * Legacy unowned orders (!order.userId) match ONLY via verified user's own stored phone.
 */
function isOrderOwner(order, authUser) {
  if (!order || !authUser) return false;
  if (order.userId) {
    return order.userId === authUser.id;
  }
  const userPhone = normalizePhoneKey(authUser.phone);
  const orderPhone = normalizePhoneKey(order.customerPhone);
  return userPhone.length === 10 && orderPhone === userPhone;
}

/**
 * Object-level ownership for customer support tickets.
 * Logged-in users match userId, stored phone, stored email, or unowned guest ticket by exact phone.
 * Guests match ONLY by exact 10-digit phone supplied.
 */
function isTicketOwner(ticket, authUser, rawQueryPhone) {
  if (!ticket) return false;
  const queryPhoneKey = normalizePhoneKey(rawQueryPhone);
  const tPhoneKey = normalizePhoneKey(ticket.customerPhone);
  if (authUser) {
    if (ticket.userId && ticket.userId === authUser.id) return true;
    const userPhoneKey = normalizePhoneKey(authUser.phone);
    const userEmail = String(authUser.email || "").trim().toLowerCase();
    const tEmail = String(ticket.customerEmail || "").trim().toLowerCase();
    if (userPhoneKey.length === 10 && tPhoneKey === userPhoneKey) return true;
    if (userEmail && tEmail === userEmail) return true;
    if (!ticket.userId && queryPhoneKey.length === 10 && tPhoneKey === queryPhoneKey) return true;
    return false;
  }
  return queryPhoneKey.length === 10 && tPhoneKey === queryPhoneKey;
}

const AUDIT_SENSITIVE_KEY_RE = /(password|passwd|secret|token|otp|hash|salt|apikey|api_key|credential|authorization|cookie|cardnumber|cvv|pin|privatekey)/i;

function sanitizeAuditValues(value, depth = 0) {
  if (value === null || value === undefined) return null;
  if (depth > 3) return "[truncated]";
  if (typeof value === "string") {
    return redactSensitiveData(value.slice(0, 300));
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => sanitizeAuditValues(item, depth + 1));
  }
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value).slice(0, 25)) {
      if (AUDIT_SENSITIVE_KEY_RE.test(k)) {
        out[k] = "[REDACTED]";
      } else if (/phone|mobile/i.test(k) && typeof v === "string") {
        out[k] = maskPhone(v);
      } else if (/email/i.test(k) && typeof v === "string" && v.includes("@")) {
        out[k] = maskEmailAddress(v);
      } else {
        out[k] = sanitizeAuditValues(v, depth + 1);
      }
    }
    return out;
  }
  return String(value);
}

function inferAuditMeta(action = "", fallback = {}) {
  const act = String(action || "").toUpperCase();
  let category = fallback.category || "ADMIN_ACTION";
  let resourceType = fallback.resourceType || "system";
  let severity = fallback.severity || "INFO";
  let result = fallback.result || "SUCCESS";

  if (!fallback.category) {
    if (/(RBAC|ROLE|PERMISSION|AGENT_CREATED)/.test(act)) {
      category = "PERMISSION";
      resourceType = "role";
      severity = "WARNING";
    } else if (/(UNAUTH|FORBIDDEN|DENIED|IDOR|CSRF|RATE_LIMIT|TAMPER|LOCKOUT|LOGIN_FAILED|FAILED_LOGIN|SESSION_REVOKED|INVALID_TOKEN|SUSPICIOUS|BLOCKED)/.test(act)) {
      category = "SECURITY";
      resourceType = "security";
      severity = /(TAMPER|CSRF|IDOR|ESCALATION|CRITICAL|INVALID_TOKEN)/.test(act) ? "CRITICAL" : "WARNING";
      if (/(DENIED|FORBIDDEN|BLOCKED|IDOR|CSRF|RATE_LIMIT|TAMPER)/.test(act)) result = "DENIED";
      else if (/(FAIL|LOCKOUT|INVALID)/.test(act)) result = "FAILED";
    } else if (/(LOGIN|LOGOUT|PASSWORD|SESSION|AUTH)/.test(act)) {
      category = "SECURITY";
      resourceType = "auth";
      if (/PASSWORD/.test(act)) severity = "WARNING";
    } else if (/(PAYMENT|UTR|REFUND|COD_SETTLE)/.test(act)) {
      category = "PAYMENT";
      resourceType = "payment";
      if (/(REJECT|DECLINE|REFUND)/.test(act)) severity = "WARNING";
    } else if (/(WALLET|EXPENSE|COIN|CASHBACK|COUPON|EXPORT|REPORT)/.test(act)) {
      category = "FINANCE";
      resourceType = /(WALLET|COIN)/.test(act) ? "wallet" : /COUPON/.test(act) ? "coupon" : /EXPORT/.test(act) ? "export" : "finance";
      if (/(EXPORT|WALLET)/.test(act)) severity = "WARNING";
    } else if (/(ORDER|DISPATCH|ASSIGN|RIDER|DELIVERY)/.test(act)) {
      category = "ORDER";
      resourceType = /DELIVERY|RIDER/.test(act) ? "delivery" : "order";
    } else if (/(MENU|PRICE|INGREDIENT|SUPPLIER)/.test(act)) {
      category = "MENU";
      resourceType = /INGREDIENT|SUPPLIER/.test(act) ? "inventory" : "product";
    } else if (/(CAMPAIGN|CHAI_CLUB|IPP|PROMO|MYSTERY)/.test(act)) {
      category = "CAMPAIGN";
      resourceType = "campaign";
    } else if (/(SUPPORT|TICKET|NOTIF)/.test(act)) {
      category = "SUPPORT";
      resourceType = "ticket";
    } else if (/(SETTING|THEME|INTEGRATION|SOCIAL|REGISTRATION|ARCHIVE)/.test(act)) {
      category = "SETTINGS";
      resourceType = "settings";
      if (/(INTEGRATION|SETTING|ARCHIVE)/.test(act)) severity = "WARNING";
    } else if (/(SLIDE|MUSIC|STORY|CHARCHA|POST|PROJECT|CHALLENGE)/.test(act)) {
      category = "CONTENT";
      resourceType = "content";
    } else if (/(MODERATION|USER_BLOCK|SUSPEND|DEACTIVAT)/.test(act)) {
      category = "ADMIN_ACTION";
      resourceType = "customer";
      severity = "WARNING";
    }
  }
  return { category, resourceType, severity, result };
}

function csvEscapeFormulaSafe(raw) {
  let str = String(raw ?? "");
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

function getAuditRequestContext() {
  return auditRequestContext.getStore() || {};
}

function attachAuditRequestContext(req, res, next) {
  const existingReqId = typeof req.headers["x-request-id"] === "string" && /^[A-Za-z0-9_-]{4,64}$/.test(req.headers["x-request-id"])
    ? req.headers["x-request-id"]
    : `req_${crypto.randomUUID().slice(0, 12)}`;
  req.requestId = existingReqId;
  res.setHeader("X-Request-Id", existingReqId);
  const storeCtx = {
    requestId: existingReqId,
    ipAddress: maskIpAddress(req.clientIp || req.ip || ""),
    userAgent: String(req.headers["user-agent"] || "").slice(0, 220),
    path: String(req.originalUrl || req.path || "").split("?")[0].slice(0, 140),
    method: String(req.method || "GET")
  };
  auditRequestContext.run(storeCtx, next);
}

function recordSecurityEvent(store, { type, severity = "warning", actorId = null, actorName = null, actorRole = "anonymous", ip = "", path = "", method = "", details = "", onAuditMirror }) {
  try {
    if (!Array.isArray(store.db.securityEvents)) store.db.securityEvents = [];
    const ctx = getAuditRequestContext();
    const safeIp = maskIpAddress(ip || ctx.ipAddress || "");
    const safePath = String(path || ctx.path || "").split("?")[0].slice(0, 120);
    const safeMethod = String(method || ctx.method || "");
    const safeDetails = redactSensitiveData(String(details || "").slice(0, 240));
    const entry = {
      id: `sec_${crypto.randomUUID().slice(0, 8)}`,
      type: String(type || "SECURITY_EVENT"),
      severity,
      actorId: actorId ? String(actorId) : null,
      actorRole: String(actorRole || "anonymous"),
      ipPrefix: safeIp,
      method: safeMethod,
      path: safePath,
      requestId: ctx.requestId || null,
      details: safeDetails,
      at: new Date().toISOString()
    };
    store.db.securityEvents.unshift(entry);
    if (store.db.securityEvents.length > 500) {
      store.db.securityEvents = store.db.securityEvents.slice(0, 500);
    }
    if (typeof onAuditMirror === "function") {
      try {
        onAuditMirror({
          actor: { id: actorId || null, fullName: actorName || (actorId ? "User" : "Anonymous"), role: actorRole || "anonymous" },
          action: entry.type,
          target: safePath || "security",
          details: safeDetails,
          category: "SECURITY",
          resourceType: "security",
          resourceId: safePath,
          result: /(BLOCKED|FORBIDDEN|DENIED|IDOR|CSRF|RATE_LIMIT|TAMPER)/.test(entry.type)
            ? "DENIED"
            : /(FAIL|LOCKOUT|INVALID)/.test(entry.type)
              ? "FAILED"
              : "SUCCESS",
          severity: String(severity).toUpperCase() === "HIGH" || String(severity).toUpperCase() === "CRITICAL"
            ? "CRITICAL"
            : String(severity).toUpperCase() === "INFO"
              ? "INFO"
              : "WARNING"
        });
      } catch {
        // Avoid cascading failures or infinite audit loops
      }
    }
    return entry;
  } catch {
    return null;
  }
}

function requirePermission(permission, { store, isAdminRole, recordAudit }) {
  return (req, res, next) => {
    applyPrivateNoStore(res);
    if (!req.authUser) {
      recordSecurityEvent(store, {
        type: "UNAUTHENTICATED_ACCESS",
        severity: "info",
        ip: req.clientIp || req.ip,
        path: req.originalUrl || req.path,
        method: req.method,
        details: `Missing session for permission ${permission}`
      });
      res.status(401).json({ error: "Authentication required." });
      return;
    }
    if (!isAdminRole(req.authUser.role) || !hasPermission(req.authUser.role, permission)) {
      recordSecurityEvent(store, {
        type: "RBAC_FORBIDDEN",
        severity: "warning",
        actorId: req.authUser.id,
        actorName: req.authUser.fullName,
        actorRole: req.authUser.role,
        ip: req.clientIp || req.ip,
        path: req.originalUrl || req.path,
        method: req.method,
        details: `Denied permission "${permission}"`
      });
      if (typeof recordAudit === "function") {
        recordAudit(req.authUser, "ACCESS_DENIED", req.originalUrl || req.path, `Missing RBAC permission: ${permission}`, {
          category: "SECURITY",
          resourceType: "permission",
          resourceId: String(req.originalUrl || req.path).split("?")[0],
          result: "DENIED",
          severity: "WARNING"
        });
      }
      res.status(403).json({ error: "Forbidden: You do not have permission for this action." });
      return;
    }
    if (!store.hydrationDone && req.method !== "GET" && req.method !== "HEAD") {
      res.status(503).json({ error: "Database is waking up. Please wait 2 seconds and try again." });
      return;
    }
    next();
  };
}

/**
 * Signed Delivery Partner Tokens (keeps rider sessions completely separate from customer/admin sessions).
 */
function signPartnerToken(partnerId, secret) {
  const payload = {
    pid: String(partnerId),
    typ: "delivery_partner",
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  };
  const encoded = Buffer.from(JSON.stringify(payload), "utf-8").toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(encoded).digest("base64url");
  return `${encoded}.${sig}`;
}

function verifyPartnerToken(token, secret) {
  if (!token || typeof token !== "string" || !token.includes(".")) return null;
  const [encoded, sig] = token.split(".", 2);
  if (!encoded || !sig) return null;
  const expected = crypto.createHmac("sha256", secret).update(encoded).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(encoded, "base64url").toString("utf-8"));
    if (parsed.typ !== "delivery_partner" || !parsed.pid || typeof parsed.exp !== "number" || parsed.exp < Date.now()) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function parseCookieValue(cookieHeader, name) {
  if (!cookieHeader) return "";
  for (const part of String(cookieHeader).split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return "";
}

function extractPartnerToken(req) {
  const headerToken = req.headers["x-partner-token"];
  if (typeof headerToken === "string" && headerToken.trim()) {
    return headerToken.trim();
  }
  return parseCookieValue(req.headers.cookie, PARTNER_COOKIE_NAME);
}

/**
 * CSRF Origin Guard for cookie-authenticated state-changing requests.
 * Requests bearing an explicit Authorization: Bearer header cannot be forged
 * by cross-site HTML forms, so they pass through safely.
 */
function createCsrfOriginGuard({ isOriginAllowed, sessionCookieName, store }) {
  const mutatingMethods = new Set(["POST", "PUT", "PATCH", "DELETE"]);
  return (req, res, next) => {
    if (!mutatingMethods.has(req.method)) return next();
    const authHeader = String(req.headers.authorization || "");
    if (authHeader.startsWith("Bearer ")) return next();
    const cookieHeader = String(req.headers.cookie || "");
    const hasSessionCookie =
      cookieHeader.includes(`${sessionCookieName}=`) || cookieHeader.includes(`${PARTNER_COOKIE_NAME}=`);
    if (!hasSessionCookie) return next();
    const originHeader = req.headers.origin;
    const refererHeader = req.headers.referer;
    const reqHost = req.get("x-forwarded-host") || req.get("host");
    let candidateOrigin = "";
    if (typeof originHeader === "string" && originHeader) {
      candidateOrigin = originHeader;
    } else if (typeof refererHeader === "string" && refererHeader) {
      try {
        candidateOrigin = new URL(refererHeader).origin;
      } catch {
        candidateOrigin = "";
      }
    }
    if (!candidateOrigin) {
      // Non-browser API client or same-origin strict request without Origin/Referer
      if (req.headers["x-requested-with"]) return next();
      return next();
    }
    if (!isOriginAllowed(candidateOrigin, reqHost)) {
      recordSecurityEvent(store, {
        type: "CSRF_ORIGIN_BLOCKED",
        severity: "high",
        actorId: req.authUser?.id || null,
        actorRole: req.authUser?.role || "anonymous",
        ip: req.clientIp || req.ip,
        path: req.originalUrl || req.path,
        method: req.method,
        details: `Blocked cross-origin mutation from ${candidateOrigin}`
      });
      res.status(403).json({ error: "Cross-site request blocked by CSRF protection." });
      return;
    }
    next();
  };
}

/**
 * Reusable in-memory sliding-window rate limiter for sensitive API endpoints.
 */
function createEndpointRateLimiter({ name, maxRequests, windowMs, store }) {
  const hits = new Map();
  const timer = setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [key, list] of hits.entries()) {
      const pruned = list.filter((ts) => ts > cutoff);
      if (pruned.length === 0) hits.delete(key);
      else hits.set(key, pruned);
    }
  }, Math.max(windowMs, 30_000));
  if (typeof timer.unref === "function") timer.unref();

  return (req, res, next) => {
    const now = Date.now();
    const cutoff = now - windowMs;
    const identity = req.authUser?.id || req.clientIp || req.ip || "anon";
    const key = `${name}:${identity}`;
    const list = (hits.get(key) || []).filter((ts) => ts > cutoff);
    if (list.length >= maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((list[0] + windowMs - now) / 1000));
      res.setHeader("Retry-After", String(retryAfterSec));
      if (store) {
        recordSecurityEvent(store, {
          type: "RATE_LIMIT_EXCEEDED",
          severity: "warning",
          actorId: req.authUser?.id || null,
          actorRole: req.authUser?.role || "anonymous",
          ip: req.clientIp || req.ip,
          path: req.originalUrl || req.path,
          method: req.method,
          details: `Limiter "${name}" exceeded (${maxRequests}/${Math.round(windowMs / 1000)}s)`
        });
      }
      res.status(429).json({
        error: `Too many requests. Please wait ${retryAfterSec} seconds and try again.`,
        retryAfterSeconds: retryAfterSec
      });
      return;
    }
    list.push(now);
    hits.set(key, list);
    next();
  };
}

function isSafePlainId(raw) {
  return typeof raw === "string" && /^[A-Za-z0-9_-]{2,80}$/.test(raw.trim());
}

export {
  PARTNER_COOKIE_NAME,
  ROLE_LABELS,
  ROLE_PERMISSIONS,
  SUPER_ADMIN_ROLES,
  applyPrivateNoStore,
  attachAuditRequestContext,
  auditRequestContext,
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
  maskEmailAddress,
  maskPhone,
  normalizePhoneKey,
  recordSecurityEvent,
  requirePermission,
  sanitizeAuditValues,
  sanitizeIntegrationSecrets,
  sanitizeOrderForCustomer,
  sanitizeOrderForSearch,
  sanitizeUserForStaffRole,
  signPartnerToken,
  toPublicCommunityUser,
  verifyPartnerToken
};
