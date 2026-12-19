import crypto from "node:crypto";
import { isAdminRole, store } from "./store.js";

const NOTIFICATION_CATEGORIES = [
  "orders",
  "delivery",
  "payments",
  "wallet",
  "rewards",
  "stories",
  "offers",
  "security",
  "system"
];

const DEFAULT_PREFERENCES = {
  inApp: true,
  browserPush: true,
  orders: true,
  delivery: true,
  payments: true,
  wallet: true,
  rewards: true,
  stories: true,
  offers: true,
  security: true,
  system: true
};

const MAX_NOTIFICATIONS_STORED = 2000;

function ensureNotificationStores() {
  if (!Array.isArray(store.db.notifications)) store.db.notifications = [];
  if (!Array.isArray(store.db.notificationPreferences)) store.db.notificationPreferences = [];
  if (!Array.isArray(store.db.notificationSubscriptions)) store.db.notificationSubscriptions = [];
}

function getUserPreferences(userId) {
  ensureNotificationStores();
  const existing = store.db.notificationPreferences.find((p) => p.userId === userId);
  if (existing) {
    return { ...DEFAULT_PREFERENCES, ...existing };
  }
  return { id: `npref_${userId}`, userId, ...DEFAULT_PREFERENCES };
}

function saveUserPreferences(userId, patch = {}) {
  ensureNotificationStores();
  const nowIso = new Date().toISOString();
  let pref = store.db.notificationPreferences.find((p) => p.userId === userId);
  if (!pref) {
    pref = { id: `npref_${userId}`, userId, ...DEFAULT_PREFERENCES, updatedAt: nowIso };
    store.db.notificationPreferences.push(pref);
  }
  for (const key of Object.keys(DEFAULT_PREFERENCES)) {
    if (typeof patch[key] === "boolean") {
      // Security alerts always remain enabled in-app
      if (key === "security" && patch.security === false) {
        pref[key] = true;
      } else {
        pref[key] = patch[key];
      }
    }
  }
  pref.updatedAt = nowIso;
  return { ...pref };
}

function inferCategory(title = "", route = "", explicit = "") {
  if (explicit && NOTIFICATION_CATEGORIES.includes(explicit)) return explicit;
  const hay = `${title} ${route}`.toLowerCase();
  if (/rider|delivery|dispatched|picked up|out for delivery|eta/.test(hay)) return "delivery";
  if (/payment|utr|refund|paid|declined/.test(hay)) return "payments";
  if (/mystery box|chai club|reward|cashback|tier|draw|payout/.test(hay)) return "rewards";
  if (/wallet|coin|cod re-enabled|penalty/.test(hay)) return "wallet";
  if (/story|like|reaction|reply|mention|poll|question/.test(hay)) return "stories";
  if (/offer|coupon|promo|sale|festival|discount/.test(hay)) return "offers";
  if (/security|login|password|blocked|suspicious|warning/.test(hay)) return "security";
  if (/order/.test(hay)) return "orders";
  return "system";
}

function pruneNotifications() {
  if (store.db.notifications.length > MAX_NOTIFICATIONS_STORED) {
    store.db.notifications = store.db.notifications.slice(0, MAX_NOTIFICATIONS_STORED);
  }
}

function sanitizeText(raw, maxLen = 280) {
  return String(raw || "")
    .replace(/[\r\n\t]+/g, " ")
    .trim()
    .slice(0, maxLen);
}

function safeRoute(raw) {
  const val = String(raw || "/").trim();
  if (val.startsWith("/") && !val.startsWith("//")) return val.slice(0, 160);
  return "/";
}

function notifyUser(payload, io = null) {
  ensureNotificationStores();
  const {
    userId,
    title,
    body,
    route = "/",
    category,
    eventType = "general",
    priority = "normal",
    relatedEntityId,
    idempotencyKey,
    force = false
  } = payload || {};

  if (!userId || !title) return null;

  // Idempotency guard so retries never spam duplicate alerts
  if (idempotencyKey) {
    const duplicate = store.db.notifications.find(
      (n) => n.userId === userId && n.idempotencyKey === idempotencyKey
    );
    if (duplicate) return duplicate;
  }

  const resolvedCategory = inferCategory(title, route, category);
  const prefs = getUserPreferences(userId);
  if (!force && resolvedCategory !== "security" && prefs[resolvedCategory] === false) {
    return null;
  }

  const note = {
    id: `not_${crypto.randomUUID().slice(0, 8)}`,
    userId,
    title: sanitizeText(title, 120),
    body: sanitizeText(body, 320),
    route: safeRoute(route),
    category: resolvedCategory,
    eventType: sanitizeText(eventType, 60),
    priority: ["low", "normal", "high", "urgent"].includes(priority) ? priority : "normal",
    relatedEntityId: relatedEntityId ? String(relatedEntityId) : void 0,
    idempotencyKey: idempotencyKey ? String(idempotencyKey) : void 0,
    read: false,
    browserPushEligible: Boolean(prefs.browserPush),
    createdAt: new Date().toISOString()
  };

  store.db.notifications.unshift(note);
  pruneNotifications();

  if (io) {
    const unreadCount = store.db.notifications.filter((n) => n.userId === userId && !n.read).length;
    io.to(`user:${userId}`).emit("notification:new", { notification: note, unreadCount });
  }
  return note;
}

function notifyAdmins(payload, io = null) {
  ensureNotificationStores();
  const admins = (store.db.users || []).filter((u) => isAdminRole(u.role));
  const created = [];
  for (const admin of admins) {
    const note = notifyUser(
      {
        ...payload,
        userId: admin.id,
        idempotencyKey: payload.idempotencyKey ? `${payload.idempotencyKey}:${admin.id}` : void 0
      },
      io
    );
    if (note) created.push(note);
  }
  if (io && created.length > 0) {
    io.to("admin").emit("admin:notification", {
      notification: created[0],
      count: created.length
    });
  }
  return created;
}

function notifyUsersByRole(roles, payload, io = null) {
  ensureNotificationStores();
  const roleSet = new Set(Array.isArray(roles) ? roles : [roles]);
  const targets = (store.db.users || []).filter((u) => roleSet.has(u.role));
  const created = [];
  for (const user of targets) {
    const note = notifyUser(
      {
        ...payload,
        userId: user.id,
        idempotencyKey: payload.idempotencyKey ? `${payload.idempotencyKey}:${user.id}` : void 0
      },
      io
    );
    if (note) created.push(note);
  }
  return created;
}

function resolveUserByOrder(order) {
  if (!order) return null;
  if (order.userId) {
    const byId = store.db.users.find((u) => u.id === order.userId);
    if (byId) return byId;
  }
  const cleanPhone = String(order.customerPhone || "").replace(/\D/g, "");
  if (cleanPhone.length >= 10) {
    return store.db.users.find((u) => String(u.phone || "").replace(/\D/g, "") === cleanPhone) || null;
  }
  return null;
}

function resolveUserByPartner(partner) {
  if (!partner) return null;
  const cleanPhone = String(partner.phone || "").replace(/\D/g, "");
  return (
    store.db.users.find(
      (u) =>
        (partner.userId && u.id === partner.userId) ||
        (cleanPhone.length >= 10 && String(u.phone || "").replace(/\D/g, "") === cleanPhone)
    ) || null
  );
}

function registerNotificationRoutes(app, io, { requireAuth, requireAdmin, recordAudit }) {
  ensureNotificationStores();

  // Current user's notifications with optional category filter & unread count
  app.get("/api/notifications", requireAuth, (req, res) => {
    ensureNotificationStores();
    const category = String(req.query.category || "all").toLowerCase();
    const limit = Math.min(100, Math.max(10, Number(req.query.limit) || 50));
    const allMine = store.db.notifications.filter((n) => n.userId === req.authUser.id);
    const unreadCount = allMine.filter((n) => !n.read).length;
    const filtered =
      category && category !== "all"
        ? allMine.filter((n) => (n.category || inferCategory(n.title, n.route)) === category)
        : allMine;
    const countsByCategory = { all: allMine.length };
    for (const c of NOTIFICATION_CATEGORIES) countsByCategory[c] = 0;
    for (const n of allMine) {
      const cat = n.category || inferCategory(n.title, n.route);
      countsByCategory[cat] = (countsByCategory[cat] || 0) + 1;
    }
    res.json({
      notifications: filtered.slice(0, limit).map((n) => ({
        ...n,
        category: n.category || inferCategory(n.title, n.route)
      })),
      unreadCount,
      countsByCategory
    });
  });

  app.patch("/api/notifications/:id/read", requireAuth, (req, res) => {
    ensureNotificationStores();
    const note = store.db.notifications.find(
      (n) => n.id === req.params.id && n.userId === req.authUser.id
    );
    if (!note) return void res.status(404).json({ error: "Notification not found." });
    note.read = true;
    note.readAt = new Date().toISOString();
    store.save({ collections: ["notifications"] });
    const unreadCount = store.db.notifications.filter((n) => n.userId === req.authUser.id && !n.read).length;
    res.json({ notification: note, unreadCount });
  });

  app.patch("/api/notifications/read-all", requireAuth, (req, res) => {
    ensureNotificationStores();
    const nowIso = new Date().toISOString();
    for (const n of store.db.notifications) {
      if (n.userId === req.authUser.id && !n.read) {
        n.read = true;
        n.readAt = nowIso;
      }
    }
    store.save({ collections: ["notifications"] });
    res.json({ ok: true, unreadCount: 0 });
  });

  app.delete("/api/notifications/:id", requireAuth, (req, res) => {
    ensureNotificationStores();
    const idx = store.db.notifications.findIndex(
      (n) => n.id === req.params.id && n.userId === req.authUser.id
    );
    if (idx === -1) return void res.status(404).json({ error: "Notification not found." });
    store.db.notifications.splice(idx, 1);
    store.save({ collections: ["notifications"] });
    const unreadCount = store.db.notifications.filter((n) => n.userId === req.authUser.id && !n.read).length;
    res.json({ ok: true, unreadCount });
  });

  // Preferences
  app.get("/api/notifications/preferences", requireAuth, (req, res) => {
    res.json({ preferences: getUserPreferences(req.authUser.id) });
  });

  app.put("/api/notifications/preferences", requireAuth, (req, res) => {
    const updated = saveUserPreferences(req.authUser.id, req.body || {});
    store.save({ collections: ["notificationPreferences"] });
    res.json({ preferences: updated });
  });

  // Browser Push Permission Status Tracking (100% Free Native Notification API + Service Worker)
  app.get("/api/notifications/push/status", requireAuth, (req, res) => {
    ensureNotificationStores();
    const sub = store.db.notificationSubscriptions.find((s) => s.userId === req.authUser.id);
    res.json({
      subscribed: Boolean(sub && sub.status === "granted"),
      status: sub?.status || "default",
      updatedAt: sub?.updatedAt || null
    });
  });

  app.post("/api/notifications/push/subscribe", requireAuth, (req, res) => {
    ensureNotificationStores();
    const rawStatus = String(req.body?.status || "granted").toLowerCase();
    const status = ["granted", "denied", "default", "unsupported"].includes(rawStatus)
      ? rawStatus
      : "granted";
    const deviceLabel = sanitizeText(req.body?.deviceLabel || req.headers["user-agent"] || "Web Browser", 100);
    const nowIso = new Date().toISOString();
    let sub = store.db.notificationSubscriptions.find((s) => s.userId === req.authUser.id);
    if (!sub) {
      sub = {
        id: `nsub_${req.authUser.id}`,
        userId: req.authUser.id,
        userName: req.authUser.fullName,
        userEmail: req.authUser.email,
        userRole: req.authUser.role,
        createdAt: nowIso
      };
      store.db.notificationSubscriptions.unshift(sub);
    }
    sub.userName = req.authUser.fullName;
    sub.userEmail = req.authUser.email;
    sub.userRole = req.authUser.role;
    sub.status = status;
    sub.deviceLabel = deviceLabel;
    sub.updatedAt = nowIso;
    if (status === "granted") {
      sub.enabledAt = nowIso;
      saveUserPreferences(req.authUser.id, { browserPush: true });
    } else if (status === "denied") {
      saveUserPreferences(req.authUser.id, { browserPush: false });
    }
    store.save({ collections: ["notificationSubscriptions", "notificationPreferences"] });
    res.json({ ok: true, subscription: sub });
  });

  app.delete("/api/notifications/push/unsubscribe", requireAuth, (req, res) => {
    ensureNotificationStores();
    const sub = store.db.notificationSubscriptions.find((s) => s.userId === req.authUser.id);
    if (sub) {
      sub.status = "default";
      sub.updatedAt = new Date().toISOString();
    }
    saveUserPreferences(req.authUser.id, { browserPush: false });
    store.save({ collections: ["notificationSubscriptions", "notificationPreferences"] });
    res.json({ ok: true });
  });

  // Admin Notification Dashboard — see who allowed/denied push + live stats + recent logs
  app.get("/api/admin/notifications/dashboard", requireAuth, requireAdmin, (_req, res) => {
    ensureNotificationStores();
    const allNotes = store.db.notifications;
    const unreadCount = allNotes.filter((n) => !n.read).length;
    const readCount = allNotes.length - unreadCount;
    const subs = store.db.notificationSubscriptions;
    const subMap = new Map(subs.map((s) => [s.userId, s]));

    const countsByCategory = {};
    for (const c of NOTIFICATION_CATEGORIES) countsByCategory[c] = 0;
    for (const n of allNotes) {
      const cat = n.category || inferCategory(n.title, n.route);
      countsByCategory[cat] = (countsByCategory[cat] || 0) + 1;
    }

    const usersDirectory = (store.db.users || []).map((u) => {
      const sub = subMap.get(u.id);
      const myNotes = allNotes.filter((n) => n.userId === u.id);
      return {
        userId: u.id,
        fullName: u.fullName,
        email: u.email,
        phone: u.phone,
        role: u.role,
        pushStatus: sub?.status || "default",
        deviceLabel: sub?.deviceLabel || "—",
        updatedAt: sub?.updatedAt || null,
        totalNotifications: myNotes.length,
        unreadNotifications: myNotes.filter((n) => !n.read).length
      };
    });

    const grantedCount = usersDirectory.filter((u) => u.pushStatus === "granted").length;
    const deniedCount = usersDirectory.filter((u) => u.pushStatus === "denied").length;
    const defaultCount = usersDirectory.filter((u) => u.pushStatus === "default").length;

    res.json({
      stats: {
        totalSent: allNotes.length,
        unreadCount,
        readCount,
        grantedCount,
        deniedCount,
        defaultCount,
        totalUsers: usersDirectory.length,
        countsByCategory
      },
      users: usersDirectory.sort((a, b) => {
        const rank = { granted: 0, denied: 1, default: 2, unsupported: 3 };
        return (rank[a.pushStatus] ?? 9) - (rank[b.pushStatus] ?? 9);
      }),
      recentLogs: allNotes.slice(0, 60).map((n) => {
        const target = store.db.users.find((u) => u.id === n.userId);
        return {
          ...n,
          category: n.category || inferCategory(n.title, n.route),
          recipientName: target?.fullName || n.userId,
          recipientRole: target?.role || "customer"
        };
      })
    });
  });

  // Admin Broadcast / Targeted Notification Sender
  app.post("/api/admin/notifications/send", requireAuth, requireAdmin, (req, res) => {
    ensureNotificationStores();
    const {
      audience = "all",
      targetUserId,
      title,
      body,
      category = "offers",
      priority = "normal",
      route = "/"
    } = req.body || {};

    if (!title || !body) {
      res.status(400).json({ error: "Title and message body are required." });
      return;
    }

    const cleanCategory = NOTIFICATION_CATEGORIES.includes(category) ? category : "offers";
    const subMap = new Map(store.db.notificationSubscriptions.map((s) => [s.userId, s]));
    let recipients = [];

    if (audience === "user" && targetUserId) {
      const target = store.db.users.find((u) => u.id === targetUserId);
      if (!target) return void res.status(404).json({ error: "Target user not found." });
      recipients = [target];
    } else if (audience === "opted_in") {
      recipients = store.db.users.filter((u) => subMap.get(u.id)?.status === "granted");
    } else if (audience === "customers") {
      recipients = store.db.users.filter((u) => u.role === "customer");
    } else if (audience === "staff") {
      recipients = store.db.users.filter((u) => isAdminRole(u.role));
    } else {
      recipients = store.db.users;
    }

    let delivered = 0;
    for (const user of recipients) {
      const note = notifyUser(
        {
          userId: user.id,
          title,
          body,
          category: cleanCategory,
          eventType: `admin_broadcast_${audience}`,
          priority,
          route,
          force: true
        },
        io
      );
      if (note) delivered += 1;
    }

    if (recordAudit) {
      recordAudit(
        req.authUser,
        "NOTIFICATION_BROADCAST",
        audience,
        `Sent "${sanitizeText(title, 60)}" to ${delivered} user(s)`
      );
    }
    store.save({ collections: ["notifications", "auditLogs"] });
    res.json({ ok: true, delivered });
  });
}

export {
  DEFAULT_PREFERENCES,
  NOTIFICATION_CATEGORIES,
  getUserPreferences,
  inferCategory,
  notifyAdmins,
  notifyUser,
  notifyUsersByRole,
  registerNotificationRoutes,
  resolveUserByOrder,
  resolveUserByPartner
};
