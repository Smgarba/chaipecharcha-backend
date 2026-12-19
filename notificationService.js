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
    userId: String(userId),
    title: sanitizeText(title, 120),
    body: sanitizeText(body, 320),
    route: safeRoute(route),
    category: resolvedCategory,
    eventType: sanitizeText(eventType, 60),
    priority: ["low", "normal", "high", "urgent"].includes(priority) ? priority : "normal",
    read: false,
    browserPushEligible: Boolean(prefs.browserPush),
    createdAt: new Date().toISOString()
  };
  if (relatedEntityId) note.relatedEntityId = String(relatedEntityId);
  if (idempotencyKey) note.idempotencyKey = String(idempotencyKey);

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
    try {
      ensureNotificationStores();
      const category = String(req.query.category || "all").toLowerCase();
      const limit = Math.min(100, Math.max(10, Number(req.query.limit) || 50));
      const allMine = store.db.notifications.filter((n) => n && n.userId === req.authUser.id);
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
    } catch (err) {
      console.error("[Notifications] GET /api/notifications error:", err);
      res.status(500).json({ error: "Could not load notifications right now." });
    }
  });

  app.patch("/api/notifications/:id/read", requireAuth, (req, res) => {
    try {
      ensureNotificationStores();
      const note = store.db.notifications.find(
        (n) => n && n.id === req.params.id && n.userId === req.authUser.id
      );
      if (!note) return void res.status(404).json({ error: "Notification not found." });
      note.read = true;
      note.readAt = new Date().toISOString();
      store.save({ collections: ["notifications"] });
      const unreadCount = store.db.notifications.filter((n) => n && n.userId === req.authUser.id && !n.read).length;
      res.json({ notification: note, unreadCount });
    } catch (err) {
      console.error("[Notifications] PATCH read error:", err);
      res.status(500).json({ error: "Could not mark notification as read." });
    }
  });

  app.patch("/api/notifications/read-all", requireAuth, (req, res) => {
    try {
      ensureNotificationStores();
      const nowIso = new Date().toISOString();
      for (const n of store.db.notifications) {
        if (n && n.userId === req.authUser.id && !n.read) {
          n.read = true;
          n.readAt = nowIso;
        }
      }
      store.save({ collections: ["notifications"] });
      res.json({ ok: true, unreadCount: 0 });
    } catch (err) {
      console.error("[Notifications] PATCH read-all error:", err);
      res.status(500).json({ error: "Could not mark notifications as read." });
    }
  });

  app.delete("/api/notifications/:id", requireAuth, (req, res) => {
    try {
      ensureNotificationStores();
      const idx = store.db.notifications.findIndex(
        (n) => n && n.id === req.params.id && n.userId === req.authUser.id
      );
      if (idx === -1) return void res.status(404).json({ error: "Notification not found." });
      store.db.notifications.splice(idx, 1);
      store.save({ collections: ["notifications"] });
      const unreadCount = store.db.notifications.filter((n) => n && n.userId === req.authUser.id && !n.read).length;
      res.json({ ok: true, unreadCount });
    } catch (err) {
      console.error("[Notifications] DELETE error:", err);
      res.status(500).json({ error: "Could not delete notification." });
    }
  });

  // Preferences
  app.get("/api/notifications/preferences", requireAuth, (req, res) => {
    try {
      res.json({ preferences: getUserPreferences(req.authUser.id) });
    } catch (err) {
      console.error("[Notifications] GET preferences error:", err);
      res.status(500).json({ error: "Could not load notification preferences." });
    }
  });

  app.put("/api/notifications/preferences", requireAuth, (req, res) => {
    try {
      const updated = saveUserPreferences(req.authUser.id, req.body && typeof req.body === "object" ? req.body : {});
      store.save({ collections: ["notificationPreferences"] });
      res.json({ preferences: updated });
    } catch (err) {
      console.error("[Notifications] PUT preferences error:", err);
      res.status(500).json({ error: "Could not save notification preferences." });
    }
  });

  // Browser Push Permission Status Tracking (100% Free Native Notification API + Service Worker)
  app.get("/api/notifications/push/status", requireAuth, (req, res) => {
    try {
      ensureNotificationStores();
      const sub = store.db.notificationSubscriptions.find((s) => s && s.userId === req.authUser.id);
      res.json({
        subscribed: Boolean(sub && sub.status === "granted"),
        status: sub?.status || "default",
        updatedAt: sub?.updatedAt || null
      });
    } catch (err) {
      console.error("[Notifications] GET push/status error:", err);
      res.status(500).json({ error: "Could not load push status." });
    }
  });

  app.post("/api/notifications/push/subscribe", requireAuth, (req, res) => {
    try {
      ensureNotificationStores();
      const bodyObj = req.body && typeof req.body === "object" ? req.body : {};
      const rawStatus = String(bodyObj.status || "granted").toLowerCase();
      const status = ["granted", "denied", "default", "unsupported"].includes(rawStatus)
        ? rawStatus
        : "granted";
      const deviceLabel = sanitizeText(bodyObj.deviceLabel || req.headers["user-agent"] || "Web Browser", 100);
      const nowIso = new Date().toISOString();
      let sub = store.db.notificationSubscriptions.find((s) => s && s.userId === req.authUser.id);
      if (!sub) {
        sub = {
          id: `nsub_${req.authUser.id}`,
          userId: req.authUser.id,
          userName: req.authUser.fullName || "User",
          userEmail: req.authUser.email || "",
          userRole: req.authUser.role || "customer",
          createdAt: nowIso
        };
        store.db.notificationSubscriptions.unshift(sub);
      }
      sub.userName = req.authUser.fullName || "User";
      sub.userEmail = req.authUser.email || "";
      sub.userRole = req.authUser.role || "customer";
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
    } catch (err) {
      console.error("[Notifications] POST push/subscribe error:", err);
      res.status(500).json({ error: "Could not update push subscription." });
    }
  });

  app.delete("/api/notifications/push/unsubscribe", requireAuth, (req, res) => {
    try {
      ensureNotificationStores();
      const sub = store.db.notificationSubscriptions.find((s) => s && s.userId === req.authUser.id);
      if (sub) {
        sub.status = "default";
        sub.updatedAt = new Date().toISOString();
      }
      saveUserPreferences(req.authUser.id, { browserPush: false });
      store.save({ collections: ["notificationSubscriptions", "notificationPreferences"] });
      res.json({ ok: true });
    } catch (err) {
      console.error("[Notifications] DELETE push/unsubscribe error:", err);
      res.status(500).json({ error: "Could not unsubscribe push notifications." });
    }
  });

  // Admin Notification Dashboard — see who allowed/denied push + live stats + recent logs
  app.get("/api/admin/notifications/dashboard", requireAuth, requireAdmin, (_req, res) => {
    try {
      ensureNotificationStores();
      const allNotes = store.db.notifications.filter(Boolean);
      const unreadCount = allNotes.filter((n) => !n.read).length;
      const readCount = allNotes.length - unreadCount;
      const subs = store.db.notificationSubscriptions.filter(Boolean);
      const subMap = new Map(subs.map((s) => [s.userId, s]));
      const usersList = Array.isArray(store.db.users) ? store.db.users : [];

      const countsByCategory = {};
      for (const c of NOTIFICATION_CATEGORIES) countsByCategory[c] = 0;
      for (const n of allNotes) {
        const cat = n.category || inferCategory(n.title, n.route);
        countsByCategory[cat] = (countsByCategory[cat] || 0) + 1;
      }

      const usersDirectory = usersList.map((u) => {
        const sub = subMap.get(u.id);
        const myNotes = allNotes.filter((n) => n.userId === u.id);
        return {
          userId: u.id,
          fullName: u.fullName || u.username || "User",
          email: u.email || "",
          phone: u.phone || "",
          role: u.role || "customer",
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
          const target = usersList.find((u) => u.id === n.userId);
          return {
            ...n,
            category: n.category || inferCategory(n.title, n.route),
            recipientName: target?.fullName || n.userId,
            recipientRole: target?.role || "customer"
          };
        })
      });
    } catch (err) {
      console.error("[Notifications] GET admin dashboard error:", err);
      res.status(500).json({ error: "Could not load admin notification dashboard." });
    }
  });

  // Admin Broadcast / Targeted Notification Sender
  app.post("/api/admin/notifications/send", requireAuth, requireAdmin, (req, res) => {
    try {
      ensureNotificationStores();
      const {
        audience = "all",
        targetUserId,
        title,
        body,
        category = "offers",
        priority = "normal",
        route = "/"
      } = req.body && typeof req.body === "object" ? req.body : {};

      if (!title || !body) {
        res.status(400).json({ error: "Title and message body are required." });
        return;
      }

      const usersList = Array.isArray(store.db.users) ? store.db.users : [];
      const cleanCategory = NOTIFICATION_CATEGORIES.includes(category) ? category : "offers";
      const subMap = new Map(store.db.notificationSubscriptions.filter(Boolean).map((s) => [s.userId, s]));
      let recipients = [];

      if (audience === "user" && targetUserId) {
        const target = usersList.find((u) => u.id === targetUserId);
        if (!target) return void res.status(404).json({ error: "Target user not found." });
        recipients = [target];
      } else if (audience === "opted_in") {
        recipients = usersList.filter((u) => subMap.get(u.id)?.status === "granted");
      } else if (audience === "customers") {
        recipients = usersList.filter((u) => u.role === "customer");
      } else if (audience === "staff") {
        recipients = usersList.filter((u) => isAdminRole(u.role));
      } else {
        recipients = usersList;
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
    } catch (err) {
      console.error("[Notifications] POST admin send error:", err);
      res.status(500).json({ error: "Could not send notification right now." });
    }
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
