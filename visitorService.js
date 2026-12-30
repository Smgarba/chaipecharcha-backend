import crypto from "node:crypto";
import { store } from "./store.js";

// Free Indore area coordinates (zero paid API cost, rendered on OpenStreetMap + Leaflet!)
const INDORE_AREA_COORDS = {
  "Vijay Nagar": { lat: 22.7533, lng: 75.8937 },
  "Scheme No. 54": { lat: 22.7506, lng: 75.8878 },
  "Bhawarkuan": { lat: 22.6879, lng: 75.8648 },
  "Sarafa": { lat: 22.7166, lng: 75.8536 },
  "Palasia": { lat: 22.7244, lng: 75.8839 },
  "Old Palasia": { lat: 22.7285, lng: 75.8891 },
  "LIG": { lat: 22.7351, lng: 75.8899 },
  "Geeta Bhawan": { lat: 22.7176, lng: 75.8842 },
  "Rajwada": { lat: 22.7186, lng: 75.8548 },
  "Annapurna": { lat: 22.6951, lng: 75.8342 },
  "Bengali Square": { lat: 22.7219, lng: 75.9102 },
  "Indore": { lat: 22.7196, lng: 75.8577 }
};

const INDORE_POPULAR_PLACES = [
  { label: "Vijay Nagar Square", address: "Vijay Nagar Square, Scheme No. 54, Indore", area: "Vijay Nagar", lat: 22.7533, lng: 75.8937 },
  { label: "Brilliant Sapphire Residency", address: "Scheme No. 54, Vijay Nagar, Indore", area: "Vijay Nagar", lat: 22.7506, lng: 75.8878 },
  { label: "Meghdoot Garden", address: "Meghdoot Garden, Vijay Nagar, Indore", area: "Vijay Nagar", lat: 22.7568, lng: 75.8952 },
  { label: "Bhawarkuan Square & Hostels", address: "Bhawarkuan Main Road, Indore", area: "Bhawarkuan", lat: 22.6879, lng: 75.8648 },
  { label: "DAVV Takshashila Campus", address: "Khandwa Road, Bhawarkuan, Indore", area: "Bhawarkuan", lat: 22.6812, lng: 75.8794 },
  { label: "Holkar Science College Gate", address: "AB Road, Bhawarkuan, Indore", area: "Bhawarkuan", lat: 22.6928, lng: 75.8673 },
  { label: "Vishnupuri iBus Stop", address: "Vishnupuri, AB Road, Bhawarkuan, Indore", area: "Bhawarkuan", lat: 22.6844, lng: 75.8626 },
  { label: "Sarafa Bazaar Night Food Market", address: "Sarafa Bazaar, Near Rajwada, Indore", area: "Sarafa", lat: 22.7166, lng: 75.8536 },
  { label: "Rajwada Palace Circle", address: "Rajwada Chowk, Indore", area: "Rajwada", lat: 22.7186, lng: 75.8548 },
  { label: "56 Dukaan (Chappan Dukaan)", address: "New Palasia, 56 Dukaan Lane, Indore", area: "Palasia", lat: 22.7244, lng: 75.8839 },
  { label: "Old Palasia / Saket Nagar", address: "Old Palasia, AB Road, Indore", area: "Old Palasia", lat: 22.7285, lng: 75.8891 },
  { label: "LIG Square & Hostels", address: "LIG Link Road, AB Road, Indore", area: "LIG", lat: 22.7351, lng: 75.8899 },
  { label: "Geeta Bhawan Square", address: "Geeta Bhawan, AB Road, Indore", area: "Geeta Bhawan", lat: 22.7176, lng: 75.8842 },
  { label: "Annapurna Road", address: "Annapurna Main Road, Indore", area: "Annapurna", lat: 22.6951, lng: 75.8342 },
  { label: "Bengali Square", address: "Bengali Square, Ring Road, Indore", area: "Bengali Square", lat: 22.7219, lng: 75.9102 },
  { label: "SGSITS College Campus", address: "23 Park Road, Vallabh Nagar, Indore", area: "Palasia", lat: 22.7252, lng: 75.8712 },
  { label: "C21 & Malhar Mega Mall", address: "AB Road, Vijay Nagar, Indore", area: "Vijay Nagar", lat: 22.7441, lng: 75.8938 },
  { label: "Bholaram Ustad Marg", address: "Bholaram Ustad Marg, Bhawarkuan, Indore", area: "Bhawarkuan", lat: 22.6915, lng: 75.8691 },
  { label: "Tower Square (Sapna Sangeeta)", address: "Sapna Sangeeta Road, Indore", area: "Bhawarkuan", lat: 22.7035, lng: 75.8718 },
  { label: "Scheme No. 78", address: "Scheme No. 78, Vijay Nagar, Indore", area: "Vijay Nagar", lat: 22.7621, lng: 75.8984 }
];

const geoCache = new Map();

function findNearestIndoreArea(lat, lng) {
  let best = { area: "Indore", dist: Infinity, lat: INDORE_AREA_COORDS.Indore.lat, lng: INDORE_AREA_COORDS.Indore.lng };
  for (const [label, coords] of Object.entries(INDORE_AREA_COORDS)) {
    if (label === "Indore") continue;
    const dLat = coords.lat - lat;
    const dLng = coords.lng - lng;
    const dist = dLat * dLat + dLng * dLng;
    if (dist < best.dist) {
      best = { area: label, dist, lat: coords.lat, lng: coords.lng };
    }
  }
  return best.area;
}

const TRAFFIC_SOURCE_LABELS = {
  qr_scan: "QR Code Scan",
  instagram: "Instagram",
  direct: "Direct / Website Search",
  google_search: "Google / Web Search",
  whatsapp: "WhatsApp",
  facebook: "Facebook",
  youtube: "YouTube",
  referral_link: "Referral Link"
};

const DEFAULT_TRAFFIC_LINKS = [
  {
    id: "tlnk_qr_main",
    name: "Main Store & Table QR Code",
    code: "QRMAIN",
    channel: "qr_scan",
    targetPath: "/",
    clicks: 0,
    uniqueSessions: 0,
    createdAt: "2026-12-01T00:00:00.000Z"
  },
  {
    id: "tlnk_ig_bio",
    name: "Instagram Bio & Stories",
    code: "IGBIO",
    channel: "instagram",
    targetPath: "/",
    clicks: 0,
    uniqueSessions: 0,
    createdAt: "2026-12-01T00:00:00.000Z"
  },
  {
    id: "tlnk_wa_share",
    name: "WhatsApp Broadcast / Share",
    code: "WASHARE",
    channel: "whatsapp",
    targetPath: "/",
    clicks: 0,
    uniqueSessions: 0,
    createdAt: "2026-12-01T00:00:00.000Z"
  },
  {
    id: "tlnk_yt_desc",
    name: "YouTube Description Link",
    code: "YTDESC",
    channel: "youtube",
    targetPath: "/",
    clicks: 0,
    uniqueSessions: 0,
    createdAt: "2026-12-01T00:00:00.000Z"
  },
  {
    id: "tlnk_direct_main",
    name: "Direct Website Share",
    code: "DIRECT",
    channel: "direct",
    targetPath: "/",
    clicks: 0,
    uniqueSessions: 0,
    createdAt: "2026-12-01T00:00:00.000Z"
  }
];

const recentScanHits = new Map();

function ensureVisitorStore() {
  if (!Array.isArray(store.db.visitorEvents)) store.db.visitorEvents = [];
  if (!Array.isArray(store.db.trafficEvents)) store.db.trafficEvents = [];
  if (!Array.isArray(store.db.trafficRegistrations)) store.db.trafficRegistrations = [];
  if (!Array.isArray(store.db.trafficLinks) || store.db.trafficLinks.length === 0) {
    store.db.trafficLinks = DEFAULT_TRAFFIC_LINKS.map((l) => ({ ...l, scanHits: 0, registrations: 0 }));
  }
}

function recordTrafficRegistration({ sessionId, user, attribution, referrer, ua }) {
  ensureVisitorStore();
  if (!user || !user.id) return { source: "direct", refCode: "" };
  const safeSessionId = String(sessionId || "").trim().slice(0, 64);
  const attr = attribution && typeof attribution === "object" ? attribution : {};
  const attrRefCode = sanitizeLinkCode(attr.refCode);
  const visitorRecord = safeSessionId
    ? store.db.visitorEvents.find((v) => v.sessionId === safeSessionId)
    : null;

  const detectedFromAttr = classifyTrafficSource({
    src: String(attr.source || "").trim().slice(0, 40),
    utmSource: String(attr.utmSource || "").trim().slice(0, 60),
    utmMedium: String(attr.utmMedium || "").trim().slice(0, 60),
    refCode: attrRefCode,
    qrFlag: attr.qr,
    referrer: String(attr.referrer || referrer || "").trim().slice(0, 300),
    ua: String(ua || "")
  });

  const visitorSource =
    visitorRecord?.trafficSource && TRAFFIC_SOURCE_LABELS[visitorRecord.trafficSource]
      ? visitorRecord.trafficSource
      : "direct";

  // Prefer first non-direct attribution across server session history and client storage
  const finalSource =
    visitorSource !== "direct" ? visitorSource : detectedFromAttr;
  const finalRefCode = sanitizeLinkCode(visitorRecord?.refCode || attrRefCode);

  const alreadyRecorded = store.db.trafficRegistrations.some((r) => r.userId === user.id);
  const nowIso = new Date().toISOString();
  if (!alreadyRecorded) {
    store.db.trafficRegistrations.unshift({
      id: `treg_${crypto.randomUUID().slice(0, 8)}`,
      userId: user.id,
      userName: String(user.fullName || "New User").slice(0, 80),
      sessionId: safeSessionId,
      source: finalSource,
      refCode: finalRefCode,
      dayKey: nowIso.slice(0, 10),
      timestamp: nowIso
    });
    if (store.db.trafficRegistrations.length > 5000) {
      store.db.trafficRegistrations = store.db.trafficRegistrations.slice(0, 5000);
    }
    if (finalRefCode) {
      const matchedLink = store.db.trafficLinks.find(
        (l) => String(l.code || "").toUpperCase() === finalRefCode
      );
      if (matchedLink) {
        matchedLink.registrations = (matchedLink.registrations || 0) + 1;
        matchedLink.lastRegistrationAt = nowIso;
      }
    }
  }

  return { source: finalSource, refCode: finalRefCode };
}

function classifyTrafficSource({ src, utmSource, utmMedium, refCode, qrFlag, referrer, ua }) {
  const s = String(src || "").trim().toLowerCase();
  const uSrc = String(utmSource || "").trim().toLowerCase();
  const uMed = String(utmMedium || "").trim().toLowerCase();
  const code = String(refCode || "").trim().toUpperCase();
  const ref = String(referrer || "").trim().toLowerCase();
  const agent = String(ua || "").toLowerCase();

  // 1. Check explicit tracked link code first
  if (code && Array.isArray(store.db.trafficLinks)) {
    const matchedLink = store.db.trafficLinks.find((l) => String(l.code || "").toUpperCase() === code);
    if (matchedLink && TRAFFIC_SOURCE_LABELS[matchedLink.channel]) {
      return matchedLink.channel;
    }
  }

  // 2. QR Scan indicators
  if (qrFlag === true || qrFlag === "1" || qrFlag === "true" || s === "qr" || s === "qr_scan" || uMed === "qr" || uSrc === "qr" || code.startsWith("QR")) {
    return "qr_scan";
  }

  // 3. Explicit query params
  const hint = `${s} ${uSrc}`;
  if (/\b(instagram|insta|ig)\b/.test(hint)) return "instagram";
  if (/\b(whatsapp|wa)\b/.test(hint)) return "whatsapp";
  if (/\b(youtube|yt|youtu)\b/.test(hint)) return "youtube";
  if (/\b(facebook|fb)\b/.test(hint)) return "facebook";
  if (/\b(google|search|bing|duckduckgo)\b/.test(hint)) return "google_search";
  if (/\b(direct|web|typed)\b/.test(hint)) return "direct";
  if (code && code !== "DIRECT") return "referral_link";

  // 4. Instagram / Facebook in-app browser User-Agent detection (super reliable when IG strips referrer!)
  if (agent.includes("instagram")) return "instagram";
  if (agent.includes("fban") || agent.includes("fbav") || agent.includes("fb_iab")) return "facebook";

  // 5. Referrer hostname classification
  if (ref) {
    if (ref.includes("instagram.com") || ref.includes("l.instagram.")) return "instagram";
    if (ref.includes("whatsapp.com") || ref.includes("wa.me")) return "whatsapp";
    if (ref.includes("youtube.com") || ref.includes("youtu.be")) return "youtube";
    if (ref.includes("facebook.com") || ref.includes("fb.com") || ref.includes("l.facebook.")) return "facebook";
    if (ref.includes("google.") || ref.includes("bing.") || ref.includes("duckduckgo.") || ref.includes("yahoo.")) return "google_search";
    const isSelf =
      ref.includes("chuskify.live") ||
      ref.includes("chuskify.in") ||
      ref.includes("chaipecharcha") ||
      ref.includes("localhost") ||
      ref.includes("127.0.0.1") ||
      ref.includes(".run.app") ||
      ref.includes(".vercel.app");
    if (!isSelf) return "referral_link";
  }

  return "direct";
}

function sanitizeSafeTargetPath(raw) {
  const clean = String(raw || "/").trim().slice(0, 160);
  if (!clean || !clean.startsWith("/") || clean.startsWith("//")) return "/";
  return clean;
}

function sanitizeLinkCode(raw) {
  return String(raw || "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_-]/g, "")
    .slice(0, 28);
}

function detectDevice(ua = "") {
  if (/iPad|Tablet/i.test(ua)) return "Tablet";
  if (/Mobile|Android|iPhone|iPod/i.test(ua)) return "Mobile";
  return "Desktop";
}

function detectBrowser(ua = "") {
  if (/Edg/i.test(ua)) return "Edge";
  if (/Chrome/i.test(ua)) return "Chrome";
  if (/Firefox/i.test(ua)) return "Firefox";
  if (/Safari/i.test(ua)) return "Safari";
  return "Browser";
}

function matchAreaCoords(areaName) {
  const clean = String(areaName || "").trim().toLowerCase();
  if (!clean) return { area: "Indore", ...INDORE_AREA_COORDS.Indore };
  for (const [label, coords] of Object.entries(INDORE_AREA_COORDS)) {
    if (clean.includes(label.toLowerCase()) || label.toLowerCase().includes(clean)) {
      return { area: label, ...coords };
    }
  }
  return { area: areaName || "Indore", ...INDORE_AREA_COORDS.Indore };
}

function inferAreaFromRequest(req, bodyArea, user) {
  // 1. User's chosen / saved delivery area
  if (bodyArea && typeof bodyArea === "string" && bodyArea.trim()) {
    return matchAreaCoords(bodyArea.trim());
  }
  if (user?.savedArea) {
    return matchAreaCoords(user.savedArea);
  }
  // 2. Free CDN/proxy geo headers (Vercel / Cloudflare provide these at ₹0!)
  const headerCity = req.headers["x-vercel-ip-city"] || req.headers["cf-ipcity"] || "";
  if (headerCity && typeof headerCity === "string") {
    try {
      const decoded = decodeURIComponent(headerCity).trim();
      if (decoded) return { area: decoded, ...matchAreaCoords(decoded) };
    } catch {
      return { area: headerCity.trim(), ...matchAreaCoords(headerCity.trim()) };
    }
  }
  // 3. Default Indore Tapri Hub center
  return { area: "Indore", ...INDORE_AREA_COORDS.Indore };
}

function registerVisitorRoutes(app, io, { requireAuth, requireAdmin }) {
  ensureVisitorStore();

  // Lightweight ₹0 visitor ping (no paid API keys required!)
  app.post("/api/analytics/ping", (req, res) => {
    try {
      ensureVisitorStore();
      const body = req.body && typeof req.body === "object" ? req.body : {};
      const sessionId = String(body.sessionId || "").trim().slice(0, 64);
      if (!sessionId) return void res.json({ ok: false });

      const ua = String(req.headers["user-agent"] || "");
      const path = String(body.path || "/").slice(0, 140);
      const areaMeta = inferAreaFromRequest(req, body.area, req.authUser);

      // Classify traffic source (QR Scan, Instagram, Direct, Google Search, WhatsApp, etc.)
      const refCode = sanitizeLinkCode(body.refCode);
      const srcParam = String(body.source || "").trim().slice(0, 40);
      const utmSource = String(body.utmSource || "").trim().slice(0, 60);
      const utmMedium = String(body.utmMedium || "").trim().slice(0, 60);
      const utmCampaign = String(body.utmCampaign || "").trim().slice(0, 80);
      const referrer = String(body.referrer || req.headers.referer || "").trim().slice(0, 300);
      const detectedSource = classifyTrafficSource({
        src: srcParam,
        utmSource,
        utmMedium,
        refCode,
        qrFlag: body.qr,
        referrer,
        ua
      });

      // Only accept exact GPS coords when user explicitly granted browser geolocation permission
      let lat = areaMeta.lat;
      let lng = areaMeta.lng;
      let locationSource = body.area || req.authUser?.savedArea ? "delivery_area" : req.headers["x-vercel-ip-city"] || req.headers["cf-ipcity"] ? "network_header" : "city_default";
      if (
        body.geoGranted === true &&
        typeof body.lat === "number" &&
        typeof body.lng === "number" &&
        body.lat >= -90 &&
        body.lat <= 90 &&
        body.lng >= -180 &&
        body.lng <= 180
      ) {
        lat = Number(body.lat.toFixed(4));
        lng = Number(body.lng.toFixed(4));
        locationSource = "browser_permission";
      }

      const nowIso = new Date().toISOString();
      const dayKey = nowIso.slice(0, 10);
      const existing = store.db.visitorEvents.find((v) => v.sessionId === sessionId);
      const isNewSession = !existing;
      if (existing) {
        existing.path = path;
        existing.area = areaMeta.area;
        existing.lat = lat;
        existing.lng = lng;
        existing.locationSource = locationSource;
        existing.device = detectDevice(ua);
        existing.browser = detectBrowser(ua);
        existing.visits = (existing.visits || 1) + 1;
        existing.lastSeenAt = nowIso;
        if (!existing.trafficSource || (existing.trafficSource === "direct" && detectedSource !== "direct")) {
          existing.trafficSource = detectedSource;
        }
        if (refCode && !existing.refCode) existing.refCode = refCode;
        if (req.authUser) {
          existing.userId = req.authUser.id;
          existing.userName = req.authUser.fullName;
          existing.userEmail = req.authUser.email;
        }
      } else {
        store.db.visitorEvents.unshift({
          id: `vis_${crypto.randomUUID().slice(0, 8)}`,
          sessionId,
          userId: req.authUser?.id || null,
          userName: req.authUser?.fullName || "Guest Visitor",
          userEmail: req.authUser?.email || "",
          path,
          area: areaMeta.area,
          lat,
          lng,
          locationSource,
          device: detectDevice(ua),
          browser: detectBrowser(ua),
          trafficSource: detectedSource,
          refCode: refCode || "",
          utmCampaign: utmCampaign || "",
          referrer: referrer || "",
          visits: 1,
          firstSeenAt: nowIso,
          lastSeenAt: nowIso
        });
      }

      // Track raw landing scan hits for QR / referral links (5s dedup guards StrictMode double-mounts)
      if (body.isLanding === true && refCode) {
        const hitKey = `${sessionId}:${refCode}:${detectedSource}`;
        const prevHit = recentScanHits.get(hitKey) || 0;
        const nowMs = Date.now();
        if (nowMs - prevHit > 5000) {
          recentScanHits.set(hitKey, nowMs);
          if (recentScanHits.size > 2000) {
            for (const [k, t] of recentScanHits.entries()) {
              if (nowMs - t > 10000) recentScanHits.delete(k);
            }
          }
          const matchedHitLink = store.db.trafficLinks.find(
            (l) => String(l.code || "").toUpperCase() === refCode
          );
          if (matchedHitLink) {
            matchedHitLink.scanHits = (matchedHitLink.scanHits || 0) + 1;
            matchedHitLink.lastClickAt = nowIso;
          }
        }
      }

      // Record per-session-per-day traffic source event (prevents 60s heartbeat inflation!)
      const effectiveSource = existing?.trafficSource || detectedSource;
      const shouldLogTraffic =
        body.isLanding === true ||
        isNewSession ||
        !store.db.trafficEvents.some(
          (t) => t.sessionId === sessionId && t.dayKey === dayKey && t.source === detectedSource && (t.refCode || "") === (refCode || "")
        );
      if (shouldLogTraffic) {
        const duplicateRecent = store.db.trafficEvents.some(
          (t) =>
            t.sessionId === sessionId &&
            t.dayKey === dayKey &&
            t.source === detectedSource &&
            (t.refCode || "") === (refCode || "")
        );
        if (!duplicateRecent) {
          store.db.trafficEvents.unshift({
            id: `trf_${crypto.randomUUID().slice(0, 8)}`,
            sessionId,
            source: detectedSource,
            refCode: refCode || "",
            utmCampaign: utmCampaign || "",
            referrer: referrer || "",
            path,
            area: areaMeta.area,
            device: detectDevice(ua),
            userId: req.authUser?.id || null,
            dayKey,
            timestamp: nowIso
          });
          if (store.db.trafficEvents.length > 5000) {
            store.db.trafficEvents = store.db.trafficEvents.slice(0, 5000);
          }
          if (refCode) {
            const matchedLink = store.db.trafficLinks.find((l) => String(l.code || "").toUpperCase() === refCode);
            if (matchedLink) {
              matchedLink.clicks = (matchedLink.clicks || 0) + 1;
              if (isNewSession) matchedLink.uniqueSessions = (matchedLink.uniqueSessions || 0) + 1;
              matchedLink.lastClickAt = nowIso;
            }
          }
        }
      }

      if (store.db.visitorEvents.length > 1500) {
        store.db.visitorEvents = store.db.visitorEvents.slice(0, 1500);
      }
      store.save({ collections: ["visitorEvents"] });

      if (io) {
        const activeCutoff = Date.now() - 5 * 60 * 1000;
        const activeVisitors = store.db.visitorEvents.filter((v) => new Date(v.lastSeenAt).getTime() >= activeCutoff).length;
        io.to("admin").emit("analytics:live", { activeVisitors, area: areaMeta.area, source: effectiveSource, at: Date.now() });
      }
      res.json({ ok: true, area: areaMeta.area, source: effectiveSource, locationSource });
    } catch (err) {
      console.error("[Analytics] ping error:", err);
      res.status(500).json({ error: "Could not record visitor update." });
    }
  });

  // Admin Traffic Source Analytics (QR Scan, Instagram, Direct, Google Search, WhatsApp, etc.) + Referral Links
  app.get("/api/admin/analytics/sources", requireAuth, requireAdmin, (req, res) => {
    try {
      ensureVisitorStore();
      const range = String(req.query.range || "30d").toLowerCase();
      const days = range === "today" ? 1 : range === "7d" ? 7 : range === "90d" ? 90 : 30;
      const cutoffMs = Date.now() - days * 86400000;
      const todayKey = new Date().toISOString().slice(0, 10);

      const allEvents = store.db.trafficEvents || [];
      const events = allEvents.filter((e) => new Date(e.timestamp).getTime() >= cutoffMs);
      const allRegs = store.db.trafficRegistrations || [];
      const regs = allRegs.filter((r) => new Date(r.timestamp).getTime() >= cutoffMs);

      const counts = {
        qr_scan: 0,
        instagram: 0,
        direct: 0,
        google_search: 0,
        whatsapp: 0,
        facebook: 0,
        youtube: 0,
        referral_link: 0
      };
      const regCounts = {
        qr_scan: 0,
        instagram: 0,
        direct: 0,
        google_search: 0,
        whatsapp: 0,
        facebook: 0,
        youtube: 0,
        referral_link: 0
      };
      const uniqueSessions = new Set();
      const uniqueQrSessions = new Set();
      let todayVisits = 0;
      let todayQrScans = 0;
      const perDayMap = new Map();
      const linkStatsMap = new Map();
      const linkRegMap = new Map();

      const chartDays = Math.min(14, Math.max(7, days));
      const dayWise = [];
      for (let i = chartDays - 1; i >= 0; i--) {
        const dt = new Date(Date.now() - i * 86400000);
        const day = dt.toISOString().slice(0, 10);
        const label = dt.toLocaleDateString("en-IN", { day: "2-digit", month: "short" });
        const bucket = { day, label, total: 0, qr_scan: 0, instagram: 0, direct: 0, other: 0, qr_reg: 0 };
        perDayMap.set(day, bucket);
        dayWise.push(bucket);
      }

      for (const ev of events) {
        const src = TRAFFIC_SOURCE_LABELS[ev.source] ? ev.source : "direct";
        counts[src] = (counts[src] || 0) + 1;
        if (ev.sessionId) {
          uniqueSessions.add(ev.sessionId);
          if (src === "qr_scan") uniqueQrSessions.add(ev.sessionId);
        }
        const dKey = ev.dayKey || String(ev.timestamp || "").slice(0, 10);
        if (dKey === todayKey) {
          todayVisits += 1;
          if (src === "qr_scan") todayQrScans += 1;
        }

        const bucket = perDayMap.get(dKey);
        if (bucket) {
          bucket.total += 1;
          if (src === "qr_scan") bucket.qr_scan += 1;
          else if (src === "instagram") bucket.instagram += 1;
          else if (src === "direct") bucket.direct += 1;
          else bucket.other += 1;
        }

        if (ev.refCode) {
          const code = String(ev.refCode).toUpperCase();
          const cur = linkStatsMap.get(code) || { visits: 0, sessions: new Set() };
          cur.visits += 1;
          if (ev.sessionId) cur.sessions.add(ev.sessionId);
          linkStatsMap.set(code, cur);
        }
      }

      for (const reg of regs) {
        const src = TRAFFIC_SOURCE_LABELS[reg.source] ? reg.source : "direct";
        regCounts[src] = (regCounts[src] || 0) + 1;
        const dKey = reg.dayKey || String(reg.timestamp || "").slice(0, 10);
        const bucket = perDayMap.get(dKey);
        if (bucket && src === "qr_scan") {
          bucket.qr_reg += 1;
        }
        if (reg.refCode) {
          const code = String(reg.refCode).toUpperCase();
          linkRegMap.set(code, (linkRegMap.get(code) || 0) + 1);
        }
      }

      const totalVisits = events.length;
      const totalRegistrations = regs.length;
      const qrScans = counts.qr_scan || 0;
      const qrRegistrations = regCounts.qr_scan || 0;
      const totalQrScanHitsFromLinks = (store.db.trafficLinks || [])
        .filter((l) => l.channel === "qr_scan")
        .reduce((sum, l) => sum + Number(l.scanHits || l.clicks || 0), 0);
      const totalQrScanHits = Math.max(totalQrScanHitsFromLinks, qrScans);
      const qrConversionPct =
        qrScans > 0 ? Number(((qrRegistrations / qrScans) * 100).toFixed(1)) : 0;

      const breakdown = Object.entries(TRAFFIC_SOURCE_LABELS)
        .map(([key, label]) => ({
          key,
          label,
          count: counts[key] || 0,
          registrations: regCounts[key] || 0,
          sharePct: totalVisits > 0 ? Number((((counts[key] || 0) / totalVisits) * 100).toFixed(1)) : 0
        }))
        .sort((a, b) => b.count - a.count || b.registrations - a.registrations);

      const links = (store.db.trafficLinks || []).map((l) => {
        const code = String(l.code || "").toUpperCase();
        const st = linkStatsMap.get(code);
        const rangeVisits = st ? st.visits : 0;
        const rangeRegistrations = linkRegMap.get(code) || 0;
        const totalScans = Math.max(Number(l.scanHits || 0), Number(l.clicks || 0));
        return {
          ...l,
          totalScans,
          rangeVisits,
          rangeUnique: st ? st.sessions.size : 0,
          rangeRegistrations,
          totalRegistrations: Number(l.registrations || 0),
          conversionPct:
            rangeVisits > 0 ? Number(((rangeRegistrations / rangeVisits) * 100).toFixed(1)) : 0
        };
      });

      res.json({
        range,
        summary: {
          totalVisits,
          uniqueVisitors: uniqueSessions.size,
          todayVisits,
          qrScans,
          todayQrScans,
          uniqueQrScanners: uniqueQrSessions.size,
          totalQrScanHits,
          instagramVisits: counts.instagram || 0,
          directVisits: counts.direct || 0,
          googleVisits: counts.google_search || 0,
          whatsappVisits: counts.whatsapp || 0,
          youtubeVisits: counts.youtube || 0,
          facebookVisits: counts.facebook || 0,
          referralVisits: counts.referral_link || 0,
          totalRegistrations,
          qrRegistrations,
          instagramRegistrations: regCounts.instagram || 0,
          directRegistrations: regCounts.direct || 0,
          otherRegistrations:
            (regCounts.google_search || 0) +
            (regCounts.whatsapp || 0) +
            (regCounts.youtube || 0) +
            (regCounts.facebook || 0) +
            (regCounts.referral_link || 0),
          qrConversionPct
        },
        breakdown,
        dayWise,
        links,
        recentEvents: events.slice(0, 80).map((e) => ({
          ...e,
          sourceLabel: TRAFFIC_SOURCE_LABELS[e.source] || "Direct / Website Search"
        })),
        recentRegistrations: regs.slice(0, 40).map((r) => ({
          id: r.id,
          userName: r.userName,
          source: r.source,
          sourceLabel: TRAFFIC_SOURCE_LABELS[r.source] || "Direct / Website Search",
          refCode: r.refCode || "",
          timestamp: r.timestamp
        }))
      });
    } catch (err) {
      console.error("[Analytics] sources error:", err);
      res.status(500).json({ error: "Could not load traffic source analytics." });
    }
  });

  // Admin: Create trackable referral / QR campaign link
  app.post("/api/admin/analytics/links", requireAuth, requireAdmin, (req, res) => {
    try {
      ensureVisitorStore();
      const name = String(req.body?.name || "").trim().slice(0, 80);
      const channel = TRAFFIC_SOURCE_LABELS[req.body?.channel] ? req.body.channel : "referral_link";
      const targetPath = sanitizeSafeTargetPath(req.body?.targetPath);
      const rawCode = sanitizeLinkCode(req.body?.code || name.slice(0, 10));
      const code = rawCode || `REF${crypto.randomInt(100, 999)}`;

      if (!name) return void res.status(400).json({ error: "Link name is required." });
      if (store.db.trafficLinks.some((l) => String(l.code || "").toUpperCase() === code)) {
        return void res.status(409).json({ error: `Code "${code}" already exists. Choose a different code.` });
      }

      const link = {
        id: `tlnk_${crypto.randomUUID().slice(0, 8)}`,
        name,
        code,
        channel,
        targetPath,
        clicks: 0,
        uniqueSessions: 0,
        createdAt: new Date().toISOString()
      };
      store.db.trafficLinks.unshift(link);
      store.save({ diskOnly: true });
      res.status(201).json({ link });
    } catch (err) {
      console.error("[Analytics] create link error:", err);
      res.status(500).json({ error: "Could not create tracking link." });
    }
  });

  // Admin: Delete custom tracking link
  app.delete("/api/admin/analytics/links/:id", requireAuth, requireAdmin, (req, res) => {
    ensureVisitorStore();
    const before = store.db.trafficLinks.length;
    store.db.trafficLinks = store.db.trafficLinks.filter((l) => l.id !== req.params.id);
    if (store.db.trafficLinks.length === before) {
      return void res.status(404).json({ error: "Tracking link not found." });
    }
    store.save({ diskOnly: true });
    res.json({ ok: true });
  });

  // Admin Live Visitors, Area-wise Orders & Free Map Data
  app.get("/api/admin/analytics/live", requireAuth, requireAdmin, (req, res) => {
    try {
      ensureVisitorStore();
      const range = String(req.query.range || "monthly").toLowerCase();
      const rangeMs = range === "daily" ? 86400000 : range === "weekly" ? 7 * 86400000 : 30 * 86400000;
      const cutoff = Date.now() - rangeMs;
      const activeCutoff = Date.now() - 5 * 60 * 1000;

      const visitors = store.db.visitorEvents;
      const activeVisitors = visitors.filter((v) => new Date(v.lastSeenAt).getTime() >= activeCutoff);
      const recentOrders = (store.db.orders || []).filter(
        (o) => new Date(o.createdAt).getTime() >= cutoff && !["Cancelled", "Rejected"].includes(o.status)
      );

      // Area-wise aggregation (visitors + orders + revenue)
      const areaMap = new Map();
      const touchArea = (rawName) => {
        const info = matchAreaCoords(rawName);
        if (!areaMap.has(info.area)) {
          areaMap.set(info.area, {
            area: info.area,
            lat: info.lat,
            lng: info.lng,
            visitors: 0,
            activeNow: 0,
            orders: 0,
            revenue: 0
          });
        }
        return areaMap.get(info.area);
      };

      for (const v of visitors) {
        const row = touchArea(v.area);
        row.visitors += 1;
        if (new Date(v.lastSeenAt).getTime() >= activeCutoff) row.activeNow += 1;
      }
      for (const o of recentOrders) {
        const row = touchArea(o.area);
        row.orders += 1;
        row.revenue = Number((row.revenue + Number(o.totalAmount || 0)).toFixed(2));
      }

      const devices = { Mobile: 0, Desktop: 0, Tablet: 0 };
      const topPagesMap = new Map();
      for (const v of visitors) {
        devices[v.device] = (devices[v.device] || 0) + 1;
        const p = v.path || "/";
        topPagesMap.set(p, (topPagesMap.get(p) || 0) + (v.visits || 1));
      }

      const topPages = [...topPagesMap.entries()]
        .map(([path, views]) => ({ path, views }))
        .sort((a, b) => b.views - a.views)
        .slice(0, 8);

      res.json({
        range,
        summary: {
          activeNow: Math.max(activeVisitors.length, 0),
          totalTrackedVisitors: visitors.length,
          totalOrdersInRange: recentOrders.length,
          totalRevenueInRange: Number(recentOrders.reduce((acc, o) => acc + Number(o.totalAmount || 0), 0).toFixed(2)),
          areasCovered: areaMap.size
        },
        areas: [...areaMap.values()].sort((a, b) => b.orders - a.orders || b.visitors - a.visitors),
        activeVisitors: activeVisitors.slice(0, 40),
        recentVisitors: visitors.slice(0, 60),
        devices,
        topPages
      });
    } catch (err) {
      console.error("[Analytics] admin live error:", err);
      res.status(500).json({ error: "Could not load live analytics." });
    }
  });

  // Free Location & Address Autocomplete (Curated Indore + OpenStreetMap Nominatim)
  app.get("/api/location/search", async (req, res) => {
    try {
      const q = String(req.query.q || "").trim().slice(0, 120);
      const qLower = q.toLowerCase();

      const localMatches = INDORE_POPULAR_PLACES.filter(
        (p) =>
          !qLower ||
          p.label.toLowerCase().includes(qLower) ||
          p.address.toLowerCase().includes(qLower) ||
          p.area.toLowerCase().includes(qLower)
      ).slice(0, 6);

      if (q.length < 3) {
        return void res.json({
          suggestions: localMatches.map((p) => ({
            ...p,
            displayName: `${p.label}, ${p.area}`,
            source: "indore_local"
          }))
        });
      }

      const cacheKey = `q:${qLower}`;
      const cached = geoCache.get(cacheKey);
      if (cached && Date.now() - cached.at < 10 * 60 * 1000) {
        return void res.json({ suggestions: cached.suggestions });
      }

      const suggestions = localMatches.map((p) => ({
        ...p,
        displayName: `${p.label}, ${p.area}`,
        source: "indore_local"
      }));

      // Enrich with free OpenStreetMap Nominatim results (India/Indore biased)
      try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 3200);
        const query = /indore/i.test(q) ? q : `${q}, Indore, Madhya Pradesh`;
        const url = `https://nominatim.openstreetmap.org/search?format=json&addressdetails=1&limit=5&countrycodes=in&q=${encodeURIComponent(query)}`;
        const response = await fetch(url, {
          headers: { "User-Agent": "ChaiPeCharcha-ITN/1.0 (Indore delivery location search)" },
          signal: controller.signal
        });
        clearTimeout(timeout);
        if (response.ok) {
          const rows = await response.json();
          const seen = new Set(suggestions.map((s) => s.address.toLowerCase()));
          for (const row of Array.isArray(rows) ? rows : []) {
            const display = String(row.display_name || "").trim();
            if (!display) continue;
            const shortParts = display.split(",").map((part) => part.trim()).filter(Boolean).slice(0, 4);
            const shortAddress = shortParts.join(", ");
            if (seen.has(shortAddress.toLowerCase())) continue;
            seen.add(shortAddress.toLowerCase());
            const lat = Number(row.lat);
            const lng = Number(row.lon);
            const areaGuess =
              row.address?.suburb ||
              row.address?.neighbourhood ||
              row.address?.city_district ||
              row.address?.road ||
              (Number.isFinite(lat) && Number.isFinite(lng) ? findNearestIndoreArea(lat, lng) : "Indore");
            const matchedArea = matchAreaCoords(areaGuess).area;
            suggestions.push({
              label: shortParts[0] || areaGuess,
              displayName: shortParts.slice(0, 3).join(", "),
              address: shortAddress,
              area: matchedArea || "Indore",
              lat: Number.isFinite(lat) ? Number(lat.toFixed(5)) : 22.7196,
              lng: Number.isFinite(lng) ? Number(lng.toFixed(5)) : 75.8577,
              source: "osm"
            });
          }
        }
      } catch {
        // Gracefully keep local Indore matches when external geocoder times out or is blocked
      }

      const finalList = suggestions.slice(0, 8);
      geoCache.set(cacheKey, { at: Date.now(), suggestions: finalList });
      if (geoCache.size > 250) {
        const firstKey = geoCache.keys().next().value;
        geoCache.delete(firstKey);
      }
      res.json({ suggestions: finalList });
    } catch (err) {
      console.error("[Location] search error:", err);
      res.json({ suggestions: [] });
    }
  });

  // Free Reverse Geocoding for explicit GPS permission (OpenStreetMap Nominatim + nearest Indore hub fallback)
  app.get("/api/location/reverse", async (req, res) => {
    try {
      const lat = Number(req.query.lat);
      const lng = Number(req.query.lng);
      if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
        return void res.status(400).json({ error: "Valid latitude and longitude are required." });
      }
      const nearestArea = findNearestIndoreArea(lat, lng);
      let label = nearestArea;
      let address = `${nearestArea}, Indore, Madhya Pradesh`;
      let area = nearestArea;

      try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 3200);
        const url = `https://nominatim.openstreetmap.org/reverse?format=json&addressdetails=1&lat=${encodeURIComponent(lat)}&lon=${encodeURIComponent(lng)}`;
        const response = await fetch(url, {
          headers: { "User-Agent": "ChaiPeCharcha-ITN/1.0 (Indore delivery location lookup)" },
          signal: controller.signal
        });
        clearTimeout(timeout);
        if (response.ok) {
          const row = await response.json();
          const addr = row.address || {};
          const picked = addr.suburb || addr.neighbourhood || addr.road || addr.city_district || addr.city || addr.town || nearestArea;
          const shortParts = String(row.display_name || "")
            .split(",")
            .map((p) => p.trim())
            .filter(Boolean)
            .slice(0, 4);
          if (picked) label = picked;
          if (shortParts.length > 0) address = shortParts.join(", ");
          const cityText = String(addr.city || addr.state_district || "").toLowerCase();
          if (cityText && !cityText.includes("indore")) {
            area = String(addr.city || addr.town || picked).slice(0, 50);
          } else {
            area = matchAreaCoords(picked).area || nearestArea;
          }
        }
      } catch {
        // fallback cleanly to nearest Indore area
      }

      res.json({
        label,
        area,
        address,
        lat: Number(lat.toFixed(5)),
        lng: Number(lng.toFixed(5)),
        source: "browser_permission"
      });
    } catch (err) {
      console.error("[Location] reverse error:", err);
      res.status(500).json({ error: "Could not resolve location." });
    }
  });
}

export { INDORE_AREA_COORDS, INDORE_POPULAR_PLACES, ensureVisitorStore, recordTrafficRegistration, registerVisitorRoutes };
