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

function ensureVisitorStore() {
  if (!Array.isArray(store.db.visitorEvents)) store.db.visitorEvents = [];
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
      const existing = store.db.visitorEvents.find((v) => v.sessionId === sessionId);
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
          visits: 1,
          firstSeenAt: nowIso,
          lastSeenAt: nowIso
        });
      }

      if (store.db.visitorEvents.length > 1500) {
        store.db.visitorEvents = store.db.visitorEvents.slice(0, 1500);
      }
      store.save({ collections: ["visitorEvents"] });

      if (io) {
        const activeCutoff = Date.now() - 5 * 60 * 1000;
        const activeVisitors = store.db.visitorEvents.filter((v) => new Date(v.lastSeenAt).getTime() >= activeCutoff).length;
        io.to("admin").emit("analytics:live", { activeVisitors, area: areaMeta.area, at: Date.now() });
      }
      res.json({ ok: true, area: areaMeta.area, locationSource });
    } catch (err) {
      console.error("[Analytics] ping error:", err);
      res.status(500).json({ error: "Could not record visitor update." });
    }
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

export { INDORE_AREA_COORDS, INDORE_POPULAR_PLACES, ensureVisitorStore, registerVisitorRoutes };
