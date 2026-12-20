import crypto from "node:crypto";
import { isAdminRole, store } from "./store.js";
import { notifyAdmins, notifyUser } from "./notificationService.js";

const DEFAULT_IPP_SETTINGS = {
  programName: "Chai Pe Charcha Influencer Partnership Program (IPP)",
  partnershipMonths: 24,
  performanceDays: 90,
  targetOrders: 300,
  stage1MaxOrders: 150,
  stage1RatePct: 2,
  stage2MaxOrders: 300,
  stage2RatePct: 3,
  optionARatePct: 5,
  optionBOwnRatePct: 1,
  optionBOtherRatePct: 1,
  post90FallbackRatePct: 5,
  minPayoutAmount: 200,
  updatedAt: new Date().toISOString()
};

const DEFAULT_MARKETING_ASSETS = [
  {
    id: "mk_poster_kulhad",
    type: "poster",
    title: "Late-Night Kulhad Chai & Bun Maska Poster",
    description: "Official Instagram Feed & Story poster (3:4) — ready to upload with your referral code.",
    imageUrl: "/assets/ipp/ipp_marketing_poster.jpg",
    aspect: "3:4",
    caption: "Raat ke 12 baje Indore mein garam kulhad chai + butter bun maska chahiye? Order karo Chai Pe Charcha se (10 PM – 4 AM)! Use my code {{REF_CODE}} → {{REF_LINK}}",
    hashtags: "#ChaiPeCharcha #IndoreNightlife #IndoriChai #KulhadChai #LateNightIndore #VijayNagar #Bhawarkuan #ITN",
    createdAt: new Date().toISOString()
  },
  {
    id: "mk_mascot_couple",
    type: "mascot",
    title: "Official Chai Pe Charcha Couple Mascot",
    description: "High-res editorial creator duo illustration for reels, YouTube thumbnails & collab banners.",
    imageUrl: "/assets/ipp/ipp_mascot_couple.jpg",
    aspect: "4:3",
    caption: "Sirf Charcha Nahi, Ab Kuch Karna Hai! Chai Pe Charcha ke saath late-night vibe & rewards. Order now: {{REF_LINK}}",
    hashtags: "#ChaiPeCharcha #IndoriTeaNight #IndoreCreators #ChaiLovers #StartupsIndore",
    createdAt: new Date().toISOString()
  },
  {
    id: "mk_reel_pour",
    type: "reel_template",
    title: "Cinematic Chai Pour Reel Cover (9:16)",
    description: "Vertical cinematic kulhad pour photo perfect for Instagram Reels & YouTube Shorts cover.",
    imageUrl: "/assets/ipp/ipp_reel_cover.jpg",
    aspect: "9:16",
    caption: "POV: 2 AM coding/study break aur garam adrak kulhad chai doorstep par! Link in bio ya code use karo {{REF_CODE}} ☕🔥",
    hashtags: "#IndoreReels #ChaiReels #LateNightCravings #Bhawarkuan #Sarafa #KulhadChaiIndore",
    script: "HOOK (0-3s): 'Raat ke 2 baje Indore mein chai dhoondhna band karo!' | BODY (3-12s): 'Chai Pe Charcha deliver karta hai garam kulhad chai, bun maska aur poha 10 PM se 4 AM tak!' | CTA (12-15s): 'Link bio mein hai ya code {{REF_CODE}} use karke order karo!'",
    createdAt: new Date().toISOString()
  },
  {
    id: "mk_script_study",
    type: "script",
    title: "Bhawarkuan Hostel / Exam Night Reel Script",
    description: "Ready 20-second Hinglish voiceover script targeting students & late-night coders.",
    caption: "Exam night ho ya project deadline — chai ki garmee kabhi kam nahi hoti! Use {{REF_CODE}} on {{REF_LINK}}",
    hashtags: "#IndoreStudents #Bhawarkuan #ExamNight #ChaiPeCharcha #IndoreFoodie",
    script: "VOICEOVER: 'Exam ke beech 1 AM wali chai miss kar rahe ho? Hostel se bahar jaane ki zaroorat nahi! Chai Pe Charcha se kulhad masala chai aur maggi seedha room par mangwao. Delivery 10 PM se 4 AM tak. Code lagao {{REF_CODE}}!'",
    createdAt: new Date().toISOString()
  },
  {
    id: "mk_guidelines",
    type: "guideline",
    title: "Brand Colors, Fonts & Honest Promotion Rules",
    description: "Official hex palette (#92400E Amber, #1C1917 Espresso, #FAF7F2 Cream), fonts (Fraunces + Plus Jakarta Sans), and disclosure rules.",
    caption: "Always disclose promotional partnerships honestly (#Ad / #Partner). Never make fake earning or unauthorized discount claims. Use only your approved referral link & code.",
    hashtags: "#ChaiPeCharchaPartner #PaidPartnership",
    createdAt: new Date().toISOString()
  }
];

const IPP_COLLECTIONS = [
  "ippApplications",
  "ippReferralClicks",
  "ippCommissions",
  "ippPayouts",
  "ippMarketingAssets",
  "ippAuditLogs",
  "ippSettings"
];

function ensureIppStores() {
  if (!store.db.ippSettings || typeof store.db.ippSettings !== "object") {
    store.db.ippSettings = { ...DEFAULT_IPP_SETTINGS };
  }
  if (!Array.isArray(store.db.ippApplications)) store.db.ippApplications = [];
  if (!Array.isArray(store.db.ippReferralClicks)) store.db.ippReferralClicks = [];
  if (!Array.isArray(store.db.ippCommissions)) store.db.ippCommissions = [];
  if (!Array.isArray(store.db.ippPayouts)) store.db.ippPayouts = [];
  if (!Array.isArray(store.db.ippMarketingAssets) || store.db.ippMarketingAssets.length === 0) {
    store.db.ippMarketingAssets = DEFAULT_MARKETING_ASSETS.map((a) => ({ ...a }));
  }
  if (!Array.isArray(store.db.ippAuditLogs)) store.db.ippAuditLogs = [];
}

function recordIppAudit(actor, action, targetId, summary) {
  ensureIppStores();
  store.db.ippAuditLogs.unshift({
    id: `ippa_${crypto.randomUUID().slice(0, 8)}`,
    actorId: actor?.id || "system",
    actorName: actor?.fullName || actor?.email || "System",
    actorRole: actor?.role || "system",
    action,
    targetId: String(targetId || ""),
    summary: String(summary || "").slice(0, 300),
    at: new Date().toISOString()
  });
  if (store.db.ippAuditLogs.length > 500) {
    store.db.ippAuditLogs = store.db.ippAuditLogs.slice(0, 500);
  }
}

function maskAccountNumber(raw) {
  const digits = String(raw || "").replace(/\s+/g, "");
  if (!digits) return "";
  if (digits.length <= 4) return "X".repeat(digits.length);
  return `${"X".repeat(Math.max(4, digits.length - 4))}${digits.slice(-4)}`;
}

function sanitizePartnerForClient(app, isAdmin = false) {
  if (!app) return null;
  const { bankAccountNumber, ...rest } = app;
  const masked = maskAccountNumber(bankAccountNumber);
  return {
    ...rest,
    bankAccountMasked: masked || app.bankAccountMasked || "",
    hasBankAccount: Boolean(bankAccountNumber || app.bankAccountMasked),
    ...(isAdmin && bankAccountNumber ? { bankAccountNumberLast4: String(bankAccountNumber).slice(-4) } : {})
  };
}

function generateUniqueIppCode(nameHint = "CHAI") {
  ensureIppStores();
  const base = String(nameHint || "CHAI")
    .replace(/[^a-zA-Z0-9]/g, "")
    .toUpperCase()
    .slice(0, 6) || "CHAI";
  const taken = new Set(store.db.ippApplications.map((a) => String(a.referralCode || "").toUpperCase()));
  for (let i = 0; i < 40; i++) {
    const candidate = `${base}${Math.floor(100 + Math.random() * 899)}`;
    if (!taken.has(candidate)) return candidate;
  }
  return `${base}${crypto.randomUUID().slice(0, 4).toUpperCase()}`;
}

function safeUrl(raw) {
  const val = String(raw || "").trim();
  if (!val) return "";
  if (val.startsWith("/")) return val.slice(0, 500);
  if (/^https?:\/\//i.test(val)) return val.slice(0, 500);
  if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/.test(val)) return `https://${val}`.slice(0, 500);
  return "";
}

function getPartnerDaysMeta(partner) {
  const settings = store.db.ippSettings || DEFAULT_IPP_SETTINGS;
  const perfDays = Number(settings.performanceDays) || 90;
  const totalMonths = Number(settings.partnershipMonths) || 24;
  if (!partner?.joiningDate) {
    return {
      joiningDate: null,
      daysElapsed: 0,
      daysRemaining90: perfDays,
      performanceExpired: false,
      partnershipEndsAt: null
    };
  }
  const joinMs = new Date(partner.joiningDate).getTime();
  const daysElapsed = Math.max(0, Math.floor((Date.now() - joinMs) / 86400000));
  const daysRemaining90 = Math.max(0, perfDays - daysElapsed);
  const ends = new Date(joinMs);
  ends.setMonth(ends.getMonth() + totalMonths);
  return {
    joiningDate: partner.joiningDate,
    daysElapsed,
    daysRemaining90,
    performanceExpired: daysElapsed >= perfDays,
    partnershipEndsAt: ends.toISOString()
  };
}

function getPartnerStats(partner) {
  ensureIppStores();
  const settings = store.db.ippSettings || DEFAULT_IPP_SETTINGS;
  const targetOrders = Number(settings.targetOrders) || 300;
  const myCommissions = store.db.ippCommissions.filter((c) => c.influencerId === partner.id);
  const ownActive = myCommissions.filter((c) => c.category === "own_referral" && c.status !== "reversed");
  const otherActive = myCommissions.filter((c) => c.category === "other_source" && c.status !== "reversed");
  const reversed = myCommissions.filter((c) => c.status === "reversed");
  const totalCommission = myCommissions
    .filter((c) => c.status !== "reversed")
    .reduce((acc, c) => acc + Number(c.commissionAmount || 0), 0);
  const pendingCommission = myCommissions
    .filter((c) => c.status === "pending")
    .reduce((acc, c) => acc + Number(c.commissionAmount || 0), 0);
  const approvedCommission = myCommissions
    .filter((c) => c.status === "approved")
    .reduce((acc, c) => acc + Number(c.commissionAmount || 0), 0);
  const paidCommission = myCommissions
    .filter((c) => c.status === "paid")
    .reduce((acc, c) => acc + Number(c.commissionAmount || 0), 0);
  const referredOrders = (store.db.orders || []).filter((o) => o.influencerId === partner.id);
  const clicks = store.db.ippReferralClicks.filter((cl) => cl.influencerId === partner.id).length;
  const deliveredOwnCount = ownActive.length;
  const progressPct = Math.min(100, Math.round((deliveredOwnCount / targetOrders) * 100));
  const daysMeta = getPartnerDaysMeta(partner);

  const stageLabel =
    partner.selectedOption === "optionA"
      ? "Option A (5% Own Referrals)"
      : partner.selectedOption === "optionB"
        ? "Option B (1% Own + 1% Other Sources)"
        : partner.selectedOption === "post90_5pct"
          ? "Post-90d Continuation (5% Own)"
          : partner.selectedOption === "terminated"
            ? "Terminated"
            : deliveredOwnCount >= (settings.stage2MaxOrders || 300)
              ? "Target Achieved — Select Option A or B"
              : deliveredOwnCount >= (settings.stage1MaxOrders || 150)
                ? `Stage 2 (${settings.stage2RatePct || 3}% Commission)`
                : `Stage 1 (${settings.stage1RatePct || 2}% Commission)`;

  return {
    totalReferralOrders: referredOrders.length,
    deliveredReferralOrders: deliveredOwnCount,
    otherSourceOrdersCount: otherActive.length,
    reversedCount: reversed.length,
    clicks,
    conversionRate: clicks > 0 ? Number(((deliveredOwnCount / clicks) * 100).toFixed(2)) : 0,
    targetOrders,
    remainingTo300: Math.max(0, targetOrders - deliveredOwnCount),
    progressPct,
    eligibleForChoice: deliveredOwnCount >= targetOrders && !daysMeta.performanceExpired,
    needsPost90Decision: deliveredOwnCount < targetOrders && daysMeta.performanceExpired && !partner.selectedOption,
    stageLabel,
    totalCommission: Number(totalCommission.toFixed(2)),
    pendingCommission: Number(pendingCommission.toFixed(2)),
    approvedCommission: Number(approvedCommission.toFixed(2)),
    paidCommission: Number(paidCommission.toFixed(2)),
    ...daysMeta
  };
}

function getCommissionableSubtotal(order) {
  // Delivery charges are strictly excluded per IPP T&C Section 8.2
  const subtotal = Math.max(0, Number(order.subtotal || 0));
  const discount = Math.max(0, Number(order.couponDiscount || order.discountAmount || 0));
  return Math.max(0, Number((subtotal - discount).toFixed(2)));
}

function attributeOrderToInfluencer(order, rawRefCode, io = null) {
  try {
    ensureIppStores();
    const cleanRef = String(rawRefCode || "").trim().toUpperCase();
    if (!cleanRef) return null;
    const partner = store.db.ippApplications.find(
      (a) => a.status === "Approved" && String(a.referralCode || "").toUpperCase() === cleanRef
    );
    if (!partner) return null;
    // Prevent self-referral manipulation (T&C Section 13)
    const orderPhone = String(order.customerPhone || "").replace(/\D/g, "");
    const partnerPhone = String(partner.phone || "").replace(/\D/g, "");
    if (
      (partner.userId && order.userId && partner.userId === order.userId) ||
      (orderPhone && partnerPhone && orderPhone === partnerPhone)
    ) {
      recordIppAudit(null, "SELF_REFERRAL_BLOCKED", order.orderNumber, `Blocked self-order attribution for ${partner.referralCode}`);
      return null;
    }
    order.influencerId = partner.id;
    order.influencerCode = partner.referralCode;
    order.influencerName = partner.fullName;
    order.referralSourceType = "influencer";
    order.referrerCode = partner.referralCode;
    order.referrerName = partner.fullName;
    order.referrerEmail = partner.email || "";
    if (partner.userId) {
      const priorOrders = (store.db.orders || []).filter((o) => o.influencerId === partner.id).length;
      notifyUser(
        {
          userId: partner.userId,
          title: priorOrders === 0 ? "First Referral Order Received! 🎉" : `New Referral Order: ${order.orderNumber}`,
          body: `Customer ne aapke code ${partner.referralCode} se ₹${getCommissionableSubtotal(order)} ka order place kiya hai. Delivery complete hote hi commission eligible hogi.`,
          category: "rewards",
          eventType: "ipp_order_received",
          priority: "high",
          route: "/ipp/orders",
          relatedEntityId: order.id,
          idempotencyKey: `ipp_order_recv:${order.id}`
        },
        io
      );
    }
    recordIppAudit(null, "ORDER_ATTRIBUTED", order.orderNumber, `Attributed to ${partner.fullName} (${partner.referralCode})`);
    return partner;
  } catch (err) {
    console.warn("[IPP] Attribution error:", err);
    return null;
  }
}

function syncOrderToIpp(order, io = null) {
  try {
    ensureIppStores();
    if (!order || order.status !== "Delivered") return;
    const settings = store.db.ippSettings || DEFAULT_IPP_SETTINGS;
    const eligibleSubtotal = getCommissionableSubtotal(order);
    if (eligibleSubtotal <= 0) return;
    const nowIso = new Date().toISOString();

    // 1. Own Referral Order Commission (if attributed to an Approved influencer)
    if (order.influencerId) {
      const existing = store.db.ippCommissions.find(
        (c) => c.orderId === order.id && c.influencerId === order.influencerId
      );
      if (!existing) {
        const partner = store.db.ippApplications.find((a) => a.id === order.influencerId);
        if (partner && partner.status === "Approved") {
          const priorOwnCount = store.db.ippCommissions.filter(
            (c) => c.influencerId === partner.id && c.category === "own_referral" && c.status !== "reversed"
          ).length;
          const nextOrderNum = priorOwnCount + 1;
          let ratePct = Number(settings.stage1RatePct) || 2;
          let stage = "Stage 1 (1–150)";
          if (partner.selectedOption === "optionA") {
            ratePct = Number(settings.optionARatePct) || 5;
            stage = "Option A (Own Referral)";
          } else if (partner.selectedOption === "optionB") {
            ratePct = Number(settings.optionBOwnRatePct) || 1;
            stage = "Option B (Own Referral)";
          } else if (partner.selectedOption === "post90_5pct") {
            ratePct = Number(settings.post90FallbackRatePct) || 5;
            stage = "Post-90d (5% Own)";
          } else if (nextOrderNum > (settings.stage1MaxOrders || 150)) {
            ratePct = Number(settings.stage2RatePct) || 3;
            stage = "Stage 2 (151–300)";
          }
          const commissionAmount = Number(((eligibleSubtotal * ratePct) / 100).toFixed(2));
          store.db.ippCommissions.unshift({
            id: `icm_${crypto.randomUUID().slice(0, 8)}`,
            influencerId: partner.id,
            influencerCode: partner.referralCode,
            influencerName: partner.fullName,
            orderId: order.id,
            orderNumber: order.orderNumber,
            category: "own_referral",
            stage,
            orderSequence: nextOrderNum,
            eligibleSubtotal,
            deliveryFeeExcluded: Number(order.deliveryFee || 0),
            ratePct,
            commissionAmount,
            status: "pending",
            deliveredAt: nowIso,
            createdAt: nowIso
          });

          if (partner.userId) {
            notifyUser(
              {
                userId: partner.userId,
                title: `Commission Credited: ₹${commissionAmount} ☕`,
                body: `Order ${order.orderNumber} delivered! ${ratePct}% commission on ₹${eligibleSubtotal} (delivery charge excluded).`,
                category: "rewards",
                eventType: "ipp_commission_credited",
                priority: "high",
                route: "/ipp/earnings",
                relatedEntityId: order.id,
                idempotencyKey: `ipp_comm:${order.id}:${partner.id}`
              },
              io
            );
            if (nextOrderNum === (settings.targetOrders || 300)) {
              notifyUser(
                {
                  userId: partner.userId,
                  title: "Congratulations! 300 Orders Completed 🎉",
                  body: "Aapne 300 delivered referral orders complete kar liye hain! Ab Dashboard me Option A (5%) ya Option B (1% + 1%) select karein.",
                  category: "rewards",
                  eventType: "ipp_target_reached",
                  priority: "urgent",
                  route: "/ipp/dashboard",
                  idempotencyKey: `ipp_300:${partner.id}`
                },
                io
              );
            }
          }
          recordIppAudit(null, "COMMISSION_CREDITED", order.orderNumber, `₹${commissionAmount} (${ratePct}%) for ${partner.referralCode} [${stage}]`);
        }
      }
    }

    // 2. Option B: Separate 1% commission on Other Eligible Business Sources (never double-count!)
    const optionBPartners = store.db.ippApplications.filter(
      (a) => a.status === "Approved" && a.selectedOption === "optionB" && a.id !== order.influencerId
    );
    for (const partner of optionBPartners) {
      const dup = store.db.ippCommissions.find(
        (c) => c.orderId === order.id && c.influencerId === partner.id
      );
      if (dup) continue;
      const ratePct = Number(settings.optionBOtherRatePct) || 1;
      const commissionAmount = Number(((eligibleSubtotal * ratePct) / 100).toFixed(2));
      if (commissionAmount <= 0) continue;
      store.db.ippCommissions.unshift({
        id: `icm_${crypto.randomUUID().slice(0, 8)}`,
        influencerId: partner.id,
        influencerCode: partner.referralCode,
        influencerName: partner.fullName,
        orderId: order.id,
        orderNumber: order.orderNumber,
        category: "other_source",
        stage: "Option B (Other Sources)",
        eligibleSubtotal,
        deliveryFeeExcluded: Number(order.deliveryFee || 0),
        ratePct,
        commissionAmount,
        status: "pending",
        deliveredAt: nowIso,
        createdAt: nowIso
      });
    }

    store.save({ collections: ["ippCommissions", "ippAuditLogs", "notifications"] });
    if (io) io.emit("ipp:updated", { at: Date.now() });
  } catch (err) {
    console.warn("[IPP] syncOrderToIpp error:", err);
  }
}

function reverseOrderFromIpp(order, reason = "Order Cancelled/Refunded", io = null) {
  try {
    ensureIppStores();
    if (!order) return;
    let changed = false;
    const nowIso = new Date().toISOString();
    for (const comm of store.db.ippCommissions) {
      if (comm.orderId === order.id && comm.status !== "reversed") {
        comm.status = "reversed";
        comm.reversedAt = nowIso;
        comm.reversalReason = reason;
        changed = true;
        recordIppAudit(null, "COMMISSION_REVERSED", order.orderNumber, `Reversed ₹${comm.commissionAmount} for ${comm.influencerCode}: ${reason}`);
      }
    }
    if (changed) {
      store.save({ collections: ["ippCommissions", "ippAuditLogs"] });
      if (io) io.emit("ipp:updated", { at: Date.now() });
    }
  } catch (err) {
    console.warn("[IPP] reverseOrderFromIpp error:", err);
  }
}

function resolveMyPartnerRecord(authUser) {
  ensureIppStores();
  if (!authUser) return null;
  const email = String(authUser.email || "").toLowerCase();
  return (
    store.db.ippApplications.find(
      (a) => a.userId === authUser.id || (email && String(a.email || "").toLowerCase() === email)
    ) || null
  );
}

function registerIppRoutes(app, io, { requireAuth, requireAdmin, recordAudit }) {
  ensureIppStores();

  // Public program info & settings
  app.get("/api/ipp/public", (_req, res) => {
    ensureIppStores();
    res.json({
      settings: store.db.ippSettings,
      stats: {
        activePartners: store.db.ippApplications.filter((a) => a.status === "Approved").length,
        totalOrdersAttributed: store.db.orders.filter((o) => Boolean(o.influencerId)).length,
        totalMarketingAssets: store.db.ippMarketingAssets.length
      }
    });
  });

  // Track referral link click (?ref=CODE)
  app.post("/api/ipp/track-click", (req, res) => {
    try {
      ensureIppStores();
      const refCode = String(req.body?.refCode || "").trim().toUpperCase();
      if (!refCode) return void res.json({ tracked: false });
      const partner = store.db.ippApplications.find(
        (a) => a.status === "Approved" && String(a.referralCode || "").toUpperCase() === refCode
      );
      if (!partner) return void res.json({ tracked: false });
      store.db.ippReferralClicks.unshift({
        id: `icl_${crypto.randomUUID().slice(0, 8)}`,
        influencerId: partner.id,
        referralCode: partner.referralCode,
        path: String(req.body?.path || "/").slice(0, 120),
        userAgent: String(req.headers["user-agent"] || "").slice(0, 140),
        createdAt: new Date().toISOString()
      });
      if (store.db.ippReferralClicks.length > 5000) {
        store.db.ippReferralClicks = store.db.ippReferralClicks.slice(0, 5000);
      }
      store.save({ collections: ["ippReferralClicks"] });
      res.json({ tracked: true, referralCode: partner.referralCode });
    } catch (err) {
      console.error("[IPP] track-click error:", err);
      res.status(500).json({ error: "Could not track referral click." });
    }
  });

  // Public Influencer Application form submission
  app.post("/api/ipp/apply", (req, res) => {
    try {
      ensureIppStores();
      const body = req.body && typeof req.body === "object" ? req.body : {};
      const fullName = String(body.fullName || "").trim().slice(0, 100);
      const email = String(body.email || "").trim().toLowerCase().slice(0, 140);
      const phone = String(body.phone || "").replace(/\D/g, "").slice(0, 12);
      const city = String(body.city || "").trim().slice(0, 80);
      const instagramHandle = String(body.instagramHandle || "").trim().replace(/^@/, "").slice(0, 60);
      const instagramUrl = safeUrl(body.instagramUrl || (instagramHandle ? `https://instagram.com/${instagramHandle}` : ""));
      const youtubeUrl = safeUrl(body.youtubeUrl);
      const facebookUrl = safeUrl(body.facebookUrl);
      const followersCount = Math.max(0, Number(body.followersCount) || 0);
      const category = String(body.category || "Food").trim().slice(0, 40);
      const audienceLocation = String(body.audienceLocation || city).trim().slice(0, 100);
      const whyJoin = String(body.whyJoin || "").trim().slice(0, 600);
      const payoutFrequency = body.payoutFrequency === "Weekly" ? "Weekly" : "Monthly";
      const termsAccepted = Boolean(body.termsAccepted);
      const preferredLanguage = String(body.preferredLanguage || "hi-en").slice(0, 12);

      if (!fullName || !email || !email.includes("@")) {
        return void res.status(400).json({ error: "Full name and valid email address are required." });
      }
      if (phone.length < 10) {
        return void res.status(400).json({ error: "Valid 10-digit mobile number is required." });
      }
      if (!instagramHandle) {
        return void res.status(400).json({ error: "Instagram username is required." });
      }
      if (!termsAccepted) {
        return void res.status(400).json({ error: "Please accept the Influencer Partnership Terms & Conditions." });
      }

      const existing = store.db.ippApplications.find(
        (a) => String(a.email || "").toLowerCase() === email && a.status !== "Rejected"
      );
      if (existing) {
        return void res.status(409).json({
          error: `An application for ${email} already exists (Status: ${existing.status}).`,
          application: sanitizePartnerForClient(existing)
        });
      }

      const nowIso = new Date().toISOString();
      const linkedUser =
        req.authUser ||
        store.db.users.find((u) => String(u.email || "").toLowerCase() === email) ||
        null;

      const application = {
        id: `ipp_${crypto.randomUUID().slice(0, 8)}`,
        userId: linkedUser?.id || null,
        fullName,
        email,
        phone,
        city: city || "Indore",
        instagramHandle,
        instagramUrl,
        youtubeUrl,
        facebookUrl,
        followersCount,
        category,
        audienceLocation,
        whyJoin,
        payoutFrequency,
        preferredLanguage,
        termsAccepted: true,
        agreedTermsAt: nowIso,
        status: "Submitted",
        referralCode: null,
        joiningDate: null,
        selectedOption: null,
        bankHolderName: "",
        bankAccountNumber: "",
        bankIfsc: "",
        upiId: "",
        adminNote: "",
        createdAt: nowIso,
        updatedAt: nowIso
      };

      store.db.ippApplications.unshift(application);
      recordIppAudit(linkedUser, "APPLICATION_SUBMITTED", application.id, `${fullName} (@${instagramHandle}) applied for IPP`);

      if (linkedUser) {
        notifyUser(
          {
            userId: linkedUser.id,
            title: "IPP Application Received! ☕",
            body: `Thank you ${fullName}! Aapki Chai Pe Charcha Influencer Partnership application submit ho gayi hai. Admin review jald complete hoga.`,
            category: "rewards",
            eventType: "ipp_app_received",
            route: "/ipp/dashboard",
            relatedEntityId: application.id
          },
          io
        );
      }
      notifyAdmins(
        {
          title: `New IPP Application: ${fullName}`,
          body: `@${instagramHandle} · ${followersCount.toLocaleString()} followers · ${category}`,
          category: "system",
          eventType: "admin_ipp_app",
          priority: "high",
          route: "/admin",
          relatedEntityId: application.id
        },
        io
      );

      store.save({ collections: ["ippApplications", "ippAuditLogs", "notifications"] });
      if (io) io.emit("ipp:updated", { at: Date.now() });
      res.status(201).json({ application: sanitizePartnerForClient(application) });
    } catch (err) {
      console.error("[IPP] apply error:", err);
      res.status(500).json({ error: "Could not submit application right now." });
    }
  });

  // Check application status by email (safe minimal info)
  app.get("/api/ipp/status", (req, res) => {
    ensureIppStores();
    const email = String(req.query.email || "").trim().toLowerCase();
    if (!email || !email.includes("@")) return void res.status(400).json({ error: "Valid email is required." });
    const appRec = store.db.ippApplications.find((a) => String(a.email || "").toLowerCase() === email);
    if (!appRec) return void res.json({ found: false });
    res.json({
      found: true,
      status: appRec.status,
      fullName: appRec.fullName,
      referralCode: appRec.status === "Approved" ? appRec.referralCode : null,
      createdAt: appRec.createdAt,
      joiningDate: appRec.joiningDate,
      adminNote: appRec.status === "Rejected" ? appRec.adminNote : ""
    });
  });

  // Authenticated Influencer: Complete dashboard snapshot
  app.get("/api/ipp/dashboard", requireAuth, (req, res) => {
    try {
      ensureIppStores();
      const partner = resolveMyPartnerRecord(req.authUser);
      if (!partner) {
        return void res.json({ hasApplication: false, settings: store.db.ippSettings });
      }
      // Link userId if user registered after applying
      if (!partner.userId && req.authUser?.id) {
        partner.userId = req.authUser.id;
        store.save({ collections: ["ippApplications"] });
      }
      const stats = getPartnerStats(partner);
      const orders = (store.db.orders || [])
        .filter((o) => o.influencerId === partner.id)
        .map((o) => {
          const comm = store.db.ippCommissions.find(
            (c) => c.orderId === o.id && c.influencerId === partner.id
          );
          return {
            id: o.id,
            orderNumber: o.orderNumber,
            area: o.area,
            subtotal: getCommissionableSubtotal(o),
            deliveryFee: Number(o.deliveryFee || 0),
            status: o.status,
            createdAt: o.createdAt,
            deliveredAt: o.updatedAt,
            commissionEligible: o.status === "Delivered" && comm?.status !== "reversed",
            commissionAmount: comm ? comm.commissionAmount : 0,
            commissionRatePct: comm ? comm.ratePct : 0,
            commissionStatus: comm ? comm.status : o.status === "Cancelled" || o.status === "Rejected" ? "ineligible" : "awaiting_delivery"
          };
        });
      const commissions = store.db.ippCommissions.filter((c) => c.influencerId === partner.id);
      const payouts = store.db.ippPayouts.filter((p) => p.influencerId === partner.id);
      const marketingAssets = store.db.ippMarketingAssets;
      const tickets = (store.db.supportTickets || []).filter(
        (t) => t.userId === req.authUser.id || (t.customerEmail && t.customerEmail.toLowerCase() === partner.email.toLowerCase())
      );

      res.json({
        hasApplication: true,
        partner: sanitizePartnerForClient(partner),
        stats,
        settings: store.db.ippSettings,
        orders,
        commissions,
        payouts,
        marketingAssets,
        tickets
      });
    } catch (err) {
      console.error("[IPP] dashboard error:", err);
      res.status(500).json({ error: "Could not load influencer dashboard." });
    }
  });

  // Influencer selects Option A / Option B (after 300 orders) or Post-90d choice
  app.post("/api/ipp/select-option", requireAuth, (req, res) => {
    try {
      ensureIppStores();
      const partner = resolveMyPartnerRecord(req.authUser);
      if (!partner || partner.status !== "Approved") {
        return void res.status(403).json({ error: "Only approved partners can select a commission model." });
      }
      const option = String(req.body?.option || "");
      const stats = getPartnerStats(partner);
      if (option === "optionA" || option === "optionB") {
        if (stats.deliveredReferralOrders < stats.targetOrders) {
          return void res.status(400).json({
            error: `Complete ${stats.targetOrders} delivered referral orders first (current: ${stats.deliveredReferralOrders}).`
          });
        }
      } else if (option !== "post90_5pct" && option !== "terminated") {
        return void res.status(400).json({ error: "Invalid partnership option." });
      }
      partner.selectedOption = option;
      partner.optionSelectedAt = new Date().toISOString();
      if (option === "terminated") partner.status = "Suspended";
      partner.updatedAt = partner.optionSelectedAt;
      recordIppAudit(req.authUser, "OPTION_SELECTED", partner.id, `${partner.fullName} selected ${option}`);
      notifyAdmins(
        {
          title: `IPP Option Selected: ${partner.fullName}`,
          body: `${partner.referralCode} selected ${option}.`,
          category: "system",
          eventType: "admin_ipp_option",
          route: "/admin",
          relatedEntityId: partner.id
        },
        io
      );
      store.save({ collections: ["ippApplications", "ippAuditLogs", "notifications"] });
      if (io) io.emit("ipp:updated", { at: Date.now() });
      res.json({ partner: sanitizePartnerForClient(partner), stats: getPartnerStats(partner) });
    } catch (err) {
      console.error("[IPP] select-option error:", err);
      res.status(500).json({ error: "Could not save partnership choice." });
    }
  });

  // Influencer updates profile & secure payout/bank details
  app.put("/api/ipp/profile", requireAuth, (req, res) => {
    try {
      ensureIppStores();
      const partner = resolveMyPartnerRecord(req.authUser);
      if (!partner) return void res.status(404).json({ error: "Partner record not found." });
      const body = req.body && typeof req.body === "object" ? req.body : {};
      if (body.city) partner.city = String(body.city).trim().slice(0, 80);
      if (body.instagramUrl !== undefined) partner.instagramUrl = safeUrl(body.instagramUrl);
      if (body.youtubeUrl !== undefined) partner.youtubeUrl = safeUrl(body.youtubeUrl);
      if (body.facebookUrl !== undefined) partner.facebookUrl = safeUrl(body.facebookUrl);
      if (body.payoutFrequency === "Weekly" || body.payoutFrequency === "Monthly") {
        partner.payoutFrequency = body.payoutFrequency;
      }
      if (body.preferredLanguage) partner.preferredLanguage = String(body.preferredLanguage).slice(0, 12);
      if (body.bankHolderName !== undefined) partner.bankHolderName = String(body.bankHolderName).trim().slice(0, 100);
      if (body.bankIfsc !== undefined) partner.bankIfsc = String(body.bankIfsc).trim().toUpperCase().slice(0, 16);
      if (body.upiId !== undefined) partner.upiId = String(body.upiId).trim().slice(0, 80);
      if (typeof body.bankAccountNumber === "string" && body.bankAccountNumber.trim().length >= 6) {
        partner.bankAccountNumber = body.bankAccountNumber.replace(/\s+/g, "").slice(0, 24);
        partner.bankAccountMasked = maskAccountNumber(partner.bankAccountNumber);
      }
      partner.updatedAt = new Date().toISOString();
      recordIppAudit(req.authUser, "PROFILE_UPDATED", partner.id, `Updated payout/profile details for ${partner.referralCode || partner.email}`);
      store.save({ collections: ["ippApplications", "ippAuditLogs"] });
      res.json({ partner: sanitizePartnerForClient(partner) });
    } catch (err) {
      console.error("[IPP] profile update error:", err);
      res.status(500).json({ error: "Could not update profile details." });
    }
  });

  // Public/Partner Marketing Kit
  app.get("/api/ipp/marketing-kit", (_req, res) => {
    ensureIppStores();
    res.json({ assets: store.db.ippMarketingAssets });
  });

  // Influencer submits support query
  app.post("/api/ipp/support", requireAuth, (req, res) => {
    try {
      ensureIppStores();
      const partner = resolveMyPartnerRecord(req.authUser);
      const subject = String(req.body?.subject || "IPP Partner Query").trim().slice(0, 100);
      const message = String(req.body?.message || "").trim().slice(0, 800);
      if (!message) return void res.status(400).json({ error: "Please write your message." });
      const nowIso = new Date().toISOString();
      const ticket = {
        id: `tkt_${crypto.randomUUID().slice(0, 8)}`,
        ticketNumber: `IPP-${Math.floor(1000 + Math.random() * 8999)}`,
        userId: req.authUser.id,
        customerName: partner?.fullName || req.authUser.fullName,
        customerEmail: req.authUser.email,
        customerPhone: partner?.phone || req.authUser.phone || "",
        subject: `[IPP] ${subject}`,
        status: "Open",
        messages: [
          {
            id: `msg_${crypto.randomUUID().slice(0, 8)}`,
            senderRole: "customer",
            senderName: partner?.fullName || req.authUser.fullName,
            text: message,
            at: nowIso
          }
        ],
        createdAt: nowIso,
        updatedAt: nowIso
      };
      if (!Array.isArray(store.db.supportTickets)) store.db.supportTickets = [];
      store.db.supportTickets.unshift(ticket);
      notifyAdmins(
        {
          title: `IPP Support Query: ${ticket.customerName}`,
          body: subject,
          category: "system",
          eventType: "ipp_support_ticket",
          route: "/admin",
          relatedEntityId: ticket.id
        },
        io
      );
      store.save({ collections: ["supportTickets", "notifications"] });
      res.status(201).json({ ticket });
    } catch (err) {
      console.error("[IPP] support error:", err);
      res.status(500).json({ error: "Could not submit support query." });
    }
  });

  // ===== ADMIN IPP MANAGEMENT (integrated into existing Admin Dashboard!) =====
  app.get("/api/admin/ipp/overview", requireAuth, requireAdmin, (_req, res) => {
    try {
      ensureIppStores();
      const partners = store.db.ippApplications.map((a) => ({
        ...sanitizePartnerForClient(a, true),
        stats: getPartnerStats(a)
      }));
      const activePartners = partners.filter((p) => p.status === "Approved");
      const pendingApps = partners.filter((p) => p.status === "Submitted" || p.status === "Under Review");
      const allComms = store.db.ippCommissions;
      const totalCommission = allComms
        .filter((c) => c.status !== "reversed")
        .reduce((acc, c) => acc + Number(c.commissionAmount || 0), 0);
      const pendingCommission = allComms
        .filter((c) => c.status === "pending")
        .reduce((acc, c) => acc + Number(c.commissionAmount || 0), 0);
      const paidCommission = allComms
        .filter((c) => c.status === "paid")
        .reduce((acc, c) => acc + Number(c.commissionAmount || 0), 0);
      const totalConversions = allComms.filter((c) => c.category === "own_referral" && c.status !== "reversed").length;
      const totalClicks = store.db.ippReferralClicks.length;

      // Daily commission trend (last 14 days)
      const trendMap = new Map();
      for (let i = 13; i >= 0; i--) {
        const d = new Date(Date.now() - i * 86400000);
        const key = d.toISOString().slice(0, 10);
        trendMap.set(key, { date: key, label: d.toLocaleDateString("en-IN", { day: "numeric", month: "short" }), amount: 0, orders: 0 });
      }
      for (const c of allComms) {
        if (c.status === "reversed") continue;
        const key = String(c.deliveredAt || c.createdAt || "").slice(0, 10);
        if (trendMap.has(key)) {
          const row = trendMap.get(key);
          row.amount = Number((row.amount + Number(c.commissionAmount || 0)).toFixed(2));
          row.orders += 1;
        }
      }

      res.json({
        settings: store.db.ippSettings,
        kpis: {
          totalAffiliates: partners.length,
          activeAffiliates: activePartners.length,
          pendingApplications: pendingApps.length,
          totalClicks,
          conversions: totalConversions,
          conversionRate: totalClicks > 0 ? Number(((totalConversions / totalClicks) * 100).toFixed(2)) : 0,
          totalCommission: Number(totalCommission.toFixed(2)),
          pendingCommission: Number(pendingCommission.toFixed(2)),
          paidCommission: Number(paidCommission.toFixed(2))
        },
        trend: [...trendMap.values()],
        partners,
        commissions: allComms.slice(0, 150),
        payouts: store.db.ippPayouts,
        marketingAssets: store.db.ippMarketingAssets,
        auditLogs: store.db.ippAuditLogs.slice(0, 120)
      });
    } catch (err) {
      console.error("[IPP] admin overview error:", err);
      res.status(500).json({ error: "Could not load IPP admin overview." });
    }
  });

  app.patch("/api/admin/ipp/applications/:id", requireAuth, requireAdmin, (req, res) => {
    try {
      ensureIppStores();
      const appRec = store.db.ippApplications.find((a) => a.id === req.params.id);
      if (!appRec) return void res.status(404).json({ error: "Application not found." });
      const { status, adminNote, customReferralCode, selectedOption } = req.body || {};
      const validStatuses = ["Submitted", "Under Review", "Approved", "Rejected", "Suspended"];
      const nowIso = new Date().toISOString();

      if (status && validStatuses.includes(status)) {
        appRec.status = status;
        if (status === "Approved") {
          if (!appRec.joiningDate) appRec.joiningDate = nowIso;
          if (customReferralCode && String(customReferralCode).trim().length >= 3) {
            appRec.referralCode = String(customReferralCode).trim().toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 16);
          } else if (!appRec.referralCode) {
            appRec.referralCode = generateUniqueIppCode(appRec.instagramHandle || appRec.fullName);
          }
          // Link user if exists
          if (!appRec.userId) {
            const matchedUser = store.db.users.find(
              (u) => String(u.email || "").toLowerCase() === String(appRec.email || "").toLowerCase()
            );
            if (matchedUser) appRec.userId = matchedUser.id;
          }
          if (appRec.userId) {
            notifyUser(
              {
                userId: appRec.userId,
                title: "IPP Partnership Approved! 🎉",
                body: `Welcome ${appRec.fullName}! Aapka referral code ${appRec.referralCode} ready hai. Dashboard open karke promote shuru karein!`,
                category: "rewards",
                eventType: "ipp_approved",
                priority: "urgent",
                route: "/ipp/dashboard",
                relatedEntityId: appRec.id
              },
              io
            );
          }
        } else if (status === "Rejected" && appRec.userId) {
          notifyUser(
            {
              userId: appRec.userId,
              title: "IPP Application Update",
              body: adminNote || "Aapki influencer partnership application abhi approve nahi ho paayi.",
              category: "system",
              eventType: "ipp_rejected",
              route: "/influencer-partnership",
              relatedEntityId: appRec.id
            },
            io
          );
        }
      }
      if (typeof adminNote === "string") appRec.adminNote = adminNote.trim().slice(0, 400);
      if (selectedOption !== undefined && ["", null, "optionA", "optionB", "post90_5pct", "terminated"].includes(selectedOption)) {
        appRec.selectedOption = selectedOption || null;
      }
      appRec.updatedAt = nowIso;
      recordIppAudit(req.authUser, "APPLICATION_UPDATED", appRec.id, `${appRec.fullName} → ${appRec.status}${appRec.referralCode ? ` (${appRec.referralCode})` : ""}`);
      if (recordAudit) recordAudit(req.authUser, "IPP_APPLICATION_UPDATED", appRec.fullName, `Status=${appRec.status}`);
      store.save({ collections: ["ippApplications", "ippAuditLogs", "notifications", "auditLogs"] });
      if (io) io.emit("ipp:updated", { at: Date.now() });
      res.json({ partner: { ...sanitizePartnerForClient(appRec, true), stats: getPartnerStats(appRec) } });
    } catch (err) {
      console.error("[IPP] admin application patch error:", err);
      res.status(500).json({ error: "Could not update IPP application." });
    }
  });

  app.patch("/api/admin/ipp/settings", requireAuth, requireAdmin, (req, res) => {
    try {
      ensureIppStores();
      const s = store.db.ippSettings;
      const numericKeys = [
        "partnershipMonths",
        "performanceDays",
        "targetOrders",
        "stage1MaxOrders",
        "stage1RatePct",
        "stage2MaxOrders",
        "stage2RatePct",
        "optionARatePct",
        "optionBOwnRatePct",
        "optionBOtherRatePct",
        "post90FallbackRatePct",
        "minPayoutAmount"
      ];
      for (const k of numericKeys) {
        if (typeof req.body?.[k] === "number" && Number.isFinite(req.body[k]) && req.body[k] >= 0) {
          s[k] = req.body[k];
        }
      }
      s.updatedAt = new Date().toISOString();
      recordIppAudit(req.authUser, "SETTINGS_UPDATED", "settings", `Updated commission rules (S1:${s.stage1RatePct}% S2:${s.stage2RatePct}% A:${s.optionARatePct}% B:${s.optionBOwnRatePct}%+${s.optionBOtherRatePct}%)`);
      store.save({ collections: ["ippSettings", "ippAuditLogs"] });
      res.json({ settings: s });
    } catch (err) {
      console.error("[IPP] settings error:", err);
      res.status(500).json({ error: "Could not update IPP settings." });
    }
  });

  app.patch("/api/admin/ipp/commissions/:id", requireAuth, requireAdmin, (req, res) => {
    try {
      ensureIppStores();
      const comm = store.db.ippCommissions.find((c) => c.id === req.params.id);
      if (!comm) return void res.status(404).json({ error: "Commission record not found." });
      const nextStatus = String(req.body?.status || "");
      if (!["pending", "approved", "paid", "reversed"].includes(nextStatus)) {
        return void res.status(400).json({ error: "Invalid commission status." });
      }
      comm.status = nextStatus;
      comm.verifiedAt = new Date().toISOString();
      recordIppAudit(req.authUser, "COMMISSION_STATUS", comm.orderNumber, `Marked ₹${comm.commissionAmount} as ${nextStatus}`);
      store.save({ collections: ["ippCommissions", "ippAuditLogs"] });
      if (io) io.emit("ipp:updated", { at: Date.now() });
      res.json({ commission: comm });
    } catch (err) {
      console.error("[IPP] commission patch error:", err);
      res.status(500).json({ error: "Could not update commission status." });
    }
  });

  app.post("/api/admin/ipp/payouts", requireAuth, requireAdmin, (req, res) => {
    try {
      ensureIppStores();
      const { influencerId, amount, transactionRef, paymentDate, note } = req.body || {};
      const partner = store.db.ippApplications.find((a) => a.id === influencerId);
      if (!partner) return void res.status(404).json({ error: "Influencer not found." });
      const numericAmount = Number(amount);
      if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
        return void res.status(400).json({ error: "Enter a valid payout amount." });
      }
      const nowIso = new Date().toISOString();
      const payout = {
        id: `ipay_${crypto.randomUUID().slice(0, 8)}`,
        influencerId: partner.id,
        influencerName: partner.fullName,
        referralCode: partner.referralCode,
        amount: Number(numericAmount.toFixed(2)),
        frequency: partner.payoutFrequency || "Monthly",
        transactionRef: String(transactionRef || "").trim().slice(0, 80),
        paymentDate: paymentDate || nowIso.slice(0, 10),
        note: String(note || "").trim().slice(0, 240),
        status: transactionRef ? "Paid" : "Processing",
        processedBy: req.authUser.fullName,
        createdAt: nowIso
      };
      store.db.ippPayouts.unshift(payout);

      // Mark eligible commissions up to payout amount as paid
      if (payout.status === "Paid") {
        let remaining = payout.amount;
        for (const c of store.db.ippCommissions) {
          if (remaining <= 0) break;
          if (c.influencerId === partner.id && (c.status === "approved" || c.status === "pending")) {
            if (Number(c.commissionAmount) <= remaining + 0.01) {
              c.status = "paid";
              c.payoutId = payout.id;
              remaining -= Number(c.commissionAmount);
            }
          }
        }
        if (partner.userId) {
          notifyUser(
            {
              userId: partner.userId,
              title: `Payout Processed: ₹${payout.amount} 💸`,
              body: `Ref: ${payout.transactionRef} · Date: ${payout.paymentDate}. Thank you for partnering with Chai Pe Charcha!`,
              category: "payments",
              eventType: "ipp_payout_paid",
              priority: "high",
              route: "/ipp/payouts",
              relatedEntityId: payout.id
            },
            io
          );
        }
      }

      recordIppAudit(req.authUser, "PAYOUT_CREATED", payout.id, `₹${payout.amount} (${payout.status}) for ${partner.referralCode} Ref:${payout.transactionRef || "—"}`);
      store.save({ collections: ["ippPayouts", "ippCommissions", "ippAuditLogs", "notifications"] });
      if (io) io.emit("ipp:updated", { at: Date.now() });
      res.status(201).json({ payout });
    } catch (err) {
      console.error("[IPP] payout error:", err);
      res.status(500).json({ error: "Could not record payout." });
    }
  });

  app.post("/api/admin/ipp/marketing-kit", requireAuth, requireAdmin, (req, res) => {
    try {
      ensureIppStores();
      const { type = "poster", title, description, imageUrl, caption, hashtags, script } = req.body || {};
      if (!title) return void res.status(400).json({ error: "Asset title is required." });
      const asset = {
        id: `mk_${crypto.randomUUID().slice(0, 8)}`,
        type: String(type).slice(0, 30),
        title: String(title).trim().slice(0, 120),
        description: String(description || "").trim().slice(0, 280),
        imageUrl: safeUrl(imageUrl),
        caption: String(caption || "").trim().slice(0, 600),
        hashtags: String(hashtags || "").trim().slice(0, 300),
        script: String(script || "").trim().slice(0, 1000),
        createdAt: new Date().toISOString()
      };
      store.db.ippMarketingAssets.unshift(asset);
      recordIppAudit(req.authUser, "MARKETING_ASSET_ADDED", asset.id, `Added ${asset.type}: ${asset.title}`);
      store.save({ collections: ["ippMarketingAssets", "ippAuditLogs"] });
      res.status(201).json({ asset });
    } catch (err) {
      console.error("[IPP] marketing add error:", err);
      res.status(500).json({ error: "Could not add marketing asset." });
    }
  });

  app.delete("/api/admin/ipp/marketing-kit/:id", requireAuth, requireAdmin, (req, res) => {
    try {
      ensureIppStores();
      const idx = store.db.ippMarketingAssets.findIndex((a) => a.id === req.params.id);
      if (idx === -1) return void res.status(404).json({ error: "Asset not found." });
      const [removed] = store.db.ippMarketingAssets.splice(idx, 1);
      recordIppAudit(req.authUser, "MARKETING_ASSET_DELETED", removed.id, `Deleted ${removed.title}`);
      store.save({ collections: ["ippMarketingAssets", "ippAuditLogs"] });
      res.json({ ok: true });
    } catch (err) {
      console.error("[IPP] marketing delete error:", err);
      res.status(500).json({ error: "Could not delete asset." });
    }
  });

  // Combined Admin Referral Orders Overview (both Regular User Referral Links AND Influencer IPP Orders)
  app.get("/api/admin/referrals/overview", requireAuth, requireAdmin, (_req, res) => {
    try {
      ensureIppStores();
      const orders = Array.isArray(store.db.orders) ? store.db.orders : [];
      const userMap = new Map((store.db.users || []).map((u) => [u.id, u]));
      const signupReferralByUserId = new Map();
      for (const rec of store.db.referrals || []) {
        if (rec?.friendUserId) signupReferralByUserId.set(rec.friendUserId, rec);
      }

      const referredOrders = [];
      const referrerSummaryMap = new Map();

      for (const o of orders) {
        let sourceType = null;
        let code = "";
        let referrerName = "";
        let referrerEmail = "";

        if (o.influencerCode || o.influencerId) {
          sourceType = "influencer";
          code = o.influencerCode || o.referrerCode || "";
          referrerName = o.influencerName || o.referrerName || "Influencer Partner";
          referrerEmail = o.referrerEmail || "";
        } else if (o.referrerCode || o.referrerUserId) {
          sourceType = o.referralSourceType || "user";
          code = o.referrerCode || "";
          const ru = o.referrerUserId ? userMap.get(o.referrerUserId) : null;
          referrerName = o.referrerName || ru?.fullName || "User Referrer";
          referrerEmail = o.referrerEmail || ru?.email || "";
        } else if (o.userId && signupReferralByUserId.has(o.userId)) {
          const rec = signupReferralByUserId.get(o.userId);
          const ru = rec.referrerUserId ? userMap.get(rec.referrerUserId) : null;
          sourceType = "user";
          code = rec.referrerCode || ru?.referralCode || "";
          referrerName = ru?.fullName || "User Referrer";
          referrerEmail = ru?.email || "";
        }

        if (!sourceType || !code) continue;

        const comm = sourceType === "influencer"
          ? store.db.ippCommissions.find((c) => c.orderId === o.id && c.influencerId === o.influencerId)
          : null;

        const row = {
          id: o.id,
          orderNumber: o.orderNumber,
          customerName: o.customerName,
          customerPhone: o.customerPhone,
          area: o.area,
          subtotal: Number(o.subtotal || 0),
          totalAmount: Number(o.totalAmount || 0),
          status: o.status,
          paymentMethod: o.paymentMethod,
          sourceType,
          referrerCode: code,
          referrerName,
          referrerEmail,
          commissionAmount: comm ? Number(comm.commissionAmount || 0) : 0,
          commissionRatePct: comm ? Number(comm.ratePct || 0) : 0,
          createdAt: o.createdAt
        };
        referredOrders.push(row);

        const aggKey = `${sourceType}:${code}`;
        if (!referrerSummaryMap.has(aggKey)) {
          referrerSummaryMap.set(aggKey, {
            key: aggKey,
            sourceType,
            code,
            name: referrerName,
            email: referrerEmail,
            ordersCount: 0,
            deliveredCount: 0,
            revenue: 0,
            commissionTotal: 0
          });
        }
        const agg = referrerSummaryMap.get(aggKey);
        agg.ordersCount += 1;
        if (o.status === "Delivered") agg.deliveredCount += 1;
        if (!["Cancelled", "Rejected"].includes(o.status)) {
          agg.revenue = Number((agg.revenue + Number(o.totalAmount || 0)).toFixed(2));
        }
        if (comm && comm.status !== "reversed") {
          agg.commissionTotal = Number((agg.commissionTotal + Number(comm.commissionAmount || 0)).toFixed(2));
        }
      }

      const influencerOrders = referredOrders.filter((r) => r.sourceType === "influencer");
      const userOrders = referredOrders.filter((r) => r.sourceType === "user");

      res.json({
        kpis: {
          totalReferredOrders: referredOrders.length,
          influencerOrdersCount: influencerOrders.length,
          userOrdersCount: userOrders.length,
          influencerRevenue: Number(influencerOrders.filter((r) => !["Cancelled", "Rejected"].includes(r.status)).reduce((s, r) => s + r.totalAmount, 0).toFixed(2)),
          userRevenue: Number(userOrders.filter((r) => !["Cancelled", "Rejected"].includes(r.status)).reduce((s, r) => s + r.totalAmount, 0).toFixed(2)),
          uniqueReferrers: referrerSummaryMap.size
        },
        orders: referredOrders.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()).slice(0, 200),
        referrers: [...referrerSummaryMap.values()].sort((a, b) => b.ordersCount - a.ordersCount || b.revenue - a.revenue)
      });
    } catch (err) {
      console.error("[Referrals] admin overview error:", err);
      res.status(500).json({ error: "Could not load referral orders overview." });
    }
  });
}

export {
  DEFAULT_IPP_SETTINGS,
  IPP_COLLECTIONS,
  attributeOrderToInfluencer,
  ensureIppStores,
  registerIppRoutes,
  reverseOrderFromIpp,
  syncOrderToIpp
};
