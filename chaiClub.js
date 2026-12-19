import crypto from "node:crypto";
import { buildDefaultChaiClubCampaign, store } from "./store.js";

const CAMPAIGN_CONFIG_COLLECTIONS = ["chaiClubCampaign"];
const CAMPAIGN_HOT_COLLECTIONS = [
  "campaignMembers",
  "campaignRewards",
  "rewardPayouts",
  "campaignAuditLogs",
  "notifications",
  "users",
  "auditLogs"
];
const UPI_REGEX = /^[a-zA-Z0-9._-]{2,256}@[a-zA-Z]{2,64}$/;

function getCampaign() {
  if (!store.db.chaiClubCampaign || typeof store.db.chaiClubCampaign !== "object") {
    store.db.chaiClubCampaign = buildDefaultChaiClubCampaign();
  }
  return store.db.chaiClubCampaign;
}

function getMemberCollections() {
  if (!Array.isArray(store.db.campaignMembers)) store.db.campaignMembers = [];
  if (!Array.isArray(store.db.campaignRewards)) store.db.campaignRewards = [];
  if (!Array.isArray(store.db.rewardPayouts)) store.db.rewardPayouts = [];
  if (!Array.isArray(store.db.campaignAuditLogs)) store.db.campaignAuditLogs = [];
  return {
    members: store.db.campaignMembers,
    rewards: store.db.campaignRewards,
    payouts: store.db.rewardPayouts,
    auditLogs: store.db.campaignAuditLogs
  };
}

function addCampaignAudit(actor, action, target, details, userId = null) {
  const { auditLogs } = getMemberCollections();
  const entry = {
    id: `caud_${crypto.randomUUID().slice(0, 10)}`,
    userId,
    actorId: actor?.id || "system",
    actorName: actor?.fullName || "System",
    actorRole: actor?.role || "system",
    action,
    target: String(target || ""),
    details: String(details || ""),
    at: new Date().toISOString()
  };
  auditLogs.unshift(entry);
  if (auditLogs.length > 500) {
    store.db.campaignAuditLogs = auditLogs.slice(0, 500);
  }
  return entry;
}

function isCampaignVisibleToCustomer(campaign) {
  if (!campaign) return false;
  if (campaign.status === "Draft") return false;
  if (campaign.announcementDate) {
    const annTime = new Date(campaign.announcementDate).getTime();
    if (Number.isFinite(annTime) && Date.now() < annTime) return false;
  }
  return true;
}

function isWithinDate(isoDate, deadlineIso) {
  if (!deadlineIso) return true;
  const target = new Date(isoDate || Date.now()).getTime();
  const deadline = new Date(deadlineIso).getTime();
  if (!Number.isFinite(target) || !Number.isFinite(deadline)) return true;
  return target <= deadline;
}

function isAfterStart(isoDate, startIso) {
  if (!startIso) return true;
  const target = new Date(isoDate || Date.now()).getTime();
  const start = new Date(startIso).getTime();
  if (!Number.isFinite(target) || !Number.isFinite(start)) return true;
  return target >= start - 864e5;
}

function splitAmountPaise(totalRupees, cashPct) {
  const safeTotal = Math.max(0, Math.round(Number(totalRupees) || 0));
  const safeCashPct = Math.max(0, Math.min(100, Number(cashPct) || 0));
  const totalPaise = safeTotal * 100;
  const cashPaise = Math.round((totalPaise * safeCashPct) / 100);
  const coinPaise = totalPaise - cashPaise;
  return {
    totalPaise,
    cashPaise,
    coinPaise,
    totalRupees: safeTotal,
    cashRupees: cashPaise / 100,
    coinRupees: coinPaise / 100
  };
}

function cryptoRandomIntInclusive(min, max) {
  const lo = Math.max(0, Math.floor(Math.min(Number(min) || 0, Number(max) || 0)));
  const hi = Math.max(lo, Math.floor(Math.max(Number(min) || 0, Number(max) || 0)));
  if (hi <= lo) return lo;
  return crypto.randomInt(lo, hi + 1);
}

function isChaiLineItem(item) {
  const name = String(item?.name || "").toLowerCase();
  const category = String(item?.category || "").toLowerCase();
  const variant = String(item?.variantName || "").toLowerCase();
  const combined = `${name} ${category} ${variant}`;
  return /chai|tea|kulhad|masala|adrak|elaichi|kesar|flask/.test(combined);
}

function computeQualifyingChaiForOrder(order, campaign) {
  const items = Array.isArray(order?.items) ? order.items : [];
  let rawChaiQty = 0;
  for (const item of items) {
    const qty = Math.max(0, Math.floor(Number(item?.qty) || 0));
    if (qty <= 0) continue;
    if (campaign.countAllItems || isChaiLineItem(item)) {
      rawChaiQty += qty;
    }
  }
  const orderAmount = Math.max(0, Number(order?.subtotal ?? order?.totalAmount ?? 0));
  const threshold = Math.max(0, Number(campaign.highOrderThreshold) || 250);
  const fillCount = Math.max(1, Math.floor(Number(campaign.highOrderFillCount) || 3));
  let boostApplied = false;
  let chaiCount = rawChaiQty;
  if (threshold > 0 && orderAmount >= threshold && chaiCount < fillCount) {
    chaiCount = fillCount;
    boostApplied = true;
  }
  return { rawChaiQty, chaiCount, boostApplied, orderAmount };
}

function ensureMember(user, campaign) {
  const { members } = getMemberCollections();
  let member = members.find((m) => m.userId === user.id && m.campaignId === campaign.id);
  if (!member) {
    member = {
      id: `cmem_${user.id}_${campaign.id}`,
      campaignId: campaign.id,
      userId: user.id,
      userName: user.fullName || user.username || "Customer",
      userPhone: user.phone || "",
      userEmail: user.email || "",
      joined: false,
      joinedAt: null,
      acceptedTermsVersion: null,
      qualifyingChaiCount: 0,
      countedOrders: [],
      excludedOrders: [],
      mysteryBoxes: [],
      milestonesNotified: [],
      tier1Qualified: false,
      tier1QualifiedAt: null,
      tier1Status: "In Progress",
      tier1RewardId: null,
      tier2Qualified: false,
      tier2QualifiedAt: null,
      tier2Status: "In Progress",
      tier2DrawStatus: "Not Eligible",
      tier2RewardId: null,
      rewardUpiId: "",
      rewardUpiUpdatedAt: null,
      rewardUpiHistory: [],
      updatedAt: new Date().toISOString()
    };
    members.push(member);
  } else {
    member.userName = user.fullName || member.userName || "Customer";
    member.userPhone = user.phone || member.userPhone || "";
    member.userEmail = user.email || member.userEmail || "";
    if (!Array.isArray(member.countedOrders)) member.countedOrders = [];
    if (!Array.isArray(member.excludedOrders)) member.excludedOrders = [];
    if (!Array.isArray(member.mysteryBoxes)) member.mysteryBoxes = [];
    if (!Array.isArray(member.milestonesNotified)) member.milestonesNotified = [];
    if (!Array.isArray(member.rewardUpiHistory)) member.rewardUpiHistory = [];
  }
  return member;
}

function findOrderOwner(order) {
  if (order?.userId) {
    const byId = store.db.users.find((u) => u.id === order.userId);
    if (byId) return byId;
  }
  const cleanPhone = String(order?.customerPhone || "").replace(/\D/g, "");
  if (cleanPhone.length >= 10) {
    return store.db.users.find((u) => String(u.phone || "").replace(/\D/g, "") === cleanPhone) || null;
  }
  return null;
}

function emitCampaignUpdate(io, userId = null) {
  if (!io) return;
  io.emit("campaign:updated", { userId, at: new Date().toISOString() });
}

function ensureMysteryBoxesUnlocked(member, user, campaign, helpers) {
  if (!campaign.mysteryBoxEnabled) return [];
  const interval = Math.max(1, Math.floor(Number(campaign.mysteryBoxInterval) || 5));
  const target = Math.max(interval, Math.floor(Number(campaign.targetChai) || 50));
  const maxBoxes = Math.floor(target / interval);
  const unlockedCount = Math.min(maxBoxes, Math.floor((member.qualifyingChaiCount || 0) / interval));
  const coinsPerChai = Math.max(1, Math.floor(Number(campaign.coinsPerChai) || 5));
  const newlyUnlocked = [];
  const nowIso = new Date().toISOString();

  for (let boxIndex = 1; boxIndex <= unlockedCount; boxIndex += 1) {
    const existing = member.mysteryBoxes.find((b) => b.boxIndex === boxIndex);
    if (!existing) {
      const box = {
        boxIndex,
        threshold: boxIndex * interval,
        chaiCount: interval,
        prizeLabel: campaign.mysteryBoxPrizeLabel || "1 Cup Free Chai",
        coinsValue: interval * coinsPerChai,
        status: "Unlocked",
        unlockedAt: nowIso,
        claimedAt: null,
        convertedAt: null
      };
      member.mysteryBoxes.push(box);
      newlyUnlocked.push(box);
      helpers.createNotification(
        user.id,
        `Mystery Box #${boxIndex} Unlocked!`,
        `Aapne ${box.threshold} chai complete kar li! Cart ya Wallet → Rewards me Claim karke "${box.prizeLabel}" ya ${box.coinsValue} Wallet Coins paayen.`,
        "/"
      );
      addCampaignAudit(
        null,
        "MYSTERY_BOX_UNLOCKED",
        `Box #${boxIndex}`,
        `${user.fullName} unlocked Mystery Box #${boxIndex} at ${box.threshold} chai (${box.prizeLabel} / ${box.coinsValue} coins)`,
        user.id
      );
    }
  }
  member.mysteryBoxes.sort((a, b) => a.boxIndex - b.boxIndex);
  return newlyUnlocked;
}

function createLockedReward(member, user, campaign, tier, amountRupees, io, helpers) {
  const { rewards } = getMemberCollections();
  const split = splitAmountPaise(amountRupees, campaign.cashSplitPct);
  const coinRate = Math.max(0.1, Number(campaign.coinConversionRate) || 1);
  const coinsCredited = Math.round(split.coinRupees * coinRate);
  const nowIso = new Date().toISOString();
  const rewardId = `crew_${crypto.randomUUID().slice(0, 10)}`;

  const reward = {
    id: rewardId,
    campaignId: campaign.id,
    userId: user.id,
    userName: user.fullName || member.userName,
    userPhone: user.phone || member.userPhone,
    tier,
    title: tier === "TIER_1" ? "Tier 1 Guaranteed Random Cashback" : "Tier 2 Lucky Draw Cashback",
    totalAmountRupees: split.totalRupees,
    totalPaise: split.totalPaise,
    cashSplitPct: campaign.cashSplitPct,
    coinSplitPct: campaign.coinSplitPct,
    cashAmountRupees: split.cashRupees,
    cashPaise: split.cashPaise,
    cashAvailablePaise: split.cashPaise,
    cashReservedPaise: 0,
    cashPaidPaise: 0,
    coinAmountRupees: split.coinRupees,
    coinPaise: split.coinPaise,
    coinsCredited,
    coinStatus: coinsCredited > 0 ? "Credited to Wallet" : "None",
    cashStatus: split.cashPaise > 0 ? "Available" : "None",
    status: "Available",
    immutable: true,
    generatedBy: "crypto.randomInt",
    generatedAt: nowIso,
    expiresAt: campaign.rewardExpiryDate || null,
    note: "Randomly generated by server. Amount cannot be modified manually."
  };

  rewards.unshift(reward);

  if (coinsCredited > 0) {
    helpers.creditWallet(
      user,
      coinsCredited,
      `Chai Club 50 ${tier === "TIER_1" ? "Tier 1" : "Tier 2"} Reward (${campaign.coinSplitPct}% Wallet Coins)`,
      io
    );
  }

  addCampaignAudit(
    null,
    tier === "TIER_1" ? "TIER1_REWARD_GENERATED" : "TIER2_REWARD_GENERATED",
    rewardId,
    `${user.fullName} received ₹${split.totalRupees} (Cash ₹${split.cashRupees.toFixed(2)} + ${coinsCredited} Coins)`,
    user.id
  );

  helpers.createNotification(
    user.id,
    tier === "TIER_1" ? "Tier 1 Cashback Unlocked!" : "Congratulations! You Won Chai Club 50 Lucky Draw!",
    `₹${split.totalRupees} reward unlocked: ₹${split.cashRupees.toFixed(2)} Cash (Redeem to UPI in Wallet → Rewards) + ${coinsCredited} Wallet Coins credited!`,
    "/"
  );

  return reward;
}

function evaluateTierMilestones(member, user, campaign, refIso, io, helpers) {
  const { rewards } = getMemberCollections();
  const count = member.qualifyingChaiCount || 0;
  const tier1Target = Math.max(1, Math.floor(Number(campaign.tier1Target) || 25));
  const tier2Target = Math.max(tier1Target, Math.floor(Number(campaign.tier2Target) || 50));

  for (const ms of [10, 20, tier1Target, tier2Target]) {
    if (count >= ms && !member.milestonesNotified.includes(ms)) {
      member.milestonesNotified.push(ms);
      helpers.createNotification(
        user.id,
        `Chai Club 50 Milestone: ${ms} Chai!`,
        `Awesome ${user.fullName}! Aapne ${ms}/${tier2Target} qualifying chai complete kar li hai.`,
        "/"
      );
    }
  }

  if (!member.tier1Qualified && count >= tier1Target) {
    if (!member.joined) {
      member.tier1Status = "Join Campaign to Unlock";
    } else if (!isWithinDate(refIso, campaign.tier1Deadline)) {
      member.tier1Status = "Deadline Missed";
    } else {
      member.tier1Qualified = true;
      member.tier1QualifiedAt = refIso || new Date().toISOString();
      const existingT1 = rewards.find((r) => r.userId === user.id && r.campaignId === campaign.id && r.tier === "TIER_1");
      if (!existingT1) {
        const amount = cryptoRandomIntInclusive(campaign.tier1MinCashback, campaign.tier1MaxCashback);
        const reward = createLockedReward(member, user, campaign, "TIER_1", amount, io, helpers);
        member.tier1RewardId = reward.id;
        member.tier1Status = "Unlocked";
      } else {
        member.tier1RewardId = existingT1.id;
        member.tier1Status = "Unlocked";
      }
    }
  }

  if (!member.tier2Qualified && count >= tier2Target) {
    if (!member.joined) {
      member.tier2Status = "Join Campaign to Unlock";
      member.tier2DrawStatus = "Join Required";
    } else if (!isWithinDate(refIso, campaign.tier2Deadline)) {
      member.tier2Status = "Deadline Missed";
      member.tier2DrawStatus = "Deadline Missed";
    } else {
      member.tier2Qualified = true;
      member.tier2QualifiedAt = refIso || new Date().toISOString();
      member.tier2Status = "Qualified for Lucky Draw";
      if (member.tier2DrawStatus !== "Won" && member.tier2DrawStatus !== "Not Selected") {
        member.tier2DrawStatus = "Eligible (Awaiting Draw)";
      }
      addCampaignAudit(
        null,
        "TIER2_QUALIFIED",
        member.id,
        `${user.fullName} reached ${count}/${tier2Target} chai and entered Tier 2 lucky draw pool`,
        user.id
      );
    }
  }
}

function recalculateMemberTotal(member) {
  member.qualifyingChaiCount = (member.countedOrders || []).reduce(
    (sum, entry) => sum + Math.max(0, Number(entry.chaiCount) || 0),
    0
  );
  member.updatedAt = new Date().toISOString();
}

function syncOrderToChaiClub(order, io, helpers) {
  try {
    if (!order || order.status !== "Delivered") return { counted: false, reason: "Order not delivered" };
    const campaign = getCampaign();
    if (campaign.status === "Draft" || campaign.status === "Paused" || campaign.status === "Completed") {
      return { counted: false, reason: `Campaign status is ${campaign.status}` };
    }
    const user = findOrderOwner(order);
    if (!user) return { counted: false, reason: "No linked customer account" };

    const member = ensureMember(user, campaign);
    if (member.countedOrders.some((o) => o.orderId === order.id)) {
      return { counted: false, reason: "Already counted (idempotent)" };
    }
    if (order.refundStatus && ["Processed", "Refunded", "Completed"].includes(order.refundStatus)) {
      return { counted: false, reason: "Order refunded" };
    }

    const deliveredAt = order.updatedAt || new Date().toISOString();
    if (!isAfterStart(deliveredAt, campaign.startDate)) {
      if (!member.excludedOrders.some((e) => e.orderId === order.id)) {
        member.excludedOrders.push({
          orderId: order.id,
          orderNumber: order.orderNumber || order.id,
          reason: "Delivered before campaign start date",
          at: deliveredAt
        });
      }
      return { counted: false, reason: "Before campaign start date" };
    }

    const calc = computeQualifyingChaiForOrder(order, campaign);
    if (calc.chaiCount <= 0) {
      if (!member.excludedOrders.some((e) => e.orderId === order.id)) {
        member.excludedOrders.push({
          orderId: order.id,
          orderNumber: order.orderNumber || order.id,
          reason: "No qualifying chai items in order",
          orderAmount: calc.orderAmount,
          at: deliveredAt
        });
      }
      return { counted: false, reason: "No qualifying chai items" };
    }

    member.excludedOrders = member.excludedOrders.filter((e) => e.orderId !== order.id);
    member.countedOrders.unshift({
      orderId: order.id,
      orderNumber: order.orderNumber || order.id,
      chaiCount: calc.chaiCount,
      rawChaiQty: calc.rawChaiQty,
      boostApplied: calc.boostApplied,
      orderAmount: calc.orderAmount,
      deliveredAt
    });
    recalculateMemberTotal(member);

    addCampaignAudit(
      null,
      "ORDER_COUNTED",
      order.orderNumber || order.id,
      `${user.fullName}: +${calc.chaiCount} chai${calc.boostApplied ? ` (₹${calc.orderAmount} boost applied)` : ""} → Total ${member.qualifyingChaiCount}/${campaign.targetChai}`,
      user.id
    );

    ensureMysteryBoxesUnlocked(member, user, campaign, helpers);
    evaluateTierMilestones(member, user, campaign, deliveredAt, io, helpers);

    store.save({ collections: CAMPAIGN_HOT_COLLECTIONS });
    emitCampaignUpdate(io, user.id);
    return { counted: true, chaiAdded: calc.chaiCount, boostApplied: calc.boostApplied, total: member.qualifyingChaiCount };
  } catch (err) {
    console.warn("[ChaiClub] syncOrderToChaiClub error:", err instanceof Error ? err.message : err);
    return { counted: false, reason: "Internal error" };
  }
}

function adjustOrderOnReversal(order, reason, io) {
  try {
    if (!order) return { adjusted: false };
    const campaign = getCampaign();
    const user = findOrderOwner(order);
    if (!user) return { adjusted: false };
    const { members } = getMemberCollections();
    const member = members.find((m) => m.userId === user.id && m.campaignId === campaign.id);
    if (!member) return { adjusted: false };

    const hadCounted = member.countedOrders.some((o) => o.orderId === order.id);
    if (hadCounted) {
      member.countedOrders = member.countedOrders.filter((o) => o.orderId !== order.id);
      recalculateMemberTotal(member);
      addCampaignAudit(
        null,
        "ORDER_REVERSED",
        order.orderNumber || order.id,
        `Removed from counted orders due to: ${reason}. New total: ${member.qualifyingChaiCount}`,
        user.id
      );
    }
    if (!member.excludedOrders.some((e) => e.orderId === order.id)) {
      member.excludedOrders.unshift({
        orderId: order.id,
        orderNumber: order.orderNumber || order.id,
        reason: reason || order.status || "Excluded",
        at: new Date().toISOString()
      });
    }
    member.updatedAt = new Date().toISOString();
    store.save({ collections: ["campaignMembers", "campaignAuditLogs"] });
    emitCampaignUpdate(io, user.id);
    return { adjusted: true, hadCounted, total: member.qualifyingChaiCount };
  } catch (err) {
    console.warn("[ChaiClub] adjustOrderOnReversal error:", err instanceof Error ? err.message : err);
    return { adjusted: false };
  }
}

function runTier2RandomDraw(actor, io, helpers) {
  const campaign = getCampaign();
  const { members, rewards } = getMemberCollections();
  const eligible = members.filter(
    (m) =>
      m.campaignId === campaign.id &&
      m.joined &&
      m.tier2Qualified &&
      m.tier2DrawStatus !== "Won" &&
      m.tier2DrawStatus !== "Not Selected"
  );

  if (eligible.length === 0) {
    return { error: "No eligible Tier 2 participants awaiting draw." };
  }

  const maxWinners = Math.max(1, Math.floor(Number(campaign.tier2MaxWinners) || 10));
  const alreadyWinners = members.filter((m) => m.campaignId === campaign.id && m.tier2DrawStatus === "Won").length;
  let slotsLeft = Math.max(0, maxWinners - alreadyWinners);
  const probPct = Math.max(1, Math.min(100, Number(campaign.tier2WinProbabilityPct) || 25));
  let budgetLeft = Math.max(0, Number(campaign.tier2Budget || 0) - Number(campaign.tier2BudgetUsed || 0));

  // Fisher-Yates shuffle using crypto.randomInt
  const pool = [...eligible];
  for (let i = pool.length - 1; i > 0; i -= 1) {
    const j = crypto.randomInt(0, i + 1);
    [pool[i], pool[j]] = [pool[j], pool[i]];
  }

  const winners = [];
  const notSelected = [];
  const nowIso = new Date().toISOString();

  for (const member of pool) {
    const user = store.db.users.find((u) => u.id === member.userId);
    const roll = crypto.randomInt(1, 101);
    const canWin = user && slotsLeft > 0 && budgetLeft >= (Number(campaign.tier2MinCashback) || 0) && roll <= probPct;
    if (canWin) {
      const capMax = Math.min(Number(campaign.tier2MaxCashback) || 1000, budgetLeft);
      const minVal = Math.min(Number(campaign.tier2MinCashback) || 200, capMax);
      const existingT2 = rewards.find((r) => r.userId === user.id && r.campaignId === campaign.id && r.tier === "TIER_2");
      if (!existingT2) {
        const prize = cryptoRandomIntInclusive(minVal, capMax);
        const reward = createLockedReward(member, user, campaign, "TIER_2", prize, io, helpers);
        member.tier2RewardId = reward.id;
        member.tier2DrawStatus = "Won";
        member.tier2Status = "Lucky Draw Winner";
        member.updatedAt = nowIso;
        slotsLeft -= 1;
        budgetLeft -= prize;
        campaign.tier2BudgetUsed = Number(campaign.tier2BudgetUsed || 0) + prize;
        winners.push({ userId: user.id, userName: user.fullName, amount: prize, rewardId: reward.id });
      }
    } else {
      member.tier2DrawStatus = "Not Selected";
      member.tier2Status = "Draw Completed — Not Selected";
      member.updatedAt = nowIso;
      if (user) {
        helpers.createNotification(
          user.id,
          "Chai Club 50 Tier 2 Lucky Draw Result",
          "Is baar lucky draw me select nahi ho paaye, par aapke Mystery Boxes aur Tier 1 rewards aapke Wallet → Rewards me safe hain!",
          "/"
        );
      }
      notSelected.push({ userId: member.userId, userName: member.userName });
    }
  }

  campaign.tier2DrawRunAt = nowIso;
  campaign.tier2DrawCompleted = true;
  campaign.updatedAt = nowIso;
  campaign.updatedBy = actor?.fullName || "Admin";

  addCampaignAudit(
    actor,
    "TIER2_DRAW_RUN",
    campaign.id,
    `Eligible: ${eligible.length} · Winners: ${winners.length} · Not Selected: ${notSelected.length} · Budget Used: ₹${campaign.tier2BudgetUsed}`
  );
  helpers.recordAudit(
    actor,
    "CHAI_CLUB_TIER2_DRAW",
    campaign.id,
    `Winners=${winners.length}, Eligible=${eligible.length}, BudgetUsed=${campaign.tier2BudgetUsed}`
  );

  store.save({ collections: [...CAMPAIGN_CONFIG_COLLECTIONS, ...CAMPAIGN_HOT_COLLECTIONS] });
  emitCampaignUpdate(io, null);

  return {
    drawRunAt: nowIso,
    eligibleCount: eligible.length,
    winners,
    notSelectedCount: notSelected.length,
    budgetUsed: campaign.tier2BudgetUsed,
    budgetRemaining: Math.max(0, Number(campaign.tier2Budget || 0) - Number(campaign.tier2BudgetUsed || 0))
  };
}

function buildPublicCampaignSummary(campaign) {
  return {
    id: campaign.id,
    title: campaign.title,
    subtitle: campaign.subtitle,
    status: campaign.status,
    announcementDate: campaign.announcementDate,
    startDate: campaign.startDate,
    tier1Deadline: campaign.tier1Deadline,
    tier2Deadline: campaign.tier2Deadline,
    drawDate: campaign.drawDate,
    resultDate: campaign.resultDate,
    rewardExpiryDate: campaign.rewardExpiryDate,
    mysteryBoxEnabled: Boolean(campaign.mysteryBoxEnabled),
    mysteryBoxInterval: Math.max(1, Number(campaign.mysteryBoxInterval) || 5),
    targetChai: Math.max(5, Number(campaign.targetChai) || 50),
    mysteryBoxPrizeLabel: campaign.mysteryBoxPrizeLabel || "1 Cup Free Chai",
    coinsPerChai: Math.max(1, Number(campaign.coinsPerChai) || 5),
    highOrderThreshold: Math.max(0, Number(campaign.highOrderThreshold) || 250),
    highOrderFillCount: Math.max(1, Number(campaign.highOrderFillCount) || 3),
    countAllItems: Boolean(campaign.countAllItems),
    tier1Target: Math.max(1, Number(campaign.tier1Target) || 25),
    tier1MinCashback: Number(campaign.tier1MinCashback) || 150,
    tier1MaxCashback: Number(campaign.tier1MaxCashback) || 500,
    tier2Target: Math.max(1, Number(campaign.tier2Target) || 50),
    tier2MinCashback: Number(campaign.tier2MinCashback) || 200,
    tier2MaxCashback: Number(campaign.tier2MaxCashback) || 1000,
    tier2MaxWinners: Number(campaign.tier2MaxWinners) || 10,
    tier2WinProbabilityPct: Number(campaign.tier2WinProbabilityPct) || 25,
    tier2DrawCompleted: Boolean(campaign.tier2DrawCompleted),
    cashSplitPct: Number(campaign.cashSplitPct) || 70,
    coinSplitPct: Number(campaign.coinSplitPct) || 30,
    termsText: campaign.termsText || "",
    version: campaign.version || 1
  };
}

function buildCustomerCampaignView(user) {
  const campaign = getCampaign();
  const visible = isCampaignVisibleToCustomer(campaign);
  if (!visible) {
    return { visible: false, campaign: null, member: null, rewards: [], payouts: [], badgeCount: 0 };
  }
  const summary = buildPublicCampaignSummary(campaign);
  if (!user) {
    return { visible: true, campaign: summary, member: null, rewards: [], payouts: [], badgeCount: 0 };
  }

  const member = ensureMember(user, campaign);
  const { rewards, payouts } = getMemberCollections();
  const myRewards = rewards
    .filter((r) => r.userId === user.id && r.campaignId === campaign.id)
    .sort((a, b) => new Date(b.generatedAt).getTime() - new Date(a.generatedAt).getTime());
  const myPayouts = payouts
    .filter((p) => p.userId === user.id)
    .sort((a, b) => new Date(b.requestedAt).getTime() - new Date(a.requestedAt).getTime());

  const interval = summary.mysteryBoxInterval;
  const target = summary.targetChai;
  const maxBoxes = Math.floor(target / interval);
  const count = member.qualifyingChaiCount || 0;
  const remainingToTarget = Math.max(0, target - count);
  const currentBoxIndex = Math.min(maxBoxes, Math.floor(count / interval) + 1);
  const currentBoxFill = count >= target ? interval : count % interval;
  const remainingInCurrentBox = count >= target ? 0 : interval - currentBoxFill;

  const boxes = [];
  for (let i = 1; i <= maxBoxes; i += 1) {
    const existing = member.mysteryBoxes.find((b) => b.boxIndex === i);
    boxes.push(
      existing || {
        boxIndex: i,
        threshold: i * interval,
        chaiCount: interval,
        prizeLabel: summary.mysteryBoxPrizeLabel,
        coinsValue: interval * summary.coinsPerChai,
        status: "Locked",
        unlockedAt: null,
        claimedAt: null,
        convertedAt: null
      }
    );
  }

  const unlockedBoxCount = boxes.filter((b) => b.status === "Unlocked").length;
  const claimedBoxCount = boxes.filter((b) => b.status === "Claimed").length;
  const availableCashRewardsCount = myRewards.filter((r) => (r.cashAvailablePaise || 0) > 0).length;

  return {
    visible: true,
    campaign: summary,
    member: {
      joined: Boolean(member.joined),
      joinedAt: member.joinedAt,
      userName: user.fullName || member.userName,
      qualifyingChaiCount: count,
      targetChai: target,
      remainingToTarget,
      progressPct: Math.min(100, Math.round((count / target) * 100)),
      currentBoxIndex,
      currentBoxFill,
      currentBoxSize: interval,
      remainingInCurrentBox,
      nextMilestone: Math.min(target, Math.floor(count / interval) * interval + interval),
      tier1Qualified: Boolean(member.tier1Qualified),
      tier1QualifiedAt: member.tier1QualifiedAt,
      tier1Status: member.tier1Status,
      tier2Qualified: Boolean(member.tier2Qualified),
      tier2QualifiedAt: member.tier2QualifiedAt,
      tier2Status: member.tier2Status,
      tier2DrawStatus: member.tier2DrawStatus,
      rewardUpiId: member.rewardUpiId || "",
      rewardUpiUpdatedAt: member.rewardUpiUpdatedAt || null,
      countedOrders: member.countedOrders || [],
      excludedOrders: member.excludedOrders || [],
      mysteryBoxes: boxes
    },
    rewards: myRewards,
    payouts: myPayouts,
    badgeCount: unlockedBoxCount + claimedBoxCount + availableCashRewardsCount
  };
}

function buildAdminCampaignView() {
  const campaign = getCampaign();
  const { members, rewards, payouts, auditLogs } = getMemberCollections();
  const campaignMembers = members.filter((m) => m.campaignId === campaign.id);
  const campaignRewards = rewards.filter((r) => r.campaignId === campaign.id);
  const joinedMembers = campaignMembers.filter((m) => m.joined);
  const tier1Qualified = campaignMembers.filter((m) => m.tier1Qualified);
  const tier2Qualified = campaignMembers.filter((m) => m.tier2Qualified);
  const tier2Winners = campaignMembers.filter((m) => m.tier2DrawStatus === "Won");

  const totalCashRewardsRupees = campaignRewards.reduce((s, r) => s + (r.cashPaise || 0), 0) / 100;
  const totalCoinsIssued = campaignRewards.reduce((s, r) => s + (r.coinsCredited || 0), 0);
  const pendingPayoutsCount = payouts.filter((p) => p.status === "Pending" || p.status === "Processing").length;
  const paidPayoutsRupees = payouts.filter((p) => p.status === "Paid").reduce((s, p) => s + (p.amountPaise || 0), 0) / 100;
  const mysteryBoxesUnlocked = campaignMembers.reduce((s, m) => s + (m.mysteryBoxes || []).length, 0);
  const mysteryBoxesConverted = campaignMembers.reduce(
    (s, m) => s + (m.mysteryBoxes || []).filter((b) => b.status === "Converted").length,
    0
  );

  return {
    campaign,
    analytics: {
      totalTrackedUsers: campaignMembers.length,
      joinedCount: joinedMembers.length,
      tier1QualifiedCount: tier1Qualified.length,
      tier2QualifiedCount: tier2Qualified.length,
      tier2WinnersCount: tier2Winners.length,
      tier2BudgetUsed: Number(campaign.tier2BudgetUsed || 0),
      tier2BudgetRemaining: Math.max(0, Number(campaign.tier2Budget || 0) - Number(campaign.tier2BudgetUsed || 0)),
      totalCashRewardsRupees,
      totalCoinsIssued,
      pendingPayoutsCount,
      paidPayoutsRupees,
      mysteryBoxesUnlocked,
      mysteryBoxesConverted
    },
    members: campaignMembers
      .map((m) => {
        const user = store.db.users.find((u) => u.id === m.userId);
        return {
          ...m,
          userName: user?.fullName || m.userName,
          userPhone: user?.phone || m.userPhone,
          userEmail: user?.email || m.userEmail,
          walletCoins: user?.walletCoins || 0
        };
      })
      .sort((a, b) => (b.qualifyingChaiCount || 0) - (a.qualifyingChaiCount || 0)),
    rewards: campaignRewards.sort((a, b) => new Date(b.generatedAt).getTime() - new Date(a.generatedAt).getTime()),
    payouts: payouts.sort((a, b) => new Date(b.requestedAt).getTime() - new Date(a.requestedAt).getTime()),
    auditLogs: auditLogs.slice(0, 120)
  };
}

function registerChaiClubRoutes(app, io, helpers) {
  const { requireAuth, requireAdmin, createNotification, recordAudit, creditWallet } = helpers;

  app.get("/api/campaign/current", (req, res) => {
    const campaign = getCampaign();
    if (!isCampaignVisibleToCustomer(campaign)) {
      return void res.json({ visible: false, campaign: null });
    }
    res.json({ visible: true, campaign: buildPublicCampaignSummary(campaign) });
  });

  app.get("/api/campaign/me", requireAuth, (req, res) => {
    res.json(buildCustomerCampaignView(req.authUser));
  });

  app.post("/api/campaign/join", requireAuth, (req, res) => {
    const campaign = getCampaign();
    if (!isCampaignVisibleToCustomer(campaign)) {
      return void res.status(400).json({ error: "Campaign is not currently available." });
    }
    if (campaign.status === "Completed" || campaign.status === "Paused") {
      return void res.status(400).json({ error: `Campaign is currently ${campaign.status}.` });
    }
    if (req.body?.acceptedTerms !== true) {
      return void res.status(400).json({ error: "Please accept the Terms & Conditions to join Chai Club 50." });
    }
    const member = ensureMember(req.authUser, campaign);
    if (member.joined) {
      return void res.json({ message: "You have already joined Chai Club 50.", ...buildCustomerCampaignView(req.authUser) });
    }
    const nowIso = new Date().toISOString();
    member.joined = true;
    member.joinedAt = nowIso;
    member.acceptedTermsVersion = campaign.version || 1;
    member.updatedAt = nowIso;

    addCampaignAudit(
      req.authUser,
      "MEMBER_JOINED",
      campaign.id,
      `${req.authUser.fullName} joined Chai Club 50 (accepted T&C v${campaign.version || 1})`,
      req.authUser.id
    );
    createNotification(
      req.authUser.id,
      "Welcome to Chai Club 50!",
      `You have joined ${campaign.title}! Track your 50-chai golden bar in Cart and Wallet → Rewards.`,
      "/"
    );

    evaluateTierMilestones(member, req.authUser, campaign, nowIso, io, helpers);
    store.save({ collections: CAMPAIGN_HOT_COLLECTIONS });
    emitCampaignUpdate(io, req.authUser.id);
    res.json({ message: "You Have Joined Chai Club 50!", ...buildCustomerCampaignView(req.authUser) });
  });

  app.post("/api/campaign/mystery-box/:boxIndex/claim", requireAuth, (req, res) => {
    const campaign = getCampaign();
    const boxIndex = Math.floor(Number(req.params.boxIndex));
    if (!Number.isFinite(boxIndex) || boxIndex < 1) {
      return void res.status(400).json({ error: "Invalid Mystery Box index." });
    }
    const member = ensureMember(req.authUser, campaign);
    ensureMysteryBoxesUnlocked(member, req.authUser, campaign, helpers);
    const box = member.mysteryBoxes.find((b) => b.boxIndex === boxIndex);
    if (!box) {
      return void res.status(400).json({ error: `Order ${boxIndex * (campaign.mysteryBoxInterval || 5)} qualifying chai to unlock Mystery Box #${boxIndex}.` });
    }
    if (box.status === "Claimed") {
      return void res.json({ message: "Mystery Box already claimed in Rewards.", ...buildCustomerCampaignView(req.authUser) });
    }
    if (box.status === "Converted") {
      return void res.status(400).json({ error: "This Mystery Box has already been converted to Wallet Coins." });
    }
    const nowIso = new Date().toISOString();
    box.status = "Claimed";
    box.claimedAt = nowIso;
    member.updatedAt = nowIso;

    addCampaignAudit(
      req.authUser,
      "MYSTERY_BOX_CLAIMED",
      `Box #${boxIndex}`,
      `${req.authUser.fullName} claimed Mystery Box #${boxIndex} (${box.prizeLabel})`,
      req.authUser.id
    );
    createNotification(
      req.authUser.id,
      `Mystery Box #${boxIndex} Claimed!`,
      `Aapka "${box.prizeLabel}" reward Wallet → Rewards me save ho gaya. Aap isse ${box.coinsValue} Wallet Coins me convert kar sakte hain!`,
      "/"
    );

    store.save({ collections: CAMPAIGN_HOT_COLLECTIONS });
    emitCampaignUpdate(io, req.authUser.id);
    res.json({
      message: `Mystery Box #${boxIndex} claimed! Check Wallet → Rewards to convert into ${box.coinsValue} Coins.`,
      ...buildCustomerCampaignView(req.authUser)
    });
  });

  app.post("/api/campaign/mystery-box/:boxIndex/convert", requireAuth, (req, res) => {
    const campaign = getCampaign();
    const boxIndex = Math.floor(Number(req.params.boxIndex));
    if (!Number.isFinite(boxIndex) || boxIndex < 1) {
      return void res.status(400).json({ error: "Invalid Mystery Box index." });
    }
    const member = ensureMember(req.authUser, campaign);
    const box = member.mysteryBoxes.find((b) => b.boxIndex === boxIndex);
    if (!box) {
      return void res.status(404).json({ error: "Mystery Box not found or still locked." });
    }
    if (box.status === "Unlocked") {
      return void res.status(400).json({ error: "Please claim the Mystery Box first before converting to Wallet Coins." });
    }
    if (box.status === "Converted") {
      return void res.status(400).json({ error: "This Mystery Box has already been converted to Wallet Coins." });
    }
    const coinsToCredit = Math.max(1, Math.floor(Number(box.coinsValue) || (box.chaiCount || 5) * (campaign.coinsPerChai || 5)));
    const nowIso = new Date().toISOString();
    box.status = "Converted";
    box.convertedAt = nowIso;
    box.coinsCredited = coinsToCredit;
    member.updatedAt = nowIso;

    creditWallet(
      req.authUser,
      coinsToCredit,
      `Mystery Box #${boxIndex} Converted (${box.chaiCount} Chai × ${campaign.coinsPerChai || 5} Coins)`,
      io
    );
    addCampaignAudit(
      req.authUser,
      "MYSTERY_BOX_CONVERTED",
      `Box #${boxIndex}`,
      `${req.authUser.fullName} converted Mystery Box #${boxIndex} into +${coinsToCredit} Wallet Coins`,
      req.authUser.id
    );
    createNotification(
      req.authUser.id,
      `+${coinsToCredit} Wallet Coins Added!`,
      `Mystery Box #${boxIndex} successfully converted to ${coinsToCredit} Wallet Coins (orders only).`,
      "/"
    );

    store.save({ collections: CAMPAIGN_HOT_COLLECTIONS });
    emitCampaignUpdate(io, req.authUser.id);
    res.json({
      message: `+${coinsToCredit} Wallet Coins credited to your Tapri Wallet!`,
      coinsCredited: coinsToCredit,
      walletCoins: req.authUser.walletCoins,
      ...buildCustomerCampaignView(req.authUser)
    });
  });

  app.post("/api/campaign/upi", requireAuth, (req, res) => {
    const upiId = String(req.body?.upiId || "").trim().toLowerCase();
    if (!UPI_REGEX.test(upiId)) {
      return void res.status(400).json({ error: "Enter a valid UPI ID (e.g., name@okaxis or 9826012345@ybl)." });
    }
    const campaign = getCampaign();
    const member = ensureMember(req.authUser, campaign);
    const nowIso = new Date().toISOString();
    const isUpdate = Boolean(member.rewardUpiId && member.rewardUpiId !== upiId);
    if (isUpdate) {
      member.rewardUpiHistory.unshift({
        upiId: member.rewardUpiId,
        replacedAt: nowIso
      });
    }
    member.rewardUpiId = upiId;
    member.rewardUpiUpdatedAt = nowIso;
    member.updatedAt = nowIso;

    addCampaignAudit(
      req.authUser,
      isUpdate ? "UPI_UPDATED" : "UPI_SAVED",
      member.id,
      `${req.authUser.fullName} ${isUpdate ? "updated" : "saved"} payout UPI ID (${upiId})`,
      req.authUser.id
    );
    createNotification(
      req.authUser.id,
      isUpdate ? "Payout UPI ID Updated" : "Payout UPI ID Saved",
      `Future cashback payouts will use ${upiId}. Existing pending payout requests keep their original UPI snapshot.`,
      "/"
    );

    store.save({ collections: ["campaignMembers", "campaignAuditLogs", "notifications"] });
    emitCampaignUpdate(io, req.authUser.id);
    res.json({
      message: isUpdate ? "UPI ID updated successfully." : "UPI ID saved for future cashback redemptions!",
      ...buildCustomerCampaignView(req.authUser)
    });
  });

  app.post("/api/campaign/rewards/:rewardId/redeem-cash", requireAuth, (req, res) => {
    const campaign = getCampaign();
    const member = ensureMember(req.authUser, campaign);
    const { rewards, payouts } = getMemberCollections();
    const reward = rewards.find((r) => r.id === req.params.rewardId && r.userId === req.authUser.id);
    if (!reward) {
      return void res.status(404).json({ error: "Reward entry not found." });
    }
    const savedUpi = String(req.body?.upiId || member.rewardUpiId || "").trim().toLowerCase();
    if (!UPI_REGEX.test(savedUpi)) {
      return void res.status(400).json({ error: "Please save a valid UPI ID in My UPI Details before redeeming cash." });
    }
    if (!member.rewardUpiId) {
      member.rewardUpiId = savedUpi;
      member.rewardUpiUpdatedAt = new Date().toISOString();
    }
    const availablePaise = Math.max(0, Number(reward.cashAvailablePaise) || 0);
    if (availablePaise <= 0) {
      return void res.status(400).json({ error: "No redeemable cash balance left on this reward. Wallet Coins cannot be converted to cash." });
    }

    const nowIso = new Date().toISOString();
    reward.cashAvailablePaise = 0;
    reward.cashReservedPaise = (Number(reward.cashReservedPaise) || 0) + availablePaise;
    reward.cashStatus = "Pending";
    reward.status = "Redemption Requested";

    const payout = {
      id: `cpay_${crypto.randomUUID().slice(0, 10)}`,
      campaignId: campaign.id,
      rewardId: reward.id,
      tier: reward.tier,
      userId: req.authUser.id,
      userName: req.authUser.fullName || member.userName,
      userPhone: req.authUser.phone || member.userPhone,
      amountPaise: availablePaise,
      amountRupees: availablePaise / 100,
      upiIdSnapshot: member.rewardUpiId || savedUpi,
      status: "Pending",
      utrRef: "",
      failureReason: "",
      requestedAt: nowIso,
      updatedAt: nowIso,
      paidAt: null
    };
    payouts.unshift(payout);

    addCampaignAudit(
      req.authUser,
      "CASH_REDEMPTION_REQUESTED",
      payout.id,
      `${req.authUser.fullName} requested ₹${payout.amountRupees.toFixed(2)} to ${payout.upiIdSnapshot} (${reward.tier})`,
      req.authUser.id
    );
    createNotification(
      req.authUser.id,
      "Cash Redemption Requested",
      `₹${payout.amountRupees.toFixed(2)} payout request submitted to ${payout.upiIdSnapshot}. Status: Pending.`,
      "/"
    );

    store.save({ collections: CAMPAIGN_HOT_COLLECTIONS });
    emitCampaignUpdate(io, req.authUser.id);
    res.status(201).json({
      message: `Cash payout request for ₹${payout.amountRupees.toFixed(2)} submitted!`,
      payout,
      ...buildCustomerCampaignView(req.authUser)
    });
  });

  // --- ADMIN ROUTES (inside Admin → Coupons tab) ---
  app.get("/api/admin/campaign", requireAuth, requireAdmin, (req, res) => {
    res.json(buildAdminCampaignView());
  });

  app.patch("/api/admin/campaign", requireAuth, requireAdmin, (req, res) => {
    const campaign = getCampaign();
    const body = req.body || {};

    const cashPct = body.cashSplitPct !== undefined ? Number(body.cashSplitPct) : Number(campaign.cashSplitPct);
    const coinPct = body.coinSplitPct !== undefined ? Number(body.coinSplitPct) : Number(campaign.coinSplitPct);
    if (!Number.isFinite(cashPct) || !Number.isFinite(coinPct) || Math.round(cashPct + coinPct) !== 100 || cashPct < 0 || coinPct < 0) {
      return void res.status(400).json({ error: "Cash split % + Coin split % must equal exactly 100%." });
    }

    const t1Min = body.tier1MinCashback !== undefined ? Number(body.tier1MinCashback) : Number(campaign.tier1MinCashback);
    const t1Max = body.tier1MaxCashback !== undefined ? Number(body.tier1MaxCashback) : Number(campaign.tier1MaxCashback);
    if (t1Min < 0 || t1Max < t1Min) {
      return void res.status(400).json({ error: "Tier 1 max cashback must be greater than or equal to min cashback." });
    }
    const t2Min = body.tier2MinCashback !== undefined ? Number(body.tier2MinCashback) : Number(campaign.tier2MinCashback);
    const t2Max = body.tier2MaxCashback !== undefined ? Number(body.tier2MaxCashback) : Number(campaign.tier2MaxCashback);
    if (t2Min < 0 || t2Max < t2Min) {
      return void res.status(400).json({ error: "Tier 2 max cashback must be greater than or equal to min cashback." });
    }

    const allowedStatuses = ["Draft", "Scheduled", "Active", "Paused", "Completed"];
    if (body.status && !allowedStatuses.includes(body.status)) {
      return void res.status(400).json({ error: "Invalid campaign status." });
    }

    const prevSnapshot = {
      version: campaign.version || 1,
      status: campaign.status,
      mysteryBoxInterval: campaign.mysteryBoxInterval,
      mysteryBoxPrizeLabel: campaign.mysteryBoxPrizeLabel,
      coinsPerChai: campaign.coinsPerChai,
      highOrderThreshold: campaign.highOrderThreshold,
      highOrderFillCount: campaign.highOrderFillCount,
      tier1MinCashback: campaign.tier1MinCashback,
      tier1MaxCashback: campaign.tier1MaxCashback,
      tier2MinCashback: campaign.tier2MinCashback,
      tier2MaxCashback: campaign.tier2MaxCashback,
      cashSplitPct: campaign.cashSplitPct,
      coinSplitPct: campaign.coinSplitPct,
      tier1Deadline: campaign.tier1Deadline,
      tier2Deadline: campaign.tier2Deadline,
      savedAt: new Date().toISOString(),
      savedBy: req.authUser.fullName
    };
    if (!Array.isArray(campaign.versionHistory)) campaign.versionHistory = [];
    campaign.versionHistory.unshift(prevSnapshot);
    campaign.versionHistory = campaign.versionHistory.slice(0, 20);

    const fields = [
      "title",
      "subtitle",
      "status",
      "announcementDate",
      "startDate",
      "tier1Deadline",
      "tier2Deadline",
      "drawDate",
      "resultDate",
      "rewardExpiryDate",
      "mysteryBoxPrizeLabel",
      "termsText"
    ];
    for (const f of fields) {
      if (typeof body[f] === "string") {
        campaign[f] = body[f].trim();
      }
    }
    const boolFields = ["mysteryBoxEnabled", "countAllItems"];
    for (const bf of boolFields) {
      if (typeof body[bf] === "boolean") campaign[bf] = body[bf];
    }
    const numFields = [
      "mysteryBoxInterval",
      "targetChai",
      "coinsPerChai",
      "highOrderThreshold",
      "highOrderFillCount",
      "tier1Target",
      "tier1MinCashback",
      "tier1MaxCashback",
      "tier2Target",
      "tier2MinCashback",
      "tier2MaxCashback",
      "tier2MaxWinners",
      "tier2WinProbabilityPct",
      "tier2Budget",
      "cashSplitPct",
      "coinSplitPct",
      "coinConversionRate"
    ];
    for (const nf of numFields) {
      if (body[nf] !== undefined && Number.isFinite(Number(body[nf]))) {
        campaign[nf] = Number(body[nf]);
      }
    }
    campaign.mysteryBoxInterval = Math.max(1, Math.floor(campaign.mysteryBoxInterval || 5));
    campaign.targetChai = Math.max(campaign.mysteryBoxInterval, Math.floor(campaign.targetChai || 50));
    campaign.coinsPerChai = Math.max(1, Math.floor(campaign.coinsPerChai || 5));
    campaign.highOrderFillCount = Math.max(1, Math.floor(campaign.highOrderFillCount || 3));
    campaign.version = (campaign.version || 1) + 1;
    campaign.updatedAt = new Date().toISOString();
    campaign.updatedBy = req.authUser.fullName;

    addCampaignAudit(
      req.authUser,
      "CAMPAIGN_UPDATED",
      campaign.id,
      `v${campaign.version} · Status=${campaign.status} · Box=${campaign.mysteryBoxPrizeLabel} · Split=${campaign.cashSplitPct}/${campaign.coinSplitPct} · Boost=₹${campaign.highOrderThreshold}->${campaign.highOrderFillCount}`
    );
    recordAudit(req.authUser, "CHAI_CLUB_UPDATED", campaign.id, `Updated Chai Club 50 v${campaign.version}`);

    const { members } = getMemberCollections();
    const joined = members.filter((m) => m.campaignId === campaign.id && m.joined);
    if (body.notifyParticipants === true) {
      for (const m of joined) {
        createNotification(
          m.userId,
          `${campaign.title} Updated`,
          `Admin ne offer/rules update kiye hain (v${campaign.version}). Check Wallet → Rewards for latest details.`,
          "/"
        );
      }
    }

    store.save({ collections: [...CAMPAIGN_CONFIG_COLLECTIONS, "campaignAuditLogs", "auditLogs", "notifications"] });
    emitCampaignUpdate(io, null);
    res.json(buildAdminCampaignView());
  });

  app.post("/api/admin/campaign/run-tier2-draw", requireAuth, requireAdmin, (req, res) => {
    const result = runTier2RandomDraw(req.authUser, io, helpers);
    if (result.error) {
      return void res.status(400).json({ error: result.error });
    }
    res.json({ drawResult: result, ...buildAdminCampaignView() });
  });

  app.patch("/api/admin/campaign/payouts/:payoutId", requireAuth, requireAdmin, (req, res) => {
    const { payouts, rewards } = getMemberCollections();
    const payout = payouts.find((p) => p.id === req.params.payoutId);
    if (!payout) {
      return void res.status(404).json({ error: "Payout request not found." });
    }
    const nextStatus = String(req.body?.status || "").trim();
    const allowed = ["Pending", "Processing", "Paid", "Failed"];
    if (!allowed.includes(nextStatus)) {
      return void res.status(400).json({ error: "Status must be Pending, Processing, Paid, or Failed." });
    }
    const reward = rewards.find((r) => r.id === payout.rewardId);
    const nowIso = new Date().toISOString();
    const utrRef = String(req.body?.utrRef || "").trim();
    const failureReason = String(req.body?.failureReason || "").trim();

    if (payout.status === "Paid") {
      return void res.status(400).json({ error: "Paid payouts are final and cannot be changed." });
    }
    if (payout.status === "Failed" && nextStatus !== "Failed") {
      return void res.status(400).json({ error: "Failed payout already restored balance. Customer must re-request." });
    }

    payout.status = nextStatus;
    payout.updatedAt = nowIso;
    if (nextStatus === "Paid") {
      if (utrRef) payout.utrRef = utrRef;
      payout.paidAt = nowIso;
      if (reward) {
        reward.cashReservedPaise = Math.max(0, (reward.cashReservedPaise || 0) - payout.amountPaise);
        reward.cashPaidPaise = (reward.cashPaidPaise || 0) + payout.amountPaise;
        reward.cashStatus = "Paid";
        reward.status = "Paid";
      }
      createNotification(
        payout.userId,
        `Cashback Paid: ₹${payout.amountRupees.toFixed(2)}`,
        `Paid to ${payout.upiIdSnapshot}${utrRef ? ` (UTR: ${utrRef})` : ""}.`,
        "/"
      );
    } else if (nextStatus === "Failed") {
      payout.failureReason = failureReason || "UPI transfer failed — balance restored";
      if (reward) {
        reward.cashReservedPaise = Math.max(0, (reward.cashReservedPaise || 0) - payout.amountPaise);
        reward.cashAvailablePaise = (reward.cashAvailablePaise || 0) + payout.amountPaise;
        reward.cashStatus = "Available";
        reward.status = "Available";
      }
      createNotification(
        payout.userId,
        `Payout Failed — Balance Restored`,
        `₹${payout.amountRupees.toFixed(2)} payout to ${payout.upiIdSnapshot} failed (${payout.failureReason}). Amount restored to your Rewards tab.`,
        "/"
      );
    } else if (nextStatus === "Processing") {
      if (reward) {
        reward.cashStatus = "Processing";
        reward.status = "Processing";
      }
      createNotification(
        payout.userId,
        `Cashback Payout Processing`,
        `₹${payout.amountRupees.toFixed(2)} to ${payout.upiIdSnapshot} is now being processed.`,
        "/"
      );
    }

    addCampaignAudit(
      req.authUser,
      `PAYOUT_${nextStatus.toUpperCase()}`,
      payout.id,
      `₹${payout.amountRupees.toFixed(2)} → ${payout.upiIdSnapshot}${utrRef ? ` · UTR: ${utrRef}` : ""}${failureReason ? ` · Reason: ${failureReason}` : ""}`,
      payout.userId
    );
    recordAudit(req.authUser, "CHAI_CLUB_PAYOUT_UPDATED", payout.id, `Status=${nextStatus}`);

    store.save({ collections: CAMPAIGN_HOT_COLLECTIONS });
    emitCampaignUpdate(io, payout.userId);
    res.json({ payout, ...buildAdminCampaignView() });
  });
}

export {
  adjustOrderOnReversal,
  buildAdminCampaignView,
  buildCustomerCampaignView,
  registerChaiClubRoutes,
  syncOrderToChaiClub
};
