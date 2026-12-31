import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { connectMongo, isMongoConnected, onMongoReconnect } from "./config/db.js";
import {
  ActivityLogModel,
  AgreementModel,
  AuditLogModel,
  CampaignAuditLogModel,
  CampaignMemberModel,
  CampaignRewardModel,
  ChallengeModel,
  CommunityPostModel,
  CouponModel,
  DeliveryNoticeModel,
  DeliveryPartnerModel,
  DirectMessageModel,
  ExpenseEntryModel,
  HeroSlideModel,
  IdeaModel,
  IngredientModel,
  IppApplicationModel,
  IppAuditLogModel,
  IppCommissionModel,
  IppMarketingAssetModel,
  IppPayoutModel,
  IppReferralClickModel,
  MenuItemModel,
  MusicTrackModel,
  NotificationPreferenceModel,
  NotificationSubscriptionModel,
  OrderModel,
  ProjectModel,
  PromoBannerModel,
  RecipeMappingModel,
  ReferralRecordModel,
  RewardPayoutModel,
  SessionModel,
  SupplierModel,
  SupportTicketModel,
  SystemConfigModel,
  TapriStoryModel,
  UserModel,
  UserNotificationModel,
  VisitorEventModel
} from "./models/MernModels.js";

const ITN_MENU_VERSION = 1;
const FIRST20_COUPON_CODE = "FIRST20";
const FIRST20_ALIAS_CODES = ["FRIST20"];
const ITN_ALL_SLOTS = ["22:00 - 23:00", "23:00 - 00:00", "00:00 - 01:00", "01:00 - 02:00", "02:00 - 03:00", "03:00 - 04:00"];

function buildDefaultFirst20Promo() {
  return {
    enabled: true,
    maxUsers: 20,
    couponCode: FIRST20_COUPON_CODE,
    aliasCodes: [...FIRST20_ALIAS_CODES],
    minOrderSubtotal: 99,
    freeDelivery: true,
    claims: []
  };
}

function buildFirst20Coupon() {
  return {
    id: "cpn_first20",
    code: FIRST20_COUPON_CODE,
    title: "First 20 Launch: Free Delivery (Min ₹99)",
    type: "FREE_DELIVERY",
    value: 0,
    minSubtotal: 99,
    maxDiscount: 0,
    freeDelivery: true,
    isFirst20Promo: true,
    assignedOnly: true,
    applicableSkus: [],
    termsAndConditions: "Exclusive for our first 20 registered customers. Free delivery on orders ₹99 or above (below ₹99 not allowed). Strictly 1 coupon per email & mobile number.",
    oneTimePerUser: true,
    usedByUserIds: [],
    usedByPhones: [],
    usedByEmails: [],
    active: true,
    expiresAt: "2028-12-31"
  };
}

function buildItnMenuItems() {
  return [
    // --- CHAI & BEVERAGES ---
    {
      id: "item_itn_chai",
      sku: "ITN-CHAI-01",
      name: "1 Cup Chai",
      category: "Chai & Beverages",
      portionSize: "1 Cup",
      description: "Classic kadak Indori tea brewed fresh through the night with rich milk and aromatic CTC leaves.",
      price: 25,
      foodCost: 8,
      prepTimeMins: 5,
      isVeg: true,
      isAvailable: true,
      isBestSeller: true,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 200,
      visualKey: "kulhad-chai",
      imageUrl: "/assets/aistudio/TEA_NORMAL_04e49037.jpg",
      variants: [
        { name: "Regular Sugar", priceDelta: 0 },
        { name: "Less Sugar", priceDelta: 0 },
        { name: "No Sugar", priceDelta: 0 }
      ],
      addons: [{ name: "Extra Sugar (2g)", price: 10 }]
    },
    {
      id: "item_itn_adrak_chai",
      sku: "ITN-CHAI-02",
      name: "1 Cup Adrak Chai",
      category: "Chai & Beverages",
      portionSize: "1 Cup",
      description: "Slow-simmered adrak chai infused with freshly crushed ginger, spices, and strong Assam CTC.",
      price: 30,
      foodCost: 10,
      prepTimeMins: 6,
      isVeg: true,
      isAvailable: true,
      isBestSeller: true,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 180,
      visualKey: "kulhad-chai",
      imageUrl: "/assets/aistudio/ADRAK_TEA_641963bd.jpg",
      variants: [
        { name: "Regular Sugar", priceDelta: 0 },
        { name: "Less Sugar", priceDelta: 0 },
        { name: "Kadak Strong", priceDelta: 0 }
      ],
      addons: [{ name: "Extra Sugar (2g)", price: 10 }]
    },
    {
      id: "item_itn_elaichi_chai",
      sku: "ITN-CHAI-03",
      name: "1 Cup Elaichi Chai",
      category: "Chai & Beverages",
      portionSize: "1 Cup",
      description: "Fragrant green cardamom chai brewed silky and piping hot for cozy late-night cravings.",
      price: 35,
      foodCost: 12,
      prepTimeMins: 6,
      isVeg: true,
      isAvailable: true,
      isBestSeller: true,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 150,
      visualKey: "kulhad-chai",
      imageUrl: "/assets/aistudio/EALACHI_TEA_dd4b6311.jpg",
      variants: [
        { name: "Regular Sugar", priceDelta: 0 },
        { name: "Less Sugar", priceDelta: 0 }
      ],
      addons: [{ name: "Extra Sugar (2g)", price: 10 }]
    },
    {
      id: "item_itn_garam_dudh",
      sku: "ITN-CHAI-04",
      name: "1 Cup Garam Dudh",
      category: "Chai & Beverages",
      portionSize: "1 Cup",
      description: "Warm, comforting full-cream boiled milk served steaming hot.",
      price: 20,
      foodCost: 9,
      prepTimeMins: 4,
      isVeg: true,
      isAvailable: true,
      isBestSeller: false,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 120,
      visualKey: "kulhad-chai",
      imageUrl: "/assets/aistudio/HOT_MILK_8e759f51.jpg",
      variants: [
        { name: "Plain Hot Milk", priceDelta: 0 },
        { name: "Mildly Sweet", priceDelta: 0 }
      ],
      addons: [{ name: "Extra Sugar (2g)", price: 10 }]
    },
    {
      id: "item_itn_coffee",
      sku: "ITN-CHAI-05",
      name: "1 Coffee",
      category: "Chai & Beverages",
      portionSize: "1 Cup",
      description: "Rich hot coffee brewed fresh to keep your late-night study or work session going.",
      price: 30,
      foodCost: 10,
      prepTimeMins: 5,
      isVeg: true,
      isAvailable: true,
      isBestSeller: false,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 140,
      visualKey: "cold-coffee",
      imageUrl: "/assets/aistudio/HOT_COFFEE_8e396ab3.jpg",
      variants: [
        { name: "Black Coffee", priceDelta: 0 },
        { name: "Regular Hot", priceDelta: 0 }
      ],
      addons: [{ name: "Extra Sugar (2g)", price: 10 }]
    },
    {
      id: "item_itn_extra_sugar",
      sku: "ITN-CHAI-06",
      name: "Extra Sugar (2g)",
      category: "Chai & Beverages",
      portionSize: "2g Sachet",
      description: "Additional 2g sugar sachet for your chai, coffee, or hot milk.",
      price: 10,
      foodCost: 2,
      prepTimeMins: 2,
      isVeg: true,
      isAvailable: true,
      isBestSeller: false,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 500,
      visualKey: "kulhad-chai",
      imageUrl: "/assets/aistudio/TEA_NORMAL_04e49037.jpg",
      variants: [{ name: "2g Sugar Sachet", priceDelta: 0 }],
      addons: []
    },
    {
      id: "item_itn_boil_water",
      sku: "ITN-BEV-01",
      name: "Boil Water (Per Bottle)",
      category: "Chai & Beverages",
      portionSize: "Per Bottle",
      description: "Freshly boiled warm drinking water sealed safely per bottle.",
      price: 20,
      foodCost: 6,
      prepTimeMins: 4,
      isVeg: true,
      isAvailable: true,
      isBestSeller: false,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 120,
      visualKey: "cold-coffee",
      imageUrl: "/assets/aistudio/BOIL_WATER_f38b44a3.jpg",
      variants: [{ name: "1 Bottle", priceDelta: 0 }],
      addons: []
    },
    {
      id: "item_itn_water_bottle",
      sku: "ITN-BEV-02",
      name: "Water Bottle",
      category: "Chai & Beverages",
      portionSize: "1 Bottle",
      description: "Chilled sealed packaged drinking water bottle.",
      price: 15,
      foodCost: 7,
      prepTimeMins: 2,
      isVeg: true,
      isAvailable: true,
      isBestSeller: false,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 240,
      visualKey: "cold-coffee",
      imageUrl: "/assets/aistudio/PACKED_WATER_391e23f5.jpg",
      variants: [{ name: "Normal / Sealed", priceDelta: 0 }],
      addons: []
    },

    // --- SANDWICHES ---
    {
      id: "item_itn_sandwich_normal",
      sku: "ITN-SND-01",
      name: "Normal Sandwich",
      category: "Sandwiches",
      portionSize: "1 Plate",
      description: "Crispy golden toasted veg sandwich layered with cucumber, tomato, spiced aloo, and green mint chutney.",
      price: 70,
      foodCost: 24,
      prepTimeMins: 8,
      isVeg: true,
      isAvailable: true,
      isBestSeller: false,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 90,
      visualKey: "bun-maska",
      imageUrl: "/assets/aistudio/SANDWICH_5b7cec54.jpg",
      variants: [
        { name: "Classic Grilled", priceDelta: 0 },
        { name: "Extra Spicy Chutney", priceDelta: 0 }
      ],
      addons: []
    },
    {
      id: "item_itn_sandwich_cheese",
      sku: "ITN-SND-02",
      name: "Sandwich with Full Cheese",
      category: "Sandwiches",
      portionSize: "1 Plate",
      description: "Loaded cheese-pull grilled sandwich stuffed with melted cheese, peppers, herbs, and seasoning.",
      price: 90,
      foodCost: 34,
      prepTimeMins: 9,
      isVeg: true,
      isAvailable: true,
      isBestSeller: true,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 80,
      visualKey: "bun-maska",
      imageUrl: "/assets/aistudio/FULL_CHEESE_SANDWICH_0e4b2c4b.jpg",
      variants: [
        { name: "Regular Full Cheese", priceDelta: 0 },
        { name: "Chilli Oregano Dust", priceDelta: 0 }
      ],
      addons: []
    },
    {
      id: "item_itn_sandwich_special",
      sku: "ITN-SND-03",
      name: "ITN Special Sandwich",
      category: "Sandwiches",
      portionSize: "Double Decker",
      description: "Indori Tea Night signature stacked grilled sandwich packed with veggies, rich cheese melt, and house spices.",
      price: 120,
      foodCost: 44,
      prepTimeMins: 10,
      isVeg: true,
      isAvailable: true,
      isBestSeller: true,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 65,
      visualKey: "bun-maska",
      imageUrl: "/assets/aistudio/ITN_SANDWICH_8aa3542a.jpg",
      variants: [
        { name: "Signature ITN Style", priceDelta: 0 },
        { name: "Extra Crispy Toast", priceDelta: 0 }
      ],
      addons: []
    },

    // --- SNACKS & BISCUITS ---
    {
      id: "item_itn_dark_fantasy_choco",
      sku: "ITN-SNK-01",
      name: "Sunfeast Dark Fantasy (Chocolate)",
      category: "Snacks & Biscuits",
      portionSize: "1 Pack",
      description: "Crispy golden cookie shell filled with smooth molten dark chocolate crème.",
      price: 30,
      foodCost: 18,
      prepTimeMins: 2,
      isVeg: true,
      isAvailable: true,
      isBestSeller: false,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 140,
      visualKey: "bun-maska",
      imageUrl: "/assets/aistudio/DARK_FANTASY_CHOCOLATE_f29a543e.jpg",
      variants: [{ name: "Chocolate Choco Fills", priceDelta: 0 }],
      addons: []
    },
    {
      id: "item_itn_dark_fantasy_white",
      sku: "ITN-SNK-02",
      name: "Dark Fantasy White Cream",
      category: "Snacks & Biscuits",
      portionSize: "1 Pack",
      description: "Dark cocoa sandwich biscuits layered with luscious vanilla white crème.",
      price: 30,
      foodCost: 18,
      prepTimeMins: 2,
      isVeg: true,
      isAvailable: true,
      isBestSeller: false,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 140,
      visualKey: "bun-maska",
      imageUrl: "/assets/aistudio/DARK_WHITE_BISCUIT_32f69967.jpg",
      variants: [{ name: "Vanilla White Cream", priceDelta: 0 }],
      addons: []
    },
    {
      id: "item_itn_bourbon",
      sku: "ITN-SNK-03",
      name: "Bourbon",
      category: "Snacks & Biscuits",
      portionSize: "1 Pack",
      description: "Classic crunchy chocolate-cream Bourbon biscuit pack — the timeless chai dip partner.",
      price: 30,
      foodCost: 16,
      prepTimeMins: 2,
      isVeg: true,
      isAvailable: true,
      isBestSeller: false,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 160,
      visualKey: "bun-maska",
      imageUrl: "/assets/aistudio/BOURBAN_BISCUIT_30d6a6d4.jpg",
      variants: [{ name: "Classic Bourbon", priceDelta: 0 }],
      addons: []
    },
    {
      id: "item_itn_peri_peri_normal",
      sku: "ITN-SNK-04",
      name: "Peri-Peri (Normal)",
      category: "Snacks & Biscuits",
      portionSize: "1 Serving",
      description: "Golden crispy fries tossed lightly in tangy peri-peri seasoning with dips.",
      price: 60,
      foodCost: 22,
      prepTimeMins: 8,
      isVeg: true,
      isAvailable: true,
      isBestSeller: false,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 95,
      visualKey: "samosa-duo",
      imageUrl: "/assets/aistudio/PERI_PERI_d4a3c5c5.jpg",
      variants: [{ name: "Mild Peri-Peri", priceDelta: 0 }],
      addons: []
    },
    {
      id: "item_itn_peri_peri_spicy",
      sku: "ITN-SNK-05",
      name: "Peri-Peri (Spicy)",
      category: "Snacks & Biscuits",
      portionSize: "1 Serving",
      description: "Fiery crispy fries generously dusted in bold spicy red peri-peri masala with dipping sauce.",
      price: 80,
      foodCost: 28,
      prepTimeMins: 8,
      isVeg: true,
      isAvailable: true,
      isBestSeller: true,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 90,
      visualKey: "samosa-duo",
      imageUrl: "/assets/aistudio/PERI_PERI_SPICY_592f1745.jpg",
      variants: [
        { name: "Spicy Peri-Peri", priceDelta: 0 },
        { name: "Extra Fiery", priceDelta: 0 }
      ],
      addons: []
    },

    // --- COMBO PACKS ---
    {
      id: "item_itn_combo_chai_biscuit",
      sku: "ITN-CMB-01",
      name: "Night Chai & Biscuit Combo",
      category: "Combo Packs",
      portionSize: "1 Cup Chai + Bourbon",
      description: "Classic late-night duo: 1 Cup Chai paired with a pack of crispy Bourbon biscuits.",
      price: 50,
      foodCost: 22,
      prepTimeMins: 5,
      isVeg: true,
      isAvailable: true,
      isBestSeller: false,
      isCombo: true,
      originalPrice: 55,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 120,
      visualKey: "charcha-combo",
      imageUrl: "/assets/aistudio/TEA_WITH_BISCUIT_975eb1f3.jpg",
      variants: [{ name: "1 Cup Chai + Bourbon", priceDelta: 0 }],
      addons: [{ name: "Extra Sugar (2g)", price: 10 }]
    },
    {
      id: "item_itn_combo_adrak_sandwich",
      sku: "ITN-CMB-02",
      name: "Adrak Chai & Sandwich Combo",
      category: "Combo Packs",
      portionSize: "1 Cup Adrak Chai + Normal Sandwich",
      description: "Power midnight combo: 1 Cup Adrak Chai paired with our crispy Normal Sandwich.",
      price: 90,
      foodCost: 34,
      prepTimeMins: 8,
      isVeg: true,
      isAvailable: true,
      isBestSeller: true,
      isCombo: true,
      originalPrice: 100,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 90,
      visualKey: "charcha-combo",
      imageUrl: "/assets/aistudio/ADRAK_AND_SANDWICH_582fdfd4.jpg",
      variants: [{ name: "1 Cup Adrak Chai + Normal Sandwich", priceDelta: 0 }],
      addons: [{ name: "Extra Sugar (2g)", price: 10 }]
    },
    {
      id: "item_itn_combo_special_feast",
      sku: "ITN-CMB-03",
      name: "ITN Special Night Feast",
      category: "Combo Packs",
      portionSize: "1 Cup Elaichi Chai + ITN Special Sandwich",
      description: "Our signature night feast: 1 Cup Elaichi Chai paired with the loaded ITN Special Sandwich.",
      price: 145,
      foodCost: 54,
      prepTimeMins: 10,
      isVeg: true,
      isAvailable: true,
      isBestSeller: true,
      isCombo: true,
      originalPrice: 155,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 70,
      visualKey: "charcha-combo",
      imageUrl: "/assets/aistudio/ITN_SPECIAL_FEAST_1fe2a6bf.jpg",
      variants: [{ name: "1 Cup Elaichi Chai + ITN Special Sandwich", priceDelta: 0 }],
      addons: [{ name: "Extra Sugar (2g)", price: 10 }]
    },
    {
      id: "item_itn_combo_spicy_munch",
      sku: "ITN-CMB-04",
      name: "Spicy Night Munch Combo",
      category: "Combo Packs",
      portionSize: "1 Cup Chai + Peri-Peri Spicy",
      description: "Crispy crunch meets hot chai: 1 Cup Chai paired with spicy Peri-Peri fries.",
      price: 95,
      foodCost: 35,
      prepTimeMins: 8,
      isVeg: true,
      isAvailable: true,
      isBestSeller: false,
      isCombo: true,
      originalPrice: 105,
      slotTags: [...ITN_ALL_SLOTS],
      stockQty: 85,
      visualKey: "charcha-combo",
      imageUrl: "/assets/aistudio/SPEICAL_TEA_NIGHT_444931e3.jpg",
      variants: [{ name: "1 Cup Chai + Peri-Peri Spicy", priceDelta: 0 }],
      addons: [{ name: "Extra Sugar (2g)", price: 10 }]
    }
  ];
}
function buildDefaultChaiClubCampaign() {
  const now = new Date();
  const plusDays = (days) => new Date(now.getTime() + days * 864e5).toISOString();
  return {
    id: "chai_club_50_v1",
    title: "Chai Club 50 & Mystery Box",
    subtitle: "Order 50 qualifying chai to unlock guaranteed cashback, lucky draw & mystery boxes every 5 chai!",
    status: "Active",
    announcementDate: plusDays(-2),
    startDate: plusDays(-1),
    tier1Deadline: plusDays(30),
    tier2Deadline: plusDays(60),
    drawDate: plusDays(62),
    resultDate: plusDays(64),
    rewardExpiryDate: plusDays(90),
    mysteryBoxEnabled: true,
    mysteryBoxInterval: 5,
    targetChai: 50,
    mysteryBoxPrizeLabel: "1 Cup Free Chai",
    coinsPerChai: 5,
    highOrderThreshold: 250,
    highOrderFillCount: 3,
    countAllItems: false,
    tier1Target: 25,
    tier1MinCashback: 150,
    tier1MaxCashback: 500,
    tier2Target: 50,
    tier2MinCashback: 200,
    tier2MaxCashback: 1000,
    tier2MaxWinners: 10,
    tier2WinProbabilityPct: 25,
    tier2Budget: 10000,
    tier2BudgetUsed: 0,
    tier2DrawRunAt: null,
    tier2DrawCompleted: false,
    cashSplitPct: 70,
    coinSplitPct: 30,
    coinConversionRate: 1,
    termsText: "1. Only Delivered qualifying orders count toward the 50-chai goal (Cancelled/Rejected/Refunded orders are excluded). 2. Orders worth ₹250 or more boost your current Mystery Box bar by 3 chai slots. 3. Every 5 chai unlocks a Mystery Box that can be claimed and converted into Wallet Coins (5 coins per chai). 4. Tier 1 (25 chai before Tier 1 deadline) unlocks a guaranteed random cashback split 70% Cash / 30% Wallet Coins automatically via server randomization. 5. Tier 2 (50 total chai before Tier 2 deadline) enters the random lucky draw — not guaranteed. 6. Wallet Coins can be used for orders only and can never be converted to cash or UPI payout. 7. Payouts snapshot your saved UPI ID at the time of request.",
    version: 1,
    versionHistory: [],
    updatedAt: now.toISOString(),
    updatedBy: "System"
  };
}
const FESTIVAL_PRESETS = {
  default: {
    presetKey: "default",
    name: "Obsidian Black & Premium Gold",
    taglineBanner: "Hot Kulhad Chai & Late-Night Snacks across Indore (10 PM \u2013 4 AM)",
    greetingText: "Sirf Charcha Nahi, Ab Kuch Karna Hai!",
    accentTone: "gold",
    surfaceMode: "night-tapri",
    buttonVariant: "royal-bevel",
    motifLabel: "Obsidian Black \xB7 Champagne Gold"
  },
  christmas: {
    presetKey: "christmas",
    name: "Christmas Winter Wonderland",
    taglineBanner: "Merry Christmas! Warm Cinnamon Chai, Plum Cake & Midnight Snow Vibes",
    greetingText: "Celebrate Christmas Night with Hot Kulhad Chai & Fresh Ideas",
    accentTone: "christmas",
    surfaceMode: "night-tapri",
    buttonVariant: "frost-glass",
    motifLabel: "Pine Green \xB7 Holly Crimson \xB7 Snow Gold"
  },
  newyear2027: {
    presetKey: "newyear2027",
    name: "Happy New Year 2027 Gala",
    taglineBanner: "Welcome 2027! Midnight Champagne Gold, Starlight Vibes & Hot Kulhad Chai",
    greetingText: "Cheers to New Year 2027 \u2014 Fresh Goals, Bold Sips & Late-Night Hustle",
    accentTone: "newyear2027",
    surfaceMode: "night-tapri",
    buttonVariant: "royal-bevel",
    motifLabel: "Midnight Navy \xB7 Champagne Gold \xB7 Starlight Mint"
  },
  diwali: {
    presetKey: "diwali",
    name: "Diwali Royal Gold & Diyas",
    taglineBanner: "Shubh Deepavali! Complimentary Elaichi Upgrade on Festive Flasks",
    greetingText: "Light Up Ideas & Late-Night Conversations This Diwali",
    accentTone: "saffron",
    surfaceMode: "night-tapri",
    buttonVariant: "royal-bevel",
    motifLabel: "Diya Gold \xB7 Saffron Ember"
  },
  holi: {
    presetKey: "holi",
    name: "Holi Gulal 3D Splash",
    taglineBanner: "Bura Na Mano, Chai Piyo! Special Thandai & Bun Maska Combos Live",
    greetingText: "Colors of Collaboration \u2014 Share Ideas & Celebrate Together",
    accentTone: "magenta",
    surfaceMode: "warm-paper",
    buttonVariant: "festive-pill",
    motifLabel: "Magenta \xB7 Marigold \xB7 Turquoise"
  },
  monsoon: {
    presetKey: "monsoon",
    name: "Malwa Monsoon Cozy",
    taglineBanner: "Barish + Adrak Kulhad Chai + Garma-Garam Indori Poha",
    greetingText: "Rain Outside, Warm Tapri Ideas Inside",
    accentTone: "teal",
    surfaceMode: "night-tapri",
    buttonVariant: "frost-glass",
    motifLabel: "Monsoon Teal \xB7 Warm Brass"
  },
  winter: {
    presetKey: "winter",
    name: "Winter Kulhad Warmth",
    taglineBanner: "Midnight Fog Special: Ginger-Cardamom Chai & Roasted Bun Maska",
    greetingText: "Stay Warm While Building Your Next Big Venture",
    accentTone: "crimson",
    surfaceMode: "warm-paper",
    buttonVariant: "tapri-3d",
    motifLabel: "Ember Crimson \xB7 Roasted Walnut"
  },
  republic: {
    presetKey: "republic",
    name: "Tricolor Pride Edition",
    taglineBanner: "Celebrating Indian Builders, Creators & Late-Night Hustlers",
    greetingText: "Built in Indore, Collaborating Across India",
    accentTone: "emerald",
    surfaceMode: "warm-paper",
    buttonVariant: "royal-bevel",
    motifLabel: "Saffron \xB7 Emerald \xB7 Navy"
  }
};
const PROFESSIONAL_FIELDS = [
  "Education and Teaching",
  "Business and Entrepreneurship",
  "Marketing and Advertising",
  "Technology and Software Development",
  "Artificial Intelligence and Machine Learning",
  "Research and Innovation",
  "Creative Arts and Design",
  "Content Creation",
  "Healthcare Innovation",
  "Finance and Accounting",
  "Agriculture",
  "Social Impact",
  "Event Management",
  "Architecture",
  "Engineering",
  "Science",
  "Media and Entertainment",
  "Sports",
  "Environmental Projects",
  "Other Professional Fields"
];
const AGREEMENT_TEMPLATE_SECTIONS = [
  { key: "project_purpose", title: "1. Project Purpose & Scope", defaultText: "Defines the core deliverable, target milestone, and non-commercial/commercial intent agreed by all team members." },
  { key: "project_ownership", title: "2. Project Ownership Structure", defaultText: "Ownership is shared transparently according to signed split declarations below; no unilateral 100% auto-claim applies." },
  { key: "background_ip", title: "3. Background IP Protection", defaultText: "Pre-existing code, curriculum, datasets, or brand assets brought by a contributor remain strictly owned by that contributor." },
  { key: "new_work_ip", title: "4. New Work & Joint IP Ownership", defaultText: "All new deliverables created during execution belong jointly to the project entity or designated license holders as specified." },
  { key: "revenue_profit_share", title: "5. Revenue & Profit Sharing", defaultText: "Net revenue after documented expenses is distributed strictly according to the individually approved percentage table." },
  { key: "role_deliverables", title: "6. Roles, Departments & Deliverables", defaultText: "Each department lead commits to clearly listed tasks, deadlines, and acceptance criteria inside the Project Control Room." },
  { key: "time_commitment", title: "7. Time & Effort Commitment", defaultText: "Contributors state realistic weekly hours; missed milestones require advance notice to the team." },
  { key: "voting_decision_rights", title: "8. Voting & Decision Rights", defaultText: "Major product pivots, licensing, and budget spends require majority weighted approval from active signed contributors." },
  { key: "expense_reimbursement", title: "9. Expense Approval & Reimbursement", defaultText: "Only pre-approved out-of-pocket expenses with receipts are reimbursed before profit distribution." },
  { key: "confidentiality", title: "10. Confidentiality & Trade Secrets", defaultText: "Unpublished prototypes, customer lists, and partner terms remain confidential during active execution." },
  { key: "attribution_footprint", title: "11. Public Attribution & My Footprint", defaultText: "Every verified contributor earns permanent attribution on the completed project record and My Footprint portfolio." },
  { key: "onboarding_new_members", title: "12. Onboarding New Contributors", defaultText: "Adding new members or reallocating shares triggers a new Agreement version requiring explicit approval." },
  { key: "exit_removal", title: "13. Voluntary Exit & Inactivity Terms", defaultText: "Exiting members retain credit and pro-rata rights only for verified completed deliverables." },
  { key: "non_compete_fairness", title: "14. Fair Collaboration & Non-Solicitation", defaultText: "Members agree not to clone active private team deliverables independently during execution." },
  { key: "quality_review", title: "15. Deliverable Quality & Review", defaultText: "Milestones are marked complete only after peer verification in the Control Room." },
  { key: "license_open_source", title: "16. Licensing & Commercialization", defaultText: "Commercial licensing or open-source release requires written consensus under versioned agreement." },
  { key: "dispute_resolution", title: "17. Dispute Resolution & Mediation", defaultText: "Disagreements are resolved first via internal team mediation, then documented ITN arbitration review." },
  { key: "governing_signatures", title: "18. Digital Acceptance & Governing Audit Trail", defaultText: "Agreement becomes binding only once every listed collaborator explicitly clicks Approve on the current version." }
];
const ADMIN_ROLES = [
  "super_admin",
  "admin",
  "owner",
  "manager",
  "order_manager",
  "kitchen_manager",
  "chef",
  "finance_manager",
  "accountant",
  "support_staff",
  "support_agent",
  "delivery_manager",
  "delivery_staff"
];
function isAdminRole(role) {
  return Boolean(role && ADMIN_ROLES.includes(role));
}
function hashPassword(password, existingSalt) {
  const salt = existingSalt || crypto.randomBytes(16).toString("hex");
  const passwordHash = crypto.scryptSync(password, salt, 64).toString("hex");
  return { passwordHash, salt };
}
function verifyPassword(password, storedHash, salt) {
  const derived = crypto.scryptSync(password, salt, 64);
  const storedBuf = Buffer.from(storedHash, "hex");
  if (derived.length !== storedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(derived, storedBuf);
}
function sanitizeUser(user) {
  const {
    passwordHash: _ph,
    salt: _s,
    whatsappVerifyCode: _wc,
    emailOtpHash: _eoh,
    emailOtpSalt: _eos,
    emailOtpExpiresAt: _eoe,
    emailOtpAttempts: _eoa,
    emailOtpLastSentAt: _eol,
    ...publicUser
  } = user;
  return publicUser;
}
function computeLuhnCheckDigit(partial15) {
  let sum = 0;
  for (let i = 0; i < partial15.length; i += 1) {
    let digit = Number(partial15[partial15.length - 1 - i]);
    if (i % 2 === 0) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
  }
  return String((10 - (sum % 10)) % 10);
}
function generateUniqueLoyaltyCardNumber(existingNumbersSet, seedInput = "") {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const entropy = `${seedInput}|${attempt}|${crypto.randomBytes(6).toString("hex")}`;
    const digest = crypto.createHash("sha256").update(entropy).digest("hex");
    let body9 = "";
    for (let i = 0; body9.length < 9 && i < digest.length; i += 2) {
      const byteVal = parseInt(digest.slice(i, i + 2), 16);
      body9 += String(byteVal % 10);
    }
    const partial15 = `524189${body9.slice(0, 9)}`;
    const full16 = `${partial15}${computeLuhnCheckDigit(partial15)}`;
    const formatted = `${full16.slice(0, 4)} ${full16.slice(4, 8)} ${full16.slice(8, 12)} ${full16.slice(12, 16)}`;
    if (!existingNumbersSet.has(formatted)) {
      existingNumbersSet.add(formatted);
      return formatted;
    }
  }
  const rand10 = String(Math.floor(1e9 + Math.random() * 8999999999));
  const fallback = `5241 ${rand10.slice(0, 4)} ${rand10.slice(4, 8)} 89${rand10.slice(8, 10)}`;
  existingNumbersSet.add(fallback);
  return fallback;
}
function deriveCardExpiry(createdAt) {
  const dt = createdAt ? new Date(createdAt) : /* @__PURE__ */ new Date();
  const safeDate = Number.isNaN(dt.getTime()) ? /* @__PURE__ */ new Date() : dt;
  const mm = String(safeDate.getUTCMonth() + 1).padStart(2, "0");
  const yy = String((safeDate.getUTCFullYear() + 5) % 100).padStart(2, "0");
  return `${mm}/${yy}`;
}
const DEFAULT_SOCIAL_LINKS = [
  { id: "soc_ig", platform: "instagram", label: "Instagram", url: "https://instagram.com/chaipecharcha.in" },
  { id: "soc_wa", platform: "whatsapp", label: "WhatsApp", url: "https://wa.me/919826000001" },
  { id: "soc_yt", platform: "youtube", label: "YouTube", url: "https://youtube.com/@chaipecharcha" }
];
const DATA_DIR = path.resolve(process.cwd(), "backend/data");
const DB_FILE = path.join(DATA_DIR, "db.json");
function minutesAgoIso(mins) {
  return new Date(Date.now() - mins * 60 * 1e3).toISOString();
}
function createInitialSeed() {
  const demoPassword = process.env.DEMO_SEED_PASSWORD || "Chai@2026";
  const adminCreds = hashPassword(process.env.ADMIN_SEED_PASSWORD || "ItnAdmin@2026");
  const rahulCreds = hashPassword(demoPassword);
  const ananyaCreds = hashPassword(demoPassword);
  const vikramCreds = hashPassword(demoPassword);
  const chefCreds = hashPassword(demoPassword);
  const agentCreds = hashPassword(demoPassword);
  const users = [
    {
      id: "usr_admin_1",
      fullName: "Aarav Joshi",
      username: "admin",
      email: "admin@chuskify.live",
      contactEmail: "ops@chuskify.live",
      phone: "9826000001",
      role: "admin",
      country: "India",
      preferredLanguage: "Hindi / English",
      location: "Vijay Nagar, Indore",
      bio: "Operations Lead at Chuskify. Overseeing kitchen dispatch, partner fleet, and community governance.",
      education: "MBA Operations, Devi Ahilya Vishwavidyalaya",
      professionalBackground: "Hospitality & Supply Chain Ops",
      skills: ["Operations", "Supply Chain", "Finance", "Community Governance"],
      interests: ["Late-Night Food Tech", "Youth Entrepreneurship"],
      experience: "6 years managing cloud kitchens in Indore",
      portfolioLinks: ["https://chaipecharcha.in"],
      socialLinks: { linkedin: "aarav-itn" },
      languages: ["Hindi", "English"],
      followingIds: ["usr_rahul_1", "usr_ananya_1"],
      connectedIds: ["usr_rahul_1", "usr_vikram_1"],
      blockedIds: [],
      referralCode: "ITNADMIN",
      freeChaiCredits: 2,
      walletDiscount: 0,
      walletCoins: 120,
      walletUpiId: "admin.wallet@chuskify.live",
      walletHistory: [
        { id: "wl_0", amount: 120, reason: "ITN Ops Opening Bonus", at: minutesAgoIso(2e4) }
      ],
      phoneVerified: true,
      penaltyPoints: 0,
      codCancelCount: 0,
      codBlocked: false,
      prepaidOrdersSinceCodBlock: 0,
      isBlocked: false,
      isRestricted: false,
      seenStoryIds: [],
      createdAt: minutesAgoIso(4e4),
      ...adminCreds
    },
    {
      id: "usr_chef_1",
      fullName: "Mahesh Kaka",
      username: "maheshchef",
      email: "maheshchef@chuskify.live",
      phone: "9826000002",
      role: "kitchen_manager",
      country: "India",
      preferredLanguage: "Hindi",
      location: "Bhawarkuan, Indore",
      bio: "Master Chaiwala & KDS Kitchen Lead crafting signature kulhad ginger cardamom chai since 2019.",
      education: "Culinary Craft & Hygiene Certification",
      professionalBackground: "Beverage & Tapri Kitchen Operations",
      skills: ["KDS Ops", "Recipe Standardization", "Inventory Control"],
      interests: ["Spices", "Tea Blending"],
      experience: "8 years",
      portfolioLinks: [],
      socialLinks: {},
      languages: ["Hindi"],
      followingIds: [],
      connectedIds: [],
      blockedIds: [],
      referralCode: "KAKACHAI",
      freeChaiCredits: 0,
      walletDiscount: 0,
      walletCoins: 40,
      walletUpiId: "maheshchef.wallet@chuskify.live",
      walletHistory: [],
      createdAt: minutesAgoIso(35e3),
      ...chefCreds
    },
    {
      id: "usr_agent_1",
      fullName: "Priya Tiwari",
      username: "priya.agent",
      email: "priya.agent@chuskify.live",
      phone: "9826000009",
      role: "support_agent",
      country: "India",
      preferredLanguage: "Hindi / English",
      location: "Vijay Nagar, Indore",
      bio: "Senior Customer Support Agent handling live night orders and customer care tickets.",
      education: "B.Com Honours",
      professionalBackground: "Customer Experience",
      skills: ["Live Support", "Order Resolution"],
      interests: ["Hospitality"],
      experience: "3 years",
      portfolioLinks: [],
      socialLinks: {},
      languages: ["Hindi", "English"],
      followingIds: [],
      connectedIds: [],
      blockedIds: [],
      referralCode: "PRIYASUP",
      freeChaiCredits: 0,
      walletDiscount: 0,
      walletCoins: 20,
      walletUpiId: "priya.agent.wallet@chuskify.live",
      walletHistory: [],
      createdAt: minutesAgoIso(15e3),
      ...agentCreds
    },
    {
      id: "usr_rahul_1",
      fullName: "Rahul Sharma",
      username: "rahul",
      email: "rahul@chaipecharcha.in",
      phone: "9826011223",
      role: "customer",
      country: "India",
      preferredLanguage: "Hindi / English",
      location: "Bhawarkuan, Indore",
      bio: "Educator & EdTech founder building vernacular competitive exam prep modules over midnight kulhad chai.",
      education: "M.Sc. Physics, Holkar Science College",
      professionalBackground: "Education and Teaching",
      skills: ["Curriculum Design", "Hindi Pedagogy", "Public Speaking", "Mentoring"],
      interests: ["Education and Teaching", "Social Impact", "Rural Literacy"],
      experience: "4 years teaching STEM in Indore",
      portfolioLinks: ["https://rahulnotes.in"],
      socialLinks: { github: "rahul-indore" },
      languages: ["Hindi", "English"],
      followingIds: ["usr_ananya_1", "usr_vikram_1"],
      connectedIds: ["usr_ananya_1"],
      blockedIds: [],
      referralCode: "RAHUL40",
      freeChaiCredits: 1,
      walletDiscount: 40,
      walletCoins: 65,
      walletUpiId: "rahul.wallet@chuskify.live",
      walletHistory: [
        { id: "wl_1", amount: 40, reason: "2 Friends Referral Reward (2 Free Chais)", at: minutesAgoIso(2e3) },
        { id: "wl_2", amount: 25, reason: "Cashback Bonus", at: minutesAgoIso(500) }
      ],
      createdAt: minutesAgoIso(25e3),
      ...rahulCreds
    },
    {
      id: "usr_ananya_1",
      fullName: "Ananya Verma",
      username: "ananya",
      email: "ananya@chuskify.live",
      phone: "9826022334",
      role: "customer",
      country: "India",
      preferredLanguage: "English / Hindi",
      location: "Vijay Nagar, Indore",
      bio: "Product Designer crafting clean mobile-first interfaces for grassroots Indian startups and social projects.",
      education: "B.Des Visual Communication",
      professionalBackground: "Creative Arts and Design",
      skills: ["UI/UX Design", "Figma Systems", "Brand Identity", "User Research"],
      interests: ["Creative Arts and Design", "Education and Teaching", "Environmental Projects"],
      experience: "3.5 years product design",
      portfolioLinks: ["https://ananyadesigns.example"],
      socialLinks: { behance: "ananya-v" },
      languages: ["English", "Hindi"],
      followingIds: ["usr_rahul_1"],
      connectedIds: ["usr_rahul_1", "usr_vikram_1"],
      blockedIds: [],
      referralCode: "ANANYA10",
      freeChaiCredits: 0,
      walletDiscount: 10,
      walletCoins: 10,
      walletUpiId: "ananya.wallet@chuskify.live",
      walletHistory: [
        { id: "wl_3", amount: 10, reason: "Referral Welcome Coin Bonus", at: minutesAgoIso(2e3) }
      ],
      createdAt: minutesAgoIso(2e4),
      ...ananyaCreds
    },
    {
      id: "usr_vikram_1",
      fullName: "Vikram Patidar",
      username: "vikram",
      email: "vikram@chuskify.live",
      phone: "9826033445",
      role: "customer",
      country: "India",
      preferredLanguage: "Hindi / English",
      location: "Palasia, Indore",
      bio: "Full-stack TypeScript engineer & Agritech hobbyist. Always down for a midnight Sarafa chai sprint.",
      education: "B.Tech CSE, SGSITS Indore",
      professionalBackground: "Technology and Software Development",
      skills: ["TypeScript", "React", "Node.js", "IoT Sensors", "API Architecture"],
      interests: ["Technology and Software Development", "Agriculture", "Artificial Intelligence and Machine Learning"],
      experience: "5 years software engineering",
      portfolioLinks: ["https://github.com/vikram-sgsits"],
      socialLinks: { github: "vikram-sgsits" },
      languages: ["Hindi", "English"],
      followingIds: ["usr_ananya_1"],
      connectedIds: ["usr_ananya_1"],
      blockedIds: [],
      referralCode: "VIKRAM50",
      freeChaiCredits: 0,
      walletDiscount: 0,
      walletCoins: 30,
      walletUpiId: "vikram.wallet@chuskify.live",
      walletHistory: [
        { id: "wl_4", amount: 30, reason: "Community Pitch Bonus", at: minutesAgoIso(1200) }
      ],
      phoneVerified: true,
      penaltyPoints: 0,
      codCancelCount: 0,
      codBlocked: false,
      prepaidOrdersSinceCodBlock: 0,
      isBlocked: false,
      isRestricted: false,
      seenStoryIds: [],
      createdAt: minutesAgoIso(18e3),
      ...vikramCreds
    }
  ];
  const heroSlides = [
    {
      id: "sld_1",
      title: "Midnight Kulhad Chai & Founders Combo",
      subtitle: "Steaming Malwa adrak chai + charcoal bun maska delivered across Indore from 10 PM to 4 AM.",
      badgeText: "Tonight Special \xB7 10 PM \u2013 4 AM",
      ctaLabel: "Order Tapri Combo",
      ctaRoute: "#menu-catalog",
      visualTheme: "charcha-combo",
      sortOrder: 1,
      active: true
    },
    {
      id: "sld_2",
      title: "Refer 2 Friends \u2192 Get 40 Wallet Coins (2 Free Chais!)",
      subtitle: "Share your unique referral link. Two friends joining unlocks 40 instant wallet coins.",
      badgeText: "Wallet & Rewards",
      ctaLabel: "Copy Referral Link",
      ctaRoute: "#refer-earn",
      visualTheme: "kulhad-chai",
      sortOrder: 2,
      active: true
    },
    {
      id: "sld_3",
      title: "Open Community & 300-Char Idea Arena",
      subtitle: "Talk openly with builders, pitch crisp ideas, upload snapshots, and form cross-skill teams.",
      badgeText: "Sirf Charcha Nahi, Ab Kuch Karna Hai!",
      ctaLabel: "Enter Charcha Hub",
      ctaRoute: "/community",
      visualTheme: "flask-chai",
      sortOrder: 3,
      active: true
    }
  ];
  const musicLibrary = [
    {
      id: "trk_bw_1",
      title: "Chaiyya Chaiyya Tapri Lo-Fi",
      artist: "Bollywood Midnight Mix",
      category: "Bollywood",
      synthNotes: [392, 440, 493.88, 587.33, 493.88, 440],
      durationSec: 45,
      uploadedBy: "admin@chuskify.live",
      createdAt: minutesAgoIso(1e4)
    },
    {
      id: "trk_bw_2",
      title: "Ilahi Acoustic Unplugged",
      artist: "Bollywood Acoustic",
      category: "Bollywood",
      synthNotes: [329.63, 392, 440, 523.25, 493.88, 392],
      durationSec: 45,
      uploadedBy: "admin@chuskify.live",
      createdAt: minutesAgoIso(9e3)
    },
    {
      id: "trk_hw_1",
      title: "Midnight City Synthwave",
      artist: "Hollywood Chill",
      category: "Hollywood",
      synthNotes: [261.63, 329.63, 392, 523.25, 440, 349.23],
      durationSec: 45,
      uploadedBy: "admin@chuskify.live",
      createdAt: minutesAgoIso(8e3)
    },
    {
      id: "trk_hw_2",
      title: "Jingle Bell Tapri Lo-Fi",
      artist: "Holiday Acoustic",
      category: "Hollywood",
      synthNotes: [659.25, 659.25, 659.25, 659.25, 783.99, 523.25, 587.33, 659.25],
      durationSec: 45,
      uploadedBy: "admin@chuskify.live",
      createdAt: minutesAgoIso(7e3)
    }
  ];
  const menuItems = buildItnMenuItems();
  const suppliers = [
    {
      id: "sup_1",
      name: "Malwa Dairy & Farm Collective",
      contactPerson: "Suresh Patidar",
      phone: "9826111222",
      category: "Milk & Butter",
      paymentTerms: "Weekly Net 7",
      outstandingAmount: 4200
    },
    {
      id: "sup_2",
      name: "Assam Gold Leaf Traders Indore",
      contactPerson: "Karan Agrawal",
      phone: "9826222333",
      category: "Tea & Spices",
      paymentTerms: "Net 15",
      outstandingAmount: 1850
    },
    {
      id: "sup_3",
      name: "Kumhar Pottery & Kulhad Guild",
      contactPerson: "Ramesh Prajapat",
      phone: "9826333444",
      category: "Clay Kulhads & Packaging",
      paymentTerms: "On Delivery",
      outstandingAmount: 0
    }
  ];
  const ingredients = [
    { id: "ing_milk", name: "Full Cream Buffalo Milk", unit: "L", stockQty: 48, reorderLevel: 15, costPerUnit: 64, supplierId: "sup_1" },
    { id: "ing_tea", name: "Assam CTC Premium Leaf", unit: "kg", stockQty: 14, reorderLevel: 4, costPerUnit: 380, supplierId: "sup_2" },
    { id: "ing_ginger", name: "Fresh Malwa Ginger", unit: "kg", stockQty: 6.5, reorderLevel: 2, costPerUnit: 120, supplierId: "sup_2" },
    { id: "ing_kulhad", name: "Baked Clay Kulhads (150ml)", unit: "pcs", stockQty: 420, reorderLevel: 100, costPerUnit: 3.5, supplierId: "sup_3" },
    { id: "ing_bun", name: "Sweet Milk Buns", unit: "pcs", stockQty: 84, reorderLevel: 25, costPerUnit: 12, supplierId: "sup_1" },
    { id: "ing_butter", name: "Salted Table Butter", unit: "kg", stockQty: 5.2, reorderLevel: 1.5, costPerUnit: 520, supplierId: "sup_1" },
    { id: "ing_poha", name: "Indori Thick Poha", unit: "kg", stockQty: 18, reorderLevel: 5, costPerUnit: 58, supplierId: "sup_2" }
  ];
  const recipes = [
    {
      menuItemId: "item_chai_adrak",
      items: [
        { ingredientId: "ing_milk", qtyUsed: 0.12 },
        { ingredientId: "ing_tea", qtyUsed: 0.012 },
        { ingredientId: "ing_ginger", qtyUsed: 0.01 },
        { ingredientId: "ing_kulhad", qtyUsed: 1 }
      ]
    },
    {
      menuItemId: "item_bun_maska",
      items: [
        { ingredientId: "ing_bun", qtyUsed: 1 },
        { ingredientId: "ing_butter", qtyUsed: 0.025 }
      ]
    },
    {
      menuItemId: "item_indori_poha",
      items: [{ ingredientId: "ing_poha", qtyUsed: 0.18 }]
    }
  ];
  const deliveryPartners = [
    {
      id: "dp_1",
      name: "Deepak Solanki",
      phone: "9981001122",
      upiId: "deepak.solanki@okicici",
      vehicleNumber: "MP09-QR-4412",
      zone: "Vijay Nagar / LIG",
      isOnline: true,
      activeOrderIds: ["ord_live_3"],
      totalDeliveries: 142,
      totalEarnings: 14850,
      codCashHeld: 340,
      codUpiCollected: 190,
      rating: 4.9,
      joinedAt: minutesAgoIso(3e4)
    },
    {
      id: "dp_2",
      name: "Arjun Chouhan",
      phone: "9981003344",
      upiId: "arjun.chouhan@okaxis",
      vehicleNumber: "MP09-AB-7820",
      zone: "Bhawarkuan / Geeta Bhawan",
      isOnline: true,
      activeOrderIds: [],
      totalDeliveries: 98,
      totalEarnings: 10240,
      codCashHeld: 210,
      codUpiCollected: 0,
      rating: 4.8,
      joinedAt: minutesAgoIso(22e3)
    },
    {
      id: "dp_3",
      name: "Sohail Khan",
      phone: "9981005566",
      upiId: "sohail.khan@ybl",
      vehicleNumber: "MP09-MN-1904",
      zone: "Sarafa / Palasia",
      isOnline: false,
      activeOrderIds: [],
      totalDeliveries: 76,
      totalEarnings: 7920,
      codCashHeld: 0,
      codUpiCollected: 0,
      rating: 4.7,
      joinedAt: minutesAgoIso(18e3)
    }
  ];
  const orders = [
    {
      id: "ord_live_1",
      orderNumber: "ITN-2041",
      userId: "usr_rahul_1",
      customerName: "Rahul Sharma",
      customerEmail: "rahul@chaipecharcha.in",
      customerPhone: "9826011223",
      area: "Bhawarkuan",
      address: "Hostel Block B-204, Near Vishnupuri iBus Stop",
      landmark: "Opposite Holkar Science Gate",
      items: [
        {
          menuItemId: "item_combo_charcha",
          sku: "ITN-CMB-01",
          name: "Charcha Founders Combo (2 Chai + 2 Bun Maska)",
          variantName: "2 Adrak Chai + 2 Classic Bun",
          addonNames: ["Add 2 Punjabi Samosas"],
          qty: 1,
          unitPrice: 215,
          lineTotal: 215
        }
      ],
      subtotal: 215,
      discountAmount: 20,
      couponCode: "NIGHT20",
      deliveryFee: 20,
      tipAmount: 10,
      totalAmount: 225,
      paymentMethod: "UPI",
      utrNumber: "434890128734",
      paymentStatus: "Pending",
      status: "New",
      deliveryStage: "Unassigned",
      etaMins: 24,
      prepExtraMins: 0,
      createdAt: minutesAgoIso(4),
      updatedAt: minutesAgoIso(4),
      statusHistory: [{ status: "New", at: minutesAgoIso(4), note: "Order placed via Storefront UPI" }]
    },
    {
      id: "ord_live_2",
      orderNumber: "ITN-2040",
      userId: "usr_ananya_1",
      customerName: "Ananya Verma",
      customerEmail: "ananya@chuskify.live",
      customerPhone: "9826022334",
      area: "Vijay Nagar",
      address: "Flat 402, Brilliant Sapphire Residency, Scheme 54",
      landmark: "Near Meghdoot Garden",
      items: [
        {
          menuItemId: "item_chai_kesar",
          sku: "ITN-CHAI-02",
          name: "Sarafa Kesar Masala Flask",
          variantName: "4 Cups Flask (500ml)",
          addonNames: ["4 Extra Clay Kulhads"],
          qty: 1,
          unitPrice: 149,
          lineTotal: 149
        },
        {
          menuItemId: "item_bun_maska",
          sku: "ITN-SNK-01",
          name: "Charcoal Roasted Bun Maska",
          variantName: "Classic Butter & Sugar",
          addonNames: [],
          qty: 1,
          unitPrice: 55,
          lineTotal: 55
        }
      ],
      subtotal: 204,
      discountAmount: 0,
      deliveryFee: 20,
      tipAmount: 20,
      totalAmount: 244,
      paymentMethod: "UPI",
      utrNumber: "434890099112",
      paymentStatus: "Verified",
      status: "Preparing",
      deliveryStage: "Unassigned",
      etaMins: 16,
      prepExtraMins: 0,
      createdAt: minutesAgoIso(12),
      updatedAt: minutesAgoIso(7),
      statusHistory: [
        { status: "New", at: minutesAgoIso(12) },
        { status: "Accepted", at: minutesAgoIso(10), note: "UPI UTR verified by Ops" },
        { status: "Preparing", at: minutesAgoIso(7), note: "Brewing flask in kitchen" }
      ]
    },
    {
      id: "ord_live_3",
      orderNumber: "ITN-2039",
      userId: "usr_vikram_1",
      customerName: "Vikram Patidar",
      customerEmail: "vikram@chuskify.live",
      customerPhone: "9826033445",
      area: "Palasia",
      address: "301, Saket Studio Workspace, Old Palasia",
      landmark: "Above 56 Dukaan Lane",
      items: [
        {
          menuItemId: "item_maggi_tapri",
          sku: "ITN-SNK-03",
          name: "Bhawarkuan Hostel Tadka Maggi",
          variantName: "Molten Cheese Burst",
          addonNames: [],
          qty: 2,
          unitPrice: 109,
          lineTotal: 218
        },
        {
          menuItemId: "item_chai_adrak",
          sku: "ITN-CHAI-01",
          name: "Indori Kulhad Adrak Chai",
          variantName: "Double Kadak (250ml)",
          addonNames: [],
          qty: 2,
          unitPrice: 55,
          lineTotal: 110
        }
      ],
      subtotal: 328,
      discountAmount: 0,
      deliveryFee: 0,
      tipAmount: 10,
      totalAmount: 338,
      paymentMethod: "COD",
      paymentStatus: "COD_Due",
      status: "Out for Delivery",
      kitchenDispatched: true,
      kitchenDispatchedAt: minutesAgoIso(9),
      deliveryStage: "PickedUp",
      deliveryPartnerId: "dp_1",
      deliveryPartnerName: "Deepak Solanki",
      etaMins: 9,
      prepExtraMins: 0,
      createdAt: minutesAgoIso(24),
      updatedAt: minutesAgoIso(5),
      statusHistory: [
        { status: "New", at: minutesAgoIso(24) },
        { status: "Preparing", at: minutesAgoIso(18) },
        { status: "Ready", at: minutesAgoIso(9) },
        { status: "Out for Delivery", at: minutesAgoIso(5), note: "Picked up by Deepak Solanki" }
      ]
    },
    {
      id: "ord_past_1",
      orderNumber: "ITN-2034",
      userId: "usr_rahul_1",
      customerName: "Rahul Sharma",
      customerEmail: "rahul@chaipecharcha.in",
      customerPhone: "9826011223",
      area: "Bhawarkuan",
      address: "Hostel Block B-204, Near Vishnupuri iBus Stop",
      items: [
        {
          menuItemId: "item_indori_poha",
          sku: "ITN-SNK-02",
          name: "Midnight Indori Poha & Jeeravan",
          variantName: "Usal + Sev Loaded",
          addonNames: ["Crispy Jalebi (2 pcs)"],
          qty: 2,
          unitPrice: 134,
          lineTotal: 268
        }
      ],
      subtotal: 268,
      discountAmount: 40,
      couponCode: "CHAI40",
      deliveryFee: 20,
      tipAmount: 0,
      totalAmount: 248,
      paymentMethod: "UPI",
      utrNumber: "434887654321",
      paymentStatus: "Verified",
      status: "Delivered",
      deliveryStage: "Delivered",
      deliveryPartnerId: "dp_2",
      deliveryPartnerName: "Arjun Chouhan",
      etaMins: 0,
      prepExtraMins: 0,
      createdAt: minutesAgoIso(1440),
      updatedAt: minutesAgoIso(1412),
      statusHistory: [
        { status: "New", at: minutesAgoIso(1440) },
        { status: "Delivered", at: minutesAgoIso(1412), note: "Delivered hot in 28 mins" }
      ]
    }
  ];
  const deliveryNotices = [
    {
      id: "dn_1",
      title: "Bhawarkuan Rain Surge Bonus",
      message: "Extra \u20B915 per delivered flask order in Bhawarkuan & Geeta Bhawan between 12:00 AM and 3:00 AM.",
      priority: "urgent",
      createdAt: minutesAgoIso(180),
      createdBy: "Aarav Joshi (Ops)"
    },
    {
      id: "dn_2",
      title: "Thermal Bag Seal Reminder",
      message: "Always verify clay kulhad sleeve bubble-wrap before tapping Picked Up on KDS dispatch.",
      priority: "normal",
      createdAt: minutesAgoIso(720),
      createdBy: "Mahesh Kaka (Kitchen)"
    }
  ];
  const coupons = [
    buildFirst20Coupon(),
    {
      id: "cpn_1",
      code: "NIGHT20",
      title: "Late Night \u20B920 Flat Off",
      type: "FLAT",
      value: 20,
      minSubtotal: 140,
      maxDiscount: 20,
      applicableSkus: [],
      termsAndConditions: "Valid on orders \u20B9140+ between 10 PM and 4 AM. Cannot be clubbed with wallet coins.",
      oneTimePerUser: false,
      usedByUserIds: [],
      active: true,
      expiresAt: "2027-12-31"
    },
    {
      id: "cpn_2",
      code: "TAPRI15",
      title: "15% Off Squad Orders",
      type: "PERCENTAGE",
      value: 15,
      minSubtotal: 200,
      maxDiscount: 60,
      applicableSkus: [],
      termsAndConditions: "1-time per user. Maximum discount \u20B960 on subtotal \u20B9200+.",
      oneTimePerUser: true,
      usedByUserIds: [],
      active: true,
      expiresAt: "2027-12-31"
    },
    {
      id: "cpn_3",
      code: "FLASK30",
      title: "\u20B930 Off Kesar Masala Flask",
      type: "ITEM_WISE",
      value: 30,
      minSubtotal: 120,
      maxDiscount: 30,
      applicableSkus: ["ITN-CHAI-02", "ITN-CMB-01"],
      termsAndConditions: "Applicable strictly on Sarafa Kesar Masala Flask & Charcha Founders Combo.",
      oneTimePerUser: false,
      usedByUserIds: [],
      active: true,
      expiresAt: "2027-12-31"
    },
    {
      id: "cpn_4",
      code: "CHASHBACK25",
      title: "25 Wallet Coins Cashback",
      type: "CASHBACK",
      value: 25,
      minSubtotal: 150,
      maxDiscount: 25,
      applicableSkus: [],
      termsAndConditions: "Credits 25 Wallet Coins directly into your @chuskify.live Wallet upon order checkout.",
      oneTimePerUser: false,
      usedByUserIds: [],
      active: true,
      expiresAt: "2027-12-31"
    }
  ];
  const expenses = [
    {
      id: "exp_1",
      title: "Buffalo Milk Morning Batch (60L)",
      category: "Raw Ingredients",
      amount: 3840,
      paymentMode: "UPI",
      date: (/* @__PURE__ */ new Date()).toISOString().slice(0, 10),
      note: "Paid to Malwa Dairy",
      recordedBy: "Aarav Joshi"
    },
    {
      id: "exp_2",
      title: "Clay Kulhads Crate (500 pcs)",
      category: "Packaging",
      amount: 1750,
      paymentMode: "Cash",
      date: (/* @__PURE__ */ new Date()).toISOString().slice(0, 10),
      note: "Delivered to Vijay Nagar Hub",
      recordedBy: "Mahesh Kaka"
    },
    {
      id: "exp_3",
      title: "Rider Fuel & Night Allowance",
      category: "Delivery Payouts",
      amount: 950,
      paymentMode: "Bank Transfer",
      date: (/* @__PURE__ */ new Date()).toISOString().slice(0, 10),
      note: "Weekly fuel advance",
      recordedBy: "Aarav Joshi"
    }
  ];
  const stories = [
    {
      id: "st_1",
      title: "1:30 AM Adrak Boil at Vijay Nagar",
      caption: "Fresh Malwa ginger crushed for the midnight coding wave. Come join the charcha!",
      overlayText: "Midnight Kulhad Steam",
      mediaType: "illustration",
      visualTheme: "kulhad",
      musicTrackId: "trk_bw_1",
      musicTitle: "Chaiyya Chaiyya Tapri Lo-Fi",
      musicArtist: "Bollywood Midnight Mix",
      audioClipStartSec: 15,
      audioClipEndSec: 45,
      zoomLevel: 1.05,
      panX: 0,
      panY: 0,
      authorName: "Mahesh Kaka",
      authorHandle: "maheshchef@chuskify.live",
      likes: [
        { userId: "usr_rahul_1", userName: "Rahul Sharma", userEmail: "rahul@chaipecharcha.in", at: minutesAgoIso(40) },
        { userId: "usr_ananya_1", userName: "Ananya Verma", userEmail: "ananya@chuskify.live", at: minutesAgoIso(22) }
      ],
      createdAt: minutesAgoIso(95)
    },
    {
      id: "st_2",
      title: "Bhawarkuan Study Squad Flasks",
      caption: "4 flasks dispatched to Holkar & DAVV hostels in the last 30 mins. Free delivery above \u20B9299.",
      overlayText: "Hostel Flask Drop",
      mediaType: "illustration",
      visualTheme: "night",
      musicTrackId: "trk_hw_1",
      musicTitle: "Midnight City Synthwave",
      musicArtist: "Hollywood Chill",
      audioClipStartSec: 5,
      audioClipEndSec: 35,
      zoomLevel: 1,
      panX: 0,
      panY: 0,
      authorName: "Aarav Joshi",
      authorHandle: "admin@chuskify.live",
      likes: [
        { userId: "usr_vikram_1", userName: "Vikram Patidar", userEmail: "vikram@chuskify.live", at: minutesAgoIso(12) }
      ],
      createdAt: minutesAgoIso(150)
    },
    {
      id: "st_3",
      title: "Idea Arena Pitch Night",
      caption: "Got a startup, EdTech, or agritech idea? Share it in Chuskify & find your co-builder.",
      overlayText: "Sirf Charcha Nahi!",
      mediaType: "illustration",
      visualTheme: "charcha",
      musicTrackId: "trk_bw_2",
      musicTitle: "Ilahi Acoustic Unplugged",
      musicArtist: "Bollywood Acoustic",
      audioClipStartSec: 20,
      audioClipEndSec: 50,
      zoomLevel: 1,
      panX: 0,
      panY: 0,
      authorName: "Ananya Verma",
      authorHandle: "ananya@chuskify.live",
      likes: [],
      createdAt: minutesAgoIso(240)
    }
  ];
  const banners = [
    {
      id: "ban_1",
      title: "Refer 2 Friends \u2192 40 Wallet Coins (2 Free Chais!)",
      subtitle: "Your friend gets \u20B910 instant bonus. When 2 friends order, 40 coins credit straight to your Wallet.",
      ctaLabel: "Copy Referral Link",
      ctaRoute: "#refer-earn",
      badgeText: "Tapri Rewards",
      active: true
    },
    {
      id: "ban_2",
      title: "Sirf Charcha Nahi, Ab Kuch Karna Hai!",
      subtitle: "Talk openly in Community, drop 300-char ideas in the Arena, and lock IP agreements.",
      ctaLabel: "Enter Open Community",
      ctaRoute: "/community",
      badgeText: "ITN Hub",
      active: true
    }
  ];
  const supportTickets = [
    {
      id: "tkt_1",
      ticketNumber: "SUP-881",
      userId: "usr_rahul_1",
      customerName: "Rahul Sharma",
      customerPhone: "9826011223",
      customerEmail: "rahul@chaipecharcha.in",
      subject: "Extra kulhads for hostel order ITN-2041",
      orderId: "ITN-2041",
      assignedAgentId: "usr_agent_1",
      assignedAgentName: "Priya Tiwari",
      status: "Open",
      messages: [
        {
          id: "m_1",
          sender: "customer",
          senderName: "Rahul Sharma",
          text: "Hi team, please pack 2 extra cardboard sleeves if possible for order ITN-2041!",
          at: minutesAgoIso(3)
        }
      ],
      createdAt: minutesAgoIso(3),
      updatedAt: minutesAgoIso(3)
    }
  ];
  const communityPosts = [
    {
      id: "post_1",
      authorId: "usr_rahul_1",
      authorName: "Rahul Sharma",
      authorHandle: "rahul@chaipecharcha.in",
      category: "Education and Teaching",
      title: "Why Hindi-medium STEM students drop out in Semester 1 \u2014 and how micro-audio explainers fix it",
      body: "Over 60% of first-year B.Sc. students in MP struggle not with concepts, but sudden English technical jargon. We are piloting 3-minute bilingual audio explainers paired with visual flashcards. Looking for a React Native developer and illustrator!",
      visualTag: "EdTech \xB7 Bilingual Audio",
      likes: ["usr_ananya_1", "usr_vikram_1"],
      savedBy: ["usr_ananya_1"],
      comments: [
        {
          id: "c_1",
          authorName: "Vikram Patidar",
          authorHandle: "vikram@chuskify.live",
          text: "Count me in for offline caching + lightweight audio player architecture!",
          at: minutesAgoIso(65)
        }
      ],
      reports: [],
      createdAt: minutesAgoIso(190)
    },
    {
      id: "post_2",
      authorId: "usr_ananya_1",
      authorName: "Ananya Verma",
      authorHandle: "ananya@chuskify.live",
      category: "Environmental Projects",
      title: "Zero-plastic Kulhad Return & Bio-Compost Loop for Indore Night Stalls",
      body: "Every night thousands of clay kulhads end up crushed in regular bins. What if riders collect rinsed clay pieces for local nursery pots & vermicompost?",
      visualTag: "Sustainability \xB7 Indore",
      likes: ["usr_rahul_1"],
      savedBy: [],
      comments: [],
      reports: [],
      createdAt: minutesAgoIso(320)
    }
  ];
  const ideas = [
    {
      id: "idea_1",
      authorId: "usr_rahul_1",
      authorName: "Rahul Sharma",
      authorHandle: "rahul@chaipecharcha.in",
      title: "Bolti Kitab \u2014 Offline Bilingual STEM Audio Lab",
      shortDescription: "3-minute Hinglish concept capsules synced with college syllabi that work completely offline for Tier-2 hostel students.",
      detailedDescription: "Students in Bhawarkuan hostels and rural districts need concise, relatable Hindi-English bridges for Physics, Chemistry, and Coding.",
      category: "Education and Teaching",
      problemStatement: "Sudden language shift from Hindi school medium to English college textbooks causes high failure rates.",
      proposedSolution: "Peer-reviewed 3-minute audio cards + interactive diagrams packaged in a progressive web/mobile app.",
      expectedImpact: "Reach 5,000+ MP college students within 6 months.",
      requiredSkills: ["TypeScript", "UI/UX Design", "Hindi Pedagogy", "Audio Editing"],
      estimatedBudget: "\u20B915,000 initial cloud & mic kit",
      expectedTimeline: "8 Weeks to Pilot Launch",
      collaborationRequired: true,
      visibility: "Public",
      status: "Approved for Collaboration",
      votes: ["usr_ananya_1", "usr_vikram_1", "usr_admin_1"],
      reviews: [
        {
          id: "rev_1",
          reviewerName: "Vikram Patidar",
          reviewerHandle: "vikram@chuskify.live",
          feasibilityScore: 9,
          clarityScore: 9,
          impactScore: 10,
          note: "Audio compression + IndexedDB offline sync is very feasible in 6 weeks.",
          at: minutesAgoIso(400)
        }
      ],
      comments: [
        {
          id: "ic_1",
          authorName: "Ananya Verma",
          authorHandle: "ananya@chuskify.live",
          text: "I can craft the flashcard visual language and onboarding flow.",
          at: minutesAgoIso(380)
        }
      ],
      linkedProjectId: "proj_1",
      createdAt: minutesAgoIso(1200)
    },
    {
      id: "idea_2",
      authorId: "usr_vikram_1",
      authorName: "Vikram Patidar",
      authorHandle: "vikram@chuskify.live",
      title: "MandiPulse \u2014 Malwa Cold-Storage Alert Network",
      shortDescription: "WhatsApp & voice-first cold storage slot booking with real-time Malwa mandi rate alerts for onion and potato farmers.",
      detailedDescription: "Small farmers near Indore & Dewas lose 18% of produce waiting for middlemen quotes.",
      category: "Agriculture",
      problemStatement: "Lack of transparent per-quintal cold storage availability and distress selling.",
      proposedSolution: "Voice-assisted slot booking + live mandi trend tracker.",
      expectedImpact: "Save \u20B912,000/acre per harvest season.",
      requiredSkills: ["Agriculture", "Node.js", "Voice UI", "Finance and Accounting"],
      estimatedBudget: "\u20B925,000 pilot",
      expectedTimeline: "12 Weeks",
      collaborationRequired: true,
      visibility: "Public",
      status: "Under Review",
      votes: ["usr_rahul_1"],
      reviews: [],
      comments: [],
      createdAt: minutesAgoIso(600)
    }
  ];
  const projects = [
    {
      id: "proj_1",
      ideaId: "idea_1",
      title: "Bolti Kitab \u2014 Offline Bilingual STEM Lab",
      summary: "Active cross-department build combining Education pedagogy, UI/UX design, and React offline audio architecture.",
      category: "Education and Teaching",
      ownerId: "usr_rahul_1",
      ownerHandle: "rahul@chaipecharcha.in",
      isOpenLoop: true,
      isFeatured: true,
      isPaused: false,
      stepTarget: 6,
      views: 124,
      bookmarkedBy: ["usr_ananya_1"],
      subscribedBy: ["usr_rahul_1", "usr_vikram_1"],
      steps: [
        {
          id: "step_1",
          stepNumber: 1,
          authorId: "usr_rahul_1",
          authorName: "Rahul Sharma",
          authorHandle: "rahul@chaipecharcha.in",
          text: "Scripted and peer-reviewed 12 Electrostatics & Kinematics bilingual 3-minute audio lessons for Semester-1 B.Sc. students.",
          helpfulUserIds: ["usr_ananya_1", "usr_vikram_1"],
          createdAt: minutesAgoIso(700)
        },
        {
          id: "step_2",
          stepNumber: 2,
          authorId: "usr_ananya_1",
          authorName: "Ananya Verma",
          authorHandle: "ananya@chuskify.live",
          text: "Designed high-contrast offline flashcard & waveform audio player screens tailored for low-end Android screens.",
          helpfulUserIds: ["usr_rahul_1"],
          createdAt: minutesAgoIso(520)
        },
        {
          id: "step_3",
          stepNumber: 3,
          authorId: "usr_vikram_1",
          authorName: "Vikram Patidar",
          authorHandle: "vikram@chuskify.live",
          text: "Built IndexedDB offline pack compression prototype cutting audio bundle size by 58% over 2G hostel Wi-Fi.",
          helpfulUserIds: ["usr_rahul_1", "usr_ananya_1"],
          createdAt: minutesAgoIso(310)
        }
      ],
      neededSkills: ["Marketing & Growth", "Audio Editing"],
      completedSummary: "Completed 12 Physics script drafts and initial wireframes.",
      remainingTasksSummary: "Need Audio Engine integration and Campus Ambassador launch plan.",
      status: "Open Loop",
      members: [
        {
          userId: "usr_rahul_1",
          name: "Rahul Sharma",
          handle: "rahul@chaipecharcha.in",
          roleTitle: "Curriculum & Content Lead",
          department: "Education & Content",
          skills: ["Curriculum Design", "Hindi Pedagogy"],
          contributionScore: 45,
          joinedAt: minutesAgoIso(900)
        },
        {
          userId: "usr_ananya_1",
          name: "Ananya Verma",
          handle: "ananya@chuskify.live",
          roleTitle: "Product Design Lead",
          department: "Creative & Design",
          skills: ["UI/UX Design", "Brand Identity"],
          contributionScore: 30,
          joinedAt: minutesAgoIso(850)
        },
        {
          userId: "usr_vikram_1",
          name: "Vikram Patidar",
          handle: "vikram@chuskify.live",
          roleTitle: "Platform Architect",
          department: "Technology & Software",
          skills: ["TypeScript", "React", "API Architecture"],
          contributionScore: 25,
          joinedAt: minutesAgoIso(800)
        }
      ],
      tasks: [
        {
          id: "tsk_1",
          title: "Record first 10 Electrostatics Hinglish scripts",
          department: "Education & Content",
          assigneeHandle: "rahul@chaipecharcha.in",
          status: "Done",
          dueDate: "2026-12-20",
          deliverableNote: "10 verified scripts uploaded"
        },
        {
          id: "tsk_2",
          title: "Design offline audio card player UI",
          department: "Creative & Design",
          assigneeHandle: "ananya@chuskify.live",
          status: "In Progress",
          dueDate: "2026-12-24"
        },
        {
          id: "tsk_3",
          title: "Implement IndexedDB audio pack caching",
          department: "Technology & Software",
          assigneeHandle: "vikram@chuskify.live",
          status: "Open",
          dueDate: "2026-12-28"
        }
      ],
      milestones: [
        { id: "ms_1", title: "10 Pilot Capsules Scripted & Reviewed", targetDate: "2026-12-20", completed: true },
        { id: "ms_2", title: "Offline Web Player Alpha with 50 Students", targetDate: "2027-01-10", completed: false }
      ],
      discussions: [
        {
          id: "pd_1",
          authorName: "Vikram Patidar",
          authorHandle: "vikram@chuskify.live",
          text: "Before we ship Alpha, let us finalize our Background IP and Revenue Split in the Agreement Builder.",
          at: minutesAgoIso(120)
        }
      ],
      createdAt: minutesAgoIso(900)
    }
  ];
  const agreements = [
    {
      id: "agr_1",
      projectId: "proj_1",
      projectTitle: "Bolti Kitab \u2014 Offline Bilingual STEM Lab",
      version: 1,
      createdByHandle: "rahul@chaipecharcha.in",
      sections: AGREEMENT_TEMPLATE_SECTIONS.map((s) => ({
        key: s.key,
        title: s.title,
        content: s.defaultText
      })),
      splits: [
        {
          memberHandle: "rahul@chaipecharcha.in",
          memberName: "Rahul Sharma",
          role: "Curriculum & Content Lead",
          revenueSharePct: 40,
          equityOrCreditNote: "Primary Author & Pedagogy Co-Lead",
          backgroundIpDeclared: "Pre-existing 2024 Physics handwritten lecture archive",
          approved: true,
          approvedAt: minutesAgoIso(100)
        },
        {
          memberHandle: "ananya@chuskify.live",
          memberName: "Ananya Verma",
          role: "Product Design Lead",
          revenueSharePct: 25,
          equityOrCreditNote: "Design Co-Lead & Brand Credit",
          backgroundIpDeclared: "Personal Figma component primitives",
          approved: true,
          approvedAt: minutesAgoIso(90)
        },
        {
          memberHandle: "vikram@chuskify.live",
          memberName: "Vikram Patidar",
          role: "Platform Architect",
          revenueSharePct: 35,
          equityOrCreditNote: "Technical Co-Lead",
          backgroundIpDeclared: "Reusable audio chunk compression utility",
          approved: false
        }
      ],
      changeHistory: [
        {
          version: 1,
          editedBy: "rahul@chaipecharcha.in",
          note: "Initial 18-section collaboration agreement drafted with explicit background IP declarations.",
          at: minutesAgoIso(110)
        }
      ],
      status: "Negotiating",
      createdAt: minutesAgoIso(110)
    }
  ];
  const challenges = [
    {
      id: "chg_1",
      title: "Indore Smart Night-Life & Civic Mobility Challenge",
      sponsor: "ITN Civic Labs",
      category: "Social Impact",
      reward: "\u20B950,000 Micro-Grant + 6 Months Cloud Kitchen Mentorship",
      deadline: "2027-01-31",
      description: "Propose practical, field-tested solutions for safer night commuting, zero-waste food packaging, or student study hubs in Indore.",
      createdByHandle: "admin@chuskify.live",
      status: "Active",
      participantHandles: ["rahul@chaipecharcha.in", "ananya@chaipecharcha.in"],
      submissions: [
        {
          id: "sub_1",
          authorHandle: "ananya@chuskify.live",
          title: "Kulhad-to-Planter Circular Collection Box",
          summary: "Drop-off crates at 15 Indore tapris turning broken kulhads into nursery planters.",
          at: minutesAgoIso(500)
        }
      ]
    }
  ];
  const messages = [
    {
      id: "dm_1",
      fromHandle: "ananya@chuskify.live",
      fromName: "Ananya Verma",
      toHandle: "rahul@chaipecharcha.in",
      projectId: "proj_1",
      text: "Uploaded the dark-mode Tapri card layouts for Bolti Kitab. Ready for review!",
      at: minutesAgoIso(55)
    }
  ];
  const notifications = [
    {
      id: "not_1",
      userId: "usr_rahul_1",
      title: "Agreement awaiting Vikram approval",
      body: "Bolti Kitab v1 has 2/3 member approvals. 1 signature remaining to lock.",
      route: "/community?tab=agreements",
      read: false,
      createdAt: minutesAgoIso(80)
    },
    {
      id: "not_2",
      userId: "usr_rahul_1",
      title: "40 Wallet Coins Credited!",
      body: "2 referred friends joined \u2014 40 Wallet Coins (worth 2 Free Chais) added to your Wallet.",
      route: "/",
      read: false,
      createdAt: minutesAgoIso(300)
    }
  ];
  const auditLogs = [
    {
      id: "aud_1",
      actorId: "usr_admin_1",
      actorName: "Aarav Joshi",
      actorRole: "admin",
      action: "KITCHEN_SHIFT_OPENED",
      target: "Vijay Nagar Hub",
      timestamp: minutesAgoIso(180),
      details: "Opened night operations shift (22:00 \u2013 04:00)"
    }
  ];
  const activities = [
    {
      id: "act_1",
      userId: "usr_rahul_1",
      actorName: "Rahul Sharma",
      actorHandle: "rahul@chaipecharcha.in",
      area: "charcha",
      action: "OPEN_LOOP_STEP",
      summary: "Published Step #1 in Bolti Kitab \u2014 Offline Bilingual STEM Lab",
      at: minutesAgoIso(700)
    },
    {
      id: "act_2",
      userId: "usr_ananya_1",
      actorName: "Ananya Verma",
      actorHandle: "ananya@chuskify.live",
      area: "charcha",
      action: "CHALLENGE_SUBMISSION",
      summary: "Submitted Kulhad-to-Planter Circular Collection Box",
      at: minutesAgoIso(500)
    }
  ];
  return normalizeDatabaseState({
    users,
    storeSettings: {
      isKitchenOpen: true,
      isPaused: false,
      pauseReason: "",
      openTime: "22:00",
      closeTime: "04:00",
      minOrderSubtotal: 120,
      deliveryFee: 20,
      freeDeliveryAbove: 299,
      itnMenuVersion: ITN_MENU_VERSION,
      first20Promo: buildDefaultFirst20Promo(),
      upiVpa: process.env.ADMIN_UPI_VPA || "indori.teanight@upi",
      upiPayeeName: process.env.ADMIN_UPI_PAYEE_NAME || "chuskify",
      serviceAreas: ["Vijay Nagar", "Bhawarkuan", "Sarafa", "Palasia", "LIG", "Geeta Bhawan"],
      slots: ["22:00 - 23:00", "23:00 - 00:00", "00:00 - 01:00", "01:00 - 02:00", "02:00 - 03:00", "03:00 - 04:00"],
      socialLinks: DEFAULT_SOCIAL_LINKS.map((s) => ({ ...s }))
    },
    festivalTheme: { ...FESTIVAL_PRESETS.default },
    heroSlides,
    musicLibrary,
    integrations: {
      whatsappAlertsEnabled: true,
      autoAssignRider: true,
      kdsSoundAlarm: true,
      upiAutoConfirmWindowMins: 8,
      dailyRevenueTarget: 15e3,
      gstRatePct: 5
    },
    menuItems,
    ingredients,
    recipes,
    suppliers,
    orders,
    deliveryPartners,
    deliveryNotices,
    coupons,
    expenses,
    auditLogs,
    supportTickets,
    stories,
    banners,
    referrals: [
      {
        id: "ref_1",
        referrerUserId: "usr_rahul_1",
        referrerCode: "RAHUL40",
        friendUserId: "usr_ananya_1",
        friendName: "Ananya Verma",
        friendPhone: "9826022334",
        qualifyingOrderId: "ord_live_2",
        status: "Qualified",
        createdAt: minutesAgoIso(2e3)
      }
    ],
    communityPosts,
    ideas,
    projects,
    agreements,
    challenges,
    messages,
    notifications,
    activities,
    sessions: [],
    chaiClubCampaign: buildDefaultChaiClubCampaign(),
    campaignMembers: [],
    campaignRewards: [],
    rewardPayouts: [],
    campaignAuditLogs: [],
    notificationPreferences: [],
    notificationSubscriptions: [],
    ippApplications: [],
    ippReferralClicks: [],
    ippCommissions: [],
    ippPayouts: [],
    ippMarketingAssets: [],
    ippAuditLogs: [],
    visitorEvents: []
  });
}
function normalizeDatabaseState(parsed) {
  if (!Array.isArray(parsed.activities)) parsed.activities = [];
  if (!Array.isArray(parsed.sessions)) parsed.sessions = [];
  const nowMs = Date.now();
  parsed.sessions = parsed.sessions.filter(
    (s) => s && typeof s.tokenHash === "string" && typeof s.userId === "string" && Number(s.expiresAt) > nowMs
  );
  const usedCardNumbers = /* @__PURE__ */ new Set();
  for (const u of parsed.users) {
    if (typeof u.phoneVerified !== "boolean") u.phoneVerified = u.role !== "customer";
    if (typeof u.penaltyPoints !== "number") u.penaltyPoints = 0;
    if (typeof u.codCancelCount !== "number") u.codCancelCount = 0;
    if (typeof u.codBlocked !== "boolean") u.codBlocked = false;
    if (typeof u.prepaidOrdersSinceCodBlock !== "number") u.prepaidOrdersSinceCodBlock = 0;
    if (typeof u.isBlocked !== "boolean") u.isBlocked = false;
    if (typeof u.isRestricted !== "boolean") u.isRestricted = false;
    if (!Array.isArray(u.seenStoryIds)) u.seenStoryIds = [];
    if (!Array.isArray(u.blockedIds)) u.blockedIds = [];
    if (!Array.isArray(u.savedAddresses)) u.savedAddresses = [];
    const existingCard = typeof u.loyaltyCardNumber === "string" ? u.loyaltyCardNumber.trim() : "";
    if (!existingCard || usedCardNumbers.has(existingCard)) {
      u.loyaltyCardNumber = generateUniqueLoyaltyCardNumber(
        usedCardNumbers,
        `${u.id}|${u.username}|${u.email}|${u.createdAt || ""}`
      );
    } else {
      usedCardNumbers.add(existingCard);
    }
    if (!u.loyaltyCardExpiry) {
      u.loyaltyCardExpiry = deriveCardExpiry(u.createdAt);
    }
  }
  if (!Array.isArray(parsed.coupons)) parsed.coupons = [];
  for (const c of parsed.coupons) {
    if (!Array.isArray(c.usedByPhones)) c.usedByPhones = [];
    if (!Array.isArray(c.usedByUserIds)) c.usedByUserIds = [];
    if (!Array.isArray(c.usedByEmails)) c.usedByEmails = [];
  }
  const hasFirst20Coupon = parsed.coupons.some(
    (c) => String(c.code || "").toUpperCase() === FIRST20_COUPON_CODE
  );
  if (!hasFirst20Coupon) {
    parsed.coupons.unshift(buildFirst20Coupon());
  }
  if (!parsed.storeSettings || typeof parsed.storeSettings !== "object") {
    parsed.storeSettings = {};
  }
  if (!parsed.storeSettings.first20Promo || typeof parsed.storeSettings.first20Promo !== "object") {
    parsed.storeSettings.first20Promo = buildDefaultFirst20Promo();
  } else {
    const defaults = buildDefaultFirst20Promo();
    parsed.storeSettings.first20Promo = {
      ...defaults,
      ...parsed.storeSettings.first20Promo,
      aliasCodes: Array.isArray(parsed.storeSettings.first20Promo.aliasCodes)
        ? parsed.storeSettings.first20Promo.aliasCodes
        : defaults.aliasCodes,
      claims: Array.isArray(parsed.storeSettings.first20Promo.claims)
        ? parsed.storeSettings.first20Promo.claims
        : []
    };
  }
  if (Number(parsed.storeSettings.itnMenuVersion || 0) < ITN_MENU_VERSION) {
    parsed.menuItems = buildItnMenuItems();
    parsed.storeSettings.itnMenuVersion = ITN_MENU_VERSION;
  }
  for (const p of parsed.projects || []) {
    if (!Array.isArray(p.steps)) p.steps = [];
    if (!Array.isArray(p.bookmarkedBy)) p.bookmarkedBy = [];
    if (!Array.isArray(p.subscribedBy)) p.subscribedBy = [];
    if (typeof p.stepTarget !== "number") p.stepTarget = 6;
    if (typeof p.views !== "number") p.views = 40;
  }
  for (const ch of parsed.challenges || []) {
    if (!ch.status) ch.status = "Active";
  }
  if (!Array.isArray(parsed.sipAuditLogs)) parsed.sipAuditLogs = [];
  if (!Array.isArray(parsed.ippEmailOtps)) parsed.ippEmailOtps = [];
  const usedActiveOtps = /* @__PURE__ */ new Set();
  for (const o of parsed.orders || []) {
    if (typeof o.kitchenDispatched !== "boolean") {
      o.kitchenDispatched = o.status === "Ready" || o.status === "Out for Delivery" || o.status === "Delivered";
    }
    if (!Array.isArray(o.statusHistory)) o.statusHistory = [];
    if (!Array.isArray(o.adminMessages)) o.adminMessages = [];
    if (typeof o.prepExtraMins !== "number") o.prepExtraMins = 0;
    if (typeof o.etaMins !== "number") o.etaMins = 25;
    if (typeof o.deliveryOtpAttempts !== "number") o.deliveryOtpAttempts = 0;
    if (o.status !== "Delivered" && o.status !== "Cancelled") {
      const existingOtp = typeof o.deliveryOtp === "string" ? o.deliveryOtp.trim() : "";
      if (!/^\d{4}$/.test(existingOtp) || usedActiveOtps.has(existingOtp)) {
        let code = String(crypto.randomInt(1000, 10000));
        for (let attempt = 0; attempt < 25 && usedActiveOtps.has(code); attempt++) {
          code = String(crypto.randomInt(1000, 10000));
        }
        o.deliveryOtp = code;
        o.deliveryOtpVerified = false;
      }
      usedActiveOtps.add(o.deliveryOtp);
    }
  }
  if (!parsed.storeSettings.upiVpa) {
    parsed.storeSettings.upiVpa = process.env.ADMIN_UPI_VPA || "indori.teanight@upi";
  }
  if (!parsed.storeSettings.upiPayeeName) {
    parsed.storeSettings.upiPayeeName = process.env.ADMIN_UPI_PAYEE_NAME || "chuskify";
  }
  if (!Array.isArray(parsed.storeSettings.socialLinks)) {
    parsed.storeSettings.socialLinks = DEFAULT_SOCIAL_LINKS.map((s) => ({ ...s }));
  }
  const defaultCampaign = buildDefaultChaiClubCampaign();
  if (!parsed.chaiClubCampaign || typeof parsed.chaiClubCampaign !== "object") {
    parsed.chaiClubCampaign = defaultCampaign;
  } else {
    parsed.chaiClubCampaign = { ...defaultCampaign, ...parsed.chaiClubCampaign };
    if (!Array.isArray(parsed.chaiClubCampaign.versionHistory)) {
      parsed.chaiClubCampaign.versionHistory = [];
    }
  }
  if (!Array.isArray(parsed.campaignMembers)) parsed.campaignMembers = [];
  if (!Array.isArray(parsed.campaignRewards)) parsed.campaignRewards = [];
  if (!Array.isArray(parsed.rewardPayouts)) parsed.rewardPayouts = [];
  if (!Array.isArray(parsed.campaignAuditLogs)) parsed.campaignAuditLogs = [];
  if (!Array.isArray(parsed.notificationPreferences)) parsed.notificationPreferences = [];
  if (!Array.isArray(parsed.notificationSubscriptions)) parsed.notificationSubscriptions = [];
  if (!Array.isArray(parsed.ippApplications)) parsed.ippApplications = [];
  if (!Array.isArray(parsed.ippReferralClicks)) parsed.ippReferralClicks = [];
  if (!Array.isArray(parsed.ippCommissions)) parsed.ippCommissions = [];
  if (!Array.isArray(parsed.ippPayouts)) parsed.ippPayouts = [];
  if (!Array.isArray(parsed.ippMarketingAssets)) parsed.ippMarketingAssets = [];
  if (!Array.isArray(parsed.ippAuditLogs)) parsed.ippAuditLogs = [];
  if (!Array.isArray(parsed.visitorEvents)) parsed.visitorEvents = [];
  if (!Array.isArray(parsed.supportTickets)) parsed.supportTickets = [];
  for (const tkt of parsed.supportTickets) {
    if (tkt && !Array.isArray(tkt.messages)) tkt.messages = [];
  }
  if (!Array.isArray(parsed.securityEvents)) parsed.securityEvents = [];
  return parsed;
}
function stripMongoMeta(docs) {
  return docs.map((doc) => {
    const { _id: _omit, ...rest } = doc;
    return rest;
  });
}
function hashSyncValue(value) {
  return crypto
    .createHash("sha1")
    .update(JSON.stringify(value === void 0 ? null : value))
    .digest("hex");
}
function buildDocHashMap(items, keyField = "id") {
  const map = new Map();
  if (!Array.isArray(items)) return map;
  for (const item of items) {
    if (!item || item[keyField] === void 0 || item[keyField] === null) continue;
    const docKey = String(item[keyField]);
    map.set(docKey, hashSyncValue(item));
  }
  return map;
}
function getCollectionModel(key) {
  const spec = COLLECTION_SYNC_SPECS[key];
  return spec ? { model: spec[0], keyField: spec[1] || "id" } : null;
}
async function syncCollection(model, items, keyField = "id", prevDocMap = null, options = {}) {
  const safeItems = Array.isArray(items) ? items : [];
  const nextDocMap = buildDocHashMap(safeItems, keyField);

  // Full destructive replace is ONLY allowed during explicit initial seed of an empty database.
  if (options.fullReplace) {
    const keys = [...nextDocMap.keys()];
    if (keys.length === 0) {
      await model.deleteMany({});
      return { written: 0, deleted: 0, docMap: nextDocMap, changed: true };
    }
    const delRes = await model.deleteMany({ [keyField]: { $nin: keys } });
    const ops = safeItems.map((item) => ({
      replaceOne: {
        filter: { [keyField]: String(item[keyField]) },
        replacement: item,
        upsert: true
      }
    }));
    if (ops.length > 0) {
      await model.bulkWrite(ops, { ordered: false });
    }
    return { written: ops.length, deleted: delRes?.deletedCount || 0, docMap: nextDocMap, changed: true };
  }

  // Delta mode (default):
  // 1) Delete ONLY documents that THIS process previously synced AND intentionally removed.
  //    Never blindly delete documents inserted concurrently by another instance!
  const removedKeys = [];
  if (prevDocMap instanceof Map) {
    for (const oldKey of prevDocMap.keys()) {
      if (!nextDocMap.has(oldKey)) {
        removedKeys.push(oldKey);
      }
    }
  }

  // 2) Replace/upsert ONLY documents that are new or whose content hash changed.
  const ops = [];
  for (const item of safeItems) {
    if (!item || item[keyField] === void 0 || item[keyField] === null) continue;
    const docKey = String(item[keyField]);
    const docHash = nextDocMap.get(docKey);
    if (!(prevDocMap instanceof Map) || prevDocMap.get(docKey) !== docHash) {
      ops.push({
        replaceOne: {
          filter: { [keyField]: docKey },
          replacement: item,
          upsert: true
        }
      });
    }
  }

  if (removedKeys.length === 0 && ops.length === 0) {
    return { written: 0, deleted: 0, docMap: nextDocMap, changed: false };
  }

  let deleted = 0;
  if (removedKeys.length > 0) {
    const delRes = await model.deleteMany({ [keyField]: { $in: removedKeys } });
    deleted = delRes?.deletedCount || 0;
  }
  if (ops.length > 0) {
    await model.bulkWrite(ops, { ordered: false });
  }
  return { written: ops.length, deleted, docMap: nextDocMap, changed: true };
}
const COLLECTION_SYNC_SPECS = {
  users: [UserModel],
  menuItems: [MenuItemModel],
  orders: [OrderModel],
  coupons: [CouponModel],
  deliveryPartners: [DeliveryPartnerModel],
  deliveryNotices: [DeliveryNoticeModel],
  ingredients: [IngredientModel],
  recipes: [RecipeMappingModel, "menuItemId"],
  suppliers: [SupplierModel],
  expenses: [ExpenseEntryModel],
  auditLogs: [AuditLogModel],
  supportTickets: [SupportTicketModel],
  stories: [TapriStoryModel],
  banners: [PromoBannerModel],
  referrals: [ReferralRecordModel],
  communityPosts: [CommunityPostModel],
  ideas: [IdeaModel],
  projects: [ProjectModel],
  agreements: [AgreementModel],
  challenges: [ChallengeModel],
  messages: [DirectMessageModel],
  notifications: [UserNotificationModel],
  activities: [ActivityLogModel],
  heroSlides: [HeroSlideModel],
  musicLibrary: [MusicTrackModel],
  sessions: [SessionModel],
  campaignMembers: [CampaignMemberModel],
  campaignRewards: [CampaignRewardModel],
  rewardPayouts: [RewardPayoutModel],
  campaignAuditLogs: [CampaignAuditLogModel],
  notificationPreferences: [NotificationPreferenceModel],
  notificationSubscriptions: [NotificationSubscriptionModel],
  ippApplications: [IppApplicationModel],
  ippReferralClicks: [IppReferralClickModel],
  ippCommissions: [IppCommissionModel],
  ippPayouts: [IppPayoutModel],
  ippMarketingAssets: [IppMarketingAssetModel],
  ippAuditLogs: [IppAuditLogModel],
  visitorEvents: [VisitorEventModel]
};
const SYSTEM_CONFIG_KEYS = new Set(["storeSettings", "festivalTheme", "integrations", "chaiClubCampaign", "ippSettings"]);
const SYNC_META_KEY = "sync_meta";
const SYNC_INSTANCE_ID = `proc_${process.pid}_${crypto.randomBytes(3).toString("hex")}`;

async function readSyncMetaVersions() {
  if (!isMongoConnected()) return null;
  const doc = await SystemConfigModel.findOne({ key: SYNC_META_KEY }).lean();
  if (!doc || !doc.versions || typeof doc.versions !== "object") {
    return {};
  }
  return doc.versions;
}
async function bumpSyncMetaVersions(changedKeys) {
  if (!isMongoConnected() || !Array.isArray(changedKeys) || changedKeys.length === 0) return null;
  const incDoc = {};
  for (const key of changedKeys) {
    incDoc[`versions.${key}`] = 1;
  }
  const updated = await SystemConfigModel.findOneAndUpdate(
    { key: SYNC_META_KEY },
    {
      $inc: incDoc,
      $set: {
        key: SYNC_META_KEY,
        lastWriter: SYNC_INSTANCE_ID,
        updatedAt: new Date().toISOString()
      }
    },
    { upsert: true, new: true, lean: true }
  );
  return updated?.versions || null;
}

async function writeFullStateToMongo(state, options = {}) {
  if (!isMongoConnected()) {
    return { ok: false, skipped: true, failedCollections: [], changedKeys: [], updatedDocMaps: {}, updatedConfigHashes: {}, updatedCollectionHashes: {}, error: "MongoDB disconnected" };
  }
  const targetCollections = Array.isArray(options.collections) && options.collections.length > 0
    ? new Set(options.collections)
    : null;
  const syncMusic = targetCollections ? targetCollections.has("musicLibrary") : options.syncMusic !== false;
  const fullReplace = Boolean(options.fullReplace);
  const prevDocMaps = options.prevDocMaps instanceof Map ? options.prevDocMaps : null;
  const prevConfigHashes = options.prevConfigHashes instanceof Map ? options.prevConfigHashes : null;
  const namedTasks = [];
  const updatedDocMaps = {};
  const updatedCollectionHashes = {};
  const updatedConfigHashes = {};
  const changedKeys = [];

  // Only write the specific config sub-keys present in targetCollections whose hash changed
  // (never overwrite sibling config keys or unchanged configs!).
  const configKeysToWrite = [];
  for (const key of SYSTEM_CONFIG_KEYS) {
    if (targetCollections && !targetCollections.has(key)) continue;
    if (state[key] === void 0) continue;
    const nextHash = hashSyncValue(state[key]);
    if (fullReplace || !prevConfigHashes || prevConfigHashes.get(key) !== nextHash) {
      configKeysToWrite.push({ key, hash: nextHash });
    }
  }
  if (configKeysToWrite.length > 0) {
    const configSet = {};
    const logicalKeys = [];
    for (const entry of configKeysToWrite) {
      configSet[entry.key] = state[entry.key];
      logicalKeys.push(entry.key);
    }
    namedTasks.push({
      name: "systemConfig",
      logicalKeys,
      run: async () => {
        await SystemConfigModel.updateOne(
          { key: "singleton" },
          { $set: configSet },
          { upsert: true }
        );
        for (const entry of configKeysToWrite) {
          updatedConfigHashes[entry.key] = entry.hash;
          changedKeys.push(entry.key);
        }
      }
    });
  }

  for (const [key, spec] of Object.entries(COLLECTION_SYNC_SPECS)) {
    if (key === "musicLibrary" && !syncMusic) continue;
    if (targetCollections && !targetCollections.has(key)) continue;
    if (!Array.isArray(state[key])) continue;
    const prevDocMap = prevDocMaps ? prevDocMaps.get(key) || null : null;
    namedTasks.push({
      name: key,
      logicalKeys: [key],
      run: async () => {
        const res = await syncCollection(spec[0], state[key], spec[1] || "id", prevDocMap, { fullReplace });
        updatedDocMaps[key] = res.docMap;
        updatedCollectionHashes[key] = hashSyncValue(state[key]);
        if (res.changed) {
          changedKeys.push(key);
        }
      }
    });
  }

  if (namedTasks.length === 0) {
    return {
      ok: true,
      failedCollections: [],
      changedKeys: [],
      updatedDocMaps: {},
      updatedConfigHashes: {},
      updatedCollectionHashes: {}
    };
  }

  const runBatch = async (batch) => {
    const results = await Promise.allSettled(batch.map((t) => t.run()));
    const failed = [];
    results.forEach((r, idx) => {
      if (r.status === "rejected") {
        failed.push({
          task: batch[idx],
          reason: r.reason instanceof Error ? r.reason.message : String(r.reason)
        });
      }
    });
    return failed;
  };

  let failed = await runBatch(namedTasks);
  if (failed.length > 0 && isMongoConnected()) {
    // Retry failed collections once to recover from transient Atlas network blips
    failed = await runBatch(failed.map((f) => f.task));
  }
  const uniqueChangedKeys = [...new Set(changedKeys)];
  let metaVersions = null;
  if (uniqueChangedKeys.length > 0 && isMongoConnected()) {
    try {
      metaVersions = await bumpSyncMetaVersions(uniqueChangedKeys);
    } catch (err) {
      console.warn("[MERN SYNC] Could not bump sync_meta version:", err instanceof Error ? err.message : err);
    }
  }
  if (failed.length > 0) {
    const failedNames = failed.map((f) => f.task.name);
    const failedLogicalKeys = [...new Set(failed.flatMap((f) => f.task.logicalKeys || [f.task.name]))];
    const summary = failed.map((f) => `${f.task.name}: ${f.reason}`).join(" | ");
    console.warn(`[MERN DB] Collection sync failed -> ${summary}`);
    return {
      ok: false,
      failedCollections: failedNames,
      failedLogicalKeys,
      changedKeys: uniqueChangedKeys,
      updatedDocMaps,
      updatedConfigHashes,
      updatedCollectionHashes,
      metaVersions,
      error: summary
    };
  }
  return {
    ok: true,
    failedCollections: [],
    failedLogicalKeys: [],
    changedKeys: uniqueChangedKeys,
    updatedDocMaps,
    updatedConfigHashes,
    updatedCollectionHashes,
    metaVersions
  };
}
async function readFullStateFromMongo() {
  if (!isMongoConnected()) return null;
  const [configDoc, userCount] = await Promise.all([
    SystemConfigModel.findOne({ key: "singleton" }).lean(),
    UserModel.countDocuments()
  ]);
  if (!configDoc || userCount === 0) {
    return null;
  }
  const [
    users,
    menuItems,
    orders,
    coupons,
    deliveryPartners,
    deliveryNotices,
    ingredients,
    recipes,
    suppliers,
    expenses,
    auditLogs,
    supportTickets,
    stories,
    banners,
    referrals,
    communityPosts,
    ideas,
    projects,
    agreements,
    challenges,
    messages,
    notifications,
    activities,
    heroSlides,
    musicLibrary,
    sessions,
    campaignMembers,
    campaignRewards,
    rewardPayouts,
    campaignAuditLogs,
    notificationPreferences,
    notificationSubscriptions,
    ippApplications,
    ippReferralClicks,
    ippCommissions,
    ippPayouts,
    ippMarketingAssets,
    ippAuditLogs,
    visitorEvents
  ] = await Promise.all([
    UserModel.find().lean(),
    MenuItemModel.find().lean(),
    OrderModel.find().lean(),
    CouponModel.find().lean(),
    DeliveryPartnerModel.find().lean(),
    DeliveryNoticeModel.find().lean(),
    IngredientModel.find().lean(),
    RecipeMappingModel.find().lean(),
    SupplierModel.find().lean(),
    ExpenseEntryModel.find().lean(),
    AuditLogModel.find().lean(),
    SupportTicketModel.find().lean(),
    TapriStoryModel.find().lean(),
    PromoBannerModel.find().lean(),
    ReferralRecordModel.find().lean(),
    CommunityPostModel.find().lean(),
    IdeaModel.find().lean(),
    ProjectModel.find().lean(),
    AgreementModel.find().lean(),
    ChallengeModel.find().lean(),
    DirectMessageModel.find().lean(),
    UserNotificationModel.find().lean(),
    ActivityLogModel.find().lean(),
    HeroSlideModel.find().lean(),
    MusicTrackModel.find().lean(),
    SessionModel.find().lean(),
    CampaignMemberModel.find().lean(),
    CampaignRewardModel.find().lean(),
    RewardPayoutModel.find().lean(),
    CampaignAuditLogModel.find().lean(),
    NotificationPreferenceModel.find().lean(),
    NotificationSubscriptionModel.find().lean(),
    IppApplicationModel.find().lean(),
    IppReferralClickModel.find().lean(),
    IppCommissionModel.find().lean(),
    IppPayoutModel.find().lean(),
    IppMarketingAssetModel.find().lean(),
    IppAuditLogModel.find().lean(),
    VisitorEventModel.find().lean()
  ]);
  const rawState = {
    storeSettings: configDoc.storeSettings,
    festivalTheme: configDoc.festivalTheme,
    integrations: configDoc.integrations,
    chaiClubCampaign: configDoc.chaiClubCampaign,
    ippSettings: configDoc.ippSettings,
    users: stripMongoMeta(users),
    menuItems: stripMongoMeta(menuItems),
    orders: stripMongoMeta(orders),
    coupons: stripMongoMeta(coupons),
    deliveryPartners: stripMongoMeta(deliveryPartners),
    deliveryNotices: stripMongoMeta(deliveryNotices),
    ingredients: stripMongoMeta(ingredients),
    recipes: stripMongoMeta(recipes),
    suppliers: stripMongoMeta(suppliers),
    expenses: stripMongoMeta(expenses),
    auditLogs: stripMongoMeta(auditLogs),
    supportTickets: stripMongoMeta(supportTickets),
    stories: stripMongoMeta(stories),
    banners: stripMongoMeta(banners),
    referrals: stripMongoMeta(referrals),
    communityPosts: stripMongoMeta(communityPosts),
    ideas: stripMongoMeta(ideas),
    projects: stripMongoMeta(projects),
    agreements: stripMongoMeta(agreements),
    challenges: stripMongoMeta(challenges),
    messages: stripMongoMeta(messages),
    notifications: stripMongoMeta(notifications),
    activities: stripMongoMeta(activities),
    heroSlides: stripMongoMeta(heroSlides),
    musicLibrary: stripMongoMeta(musicLibrary),
    sessions: stripMongoMeta(sessions),
    campaignMembers: stripMongoMeta(campaignMembers),
    campaignRewards: stripMongoMeta(campaignRewards),
    rewardPayouts: stripMongoMeta(rewardPayouts),
    campaignAuditLogs: stripMongoMeta(campaignAuditLogs),
    notificationPreferences: stripMongoMeta(notificationPreferences),
    notificationSubscriptions: stripMongoMeta(notificationSubscriptions),
    ippApplications: stripMongoMeta(ippApplications),
    ippReferralClicks: stripMongoMeta(ippReferralClicks),
    ippCommissions: stripMongoMeta(ippCommissions),
    ippPayouts: stripMongoMeta(ippPayouts),
    ippMarketingAssets: stripMongoMeta(ippMarketingAssets),
    ippAuditLogs: stripMongoMeta(ippAuditLogs),
    visitorEvents: stripMongoMeta(visitorEvents)
  };
  return normalizeDatabaseState(rawState);
}
class StoreManager {
  db;
  mongoSyncQueue = Promise.resolve();
  persistQueue = Promise.resolve();
  persistTimer = null;
  persistDirty = false;
  mongoDirty = false;
  dirtyCollections = new Set();
  activeWriteKeys = new Map();
  lastSyncedCollectionHashes = new Map();
  lastSyncedDocHashes = new Map();
  lastSyncedConfigHashes = new Map();
  localSyncVersions = {};
  hydrationDone = false;
  hydratedFromMongo = false;
  lastSyncError = null;
  lastRemotePullAt = null;
  remotePullTimer = null;
  remotePullInFlight = false;
  remoteUpdateHandlers = new Set();
  readyPromise = null;
  resolveReady = null;
  constructor() {
    this.db = this.load();
    this.captureBaseline(this.db);
    this.readyPromise = new Promise((resolve) => {
      this.resolveReady = resolve;
    });
    onMongoReconnect(() => {
      if (!this.hydrationDone) return;
      void (async () => {
        // Always pull newer remote versions FIRST before flushing only locally-dirty collections.
        await this.pullRemoteChanges();
        if (this.dirtyCollections.size > 0) {
          const pendingKeys = [...this.dirtyCollections];
          console.log(`[MERN SYNC] Reconnected — resyncing dirty keys only: ${pendingKeys.join(", ")}`);
          await this.enqueueMongoWrite({ collections: pendingKeys });
        }
      })();
    });
  }
  onRemoteUpdate(handler) {
    if (typeof handler === "function") {
      this.remoteUpdateHandlers.add(handler);
    }
  }
  waitForHydration(timeoutMs = 8000) {
    if (this.hydrationDone || !this.readyPromise) return Promise.resolve(this.hydrationDone);
    return Promise.race([
      this.readyPromise,
      new Promise((resolve) => {
        const t = setTimeout(() => resolve(this.hydrationDone), timeoutMs);
        if (typeof t.unref === "function") t.unref();
      })
    ]);
  }
  getSyncDiagnostics() {
    return {
      instanceId: SYNC_INSTANCE_ID,
      hydratedFromMongo: this.hydratedFromMongo,
      hydrationDone: this.hydrationDone,
      dirtyCollections: [...this.dirtyCollections],
      lastSyncError: this.lastSyncError,
      lastRemotePullAt: this.lastRemotePullAt
    };
  }
  captureBaseline(state) {
    if (!state || typeof state !== "object") return;
    for (const key of SYSTEM_CONFIG_KEYS) {
      if (state[key] !== void 0) {
        this.lastSyncedConfigHashes.set(key, hashSyncValue(state[key]));
      }
    }
    for (const [key, spec] of Object.entries(COLLECTION_SYNC_SPECS)) {
      const arr = Array.isArray(state[key]) ? state[key] : [];
      this.lastSyncedCollectionHashes.set(key, hashSyncValue(arr));
      this.lastSyncedDocHashes.set(key, buildDocHashMap(arr, spec[1] || "id"));
    }
  }
  detectChangedKeys(state, includeMusic = true) {
    const changed = [];
    for (const key of SYSTEM_CONFIG_KEYS) {
      if (state[key] === void 0) continue;
      if (this.lastSyncedConfigHashes.get(key) !== hashSyncValue(state[key])) {
        changed.push(key);
      }
    }
    for (const key of Object.keys(COLLECTION_SYNC_SPECS)) {
      if (key === "musicLibrary" && !includeMusic) continue;
      if (!Array.isArray(state[key])) continue;
      if (this.lastSyncedCollectionHashes.get(key) !== hashSyncValue(state[key])) {
        changed.push(key);
      }
    }
    return changed;
  }
  applyRemotePullResults(pulledKeys, configDoc, fetchedCollections) {
    const updatedKeys = [];
    for (const key of pulledKeys) {
      if (this.dirtyCollections.has(key) || this.activeWriteKeys.has(key)) continue;
      if (SYSTEM_CONFIG_KEYS.has(key)) {
        if (configDoc && configDoc[key] !== void 0) {
          this.db[key] = JSON.parse(JSON.stringify(configDoc[key]));
          this.lastSyncedConfigHashes.set(key, hashSyncValue(this.db[key]));
          updatedKeys.push(key);
        }
      } else if (fetchedCollections[key]) {
        const spec = COLLECTION_SYNC_SPECS[key];
        const cleanDocs = stripMongoMeta(fetchedCollections[key]);
        this.db[key] = cleanDocs;
        this.lastSyncedCollectionHashes.set(key, hashSyncValue(cleanDocs));
        this.lastSyncedDocHashes.set(key, buildDocHashMap(cleanDocs, spec[1] || "id"));
        updatedKeys.push(key);
      }
    }
    return updatedKeys;
  }
  startRemoteSyncLoop() {
    if (this.remotePullTimer) return;
    this.remotePullTimer = setInterval(() => {
      if (!this.hydrationDone || !this.hydratedFromMongo || !isMongoConnected()) return;
      void this.pullRemoteChanges();
    }, 10000);
    if (typeof this.remotePullTimer.unref === "function") this.remotePullTimer.unref();
  }
  async pullRemoteChanges() {
    if (this.remotePullInFlight || !this.hydratedFromMongo || !isMongoConnected()) return [];
    this.remotePullInFlight = true;
    try {
      const remoteVersions = await readSyncMetaVersions();
      if (!remoteVersions) return [];
      const staleKeys = [];
      for (const [key, verRaw] of Object.entries(remoteVersions)) {
        const remoteVer = Number(verRaw || 0);
        const localVer = Number(this.localSyncVersions[key] || 0);
        if (remoteVer > localVer) {
          if (!SYSTEM_CONFIG_KEYS.has(key) && !COLLECTION_SYNC_SPECS[key]) continue;
          if (this.dirtyCollections.has(key) || this.activeWriteKeys.has(key)) continue;
          staleKeys.push(key);
        }
      }
      this.lastRemotePullAt = new Date().toISOString();
      if (staleKeys.length === 0) return [];

      const needConfig = staleKeys.some((k) => SYSTEM_CONFIG_KEYS.has(k));
      const colKeys = staleKeys.filter((k) => Boolean(COLLECTION_SYNC_SPECS[k]));
      const fetchedCollections = {};
      const [configDoc] = await Promise.all([
        needConfig ? SystemConfigModel.findOne({ key: "singleton" }).lean() : Promise.resolve(null),
        ...colKeys.map(async (key) => {
          const info = getCollectionModel(key);
          if (!info) return;
          fetchedCollections[key] = await info.model.find().lean();
        })
      ]);

      const updatedKeys = this.applyRemotePullResults(staleKeys, configDoc, fetchedCollections);
      for (const key of updatedKeys) {
        this.localSyncVersions[key] = Number(remoteVersions[key] || 0);
      }
      if (updatedKeys.length > 0) {
        this.schedulePersist();
        console.log(`[MERN SYNC] Pulled newer MongoDB updates: ${updatedKeys.join(", ")}`);
        for (const fn of this.remoteUpdateHandlers) {
          try {
            fn(updatedKeys);
          } catch {
            // ignore listener error
          }
        }
      }
      return updatedKeys;
    } catch (err) {
      console.warn("[MERN SYNC] Remote pull warning:", err instanceof Error ? err.message : err);
      return [];
    } finally {
      this.remotePullInFlight = false;
    }
  }
  async initDatabase() {
    const connected = await connectMongo();
    if (!connected) {
      this.hydrationDone = true;
      this.hydratedFromMongo = false;
      if (this.resolveReady) this.resolveReady(false);
      return "json";
    }
    try {
      const existingMongoState = await readFullStateFromMongo();
      if (existingMongoState) {
        // CRITICAL: ALWAYS hydrate from existing MongoDB on boot.
        // Never overwrite a live MongoDB database with ephemeral container db.json / seed data!
        this.db = existingMongoState;
        this.hydratedFromMongo = true;
        this.dirtyCollections.clear();
        this.mongoDirty = false;
        this.lastSyncError = null;
        this.captureBaseline(this.db);
        const versions = await readSyncMetaVersions().catch(() => null);
        this.localSyncVersions = versions && typeof versions === "object" ? { ...versions } : {};
        this.persist(this.db);
        this.startRemoteSyncLoop();
        console.log("[MERN DB] Hydrated database state from MongoDB collections.");
      } else {
        const res = await writeFullStateToMongo(this.db, { syncMusic: true, fullReplace: true });
        if (res.ok) {
          this.hydratedFromMongo = true;
          this.dirtyCollections.clear();
          this.mongoDirty = false;
          this.lastSyncError = null;
          this.captureBaseline(this.db);
          if (res.metaVersions) {
            this.localSyncVersions = { ...res.metaVersions };
          }
          this.startRemoteSyncLoop();
          console.log("[MERN DB] Seeded initial records into empty MongoDB collections.");
        } else {
          this.mongoDirty = true;
          this.lastSyncError = res.error || "Initial MongoDB sync failed";
        }
      }
      this.hydrationDone = true;
      if (this.resolveReady) this.resolveReady(true);
      return "mongodb";
    } catch (err) {
      this.hydrationDone = true;
      if (this.resolveReady) this.resolveReady(false);
      console.warn("[MERN DB] MongoDB hydration warning:", err instanceof Error ? err.message : err);
      return "json";
    }
  }
  load() {
    try {
      if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true });
      }
      if (fs.existsSync(DB_FILE)) {
        const raw = fs.readFileSync(DB_FILE, "utf-8");
        const parsed = JSON.parse(raw);
        if (parsed && Array.isArray(parsed.users) && Array.isArray(parsed.heroSlides) && Array.isArray(parsed.musicLibrary) && parsed.users.some((u) => u.email.endsWith("@chuskify.live") || u.email.endsWith("@chuskify.in") || u.email.endsWith("@chaipecharcha.in"))) {
          return normalizeDatabaseState(parsed);
        }
      }
    } catch {
    }
    const seed = createInitialSeed();
    this.persist(seed);
    return seed;
  }
  schedulePersist() {
    this.persistDirty = true;
    if (this.persistTimer) return;
    this.persistTimer = setTimeout(() => {
      this.persistTimer = null;
      if (!this.persistDirty) return;
      this.persistDirty = false;
      this.persistQueue = this.persistQueue
        .then(() => this.persistAsync(this.db))
        .catch((err) => {
          console.warn("[MERN DB] Disk persist error:", err instanceof Error ? err.message : err);
        });
    }, 250);
  }
  async flush() {
    if (this.persistTimer) {
      clearTimeout(this.persistTimer);
      this.persistTimer = null;
    }
    if (this.persistDirty) {
      this.persistDirty = false;
      this.persist(this.db);
    }
    if (this.dirtyCollections.size > 0 && isMongoConnected()) {
      await this.saveNow({ collections: [...this.dirtyCollections] });
    }
    await Promise.allSettled([this.persistQueue, this.mongoSyncQueue]);
  }
  buildMongoSnapshot(options = {}) {
    const explicitCollections = Array.isArray(options.collections) && options.collections.length > 0
      ? [...new Set(options.collections)]
      : null;
    const includeMusic = explicitCollections
      ? explicitCollections.includes("musicLibrary")
      : Boolean(options.syncMusic);

    // CRITICAL FIX:
    // When store.save() is called without explicit collections (legacy call sites),
    // NEVER clone & overwrite all 39 collections from RAM.
    // Diff against lastSynced*Hashes so ONLY collections/config keys actually modified locally are written!
    const targetCollections = explicitCollections
      ? explicitCollections.filter((k) => SYSTEM_CONFIG_KEYS.has(k) || Boolean(COLLECTION_SYNC_SPECS[k]))
      : [...new Set([...this.detectChangedKeys(this.db, includeMusic), ...this.dirtyCollections])]
          .filter((k) => k !== "musicLibrary" || includeMusic || this.dirtyCollections.has("musicLibrary"));

    const snapshot = {};
    for (const key of targetCollections) {
      if (this.db[key] !== void 0) {
        snapshot[key] = JSON.parse(JSON.stringify(this.db[key]));
      }
    }
    return {
      snapshot,
      targetCollections,
      syncMusic: targetCollections.includes("musicLibrary")
    };
  }
  enqueueMongoWrite(options = {}) {
    if (options.diskOnly) {
      return Promise.resolve({ ok: true, skipped: true, mode: "disk-only", failedCollections: [] });
    }
    // Capture which keys changed right now BEFORE any async wait.
    const { snapshot, targetCollections, syncMusic } = this.buildMongoSnapshot(options);
    if (targetCollections.length === 0) {
      return Promise.resolve({ ok: true, skipped: true, mode: "no-changes", failedCollections: [] });
    }
    if (!isMongoConnected() || !this.hydrationDone) {
      for (const k of targetCollections) {
        this.dirtyCollections.add(k);
      }
      this.mongoDirty = this.dirtyCollections.size > 0;
      return Promise.resolve({ ok: true, skipped: true, mode: "json-pending-sync", failedCollections: [] });
    }

    for (const k of targetCollections) {
      this.activeWriteKeys.set(k, (this.activeWriteKeys.get(k) || 0) + 1);
    }

    const releaseActiveKeys = () => {
      for (const k of targetCollections) {
        const next = (this.activeWriteKeys.get(k) || 0) - 1;
        if (next <= 0) this.activeWriteKeys.delete(k);
        else this.activeWriteKeys.set(k, next);
      }
    };

    const writePromise = this.mongoSyncQueue
      .catch(() => {})
      .then(async () => {
        try {
          const result = await writeFullStateToMongo(snapshot, {
            syncMusic,
            collections: targetCollections,
            prevDocMaps: this.lastSyncedDocHashes,
            prevConfigHashes: this.lastSyncedConfigHashes,
            fullReplace: Boolean(options.fullReplace)
          });

          // Update baseline hashes for every collection/config key that succeeded!
          for (const [key, docMap] of Object.entries(result.updatedDocMaps || {})) {
            this.lastSyncedDocHashes.set(key, docMap);
          }
          for (const [key, hash] of Object.entries(result.updatedCollectionHashes || {})) {
            this.lastSyncedCollectionHashes.set(key, hash);
            this.dirtyCollections.delete(key);
          }
          for (const [key, hash] of Object.entries(result.updatedConfigHashes || {})) {
            this.lastSyncedConfigHashes.set(key, hash);
            this.dirtyCollections.delete(key);
          }
          if (result.metaVersions && typeof result.metaVersions === "object") {
            for (const key of result.changedKeys || []) {
              const v = Number(result.metaVersions[key] || 0);
              if (v > Number(this.localSyncVersions[key] || 0)) {
                this.localSyncVersions[key] = v;
              }
            }
          }

          if (result.ok) {
            this.mongoDirty = this.dirtyCollections.size > 0;
            if (!this.mongoDirty) this.lastSyncError = null;
            return { ...result, mode: "mongodb" };
          }
          for (const k of result.failedLogicalKeys || targetCollections) {
            this.dirtyCollections.add(k);
          }
          this.mongoDirty = this.dirtyCollections.size > 0;
          this.lastSyncError = result.error || "MongoDB sync failed";
          return { ...result, mode: "mongodb-error" };
        } finally {
          releaseActiveKeys();
        }
      })
      .catch((err) => {
        const msg = err instanceof Error ? err.message : String(err);
        for (const k of targetCollections) {
          this.dirtyCollections.add(k);
        }
        releaseActiveKeys();
        this.mongoDirty = this.dirtyCollections.size > 0;
        this.lastSyncError = msg;
        console.warn("[MERN DB] Sync write error:", msg);
        return { ok: false, mode: "mongodb-error", failedCollections: targetCollections, error: msg };
      });
    this.mongoSyncQueue = writePromise;
    return writePromise;
  }
  save(options = {}) {
    this.schedulePersist();
    return this.enqueueMongoWrite(options);
  }
  async saveNow(options = {}) {
    if (this.persistTimer) {
      clearTimeout(this.persistTimer);
      this.persistTimer = null;
    }
    this.persistDirty = false;
    try {
      await this.persistAsync(this.db);
    } catch (err) {
      console.warn("[MERN DB] Disk persist error:", err instanceof Error ? err.message : err);
    }
    return this.enqueueMongoWrite(options);
  }
  async persistAsync(state) {
    await fs.promises.mkdir(DATA_DIR, { recursive: true });
    const tmpPath = `${DB_FILE}.tmp`;
    await fs.promises.writeFile(tmpPath, JSON.stringify(state), "utf-8");
    await fs.promises.rename(tmpPath, DB_FILE);
  }
  persist(state) {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmpPath = `${DB_FILE}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(state), "utf-8");
    fs.renameSync(tmpPath, DB_FILE);
  }
}
const store = new StoreManager();
export {
  ADMIN_ROLES,
  AGREEMENT_TEMPLATE_SECTIONS,
  DEFAULT_SOCIAL_LINKS,
  FESTIVAL_PRESETS,
  FIRST20_ALIAS_CODES,
  FIRST20_COUPON_CODE,
  ITN_MENU_VERSION,
  PROFESSIONAL_FIELDS,
  buildDefaultChaiClubCampaign,
  buildItnMenuItems,
  deriveCardExpiry,
  generateUniqueLoyaltyCardNumber,
  hashPassword,
  isAdminRole,
  sanitizeUser,
  store,
  verifyPassword
};
