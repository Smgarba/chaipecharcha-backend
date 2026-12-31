const ALLOWED_ML_SIZES = ["100ml", "250ml", "500ml"];

const NON_ML_ITEM_IDS = new Set([
  "item_itn_extra_sugar",
  "item_itn_boil_water",
  "item_itn_water_bottle"
]);

function roundTo5(value) {
  return Math.round(value / 5) * 5;
}

function normalizeMlSize(rawSize) {
  if (typeof rawSize !== "string") return null;
  const cleaned = rawSize.trim().toLowerCase().replace(/\s+/g, "");
  return ALLOWED_ML_SIZES.includes(cleaned) ? cleaned : null;
}

function isMlEligibleItem(item) {
  if (!item || typeof item !== "object") return false;
  if (NON_ML_ITEM_IDS.has(String(item.id || ""))) return false;
  const cat = String(item.category || "").toLowerCase();
  const name = String(item.name || "").toLowerCase();
  if (!cat.includes("chai") && !cat.includes("beverage") && !cat.includes("drink") && !cat.includes("tea") && !cat.includes("coffee")) {
    return false;
  }
  if (name.includes("sugar") || name.includes("water") || name.includes("bottle") || name.includes("sachet")) {
    return false;
  }
  return true;
}

function getMlOptionsForItem(item) {
  if (!isMlEligibleItem(item)) return [];
  const base = Math.max(1, Number(item.price) || 0);
  const delta250 = Math.max(15, roundTo5(base * 2) - base);
  const delta500 = Math.max(35, roundTo5(base * 3.6) - base);
  return [
    { size: "100ml", label: "100 ml", subtitle: "Solo Kulhad", priceDelta: 0, totalPrice: base },
    { size: "250ml", label: "250 ml", subtitle: "Tall Mug", priceDelta: delta250, totalPrice: base + delta250 },
    { size: "500ml", label: "500 ml", subtitle: "Midnight Flask", priceDelta: delta500, totalPrice: base + delta500 }
  ];
}

function getMlPriceDelta(item, rawSize) {
  const size = normalizeMlSize(rawSize);
  if (!size || !isMlEligibleItem(item)) {
    return { mlSize: null, priceDelta: 0 };
  }
  const options = getMlOptionsForItem(item);
  const matched = options.find((opt) => opt.size === size);
  return matched
    ? { mlSize: matched.size, priceDelta: matched.priceDelta }
    : { mlSize: null, priceDelta: 0 };
}

export {
  ALLOWED_ML_SIZES,
  getMlOptionsForItem,
  getMlPriceDelta,
  isMlEligibleItem,
  normalizeMlSize
};
