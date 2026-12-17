import mongoose, { Schema } from "mongoose";
function buildEntityModel(modelName, collectionName, primaryKey = "id", extraIndexFields = []) {
  if (mongoose.models[modelName]) {
    return mongoose.models[modelName];
  }
  const schemaFields = {
    [primaryKey]: { type: String, required: true, unique: true, index: true }
  };
  for (const field of extraIndexFields) {
    schemaFields[field] = { type: Schema.Types.Mixed, index: true };
  }
  const schema = new Schema(schemaFields, {
    collection: collectionName,
    strict: false,
    versionKey: false,
    minimize: false,
    timestamps: false
  });
  return mongoose.model(modelName, schema);
}
const SystemConfigModel = buildEntityModel("SystemConfig", "systemconfigs", "key");
const UserModel = buildEntityModel("User", "users", "id", ["username", "email", "phone", "role"]);
const MenuItemModel = buildEntityModel("MenuItem", "menuitems", "id", ["sku", "category"]);
const OrderModel = buildEntityModel("Order", "orders", "id", ["orderNumber", "status", "customerPhone", "deliveryPartnerId"]);
const CouponModel = buildEntityModel("Coupon", "coupons", "id", ["code"]);
const DeliveryPartnerModel = buildEntityModel("DeliveryPartner", "deliverypartners", "id", ["phone", "isOnline"]);
const DeliveryNoticeModel = buildEntityModel("DeliveryNotice", "deliverynotices", "id");
const IngredientModel = buildEntityModel("Ingredient", "ingredients", "id");
const RecipeMappingModel = buildEntityModel("RecipeMapping", "recipemappings", "menuItemId");
const SupplierModel = buildEntityModel("Supplier", "suppliers", "id");
const ExpenseEntryModel = buildEntityModel("ExpenseEntry", "expenseentries", "id");
const AuditLogModel = buildEntityModel("AuditLog", "auditlogs", "id");
const SupportTicketModel = buildEntityModel("SupportTicket", "supporttickets", "id", ["ticketNumber", "status"]);
const TapriStoryModel = buildEntityModel("TapriStory", "tapristories", "id");
const PromoBannerModel = buildEntityModel("PromoBanner", "promobanners", "id");
const ReferralRecordModel = buildEntityModel("ReferralRecord", "referralrecords", "id");
const CommunityPostModel = buildEntityModel("CommunityPost", "communityposts", "id", ["authorId"]);
const IdeaModel = buildEntityModel("Idea", "ideas", "id", ["authorId", "status"]);
const ProjectModel = buildEntityModel("Project", "projects", "id", ["ownerId", "status"]);
const AgreementModel = buildEntityModel("Agreement", "agreements", "id", ["projectId"]);
const ChallengeModel = buildEntityModel("Challenge", "challenges", "id", ["status"]);
const DirectMessageModel = buildEntityModel("DirectMessage", "directmessages", "id");
const UserNotificationModel = buildEntityModel("UserNotification", "usernotifications", "id", ["userId"]);
const ActivityLogModel = buildEntityModel("ActivityLog", "activitylogs", "id", ["userId", "area"]);
const HeroSlideModel = buildEntityModel("HeroSlide", "heroslides", "id");
const MusicTrackModel = buildEntityModel("MusicTrack", "musictracks", "id");
const SessionModel = buildEntityModel("AuthSession", "authsessions", "id", ["tokenHash", "userId", "expiresAt"]);
export {
  ActivityLogModel,
  AgreementModel,
  AuditLogModel,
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
  MenuItemModel,
  MusicTrackModel,
  OrderModel,
  ProjectModel,
  PromoBannerModel,
  RecipeMappingModel,
  ReferralRecordModel,
  SessionModel,
  SupplierModel,
  SupportTicketModel,
  SystemConfigModel,
  TapriStoryModel,
  UserModel,
  UserNotificationModel
};
