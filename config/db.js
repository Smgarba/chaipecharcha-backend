import mongoose from "mongoose";
let mongoConnected = false;
let lastConnectionError = null;
let listenersBound = false;
const reconnectHandlers = new Set();

function bindConnectionListeners() {
  if (listenersBound) return;
  listenersBound = true;
  mongoose.connection.on("connected", () => {
    mongoConnected = true;
    lastConnectionError = null;
    for (const fn of reconnectHandlers) {
      try {
        fn();
      } catch {
        // ignore handler error
      }
    }
  });
  mongoose.connection.on("disconnected", () => {
    mongoConnected = false;
  });
  mongoose.connection.on("error", (err) => {
    lastConnectionError = err instanceof Error ? err.message : "MongoDB error";
  });
}

function onMongoReconnect(handler) {
  if (typeof handler === "function") {
    reconnectHandlers.add(handler);
  }
}

async function connectMongo() {
  const uri = process.env.MONGODB_URI?.trim();
  if (!uri) {
    mongoConnected = false;
    lastConnectionError = "MONGODB_URI not configured";
    return false;
  }
  bindConnectionListeners();
  if (mongoose.connection.readyState === 1) {
    mongoConnected = true;
    return true;
  }
  try {
    await mongoose.connect(uri, {
      serverSelectionTimeoutMS: 4500,
      maxPoolSize: 10
    });
    mongoConnected = true;
    lastConnectionError = null;
    console.log("[MERN DB] Connected to MongoDB successfully.");
    return true;
  } catch (err) {
    mongoConnected = false;
    lastConnectionError = err instanceof Error ? err.message : "MongoDB connection failed";
    console.warn("[MERN DB] MongoDB unavailable, using backend/data/db.json fallback.");
    return false;
  }
}
function isMongoConnected() {
  return mongoConnected && mongoose.connection.readyState === 1;
}
function getMongoStatus() {
  const connected = isMongoConnected();
  return {
    connected,
    readyState: mongoose.connection.readyState,
    database: connected ? "mongodb" : "local-json-fallback",
    ...connected ? {} : { note: lastConnectionError || "Set MONGODB_URI in .env to enable MongoDB persistence." }
  };
}
export {
  connectMongo,
  getMongoStatus,
  isMongoConnected,
  onMongoReconnect
};
