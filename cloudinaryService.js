import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_FOLDER = "chuskify";
const MAX_BASE64_BYTES = 6_000_000;
const DATA_IMAGE_REGEX = /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=\s]+$/i;

function parseCloudinaryUrl(rawUrl) {
  const value = String(rawUrl || "").trim();
  const match = value.match(/^cloudinary:\/\/([^:@]+):([^@]+)@([^/?#]+)/i);
  if (!match) return null;
  return {
    apiKey: decodeURIComponent(match[1]),
    apiSecret: decodeURIComponent(match[2]),
    cloudName: decodeURIComponent(match[3])
  };
}

export function getCloudinaryConfig() {
  const fromUrl = parseCloudinaryUrl(process.env.CLOUDINARY_URL);
  const cloudName = String(process.env.CLOUDINARY_CLOUD_NAME || fromUrl?.cloudName || "").trim();
  const apiKey = String(process.env.CLOUDINARY_API_KEY || fromUrl?.apiKey || "").trim();
  const apiSecret = String(process.env.CLOUDINARY_API_SECRET || fromUrl?.apiSecret || "").trim();
  const folder = String(process.env.CLOUDINARY_FOLDER || DEFAULT_FOLDER)
    .trim()
    .replace(/[^a-zA-Z0-9/_-]/g, "") || DEFAULT_FOLDER;
  return {
    cloudName,
    apiKey,
    apiSecret,
    folder,
    configured: Boolean(cloudName && apiKey && apiSecret)
  };
}

export function getCloudinaryPublicStatus() {
  const cfg = getCloudinaryConfig();
  return {
    configured: cfg.configured,
    cloudName: cfg.configured ? cfg.cloudName : "",
    folder: cfg.folder
  };
}

export function isSafeRemoteAssetUrl(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || "").trim());
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return false;
    const host = parsed.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host === "127.0.0.1" ||
      host === "::1" ||
      host === "[::1]" ||
      host === "0.0.0.0" ||
      host.endsWith(".local") ||
      /^10\./.test(host) ||
      /^192\.168\./.test(host) ||
      /^169\.254\./.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function resolveLocalAssetPath(urlPath) {
  const raw = String(urlPath || "").trim();
  if (!raw || /^https?:\/\//i.test(raw) || raw.startsWith("data:")) return null;
  const cleanRel = raw.split("?")[0].replace(/^\/+/, "");
  if (cleanRel.includes("..")) return null;
  const subCandidates = [
    path.join("frontend/public", cleanRel),
    path.join("dist", cleanRel),
    path.join("frontend", cleanRel),
    path.join("public", cleanRel),
    cleanRel
  ];
  const roots = [...new Set([path.resolve(process.cwd()), REPO_ROOT])];
  for (const baseDir of roots) {
    for (const rel of subCandidates) {
      const resolved = path.resolve(baseDir, rel);
      if (resolved.startsWith(baseDir + path.sep) && fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
        return resolved;
      }
    }
  }
  return null;
}

export function isCloudinaryConfigured() {
  return getCloudinaryConfig().configured;
}

function buildCloudinarySignature(params, apiSecret) {
  const sorted = Object.keys(params)
    .filter((k) => params[k] !== undefined && params[k] !== null && String(params[k]) !== "")
    .sort()
    .map((k) => `${k}=${params[k]}`)
    .join("&");
  return crypto.createHash("sha1").update(`${sorted}${apiSecret}`).digest("hex");
}

function sanitizeFolderName(folderInput, fallbackFolder) {
  const cleaned = String(folderInput || fallbackFolder)
    .trim()
    .replace(/\.\./g, "")
    .replace(/[^a-zA-Z0-9/_-]/g, "")
    .replace(/^\/+|\/+$/g, "");
  return cleaned || fallbackFolder;
}

function sanitizePublicId(publicId) {
  if (!publicId) return undefined;
  const cleaned = String(publicId)
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, "_")
    .slice(0, 80);
  return cleaned || undefined;
}

function hasValidImageMagicBytes(buf, declaredMime = "") {
  if (!Buffer.isBuffer(buf) || buf.length < 12) return false;
  const mime = String(declaredMime || "").toLowerCase();
  const isPng = buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47;
  const isJpeg = buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  const isGif = buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38;
  const isWebp =
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP";
  if (mime === "png") return isPng;
  if (mime === "jpeg" || mime === "jpg") return isJpeg;
  if (mime === "gif") return isGif;
  if (mime === "webp") return isWebp;
  return isPng || isJpeg || isGif || isWebp;
}

/**
 * Signed server-side upload to Cloudinary REST API (no extra SDK dependency, works on Render Free & Paid).
 */
export async function uploadImageToCloudinary(fileDataUrlOrUrl, opts = {}) {
  const cfg = getCloudinaryConfig();
  if (!cfg.configured) {
    const err = new Error(
      "Cloudinary is not configured. Set CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY, and CLOUDINARY_API_SECRET in backend environment variables."
    );
    err.code = "CLOUDINARY_NOT_CONFIGURED";
    throw err;
  }

  const raw = String(fileDataUrlOrUrl || "").trim();
  const dataMatch = raw.match(/^data:image\/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+/=\s]+)$/i);
  const isDataUrl = Boolean(dataMatch);
  const isHttpsUrl = /^https?:\/\//i.test(raw);
  if (!isDataUrl && !isHttpsUrl) {
    const err = new Error("Only valid base64 PNG/JPEG/WEBP/GIF images or http/https image URLs can be uploaded.");
    err.code = "INVALID_IMAGE";
    throw err;
  }
  if (isHttpsUrl && !isSafeRemoteAssetUrl(raw)) {
    const err = new Error("Remote image URL blocked by security policy.");
    err.code = "UNSAFE_IMAGE_URL";
    throw err;
  }
  if (isDataUrl) {
    if (raw.length > MAX_BASE64_BYTES) {
      const err = new Error("Image file is too large (max ~4.5 MB).");
      err.code = "IMAGE_TOO_LARGE";
      throw err;
    }
    const headerSlice = Buffer.from(dataMatch[2].replace(/\s+/g, "").slice(0, 32), "base64");
    if (!hasValidImageMagicBytes(headerSlice, dataMatch[1])) {
      const err = new Error("Uploaded file content does not match a valid PNG, JPEG, WEBP, or GIF image signature.");
      err.code = "INVALID_IMAGE_SIGNATURE";
      throw err;
    }
  }

  const timestamp = Math.floor(Date.now() / 1000);
  const folder = sanitizeFolderName(opts.folder, cfg.folder);
  const publicId = sanitizePublicId(opts.publicId);

  const signParams = { folder, timestamp };
  if (publicId) {
    signParams.public_id = publicId;
    signParams.overwrite = "true";
  }
  const signature = buildCloudinarySignature(signParams, cfg.apiSecret);

  const form = new FormData();
  form.append("file", raw);
  form.append("api_key", cfg.apiKey);
  form.append("timestamp", String(timestamp));
  form.append("folder", folder);
  if (publicId) {
    form.append("public_id", publicId);
    form.append("overwrite", "true");
  }
  form.append("signature", signature);

  const endpoint = `https://api.cloudinary.com/v1_1/${encodeURIComponent(cfg.cloudName)}/image/upload`;
  const resp = await fetch(endpoint, {
    method: "POST",
    body: form,
    signal: AbortSignal.timeout(20000)
  });

  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data?.secure_url) {
    const err = new Error(data?.error?.message || `Cloudinary upload failed (${resp.status}).`);
    err.code = "CLOUDINARY_UPLOAD_FAILED";
    throw err;
  }

  return {
    url: data.secure_url,
    publicId: data.public_id || "",
    width: data.width || null,
    height: data.height || null,
    format: data.format || "",
    provider: "cloudinary"
  };
}

/**
 * Safely uploads a local image inside this workspace to Cloudinary.
 */
export async function uploadLocalFileToCloudinary(filePathInput, opts = {}) {
  const rawPath = String(filePathInput || "");
  const roots = [...new Set([path.resolve(process.cwd()), REPO_ROOT])];
  let resolved = null;
  for (const baseDir of roots) {
    const candidate = path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(baseDir, rawPath);
    if (candidate.startsWith(baseDir + path.sep) && fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      resolved = candidate;
      break;
    }
  }
  if (!resolved) {
    throw new Error("Local image file not found.");
  }
  const ext = path.extname(resolved).toLowerCase().replace(".", "");
  const mime = ext === "jpg" || ext === "jpeg" ? "image/jpeg" : ext === "webp" ? "image/webp" : ext === "gif" ? "image/gif" : "image/png";
  const b64 = fs.readFileSync(resolved).toString("base64");
  return uploadImageToCloudinary(`data:${mime};base64,${b64}`, opts);
}

/**
 * Helper for existing routes: if input is a base64 data URL and Cloudinary is configured,
 * upload it and return the secure Cloudinary CDN URL; otherwise keep the original safe value.
 */
export async function maybeUploadDataUrlToCloudinary(value, opts = {}) {
  const raw = String(value || "").trim();
  if (!DATA_IMAGE_REGEX.test(raw) || !isCloudinaryConfigured()) {
    return raw;
  }
  try {
    const result = await uploadImageToCloudinary(raw, opts);
    return result.url;
  } catch (err) {
    console.warn(`[Cloudinary] Fallback keeping inline image: ${err?.message || err}`);
    return raw;
  }
}

export { buildCloudinarySignature };
