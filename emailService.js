import nodemailer from "nodemailer";

const DEFAULT_EXPIRY_MINUTES = 5;
const DEFAULT_COOLDOWN_SECONDS = 60;
const DEFAULT_MAX_ATTEMPTS = 5;

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function getOtpPolicy() {
  const expiryMinutes = Math.max(1, Math.min(30, Number(process.env.OTP_EXPIRY_MINUTES) || DEFAULT_EXPIRY_MINUTES));
  const cooldownSeconds = Math.max(15, Math.min(300, Number(process.env.OTP_RESEND_COOLDOWN_SECONDS) || DEFAULT_COOLDOWN_SECONDS));
  const maxAttempts = Math.max(3, Math.min(10, Number(process.env.OTP_MAX_ATTEMPTS) || DEFAULT_MAX_ATTEMPTS));
  return {
    expiryMinutes,
    expiryMs: expiryMinutes * 60 * 1000,
    cooldownSeconds,
    cooldownMs: cooldownSeconds * 1000,
    maxAttempts
  };
}

function maskEmail(email) {
  const raw = String(email || "").trim();
  const atIdx = raw.indexOf("@");
  if (atIdx <= 0) return "";
  const local = raw.slice(0, atIdx);
  const domain = raw.slice(atIdx + 1);
  if (local.length <= 2) return `${local[0] || "*"}*@${domain}`;
  return `${local.slice(0, 2)}${"*".repeat(Math.min(6, local.length - 2))}@${domain}`;
}

function getEmailProvider() {
  const explicit = String(process.env.EMAIL_PROVIDER || "").trim().toLowerCase();
  if (explicit === "brevo" || explicit === "gmail") return explicit;
  if (process.env.BREVO_API_KEY && !process.env.SMTP_PASS) return "brevo";
  return "gmail";
}

function getEmailConfigStatus() {
  const provider = getEmailProvider();
  if (provider === "brevo") {
    const configured = Boolean(process.env.BREVO_API_KEY && (process.env.EMAIL_FROM || process.env.SMTP_USER));
    return { provider, configured };
  }
  const user = String(process.env.SMTP_USER || "").trim();
  const pass = String(process.env.SMTP_PASS || "").trim();
  return { provider, configured: Boolean(user && pass) };
}

function formatOtpForEmail(otp) {
  const digits = String(otp || "").replace(/\D/g, "");
  return digits.length === 6 ? `${digits.slice(0, 3)} ${digits.slice(3)}` : digits;
}

function buildOtpEmailContent({ name, otp, expiryMinutes }) {
  const safeName = escapeHtml(name || "there");
  const spacedOtp = escapeHtml(formatOtpForEmail(otp));
  const brandName = escapeHtml(process.env.EMAIL_FROM_NAME || "CHUSKIFY");
  const safeExpiry = escapeHtml(expiryMinutes);

  const subject = `${formatOtpForEmail(otp)} is your Chuskify verification code`;
  const text = [
    `${process.env.EMAIL_FROM_NAME || "CHUSKIFY"} — Email Verification`,
    "",
    `Hi ${name || "there"},`,
    "Welcome to Chuskify! Apna email verify karne ke liye neeche diya OTP enter karein:",
    "",
    `OTP: ${formatOtpForEmail(otp)}`,
    `Valid for ${expiryMinutes} minutes.`,
    "",
    "Agar aapne account create nahi kiya hai, toh is email ko ignore karein."
  ].join("\n");

  const rawLogoUrl = String(process.env.CHUSKIFY_LOGO_URL || "").trim();
  const safeLogoHtml = /^https:\/\//i.test(rawLogoUrl)
    ? `<img src="${escapeHtml(rawLogoUrl)}" alt="${brandName}" width="160" style="display:block;margin:0 auto;max-width:160px;height:auto;border:0;" />`
    : `<div style="font-size:24px;font-weight:800;letter-spacing:0.08em;color:#FFFFFF;">${brandName}</div>`;

  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>${brandName} Email Verification</title>
  </head>
  <body style="margin:0;padding:0;background-color:#F8FAFC;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0F172A;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="padding:32px 16px;background-color:#F8FAFC;">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:480px;background-color:#FFFFFF;border:1px solid #E2E8F0;border-radius:20px;overflow:hidden;box-shadow:0 10px 30px rgba(15,23,42,0.06);">
            <tr>
              <td style="background:#0F172A;padding:26px 28px;text-align:center;border-bottom:3px solid #00C885;">
                ${safeLogoHtml}
                <div style="font-size:11px;color:#6EE7B7;letter-spacing:0.12em;text-transform:uppercase;margin-top:8px;font-weight:600;">Email Verification</div>
              </td>
            </tr>
            <tr>
              <td style="padding:32px 28px 28px 28px;text-align:center;">
                <h1 style="margin:0 0 12px 0;font-size:20px;font-weight:700;color:#0F172A;">Verify your email address</h1>
                <p style="margin:0 0 24px 0;font-size:14px;line-height:1.6;color:#475569;">
                  Hi ${safeName}, Welcome to Chuskify! Apna email verify karne ke liye neeche diya OTP enter karein.
                </p>
                <div style="font-size:11px;font-weight:700;letter-spacing:0.14em;color:#059669;text-transform:uppercase;margin-bottom:8px;">
                  Your Verification Code
                </div>
                <div style="display:inline-block;padding:16px 28px;background-color:#ECFDF5;border:2px dashed #10B981;border-radius:14px;font-size:32px;font-weight:800;letter-spacing:0.18em;color:#065F46;font-family:'Courier New',monospace;">
                  ${spacedOtp}
                </div>
                <p style="margin:18px 0 0 0;font-size:13px;font-weight:600;color:#059669;">
                  Valid for ${safeExpiry} minutes
                </p>
                <p style="margin:24px 0 0 0;font-size:12px;line-height:1.5;color:#64748B;border-top:1px solid #F1F5F9;padding-top:18px;">
                  Agar aapne account create nahi kiya hai, toh is email ko ignore karein.
                </p>
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>`;

  return { subject, text, html };
}

let cachedSmtpTransport = null;
let cachedSmtpKey = "";

function getSmtpTransporter() {
  const host = String(process.env.SMTP_HOST || "smtp.gmail.com").trim();
  const port = Number(process.env.SMTP_PORT || 587);
  const user = String(process.env.SMTP_USER || "").trim();
  const pass = String(process.env.SMTP_PASS || "").trim();
  const secure = String(process.env.SMTP_SECURE || "").toLowerCase() === "true" || port === 465;

  const key = `${host}:${port}:${secure}:${user}`;
  if (cachedSmtpTransport && cachedSmtpKey === key) return cachedSmtpTransport;

  cachedSmtpTransport = nodemailer.createTransport({
    host,
    port,
    secure,
    auth: { user, pass },
    connectionTimeout: 10000,
    greetingTimeout: 10000,
    socketTimeout: 15000
  });
  cachedSmtpKey = key;
  return cachedSmtpTransport;
}

async function sendViaGmailSmtp({ to, subject, text, html }) {
  const user = String(process.env.SMTP_USER || "").trim();
  const pass = String(process.env.SMTP_PASS || "").trim();
  if (!user || !pass) {
    const err = new Error("Email service is not configured. Set SMTP_USER and SMTP_PASS (Google App Password) in backend environment variables.");
    err.code = "EMAIL_NOT_CONFIGURED";
    throw err;
  }
  const fromEmail = String(process.env.EMAIL_FROM || user).trim();
  const fromName = String(process.env.EMAIL_FROM_NAME || "Chuskify").trim();
  const transporter = getSmtpTransporter();
  const info = await transporter.sendMail({
    from: `"${fromName.replace(/"/g, "")}" <${fromEmail}>`,
    to,
    subject,
    text,
    html
  });
  return { delivered: true, provider: "gmail", messageId: info?.messageId || "" };
}

async function sendViaBrevoApi({ to, name, subject, text, html }) {
  const apiKey = String(process.env.BREVO_API_KEY || "").trim();
  const fromEmail = String(process.env.EMAIL_FROM || process.env.SMTP_USER || "").trim();
  const fromName = String(process.env.EMAIL_FROM_NAME || "Chuskify").trim();
  if (!apiKey || !fromEmail) {
    const err = new Error("Brevo HTTPS API is not configured. Set BREVO_API_KEY and EMAIL_FROM in backend environment variables.");
    err.code = "EMAIL_NOT_CONFIGURED";
    throw err;
  }
  const resp = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: {
      accept: "application/json",
      "api-key": apiKey,
      "content-type": "application/json"
    },
    body: JSON.stringify({
      sender: { name: fromName, email: fromEmail },
      to: [{ email: to, name: name || undefined }],
      subject,
      textContent: text,
      htmlContent: html
    }),
    signal: AbortSignal.timeout(12000)
  });
  if (!resp.ok) {
    const errText = await resp.text().catch(() => "");
    const err = new Error(`Brevo API error (${resp.status}): ${errText.slice(0, 200)}`);
    err.code = "EMAIL_SEND_FAILED";
    throw err;
  }
  const data = await resp.json().catch(() => ({}));
  return { delivered: true, provider: "brevo", messageId: data?.messageId || "" };
}

export async function sendOtpEmail({ to, name, otp }) {
  const cleanTo = String(to || "").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanTo)) {
    const err = new Error("Invalid recipient email address.");
    err.code = "INVALID_EMAIL";
    throw err;
  }
  const { expiryMinutes } = getOtpPolicy();
  const { subject, text, html } = buildOtpEmailContent({ name, otp, expiryMinutes });
  const provider = getEmailProvider();

  try {
    if (provider === "brevo") {
      return await sendViaBrevoApi({ to: cleanTo, name, subject, text, html });
    }
    return await sendViaGmailSmtp({ to: cleanTo, subject, text, html });
  } catch (err) {
    const isTimeoutOrBlocked =
      err?.code === "ETIMEDOUT" ||
      err?.code === "ESOCKET" ||
      err?.code === "ECONNREFUSED" ||
      /timeout|timed out|greeting never received|connection closed/i.test(String(err?.message || ""));
    if (provider === "gmail" && isTimeoutOrBlocked) {
      const wrapped = new Error(
        "SMTP connection timed out. Render Free plans block outbound SMTP ports 465/587. Switch EMAIL_PROVIDER=brevo with BREVO_API_KEY (HTTPS) or upgrade Render to a Paid plan."
      );
      wrapped.code = "SMTP_BLOCKED_OR_TIMEOUT";
      throw wrapped;
    }
    throw err;
  }
}

export {
  buildOtpEmailContent,
  escapeHtml,
  getEmailConfigStatus,
  getEmailProvider,
  getOtpPolicy,
  maskEmail
};
