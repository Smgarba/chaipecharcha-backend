// Chuskify — Server-side Email OTP Delivery via Brevo HTTPS API
// Works on both Render Free & Paid plans (uses HTTPS port 443; no SMTP/nodemailer).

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
  return "brevo";
}

function getBrevoCredentials() {
  const apiKey = String(process.env.BREVO_API_KEY || "").trim();
  const fromEmail = String(process.env.EMAIL_FROM || process.env.BREVO_SENDER_EMAIL || "").trim();
  const fromName = String(process.env.EMAIL_FROM_NAME || process.env.BREVO_SENDER_NAME || "Chuskify").trim();
  return { apiKey, fromEmail, fromName };
}

function getEmailConfigStatus() {
  const { apiKey, fromEmail } = getBrevoCredentials();
  return {
    provider: "brevo",
    configured: Boolean(apiKey && fromEmail)
  };
}

function resolvePublicSiteUrl() {
  const candidates = [
    process.env.FRONTEND_URL,
    process.env.VITE_SITE_URL,
    process.env.PUBLIC_SITE_URL
  ];
  for (const raw of candidates) {
    const clean = String(raw || "").trim().replace(/\/+$/, "");
    if (/^https:\/\//i.test(clean) && !clean.includes("MY_APP_URL")) {
      return clean;
    }
  }
  return "https://chuskify.live";
}

function formatOtpForEmail(otp) {
  const digits = String(otp || "").replace(/\D/g, "");
  return digits.length === 6 ? `${digits.slice(0, 3)} ${digits.slice(3)}` : digits;
}

function buildOtpEmailContent({ name, otp, expiryMinutes }) {
  const safeName = escapeHtml(name || "there");
  const rawDigits = String(otp || "").replace(/\D/g, "");
  const safeRawDigits = escapeHtml(rawDigits);
  const spacedOtp = formatOtpForEmail(rawDigits);
  const brandName = escapeHtml(process.env.EMAIL_FROM_NAME || process.env.BREVO_SENDER_NAME || "Chuskify");
  const safeExpiry = escapeHtml(expiryMinutes);
  const siteUrl = resolvePublicSiteUrl();
  const safeSiteUrl = escapeHtml(siteUrl);
  const safeTermsUrl = escapeHtml(`${siteUrl}/terms`);
  const safeRefundUrl = escapeHtml(`${siteUrl}/refund-policy`);

  const subject = `${spacedOtp} is your Chuskify verification code`;
  const text = [
    `${process.env.EMAIL_FROM_NAME || "Chuskify"} — Email Verification`,
    "",
    `Hi ${name || "there"},`,
    `Welcome to Chuskify (${siteUrl})!`,
    "Apna email verify karne ke liye neeche diya 6-digit OTP copy karke enter karein:",
    "",
    `OTP: ${rawDigits}`,
    `Valid for ${expiryMinutes} minutes.`,
    "",
    "Verify & Claim +10 Wallet Coins after signing in.",
    "",
    "Agar aapne account create nahi kiya hai, toh is email ko ignore karein.",
    `Terms & Conditions: ${siteUrl}/terms`,
    `Refund Policy: ${siteUrl}/refund-policy`
  ].join("\n");

  const rawLogoUrl = String(process.env.CHUSKIFY_LOGO_URL || "").trim();
  const safeLogoHtml = /^https:\/\//i.test(rawLogoUrl)
    ? `<img src="${escapeHtml(rawLogoUrl)}" alt="${brandName}" width="160" style="display:block;margin:0 auto;max-width:160px;height:auto;border:0;" />`
    : `<div style="font-size:26px;font-weight:800;letter-spacing:0.06em;color:#FFFFFF;">${brandName}</div>`;

  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>${brandName} Email Verification</title>
  </head>
  <body style="margin:0;padding:0;background-color:#041812;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0F172A;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="padding:36px 16px;background:linear-gradient(180deg,#041812 0%,#06231C 100%);">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:500px;background-color:#FFFFFF;border:1px solid #D1FAE5;border-radius:24px;overflow:hidden;box-shadow:0 24px 60px rgba(0,0,0,0.45);">
            <tr>
              <td style="height:4px;background:linear-gradient(90deg,#10B981,#FCD34D,#FB7185);font-size:0;line-height:0;">&nbsp;</td>
            </tr>
            <tr>
              <td style="background:linear-gradient(135deg,#06231C,#0B241D);padding:28px 28px 24px 28px;text-align:center;">
                ${safeLogoHtml}
                <div style="font-size:11px;color:#FCD34D;letter-spacing:0.16em;text-transform:uppercase;margin-top:10px;font-weight:700;">
                  Email Verification &middot; +10 Wallet Coins
                </div>
              </td>
            </tr>
            <tr>
              <td style="padding:34px 28px 26px 28px;text-align:center;">
                <h1 style="margin:0 0 10px 0;font-size:22px;font-weight:800;color:#06231C;letter-spacing:-0.01em;">Verify your email address</h1>
                <p style="margin:0 0 24px 0;font-size:14px;line-height:1.6;color:#475569;">
                  Hi <strong style="color:#0F172A;">${safeName}</strong>, welcome to Chuskify! Apna account activate karne aur <strong style="color:#059669;">+10 Wallet Coins</strong> pane ke liye neeche diya 6-digit code copy karke paste karein.
                </p>

                <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="margin:0 auto;max-width:340px;background-color:#ECFDF5;border:2px dashed #10B981;border-radius:16px;">
                  <tr>
                    <td style="padding:18px 20px 10px 20px;text-align:center;">
                      <div style="font-size:10px;font-weight:700;letter-spacing:0.18em;color:#047857;text-transform:uppercase;margin-bottom:8px;">
                        One-Time Verification Code
                      </div>
                      <div style="display:inline-block;padding:10px 20px;background-color:#FFFFFF;border:1px solid #A7F3D0;border-radius:12px;font-size:32px;font-weight:800;letter-spacing:0.26em;color:#064E3B;font-family:'Courier New',Courier,monospace;user-select:all;-webkit-user-select:all;-moz-user-select:all;cursor:pointer;">${safeRawDigits}</div>
                      <div style="margin-top:10px;font-size:11px;font-weight:600;color:#059669;">
                        Tap or click the code once to select all &amp; copy (Ctrl+C / &#8984;+C)
                      </div>
                    </td>
                  </tr>
                  <tr>
                    <td style="padding:0 20px 14px 20px;text-align:center;font-size:11px;color:#64748B;">
                      Also readable as: <strong style="color:#064E3B;font-family:'Courier New',monospace;">${escapeHtml(spacedOtp)}</strong> &middot; Valid for <strong>${safeExpiry} minutes</strong>
                    </td>
                  </tr>
                </table>

                <table role="presentation" cellspacing="0" cellpadding="0" style="margin:24px auto 0 auto;">
                  <tr>
                    <td align="center" style="border-radius:12px;background:linear-gradient(180deg,#10B981,#047857);">
                      <a href="${safeSiteUrl}" target="_blank" rel="noopener noreferrer" style="display:inline-block;padding:13px 28px;font-size:13px;font-weight:700;color:#FFFFFF;text-decoration:none;border-radius:12px;">
                        Open Chuskify &amp; Verify
                      </a>
                    </td>
                  </tr>
                </table>

                <p style="margin:24px 0 0 0;font-size:12px;line-height:1.55;color:#64748B;border-top:1px solid #E2E8F0;padding-top:18px;">
                  Security note: Ye code kisi ke saath share na karein. Agar aapne account create nahi kiya hai, toh is email ko safely ignore karein.
                </p>
                <p style="margin:12px 0 0 0;font-size:11px;color:#64748B;">
                  <a href="${safeTermsUrl}" target="_blank" rel="noopener noreferrer" style="color:#059669;font-weight:600;text-decoration:underline;">Terms &amp; Conditions</a>
                  &nbsp;&middot;&nbsp;
                  <a href="${safeRefundUrl}" target="_blank" rel="noopener noreferrer" style="color:#059669;font-weight:600;text-decoration:underline;">Refund Policy</a>
                  &nbsp;&middot;&nbsp;
                  <a href="${safeSiteUrl}" target="_blank" rel="noopener noreferrer" style="color:#64748B;text-decoration:none;">chuskify.live</a>
                </p>
              </td>
            </tr>
          </table>
          <div style="margin-top:14px;font-size:11px;color:#A7F3D0;opacity:0.75;">
            &copy; ${new Date().getUTCFullYear()} Chuskify &middot; Indore, Madhya Pradesh
          </div>
        </td>
      </tr>
    </table>
  </body>
</html>`;

  return { subject, text, html };
}

async function sendViaBrevo({ to, name, subject, text, html, headers, includeErrorBody = false }) {
  const cleanTo = String(to || "").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanTo)) {
    const err = new Error("Invalid recipient email address.");
    err.code = "INVALID_EMAIL";
    throw err;
  }

  const { apiKey, fromEmail, fromName } = getBrevoCredentials();
  if (!apiKey || !fromEmail) {
    const err = new Error(
      "Brevo email service is not configured. Set BREVO_API_KEY and EMAIL_FROM in backend environment variables."
    );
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
      to: [{ email: cleanTo, name: name || undefined }],
      subject,
      textContent: text,
      htmlContent: html,
      ...(headers ? { headers } : {})
    }),
    signal: AbortSignal.timeout(12000)
  });

  if (!resp.ok) {
    const errText = includeErrorBody ? await resp.text().catch(() => "") : "";
    const detail = errText ? `: ${errText.slice(0, 200)}` : ".";
    const err = new Error(`Brevo API error (${resp.status})${detail}`);
    err.code = "EMAIL_SEND_FAILED";
    throw err;
  }

  const data = await resp.json().catch(() => ({}));
  return { delivered: true, provider: "brevo", messageId: data?.messageId || "" };
}

export async function sendOtpEmail({ to, name, otp }) {
  const { expiryMinutes } = getOtpPolicy();
  const { subject, text, html } = buildOtpEmailContent({ name, otp, expiryMinutes });
  return sendViaBrevo({ to, name, subject, text, html, includeErrorBody: true });
}

export async function sendMarketingEmail({ to, name, subject, text, html, unsubscribeUrl }) {
  const safeUnsub = /^https:\/\//i.test(String(unsubscribeUrl || "")) ? String(unsubscribeUrl) : "";
  const headers = safeUnsub
    ? {
        "List-Unsubscribe": `<${safeUnsub}>`,
        "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"
      }
    : undefined;
  return sendViaBrevo({
    to,
    name,
    subject: String(subject || "Chuskify Update").slice(0, 180),
    text: String(text || ""),
    html: String(html || ""),
    headers
  });
}

export {
  buildOtpEmailContent,
  escapeHtml,
  getEmailConfigStatus,
  getEmailProvider,
  getOtpPolicy,
  maskEmail
};
