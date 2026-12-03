// P. Gonze — Payscribe webhook endpoint
// Live URL (after Vercel deploys this file):
//   https://pgonze.com/api/payscribe-webhook
//
// What it does, in plain words:
//  1. Receives a POST from Payscribe when a payment happens.
//  2. Checks the signature when a secret is set (Payscribe signs
//     webhooks with HMAC-SHA256). If the secret is NOT set yet, the
//     payment is logged as UNVERIFIED and no "paid" email is sent to
//     the buyer — Jibo is still notified so he can check Payscribe.
//  3. If the payment looks like the $1,250 USD GTM Sprint deposit,
//     it emails Jibo (the merchant) and, when verified, emails the
//     buyer the next step with the Fit Call link.
//  4. Always answers 200 quickly so Payscribe does not retry forever.
//
// Env vars to set in Vercel (project "lubna", NOT in this file,
// never paste secrets in chat):
//   PAYSCRIBE_WEBHOOK_SECRET  — the webhook secret / secret_tag from
//     your Payscribe dashboard (Developers / Webhooks). Also accepts
//     PAYSCRIBE_SECRET_TAG as a fallback name.
//   RESEND_API_KEY            — Resend API key for sending email.
//     Free tier is enough for 2 Sprints a month. Without this key,
//     no email is sent — the payment is still logged in Vercel logs.
//   NOTIFY_EMAIL              — optional, who gets the merchant email.
//     Default: jibowrites@gmail.com
//   RESEND_FROM               — optional, the From address Resend sends
//     from. Default: onboarding@resend.dev (Resend's test sender).
//     For best delivery, verify pgonze.com in Resend and set this to
//     e.g. "P. Gonze <hello@pgonze.com>".
//
// Payscribe dashboard steps (Jibo only — Muse has no Payscribe access):
//   1. Paste https://pgonze.com/api/payscribe-webhook as the webhook
//      URL, in Developers / Webhooks, for the Payment Links section.
//   2. Copy the webhook secret shown there into Vercel as
//      PAYSCRIBE_WEBHOOK_SECRET, then redeploy.
//   3. Set the payment link redirect to:
//      https://pgonze.com/?paid=1#thanks
//   4. Test with a real $1,250 payment only when ready — there is no
//      Payscribe test mode for the simple payment link.
//
// Notes / honest limits:
//  - Payscribe's public docs do not publish the exact webhook payload
//    shape or header name for simple Payment Links, only that payloads
//    are signed HMAC-SHA256 with timestamp protection and retried.
//    This endpoint therefore searches the payload for amount /
//    currency / email / name / reference in many common places, and
//    tries many common signature headers. It logs the event type and
//    the header names it saw (never the secret) so the format can be
//    tuned after the first real payment.
//  - There is no database here, so duplicate Payscribe retries could
//    send a duplicate email. Volume is 2 Sprints a month, so this is
//    acceptable for v1. If duplicates ever happen, add a store.
//  - Never trust an unverified webhook to mark a Sprint as paid.
//    Only a verified $1,250 USD payment triggers the buyer email.

const crypto = require("crypto");

const PAY_LINK = "https://links.payscribe.co/pay/5d6a4e97";
const CALENDLY = "https://calendly.com/jibowrites/30min";
const THANKS_URL = "https://pgonze.com/?paid=1#thanks";
const EXPECTED_AMOUNT_USD = 1250;

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function findDeep(obj, wanted, depth) {
  if (depth > 5 || obj === null || typeof obj !== "object") return undefined;
  for (const key of Object.keys(obj)) {
    const low = key.toLowerCase();
    if (wanted.some((w) => low === w || low.endsWith("_" + w) || low.endsWith(w))) {
      const v = obj[key];
      if (v !== null && v !== undefined && v !== "") return v;
    }
  }
  for (const key of Object.keys(obj)) {
    const v = findDeep(obj[key], wanted, depth + 1);
    if (v !== undefined) return v;
  }
  return undefined;
}

function pickString(v) {
  if (v === null || v === undefined) return "";
  if (typeof v === "string") return v;
  if (typeof v === "number") return String(v);
  if (typeof v === "object") return v.email || v.name || "";
  return "";
}

function timingSafeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function checkSignature(rawBody, headers, secret) {
  if (!secret) return { checked: false, verified: false, reason: "no secret set" };
  const candidates = [];
  for (const name of Object.keys(headers)) {
    const low = name.toLowerCase();
    if (low.includes("sign") || low.includes("webhook")) {
      candidates.push({ header: name, value: String(headers[name]) });
    }
  }
  const hex = crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
  const b64 = crypto.createHmac("sha256", secret).update(rawBody).digest("base64");
  const ts = headers["webhook-timestamp"] || headers["x-webhook-timestamp"] || "";
  const id = headers["webhook-id"] || headers["x-webhook-id"] || "";
  const signedVariants = [];
  if (ts && id) signedVariants.push(`${id}.${ts}.` + rawBody.toString("utf8"));
  if (ts) signedVariants.push(`${ts}.` + rawBody.toString("utf8"));
  const variantDigests = signedVariants.map((s) => ({
    hex: crypto.createHmac("sha256", secret).update(s).digest("hex"),
    b64: crypto.createHmac("sha256", secret).update(s).digest("base64"),
  }));
  for (const c of candidates) {
    const val = c.value.trim();
    const parts = val.split(",").map((p) => p.trim());
    for (const part of parts) {
      const sig = part.startsWith("v1=") ? part.slice(3) : part;
      if (timingSafeEqual(sig, hex) || timingSafeEqual(sig, b64)) {
        return { checked: true, verified: true, header: c.header };
      }
      for (const vd of variantDigests) {
        if (timingSafeEqual(sig, vd.hex) || timingSafeEqual(sig, vd.b64)) {
          return { checked: true, verified: true, header: c.header };
        }
      }
    }
  }
  return {
    checked: true,
    verified: false,
    reason: "no signature matched",
    signatureHeadersSeen: candidates.map((c) => c.header),
  };
}

async function sendEmail({ to, subject, html }) {
  const key = process.env.RESEND_API_KEY;
  if (!key) return { sent: false, reason: "RESEND_API_KEY not set" };
  const from = process.env.RESEND_FROM || "onboarding@resend.dev";
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" },
    body: JSON.stringify({ from, to, subject, html }),
  });
  const text = await res.text();
  if (!res.ok) return { sent: false, reason: `Resend ${res.status}: ${text.slice(0, 200)}` };
  return { sent: true, response: text.slice(0, 200) };
}

module.exports = async (req, res) => {
  if (req.method === "GET") {
    res.status(200).json({
      ok: true,
      service: "pgonze-payscribe-webhook",
      message: "POST Payscribe payment notices here. GET is only a health check.",
      webhookUrl: "https://pgonze.com/api/payscribe-webhook",
      emailConfigured: Boolean(process.env.RESEND_API_KEY),
      secretConfigured: Boolean(process.env.PAYSCRIBE_WEBHOOK_SECRET || process.env.PAYSCRIBE_SECRET_TAG),
    });
    return;
  }
  if (req.method !== "POST") {
    res.status(405).json({ ok: false, error: "Use POST." });
    return;
  }

  let rawBody;
  try {
    rawBody = await readRawBody(req);
  } catch (e) {
    res.status(400).json({ ok: false, error: "Could not read body." });
    return;
  }

  let payload = {};
  try {
    payload = rawBody.length ? JSON.parse(rawBody.toString("utf8")) : {};
  } catch (e) {
    payload = { _unparsed: rawBody.toString("utf8").slice(0, 500) };
  }

  const secret = process.env.PAYSCRIBE_WEBHOOK_SECRET || process.env.PAYSCRIBE_SECRET_TAG || "";
  const sig = checkSignature(rawBody, req.headers || {}, secret);

  const amountRaw = findDeep(payload, ["amount", "amount_due", "total"]);
  const currencyRaw = findDeep(payload, ["currency"]);
  const emailRaw = findDeep(payload, ["email", "customer_email", "payer_email"]);
  const nameRaw = findDeep(payload, ["name", "full_name", "customer_name", "payer_name"]);
  const refRaw =
    findDeep(payload, ["reference", "ref", "transaction_id", "trans_id", "id", "payment_reference"]) || "";
  const statusRaw = pickString(
    findDeep(payload, ["status", "event", "type"]) || payload.event || payload.type || ""
  );

  const amountNum = typeof amountRaw === "number" ? amountRaw : parseFloat(String(amountRaw || "").replace(/[^0-9.]/g, ""));
  const currency = String(currencyRaw || "USD").toUpperCase();
  // Payscribe may send 1250 (dollars) or 125000 (cents / kobo).
  const amountUsd = Number.isFinite(amountNum)
    ? amountNum >= 100000
      ? amountNum / 100
      : amountNum
    : null;
  const statusText = statusRaw.toLowerCase();
  const looksPaid =
    statusText === "" ||
    statusText.includes("success") ||
    statusText.includes("paid") ||
    statusText.includes("complete") ||
    statusText.includes("successful");
  const isExpectedAmount = amountUsd === EXPECTED_AMOUNT_USD && (currency === "USD" || currency === "");
  const isPaidDeposit = looksPaid && isExpectedAmount;

  const buyerEmail = pickString(emailRaw);
  const buyerName = pickString(nameRaw) || "there";
  const ref = pickString(refRaw);

  console.log(
    JSON.stringify({
      source: "payscribe-webhook",
      verified: sig.verified,
      signatureChecked: sig.checked,
      signatureReason: sig.reason || "",
      status: statusRaw,
      amount: amountNum,
      amountUsd,
      currency,
      emailPresent: Boolean(buyerEmail),
      reference: ref ? String(ref).slice(0, 40) : "",
      eventKeys: Object.keys(payload).slice(0, 20),
    })
  );

  const notifyEmail = process.env.NOTIFY_EMAIL || "jibowrites@gmail.com";
  const merchantSubject = sig.verified
    ? `Paid: $1,250 GTM Sprint deposit — ${buyerName}${ref ? ` — ${ref}` : ""}`
    : `UNVERIFIED Payscribe notice — check dashboard before acting${ref ? ` — ${ref}` : ""}`;
  const merchantHtml = `
    <p>Hi Jibo,</p>
    <p>${sig.verified ? "A verified Payscribe payment came in." : "A Payscribe notice came in, but it is <strong>UNVERIFIED</strong> — the signature did not check out, or no webhook secret is set yet. Check your Payscribe dashboard before you treat this as paid."}</p>
    <ul>
      <li>Amount: ${amountUsd !== null ? `$${amountUsd} ${currency}` : "not found in payload"}</li>
      <li>Status in payload: ${statusRaw || "not stated"}</li>
      <li>Buyer: ${buyerName} — ${buyerEmail || "no email in payload"}</li>
      <li>Reference: ${ref || "none"}</li>
      <li>Looks like the $1,250 deposit: ${isPaidDeposit ? "yes" : "no"}</li>
    </ul>
    <p>Next step: email the buyer within 24 hours with the contract and Day 1 start, and ask them to book the Fit Call: ${CALENDLY}</p>
    <p>Payment link: ${PAY_LINK}</p>
  `;
  const merchantEmail = await sendEmail({ to: notifyEmail, subject: merchantSubject, html: merchantHtml });

  let buyerEmailResult = { sent: false, reason: "not a verified $1,250 deposit" };
  if (isPaidDeposit && sig.verified && buyerEmail) {
    buyerEmailResult = await sendEmail({
      to: buyerEmail,
      subject: "Payment received — your GTM Sprint starts with your Fit Call",
      html: `
        <p>Hi ${buyerName},</p>
        <p>Thank you — your $1,250 deposit for the P. Gonze 30-Day GTM Sprint is in. Balance $1,249 is due on Day 30.</p>
        <p><strong>Next step — book your Fit Call now:</strong><br><a href="${CALENDLY}">${CALENDLY}</a></p>
        <p>This is your start call — 30 minutes, free. Bring your 5 answers: your offer, your price, your buyer, your numbers, your market.</p>
        <p>Jibo will also email you within 24 hours with the contract and the Day 1 start.</p>
        <p>Your receipt is also in your inbox from Payscribe.${ref ? ` Reference: ${ref}` : ""}</p>
        <p>— P. Gonze</p>
      `,
    });
  }

  res.status(200).json({
    ok: true,
    received: true,
    verified: sig.verified,
    isPaidDeposit,
    amountUsd,
    currency,
    merchantEmailSent: merchantEmail.sent,
    merchantEmailReason: merchantEmail.sent ? "" : merchantEmail.reason,
    buyerEmailSent: buyerEmailResult.sent,
    buyerEmailReason: buyerEmailResult.sent ? "" : buyerEmailResult.reason,
    thanksUrl: THANKS_URL,
  });
};

module.exports.config = { api: { bodyParser: false } };
