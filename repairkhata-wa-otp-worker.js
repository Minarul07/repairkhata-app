const OTP_TTL_SEC = 180;
const COOLDOWN_SEC = 25;
const MAX_ATTEMPTS = 5;

// Single-isolate burst cache; bind KV or Durable Objects for multi-region persistence
const otpStore = new Map();
const cooldownStore = new Map();

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "*";
  const allowed = (env && env.ALLOWED_ORIGIN) ? env.ALLOWED_ORIGIN : "*";
  const allowOrigin = allowed === "*" ? origin : allowed;
  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin"
  };
}

function jsonResp(request, env, status, payload) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...corsHeaders(request, env)
    }
  });
}

function normalizePhone10(body) {
  const raw = (body && (body.phone10 || body.phone)) || "";
  const digits = String(raw).replace(/\D/g, "");
  const p10 = digits.length >= 10 ? digits.slice(-10) : "";
  return /^[6-9]\d{9}$/.test(p10) ? p10 : "";
}

function generate6DigitOtp() {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return String(100000 + (arr[0] % 900000));
}

async function sha256Hex(text) {
  const buf = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sendWhatsAppOtpViaMeta(env, phone10, otp) {
  const phoneNumberId = env.WA_PHONE_NUMBER_ID;
  const accessToken = env.WA_ACCESS_TOKEN;
  if (!phoneNumberId || !accessToken) {
    throw new Error("Missing WA_PHONE_NUMBER_ID or WA_ACCESS_TOKEN secret");
  }

  const graphVersion = env.WA_GRAPH_VERSION || "v21.0";
  const url = `https://graph.facebook.com/${graphVersion}/${phoneNumberId}/messages`;

  const payload = env.WA_OTP_TEMPLATE
    ? {
        messaging_product: "whatsapp",
        to: "91" + phone10,
        type: "template",
        template: {
          name: env.WA_OTP_TEMPLATE,
          language: { code: env.WA_OTP_LANG || "en_US" },
          components: [
            {
              type: "body",
              parameters: [{ type: "text", text: otp }]
            },
            {
              type: "button",
              sub_type: "url",
              index: "0",
              parameters: [{ type: "text", text: otp }]
            }
          ]
        }
      }
    : {
        messaging_product: "whatsapp",
        recipient_type: "individual",
        to: "91" + phone10,
        type: "text",
        text: {
          preview_url: false,
          body: `RepairKhata verification OTP: ${otp}. Valid for 3 minutes. Do not share this code.`
        }
      };

  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(payload)
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const apiErr = (data && data.error && data.error.message) || `WhatsApp API HTTP ${res.status}`;
    throw new Error(apiErr);
  }
  return data;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }

    if (request.method !== "POST") {
      return jsonResp(request, env, 405, { ok: false, error: "Method not allowed" });
    }

    const path = new URL(request.url).pathname;
    let body = {};
    try {
      body = await request.json();
    } catch (e) {
      return jsonResp(request, env, 400, { ok: false, error: "Invalid JSON body" });
    }

    const phone10 = normalizePhone10(body);
    if (!phone10) {
      return jsonResp(request, env, 400, { ok: false, error: "Valid 10-digit Indian mobile number required" });
    }

    const secretSalt = env.OTP_HASH_SECRET || "rk-wa-otp-salt";
    const now = Date.now();

    if (path.endsWith("/send-otp")) {
      const cdUntil = cooldownStore.get(phone10) || 0;
      if (now < cdUntil) {
        const retryAfterSec = Math.ceil((cdUntil - now) / 1000);
        return jsonResp(request, env, 429, {
          ok: false,
          error: `Please wait ${retryAfterSec}s before requesting another OTP`
        });
      }

      const otp = generate6DigitOtp();
      const otpHash = await sha256Hex(`${phone10}:${otp}:${secretSalt}`);
      const expiresAt = now + OTP_TTL_SEC * 1000;

      otpStore.set(phone10, {
        otpHash,
        expiresAt,
        attempts: 0
      });
      cooldownStore.set(phone10, now + COOLDOWN_SEC * 1000);

      try {
        await sendWhatsAppOtpViaMeta(env, phone10, otp);
      } catch (err) {
        otpStore.delete(phone10);
        cooldownStore.delete(phone10);
        return jsonResp(request, env, 502, {
          ok: false,
          error: err && err.message ? err.message : "Failed to send WhatsApp OTP"
        });
      }

      return jsonResp(request, env, 200, {
        ok: true,
        expiresInSec: OTP_TTL_SEC
      });
    }

    if (path.endsWith("/verify-otp")) {
      const code = String((body && body.otp) || "").trim();
      if (!/^\d{6}$/.test(code)) {
        return jsonResp(request, env, 400, { ok: false, verified: false, error: "6-digit OTP required" });
      }

      const record = otpStore.get(phone10);
      if (!record) {
        return jsonResp(request, env, 400, { ok: false, verified: false, error: "OTP not found or already used" });
      }

      if (now > record.expiresAt) {
        otpStore.delete(phone10);
        return jsonResp(request, env, 400, { ok: false, verified: false, error: "OTP expired" });
      }

      if (record.attempts >= MAX_ATTEMPTS) {
        otpStore.delete(phone10);
        return jsonResp(request, env, 429, { ok: false, verified: false, error: "Too many wrong attempts" });
      }

      const inputHash = await sha256Hex(`${phone10}:${code}:${secretSalt}`);
      if (inputHash !== record.otpHash) {
        record.attempts += 1;
        otpStore.set(phone10, record);
        return jsonResp(request, env, 400, { ok: false, verified: false, error: "Invalid OTP" });
      }

      otpStore.delete(phone10);
      return jsonResp(request, env, 200, {
        ok: true,
        verified: true
      });
    }

    return jsonResp(request, env, 404, { ok: false, error: "Unknown endpoint" });
  }
};
