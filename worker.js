export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin") || "";
    const allowedOrigin = env.ALLOWED_ORIGIN || "https://minarul07.github.io";

    const corsHeaders = {
      "Access-Control-Allow-Origin": origin === allowedOrigin ? origin : allowedOrigin,
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Max-Age": "86400",
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (request.method === "GET" && url.pathname === "/") {
      return jsonResponse({ ok: true, worker: "repairkhata-payment" }, 200, corsHeaders);
    }

    if (request.method === "POST" && url.pathname === "/create-order") {
      try {
        const body = await request.json();
        const planMap = {
          "1m": { months: 1, price: 59, label: "1 Mahina" },
          "2m": { months: 2, price: 109, label: "2 Mahina" },
          "3m": { months: 3, price: 159, label: "3 Mahina" },
          "6m": { months: 6, price: 299, label: "6 Mahina" },
          "12m": { months: 12, price: 499, label: "1 Saal" },
          "24m": { months: 24, price: 899, label: "2 Saal" },
        };

        const planId = String(body.planId || body.plan || "12m");
        const planInfo = planMap[planId] || planMap["12m"];
        const rawAmount = body.amount !== undefined && body.amount !== null && body.amount !== ""
          ? Number(body.amount)
          : planInfo.price;
        const amountRupees = Number.isFinite(rawAmount) && rawAmount > 0 ? rawAmount : planInfo.price;
        const phone = String(body.phone || "");
        const shopName = String(body.shopName || "");

        if (!env.RAZORPAY_KEY_ID || !env.RAZORPAY_KEY_SECRET) {
          return jsonResponse({ ok: false, error: "Razorpay keys not configured" }, 500, corsHeaders);
        }

        const amountPaise = Math.round(amountRupees * 100);
        const receipt = "rk_" + Date.now() + "_" + Math.random().toString(36).slice(2, 7);
        const auth = btoa(env.RAZORPAY_KEY_ID + ":" + env.RAZORPAY_KEY_SECRET);

        const rzpRes = await fetch("https://api.razorpay.com/v1/orders", {
          method: "POST",
          headers: {
            Authorization: "Basic " + auth,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            amount: amountPaise,
            currency: "INR",
            receipt: receipt,
            notes: {
              planId: planId,
              months: String(planInfo.months),
              phone: phone,
              shopName: shopName,
              app: "RepairKhata",
            },
          }),
        });

        const orderData = await rzpRes.json();
        if (!rzpRes.ok || !orderData.id) {
          return jsonResponse(
            { ok: false, error: (orderData && orderData.error && orderData.error.description) || "Order creation failed" },
            400,
            corsHeaders
          );
        }

        const orderRecord = {
          orderId: orderData.id,
          amount: amountRupees,
          amountPaise: amountPaise,
          currency: orderData.currency || "INR",
          receipt: receipt,
          planId: planId,
          months: planInfo.months,
          phone: phone,
          shopName: shopName,
          status: "created",
          createdAt: new Date().toISOString(),
        };

        if (env.ORDERS_KV) {
          await env.ORDERS_KV.put("order:" + orderData.id, JSON.stringify(orderRecord));
        }

        return jsonResponse(
          {
            ok: true,
            orderId: orderData.id,
            amount: amountPaise,
            amountRupees: amountRupees,
            months: planInfo.months,
            currency: orderRecord.currency,
            keyId: env.RAZORPAY_KEY_ID,
          },
          200,
          corsHeaders
        );
      } catch (err) {
        return jsonResponse({ ok: false, error: (err && err.message) || "Server error" }, 500, corsHeaders);
      }
    }

    if (request.method === "POST" && url.pathname === "/verify-payment") {
      try {
        const body = await request.json();
        const razorpay_order_id = String(body.razorpay_order_id || body.orderId || "");
        const razorpay_payment_id = String(body.razorpay_payment_id || body.paymentId || "");
        const razorpay_signature = String(body.razorpay_signature || "");

        if (!razorpay_order_id || !razorpay_payment_id) {
          return jsonResponse({ ok: false, error: "Missing order or payment ID" }, 400, corsHeaders);
        }

        if (!env.RAZORPAY_KEY_SECRET) {
          return jsonResponse({ ok: false, error: "Razorpay secret missing" }, 500, corsHeaders);
        }

        if (razorpay_signature) {
          const payload = razorpay_order_id + "|" + razorpay_payment_id;
          const expectedHex = await hmacSha256Hex(env.RAZORPAY_KEY_SECRET, payload);

          if (!timingSafeEqual(expectedHex, razorpay_signature.toLowerCase())) {
            return jsonResponse({ ok: false, error: "Invalid payment signature" }, 400, corsHeaders);
          }
        } else if (env.RAZORPAY_KEY_ID) {
          const auth = btoa(env.RAZORPAY_KEY_ID + ":" + env.RAZORPAY_KEY_SECRET);
          const payRes = await fetch("https://api.razorpay.com/v1/payments/" + encodeURIComponent(razorpay_payment_id), {
            headers: { Authorization: "Basic " + auth },
          });
          const payData = await payRes.json();
          if (!payRes.ok || !payData || !["captured", "authorized"].includes(String(payData.status || ""))) {
            return jsonResponse({ ok: false, error: "Payment not captured on Razorpay" }, 400, corsHeaders);
          }
          if (payData.order_id && payData.order_id !== razorpay_order_id) {
            return jsonResponse({ ok: false, error: "Order ID mismatch" }, 400, corsHeaders);
          }
        } else {
          return jsonResponse({ ok: false, error: "Missing payment signature" }, 400, corsHeaders);
        }

        let existing = null;
        if (env.ORDERS_KV) {
          const raw = await env.ORDERS_KV.get("order:" + razorpay_order_id);
          existing = raw ? JSON.parse(raw) : null;
        }

        const months = Number((existing && existing.months) || body.months || 12) || 12;
        const expDate = new Date();
        expDate.setMonth(expDate.getMonth() + months);
        const expiryYYYYMMDD =
          String(expDate.getFullYear()) +
          String(expDate.getMonth() + 1).padStart(2, "0") +
          String(expDate.getDate()).padStart(2, "0");

        const verifiedRecord = Object.assign({}, existing || { orderId: razorpay_order_id }, {
          paymentId: razorpay_payment_id,
          signature: razorpay_signature,
          expiry: expiryYYYYMMDD,
          status: "paid",
          verifiedAt: new Date().toISOString(),
        });

        if (env.ORDERS_KV) {
          await env.ORDERS_KV.put("order:" + razorpay_order_id, JSON.stringify(verifiedRecord));
          await env.ORDERS_KV.put("payment:" + razorpay_payment_id, JSON.stringify(verifiedRecord));
        }

        return jsonResponse(
          {
            ok: true,
            verified: true,
            orderId: razorpay_order_id,
            paymentId: razorpay_payment_id,
            expiry: expiryYYYYMMDD,
          },
          200,
          corsHeaders
        );
      } catch (err) {
        return jsonResponse({ ok: false, error: (err && err.message) || "Verification failed" }, 500, corsHeaders);
      }
    }

    return jsonResponse({ ok: false, error: "Not found" }, 404, corsHeaders);
  },
};

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status: status,
    headers: Object.assign(
      {
        "Content-Type": "application/json; charset=utf-8",
      },
      extraHeaders
    ),
  });
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuffer = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return Array.from(new Uint8Array(sigBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}
