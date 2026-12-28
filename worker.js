const PLANS = {
  '1m':  { months: 1,  amount: 5900 },
  '2m':  { months: 2,  amount: 10900 },
  '3m':  { months: 3,  amount: 15900 },
  '6m':  { months: 6,  amount: 29900 },
  '12m': { months: 12, amount: 49900 },
  '24m': { months: 24, amount: 89900 }
};

function corsHeaders(origin, allowedOrigin) {
  const ok = origin === allowedOrigin;
  return {
    'Access-Control-Allow-Origin': ok ? origin : 'null',
    'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin'
  };
}

function json(data, status, cors) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...cors }
  });
}

function addMonths(date, months) {
  const d = new Date(date);
  const day = d.getUTCDate();
  d.setUTCDate(1);
  d.setUTCMonth(d.getUTCMonth() + months);
  const last = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate();
  d.setUTCDate(Math.min(day, last));
  return d.getUTCFullYear().toString() + String(d.getUTCMonth() + 1).padStart(2, '0') + String(d.getUTCDate()).padStart(2, '0');
}

function hex(bytes) {
  return [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, '0')).join('');
}

async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  return hex(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message)));
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function razorpayFetch(path, env, init = {}) {
  const auth = btoa(`${env.RAZORPAY_KEY_ID}:${env.RAZORPAY_KEY_SECRET}`);
  return fetch(`https://api.razorpay.com/v1${path}`, {
    ...init,
    headers: {
      Authorization: `Basic ${auth}`,
      'Content-Type': 'application/json',
      ...(init.headers || {})
    }
  });
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get('Origin') || '';
    const allowedOrigin = env.ALLOWED_ORIGIN || 'https://minarul07.github.io';
    const cors = corsHeaders(origin, allowedOrigin);

    if (request.method === 'OPTIONS') {
      if (origin !== allowedOrigin) return new Response(null, { status: 403 });
      return new Response(null, { status: 204, headers: cors });
    }
    if (origin && origin !== allowedOrigin) return json({ error: 'Origin not allowed' }, 403, cors);
    if (!env.RAZORPAY_KEY_ID || !env.RAZORPAY_KEY_SECRET || !env.ORDERS_KV) {
      return json({ error: 'Backend configuration incomplete' }, 500, cors);
    }

    const url = new URL(request.url);
    if (request.method === 'GET' && url.pathname === '/health') {
      return json({ ok: true, service: 'RepairKhata Razorpay backend' }, 200, cors);
    }

    if (request.method !== 'POST') return json({ error: 'Method not allowed' }, 405, cors);

    let body;
    try { body = await request.json(); }
    catch { return json({ error: 'Invalid JSON body' }, 400, cors); }

    if (url.pathname === '/create-order') {
      const phone = String(body.phone || '').replace(/\D/g, '').slice(-10);
      const planId = String(body.planId || '');
      const plan = PLANS[planId];
      if (!/^[6-9]\d{9}$/.test(phone) || !plan) {
        return json({ error: 'Valid 10-digit mobile and plan are required' }, 400, cors);
      }

      const receipt = `rk_${crypto.randomUUID().replace(/-/g, '').slice(0, 24)}`;
      const expiry = addMonths(new Date(), plan.months);
      const orderResponse = await razorpayFetch('/orders', env, {
        method: 'POST',
        body: JSON.stringify({
          amount: plan.amount,
          currency: 'INR',
          receipt,
          notes: { app: 'RepairKhata', shop_mobile: phone, plan_id: planId }
        })
      });
      const order = await orderResponse.json();
      if (!orderResponse.ok || !order.id) {
        return json({ error: 'Razorpay order create failed', detail: order.error?.description || 'Please retry later' }, 502, cors);
      }

      await env.ORDERS_KV.put(`order:${order.id}`, JSON.stringify({
        orderId: order.id, phone, planId, amount: plan.amount, months: plan.months,
        expiry, createdAt: Date.now(), verified: false
      }), { expirationTtl: 60 * 60 * 24 * 7 });

      return json({ orderId: order.id, keyId: env.RAZORPAY_KEY_ID, amount: plan.amount, currency: 'INR' }, 200, cors);
    }

    if (url.pathname === '/verify-payment') {
      const orderId = String(body.orderId || '');
      const paymentId = String(body.paymentId || '');
      const signature = String(body.signature || '');
      if (!/^order_[A-Za-z0-9]+$/.test(orderId) || !/^pay_[A-Za-z0-9]+$/.test(paymentId) || !/^[a-f0-9]{64}$/i.test(signature)) {
        return json({ error: 'Invalid payment verification fields' }, 400, cors);
      }

      const savedRaw = await env.ORDERS_KV.get(`order:${orderId}`);
      if (!savedRaw) return json({ error: 'Order not found or expired. Contact support with your payment ID.' }, 404, cors);
      const saved = JSON.parse(savedRaw);

      const expected = await hmacHex(env.RAZORPAY_KEY_SECRET, `${orderId}|${paymentId}`);
      if (!safeEqual(expected.toLowerCase(), signature.toLowerCase())) {
        return json({ error: 'Payment signature invalid' }, 400, cors);
      }

      if (saved.verified) {
        if (saved.paymentId !== paymentId) return json({ error: 'Order already used by another payment' }, 409, cors);
        return json({ verified: true, expiry: saved.expiry, planId: saved.planId }, 200, cors);
      }

      const paymentResponse = await razorpayFetch(`/payments/${encodeURIComponent(paymentId)}`, env);
      const payment = await paymentResponse.json();
      if (!paymentResponse.ok || payment.order_id !== orderId || payment.amount !== saved.amount || payment.currency !== 'INR' || payment.status !== 'captured') {
        return json({ error: 'Payment is not captured or does not match this order yet' }, 402, cors);
      }

      saved.verified = true;
      saved.paymentId = paymentId;
      saved.verifiedAt = Date.now();
      await env.ORDERS_KV.put(`order:${orderId}`, JSON.stringify(saved), { expirationTtl: 60 * 60 * 24 * 30 });
      await env.ORDERS_KV.put(`payment:${paymentId}`, JSON.stringify({ orderId, phone: saved.phone, planId: saved.planId, expiry: saved.expiry }), { expirationTtl: 60 * 60 * 24 * 365 });

      return json({ verified: true, expiry: saved.expiry, planId: saved.planId }, 200, cors);
    }

    return json({ error: 'Not found' }, 404, cors);
  }
};
