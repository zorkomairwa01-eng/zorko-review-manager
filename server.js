const http = require("node:http");
const { handleGoogleRoutes } = require("./google-oauth");
const { Pool } = require("pg");

const PORT = process.env.PORT || 10000;
const GEMINI_API_KEY = process.env.GEMINI_API_KEY;
const ALLOWED_ORIGIN = (process.env.ALLOWED_ORIGIN || "https://zorkomairwa01-eng.github.io").replace(/^(https?:\/\/[^/]+).*$/, "$1");
const MODEL = process.env.GEMINI_MODEL || "gemini-3.5-flash-lite";
const WINDOW_MS = 60_000;
const MAX_REQUESTS = 8;
const hits = new Map();
const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false },
      max: 5,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 10_000
    })
  : null;

async function ensureReviewDraftTable() {
  if (!pool) return false;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS review_drafts (
      id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      rating SMALLINT NOT NULL CHECK (rating BETWEEN 1 AND 5),
      review_text TEXT NOT NULL,
      reply_text TEXT NOT NULL,
      language VARCHAR(20) NOT NULL DEFAULT 'hinglish',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  return true;
}

function send(res, status, data, origin) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": origin || ALLOWED_ORIGIN,
    "Vary": "Origin"
  });
  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", chunk => {
      raw += chunk;
      if (raw.length > 12_000) {
        reject(new Error("Request too large"));
        req.destroy();
      }
    });
    req.on("end", () => {
      try { resolve(JSON.parse(raw || "{}")); }
      catch { reject(new Error("Invalid JSON")); }
    });
    req.on("error", reject);
  });
}

function allowedOrigin(origin) {
  return !origin || origin === ALLOWED_ORIGIN || origin === "http://localhost:5500";
}

function rateLimited(ip) {
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter(t => now - t < WINDOW_MS);
  if (recent.length >= MAX_REQUESTS) return true;
  recent.push(now);
  hits.set(ip, recent);
  return false;
}

const server = http.createServer(async (req, res) => {
  const origin = req.headers.origin || "";
  const pathname = new URL(req.url, "http://localhost").pathname;
  if (!allowedOrigin(origin)) return send(res, 403, { error: "Origin not allowed" }, ALLOWED_ORIGIN);

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": origin || ALLOWED_ORIGIN,
      "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, X-Dashboard-Password",
      "Access-Control-Max-Age": "86400",
      "Vary": "Origin"
    });
    return res.end();
  }

  if (await handleGoogleRoutes(req, res, pathname)) return;

  if (req.method === "GET" && (pathname === "/" || pathname === "/health")) {
    return send(res, 200, {
      ok: true,
      service: "ZORKO Review AI",
      apiKeyConfigured: Boolean(GEMINI_API_KEY),
      databaseConfigured: Boolean(pool),
      health: "/health",
      replyEndpoint: "/api/reply"
    }, origin || ALLOWED_ORIGIN);
  }

  if (req.method === "GET" && pathname === "/diagnostics") {
    if (!GEMINI_API_KEY) return send(res, 503, { ok: false, error: "GEMINI_API_KEY is missing in Render Environment." }, origin || ALLOWED_ORIGIN);
    try {
      const testResponse = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${MODEL}:generateContent`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-goog-api-key": GEMINI_API_KEY },
        body: JSON.stringify({ contents: [{ role: "user", parts: [{ text: "Reply with only the word OK." }] }] })
      });
      const testData = await testResponse.json().catch(() => ({}));
      if (!testResponse.ok) return send(res, 200, {
        ok: false, model: MODEL, googleStatus: testResponse.status,
        googleError: String(testData.error?.message || "Google returned an unspecified error").slice(0, 700)
      }, origin || ALLOWED_ORIGIN);
      const reply = testData.candidates?.[0]?.content?.parts?.map(part => part.text || "").filter(Boolean).join("\n") || "";
      return send(res, 200, { ok: Boolean(reply), model: MODEL, testReply: reply || "No text returned by Google" }, origin || ALLOWED_ORIGIN);
    } catch (error) {
      return send(res, 200, { ok: false, model: MODEL, googleError: String(error.message || error).slice(0, 500) }, origin || ALLOWED_ORIGIN);
    }
  }

  if (req.method === "POST" && pathname === "/api/reviews/save") {
    if (!pool) return send(res, 503, { error: "Database is not configured. Add DATABASE_URL in Render Environment." }, origin || ALLOWED_ORIGIN);
    try {
      const body = await readBody(req);
      const rating = Number(body.rating);
      const review = String(body.review || "").trim();
      const reply = String(body.reply || "").trim();
      const language = ["hi", "en", "hinglish", "auto"].includes(body.language) ? body.language : "hinglish";
      if (!review || !reply) return send(res, 400, { error: "Both review and reply are required." }, origin || ALLOWED_ORIGIN);
      if (review.length > 2_000 || reply.length > 5_000) return send(res, 400, { error: "Review or reply is too long." }, origin || ALLOWED_ORIGIN);
      if (!Number.isInteger(rating) || rating < 1 || rating > 5) return send(res, 400, { error: "Rating must be from 1 to 5." }, origin || ALLOWED_ORIGIN);
      await ensureReviewDraftTable();
      const saved = await pool.query(
        "INSERT INTO review_drafts (rating, review_text, reply_text, language) VALUES ($1, $2, $3, $4) RETURNING id, created_at",
        [rating, review, reply, language]
      );
      return send(res, 201, { ok: true, saved: saved.rows[0] }, origin || ALLOWED_ORIGIN);
    } catch (error) {
      console.error("Review draft save failed:", error.message);
      return send(res, 500, { error: "Could not save the review draft." }, origin || ALLOWED_ORIGIN);
    }
  }

  if (req.method !== "POST" || pathname !== "/api/reply") {
    return send(res, 404, { error: "Not found" }, origin || ALLOWED_ORIGIN);
  }

  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "unknown").split(",")[0].trim();
  if (rateLimited(ip)) return send(res, 429, { error: "Too many requests. Please wait one minute and try again." }, origin || ALLOWED_ORIGIN);
  if (!GEMINI_API_KEY) return send(res, 503, { error: "AI service is not configured yet. Add GEMINI_API_KEY in Render Environment." }, origin || ALLOWED_ORIGIN);

  try {
    const body = await readBody(req);
    const review = String(body.review || "").trim();
    const rating = Number(body.rating);
    const language = ["hi", "en", "hinglish", "auto"].includes(body.language) ? body.language : "hinglish";
    if (!review) return send(res, 400, { error: "Please provide the customer review." }, origin || ALLOWED_ORIGIN);
    if (review.length > 2_000) return send(res, 400, { error: "Review is too long. Maximum 2,000 characters." }, origin || ALLOWED_ORIGIN);
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) return send(res, 400, { error: "Rating must be from 1 to 5." }, origin || ALLOWED_ORIGIN);

    const prompt = `You write customer review replies for ZORKO — Brands Of Food Lovers, a 100% pure vegetarian cafe in Mairwa, India.
Menu reference (use only when the customer review mentions these items; never force a menu mention): burgers include Mexican King Burger, Spicy Salsa Barbeque Burger, Korean Burger, Double Tikki Burger, Classic OG Burger, Royal Paneer Grilled Burger; fries include Peri Peri French Fries, Salted French Fries, Korean Cheesy Fries, Sizzling Italian Fries; wraps include Mexican Salsa Wrap, Classic Veg Wrap, Grilled Paneer Wrap; pizzas include Veg Exotica Pizza, Paneer Barbeque Pizza, Hot To Hell Pizza, Pizza Di Sicilia, Margherita, The Xplod Cheese Burst, Golden Harvest Pizza, Paneer Maharaja Pizza, Korean Pizza; momos include Steam Momos, Fried Momos, Cheese Melting Gravy Momos; kulhad items include Cheese Volcano Kulhad Momos, Cheese Loaded Kulhad Pizza, Cheese Chatori Kulhad Maggi; other menu categories include sandwiches, pasta, garlic breads, special buns, toasties, nachos, Maggi, cold coffee, mojitos, milkshakes, ice tea, hot beverages, desserts, combos and celebration packages. Treat the uploaded menu as the source of truth; do not invent items, prices, offers, ingredients, or availability.
Write ONE warm, professional, natural reply of about 180–200 words (aim for approximately 200 words; never exceed 210 words) to the review below. Use 3–5 relevant, tasteful emojis; do not overuse them. Keep every menu reference strictly consistent with the supplied ZORKO menu context. Mention menu items only if relevant to the customer's review; never force unrelated dishes into the reply.
Rules:
- If language is auto, match the review language. Otherwise use ${language === "hi" ? "Hindi in Devanagari" : language === "en" ? "English" : "natural Hinglish written in Roman script, mixing Hindi and English conversationally"}.
- For Hinglish, sound natural and friendly, like a real Indian cafe owner; avoid overly formal or forced translations.
- Thank the customer appropriately and address only details actually present in the review.
- Do not invent events, dishes ordered, staff actions, refunds, compensation, contact details, or promises.
- For complaints, acknowledge the issue and apologise sincerely without arguing or admitting unverified liability.
- For serious safety, hygiene, illness, discrimination, threats, legal, refund or payment complaints, start the reply with a brief apology and say the owner will review it; do not claim it has already been resolved.
- Do not mention that you are an AI. Return only the reply text.
Star rating: ${rating}/5
Customer review:
${review}`;

    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${MODEL}:generateContent`;
    const requestBody = {
      contents: [{ role: "user", parts: [{ text: prompt }] }],
      generationConfig: { maxOutputTokens: 400, temperature: 0.6 }
    };
    let upstream;
    let result = {};
    for (let attempt = 0; attempt < 3; attempt++) {
      upstream = await fetch(endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": GEMINI_API_KEY
        },
        body: JSON.stringify(requestBody)
      });
      result = await upstream.json().catch(() => ({}));
      if (upstream.ok || ![429, 500, 502, 503, 504].includes(upstream.status) || attempt === 2) break;
      await new Promise(resolve => setTimeout(resolve, 700 * (2 ** attempt)));
    }

    if (!upstream.ok) {
      console.error("Gemini API error status:", upstream.status, "message:", result.error?.message || "No details");
      return send(res, 502, {
        error: "Gemini API request failed.",
        upstreamStatus: upstream.status,
        detail: String(result.error?.message || "No error details returned by Google").slice(0, 500),
        model: MODEL
      }, origin || ALLOWED_ORIGIN);
    }

    const reply = result.candidates?.[0]?.content?.parts?.map(part => part.text || "").filter(Boolean).join("\\n");
    if (!reply) return send(res, 502, { error: "The AI returned an empty reply. Please try again." }, origin || ALLOWED_ORIGIN);
    return send(res, 200, { reply: String(reply).trim(), model: MODEL }, origin || ALLOWED_ORIGIN);
  } catch (error) {
    console.error("Request error:", error.message);
    const status = error.message === "Request too large" ? 413 : 400;
    return send(res, status, { error: error.message || "Unexpected server error." }, origin || ALLOWED_ORIGIN);
  }
});

server.listen(PORT, "0.0.0.0", () => console.log(`ZORKO Review AI listening on port ${PORT}`));
