const { Pool } = require("pg");
const crypto = require("node:crypto");

const SCOPE = "openid email https://www.googleapis.com/auth/business.manage";
const REDIRECT_URI = process.env.GOOGLE_REDIRECT_URI;
const ALLOWED_ORIGIN = (process.env.ALLOWED_ORIGIN || "https://zorkomairwa01-eng.github.io").replace(/^(https?:\/\/[^/]+).*$/, "$1");
const pool = process.env.DATABASE_URL
  ? new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } })
  : null;
const pendingStates = new Map();

async function readJsonBody(req) {
  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 16_000) throw new Error("Request body too large");
  }
  return JSON.parse(raw || "{}");
}

function sendGoogleJson(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
    "Vary": "Origin"
  });
  res.end(JSON.stringify(data));
}

async function getDashboardSession(req) {
  const match = String(req.headers.authorization || "").match(/^Bearer\s+(.+)$/i);
  const rawToken = match?.[1]?.trim();
  if (!rawToken || rawToken.length < 32) return null;
  const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
  await ensureDb();
  const { rows } = await pool.query(
    "SELECT google_account_email FROM google_oauth_sessions WHERE token_hash = $1 AND expires_at > NOW() LIMIT 1",
    [tokenHash]
  );
  return rows[0]?.google_account_email || null;
}

function automationSecretMatches(headerValue) {
  const expected = String(process.env.REVIEW_AUTOMATION_SECRET || "");
  const supplied = String(headerValue || "").replace(/^Bearer\s+/i, "");
  if (!expected || !supplied) return false;
  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function parseStarRating(value) {
  const match = String(value || "").toUpperCase().match(/[1-5]/);
  return match ? Number(match[0]) : 0;
}

function isSensitiveReview(review) {
  const text = String(review.comment || "").toLowerCase();
  return /(food poisoning|poison|sick|illness|hospital|allerg|hygiene|dirty|unclean|insect|bug in|hair in|foreign object|discriminat|harass|threat|police|lawyer|legal|refund|payment|fraud|scam|abuse|injur|burn|unsafe|contaminat)/i.test(text);
}

async function generateReplyInternally(reviewText, rating) {
  const port = process.env.PORT || 10000;
  const response = await fetch(`http://127.0.0.1:${port}/api/reply`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ review: reviewText, rating, language: "hinglish" }),
    signal: AbortSignal.timeout(45_000)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.reply) throw new Error(data.error || "AI reply generation failed");
  return String(data.reply).trim();
}

function html(res, status, message) {
  res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
  res.end(`<!doctype html><meta name="viewport" content="width=device-width"><title>ZORKO Google connection</title><main style="font:16px Arial;max-width:640px;margin:48px auto;padding:20px"><h2>ZORKO Review Manager</h2><p>${message}</p></main>`);
}

async function ensureDb() {
  if (!pool) throw new Error("DATABASE_URL is not configured. Add a Render PostgreSQL database first.");
  await pool.query(`CREATE TABLE IF NOT EXISTS google_oauth_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    google_account_email TEXT NOT NULL UNIQUE,
    refresh_token TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  // Keep compatibility with the existing Neon table, which uses UUID id and
  // a unique, NOT NULL Google email rather than a token_key column.
  await pool.query("ALTER TABLE google_oauth_tokens ADD COLUMN IF NOT EXISTS refresh_token TEXT");
  await pool.query("ALTER TABLE google_oauth_tokens ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()");
  await pool.query(`CREATE TABLE IF NOT EXISTS google_auto_reply_log (
    review_name TEXT PRIMARY KEY,
    reply_text TEXT NOT NULL,
    posted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    google_reply_state TEXT
  )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS google_oauth_sessions (
    token_hash TEXT PRIMARY KEY,
    google_account_email TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
  await pool.query("DELETE FROM google_oauth_sessions WHERE expires_at < NOW() - INTERVAL '7 days'");
  await pool.query(`CREATE TABLE IF NOT EXISTS google_auto_reply_settings (
    setting_key TEXT PRIMARY KEY,
    enabled_since TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )`);
}

async function getAccessToken() {
  await ensureDb();
  const { rows } = await pool.query("SELECT refresh_token FROM google_oauth_tokens WHERE refresh_token IS NOT NULL ORDER BY updated_at DESC LIMIT 1");
  if (!rows[0]) throw new Error("Google account is not connected yet. Visit /auth/google first.");
  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: process.env.GOOGLE_CLIENT_ID,
      client_secret: process.env.GOOGLE_CLIENT_SECRET,
      refresh_token: rows[0].refresh_token,
      grant_type: "refresh_token"
    })
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error_description || data.error || "Google token refresh failed");
  return data.access_token;
}

async function handleGoogleRoutes(req, res, pathname) {
  if (!pathname.startsWith("/auth/google") && pathname !== "/oauth2callback" && !pathname.startsWith("/api/google/") && pathname !== "/api/automation/run") return false;

  if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET || !REDIRECT_URI) {
    html(res, 503, "Google OAuth is not configured yet. Add the required GOOGLE_* environment variables in Render.");
    return true;
  }

  if (pathname === "/auth/google" && req.method === "GET") {
    const state = crypto.randomBytes(24).toString("hex");
    pendingStates.set(state, Date.now());
    for (const [key, created] of pendingStates) if (Date.now() - created > 10 * 60_000) pendingStates.delete(key);
    const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    url.search = new URLSearchParams({
      client_id: process.env.GOOGLE_CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      response_type: "code",
      scope: SCOPE,
      access_type: "offline",
      prompt: "consent",
      state
    }).toString();
    res.writeHead(302, { Location: url.toString(), "Cache-Control": "no-store" });
    res.end();
    return true;
  }

  if (pathname === "/oauth2callback" && req.method === "GET") {
    const url = new URL(req.url, "https://localhost");
    const state = url.searchParams.get("state");
    const code = url.searchParams.get("code");
    if (!state || !pendingStates.has(state) || Date.now() - pendingStates.get(state) > 10 * 60_000) {
      html(res, 400, "This Google sign-in link expired or is invalid. Start again from /auth/google.");
      return true;
    }
    pendingStates.delete(state);
    if (!code) {
      html(res, 400, "Google authorization was not completed. Please try again.");
      return true;
    }
    try {
      await ensureDb();
      const response = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          code,
          client_id: process.env.GOOGLE_CLIENT_ID,
          client_secret: process.env.GOOGLE_CLIENT_SECRET,
          redirect_uri: REDIRECT_URI,
          grant_type: "authorization_code"
        })
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.error_description || data.error || "Google token exchange failed");
      if (!data.refresh_token) throw new Error("Google did not return a refresh token. Revoke the app's access in your Google Account and reconnect.");
      if (!data.access_token) throw new Error("Google did not return an access token.");
      const profileResponse = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
        headers: { Authorization: `Bearer ${data.access_token}` }
      });
      const profile = await profileResponse.json().catch(() => ({}));
      const googleEmail = String(profile.email || "").trim().toLowerCase();
      if (!profileResponse.ok || !googleEmail) throw new Error("Could not retrieve the Google account email. Please reconnect and approve the email permission.");
      await pool.query(
        "INSERT INTO google_oauth_tokens (google_account_email, refresh_token, updated_at) VALUES ($1, $2, NOW()) ON CONFLICT (google_account_email) DO UPDATE SET refresh_token = EXCLUDED.refresh_token, updated_at = NOW()",
        [googleEmail, data.refresh_token]
      );
      const dashboardToken = crypto.randomBytes(32).toString("base64url");
      const dashboardTokenHash = crypto.createHash("sha256").update(dashboardToken).digest("hex");
      await pool.query(
        "INSERT INTO google_oauth_sessions (token_hash, google_account_email, expires_at) VALUES ($1, $2, NOW() + INTERVAL '12 hours')",
        [dashboardTokenHash, googleEmail]
      );
      const frontend = new URL(process.env.FRONTEND_URL || "https://zorkomairwa01-eng.github.io/zorko-review-manager/");
      frontend.hash = "zorkoSession=" + encodeURIComponent(dashboardToken);
      res.writeHead(302, { Location: frontend.toString(), "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
      res.end();

    } catch (error) {
      console.error("Google OAuth callback error:", error.message);
      html(res, 500, "Google connection could not be completed. Check the Render logs and required API setup, then try again.");
    }
    return true;
  }

  if (pathname === "/api/google/status" && req.method === "GET") {
    try {
      await ensureDb();
      const { rows } = await pool.query("SELECT updated_at, google_account_email FROM google_oauth_tokens WHERE refresh_token IS NOT NULL ORDER BY updated_at DESC LIMIT 1");
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Access-Control-Allow-Origin": ALLOWED_ORIGIN, "Vary": "Origin" });
      res.end(JSON.stringify({ connected: Boolean(rows[0]), email: rows[0]?.google_account_email || null, connectedAt: rows[0]?.updated_at || null }));
    } catch (error) {
      res.writeHead(503, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Access-Control-Allow-Origin": ALLOWED_ORIGIN, "Vary": "Origin" });
      res.end(JSON.stringify({ connected: false, error: error.message }));
    }
    return true;
  }

  if (pathname === "/api/google/accounts" && req.method === "GET") {
    try {
      const token = await getAccessToken();
      const response = await fetch("https://mybusinessaccountmanagement.googleapis.com/v1/accounts", {
        headers: { Authorization: `Bearer ${token}` }
      });
      const data = await response.json().catch(() => ({}));
      res.writeHead(response.status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Access-Control-Allow-Origin": ALLOWED_ORIGIN, "Vary": "Origin" });
      res.end(JSON.stringify(response.ok ? data : { error: data.error?.message || "Could not fetch Business Profile accounts" }));
    } catch (error) {
      res.writeHead(503, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Access-Control-Allow-Origin": ALLOWED_ORIGIN, "Vary": "Origin" });
      res.end(JSON.stringify({ error: error.message }));
    }
    return true;
  }

  if (pathname === "/api/google/locations" && req.method === "GET") {
    try {
      const token = await getAccessToken();
      const accountId = String(new URL(req.url, "https://localhost").searchParams.get("accountId") || "");
      if (!/^accounts\/[A-Za-z0-9_-]+$/.test(accountId)) {
        res.writeHead(400, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Access-Control-Allow-Origin": ALLOWED_ORIGIN, "Vary": "Origin" });
        res.end(JSON.stringify({ error: "Provide a valid accountId in the format accounts/123456." }));
        return true;
      }
      const endpoint = new URL(`https://mybusinessbusinessinformation.googleapis.com/v1/${accountId}/locations`);
      endpoint.searchParams.set("readMask", "name,title,storefrontAddress");
      endpoint.searchParams.set("pageSize", "100");
      const response = await fetch(endpoint, {
        headers: { Authorization: `Bearer ${token}` }
      });
      const data = await response.json().catch(() => ({}));
      res.writeHead(response.status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Access-Control-Allow-Origin": ALLOWED_ORIGIN, "Vary": "Origin" });
      res.end(JSON.stringify(response.ok ? data : { error: data.error?.message || "Could not fetch Business Profile locations" }));
    } catch (error) {
      res.writeHead(503, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Access-Control-Allow-Origin": ALLOWED_ORIGIN, "Vary": "Origin" });
      res.end(JSON.stringify({ error: error.message }));
    }
    return true;
  }

  if (pathname === "/api/google/reviews" && req.method === "GET") {
    try {
      const token = await getAccessToken();
      const locationId = String(new URL(req.url, "https://localhost").searchParams.get("locationId") || "");
      if (!/^locations\/[A-Za-z0-9_-]+$/.test(locationId)) {
        res.writeHead(400, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Access-Control-Allow-Origin": ALLOWED_ORIGIN, "Vary": "Origin" });
        res.end(JSON.stringify({ error: "Provide a valid locationId in the format locations/123456." }));
        return true;
      }
      const endpoint = new URL(`https://businessprofilereviews.googleapis.com/v1alpha/${locationId}/reviews`);
      endpoint.searchParams.set("pageSize", "50");
      endpoint.searchParams.set("orderBy", "updateTime desc");
      const response = await fetch(endpoint, { headers: { Authorization: `Bearer ${token}` } });
      const data = await response.json().catch(() => ({}));
      res.writeHead(response.status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Access-Control-Allow-Origin": ALLOWED_ORIGIN, "Vary": "Origin" });
      res.end(JSON.stringify(response.ok ? data : { error: data.error?.message || "Could not fetch reviews" }));
    } catch (error) {
      res.writeHead(503, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Access-Control-Allow-Origin": ALLOWED_ORIGIN, "Vary": "Origin" });
      res.end(JSON.stringify({ error: error.message }));
    }
    return true;
  }

  if (pathname === "/api/google/reviews/reply" && req.method === "POST") {
    try {
      const sessionEmail = await getDashboardSession(req);
      if (!sessionEmail) {
        sendGoogleJson(res, 401, { error: "Google sign-in session expired or missing. Reconnect your Google account using the Connect Google button." });
        return true;
      }

      const body = await readJsonBody(req);
      const reviewName = String(body.reviewName || "").trim();
      const comment = String(body.comment || "").trim();
      if (!/^locations\/[A-Za-z0-9_-]+\/reviews\/[A-Za-z0-9_-]+$/.test(reviewName)) {
        sendGoogleJson(res, 400, { error: "Invalid Google review resource name." });
        return true;
      }
      if (!comment || comment.length > 5000) {
        sendGoogleJson(res, 400, { error: "Reply must contain 1 to 5,000 characters." });
        return true;
      }

      await ensureDb();
      const { rows: prior } = await pool.query(
        "SELECT review_name FROM google_auto_reply_log WHERE review_name = $1 LIMIT 1",
        [reviewName]
      );
      if (prior.length) {
        sendGoogleJson(res, 200, { ok: true, alreadyPosted: true, message: "This review already has an automatic reply recorded." });
        return true;
      }

      const token = await getAccessToken();
      const reviewUrl = `https://businessprofilereviews.googleapis.com/v1alpha/${reviewName}`;
      const currentResponse = await fetch(reviewUrl, {
        headers: { Authorization: `Bearer ${token}` }
      });
      const currentReview = await currentResponse.json().catch(() => ({}));
      if (!currentResponse.ok) {
        sendGoogleJson(res, currentResponse.status, { error: currentReview.error?.message || "Could not verify the current Google review before posting." });
        return true;
      }
      if (currentReview.reviewReply?.comment) {
        sendGoogleJson(res, 409, { error: "This review already has an owner reply. It was not overwritten.", alreadyReplied: true });
        return true;
      }

      const response = await fetch(`${reviewUrl}/reply`, {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ comment })
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) {
        sendGoogleJson(res, response.status, { error: result.error?.message || "Google did not accept the reply." });
        return true;
      }

      await pool.query(
        "INSERT INTO google_auto_reply_log (review_name, reply_text, google_reply_state) VALUES ($1, $2, $3) ON CONFLICT (review_name) DO NOTHING",
        [reviewName, comment, result.reviewReplyState || null]
      );
      sendGoogleJson(res, 200, {
        ok: true,
        posted: true,
        reviewReplyState: result.reviewReplyState || "PENDING",
        message: "Reply submitted to Google. Google moderation may take time."
      });
    } catch (error) {
      console.error("Google review auto-reply error:", error.message);
      sendGoogleJson(res, 500, { error: error.message || "Automatic reply failed." });
    }
    return true;
  }

  if (pathname === "/api/automation/run" && req.method === "POST") {
    try {
      if (!automationSecretMatches(req.headers.authorization)) {
        sendGoogleJson(res, 401, { error: "Automation authentication failed." });
        return true;
      }
      await ensureDb();

      const { rows: settingsRows } = await pool.query(
        "SELECT enabled_since FROM google_auto_reply_settings WHERE setting_key = $1 LIMIT 1",
        ["zorko-mairwa"]
      );
      if (!settingsRows.length) {
        await pool.query(
          "INSERT INTO google_auto_reply_settings (setting_key, enabled_since) VALUES ($1, NOW()) ON CONFLICT (setting_key) DO NOTHING",
          ["zorko-mairwa"]
        );
        sendGoogleJson(res, 200, {
          ok: true,
          baselineEstablished: true,
          posted: 0,
          message: "Automation baseline saved. Older reviews will not be auto-replied; new reviews will be checked on the next schedule."
        });
        return true;
      }
      const enabledSince = new Date(settingsRows[0].enabled_since);
      const token = await getAccessToken();

      const accountResponse = await fetch("https://mybusinessaccountmanagement.googleapis.com/v1/accounts", {
        headers: { Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(30_000)
      });
      const accountsData = await accountResponse.json().catch(() => ({}));
      if (!accountResponse.ok) throw new Error(accountsData.error?.message || "Could not fetch Google Business Profile accounts.");
      const accounts = accountsData.accounts || [];
      if (!accounts.length) {
        sendGoogleJson(res, 200, { ok: true, posted: 0, message: "No Business Profile accounts were returned for the connected Google owner." });
        return true;
      }

      const targetLocations = [];
      for (const account of accounts) {
        if (!/^accounts\/[A-Za-z0-9_-]+$/.test(String(account.name || ""))) continue;
        const locationsUrl = new URL(`https://mybusinessbusinessinformation.googleapis.com/v1/${account.name}/locations`);
        locationsUrl.searchParams.set("readMask", "name,title,storefrontAddress");
        locationsUrl.searchParams.set("pageSize", "100");
        const locationsResponse = await fetch(locationsUrl, {
          headers: { Authorization: `Bearer ${token}` },
          signal: AbortSignal.timeout(30_000)
        });
        const locationsData = await locationsResponse.json().catch(() => ({}));
        if (!locationsResponse.ok) throw new Error(locationsData.error?.message || "Could not fetch Business Profile locations.");
        for (const location of (locationsData.locations || [])) {
          const title = String(location.title || "").toLowerCase();
          const address = location.storefrontAddress ? JSON.stringify(location.storefrontAddress).toLowerCase() : "";
          if (location.name && title.includes("zorko") && (!address || address.includes("mairwa"))) {
            targetLocations.push(location);
          }
        }
      }

      if (!targetLocations.length) {
        sendGoogleJson(res, 200, {
          ok: true,
          posted: 0,
          message: "No matching ZORKO Mairwa location was found. For safety, no other Business Profile location was processed."
        });
        return true;
      }

      let posted = 0;
      let skipped = 0;
      let failed = 0;
      let checked = 0;
      const maxPostsPerRun = 3;

      for (const location of targetLocations) {
        if (posted >= maxPostsPerRun) break;
        const reviewsUrl = new URL(`https://businessprofilereviews.googleapis.com/v1alpha/${location.name}/reviews`);
        reviewsUrl.searchParams.set("pageSize", "50");
        reviewsUrl.searchParams.set("orderBy", "updateTime desc");
        let pageToken = "";
        let pages = 0;

        do {
          if (posted >= maxPostsPerRun || pages >= 3) break;
          if (pageToken) reviewsUrl.searchParams.set("pageToken", pageToken);
          const reviewsResponse = await fetch(reviewsUrl, {
            headers: { Authorization: `Bearer ${token}` },
            signal: AbortSignal.timeout(30_000)
          });
          const reviewsData = await reviewsResponse.json().catch(() => ({}));
          if (!reviewsResponse.ok) throw new Error(reviewsData.error?.message || "Could not fetch Business Profile reviews.");
          for (const review of (reviewsData.reviews || [])) {
            if (posted >= maxPostsPerRun) break;
            checked++;
            const createdAt = Date.parse(review.createTime || "");
            if (!review.name || !Number.isFinite(createdAt) || createdAt < enabledSince.getTime()) {
              skipped++;
              continue;
            }
            const stars = parseStarRating(review.starRating);
            if (stars < 4 || stars > 5 || review.reviewReply?.comment || isSensitiveReview(review)) {
              skipped++;
              continue;
            }
            const { rows: priorRows } = await pool.query(
              "SELECT review_name FROM google_auto_reply_log WHERE review_name = $1 LIMIT 1",
              [review.name]
            );
            if (priorRows.length) {
              skipped++;
              continue;
            }

            try {
              const reviewComment = String(review.comment || `Customer left a ${stars}-star rating without a written comment.`).slice(0, 2000);
              const replyText = await generateReplyInternally(reviewComment, stars);
              const currentUrl = `https://businessprofilereviews.googleapis.com/v1alpha/${review.name}`;
              const currentResponse = await fetch(currentUrl, {
                headers: { Authorization: `Bearer ${token}` },
                signal: AbortSignal.timeout(30_000)
              });
              const currentReview = await currentResponse.json().catch(() => ({}));
              if (!currentResponse.ok) throw new Error(currentReview.error?.message || "Could not re-check the review before posting.");
              if (currentReview.reviewReply?.comment) {
                skipped++;
                continue;
              }

              const postResponse = await fetch(`${currentUrl}/reply`, {
                method: "PATCH",
                headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
                body: JSON.stringify({ comment: replyText }),
                signal: AbortSignal.timeout(30_000)
              });
              const postData = await postResponse.json().catch(() => ({}));
              if (!postResponse.ok) throw new Error(postData.error?.message || "Google did not accept the reply.");
              await pool.query(
                "INSERT INTO google_auto_reply_log (review_name, reply_text, google_reply_state) VALUES ($1, $2, $3) ON CONFLICT (review_name) DO NOTHING",
                [review.name, replyText, postData.reviewReplyState || "PENDING"]
              );
              posted++;
            } catch (error) {
              failed++;
              console.error("Scheduled auto-reply failed:", review.name, error.message);
            }
          }
          pageToken = reviewsData.nextPageToken || "";
          pages++;
        } while (pageToken);
      }

      sendGoogleJson(res, 200, {
        ok: true,
        baselineEstablished: false,
        checked,
        posted,
        skipped,
        failed,
        message: "Scheduled review processing finished."
      });
    } catch (error) {
      console.error("Scheduled review automation failed:", error.message);
      sendGoogleJson(res, 500, { error: error.message || "Scheduled review processing failed." });
    }
    return true;
  }

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Access-Control-Allow-Origin": ALLOWED_ORIGIN, "Vary": "Origin" });
  res.end(JSON.stringify({ error: "Google route not found" }));
  return true;
}

module.exports = { handleGoogleRoutes };
