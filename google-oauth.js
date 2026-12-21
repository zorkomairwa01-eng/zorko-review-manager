const { Pool } = require("pg");
const crypto = require("node:crypto");

const SCOPE = "openid email https://www.googleapis.com/auth/business.manage";
const REDIRECT_URI = process.env.GOOGLE_REDIRECT_URI;
const ALLOWED_ORIGIN = (process.env.ALLOWED_ORIGIN || "https://zorkomairwa01-eng.github.io").replace(/^(https?:\/\/[^/]+).*$/, "$1");
const pool = process.env.DATABASE_URL
  ? new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } })
  : null;
const pendingStates = new Map();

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
  if (!pathname.startsWith("/auth/google") && pathname !== "/oauth2callback" && !pathname.startsWith("/api/google/")) return false;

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
      html(res, 200, "Google account connected successfully. You can close this tab and return to ZORKO Review Manager.");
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

  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Access-Control-Allow-Origin": ALLOWED_ORIGIN, "Vary": "Origin" });
  res.end(JSON.stringify({ error: "Google route not found" }));
  return true;
}

module.exports = { handleGoogleRoutes };
