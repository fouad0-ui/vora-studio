import { createClient } from "npm:@supabase/supabase-js@2";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const publishableKeys = JSON.parse(Deno.env.get("SUPABASE_PUBLISHABLE_KEYS") ?? "{}");
const secretKeys = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") ?? "{}");
const PUBLISHABLE_KEY = publishableKeys.default ?? Deno.env.get("SUPABASE_ANON_KEY") ?? "";
const SECRET_KEY = secretKeys.default ?? Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const META_APP_ID = "3006397769758941";
const META_APP_SECRET = Deno.env.get("META_APP_SECRET") ?? "";
const META_CONFIG_ID = "1133335963003657";
const META_REDIRECT_URI = "https://yfqngzqmyvtiphgylecu.supabase.co/functions/v1/instagram-oauth";
const API_VERSION = Deno.env.get("META_GRAPH_API_VERSION") ?? "v27.0";
const SITE_URL = "https://fouad0-ui.github.io/vora-studio/admin.html";
const ALLOWED_ORIGINS = new Set(["https://fouad0-ui.github.io", "http://localhost:5500", "http://127.0.0.1:5500"]);

const cors = (origin: string | null) => ({
  "Access-Control-Allow-Origin": origin && ALLOWED_ORIGINS.has(origin) ? origin : "null",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Vary": "Origin",
});
const json = (body: unknown, status = 200, origin: string | null = null) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors(origin), "Content-Type": "application/json" } });
const redirect = (status: string) => Response.redirect(new URL(`?instagram=${encodeURIComponent(status)}`, SITE_URL), 303);
const admin = () => createClient(SUPABASE_URL, SECRET_KEY, { auth: { persistSession: false, autoRefreshToken: false } });
const configured = () => Boolean(SUPABASE_URL && PUBLISHABLE_KEY && SECRET_KEY && META_APP_SECRET);

async function cryptoKey() {
  const material = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(META_APP_SECRET));
  return crypto.subtle.importKey("raw", material, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}
async function encryptToken(token: string) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await cryptoKey(), new TextEncoder().encode(token));
  return { ciphertext: btoa(String.fromCharCode(...new Uint8Array(cipher))), iv: btoa(String.fromCharCode(...iv)) };
}
async function decryptToken(ciphertext: string, iv: string) {
  const bytes = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes(iv) }, await cryptoKey(), bytes(ciphertext));
  return new TextDecoder().decode(plain);
}
async function hashState(value: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest)).map(x => x.toString(16).padStart(2, "0")).join("");
}
async function requireOwner(req: Request) {
  const auth = req.headers.get("authorization") ?? "";
  const token = auth.match(/^Bearer\s+(.+)$/i)?.[1];
  if (!token) throw new Response("Authentication required.", { status: 401 });
  const userClient = createClient(SUPABASE_URL, PUBLISHABLE_KEY, {
    auth: { persistSession: false, autoRefreshToken: false },
    global: { headers: { Authorization: `Bearer ${token}` } },
  });
  const { data, error } = await userClient.auth.getUser(token);
  if (error || !data.user) throw new Response("Invalid session.", { status: 401 });
  const { data: profile, error: profileError } = await admin().from("profiles").select("role").eq("id", data.user.id).maybeSingle();
  if (profileError || profile?.role !== "owner") throw new Response("Only the owner can manage Instagram integration.", { status: 403 });
  return data.user;
}
async function graph(path: string, token: string) {
  const url = new URL(`https://graph.facebook.com/${API_VERSION}/${path}`);
  url.searchParams.set("access_token", token);
  const response = await fetch(url);
  const data = await response.json().catch(() => ({}));
  if (!response.ok || data.error) throw new Error(data.error?.message ?? `Meta Graph API request failed (${response.status}).`);
  return data;
}
async function fetchInsights(id: string, token: string, metrics: string[], period = "day") {
  const url = new URL(`https://graph.facebook.com/${API_VERSION}/${id}/insights`);
  url.searchParams.set("metric", metrics.join(","));
  url.searchParams.set("period", period);
  url.searchParams.set("access_token", token);
  const response = await fetch(url);
  const data = await response.json().catch(() => ({}));
  if (!response.ok || data.error) return { error: data.error?.message ?? `Insights unavailable (${response.status}).`, data: [] };
  return { data: data.data ?? [] };
}
async function exchangeCode(code: string) {
  const url = new URL(`https://graph.facebook.com/${API_VERSION}/oauth/access_token`);
  url.searchParams.set("client_id", META_APP_ID);
  url.searchParams.set("client_secret", META_APP_SECRET);
  url.searchParams.set("redirect_uri", META_REDIRECT_URI);
  url.searchParams.set("code", code);
  const response = await fetch(url);
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.access_token) throw new Error(data.error?.message ?? "Meta authorization code exchange failed.");
  return data;
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors(origin) });
  if (!["GET", "POST"].includes(req.method)) return json({ error: "Method not allowed." }, 405, origin);
  if (origin && !ALLOWED_ORIGINS.has(origin)) return json({ error: "Origin not allowed." }, 403, origin);
  if (!SECRET_KEY || !PUBLISHABLE_KEY) return json({ error: "Supabase server configuration is incomplete." }, 500, origin);

  const url = new URL(req.url);
  const action = url.searchParams.get("action") ?? (req.method === "POST" ? (await req.json().catch(() => ({}))).action : "");
  if (req.method === "GET" && (action === "callback" || url.searchParams.has("code") || url.searchParams.has("error"))) {
    if (!configured()) return redirect("configuration_required");
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    if (url.searchParams.has("error") || !code || !state) return redirect("authorization_cancelled");
    try {
      const stateHash = await hashState(state);
      const db = admin();
      const { data: pending, error: stateError } = await db.from("instagram_private.oauth_states")
        .select("state_hash,user_id,expires_at,consumed_at").eq("state_hash", stateHash).maybeSingle();
      if (stateError || !pending || pending.consumed_at || new Date(pending.expires_at).getTime() <= Date.now()) return redirect("invalid_state");
      const { data: consumed, error: consumeError } = await db.from("instagram_private.oauth_states")
        .update({ consumed_at: new Date().toISOString() }).eq("state_hash", stateHash).is("consumed_at", null)
        .gt("expires_at", new Date().toISOString()).select("user_id");
      if (consumeError || !consumed?.length) return redirect("invalid_state");
      if (consumed[0].user_id !== pending.user_id) return redirect("invalid_state");
      const { data: callbackProfile, error: callbackProfileError } = await db.from("profiles")
        .select("role").eq("id", pending.user_id).maybeSingle();
      if (callbackProfileError || callbackProfile?.role !== "owner") return redirect("owner_access_revoked");

      const tokenData = await exchangeCode(code);
      const token = String(tokenData.access_token);
      const facebookUser = await graph("me?fields=id,name", token);
      const accounts = await graph("me/assigned_instagram_accounts?fields=id,username,account_type,followers_count,media_count&limit=100", token);
      const available = Array.isArray(accounts.data) ? accounts.data : [];
      if (!available.length) return redirect("no_instagram_account");
      const preferred = available.find((account: Record<string, unknown>) => String(account.username ?? "").toLowerCase() === "vora.studio_11");
      const selected = preferred ?? (available.length === 1 ? available[0] : null);
      if (!selected) return redirect("multiple_accounts");

      const encrypted = await encryptToken(token);
      const expiresAt = new Date(Date.now() + Number(tokenData.expires_in ?? 315360000) * 1000).toISOString();
      const { error: saveError } = await db.from("instagram_private.connections").upsert({
        id: true, instagram_user_id: String(selected.id),
        username: selected.username ?? null, account_type: selected.account_type ?? null,
        media_count: selected.media_count ?? null, followers_count: selected.followers_count ?? null,
        token_ciphertext: encrypted.ciphertext, token_iv: encrypted.iv,
        token_expires_at: expiresAt,
        granted_scopes: ["instagram_basic", "instagram_manage_insights"],
        updated_at: new Date().toISOString(),
      }, { onConflict: "id" });
      if (saveError) throw saveError;
      console.log("Instagram Unified Login connected for account:", String(selected.username ?? selected.id), "Meta user:", String(facebookUser.id ?? "unknown"));
      return redirect("connected");
    } catch (error) {
      console.error("Instagram Unified Login callback failed:", error instanceof Error ? error.message : "unknown");
      return redirect("connection_failed");
    }
  }

  try {
    if (!configured()) return json({ error: "Meta Unified Login is not configured on the server yet." }, 503, origin);
    const user = await requireOwner(req);
    const db = admin();

    if (action === "start") {
      const state = Array.from(crypto.getRandomValues(new Uint8Array(32)), x => x.toString(16).padStart(2, "0")).join("");
      const { error } = await db.from("instagram_private.oauth_states").insert({
        state_hash: await hashState(state), user_id: user.id,
        expires_at: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
      });
      if (error) throw error;
      const authUrl = new URL("https://www.facebook.com/dialog/oauth");
      authUrl.searchParams.set("client_id", META_APP_ID);
      authUrl.searchParams.set("config_id", META_CONFIG_ID);
      authUrl.searchParams.set("display", "popup");
      authUrl.searchParams.set("override_default_response_type", "true");
      authUrl.searchParams.set("state", state);
      authUrl.searchParams.set("redirect_uri", META_REDIRECT_URI);
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("override_default_response_type", "true");
      return json({ authorization_url: authUrl.toString() }, 200, origin);
    }

    if (action === "status") {
      const { data, error } = await db.from("instagram_private.connections")
        .select("instagram_user_id,username,account_type,media_count,followers_count,token_expires_at,last_synced_at,granted_scopes")
        .eq("id", true).maybeSingle();
      if (error) throw error;
      return json({ connected: Boolean(data), account: data ?? null }, 200, origin);
    }

    if (action === "disconnect") {
      const { error } = await db.from("instagram_private.connections").delete().eq("id", true);
      if (error) throw error;
      return json({ success: true }, 200, origin);
    }

    if (action === "sync") {
      const { data: connection, error } = await db.from("instagram_private.connections")
        .select("instagram_user_id,token_ciphertext,token_iv,token_expires_at").eq("id", true).maybeSingle();
      if (error) throw error;
      if (!connection) return json({ error: "Instagram account is not connected." }, 404, origin);
      let token = await decryptToken(connection.token_ciphertext, connection.token_iv);
      let tokenExpiresAt = new Date(connection.token_expires_at).getTime();
      if (tokenExpiresAt <= Date.now()) return json({ error: "Meta access token expired. Reconnect the account." }, 401, origin);
      if (tokenExpiresAt < Date.now() + 10 * 86400000 && tokenExpiresAt < Date.now() + 180 * 86400000) {
        const refreshUrl = new URL(`https://graph.facebook.com/${API_VERSION}/oauth/access_token`);
        refreshUrl.searchParams.set("grant_type", "fb_exchange_token");
        refreshUrl.searchParams.set("client_id", META_APP_ID);
        refreshUrl.searchParams.set("client_secret", META_APP_SECRET);
        refreshUrl.searchParams.set("set_token_expires_in_60_days", "true");
        refreshUrl.searchParams.set("fb_exchange_token", token);
        const refreshResponse = await fetch(refreshUrl);
        const refreshData = await refreshResponse.json().catch(() => ({}));
        if (!refreshResponse.ok || !refreshData.access_token) return json({ error: "Meta token refresh failed. Reconnect the account." }, 401, origin);
        token = refreshData.access_token;
        tokenExpiresAt = Date.now() + Number(refreshData.expires_in ?? 5184000) * 1000;
        const encrypted = await encryptToken(token);
        const { error: tokenUpdateError } = await db.from("instagram_private.connections").update({
          token_ciphertext: encrypted.ciphertext, token_iv: encrypted.iv,
          token_expires_at: new Date(tokenExpiresAt).toISOString(), updated_at: new Date().toISOString(),
        }).eq("id", true);
        if (tokenUpdateError) throw tokenUpdateError;
      }
      const [accountInsights, mediaPage] = await Promise.all([
        fetchInsights(connection.instagram_user_id, token, ["reach", "profile_views", "total_interactions", "views", "follower_count"]),
        graph(`${connection.instagram_user_id}/media?fields=id,caption,media_type,media_product_type,permalink,timestamp,like_count,comments_count&limit=30`, token),
      ]);
      const media = await Promise.all((mediaPage.data ?? []).map(async (item: Record<string, unknown>) => {
        const metricNames = item.media_product_type === "REELS"
          ? ["views", "reach", "likes", "comments", "shares", "saved", "total_interactions"]
          : ["reach", "likes", "comments", "saved", "shares", "total_interactions"];
        const insights = await fetchInsights(String(item.id), token, metricNames, "lifetime");
        return { ...item, insights: insights.data, insights_error: insights.error ?? null };
      }));
      const metrics = Object.fromEntries((accountInsights.data ?? []).map((item: { name: string; values?: { value: number }[] }) => [item.name, item.values?.[0]?.value ?? null]));
      const followers = metrics.follower_count ?? null;
      const { error: updateError } = await db.from("instagram_private.connections").update({
        followers_count: followers, last_synced_at: new Date().toISOString(), updated_at: new Date().toISOString(),
      }).eq("id", true);
      if (updateError) throw updateError;
      return json({
        account: { instagram_user_id: connection.instagram_user_id, followers_count: followers, metrics, insights_error: accountInsights.error ?? null },
        media, synced_at: new Date().toISOString(),
      }, 200, origin);
    }
    return json({ error: "Unknown action." }, 400, origin);
  } catch (error) {
    if (error instanceof Response) return json({ error: await error.text() }, error.status, origin);
    console.error("Instagram integration error:", error instanceof Error ? error.message : "unknown");
    return json({ error: "Instagram operation could not be completed." }, 500, origin);
  }
});
