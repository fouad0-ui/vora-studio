import { createClient } from "npm:@supabase/supabase-js@2";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const publishableKeys = JSON.parse(Deno.env.get("SUPABASE_PUBLISHABLE_KEYS") ?? "{}");
const secretKeys = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") ?? "{}");
const PUBLISHABLE_KEY = publishableKeys.default ?? Deno.env.get("SUPABASE_ANON_KEY") ?? "";
const SECRET_KEY = secretKeys.default ?? Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const ALLOWED_ORIGINS = new Set([
  "https://fouad0-ui.github.io",
  "http://localhost:5500",
  "http://127.0.0.1:5500",
]);

const corsHeaders = (origin: string | null) => ({
  "Access-Control-Allow-Origin": origin && ALLOWED_ORIGINS.has(origin) ? origin : "null",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
});

const json = (body: unknown, status = 200, origin: string | null = null) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(origin), "Content-Type": "application/json" },
  });

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders(origin) });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405, origin);
  if (!origin || !ALLOWED_ORIGINS.has(origin)) return json({ error: "Origin not allowed" }, 403, origin);
  if (!PUBLISHABLE_KEY || !SECRET_KEY) return json({ error: "Server configuration is incomplete." }, 500, origin);

  try {
    const authHeader = req.headers.get("authorization") ?? "";
    const token = authHeader.replace(/^Bearer\s+/i, "");
    if (!token || token === authHeader) return json({ error: "Authentication required." }, 401, origin);

    const userClient = createClient(SUPABASE_URL, PUBLISHABLE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false },
      global: { headers: { Authorization: `Bearer ${token}` } },
    });
    const { data: userData, error: userError } = await userClient.auth.getUser(token);
    if (userError || !userData.user) return json({ error: "Invalid session." }, 401, origin);

    const admin = createClient(SUPABASE_URL, SECRET_KEY, {
      auth: { persistSession: false, autoRefreshToken: false },
    });
    const { data: profile, error: profileError } = await admin
      .from("profiles").select("role").eq("id", userData.user.id).maybeSingle();
    if (profileError || profile?.role !== "owner") {
      return json({ error: "Only the owner can manage team access." }, 403, origin);
    }

    const body = await req.json().catch(() => ({}));
    const action = String(body.action ?? "");

    if (action === "list") {
      const { data: members, error } = await admin
        .from("team_members").select("user_id, role, added_at, invited_by").order("added_at", { ascending: false });
      if (error) throw error;
      const results = await Promise.all((members ?? []).map(async (member) => {
        const [{ data: authResult }, { data: memberProfile }] = await Promise.all([
          admin.auth.admin.getUserById(member.user_id),
          admin.from("profiles").select("full_name").eq("id", member.user_id).maybeSingle(),
        ]);
        return {
          user_id: member.user_id,
          role: member.role,
          added_at: member.added_at,
          email: authResult.user?.email ?? "",
          full_name: memberProfile?.full_name ?? "",
          email_confirmed: Boolean(authResult.user?.email_confirmed_at),
        };
      }));
      return json({ members: results }, 200, origin);
    }

    if (action === "invite") {
      const email = String(body.email ?? "").trim().toLowerCase();
      const role = String(body.role ?? "");
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return json({ error: "Enter a valid email address." }, 400, origin);
      }
      if (role !== "admin" && role !== "editor") {
        return json({ error: "Choose a valid team role." }, 400, origin);
      }

      const { data: invited, error: inviteError } = await admin.auth.admin.inviteUserByEmail(email, {
        redirectTo: "https://fouad0-ui.github.io/vora-studio/admin.html",
        data: { vora_invite_pending: true },
      });

      if (inviteError || !invited.user) {
        const alreadyRegistered = /already registered|already exists|user already/i.test(inviteError?.message ?? "");
        if (!alreadyRegistered) {
          return json({ error: inviteError?.message ?? "Invitation could not be created." }, 400, origin);
        }

        const { data: listed, error: listError } = await admin.auth.admin.listUsers({ page: 1, perPage: 1000 });
        if (listError) throw listError;
        const existingUser = listed.users.find((candidate) => candidate.email?.toLowerCase() === email);
        if (!existingUser) {
          return json({ error: "An account already exists for this email, but it could not be located." }, 409, origin);
        }
        if (!existingUser.email_confirmed_at) {
          return json({ error: "This account exists but its email is not confirmed. Confirm the email before granting team access." }, 409, origin);
        }

        const { data: existingProfile, error: existingProfileError } = await admin
          .from("profiles").select("role").eq("id", existingUser.id).maybeSingle();
        if (existingProfileError) throw existingProfileError;
        if (!existingProfile || existingProfile.role === "owner") {
          return json({ error: "This account cannot be added with the selected team role." }, 400, origin);
        }

        const previousRole = existingProfile.role;
        const { error: profileUpdateError } = await admin
          .from("profiles").update({ role }).eq("id", existingUser.id);
        if (profileUpdateError) throw profileUpdateError;

        const { error: memberUpsertError } = await admin.from("team_members").upsert({
          user_id: existingUser.id,
          role,
          invited_by: userData.user.id,
        }, { onConflict: "user_id" });
        if (memberUpsertError) {
          await admin.from("profiles").update({ role: previousRole }).eq("id", existingUser.id);
          throw memberUpsertError;
        }

        return json({
          success: true,
          existing_account: true,
          message: "Existing account added to the team.",
        }, 200, origin);
      }

      const invitedUserId = invited.user.id;
      const { error: profileUpdateError } = await admin
        .from("profiles").update({ role }).eq("id", invitedUserId);
      if (profileUpdateError) {
        await admin.auth.admin.deleteUser(invitedUserId);
        return json({ error: "Invitation setup failed. The pending account was rolled back." }, 500, origin);
      }

      const { error: memberInsertError } = await admin.from("team_members").insert({
        user_id: invitedUserId,
        role,
        invited_by: userData.user.id,
      });
      if (memberInsertError) {
        await admin.from("profiles").update({ role: "user" }).eq("id", invitedUserId);
        await admin.auth.admin.deleteUser(invitedUserId);
        return json({ error: "Team registration failed. The pending account was rolled back." }, 500, origin);
      }
      return json({ success: true, message: "Invitation email sent." }, 200, origin);
    }

    if (action === "revoke") {
      const userId = String(body.user_id ?? "");
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(userId)) {
        return json({ error: "Invalid team member." }, 400, origin);
      }
      if (userId === userData.user.id) return json({ error: "You cannot revoke your own owner access." }, 400, origin);

      const { data: member, error: memberError } = await admin
        .from("team_members").select("user_id").eq("user_id", userId).maybeSingle();
      if (memberError) throw memberError;
      if (!member) return json({ error: "Team member not found." }, 404, origin);

      const { error: roleError } = await admin.from("profiles").update({ role: "user" }).eq("id", userId);
      if (roleError) throw roleError;
      const { error: deleteError } = await admin.from("team_members").delete().eq("user_id", userId);
      if (deleteError) {
        return json({ error: "Access was downgraded, but the team list needs reconciliation." }, 500, origin);
      }
      return json({ success: true, message: "Team access revoked." }, 200, origin);
    }

    return json({ error: "Unknown action." }, 400, origin);
  } catch (error) {
    console.error("manage-team error:", error instanceof Error ? error.message : "unknown");
    return json({ error: "The team operation could not be completed." }, 500, origin);
  }
});
