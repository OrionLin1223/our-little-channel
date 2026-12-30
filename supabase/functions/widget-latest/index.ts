// 桃園－台中 雙人小工具 v1：widget-latest Edge Function
// iPhone Scriptable 小工具用 widget token 換最新快照 JSON。
// token 只以 SHA-256 hash 存放在 widget_snapshots，這裡也只比對 hash。
//
// 部署時要關閉 JWT 驗證（Scriptable 沒有 Supabase 登入 JWT，改用 token 驗證）：
//   supabase functions deploy widget-latest --no-verify-jwt
// （supabase/config.toml 裡也已設定 verify_jwt = false）

import { createClient } from "npm:@supabase/supabase-js@2.120.1";

// 新版專案注入 SUPABASE_SECRET_KEYS（JSON 物件），
// 舊版注入 SUPABASE_SERVICE_ROLE_KEY，兩種都支援。
function serviceKey(): string {
  const legacy = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (legacy) return legacy;
  const raw = Deno.env.get("SUPABASE_SECRET_KEYS");
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.default === "string") return parsed.default;
    } catch { /* 不是 JSON 就往下走舊變數 */ }
  }
  return Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
}

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, content-type",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "GET") return json({ error: "method_not_allowed" }, 405);

  // token 可放 Authorization: Bearer <token>（建議）或 ?token=<token>
  const url = new URL(req.url);
  const auth = req.headers.get("Authorization") ?? "";
  const token = auth.startsWith("Bearer ")
    ? auth.slice("Bearer ".length).trim()
    : (url.searchParams.get("token") ?? "").trim();
  if (!token) return json({ error: "missing_token" }, 401);

  const admin = createClient(
    Deno.env.get("SUPABASE_URL") ?? "",
    serviceKey(),
  );

  const tokenHash = await sha256Hex(token);
  const { data, error } = await admin
    .from("widget_snapshots")
    .select("role, photo, note, countdown, updated_at, enabled")
    .eq("token_hash", tokenHash)
    .maybeSingle();

  if (error) return json({ error: "lookup_failed", detail: error.message, code: error.code ?? null, hint: error.hint ?? null }, 500);
  if (!data || !data.enabled) return json({ error: "invalid_token" }, 401);

  return json({
    role: data.role,
    photo: data.photo,          // 小縮圖 data URL，可能為 null
    note: data.note,            // 最新小紙條文字，可能為 null
    countdown: data.countdown,  // 例如「再 5 天見面」
    updated_at: data.updated_at,
  });
});
