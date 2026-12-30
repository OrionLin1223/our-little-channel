// 桃園－台中 雙人小工具 v1：send-push Edge Function
// 前端傳送成功後呼叫這支，通知配對中的「對方」。
// 通知內容只寫「桃園傳來新照片 ♥」這類，不含訊息內容（內容是端到端加密的，
// 伺服器本來就看不到）。
//
// 推播金鑰（VAPID）不用手動產生：第一次被呼叫時，這支函式會用 WebCrypto
// 產生 P-256 金鑰對並存進 vapid_keys 表（只有 service role 能存取），
// private key 不經任何人的手。前端開啟通知時先 GET 這支拿 public key。
// 若有在 secrets 手動設定 VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY，優先用 env。
// VAPID_SUBJECT 可選（mailto:你的信箱，預設 mailto:example@example.com）。
//
// 部署時要關閉 JWT 驗證（GET 只回 public key，本來就是公開的；
// POST 由函式內部自己驗證呼叫者的登入 JWT 與成員身分）：
//   supabase functions deploy send-push --no-verify-jwt
// （supabase/config.toml 裡也已設定 verify_jwt = false）
// SUPABASE_URL 與金鑰由平台自動注入；service/secret key 只存在這裡的
// 環境變數，絕對不要放進前端。

// @ts-ignore: npm 套件在 Deno 部署時解析，本機型別檢查可忽略
import webpush from "npm:web-push@3.6.7";
import { createClient } from "npm:@supabase/supabase-js@2.120.1";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

// 新版專案注入 SUPABASE_SECRET_KEYS / SUPABASE_PUBLISHABLE_KEYS（JSON 物件），
// 舊版注入 SUPABASE_SERVICE_ROLE_KEY / SUPABASE_ANON_KEY，兩種都支援。
function envKey(jsonName: string, legacyName: string): string {
  const legacy = Deno.env.get(legacyName);
  if (legacy) return legacy;
  const raw = Deno.env.get(jsonName);
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.default === "string") return parsed.default;
    } catch { /* 不是 JSON 就往下走舊變數 */ }
  }
  return Deno.env.get(legacyName) ?? "";
}

type Admin = ReturnType<typeof createClient>;

function base64Url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// 取得 VAPID 金鑰：env 有設定優先用 env；否則讀 vapid_keys 表，
// 表裡沒有就產生一組存進去。併發時 insert on conflict do nothing，
// 最後一律以表裡那組為準，確保所有人拿到同一把 public key。
async function getOrCreateVapid(
  admin: Admin,
): Promise<{ publicKey: string; privateKey: string }> {
  const envPublic = Deno.env.get("VAPID_PUBLIC_KEY") ?? "";
  const envPrivate = Deno.env.get("VAPID_PRIVATE_KEY") ?? "";
  if (envPublic && envPrivate) {
    return { publicKey: envPublic, privateKey: envPrivate };
  }

  const { data: existing, error: selectError } = await admin
    .from("vapid_keys")
    .select("public_key, private_key")
    .eq("id", 1)
    .maybeSingle();
  if (selectError) throw selectError;
  if (existing) {
    return { publicKey: existing.public_key, privateKey: existing.private_key };
  }

  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  // public：65-byte 未壓縮點（0x04 || x || y），web-push 格式
  const publicRaw = new Uint8Array(
    await crypto.subtle.exportKey("raw", pair.publicKey),
  );
  // private：JWK 的 d 值就是 32-byte 私鑰的 base64url，web-push 格式
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  if (!jwk.d) throw new Error("vapid_key_generation_failed");

  const { error: insertError } = await admin
    .from("vapid_keys")
    .upsert(
      { id: 1, public_key: base64Url(publicRaw), private_key: jwk.d },
      { onConflict: "id", ignoreDuplicates: true },
    );
  if (insertError) throw insertError;

  const { data: stored, error: rereadError } = await admin
    .from("vapid_keys")
    .select("public_key, private_key")
    .eq("id", 1)
    .single();
  if (rereadError) throw rereadError;
  return { publicKey: stored.public_key, privateKey: stored.private_key };
}

const KIND_TEXT: Record<string, string> = {
  photo: "傳來新照片 ♥",
  text: "傳來一張小紙條 ♥",
  miss: "說想你了 ♥",
  date: "更新了見面日 ♥",
};

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });

  const supabaseUrl = Deno.env.get("SUPABASE_URL") ?? "";
  const anonKey = envKey("SUPABASE_PUBLISHABLE_KEYS", "SUPABASE_ANON_KEY");
  const serviceKey = envKey("SUPABASE_SECRET_KEYS", "SUPABASE_SERVICE_ROLE_KEY");
  const vapidSubject = Deno.env.get("VAPID_SUBJECT") ?? "mailto:example@example.com";
  const admin = createClient(supabaseUrl, serviceKey);

  // GET：回傳 VAPID public key（沒有就先自動產生）。public key 本來就公開。
  if (req.method === "GET") {
    try {
      const { publicKey } = await getOrCreateVapid(admin);
      return json({ publicKey });
    } catch (e) {
      const err = e as { message?: string; code?: string; details?: string; hint?: string };
      return json({
        error: "vapid_unavailable",
        detail: err?.message ?? String(e),
        code: err?.code ?? null,
        hint: err?.hint ?? null,
        env: {
          hasLegacyService: !!Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"),
          hasSecretKeys: !!Deno.env.get("SUPABASE_SECRET_KEYS"),
          serviceKeyKind: serviceKey.startsWith("sb_") ? "sb" : serviceKey.startsWith("eyJ") ? "jwt" : "other",
          serviceKeyLen: serviceKey.length,
        },
      }, 500);
    }
  }
  if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405);

  // 1) 驗證呼叫者身分（前端 functions.invoke 會自動帶上登入 JWT）
  const authHeader = req.headers.get("Authorization") ?? "";
  const userClient = createClient(supabaseUrl, anonKey, {
    global: { headers: { Authorization: authHeader } },
  });
  const { data: userData, error: userError } = await userClient.auth.getUser();
  if (userError || !userData.user) return json({ error: "not_signed_in" }, 401);
  const callerId = userData.user.id;

  let pairId = "";
  let kind = "text";
  try {
    const body = await req.json();
    pairId = String(body.pair_id ?? "");
    kind = String(body.kind ?? "text");
  } catch {
    return json({ error: "invalid_json" }, 400);
  }
  if (!pairId) return json({ error: "missing_pair_id" }, 400);
  if (!(kind in KIND_TEXT)) kind = "text";

  // 2) 驗證呼叫者是這個配對的成員，並取得角色（不信任前端傳來的角色）
  const { data: members, error: memberError } = await admin
    .from("members")
    .select("user_id, role")
    .eq("pair_id", pairId);
  if (memberError) return json({ error: "member_lookup_failed" }, 500);
  const caller = (members ?? []).find((m: { user_id: string }) => m.user_id === callerId);
  if (!caller) return json({ error: "not_a_member" }, 403);
  const partnerIds = (members ?? [])
    .filter((m: { user_id: string }) => m.user_id !== callerId)
    .map((m: { user_id: string }) => m.user_id);
  if (partnerIds.length === 0) return json({ sent: 0, note: "partner_not_joined_yet" });

  // 3) 查對方的推播訂閱並送出
  const { data: subs, error: subError } = await admin
    .from("push_subscriptions")
    .select("id, endpoint, subscription")
    .in("user_id", partnerIds);
  if (subError) return json({ error: "subscription_lookup_failed" }, 500);
  if (!subs || subs.length === 0) return json({ sent: 0, note: "partner_no_subscription" });

  let vapid: { publicKey: string; privateKey: string };
  try {
    vapid = await getOrCreateVapid(admin);
  } catch {
    return json({ error: "vapid_unavailable" }, 500);
  }
  webpush.setVapidDetails(vapidSubject, vapid.publicKey, vapid.privateKey);
  const payload = JSON.stringify({
    title: "桃園－台中",
    body: caller.role + KIND_TEXT[kind],
    url: "./",
  });

  let sent = 0;
  for (const sub of subs) {
    try {
      await webpush.sendNotification(sub.subscription, payload);
      sent++;
    } catch (err) {
      const statusCode = (err as { statusCode?: number })?.statusCode;
      if (statusCode === 404 || statusCode === 410) {
        // 訂閱已失效（解除安裝/換裝置），清掉避免之後一直失敗
        await admin.from("push_subscriptions").delete().eq("id", sub.id);
      }
    }
  }
  return json({ sent });
});
