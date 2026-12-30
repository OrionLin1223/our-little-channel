// ============================================================
// 桃園－台中 雙人小工具 v1 設定
// Supabase 專案已建好（tao-tc），下面兩個值已填好，不用再改。
//
// SUPABASE_URL / SUPABASE_ANON_KEY：
//   Project URL 與 publishable key（sb_publishable_ 開頭）。
//   publishable key 本來就是給前端公開用的，放在這裡沒問題（資料靠 RLS 保護）。
//   【絕對不要】把 secret / service_role key 放進這個檔案或任何前端檔案！
// VAPID_PUBLIC_KEY：
//   留空即可。推播金鑰由 send-push Edge Function 第一次被呼叫時
//   自動產生並保管在資料庫（vapid_keys 表），前端開啟通知時會
//   向它拿 public key。private key 不經任何人的手、也不放前端。
//
// URL 與 key 都留空 = 預覽模式：可以看介面、自己玩，對方收不到任何東西。
// ============================================================
window.TAO_TC_CONFIG = {
  SUPABASE_URL: "https://qovavknepjhlzuxoguud.supabase.co",
  SUPABASE_ANON_KEY: "sb_publishable_spllcOP6TtREfRm_ttVsvw_YdaKsTH2",
  VAPID_PUBLIC_KEY: "",
};
