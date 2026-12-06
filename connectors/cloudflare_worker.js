/**
 * Verix NIDS & WAF - Cloudflare Worker Edge Connector
 * Zero-Code-Touch Protection langsung di Edge Cloudflare (Domain Asli).
 *
 * Cara Pasang (2 Menit):
 * 1. Buka Cloudflare Dashboard -> Workers & Pages -> Create -> Create Worker.
 * 2. Paste seluruh kode ini ke editor Worker -> klik Deploy.
 * 3. Buka menu domain Anda -> Workers Routes -> Add Route:
 *      Route  : domain-anda.com/*
 *      Worker : pilih Worker yang baru dibuat
 * 4. Selesai! Seluruh trafik dinamis akan diperiksa Verix secara real-time.
 */

const VERIX_ENDPOINT = "__VERIX_ENDPOINT__";
const VERIX_API_KEY  = "__VERIX_API_KEY__";
const VERIX_MODE     = "__VERIX_MODE__"; // "block" = Blokir Aktif 403/429 | "monitor" = Pasif 0ms delay
const VERIX_TIMEOUT_MS = 1800;           // Fail-Open: jika Verix lambat/mati, website tetap terbuka 100%

const STATIC_EXT_RE = /\.(css|js|mjs|map|png|jpe?g|gif|webp|avif|ico|svg|woff2?|ttf|eot|otf|mp4|webm|pdf)$/i;

function buildBlockedHtml(statusCode, verdict, clientIp, uri) {
  const safeUri = String(uri || "/").replace(/[<>&"']/g, (c) => ({
    "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&#39;"
  }[c]));
  const safeVerdict = String(verdict || "Ancaman Terdeteksi").replace(/[<>&"']/g, "");
  const title = statusCode === 429 ? "429 - Traffic Flood Diblokir" : "403 - Akses Diblokir Verix WAF";

  return `<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${title}</title>
  <style>
    body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#07130F;color:#E6F4EF;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding:24px;}
    .card{max-width:520px;width:100%;background:#0D1F19;border:1px solid rgba(16,185,129,0.28);border-radius:14px;padding:28px;box-shadow:0 20px 50px rgba(0,0,0,0.45);}
    .badge{display:inline-block;padding:4px 10px;border-radius:999px;background:rgba(239,68,68,0.16);border:1px solid rgba(239,68,68,0.45);color:#FCA5A5;font-size:12px;font-weight:700;margin-bottom:14px;}
    h1{margin:0 0 8px;font-size:21px;color:#FFFFFF;}
    p{margin:0 0 18px;font-size:13.5px;line-height:1.6;color:#A7C4B8;}
    .meta{background:#081611;border:1px solid rgba(255,255,255,0.08);border-radius:10px;padding:12px 14px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;color:#6EE7B7;word-break:break-all;}
    .row{margin:4px 0;}
    .foot{margin-top:16px;font-size:11.5px;color:#6C857D;}
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">VERIX EDGE WAF - HTTP ${statusCode}</div>
    <h1>Permintaan Diblokir Sistem Keamanan</h1>
    <p>Aktivitas mencurigakan (<strong>${safeVerdict}</strong>) terdeteksi pada permintaan Anda dan dihentikan di Cloudflare Edge sebelum mencapai server aplikasi.</p>
    <div class="meta">
      <div class="row">Alasan : ${safeVerdict}</div>
      <div class="row">IP     : ${clientIp}</div>
      <div class="row">Target : ${safeUri}</div>
    </div>
    <div class="foot">Protected by Verix NIDS &amp; WAF - Edge Connector</div>
  </div>
</body>
</html>`;
}

async function inspectWithVerix(payload) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), VERIX_TIMEOUT_MS);
  try {
    const resp = await fetch(VERIX_ENDPOINT, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-NIDS-KEY": VERIX_API_KEY,
        "User-Agent": "Verix-CF-Worker/1.0"
      },
      body: JSON.stringify(payload),
      signal: controller.signal
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch (_) {
    // Fail-Open: jika Verix timeout atau offline, biarkan website tetap berjalan normal
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // Bypass aset statis dengan 0ms overhead
    if (STATIC_EXT_RE.test(url.pathname)) {
      return fetch(request);
    }

    const clientIp =
      request.headers.get("CF-Connecting-IP") ||
      (request.headers.get("X-Forwarded-For") || "").split(",")[0].trim() ||
      "127.0.0.1";
    const method = (request.method || "GET").toUpperCase();
    const uri = (url.pathname || "/") + (url.search || "");
    const userAgent = request.headers.get("User-Agent") || "";

    // Ambil sampel body untuk POST/PUT/PATCH teks/JSON/form (maks 2 KB agar upload besar tetap lancar)
    let postBody = "";
    if (method === "POST" || method === "PUT" || method === "PATCH") {
      const ct = (request.headers.get("Content-Type") || "").toLowerCase();
      if (ct.includes("application/x-www-form-urlencoded") || ct.includes("application/json") || ct.includes("text/")) {
        try {
          const text = await request.clone().text();
          postBody = text.slice(0, 2000);
        } catch (_) {
          postBody = "";
        }
      }
    }

    const payload = {
      api_key: VERIX_API_KEY,
      ip_address: clientIp,
      method,
      request_uri: uri,
      user_agent: userAgent,
      post_body: postBody,
      status_code: 200,
      action_mode: VERIX_MODE,
      connector_source: "cloudflare_worker"
    };

    // Mode Monitor (0ms delay - kirim di background setelah respons dikirim ke pengunjung)
    if (VERIX_MODE === "monitor") {
      ctx.waitUntil(inspectWithVerix(payload));
      return fetch(request);
    }

    // Mode Blokir Aktif (Inline Edge WAF - cegat serangan sebelum menyentuh origin)
    const result = await inspectWithVerix(payload);
    if (result && (result.blocked === true || (result.verdict && result.verdict !== "BENIGN"))) {
      const blockStatus = result.block_status === 429 ? 429 : 403;
      return new Response(buildBlockedHtml(blockStatus, result.verdict, clientIp, uri), {
        status: blockStatus,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Verix-WAF": "Blocked"
        }
      });
    }

    return fetch(request);
  }
};
