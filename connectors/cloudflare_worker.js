/**
 * Verix NIDS & WAF - Cloudflare Worker Edge Connector
 * Zero-Code-Touch Protection langsung di Edge Cloudflare (Domain Asli).
 *
 * Cara Pasang (2 Menit):
 * 1. Buka Cloudflare Dashboard -> Workers & Pages -> Create -> Start with Hello World!.
 * 2. Paste seluruh kode ini ke editor Worker -> klik Deploy.
 * 3. Buka tab Domains pada Worker -> + Add -> Route:
 *      Route        : domain-anda.com/*
 *      Failure mode : Fail open (proceed)
 * 4. Selesai! Seluruh trafik dinamis akan diperiksa Verix secara real-time.
 */

const VERIX_ENDPOINT = "__VERIX_ENDPOINT__";
const VERIX_API_KEY  = "__VERIX_API_KEY__";
const VERIX_MODE     = "__VERIX_MODE__"; // "block" = Blokir Aktif 403/429 | "monitor" = Pasif 0ms delay
const VERIX_TIMEOUT_MS = 1800;           // Fail-Open: jika Verix lambat/mati, website tetap terbuka 100%

const STATIC_EXT_RE = /\.(css|js|mjs|map|png|jpe?g|gif|webp|avif|ico|svg|woff2?|ttf|eot|otf|mp4|webm|pdf)$/i;

function escHtml(val) {
  return String(val || "").replace(/[<>&"']/g, (c) => ({
    "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function getThreatTheme(statusCode, verdict) {
  const v = String(verdict || "").toLowerCase();
  if (statusCode === 429 || v.includes("ddos") || v.includes("flood")) {
    return { accent: "#DC2626", soft: "#FEF2F2", border: "#FECACA", label: "HTTP 429 - RATE LIMIT EXCEEDED" };
  }
  if (v.includes("sql")) {
    return { accent: "#7C3AED", soft: "#F5F3FF", border: "#DDD6FE", label: "HTTP 403 - SQL INJECTION BLOCKED" };
  }
  if (v.includes("xss")) {
    return { accent: "#D97706", soft: "#FFFBEB", border: "#FDE68A", label: "HTTP 403 - XSS PAYLOAD BLOCKED" };
  }
  return { accent: "#DC2626", soft: "#FEF2F2", border: "#FECACA", label: `HTTP ${statusCode} - ACCESS BLOCKED` };
}

function buildBlockedHtml(statusCode, verdict, clientIp, uri, host, rayId) {
  const safeUri = escHtml(uri || "/");
  const safeHost = escHtml(host || "Protected Site");
  const safeIp = escHtml(clientIp || "Unknown");
  const safeVerdict = escHtml(verdict || "Security Threat Detected");
  const safeRay = escHtml(rayId || "VX-" + Math.random().toString(16).slice(2, 12).toUpperCase());
  const nowStr = new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";
  const theme = getThreatTheme(statusCode, verdict);

  const pageTitle = statusCode === 429
    ? "429 Too Many Requests - Verix Edge WAF"
    : "403 Access Blocked - Verix Edge WAF";
  const heading = statusCode === 429
    ? "Terlalu Banyak Permintaan Diblokir"
    : "Permintaan Diblokir oleh Verix WAF";
  const desc = statusCode === 429
    ? `Lonjakan trafik tidak wajar (<strong>${safeVerdict}</strong>) terdeteksi menuju <strong>${safeHost}</strong> dan dibatasi sementara di Cloudflare Edge.`
    : `Sistem pertahanan AI Verix mendeteksi pola ancaman <strong>${safeVerdict}</strong> pada permintaan menuju <strong>${safeHost}</strong> dan memblokirnya di Edge sebelum mencapai server aplikasi.`;

  return `<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${pageTitle}</title>
  <style>
    :root{--bg:#F3F7F5;--card:#FFFFFF;--ink:#0C1A16;--muted:#425B53;--dim:#6C857D;--line:#DCE7E2;--brand:#047857;--accent:${theme.accent};--accent-soft:${theme.soft};--accent-bd:${theme.border};}
    *{box-sizing:border-box;margin:0;padding:0;}
    body{
      min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;
      font-family:system-ui,-apple-system,Segoe UI,Roboto,Inter,sans-serif;color:var(--ink);
      background-color:var(--bg);
      background-image:radial-gradient(rgba(4,120,87,0.10) 1px,transparent 1px),radial-gradient(circle at 18% 12%,rgba(16,185,129,0.12),transparent 42%),radial-gradient(circle at 85% 88%,rgba(220,38,38,0.08),transparent 42%);
      background-size:22px 22px,100% 100%,100% 100%;
    }
    .shell{width:100%;max-width:580px;}
    .card{
      background:var(--card);border:1px solid var(--line);border-top:4px solid var(--accent);
      border-radius:22px;overflow:hidden;box-shadow:0 24px 60px rgba(6,24,18,0.10);
    }
    .card-top{
      display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
      padding:16px 26px;background:#F8FBFA;border-bottom:1px solid var(--line);
    }
    .brand{display:inline-flex;align-items:center;gap:9px;font-weight:800;font-size:17px;letter-spacing:-0.02em;color:var(--ink);}
    .brand span.x{color:var(--brand);}
    .status-pill{
      display:inline-flex;align-items:center;gap:7px;padding:5px 12px;border-radius:999px;
      background:var(--accent-soft);border:1px solid var(--accent-bd);color:var(--accent);
      font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11px;font-weight:700;letter-spacing:0.04em;
    }
    .dot{width:7px;height:7px;border-radius:50%;background:var(--accent);box-shadow:0 0 0 3px var(--accent-bd);}
    .body{padding:28px 26px 24px;}
    .hero{display:flex;align-items:flex-start;gap:16px;margin-bottom:22px;}
    .shield{
      width:54px;height:54px;border-radius:15px;flex-shrink:0;display:flex;align-items:center;justify-content:center;
      background:var(--accent-soft);border:1.5px solid var(--accent-bd);color:var(--accent);
    }
    h1{font-size:22px;font-weight:800;letter-spacing:-0.02em;color:var(--ink);margin-bottom:6px;line-height:1.25;}
    p.lead{font-size:13.5px;line-height:1.6;color:var(--muted);}
    .grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:10px;}
    .cell{
      background:#F8FBFA;border:1px solid var(--line);border-radius:12px;padding:11px 14px;
    }
    .cell.full{grid-column:1 / -1;}
    .lbl{font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:var(--dim);margin-bottom:4px;}
    .val{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px;font-weight:600;color:var(--ink);word-break:break-all;}
    .val.threat{color:var(--accent);font-weight:700;}
    .actions{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-top:20px;}
    .btn{
      display:inline-flex;align-items:center;gap:7px;padding:10px 16px;border-radius:11px;
      font-size:13px;font-weight:700;text-decoration:none;cursor:pointer;transition:all 0.16s;
    }
    .btn-primary{background:var(--brand);color:#FFFFFF;border:none;box-shadow:0 8px 18px rgba(4,120,87,0.22);}
    .btn-primary:hover{background:#065F46;transform:translateY(-1px);}
    .btn-ghost{background:#FFFFFF;color:var(--muted);border:1px solid var(--line);}
    .btn-ghost:hover{border-color:var(--brand);color:var(--brand);}
    .foot{
      padding:13px 26px;background:#06110E;color:#A7C4B8;
      display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
      font-size:11.5px;
    }
    .foot strong{color:#34D399;font-weight:700;}
    @media (max-width:540px){.grid{grid-template-columns:1fr;}.hero{flex-direction:column;}}
  </style>
</head>
<body>
  <div class="shell">
    <div class="card">
      <div class="card-top">
        <div class="brand">
          <svg width="28" height="28" viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg">
            <rect width="40" height="40" rx="10" fill="#FFFFFF" stroke="#C2D6CE" stroke-width="1.5"/>
            <path d="M9.5 11.5H16L21.4 28H15.6L9.5 11.5Z" fill="#064E3B"/>
            <path d="M30.5 11.5H24.4L20.2 23.7L23.1 28L30.5 11.5Z" fill="#047857"/>
            <path d="M24.4 11.5H30.5L28.2 16.7H22.6L24.4 11.5Z" fill="#34D399"/>
          </svg>
          <span>Veri<span class="x">x</span> Edge WAF</span>
        </div>
        <div class="status-pill"><span class="dot"></span>${theme.label}</div>
      </div>

      <div class="body">
        <div class="hero">
          <div class="shield">
            <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
              <line x1="9" y1="9" x2="15" y2="15"/>
              <line x1="15" y1="9" x2="9" y2="15"/>
            </svg>
          </div>
          <div>
            <h1>${heading}</h1>
            <p class="lead">${desc}</p>
          </div>
        </div>

        <div class="grid">
          <div class="cell">
            <div class="lbl">Kategori Ancaman</div>
            <div class="val threat">${safeVerdict}</div>
          </div>
          <div class="cell">
            <div class="lbl">Alamat IP Publik</div>
            <div class="val">${safeIp}</div>
          </div>
          <div class="cell">
            <div class="lbl">Incident Ray ID</div>
            <div class="val">${safeRay}</div>
          </div>
          <div class="cell">
            <div class="lbl">Waktu Inspeksi</div>
            <div class="val">${nowStr}</div>
          </div>
          <div class="cell full">
            <div class="lbl">Endpoint / Permintaan Diblokir</div>
            <div class="val">${safeUri}</div>
          </div>
        </div>

        <div class="actions">
          <a href="/" class="btn btn-primary">← Kembali ke Halaman Aman</a>
          <span style="font-size:11.5px;color:var(--dim);">Jika ini kekeliruan, hubungi pengelola website dengan menyertakan Ray ID.</span>
        </div>
      </div>

      <div class="foot">
        <span>Protected by <strong>Verix</strong> Multi-Tier NIDS &amp; Edge WAF</span>
        <span>Pure XGBoost AI Engine</span>
      </div>
    </div>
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
    const cfRay = request.headers.get("CF-Ray") || "";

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
    if (result && result.status !== "paused" && (result.blocked === true || (result.verdict && result.verdict !== "BENIGN"))) {
      const blockStatus = result.block_status === 429 ? 429 : 403;
      const rayLabel = cfRay ? ("VX-" + cfRay.split("-")[0].toUpperCase()) : "";
      return new Response(buildBlockedHtml(blockStatus, result.verdict, clientIp, uri, url.hostname, rayLabel), {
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
